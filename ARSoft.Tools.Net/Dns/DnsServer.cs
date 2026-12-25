#region Copyright and License
// Copyright 2010..2024 Alexander Reinert
// 
// This file is part of the ARSoft.Tools.Net - C# DNS client/server and SPF Library (https://github.com/alexreinert/ARSoft.Tools.Net)
// 
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
// 
//   http://www.apache.org/licenses/LICENSE-2.0
// 
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
#endregion

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace ARSoft.Tools.Net.Dns
{
	/// <summary>
	///   Provides a base dns server interface
	/// </summary>
	public class DnsServer : IDisposable
	{
		[ThreadStatic]
		private static DnsMessage? t_pooledQuery;

		[ThreadStatic]
		private static QueryReceivedEventArgs? t_cachedEventArgs;

		/// <summary>
		///   Enables per-thread pooling of parsed <see cref="DnsMessage" /> query instances when <see cref="QueryReceived" /> handlers complete synchronously without retaining the query object.
		/// </summary>
		public bool EnableQueryPooling { get; set; }
		/// <summary>
		///   Represents the method, that will be called to get the keydata for processing a tsig signed message
		/// </summary>
		/// <param name="algorithm"> The algorithm which is used in the message </param>
		/// <param name="isTruncated"> A value indicating if the MAC was truncated </param>
		/// <param name="keyName"> The keyname which is used in the message </param>
		/// <returns> Binary representation of the key </returns>
		public delegate byte[]? SelectTsigKey(TSigAlgorithm algorithm, bool isTruncated, DomainName keyName);

		public const int DEFAULT_DNS_PORT = 53;

		private readonly IServerTransport[] _transports;
		private Task[] _transportTasks = Array.Empty<Task>();
		private CancellationTokenSource _serverCancellationTokenSource = new();

		/// <summary>
		///   Method that will be called to get the keydata for processing a tsig signed message
		/// </summary>
		public SelectTsigKey? TsigKeySelector;

		/// <summary>
		///   Creates a new dns server instance which will listen on UDP and TCP on all available interfaces
		/// </summary>
		/// <param name="timeout"> The timeout in milliseconds </param>
		/// <param name="keepAlive"> The keepalive period in milliseconds to wait for additional queries on the same connection </param>
		public DnsServer(int timeout = 5000, int keepAlive = 120000)
			: this(
				new UdpServerTransport(IPAddress.IPv6Any, timeout),
				new TcpServerTransport(IPAddress.IPv6Any, timeout, keepAlive)) { }

		/// <summary>
		///   Creates a new dns server instance
		/// </summary>
		/// <param name="transports"> Transports, which should be used </param>
		public DnsServer(params IServerTransport[] transports)
		{
			if (transports.Length == 0)
				throw new ArgumentException("At least one transport must be given");

			_transports = transports;
		}

		/// <summary>
		///   Starts the server
		/// </summary>
		public void Start()
		{
			foreach (var transport in _transports)
			{
				if (transport is IServerTransportExceptionSource exceptionSource)
				{
					exceptionSource.ExceptionThrown -= OnExceptionThrownAsync;
					exceptionSource.ExceptionThrown += OnExceptionThrownAsync;
				}

				transport.Bind();
			}

			_serverCancellationTokenSource = new CancellationTokenSource();

			var tasks = new List<Task>(_transports.Length);
			foreach (var t in _transports)
			{
				int workers = (t as IValueTaskServerTransport)?.PreferredConcurrency ?? 1;
				for (int i = 0; i < workers; i++)
				{
					var transport = t;
					tasks.Add(Task.Run(() => ConnectionLoopAsync(transport, _serverCancellationTokenSource.Token), _serverCancellationTokenSource.Token));
				}
			}

			_transportTasks = tasks.ToArray();
		}

		/// <summary>
		///   Stops the server
		/// </summary>
		public void Stop()
		{
			_serverCancellationTokenSource.Cancel();

			foreach (var transport in _transports)
			{
				if (transport is IServerTransportExceptionSource exceptionSource)
					exceptionSource.ExceptionThrown -= OnExceptionThrownAsync;

				transport.Close();
			}

			try
			{
				Task.WaitAll(_transportTasks);
			}
			catch (AggregateException)
			{
				// ignored
			}
		}

		private async Task ConnectionLoopAsync(IServerTransport transport, CancellationToken token)
		{
			var vtTransport = transport as IValueTaskServerTransport;
			using var batchSession = (transport as IBatchUdpServerTransport)?.CreateBatchSession();
			var batch = batchSession != null ? new IServerConnection?[32] : null;

			while (!token.IsCancellationRequested)
			{
				if (batchSession != null && batch != null)
				{
					int count = 0;
					try
					{
						count = batchSession.DrainReady(batch);
						if (count == 0)
						{
							var first = await vtTransport!.AcceptConnectionValueTaskAsync(token).ConfigureAwait(false);
							if (first == null)
								continue;

							batch[0] = first;
							count = 1 + batchSession.DrainReady(batch.AsSpan(1));
						}
					}
					catch (OperationCanceledException) when (token.IsCancellationRequested)
					{
						break;
					}
					catch (ObjectDisposedException) when (token.IsCancellationRequested)
					{
						break;
					}
					catch
					{
						continue;
					}

					for (int i = 0; i < count; i++)
					{
						var conn = batch[i]!;
						batch[i] = null;
						var connVt = ProcessConnectionValueTaskAsync(conn, token, batchSession);
						if (!connVt.IsCompletedSuccessfully)
							_ = AwaitBackgroundValueTaskAsync(connVt);
					}

					var flushVt = batchSession.FlushAsync(token);
					if (!flushVt.IsCompletedSuccessfully)
					{
						try
						{
							await flushVt.ConfigureAwait(false);
						}
						catch (OperationCanceledException) when (token.IsCancellationRequested)
						{
							break;
						}
						catch (Exception ex)
						{
							OnExceptionThrownAsync(ex);
						}
					}

					continue;
				}

				IServerConnection? connection;
				try
				{
					connection = vtTransport != null
						? await vtTransport.AcceptConnectionValueTaskAsync(token).ConfigureAwait(false)
						: await transport.AcceptConnectionAsync(token).ConfigureAwait(false);
				}
				catch (OperationCanceledException) when (token.IsCancellationRequested)
				{
					break;
				}
				catch (ObjectDisposedException) when (token.IsCancellationRequested)
				{
					break;
				}
				catch
				{
					continue;
				}

				if (connection == null)
					continue;

				if (vtTransport != null)
				{
					var connVt = ProcessConnectionValueTaskAsync(connection, token, batchSession: null);
					if (!connVt.IsCompletedSuccessfully)
						_ = AwaitBackgroundValueTaskAsync(connVt);
				}
				else
				{
#pragma warning disable CS4014
					Task.Run(() => ProcessConnectionAsync(connection, token));
#pragma warning restore CS4014
				}
			}
		}

		private async Task AwaitBackgroundValueTaskAsync(ValueTask vt)
		{
			try
			{
				await vt.ConfigureAwait(false);
			}
			catch (Exception ex)
			{
				OnExceptionThrownAsync(ex);
			}
		}

		private ValueTask ProcessConnectionValueTaskAsync(IServerConnection connection, CancellationToken token, IBatchServerSession? batchSession)
		{
			if (ClientConnected != null || connection is not IValueTaskServerConnection vtConn)
				return new ValueTask(ProcessConnectionAsync(connection, token));

			try
			{
				var initVt = vtConn.InitializeValueTaskAsync(token);
				if (!initVt.IsCompletedSuccessfully)
					return CompleteConnectionAfterInitAsync(connection, vtConn, initVt, token);

				if (!initVt.Result)
				{
					connection.TryDispose();
					return ValueTask.CompletedTask;
				}

				while (connection.CanRead)
				{
					var recvVt = vtConn.ReceiveValueTaskAsync(token);
					if (!recvVt.IsCompletedSuccessfully)
						return CompleteConnectionAfterReceiveAsync(connection, vtConn, recvVt, null, token);

					var queryPackage = recvVt.Result;
					if (queryPackage == null)
						break;

					if (!connection.CanRead)
					{
						var procVt = ProcessRawPackageFastValueTaskAsync(connection, vtConn, queryPackage, null, batchSession, token);
						if (!procVt.IsCompletedSuccessfully)
							return CompleteConnectionDisposeAsync(procVt, connection);

						connection.TryDispose();
						return ValueTask.CompletedTask;
					}

					return CompleteMultiRequestConnectionAsync(connection, vtConn, queryPackage, token);
				}

				connection.TryDispose();
				return ValueTask.CompletedTask;
			}
			catch (Exception ex)
			{
				OnExceptionThrownAsync(ex);
				connection.TryDispose();
				return ValueTask.CompletedTask;
			}
		}

		private RefCountDispose? DispatchConnectionPackage(
			IServerConnection connection,
			IValueTaskServerConnection vtConn,
			DnsReceivedRawPackage queryPackage,
			RefCountDispose? refCount,
			CancellationToken token)
		{
			var vt = ProcessRawPackageFastValueTaskAsync(connection, vtConn, queryPackage, null, null, token);
			if (vt.IsCompletedSuccessfully)
				return refCount;

			refCount ??= new RefCountDispose(connection);
			refCount.Increment();
			_ = AwaitAndDecrementRefCountAsync(vt, refCount);
			return refCount;
		}

		private async Task AwaitAndDecrementRefCountAsync(ValueTask vt, RefCountDispose refCount)
		{
			try
			{
				await vt.ConfigureAwait(false);
			}
			catch (Exception ex)
			{
				OnExceptionThrownAsync(ex);
			}
			finally
			{
				refCount.Decrement();
			}
		}

		private async ValueTask CompleteConnectionAfterInitAsync(IServerConnection connection, IValueTaskServerConnection vtConn, ValueTask<bool> initVt, CancellationToken token)
		{
			RefCountDispose? refCount = null;
			try
			{
				if (!await initVt.ConfigureAwait(false))
					return;

				refCount = await CompleteConnectionLoopAsync(connection, vtConn, null, token).ConfigureAwait(false);
			}
			catch (Exception ex)
			{
				OnExceptionThrownAsync(ex);
			}
			finally
			{
				if (refCount != null)
					refCount.Decrement();
				else
					connection.TryDispose();
			}
		}

		private async ValueTask CompleteConnectionAfterReceiveAsync(IServerConnection connection, IValueTaskServerConnection vtConn, ValueTask<DnsReceivedRawPackage?> recvVt, RefCountDispose? refCount, CancellationToken token)
		{
			try
			{
				var queryPackage = await recvVt.ConfigureAwait(false);
				if (queryPackage == null)
					return;

				if (!connection.CanRead && refCount == null)
				{
					await ProcessRawPackageFastValueTaskAsync(connection, vtConn, queryPackage, null, null, token).ConfigureAwait(false);
					return;
				}

				refCount = DispatchConnectionPackage(connection, vtConn, queryPackage, refCount, token);
				refCount = await CompleteConnectionLoopAsync(connection, vtConn, refCount, token).ConfigureAwait(false);
			}
			catch (Exception ex)
			{
				OnExceptionThrownAsync(ex);
			}
			finally
			{
				if (refCount != null)
					refCount.Decrement();
				else
					connection.TryDispose();
			}
		}

		private async ValueTask CompleteMultiRequestConnectionAsync(IServerConnection connection, IValueTaskServerConnection vtConn, DnsReceivedRawPackage firstPackage, CancellationToken token)
		{
			RefCountDispose? refCount = null;
			try
			{
				refCount = DispatchConnectionPackage(connection, vtConn, firstPackage, null, token);
				refCount = await CompleteConnectionLoopAsync(connection, vtConn, refCount, token).ConfigureAwait(false);
			}
			catch (Exception ex)
			{
				OnExceptionThrownAsync(ex);
			}
			finally
			{
				if (refCount != null)
					refCount.Decrement();
				else
					connection.TryDispose();
			}
		}

		private async Task<RefCountDispose?> CompleteConnectionLoopAsync(IServerConnection connection, IValueTaskServerConnection vtConn, RefCountDispose? refCount, CancellationToken token)
		{
			while (connection.CanRead)
			{
				var queryPackage = await vtConn.ReceiveValueTaskAsync(token).ConfigureAwait(false);
				if (queryPackage == null)
					break;

				if (!connection.CanRead && refCount == null)
				{
					await ProcessRawPackageFastValueTaskAsync(connection, vtConn, queryPackage, null, null, token).ConfigureAwait(false);
					return null;
				}

				refCount = DispatchConnectionPackage(connection, vtConn, queryPackage, refCount, token);
			}

			return refCount;
		}

		private async ValueTask CompleteConnectionDisposeAsync(ValueTask procVt, IServerConnection connection)
		{
			try
			{
				await procVt.ConfigureAwait(false);
			}
			catch (Exception ex)
			{
				OnExceptionThrownAsync(ex);
			}
			finally
			{
				connection.TryDispose();
			}
		}

		private class RefCountDispose
		{
			private int _count = 1;
			private readonly IDisposable _disposable;

			public RefCountDispose(IDisposable disposable)
			{
				_disposable = disposable;
			}

			public void Increment()
			{
				Interlocked.Increment(ref _count);
			}

			public void Decrement()
			{
				if (Interlocked.Decrement(ref _count) <= 0)
					_disposable.TryDispose();
			}
		}

		private async Task ProcessConnectionAsync(IServerConnection connection, CancellationToken token)
		{
			RefCountDispose? refCount = null;

			try
			{
				var clientConnectedHandler = ClientConnected;
				if (clientConnectedHandler != null)
				{
					var clientConnectedEventArgs = new ClientConnectedEventArgs(connection.Transport.TransportProtocol, connection.RemoteEndPoint, connection.LocalEndPoint);
					await clientConnectedHandler.RaiseAsync(this, clientConnectedEventArgs);

					if (clientConnectedEventArgs.RefuseConnect)
					{
						return;
					}
				}

				var vtConn = connection as IValueTaskServerConnection;

				bool initialized;
				if (vtConn != null)
				{
					var initVt = vtConn.InitializeValueTaskAsync(token);
					initialized = initVt.IsCompletedSuccessfully
						? initVt.Result
						: await initVt.ConfigureAwait(false);
				}
				else
				{
					initialized = await connection.InitializeAsync(token).ConfigureAwait(false);
				}

				if (!initialized)
				{
					return;
				}

				while (connection.CanRead)
				{
					DnsReceivedRawPackage? queryPackage;
					if (vtConn != null)
					{
						var recvVt = vtConn.ReceiveValueTaskAsync(token);
						queryPackage = recvVt.IsCompletedSuccessfully
							? recvVt.Result
							: await recvVt.ConfigureAwait(false);
					}
					else
					{
						queryPackage = await connection.ReceiveAsync(token).ConfigureAwait(false);
					}

					if (queryPackage == null)
					{
						break;
					}

					if (!connection.CanRead && refCount == null)
					{
						await ProcessRawPackageAsync(connection, queryPackage, null, token).ConfigureAwait(false);
						break;
					}

					refCount ??= new RefCountDispose(connection);
					refCount.Increment();

#pragma warning disable CS4014
					Task.Run(() => ProcessRawPackageAsync(connection, queryPackage, refCount, token));
#pragma warning restore CS4014
				}
			}
			catch (Exception ex)
			{
				OnExceptionThrownAsync(ex);
			}
			finally
			{
				if (refCount != null)
					refCount.Decrement();
				else
					connection.TryDispose();
			}
		}

		private ValueTask ProcessRawPackageFastValueTaskAsync(
			IServerConnection connection,
			IValueTaskServerConnection vtConn,
			DnsReceivedRawPackage queryPackage,
			RefCountDispose? refCount,
			IBatchServerSession? batchSession,
			CancellationToken token)
		{
			DnsMessageBase? query = null;
			DnsMessage? pooledQuery = null;
			byte[]? tsigMac;
			try
			{
				if (queryPackage.PreParsedMessage != null && queryPackage.PreParsedMessage.TSigOptions == null)
				{
					query = queryPackage.PreParsedMessage;
				}
				else
				{
					var seg = queryPackage.ToArraySegment(false);
					var span = seg.AsSpan();
					if (EnableQueryPooling
						&& TsigKeySelector == null
						&& span.Length >= 12
						&& (OperationCode) ((BinaryPrimitives.ReadUInt16BigEndian(span.Slice(2, 2)) & 0x7800) >> 11) != OperationCode.Update)
					{
						pooledQuery = t_pooledQuery;
						t_pooledQuery = null;
						pooledQuery ??= new DnsMessage(initializeTransactionId: false);
						pooledQuery.ReparseSpan(span, seg, null, null);
						query = pooledQuery;
					}
					else
					{
						query = DnsMessageBase.CreateByFlag(seg, TsigKeySelector, null);
					}
				}

				query.RawPacketBytes = queryPackage.PayloadMemory;
				tsigMac = query.TSigOptions?.Mac;
			}
			catch (Exception e)
			{
				if (pooledQuery != null)
				{
					pooledQuery.ResetForPool();
					t_pooledQuery = pooledQuery;
				}
				queryPackage.ReturnPooledBuffer();
				refCount?.Decrement();
				OnExceptionThrownAsync(new Exception("Error parsing dns query", e));
				return ValueTask.CompletedTask;
			}

			if (query.TSigOptions != null)
				return CompleteRawPackageTsigAsync(connection, vtConn, queryPackage, query, tsigMac, refCount, token);

			QueryReceivedEventArgs? eventArgs = null;
			DnsMessageBase? response = null;
			DnsRawPackage? rawResponse = null;
			byte[]? preEncodedBuffer = null;
			int preEncodedLength = 0;
			try
			{
				var handler = QueryReceived;
				if (handler != null)
				{
					eventArgs = t_cachedEventArgs;
					if (eventArgs != null)
					{
						t_cachedEventArgs = null;
						eventArgs.Reset(query, connection.Transport.TransportProtocol, connection.RemoteEndPoint!);
					}
					else
					{
						eventArgs = new QueryReceivedEventArgs(query, connection.Transport.TransportProtocol, connection.RemoteEndPoint!);
					}

					var queryTask = handler.RaiseAsync(this, eventArgs);
					if (!queryTask.IsCompletedSuccessfully)
					{
						return CompleteRawPackageAfterHandlerAsync(
							connection, vtConn, queryPackage, query, tsigMac, eventArgs, queryTask, refCount, token);
					}
				}

				if (eventArgs != null && eventArgs.TryDetachPreEncodedBuffer(out preEncodedBuffer, out preEncodedLength))
				{
					// Detached raw buffer directly; avoids allocating or materializing DnsRawPackage.
				}
				else if (eventArgs?.RawResponsePackage != null)
				{
					rawResponse = eventArgs.RawResponsePackage;
				}
				else
				{
					response = eventArgs?.Response ?? query.CreateFailureResponse();
				}
			}
			catch (Exception ex)
			{
				OnExceptionThrownAsync(ex);
				response = query.CreateFailureResponse();
				rawResponse = null;
				preEncodedBuffer = null;
			}

			if (preEncodedBuffer != null
				&& preEncodedLength <= connection.Transport.DefaultAllowedResponseSize
				&& batchSession != null
				&& batchSession.TryEnqueueSendBuffer(connection.RemoteEndPoint!, preEncodedBuffer, preEncodedLength))
			{
				RecycleSyncObjects(query, pooledQuery, eventArgs, response: null);
				queryPackage.ReturnPooledBuffer();
				refCount?.Decrement();
				return ValueTask.CompletedTask;
			}

			if (preEncodedBuffer != null)
			{
				eventArgs!.SetPreEncodedResponse(preEncodedBuffer, preEncodedLength, isPooledBuffer: true);
				rawResponse = eventArgs.RawResponsePackage;
			}

			var resultVt = SendResponseAndCleanupValueTaskAsync(
				connection, vtConn, queryPackage, query, tsigMac, response, rawResponse, refCount, batchSession, token);

			if (resultVt.IsCompletedSuccessfully)
			{
				RecycleSyncObjects(query, pooledQuery, eventArgs, response);
			}

			return resultVt;
		}

		private static void RecycleSyncObjects(
			DnsMessageBase query,
			DnsMessage? pooledQuery,
			QueryReceivedEventArgs? eventArgs,
			DnsMessageBase? response)
		{
			if (eventArgs != null)
			{
				eventArgs.Reset(null!, default, null!);
				t_cachedEventArgs = eventArgs;
			}

			if (pooledQuery != null && !ReferenceEquals(response, query) && query.TSigOptions == null)
			{
				pooledQuery.ResetForPool();
				t_pooledQuery = pooledQuery;
			}
		}

		private static void ApplyEdnsKeepAliveOptionIfRequested(IServerConnection connection, DnsMessageBase query, DnsMessageBase response)
		{
			if (query.TSigOptions != null || response.TSigOptions != null)
				return;

			if (connection.Transport is not IKeepAliveServerTransport { SendEdnsKeepAliveOption: true, KeepAlive: > 0 } keepAliveTransport)
				return;

			if (!query.HasEDnsKeepAliveOption() || !response.IsEDnsEnabled || response.EDnsOptions == null)
				return;

			if (response.HasEDnsKeepAliveOption())
				return;

			int clampedMs = Math.Min(keepAliveTransport.KeepAlive, 6553500);
			response.EDnsOptions.Options.Add(new TcpKeepAliveOption(TimeSpan.FromMilliseconds(clampedMs)));
		}

		private ValueTask SendResponseAndCleanupValueTaskAsync(
			IServerConnection connection,
			IValueTaskServerConnection vtConn,
			DnsReceivedRawPackage queryPackage,
			DnsMessageBase query,
			byte[]? tsigMac,
			DnsMessageBase? response,
			DnsRawPackage? rawResponse,
			RefCountDispose? refCount,
			IBatchServerSession? batchSession,
			CancellationToken token)
		{
			try
			{
				DnsRawPackage responsePackage;
				byte[]? newTsigMac = null;
				if (rawResponse != null)
				{
					responsePackage = rawResponse;
				}
				else
				{
					var msg = response ?? query.CreateFailureResponse();
					ApplyEdnsKeepAliveOptionIfRequested(connection, query, msg);
					responsePackage = msg.Encode(tsigMac, false, out newTsigMac);
					response = msg;
				}

				if (responsePackage.Length <= connection.Transport.DefaultAllowedResponseSize)
				{
					if (newTsigMac == null
						&& batchSession != null
						&& batchSession.TryEnqueueSend(connection.RemoteEndPoint!, responsePackage))
					{
						query.RawPacketBytes = ReadOnlyMemory<byte>.Empty;
						queryPackage.ReturnPooledBuffer();
						refCount?.Decrement();
						return ValueTask.CompletedTask;
					}

					var sendVt = vtConn.SendValueTaskAsync(responsePackage, token);
					if (!sendVt.IsCompletedSuccessfully)
						return CompleteSendAndCleanupAsync(sendVt, connection, responsePackage, query, queryPackage, newTsigMac != null, refCount);

					responsePackage.ReturnPooledBuffer();
					if (newTsigMac != null)
						connection.Dispose();

					query.RawPacketBytes = ReadOnlyMemory<byte>.Empty;
					queryPackage.ReturnPooledBuffer();
					refCount?.Decrement();
					return ValueTask.CompletedTask;
				}

				return CompleteOversizedResponseAsync(
					connection, vtConn, queryPackage, query, tsigMac, newTsigMac, response, responsePackage, refCount, token);
			}
			catch (Exception ex)
			{
				OnExceptionThrownAsync(ex);
				query.RawPacketBytes = ReadOnlyMemory<byte>.Empty;
				queryPackage.ReturnPooledBuffer();
				refCount?.Decrement();
				return ValueTask.CompletedTask;
			}
		}

		private async ValueTask CompleteRawPackageTsigAsync(
			IServerConnection connection,
			IValueTaskServerConnection vtConn,
			DnsReceivedRawPackage queryPackage,
			DnsMessageBase query,
			byte[]? tsigMac,
			RefCountDispose? refCount,
			CancellationToken token)
		{
			DnsMessageBase? response;
			DnsRawPackage? rawResponse;
			try
			{
				(response, rawResponse) = await ProcessMessageAsync(query, connection.Transport.TransportProtocol, connection.RemoteEndPoint!).ConfigureAwait(false);
			}
			catch (Exception ex)
			{
				OnExceptionThrownAsync(ex);
				response = query.CreateFailureResponse();
				rawResponse = null;
			}

			await SendResponseAndCleanupValueTaskAsync(
				connection, vtConn, queryPackage, query, tsigMac, response, rawResponse, refCount, null, token).ConfigureAwait(false);
		}

		private async ValueTask CompleteRawPackageAfterHandlerAsync(
			IServerConnection connection,
			IValueTaskServerConnection vtConn,
			DnsReceivedRawPackage queryPackage,
			DnsMessageBase query,
			byte[]? tsigMac,
			QueryReceivedEventArgs eventArgs,
			Task queryTask,
			RefCountDispose? refCount,
			CancellationToken token)
		{
			DnsMessageBase? response = null;
			DnsRawPackage? rawResponse = null;
			try
			{
				await queryTask.ConfigureAwait(false);
				if (eventArgs.RawResponsePackage != null)
					rawResponse = eventArgs.RawResponsePackage;
				else
					response = eventArgs.Response ?? query.CreateFailureResponse();
			}
			catch (Exception ex)
			{
				OnExceptionThrownAsync(ex);
				response = query.CreateFailureResponse();
				rawResponse = null;
			}

			await SendResponseAndCleanupValueTaskAsync(
				connection, vtConn, queryPackage, query, tsigMac, response, rawResponse, refCount, null, token).ConfigureAwait(false);
		}

		private async ValueTask CompleteSendAndCleanupAsync(
			ValueTask<bool> sendVt,
			IServerConnection connection,
			DnsRawPackage responsePackage,
			DnsMessageBase query,
			DnsReceivedRawPackage queryPackage,
			bool closeOnTsig,
			RefCountDispose? refCount)
		{
			try
			{
				await sendVt.ConfigureAwait(false);
				if (closeOnTsig)
					connection.Dispose();
			}
			catch (Exception ex)
			{
				OnExceptionThrownAsync(ex);
			}
			finally
			{
				responsePackage.ReturnPooledBuffer();
				query.RawPacketBytes = ReadOnlyMemory<byte>.Empty;
				queryPackage.ReturnPooledBuffer();
				refCount?.Decrement();
			}
		}

		private async ValueTask CompleteOversizedResponseAsync(
			IServerConnection connection,
			IValueTaskServerConnection vtConn,
			DnsReceivedRawPackage queryPackage,
			DnsMessageBase query,
			byte[]? tsigMac,
			byte[]? newTsigMac,
			DnsMessageBase? response,
			DnsRawPackage responsePackage,
			RefCountDispose? refCount,
			CancellationToken token)
		{
			try
			{
				await SendOversizedCoreAsync(connection, vtConn, query, response, responsePackage, tsigMac, newTsigMac, token).ConfigureAwait(false);
			}
			catch (Exception ex)
			{
				OnExceptionThrownAsync(ex);
			}
			finally
			{
				query.RawPacketBytes = ReadOnlyMemory<byte>.Empty;
				queryPackage.ReturnPooledBuffer();
				refCount?.Decrement();
			}
		}

		private async Task SendOversizedCoreAsync(
			IServerConnection connection,
			IValueTaskServerConnection? vtConn,
			DnsMessageBase query,
			DnsMessageBase? response,
			DnsRawPackage responsePackage,
			byte[]? tsigMac,
			byte[]? newTsigMac,
			CancellationToken token)
		{
			if (response != null && response.AllowMultipleResponses && connection.Transport.SupportsMultipleResponses)
			{
				responsePackage.ReturnPooledBuffer();
				var isSubSequentResponse = false;

				foreach (var partialResponse in response.SplitResponse())
				{
					responsePackage = partialResponse.Encode(tsigMac, isSubSequentResponse, out newTsigMac);
					bool sent;
					try
					{
						sent = vtConn != null
							? await vtConn.SendValueTaskAsync(responsePackage, token).ConfigureAwait(false)
							: await connection.SendAsync(responsePackage, token).ConfigureAwait(false);
					}
					finally
					{
						responsePackage.ReturnPooledBuffer();
					}

					if (!sent)
						break;

					isSubSequentResponse = true;
					tsigMac = newTsigMac;
				}
			}
			else if (connection.Transport.AllowTruncatedResponses)
			{
				if (response is DnsMessage message)
				{
					int maxLength = connection.Transport.DefaultAllowedResponseSize;
					if (query.IsEDnsEnabled && message.IsEDnsEnabled)
					{
						maxLength = Math.Max(connection.Transport.DefaultAllowedResponseSize, (int) message.EDnsOptions!.UdpPayloadSize);
					}

					while (responsePackage.Length > maxLength)
					{
						if ((message.IsEDnsEnabled && (message.AdditionalRecordCount > 1)) || (!message.IsEDnsEnabled && (message.AdditionalRecordCount > 0)))
						{
							for (var i = message.AdditionalRecordCount - 1; i >= 0; i--)
							{
								if (message.AdditionalRecords[i].RecordType != RecordType.Opt)
								{
									message.AdditionalRecords.RemoveAt(i);
								}
							}

							responsePackage.ReturnPooledBuffer();
							responsePackage = message.Encode(tsigMac);
							continue;
						}

						var savedLength = 0;
						if (message.AuthorityRecordCount > 0)
						{
							for (var i = message.AuthorityRecordCount - 1; i >= 0; i--)
							{
								savedLength += message.AuthorityRecords[i].MaximumLength;
								message.AuthorityRecords.RemoveAt(i);

								if ((responsePackage.Length - savedLength) < maxLength)
								{
									break;
								}
							}

							message.IsTruncated = true;

							responsePackage.ReturnPooledBuffer();
							responsePackage = message.Encode(tsigMac);
							continue;
						}

						if (message.AnswerRecordCount > 0)
						{
							for (var i = message.AnswerRecordCount - 1; i >= 0; i--)
							{
								savedLength += message.AnswerRecords[i].MaximumLength;
								message.AnswerRecords.RemoveAt(i);

								if ((responsePackage.Length - savedLength) < maxLength)
								{
									break;
								}
							}

							message.IsTruncated = true;

							responsePackage.ReturnPooledBuffer();
							responsePackage = message.Encode(tsigMac);
							continue;
						}

						if (message.QuestionCount > 0)
						{
							for (var i = message.QuestionCount - 1; i >= 0; i--)
							{
								savedLength += message.Questions[i].MaximumLength;
								message.Questions.RemoveAt(i);

								if ((responsePackage.Length - savedLength) < maxLength)
								{
									break;
								}
							}

							message.IsTruncated = true;

							responsePackage.ReturnPooledBuffer();
							responsePackage = message.Encode(tsigMac);
						}
					}
				}

				try
				{
					if (vtConn != null)
						await vtConn.SendValueTaskAsync(responsePackage, token).ConfigureAwait(false);
					else
						await connection.SendAsync(responsePackage, token).ConfigureAwait(false);
				}
				finally
				{
					responsePackage.ReturnPooledBuffer();
				}
			}
			else
			{
				responsePackage.ReturnPooledBuffer();
				OnExceptionThrownAsync(new ArgumentException("The length of the serialized response is greater than 65,535 bytes"));

				response = query.CreateFailureResponse();

				responsePackage = response.Encode(tsigMac, false, out newTsigMac);
				try
				{
					if (vtConn != null)
						await vtConn.SendValueTaskAsync(responsePackage, token).ConfigureAwait(false);
					else
						await connection.SendAsync(responsePackage, token).ConfigureAwait(false);
				}
				finally
				{
					responsePackage.ReturnPooledBuffer();
				}
			}

			if (newTsigMac != null)
				connection.Dispose();
		}

		private async Task ProcessRawPackageAsync(IServerConnection connection, DnsReceivedRawPackage queryPackage, RefCountDispose? refCount, CancellationToken token)
		{
			var vtConn = connection as IValueTaskServerConnection;

			DnsMessageBase? query = null;
			try
			{
				byte[]? tsigMac;
				try
				{
					if (queryPackage.PreParsedMessage != null && queryPackage.PreParsedMessage.TSigOptions == null)
					{
						query = queryPackage.PreParsedMessage;
					}
					else
					{
						query = DnsMessageBase.CreateByFlag(queryPackage.ToArraySegment(false), TsigKeySelector, null);
					}
					query.RawPacketBytes = queryPackage.PayloadMemory;
					tsigMac = query.TSigOptions?.Mac;
				}
				catch (Exception e)
				{
					throw new Exception("Error parsing dns query", e);
				}

				DnsMessageBase? response;
				DnsRawPackage? rawResponse;
				try
				{
					(response, rawResponse) = await ProcessMessageAsync(query, connection.Transport.TransportProtocol, connection.RemoteEndPoint!);
				}
				catch (Exception ex)
				{
					OnExceptionThrownAsync(ex);

					response = query.CreateFailureResponse();
					rawResponse = null;
				}

				DnsRawPackage responsePackage;
				byte[]? newTsigMac = null;
				if (rawResponse != null)
				{
					responsePackage = rawResponse;
				}
				else
				{
					var msg = response ?? query.CreateFailureResponse();
					ApplyEdnsKeepAliveOptionIfRequested(connection, query, msg);
					responsePackage = msg.Encode(tsigMac, false, out newTsigMac);
					response = msg;
				}

				if (responsePackage.Length <= connection.Transport.DefaultAllowedResponseSize)
				{
					try
					{
						if (vtConn != null)
							await vtConn.SendValueTaskAsync(responsePackage, token);
						else
							await connection.SendAsync(responsePackage, token);
					}
					finally
					{
						responsePackage.ReturnPooledBuffer();
					}

					// Since support for multiple tsig signed messages is not finished, just close connection after response to first signed query
					if (newTsigMac != null)
						connection.Dispose();
				}
				else
				{
					await SendOversizedCoreAsync(connection, vtConn, query, response, responsePackage, tsigMac, newTsigMac, token);
				}
			}
			catch (Exception ex)
			{
				OnExceptionThrownAsync(ex);
			}
			finally
			{
				if (query != null)
					query.RawPacketBytes = ReadOnlyMemory<byte>.Empty;
				queryPackage.ReturnPooledBuffer();
				refCount?.Decrement();
			}
		}

		private async ValueTask<(DnsMessageBase? Message, DnsRawPackage? RawResponse)> ProcessMessageAsync(DnsMessageBase query, TransportProtocol transportProtocol, IPEndPoint remoteEndpoint)
		{
			if (query.TSigOptions != null)
			{
				switch (query.TSigOptions.ValidationResult)
				{
					case ReturnCode.FormatError:
					{
						var response = query.CreateFailureResponse();
						response.ReturnCode = ReturnCode.FormatError;
						response.TSigOptions = null;

#pragma warning disable 4014
						InvalidSignedMessageReceived.RaiseAsync(this, new InvalidSignedMessageEventArgs(query, transportProtocol, remoteEndpoint));
#pragma warning restore 4014

						return (response, null);
					}

					case ReturnCode.BadKey:
					case ReturnCode.BadSig:
					case ReturnCode.BadTrunc:
					{
						var response = query.CreateFailureResponse();
						response.ReturnCode = ReturnCode.NotAuthoritive;
						response.TSigOptions = new TSigRecord(query.TSigOptions.Name, query.TSigOptions.Algorithm, query.TSigOptions.TimeSigned, query.TSigOptions.Fudge, query.TSigOptions.OriginalID, query.TSigOptions.ValidationResult, null, null);

#pragma warning disable 4014
						InvalidSignedMessageReceived.RaiseAsync(this, new InvalidSignedMessageEventArgs(query, transportProtocol, remoteEndpoint));
#pragma warning restore 4014

						return (response, null);
					}

					case ReturnCode.BadTime:
					{
						var otherData = new byte[6];
						var tmp = 0;
						TSigRecord.EncodeDateTime(otherData, ref tmp, DateTime.Now);

						var response = query.CreateFailureResponse();
						response.ReturnCode = ReturnCode.NotAuthoritive;
						response.TSigOptions = new TSigRecord(query.TSigOptions.Name, query.TSigOptions.Algorithm, query.TSigOptions.TimeSigned, query.TSigOptions.Fudge, query.TSigOptions.OriginalID, query.TSigOptions.ValidationResult, otherData, null);

#pragma warning disable 4014
						InvalidSignedMessageReceived.RaiseAsync(this, new InvalidSignedMessageEventArgs(query, transportProtocol, remoteEndpoint));
#pragma warning restore 4014

						return (response, null);
					}
				}
			}

			QueryReceivedEventArgs eventArgs = new QueryReceivedEventArgs(query, transportProtocol, remoteEndpoint);
			await QueryReceived.RaiseAsync(this, eventArgs);
			if (eventArgs.RawResponsePackage != null)
				return (null, eventArgs.RawResponsePackage);

			return (eventArgs.Response ?? query.CreateFailureResponse(), null);
		}

		private void OnExceptionThrownAsync(Exception e)
		{
			if (e is ObjectDisposedException)
				return;

			Trace.TraceError("Exception in DnsServer: " + e);
			ExceptionThrown.RaiseAsync(this, new ExceptionEventArgs(e));
		}

		/// <summary>
		///   This event is fired on exceptions of the listeners. You can use it for custom logging.
		/// </summary>
		public event AsyncEventHandler<ExceptionEventArgs>? ExceptionThrown;

		/// <summary>
		///   This event is fired whenever a message is received, that is not correct signed
		/// </summary>
		public event AsyncEventHandler<InvalidSignedMessageEventArgs>? InvalidSignedMessageReceived;

		/// <summary>
		///   This event is fired whenever a client connects to the server
		/// </summary>
		public event AsyncEventHandler<ClientConnectedEventArgs>? ClientConnected;

		/// <summary>
		///   This event is fired whenever a query is received by the server
		/// </summary>
		public event AsyncEventHandler<QueryReceivedEventArgs>? QueryReceived;

		void IDisposable.Dispose()
		{
			Stop();
		}
	}
}