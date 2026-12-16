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
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using static ARSoft.Tools.Net.Dns.DnsServer;

namespace ARSoft.Tools.Net.Dns
{
	internal interface IPooledReconnectHint
	{
		bool ShouldReconnectOnFailure { get; }
	}

	public abstract class DnsClientBase : IDisposable
	{
		private readonly struct ReceivedMessage<TMessage>
		{
			public IPEndPoint ResponderAddress { get; }
			public IPEndPoint LocalAddress { get; }
			public TMessage Message { get; }

			public ReceivedMessage(IPEndPoint responderAddress, IPEndPoint localAddress, TMessage message)
			{
				ResponderAddress = responderAddress;
				LocalAddress = localAddress;
				Message = message;
			}
		}

		private readonly List<DnsClientEndpointInfo> _endpointInfos;

		private readonly IClientTransport[] _transports;
		private readonly bool _disposeTransports;

		internal DnsClientBase(IEnumerable<IPAddress> servers, int queryTimeout, IClientTransport[] transports, bool disposeTransports)
		{
			QueryTimeout = queryTimeout;

			_transports = transports;
			_disposeTransports = disposeTransports;

			if (!disposeTransports)
				GC.SuppressFinalize(this);

			_endpointInfos = GetEndpointInfos(servers);
		}

		/// <summary>
		///   Milliseconds after which a query times out.
		/// </summary>
		public int QueryTimeout { get; }

		/// <summary>
		///   Gets or set a value indicating whether the response is validated as described in
		///   <a href="http://tools.ietf.org/id/draft-vixie-dnsext-dns0x20-00.txt">draft-vixie-dnsext-dns0x20-00</a>
		/// </summary>
		public bool IsResponseValidationEnabled { get; set; }

		/// <summary>
		///   Gets or set a value indicating whether the query labels are used for additional validation as described in
		///   <a href="http://tools.ietf.org/id/draft-vixie-dnsext-dns0x20-00.txt">draft-vixie-dnsext-dns0x20-00</a>
		/// </summary>
		// ReSharper disable once InconsistentNaming
		public bool Is0x20ValidationEnabled { get; set; }

		protected TMessage? SendMessage<TMessage>(TMessage query)
			where TMessage : DnsMessageBase, new()
		{
			var vt = SendMessageValueTaskAsync<TMessage>(query, CancellationToken.None);
			return vt.IsCompletedSuccessfully ? vt.Result : vt.AsTask().GetAwaiter().GetResult();
		}

		protected List<TMessage> SendMessageParallel<TMessage>(TMessage message)
			where TMessage : DnsMessageBase, new()
		{
			return SendMessageParallelAsync(message, default).GetAwaiter().GetResult();
		}

		private bool ValidateResponse<TMessage>(TMessage message, TMessage response)
			where TMessage : DnsMessageBase
		{
			return ValidateResponse(message, response, IsResponseValidationEnabled);
		}

		private static bool ValidateResponse<TMessage>(TMessage message, TMessage response, bool isResponseValidationEnabled)
			where TMessage : DnsMessageBase
		{
			if (isResponseValidationEnabled)
			{
				return message.ValidateResponse(response);
			}

			return true;
		}

		private DnsRawPackage PrepareMessage<TMessage>(TMessage message, out SelectTsigKey? tsigKeySelector, out byte[]? tsigOriginalMac)
			where TMessage : DnsMessageBase, new()
		{
			return PrepareMessage(message, Is0x20ValidationEnabled, out tsigKeySelector, out tsigOriginalMac);
		}

		private static DnsRawPackage PrepareMessage<TMessage>(TMessage message, bool is0x20ValidationEnabled, out SelectTsigKey? tsigKeySelector, out byte[]? tsigOriginalMac)
			where TMessage : DnsMessageBase, new()
		{
			if (message.TransactionID == 0)
			{
				message.TransactionID = DnsMessageBase.NextTransactionId();
			}

			if (is0x20ValidationEnabled)
			{
				message.Add0x20Bits();
			}

			var package = message.Encode(null, false, out tsigOriginalMac);

			DnsQuestion? idQuestion = message switch
			{
				DnsRecordMessageBase rec when rec.Questions.Count > 0 => rec.Questions[0],
				DynamicUpdate.DnsUpdateMessage upd => new DnsQuestion(upd.ZoneName, RecordType.Soa, RecordClass.INet),
				_ => null
			};
			package.SetMessageIdentification(new DnsMessageIdentification(message.TransactionID, idQuestion));

			if (message.TSigOptions != null)
			{
				tsigKeySelector = (_, _, _) => message.TSigOptions!.KeyData;
			}
			else
			{
				tsigKeySelector = null;
			}

			return package;
		}

		protected Task<TMessage?> SendMessageAsync<TMessage>(TMessage query, CancellationToken token)
			where TMessage : DnsMessageBase, new()
		{
			return SendMessageValueTaskAsync<TMessage>(query, token).AsTask();
		}

		protected ValueTask<TMessage?> SendMessageValueTaskAsync<TMessage>(TMessage query, CancellationToken token)
			where TMessage : DnsMessageBase, new()
		{
			return SendMessageValueTaskAsync(query, _endpointInfos, null, QueryTimeout, IsResponseValidationEnabled, Is0x20ValidationEnabled, null, token);
		}

		internal ValueTask<TMessage?> SendMessageToServersValueTaskAsync<TMessage>(
			TMessage query,
			IReadOnlyList<IPAddress> orderedServers,
			int queryTimeout,
			bool validateResponse,
			bool enable0x20,
			Action<IPAddress, double, bool>? serverMetricCallback,
			CancellationToken token)
			where TMessage : DnsMessageBase, new()
		{
			return SendMessageValueTaskAsync(query, null, orderedServers, queryTimeout, validateResponse, enable0x20, serverMetricCallback, token);
		}

		private async ValueTask<TMessage?> SendMessageValueTaskAsync<TMessage>(
			TMessage query,
			IReadOnlyList<DnsClientEndpointInfo>? endpoints,
			IReadOnlyList<IPAddress>? orderedServers,
			int queryTimeout,
			bool validateResponse,
			bool enable0x20,
			Action<IPAddress, double, bool>? serverMetricCallback,
			CancellationToken token)
			where TMessage : DnsMessageBase, new()
		{
			var package = PrepareMessage(query, enable0x20, out var tsigKeySelector, out var tsigOriginalMac);

			try
			{
				TMessage? response = null;
				HashSet<(IClientTransport Transport, DnsClientEndpointInfo Endpoint)>? skipReconnectPairs = null;
				DnsClientEndpointInfo[]? cachedOrderedEndpoints = null;
				bool isReliableRequested = query.IsReliableSendingRequested;
				int endpointCount = endpoints != null ? endpoints.Count : orderedServers!.Count;

				for (int pass = 0; pass < 2; pass++)
				{
					bool isPooledPass = pass == 0;

					for (int ti = 0; ti < _transports.Length; ti++)
					{
						var transport = _transports[ti];
						if (isPooledPass && !transport.SupportsPooledConnections)
							continue;

						if (package.Length > transport.MaximumAllowedQuerySize)
							continue;

						if (isReliableRequested && !transport.SupportsReliableTransfer)
							continue;

						for (int ei = 0; ei < endpointCount; ei++)
						{
							if (token.IsCancellationRequested)
								return response;

							DnsClientEndpointInfo? endpointInfo;
							if (endpoints != null)
							{
								endpointInfo = endpoints[ei];
							}
							else
							{
								cachedOrderedEndpoints ??= new DnsClientEndpointInfo[endpointCount];
								endpointInfo = cachedOrderedEndpoints[ei];
								if (endpointInfo == null)
								{
									var serverAddr = orderedServers![ei];
									if (serverAddr.AddressFamily == AddressFamily.InterNetworkV6 && !CanUseIPv6Endpoint(serverAddr))
										continue;

									endpointInfo = new DnsClientEndpointInfo(false, serverAddr, serverAddr.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any);
									cachedOrderedEndpoints[ei] = endpointInfo;
								}
							}

							if (!isPooledPass && skipReconnectPairs != null && skipReconnectPairs.Contains((transport, endpointInfo)))
								continue;

							IClientConnection? connection = null;
							long metricStartTimestamp = (!isPooledPass && serverMetricCallback != null) ? Stopwatch.GetTimestamp() : 0;

							try
							{
								if (transport is IValueTaskClientTransport vtTransport)
								{
									connection = isPooledPass
										? await vtTransport.GetPooledConnectionValueTaskAsync(endpointInfo, token)
										: await vtTransport.ConnectValueTaskAsync(endpointInfo, queryTimeout, token);
								}
								else
								{
									connection = isPooledPass
										? await transport.GetPooledConnectionAsync(endpointInfo, token)
										: await transport.ConnectAsync(endpointInfo, queryTimeout, token);
								}

								if (connection == null)
								{
									if (!isPooledPass && serverMetricCallback != null && !token.IsCancellationRequested)
										serverMetricCallback(endpointInfo.DestinationAddress, Stopwatch.GetElapsedTime(metricStartTimestamp).TotalMilliseconds, false);
									continue;
								}

								if (isPooledPass && serverMetricCallback != null)
									metricStartTimestamp = Stopwatch.GetTimestamp();

								var maybeReceived = await SendMessageCoreAsync<TMessage>(package, connection, tsigKeySelector, tsigOriginalMac, token);

								if (maybeReceived is { } receivedMessage && ValidateResponse(query, receivedMessage.Message, validateResponse))
								{
									connection.RestartIdleTimeout(receivedMessage.Message.GetEDnsKeepAliveTimeout());

									if (receivedMessage.Message.ReturnCode == ReturnCode.ServerFailure)
									{
										if (serverMetricCallback != null)
											serverMetricCallback(endpointInfo.DestinationAddress, Stopwatch.GetElapsedTime(metricStartTimestamp).TotalMilliseconds, false);

										response = receivedMessage.Message;
										if (isPooledPass)
										{
											skipReconnectPairs ??= new HashSet<(IClientTransport, DnsClientEndpointInfo)>();
											skipReconnectPairs.Add((transport, endpointInfo));
										}
										continue;
									}

									if (serverMetricCallback != null)
										serverMetricCallback(endpointInfo.DestinationAddress, Stopwatch.GetElapsedTime(metricStartTimestamp).TotalMilliseconds, true);

									if (!receivedMessage.Message.IsReliableResendingRequested)
										return receivedMessage.Message;

									var resendTransport = FindReliableResendTransport(package.Length, connection.Transport);

									if (resendTransport != null)
									{
										var resendEndpoint = new DnsClientEndpointInfo(false, receivedMessage.ResponderAddress.Address, receivedMessage.LocalAddress.Address);
										var resendResponse = await TryResendReliableAsync(query, package, resendTransport, resendEndpoint, tsigKeySelector, tsigOriginalMac, queryTimeout, validateResponse, token);
										if (resendResponse != null)
											return resendResponse;

										response = receivedMessage.Message;
									}
								}
								else
								{
									if (!isPooledPass && serverMetricCallback != null && !token.IsCancellationRequested)
										serverMetricCallback(endpointInfo.DestinationAddress, Stopwatch.GetElapsedTime(metricStartTimestamp).TotalMilliseconds, false);

									connection.MarkFaulty();
									if (isPooledPass && connection is IPooledReconnectHint { ShouldReconnectOnFailure: false })
									{
										skipReconnectPairs ??= new HashSet<(IClientTransport, DnsClientEndpointInfo)>();
										skipReconnectPairs.Add((transport, endpointInfo));
									}
								}
							}
							catch (Exception e)
							{
								Trace.TraceError("Error on dns query: " + e);
								if (!isPooledPass && serverMetricCallback != null && !token.IsCancellationRequested)
									serverMetricCallback(endpointInfo.DestinationAddress, Stopwatch.GetElapsedTime(metricStartTimestamp).TotalMilliseconds, false);

								connection?.MarkFaulty();
								if (isPooledPass && connection is IPooledReconnectHint { ShouldReconnectOnFailure: false })
								{
									skipReconnectPairs ??= new HashSet<(IClientTransport, DnsClientEndpointInfo)>();
									skipReconnectPairs.Add((transport, endpointInfo));
								}
							}
							finally
							{
								connection?.Dispose();
							}

							if (token.IsCancellationRequested)
								return response;
						}
					}
				}

				return response;
			}
			finally
			{
				package.ReturnPooledBuffer();
			}
		}

		private async ValueTask<TMessage?> TryResendReliableAsync<TMessage>(
			TMessage query,
			DnsRawPackage package,
			IClientTransport resendTransport,
			DnsClientEndpointInfo resendEndpoint,
			SelectTsigKey? tsigKeySelector,
			byte[]? tsigOriginalMac,
			int queryTimeout,
			bool validateResponse,
			CancellationToken token)
			where TMessage : DnsMessageBase, new()
		{
			var vtResend = resendTransport as IValueTaskClientTransport;

			if (resendTransport.SupportsPooledConnections)
			{
				IClientConnection? pooledConnection = null;
				try
				{
					pooledConnection = vtResend != null
						? await vtResend.GetPooledConnectionValueTaskAsync(resendEndpoint, token)
						: await resendTransport.GetPooledConnectionAsync(resendEndpoint, token);

					if (pooledConnection != null)
					{
						var maybePooledResend = await SendMessageCoreAsync<TMessage>(package, pooledConnection, tsigKeySelector, tsigOriginalMac, token);
						if (maybePooledResend is { } pooledResend
						    && ValidateResponse(query, pooledResend.Message, validateResponse)
						    && pooledResend.Message.ReturnCode != ReturnCode.ServerFailure)
						{
							pooledConnection.RestartIdleTimeout(pooledResend.Message.GetEDnsKeepAliveTimeout());
							return pooledResend.Message;
						}

						pooledConnection.MarkFaulty();
						if (pooledConnection is IPooledReconnectHint { ShouldReconnectOnFailure: false })
							return null;
					}
				}
				catch (Exception e)
				{
					Trace.TraceError("Error on pooled reliable resend: " + e);
					pooledConnection?.MarkFaulty();
					if (pooledConnection is IPooledReconnectHint { ShouldReconnectOnFailure: false } || token.IsCancellationRequested)
						return null;
				}
				finally
				{
					pooledConnection?.Dispose();
				}
			}

			using var resendConnection = vtResend != null
				? await vtResend.ConnectValueTaskAsync(resendEndpoint, queryTimeout, token)
				: await resendTransport.ConnectAsync(resendEndpoint, queryTimeout, token);

			if (resendConnection == null)
				return null;

			var maybeResend = await SendMessageCoreAsync<TMessage>(package, resendConnection, tsigKeySelector, tsigOriginalMac, token);
			if (maybeResend is { } resendResponse
			    && ValidateResponse(query, resendResponse.Message, validateResponse)
			    && resendResponse.Message.ReturnCode != ReturnCode.ServerFailure)
			{
				resendConnection.RestartIdleTimeout(resendResponse.Message.GetEDnsKeepAliveTimeout());
				return resendResponse.Message;
			}

			resendConnection.MarkFaulty();
			return null;
		}

		private IClientTransport? FindReliableResendTransport(int packageLength, IClientTransport currentTransport)
		{
			for (int i = 0; i < _transports.Length; i++)
			{
				var t = _transports[i];
				if (t.SupportsReliableTransfer && t.MaximumAllowedQuerySize >= packageLength && t != currentTransport)
					return t;
			}

			return null;
		}

		private async ValueTask<ReceivedMessage<TMessage>?> SendMessageCoreAsync<TMessage>(DnsRawPackage package, IClientConnection connection, SelectTsigKey? tsigKeySelector, byte[]? tsigOriginalMac, CancellationToken token)
			where TMessage : DnsMessageBase, new()
		{
			var vtConnection = connection as IValueTaskClientConnection;

			bool sent = vtConnection != null
				? await vtConnection.SendValueTaskAsync(package, token)
				: await connection.SendAsync(package, token);
			if (!sent)
				return null;

			var resultData = vtConnection != null
				? await vtConnection.ReceiveValueTaskAsync(package.MessageIdentification, token)
				: await connection.ReceiveAsync(package.MessageIdentification, token);

			if (resultData == null)
				return null;

			TMessage response;
			IPEndPoint remoteEndpoint;
			IPEndPoint localEndpoint;
			try
			{
				remoteEndpoint = resultData.RemoteEndpoint;
				localEndpoint = resultData.LocalEndpoint;
				if (tsigOriginalMac == null && resultData.PreParsedMessage is TMessage preParsed && preParsed.TSigOptions == null)
				{
					response = preParsed;
				}
				else
				{
					response = DnsMessageBase.Parse<TMessage>(resultData.ToArraySegment(false), tsigKeySelector, tsigOriginalMac);
				}
			}
			finally
			{
				resultData.ReturnPooledBuffer();
			}

			var isNextMessageWaiting = response.IsNextMessageWaiting(false);

			while (isNextMessageWaiting)
			{
				resultData = vtConnection != null
					? await vtConnection.ReceiveValueTaskAsync(package.MessageIdentification, token)
					: await connection.ReceiveAsync(package.MessageIdentification, token);

				if (resultData == null)
					return null;

				TMessage nextResult;
				try
				{
					remoteEndpoint = resultData.RemoteEndpoint;
					localEndpoint = resultData.LocalEndpoint;
					if (tsigOriginalMac == null && resultData.PreParsedMessage is TMessage preParsed && preParsed.TSigOptions == null)
					{
						nextResult = preParsed;
					}
					else
					{
						nextResult = DnsMessageBase.Parse<TMessage>(resultData.ToArraySegment(false), tsigKeySelector, tsigOriginalMac);
					}
				}
				finally
				{
					resultData.ReturnPooledBuffer();
				}

				if (nextResult.ReturnCode == ReturnCode.ServerFailure)
					return null;

				response.AddSubsequentResponse(nextResult);
				isNextMessageWaiting = nextResult.IsNextMessageWaiting(true);
			}

			return new ReceivedMessage<TMessage>(remoteEndpoint, localEndpoint, response);
		}

		protected async Task<List<TMessage>> SendMessageParallelAsync<TMessage>(TMessage message, CancellationToken token)
			where TMessage : DnsMessageBase, new()
		{
			var package = PrepareMessage(message, out var tsigKeySelector, out var tsigOriginalMac);

			try
			{
				var multicastTransport = _transports.FirstOrDefault(t => t.SupportsMulticastTransfer);

				if (multicastTransport == null)
					return new List<TMessage>();

				if (package.Length > multicastTransport.MaximumAllowedQuerySize)
					throw new ArgumentException("Message exceeds maximum size");

				if (message.IsReliableSendingRequested)
					throw new NotSupportedException("Sending reliable messages is not supported in multicast mode");

				var results = new BlockingCollection<TMessage>();
				using var cancellationTokenSource = new CancellationTokenSource();

				cancellationTokenSource.CancelAfter(QueryTimeout);

				var tasks = _endpointInfos.Select(x => SendMessageParallelAsync(multicastTransport, x, message, package, tsigKeySelector, tsigOriginalMac, results, CancellationTokenSource.CreateLinkedTokenSource(token, cancellationTokenSource.Token).Token)).ToArray();

				await Task.WhenAll(tasks);

				return results.ToList();
			}
			finally
			{
				package.ReturnPooledBuffer();
			}
		}

		private async Task SendMessageParallelAsync<TMessage>(IClientTransport transport, DnsClientEndpointInfo endpointInfo, TMessage query, DnsRawPackage package, SelectTsigKey? tsigKeySelector, byte[]? tsigOriginalMac, BlockingCollection<TMessage> results, CancellationToken token)
			where TMessage : DnsMessageBase, new()
		{
			using (var connection = await transport.ConnectAsync(endpointInfo, QueryTimeout, token))
			{
				if (connection == null)
					return;

				if (!await connection.SendAsync(package, token))
					return;

				while (true)
				{
					if (token.IsCancellationRequested)
						break;

					var response = await connection.ReceiveAsync(package.MessageIdentification, token);

					if (response == null)
						continue;

					TMessage result;
					IPEndPoint remoteEndpoint = response.RemoteEndpoint;
					IPEndPoint localEndpoint = response.LocalEndpoint;

					try
					{
						result = DnsMessageBase.Parse<TMessage>(response.ToArraySegment(false), tsigKeySelector, tsigOriginalMac);
					}
					catch (Exception e)
					{
						Trace.TraceError("Error on dns query: " + e);
						continue;
					}
					finally
					{
						response.ReturnPooledBuffer();
					}

					if (!ValidateResponse(query, result))
						continue;

					if (result.ReturnCode == ReturnCode.ServerFailure)
						continue;

					var resendTransport = FindReliableResendTransport(package.Length, connection.Transport);
					if (result.IsReliableResendingRequested && resendTransport != null)
					{
						ResendParallelMessageAsync(resendTransport, new DnsClientEndpointInfo(false, remoteEndpoint.Address, localEndpoint.Address), query, package, tsigKeySelector, tsigOriginalMac, results, token).Start();
					}
					else
					{
						results.Add(result, token);
					}
				}
			}
		}

		private async Task ResendParallelMessageAsync<TMessage>(IClientTransport transport, DnsClientEndpointInfo endpointInfo, TMessage query, DnsRawPackage package, SelectTsigKey? tsigKeySelector, byte[]? tsigOriginalMac, BlockingCollection<TMessage> results, CancellationToken token)
			where TMessage : DnsMessageBase, new()
		{
			if (endpointInfo.IsMulticast && !transport.SupportsMulticastTransfer)
				return;

			IClientConnection? connection = null;

			try
			{
				connection = await transport.ConnectAsync(endpointInfo, QueryTimeout, token);

				var maybeResponse = await SendMessageCoreAsync<TMessage>(package, connection!, tsigKeySelector, tsigOriginalMac, token);

				if ((maybeResponse is { } response)
				    && ValidateResponse(query, response.Message))
				{
					results.Add(response.Message, token);
				}
				else
				{
					connection?.MarkFaulty();
				}
			}
			catch (Exception e)
			{
				Trace.TraceError("Error on dns query: " + e);
				connection?.MarkFaulty();
			}
			finally
			{
				connection?.Dispose();
			}
		}

		private List<DnsClientEndpointInfo> GetEndpointInfos(IEnumerable<IPAddress> servers)
		{
			bool hasMulticast = false;
			int capacity = 0;

			if (servers is IReadOnlyList<IPAddress> roList)
			{
				capacity = roList.Count;
				for (int i = 0; i < capacity; i++)
				{
					if (roList[i].IsMulticast())
					{
						hasMulticast = true;
						break;
					}
				}
			}
			else
			{
				foreach (var s in servers)
				{
					capacity++;
					if (s.IsMulticast())
						hasMulticast = true;
				}
			}

			if (!hasMulticast)
			{
				var endpointInfos = new List<DnsClientEndpointInfo>(capacity);
				int v6InsertIndex = 0;

				if (servers is IReadOnlyList<IPAddress> ro)
				{
					for (int i = 0; i < ro.Count; i++)
					{
						var s = ro[i];
						if (s.AddressFamily == AddressFamily.InterNetworkV6)
						{
							if (CanUseIPv6Endpoint(s))
								endpointInfos.Insert(v6InsertIndex++, new DnsClientEndpointInfo(false, s, IPAddress.IPv6Any));
						}
						else
						{
							endpointInfos.Add(new DnsClientEndpointInfo(false, s, IPAddress.Any));
						}
					}
				}
				else
				{
					foreach (var s in servers)
					{
						if (s.AddressFamily == AddressFamily.InterNetworkV6)
						{
							if (CanUseIPv6Endpoint(s))
								endpointInfos.Insert(v6InsertIndex++, new DnsClientEndpointInfo(false, s, IPAddress.IPv6Any));
						}
						else
						{
							endpointInfos.Add(new DnsClientEndpointInfo(false, s, IPAddress.Any));
						}
					}
				}

				return endpointInfos;
			}

			var sortedServers = servers.OrderBy(s => s.AddressFamily == AddressFamily.InterNetworkV6 ? 0 : 1).ToList();
			var localIPs = NetworkInterface.GetAllNetworkInterfaces()
				.Where(n => n.SupportsMulticast && (n.OperationalStatus == OperationalStatus.Up) && (n.NetworkInterfaceType != NetworkInterfaceType.Loopback))
				.SelectMany(n => n.GetIPProperties().UnicastAddresses.Select(a => a.Address))
				.Where(a => !IPAddress.IsLoopback(a) && ((a.AddressFamily == AddressFamily.InterNetwork) || a.IsIPv6LinkLocal))
				.ToList();

			return sortedServers
				.SelectMany(
					s =>
					{
						if (s.IsMulticast())
						{
							return localIPs
								.Where(l => l.AddressFamily == s.AddressFamily)
								.Select(l => new DnsClientEndpointInfo(true, s, l));
						}
						else
						{
							return new[]
							{
								new DnsClientEndpointInfo(false, s, s.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any)
							};
						}
					}).ToList();
		}

		private static readonly bool _isIPv6Enabled;
		private static readonly bool _isIPv6LoopbackEnabled;

		static DnsClientBase()
		{
			DetectIPv6Capabilities(out _isIPv6Enabled, out _isIPv6LoopbackEnabled);
		}

		private static bool IsIPv6Enabled => _isIPv6Enabled;

		internal static bool HasGlobalIPv6 => _isIPv6Enabled;

		internal static bool CanUseIPv6Endpoint(IPAddress address)
			=> _isIPv6Enabled || (IPAddress.IsLoopback(address) && _isIPv6LoopbackEnabled);

		internal static bool IsUsableGlobalIPv6Address(IPAddress a)
		{
			if (IPAddress.IsLoopback(a) || a.AddressFamily != AddressFamily.InterNetworkV6 || a.IsIPv6Teredo)
				return false;

			Span<byte> addrBytes = stackalloc byte[16];
			return a.TryWriteBytes(addrBytes, out int written)
			       && written == 16
			       && (addrBytes[0] & 0xE0) == 0x20;
		}

		private static void DetectIPv6Capabilities(out bool hasGlobalIPv6, out bool hasLoopbackIPv6)
		{
			hasGlobalIPv6 = false;
			hasLoopbackIPv6 = false;

			if (!Socket.OSSupportsIPv6)
				return;

			foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
			{
				if (nic.OperationalStatus == OperationalStatus.Down)
					continue;

				if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
				{
					if (!hasLoopbackIPv6)
					{
						foreach (var ua in nic.GetIPProperties().UnicastAddresses)
						{
							if (ua.Address.Equals(IPAddress.IPv6Loopback))
							{
								hasLoopbackIPv6 = true;
								break;
							}
						}
					}

					continue;
				}

				if (hasGlobalIPv6 || nic.OperationalStatus != OperationalStatus.Up)
					continue;

				foreach (var ua in nic.GetIPProperties().UnicastAddresses)
				{
					if (IsUsableGlobalIPv6Address(ua.Address))
					{
						hasGlobalIPv6 = true;
						break;
					}
				}
			}
		}

		void IDisposable.Dispose()
		{
			Dispose(true);
			GC.SuppressFinalize(this);
		}

		protected virtual void Dispose(bool isDisposing)
		{
			if (_disposeTransports)
			{
				foreach (var transport in _transports)
				{
					transport.Dispose();
				}
			}
		}

		~DnsClientBase()
		{
			Dispose(false);
		}
	}
}