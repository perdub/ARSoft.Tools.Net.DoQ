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

using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace ARSoft.Tools.Net.Dns;

/// <summary>
///   A abstract base transport used by a server using tcp communication
/// </summary>
/// <typeparam name="TTransport">The type of the implemented transport</typeparam>
public abstract class TcpServerTransportBase<TTransport> : IServerTransport, IValueTaskServerTransport, IKeepAliveServerTransport
	where TTransport : TcpServerTransportBase<TTransport>
{
	/// <summary>
	///   The read and write timeout of the transport in milliseconds
	/// </summary>
	public int Timeout { get; }

	/// <summary>
	///   The keep alive timeout in milliseconds for waiting for subsequent queries on the same connection
	/// </summary>
	public int KeepAlive { get; }

	/// <summary>
	///   Gets or sets whether the server automatically includes an <c>edns-tcp-keepalive</c> option (RFC 7828)
	///   in responses to queries that requested it, using <see cref="KeepAlive" />.
	/// </summary>
	public bool SendEdnsKeepAliveOption { get; set; } = true;

	private readonly TcpListener _tcpListener;

	/// <summary>
	///   The default allowed response size if no EDNS option is set.
	/// </summary>
	public ushort DefaultAllowedResponseSize => ushort.MaxValue;

	/// <summary>
	///   A value indicating, if the transport supports sending multiple response to a single query.
	/// </summary>
	public bool SupportsMultipleResponses => true;

	/// <summary>
	///   A value indicating, if truncated responses are allowed using this transport.
	/// </summary>
	public bool AllowTruncatedResponses => false;

	/// <summary>
	///   The transport protocol this transport is using
	/// </summary>
	public abstract TransportProtocol TransportProtocol { get; }

	protected TcpServerTransportBase(IPEndPoint bindEndPoint, int timeout = 5000, int keepAlive = 120000)
	{
		Timeout = timeout;
		KeepAlive = keepAlive;
		_tcpListener = new TcpListener(bindEndPoint);
		if (bindEndPoint.Address.Equals(IPAddress.IPv6Any))
			_tcpListener.Server.DualMode = true;
	}

	/// <summary>
	///   Binds the transport to the network stack
	/// </summary>
	public void Bind()
	{
		_tcpListener.Start();
	}

	/// <summary>
	///   Closes the transport
	/// </summary>
	public void Close()
	{
		_tcpListener.Stop();
	}

	protected abstract TcpServerConnectionBase CreateConnection(TcpClient client, CancellationToken token);

	int IValueTaskServerTransport.PreferredConcurrency => Math.Clamp(Environment.ProcessorCount, 2, 8);

	/// <summary>
	///   Waits for a new connection and return the connection
	/// </summary>
	/// <param name="token"> The token to monitor cancellation requests </param>
	/// <returns>A new connection to a client or null, if no connection could not be established</returns>
	public Task<IServerConnection?> AcceptConnectionAsync(CancellationToken token = default)
		=> AcceptConnectionValueTaskAsync(token).AsTask();

	public async ValueTask<IServerConnection?> AcceptConnectionValueTaskAsync(CancellationToken token = default)
	{
		try
		{
			var client = await _tcpListener.AcceptTcpClientAsync(token).ConfigureAwait(false);
			client.NoDelay = true;
			client.SendTimeout = Timeout;
			client.ReceiveTimeout = Timeout;

			return CreateConnection(client, token);
		}
		catch
		{
			return null;
		}
	}

	public void Dispose()
	{
		try
		{
			_tcpListener.Stop();
		}
		catch
		{
			// ignored
		}
	}

	/// <summary>
	///   The connection which is used to the server using TCP communication
	/// </summary>
	protected abstract class TcpServerConnectionBase : IServerConnection, IValueTaskServerConnection
	{
		protected readonly TTransport TransportInternal;
		private readonly byte[] _lengthBuffer = new byte[DnsRawPackage.LENGTH_HEADER_LENGTH];
		private readonly SemaphoreSlim _sendLock = new(1, 1);
		private readonly IPEndPoint _remoteEndPoint;
		private readonly IPEndPoint _localEndPoint;
		private CancellationTokenSource? _readCts;
		private Stream? _stream;

		protected TcpClient Client { get; }

		/// <summary>
		///   The corresponding transport
		/// </summary>
		public IServerTransport Transport => TransportInternal;

		/// <summary>
		///   The remote endpoint of the connection
		/// </summary>
		public IPEndPoint RemoteEndPoint => _remoteEndPoint;

		/// <summary>
		///   The local endpoint of the connection
		/// </summary>
		public IPEndPoint LocalEndPoint => _localEndPoint;

		protected TcpServerConnectionBase(TTransport transport, TcpClient client)
		{
			TransportInternal = transport;
			Client = client;
			_remoteEndPoint = (IPEndPoint) client.Client.RemoteEndPoint!;
			_localEndPoint = (IPEndPoint) client.Client.LocalEndPoint!;
		}

		protected abstract Task<Stream?> GetStreamFromClientAsync(CancellationToken token);

		/// <summary>
		///   Initializes the connection before it can be used for sending/receiving data
		/// </summary>
		public Task<bool> InitializeAsync(CancellationToken token)
			=> InitializeValueTaskAsync(token).AsTask();

		public virtual async ValueTask<bool> InitializeValueTaskAsync(CancellationToken token = default)
		{
			_stream = await GetStreamFromClientAsync(token);
			return _stream != null;
		}

		/// <summary>
		///   Receives a new package of the client
		/// </summary>
		/// <param name="token"> The token to monitor cancellation requests </param>
		/// <returns>A raw package sent by the client</returns>
		public virtual Task<DnsReceivedRawPackage?> ReceiveAsync(CancellationToken token = default)
			=> ReceiveValueTaskAsync(token).AsTask();

		public virtual async ValueTask<DnsReceivedRawPackage?> ReceiveValueTaskAsync(CancellationToken token = default)
		{
			byte[]? requestBuffer = null;
			try
			{
				if (!await TryReadAsync(_lengthBuffer.AsMemory(), TransportInternal.KeepAlive, token)) // client disconnected while reading or timeout
					return null;

				int requestLength = BinaryPrimitives.ReadUInt16BigEndian(_lengthBuffer);

				requestBuffer = ArrayPool<byte>.Shared.Rent(requestLength + DnsRawPackage.LENGTH_HEADER_LENGTH);
				BinaryPrimitives.WriteUInt16BigEndian(requestBuffer.AsSpan(0, DnsRawPackage.LENGTH_HEADER_LENGTH), (ushort) requestLength);

				if (!await TryReadAsync(requestBuffer.AsMemory(DnsRawPackage.LENGTH_HEADER_LENGTH, requestLength), TransportInternal.Timeout, token)) // client disconnected while reading or timeout
				{
					ArrayPool<byte>.Shared.Return(requestBuffer);
					return null;
				}

				return new DnsReceivedRawPackage(requestBuffer, requestLength, RemoteEndPoint, LocalEndPoint, isPooled: true);
			}
			catch
			{
				if (requestBuffer != null)
					ArrayPool<byte>.Shared.Return(requestBuffer);
				return null;
			}
		}

		private async ValueTask<bool> TryReadAsync(Memory<byte> buffer, int timeout, CancellationToken token)
		{
			if (_stream == null)
				return false;

			var cts = _readCts;
			if (cts == null || !cts.TryReset())
			{
				cts?.Dispose();
				cts = new CancellationTokenSource();
				_readCts = cts;
			}

			cts.CancelAfter(timeout);
			CancellationTokenRegistration reg = token.CanBeCanceled
				? token.UnsafeRegister(static state => ((CancellationTokenSource) state!).Cancel(), cts)
				: default;

			try
			{
				var readBytes = 0;
				while (readBytes < buffer.Length)
				{
					if (token.IsCancellationRequested)
						return false;

					var newReadBytes = await _stream.ReadAsync(buffer.Slice(readBytes), cts.Token);

					if (newReadBytes == 0) // timeout or EOF
						return false;

					readBytes += newReadBytes;
				}

				return true;
			}
			catch
			{
				return false;
			}
			finally
			{
				cts.CancelAfter(System.Threading.Timeout.Infinite);
				reg.Dispose();
			}
		}

		/// <summary>
		///   Sends a raw package to the client
		/// </summary>
		/// <param name="package">The package, which should be sent to the client</param>
		/// <param name="token"> The token to monitor cancellation requests </param>
		/// <returns>true, of the package could be sent to the client; otherwise, false</returns>
		public virtual Task<bool> SendAsync(DnsRawPackage package, CancellationToken token = default)
			=> SendValueTaskAsync(package, token).AsTask();

		public virtual ValueTask<bool> SendValueTaskAsync(DnsRawPackage package, CancellationToken token = default)
		{
			if (_stream == null)
				return new ValueTask<bool>(false);

			if (_sendLock.Wait(0))
			{
				ValueTask writeTask;
				try
				{
					writeTask = _stream.WriteAsync(package.FramedMemory, token);
				}
				catch
				{
					_sendLock.Release();
					return new ValueTask<bool>(false);
				}

				if (writeTask.IsCompletedSuccessfully)
				{
					_sendLock.Release();
					return new ValueTask<bool>(true);
				}

				return AwaitWriteReleaseLockAsync(writeTask);
			}

			return SendSlowAsync(package, token);
		}

		private async ValueTask<bool> AwaitWriteReleaseLockAsync(ValueTask writeTask)
		{
			try
			{
				await writeTask;
				return true;
			}
			catch
			{
				return false;
			}
			finally
			{
				_sendLock.Release();
			}
		}

		private async ValueTask<bool> SendSlowAsync(DnsRawPackage package, CancellationToken token)
		{
			await _sendLock.WaitAsync(token);
			try
			{
				await _stream!.WriteAsync(package.FramedMemory, token);
				return true;
			}
			catch
			{
				return false;
			}
			finally
			{
				_sendLock.Release();
			}
		}

		/// <summary>
		///   A value indicating if data could be read from the client
		/// </summary>
		public bool CanRead => Client.Connected;

		protected virtual void OnBeforeDisposeStream(Stream stream)
		{
		}

		public void Dispose()
		{
			_readCts?.TryDispose();
			if (_stream != null)
			{
				try
				{
					OnBeforeDisposeStream(_stream);
				}
				catch
				{
					// ignored
				}
				_stream.TryDispose();
			}
			Client.TryDispose();
		}
	}
}