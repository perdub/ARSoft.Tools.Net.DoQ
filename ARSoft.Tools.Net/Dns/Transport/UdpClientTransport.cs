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
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace ARSoft.Tools.Net.Dns
{
	/// <summary>
	///   A transport used by a client using udp communication
	/// </summary>
	public class UdpClientTransport : IClientTransport, IValueTaskClientTransport
	{
		/// <summary>
		///   The default port of UDP DNS communication
		/// </summary>
		public const int DEFAULT_PORT = 53;

		private const int MaxPooledPerEndpoint = 64;
		private readonly int _port;
		private readonly ConcurrentDictionary<(IPAddress Destination, IPAddress Local), EndpointPool> _pool = new();
		private int _disposed;

		private sealed class EndpointPool
		{
			public readonly ConcurrentQueue<UdpClientConnection> Queue = new();
			public int Count;
		}

		/// <summary>
		///   The maximum allowed size of queries in bytes
		/// </summary>
		public ushort MaximumAllowedQuerySize => 512;

		/// <summary>
		///   Returns a value indicating if the transport is reliable
		/// </summary>
		public bool SupportsReliableTransfer => false;

		/// <summary>
		///   Returns a value indicating if the transport supports multicast communication
		/// </summary>
		public bool SupportsMulticastTransfer => false;

		/// <summary>
		///   Returns a value indicating if the transport supports pooled connections
		/// </summary>
		public bool SupportsPooledConnections => true;

		/// <summary>
		///   Creates a new instance of the UdpClientTransport
		/// </summary>
		/// <param name="port">The port to be used</param>
		public UdpClientTransport(int port = DEFAULT_PORT)
		{
			_port = port;
		}

		private const int MaxUdpReceiveBufferSize = 4096;
		private const int MaxUdpReceivePayloadSize = MaxUdpReceiveBufferSize - DnsRawPackage.LENGTH_HEADER_LENGTH;

		/// <summary>
		///   Creates a new connection to a server
		/// </summary>
		/// <param name="endpointInfo">The endpoint to connect to</param>
		/// <param name="queryTimeout">The query timeout in milliseconds</param>
		/// <param name="token"> The token to monitor cancellation requests </param>
		/// <returns>A connection to the specified server or null, if the connection could not be established</returns>
		public Task<IClientConnection?> ConnectAsync(DnsClientEndpointInfo endpointInfo, int queryTimeout, CancellationToken token = new())
			=> ConnectInternalAsync(endpointInfo, queryTimeout, token).AsTask();

		ValueTask<IClientConnection?> IValueTaskClientTransport.ConnectValueTaskAsync(DnsClientEndpointInfo endpointInfo, int queryTimeout, CancellationToken token)
			=> ConnectInternalAsync(endpointInfo, queryTimeout, token);

		private ValueTask<IClientConnection?> ConnectInternalAsync(DnsClientEndpointInfo endpointInfo, int queryTimeout, CancellationToken token)
		{
			if (token.IsCancellationRequested || Volatile.Read(ref _disposed) != 0)
				return new ValueTask<IClientConnection?>(result: null);

			Socket socket = new Socket(endpointInfo.LocalAddress.AddressFamily, SocketType.Dgram, ProtocolType.Udp)
			{
				ReceiveTimeout = queryTimeout,
				SendTimeout = queryTimeout
			};

			try
			{
				socket.Connect(endpointInfo.DestinationAddress, _port);

				return new ValueTask<IClientConnection?>(new UdpClientConnection(this, endpointInfo, socket, queryTimeout));
			}
			catch
			{
				socket.TryDispose();
				return new ValueTask<IClientConnection?>(result: null);
			}
		}

		/// <summary>
		///   Gets connection from the pool
		/// </summary>
		/// <param name="endpointInfo">The endpoint of the connection</param>
		/// <param name="token"> The token to monitor cancellation requests </param>
		/// <returns>A pooled connection or null, if no connection to the specified endpoint exists in the pool</returns>
		Task<IClientConnection?> IClientTransport.GetPooledConnectionAsync(DnsClientEndpointInfo endpointInfo, CancellationToken token)
			=> GetPooledConnectionInternalAsync(endpointInfo, token).AsTask();

		ValueTask<IClientConnection?> IValueTaskClientTransport.GetPooledConnectionValueTaskAsync(DnsClientEndpointInfo endpointInfo, CancellationToken token)
			=> GetPooledConnectionInternalAsync(endpointInfo, token);

		private ValueTask<IClientConnection?> GetPooledConnectionInternalAsync(DnsClientEndpointInfo endpointInfo, CancellationToken token)
		{
			if (token.IsCancellationRequested || Volatile.Read(ref _disposed) != 0)
				return new ValueTask<IClientConnection?>(result: null);

			var key = (endpointInfo.DestinationAddress, endpointInfo.LocalAddress);
			if (_pool.TryGetValue(key, out var bucket))
			{
				while (bucket.Queue.TryDequeue(out var conn))
				{
					Interlocked.Decrement(ref bucket.Count);
					if (conn.TryPrepareForReuse())
						return new ValueTask<IClientConnection?>(conn);

					conn.DestroySocket();
				}
			}

			return new ValueTask<IClientConnection?>(result: null);
		}

		private void ReturnConnection(UdpClientConnection conn, (IPAddress Destination, IPAddress Local) key)
		{
			if (Volatile.Read(ref _disposed) != 0)
			{
				conn.DestroySocket();
				return;
			}

			var bucket = _pool.GetOrAdd(key, static _ => new EndpointPool());
			if (Volatile.Read(ref bucket.Count) >= MaxPooledPerEndpoint)
			{
				conn.DestroySocket();
				return;
			}

			Interlocked.Increment(ref bucket.Count);
			bucket.Queue.Enqueue(conn);
		}

		void IDisposable.Dispose()
		{
			if (Interlocked.Exchange(ref _disposed, 1) == 0)
			{
				foreach (var bucket in _pool.Values)
				{
					while (bucket.Queue.TryDequeue(out var conn))
					{
						Interlocked.Decrement(ref bucket.Count);
						conn.DestroySocket();
					}
				}
				_pool.Clear();
			}
			GC.SuppressFinalize(this);
		}

		private class UdpClientConnection : IClientConnection, IPooledReconnectHint, IValueTaskClientConnection
		{
			private static readonly byte[] s_emptyHeaderBuffer = new byte[DnsRawPackage.LENGTH_HEADER_LENGTH];
			private readonly UdpClientTransport _transport;
			private readonly (IPAddress Destination, IPAddress Local) _poolKey;
			private readonly Socket _socket;
			private readonly IPEndPoint _remoteEndPoint;
			private readonly IPEndPoint _localEndPoint;
			private readonly int _queryTimeout;
			private readonly DnsReceivedRawPackage _receivedPackage;
			private CancellationTokenSource? _timeoutCts;
			private int _disposedState;

			public bool ShouldReconnectOnFailure => true;

			public UdpClientConnection(UdpClientTransport transport, DnsClientEndpointInfo endpointInfo, Socket socket, int queryTimeout)
			{
				_transport = transport;
				_poolKey = (endpointInfo.DestinationAddress, endpointInfo.LocalAddress);
				_socket = socket;
				_remoteEndPoint = (IPEndPoint) socket.RemoteEndPoint!;
				_localEndPoint = (IPEndPoint) socket.LocalEndPoint!;
				_queryTimeout = queryTimeout;
				_receivedPackage = new DnsReceivedRawPackage(s_emptyHeaderBuffer, 0, _remoteEndPoint, _localEndPoint, isPooled: false);
			}

			internal bool TryPrepareForReuse()
			{
				try
				{
					if (_socket.Available > 0)
						return false;
				}
				catch
				{
					return false;
				}

				IsFaulty = false;
				Volatile.Write(ref _disposedState, 0);
				return true;
			}

			public IClientTransport Transport => _transport;

			public Task<bool> SendAsync(DnsRawPackage package, CancellationToken token = new())
				=> SendValueTaskAsync(package, token).AsTask();

			public async ValueTask<bool> SendValueTaskAsync(DnsRawPackage package, CancellationToken token = default)
			{
				try
				{
					var sendVt = _socket.SendAsync(package.PayloadMemory, SocketFlags.None, token);
					int sentBytes = sendVt.IsCompletedSuccessfully
						? sendVt.Result
						: await sendVt.ConfigureAwait(false);

					if (sentBytes < package.Length)
					{
						MarkFaulty();
						return false;
					}

					return true;
				}
				catch
				{
					MarkFaulty();
					return false;
				}
			}

			private CancellationToken BeginReceiveTimeout(CancellationToken token, out CancellationTokenSource? linkedCts)
			{
				if (_queryTimeout <= 0)
				{
					linkedCts = null;
					return token;
				}

				if (token.CanBeCanceled)
				{
					linkedCts = CancellationTokenSource.CreateLinkedTokenSource(token);
					linkedCts.CancelAfter(_queryTimeout);
					return linkedCts.Token;
				}

				linkedCts = null;
				if (_timeoutCts == null || !_timeoutCts.TryReset())
				{
					_timeoutCts?.Dispose();
					_timeoutCts = new CancellationTokenSource();
				}

				_timeoutCts.CancelAfter(_queryTimeout);
				return _timeoutCts.Token;
			}

			private async ValueTask<DnsReceivedRawPackage?> ReceiveSingleValueTaskAsync(CancellationToken receiveToken)
			{
				var buffer = ArrayPool<byte>.Shared.Rent(MaxUdpReceiveBufferSize);

				try
				{
					var length = await _socket.ReceiveAsync(buffer.AsMemory(DnsRawPackage.LENGTH_HEADER_LENGTH, MaxUdpReceivePayloadSize), SocketFlags.None, receiveToken);

					if (length == 0)
					{
						ArrayPool<byte>.Shared.Return(buffer);
						MarkFaulty();
						return null;
					}

					BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(0, DnsRawPackage.LENGTH_HEADER_LENGTH), (ushort) length);

					_receivedPackage.ResetPooled(buffer, length, _remoteEndPoint, _localEndPoint);
					return _receivedPackage;
				}
				catch
				{
					ArrayPool<byte>.Shared.Return(buffer);
					MarkFaulty();
					return null;
				}
			}

			public Task<DnsReceivedRawPackage?> ReceiveAsync(DnsMessageIdentification identification, CancellationToken token)
				=> ReceiveValueTaskAsync(identification, token).AsTask();

			public async ValueTask<DnsReceivedRawPackage?> ReceiveValueTaskAsync(DnsMessageIdentification identification, CancellationToken token = default)
			{
				CancellationToken effectiveToken = BeginReceiveTimeout(token, out var linkedCts);
				try
				{
					DnsReceivedRawPackage? package;
					while ((package = await ReceiveSingleValueTaskAsync(effectiveToken)) != null)
					{
						try
						{
							if (package.MessageIdentification.Equals(identification))
								return package;
						}
						catch
						{
							package.ReturnPooledBuffer();
							MarkFaulty();
							return null;
						}

						package.ReturnPooledBuffer();
					}

					return null;
				}
				finally
				{
					linkedCts?.Dispose();
					if (_timeoutCts != null)
					{
						if (!_timeoutCts.TryReset())
						{
							_timeoutCts.Dispose();
							_timeoutCts = null;
						}
					}
				}
			}

			void IClientConnection.RestartIdleTimeout(TimeSpan? timeout)
			{
				// UDP has no keep alive
			}

			public bool IsFaulty { get; private set; }

			public void MarkFaulty()
			{
				IsFaulty = true;
			}

			public void Dispose()
			{
				if (Interlocked.Exchange(ref _disposedState, 1) != 0)
					return;

				if (!IsFaulty && Volatile.Read(ref _transport._disposed) == 0)
				{
					try
					{
						if (_socket.Available == 0)
						{
							_transport.ReturnConnection(this, _poolKey);
							return;
						}
					}
					catch
					{
						// Socket unhealthy; fall through and destroy
					}
				}

				DestroySocket();
			}

			internal void DestroySocket()
			{
				_timeoutCts?.Dispose();
				_socket.TryDispose();
			}
		}
	}
}