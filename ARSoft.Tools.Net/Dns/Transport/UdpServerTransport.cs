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

namespace ARSoft.Tools.Net.Dns;

/// <summary>
///   A transport used by a server using udp communication
/// </summary>
public class UdpServerTransport : IServerTransport, IValueTaskServerTransport
{
	/// <summary>
	///   The default port of UDP DNS communication
	/// </summary>
	public const int DEFAULT_PORT = 53;

	private static readonly IPEndPoint _anyIPv4 = new(IPAddress.Any, 0);
	private static readonly IPEndPoint _anyIPv6 = new(IPAddress.IPv6Any, 0);

	private readonly IPEndPoint _endpoint;
	private readonly Socket _socket;
	private readonly ConcurrentQueue<UdpServerConnection> _connectionPool = new();
	private int _connectionPoolCount;
	private const int MaxPooledConnections = 1024;

	/// <summary>
	///   The default allowed response size if no EDNS option is set.
	/// </summary>
	public ushort DefaultAllowedResponseSize => 512;

	/// <summary>
	///   A value indicating, if the transport supports sending multiple response to a single query.
	/// </summary>
	public bool SupportsMultipleResponses => false;

	/// <summary>
	///   A value indicating, if truncated responses are allowed using this transport.
	/// </summary>
	public bool AllowTruncatedResponses => true;

	/// <summary>
	///   The transport protocol this transport is using
	/// </summary>
	public TransportProtocol TransportProtocol => TransportProtocol.Udp;

	/// <summary>
	///   Creates a new instance of the UdpServerTransport
	/// </summary>
	/// <param name="bindAddress">The IP address on which the transport should listen</param>
	/// <param name="timeout">The read an write timeout in milliseconds</param>
	public UdpServerTransport(IPAddress bindAddress, int timeout = 5000)
		: this(new IPEndPoint(bindAddress, DEFAULT_PORT), timeout) { }

	/// <summary>
	///   Creates a new instance of the UdpServerTransport
	/// </summary>
	/// <param name="endpoint">The IP endpoint on which the transport should listen</param>
	/// <param name="timeout">The read an write timeout in milliseconds</param>
	public UdpServerTransport(IPEndPoint endpoint, int timeout = 5000)
	{
		_endpoint = endpoint;
		_ = timeout;
		_socket = new Socket(endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
		if (endpoint.Address.Equals(IPAddress.IPv6Any))
			_socket.DualMode = true;
	}

	/// <summary>
	///   Binds the transport to the network stack
	/// </summary>
	public void Bind()
	{
		_socket.Bind(_endpoint);
	}

	/// <summary>
	///   Closes the transport
	/// </summary>
	public void Close()
	{
		_socket.Close();
	}

	private const int ReceiveBufferSize = 4096;
	private const int MaxReceivePayloadSize = ReceiveBufferSize - DnsRawPackage.LENGTH_HEADER_LENGTH;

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
		var buffer = ArrayPool<byte>.Shared.Rent(ReceiveBufferSize);
		try
		{
			var udpMessage = await _socket.ReceiveFromAsync(
				buffer.AsMemory(DnsRawPackage.LENGTH_HEADER_LENGTH, MaxReceivePayloadSize),
				SocketFlags.None,
				_endpoint.AddressFamily == AddressFamily.InterNetwork ? _anyIPv4 : _anyIPv6,
				token).ConfigureAwait(false);

			BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(0, DnsRawPackage.LENGTH_HEADER_LENGTH), (ushort) udpMessage.ReceivedBytes);

			var conn = RentConnection();
			conn.Reset(buffer, udpMessage.ReceivedBytes, (IPEndPoint) udpMessage.RemoteEndPoint, _endpoint);
			return conn;
		}
		catch
		{
			ArrayPool<byte>.Shared.Return(buffer);
			return null;
		}
	}

	private UdpServerConnection RentConnection()
	{
		if (_connectionPool.TryDequeue(out var conn))
		{
			Interlocked.Decrement(ref _connectionPoolCount);
			return conn;
		}

		return new UdpServerConnection(this, _socket);
	}

	private void ReturnConnection(UdpServerConnection conn)
	{
		if (Volatile.Read(ref _connectionPoolCount) >= MaxPooledConnections)
			return;

		Interlocked.Increment(ref _connectionPoolCount);
		_connectionPool.Enqueue(conn);
	}

	public void Dispose()
	{
		_socket.TryDispose();
	}

	private sealed class UdpServerConnection : IServerConnection, IValueTaskServerConnection
	{
		private static readonly byte[] s_emptyHeaderBuffer = new byte[DnsRawPackage.LENGTH_HEADER_LENGTH];
		private readonly UdpServerTransport _transport;
		private readonly Socket _socket;
		private readonly DnsReceivedRawPackage _receivedRawPackage;
		private int _disposed;

		public UdpServerConnection(UdpServerTransport transport, Socket socket)
		{
			_transport = transport;
			_socket = socket;
			_receivedRawPackage = new DnsReceivedRawPackage(s_emptyHeaderBuffer, 0, _anyIPv4, transport._endpoint, isPooled: false);
		}

		internal void Reset(byte[] pooledBuffer, int length, IPEndPoint remoteEndpoint, IPEndPoint localEndpoint)
		{
			_receivedRawPackage.ResetPooled(pooledBuffer, length, remoteEndpoint, localEndpoint);
			CanRead = true;
			Volatile.Write(ref _disposed, 0);
		}

		public IServerTransport Transport => _transport;

		public Task<bool> InitializeAsync(CancellationToken token)
		{
			return Task.FromResult(true);
		}

		public ValueTask<bool> InitializeValueTaskAsync(CancellationToken token = default)
		{
			return new ValueTask<bool>(true);
		}

		public Task<DnsReceivedRawPackage?> ReceiveAsync(CancellationToken token)
		{
			CanRead = false;
			return Task.FromResult<DnsReceivedRawPackage?>(_receivedRawPackage);
		}

		public ValueTask<DnsReceivedRawPackage?> ReceiveValueTaskAsync(CancellationToken token = default)
		{
			CanRead = false;
			return new ValueTask<DnsReceivedRawPackage?>(_receivedRawPackage);
		}

		public Task<bool> SendAsync(DnsRawPackage package, CancellationToken token = new())
			=> SendValueTaskAsync(package, token).AsTask();

		public async ValueTask<bool> SendValueTaskAsync(DnsRawPackage package, CancellationToken token = default)
		{
			try
			{
				var sentBytes = await _socket.SendToAsync(package.PayloadMemory, SocketFlags.None, _receivedRawPackage.RemoteEndpoint, token).ConfigureAwait(false);

				return sentBytes == package.Length;
			}
			catch
			{
				return false;
			}
		}

		public IPEndPoint RemoteEndPoint => _receivedRawPackage.RemoteEndpoint;

		public IPEndPoint LocalEndPoint => _receivedRawPackage.LocalEndpoint;

		public bool CanRead { get; private set; } = true;

		public void Dispose()
		{
			if (Interlocked.Exchange(ref _disposed, 1) != 0)
				return;

			_receivedRawPackage.ReturnPooledBuffer();
			_receivedRawPackage.PreParsedMessage = null;
			_transport.ReturnConnection(this);
		}
	}
}