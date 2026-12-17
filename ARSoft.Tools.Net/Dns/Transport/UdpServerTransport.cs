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
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace ARSoft.Tools.Net.Dns;

/// <summary>
///   A transport used by a server using udp communication
/// </summary>
public partial class UdpServerTransport : IServerTransport, IValueTaskServerTransport, IBatchUdpServerTransport
{
	/// <summary>
	///   The default port of UDP DNS communication
	/// </summary>
	public const int DEFAULT_PORT = 53;

	private static readonly bool s_useLinuxBatch = OperatingSystem.IsLinux() && Environment.Is64BitProcess;
	private static readonly IPEndPoint _anyIPv4 = new(IPAddress.Any, 0);
	private static readonly IPEndPoint _anyIPv6 = new(IPAddress.IPv6Any, 0);

	private readonly IPEndPoint _endpoint;
	private readonly Socket _socket;
	private readonly bool _isV6Socket;
	private readonly bool _isDualModeV6;
	private readonly ConcurrentQueue<UdpServerConnection> _connectionPool = new();
	private readonly ConcurrentQueue<UdpServerConnection> _readyConnections = new();
	private readonly LinuxBatchReader? _linuxBatchReader;
	private int _connectionPoolCount;
	private int _batchDraining;
	private const int MaxPooledConnections = 1024;
	private const int BatchSize = 32;
	private const int SockAddrStorageSize = 128;
	private const int MsgDontWait = 0x40;
	private const ushort AfInet = 2;
	private const ushort AfInet6 = 10;
	private const int LinuxEIntr = 4;
	private const int LinuxEAgain = 11;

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
		_isV6Socket = endpoint.AddressFamily == AddressFamily.InterNetworkV6;
		if (endpoint.Address.Equals(IPAddress.IPv6Any))
		{
			_socket.DualMode = true;
			_isDualModeV6 = true;
		}
		else if (_isV6Socket)
		{
			_isDualModeV6 = _socket.DualMode;
		}
		_linuxBatchReader = s_useLinuxBatch ? new LinuxBatchReader() : null;
	}

	/// <summary>
	///   Binds the transport to the network stack
	/// </summary>
	public void Bind()
	{
		if (OperatingSystem.IsLinux())
		{
			try
			{
				_socket.ReceiveBufferSize = 4 * 1024 * 1024;
				_socket.SendBufferSize = 4 * 1024 * 1024;
			}
			catch
			{
				// Kernel limits may reject 4MB; keep OS default buffer sizes.
			}
		}

		_socket.Bind(_endpoint);
	}

	/// <summary>
	///   Closes the transport
	/// </summary>
	public void Close()
	{
		_socket.Close();
		DrainReadyQueue();
	}

	private const int ReceiveBufferSize = 4096;
	private const int MaxReceivePayloadSize = ReceiveBufferSize - DnsRawPackage.LENGTH_HEADER_LENGTH;

	int IValueTaskServerTransport.PreferredConcurrency => Math.Clamp(Environment.ProcessorCount, 2, 8);

	IBatchServerSession? IBatchUdpServerTransport.CreateBatchSession()
		=> s_useLinuxBatch ? new LinuxBatchSession(this) : null;

	/// <summary>
	///   Waits for a new connection and return the connection
	/// </summary>
	/// <param name="token"> The token to monitor cancellation requests </param>
	/// <returns>A new connection to a client or null, if no connection could not be established</returns>
	public Task<IServerConnection?> AcceptConnectionAsync(CancellationToken token = default)
		=> AcceptConnectionValueTaskAsync(token).AsTask();

	public ValueTask<IServerConnection?> AcceptConnectionValueTaskAsync(CancellationToken token = default)
	{
		if (_readyConnections.TryDequeue(out var ready))
			return ValueTask.FromResult<IServerConnection?>(ready);

		if (_linuxBatchReader != null && Interlocked.CompareExchange(ref _batchDraining, 1, 0) == 0)
		{
			try
			{
				if (_readyConnections.TryDequeue(out ready))
					return ValueTask.FromResult<IServerConnection?>(ready);

				var batchFirst = _linuxBatchReader.TryReceiveOneAndEnqueueRest(this, _socket, _endpoint, _readyConnections);
				if (batchFirst != null)
					return ValueTask.FromResult<IServerConnection?>(batchFirst);
			}
			catch
			{
				// Fall through to async Socket.ReceiveFromAsync.
			}
			finally
			{
				Volatile.Write(ref _batchDraining, 0);
			}
		}

		return AcceptSingleAsync(token);
	}

	private async ValueTask<IServerConnection?> AcceptSingleAsync(CancellationToken token)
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

	private void DrainReadyQueue()
	{
		while (_readyConnections.TryDequeue(out var conn))
		{
			conn.Dispose();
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
		DrainReadyQueue();
	}

	[LibraryImport("libc", EntryPoint = "recvmmsg", SetLastError = true)]
	private static unsafe partial int RecvMMsg(
		int sockfd,
		MMsgHdr* msgvec,
		uint vlen,
		int flags,
		void* timeout);

	[LibraryImport("libc", EntryPoint = "sendmmsg", SetLastError = true)]
	private static unsafe partial int SendMMsg(
		int sockfd,
		MMsgHdr* msgvec,
		uint vlen,
		int flags);

	[LibraryImport("libc", EntryPoint = "sendto", SetLastError = true)]
	private static unsafe partial nint SendTo(
		int sockfd,
		void* buf,
		nuint len,
		int flags,
		void* destAddr,
		uint addrLen);

	private static int FillSockAddr(Span<byte> sa, bool isV6Socket, bool isDualModeV6, IPEndPoint remoteEp)
	{
		sa.Slice(0, 28).Clear();
		var ip = remoteEp.Address;
		if (!isV6Socket)
		{
			if (ip.AddressFamily == AddressFamily.InterNetwork)
			{
				BinaryPrimitives.WriteUInt16LittleEndian(sa, AfInet);
				BinaryPrimitives.WriteUInt16BigEndian(sa.Slice(2, 2), (ushort) remoteEp.Port);
				ip.TryWriteBytes(sa.Slice(4, 4), out _);
				return 16;
			}

			if (ip.IsIPv4MappedToIPv6)
			{
				BinaryPrimitives.WriteUInt16LittleEndian(sa, AfInet);
				BinaryPrimitives.WriteUInt16BigEndian(sa.Slice(2, 2), (ushort) remoteEp.Port);
				ip.MapToIPv4().TryWriteBytes(sa.Slice(4, 4), out _);
				return 16;
			}

			return 0;
		}

		BinaryPrimitives.WriteUInt16LittleEndian(sa, AfInet6);
		BinaryPrimitives.WriteUInt16BigEndian(sa.Slice(2, 2), (ushort) remoteEp.Port);
		if (ip.AddressFamily == AddressFamily.InterNetworkV6)
		{
			ip.TryWriteBytes(sa.Slice(8, 16), out _);
			BinaryPrimitives.WriteUInt32LittleEndian(sa.Slice(24, 4), (uint) ip.ScopeId);
			return 28;
		}

		if (ip.AddressFamily == AddressFamily.InterNetwork && isDualModeV6)
		{
			sa[18] = 0xFF;
			sa[19] = 0xFF;
			ip.TryWriteBytes(sa.Slice(20, 4), out _);
			return 28;
		}

		return 0;
	}

	private static unsafe bool TrySendSync(
		Socket socket,
		bool isV6Socket,
		bool isDualModeV6,
		ReadOnlySpan<byte> payload,
		IPEndPoint remoteEp,
		out bool sentOk)
	{
		sentOk = false;
		byte* saPtr = stackalloc byte[28];
		var saLen = FillSockAddr(new Span<byte>(saPtr, 28), isV6Socket, isDualModeV6, remoteEp);
		if (saLen == 0)
			return false;

		var handle = socket.SafeHandle;
		var refAdded = false;
		try
		{
			handle.DangerousAddRef(ref refAdded);
			if (handle.IsClosed || handle.IsInvalid)
				return false;

			var fd = (int) handle.DangerousGetHandle();
			fixed (byte* payloadPtr = payload)
			{
				while (true)
				{
					var n = SendTo(fd, payloadPtr, (nuint) payload.Length, MsgDontWait, saPtr, (uint) saLen);
					if (n >= 0)
					{
						sentOk = n == payload.Length;
						return true;
					}

					var err = Marshal.GetLastPInvokeError();
					if (err == LinuxEIntr)
						continue;
					if (err == LinuxEAgain)
						return false;

					return false;
				}
			}
		}
		finally
		{
			if (refAdded)
				handle.DangerousRelease();
		}
	}

	[StructLayout(LayoutKind.Sequential)]
	private unsafe struct IoVec
	{
		public void* iov_base;
		public nuint iov_len;
	}

	[StructLayout(LayoutKind.Sequential)]
	private unsafe struct MsgHdr
	{
		public void* msg_name;
		public uint msg_namelen;
		private uint _pad1;
		public IoVec* msg_iov;
		public nuint msg_iovlen;
		public void* msg_control;
		public nuint msg_controllen;
		public int msg_flags;
		private int _pad2;
	}

	[StructLayout(LayoutKind.Sequential)]
	private struct MMsgHdr
	{
		public MsgHdr msg_hdr;
		public uint msg_len;
		private uint _pad;
	}

	private sealed unsafe class LinuxBatchReader
	{
		private const int EndPointCacheSize = 32;
		private const int EndPointCacheMask = EndPointCacheSize - 1;

		private struct EndPointV4CacheEntry
		{
			public uint Addr;
			public ushort Port;
			public IPEndPoint? EndPoint;
		}

		private struct EndPointV6CacheEntry
		{
			public UInt128 Addr;
			public ushort Port;
			public IPEndPoint? EndPoint;
		}

		private readonly byte[] _payloadSlab;
		private readonly byte[] _sockAddrs;
		private readonly IoVec[] _ioVecs;
		private readonly MMsgHdr[] _msgs;
		private readonly EndPointV4CacheEntry[] _v4EndPointCache = new EndPointV4CacheEntry[EndPointCacheSize];
		private readonly EndPointV6CacheEntry[] _v6EndPointCache = new EndPointV6CacheEntry[EndPointCacheSize];
		private int _lastCount = BatchSize;
		private uint _cachedV4Addr;
		private IPAddress? _cachedV4Ip;
		private UInt128 _cachedV6Key;
		private IPAddress? _cachedV6Ip;

		public LinuxBatchReader()
		{
			_payloadSlab = GC.AllocateUninitializedArray<byte>(BatchSize * MaxReceivePayloadSize, pinned: true);
			_sockAddrs = GC.AllocateUninitializedArray<byte>(BatchSize * SockAddrStorageSize, pinned: true);
			_ioVecs = GC.AllocateUninitializedArray<IoVec>(BatchSize, pinned: true);
			_msgs = GC.AllocateUninitializedArray<MMsgHdr>(BatchSize, pinned: true);

			fixed (byte* slabPtr = _payloadSlab)
			fixed (byte* saPtr = _sockAddrs)
			fixed (IoVec* iovPtr = _ioVecs)
			fixed (MMsgHdr* msgPtr = _msgs)
			{
				for (var i = 0; i < BatchSize; i++)
				{
					iovPtr[i].iov_base = slabPtr + (i * MaxReceivePayloadSize);
					iovPtr[i].iov_len = (nuint) MaxReceivePayloadSize;

					msgPtr[i] = default;
					msgPtr[i].msg_hdr.msg_name = saPtr + (i * SockAddrStorageSize);
					msgPtr[i].msg_hdr.msg_namelen = SockAddrStorageSize;
					msgPtr[i].msg_hdr.msg_iov = iovPtr + i;
					msgPtr[i].msg_hdr.msg_iovlen = 1;
				}
			}
		}

		public UdpServerConnection? TryReceiveOneAndEnqueueRest(
			UdpServerTransport transport,
			Socket socket,
			IPEndPoint localEndpoint,
			ConcurrentQueue<UdpServerConnection> readyQueue)
		{
			var handle = socket.SafeHandle;
			var refAdded = false;
			int received;
			try
			{
				handle.DangerousAddRef(ref refAdded);
				if (handle.IsClosed || handle.IsInvalid)
					return null;

				var msgPtr = (MMsgHdr*) Unsafe.AsPointer(ref MemoryMarshal.GetArrayDataReference(_msgs));
				var resetCount = _lastCount;
				for (var i = 0; i < resetCount; i++)
				{
					msgPtr[i].msg_hdr.msg_namelen = SockAddrStorageSize;
					msgPtr[i].msg_hdr.msg_flags = 0;
					msgPtr[i].msg_len = 0;
				}

				received = RecvMMsg((int) handle.DangerousGetHandle(), msgPtr, BatchSize, MsgDontWait, null);
			}
			finally
			{
				if (refAdded)
					handle.DangerousRelease();
			}

			if (received <= 0)
			{
				_lastCount = 0;
				return null;
			}

			_lastCount = received;
			UdpServerConnection? first = null;
			for (var i = 0; i < received; i++)
			{
				var conn = CreateConnectionFromSlot(transport, localEndpoint, i);
				if (conn == null)
					continue;

				if (first == null)
					first = conn;
				else
					readyQueue.Enqueue(conn);
			}

			return first;
		}

		public int TryReceiveBatch(
			UdpServerTransport transport,
			Socket socket,
			IPEndPoint localEndpoint,
			Span<IServerConnection?> destination)
		{
			var maxRead = Math.Min(BatchSize, destination.Length);
			if (maxRead <= 0)
				return 0;

			var handle = socket.SafeHandle;
			var refAdded = false;
			int received;
			try
			{
				handle.DangerousAddRef(ref refAdded);
				if (handle.IsClosed || handle.IsInvalid)
					return 0;

				var msgPtr = (MMsgHdr*) Unsafe.AsPointer(ref MemoryMarshal.GetArrayDataReference(_msgs));
				var resetCount = _lastCount;
				for (var i = 0; i < resetCount; i++)
				{
					msgPtr[i].msg_hdr.msg_namelen = SockAddrStorageSize;
					msgPtr[i].msg_hdr.msg_flags = 0;
					msgPtr[i].msg_len = 0;
				}

				received = RecvMMsg((int) handle.DangerousGetHandle(), msgPtr, (uint) maxRead, MsgDontWait, null);
			}
			finally
			{
				if (refAdded)
					handle.DangerousRelease();
			}

			if (received <= 0)
			{
				_lastCount = 0;
				return 0;
			}

			_lastCount = received;
			int outCount = 0;
			for (var i = 0; i < received; i++)
			{
				var conn = CreateConnectionFromSlot(transport, localEndpoint, i);
				if (conn != null)
					destination[outCount++] = conn;
			}

			return outCount;
		}

		private UdpServerConnection? CreateConnectionFromSlot(
			UdpServerTransport transport,
			IPEndPoint localEndpoint,
			int slotIndex)
		{
			var len = (int) Math.Min(_msgs[slotIndex].msg_len, (uint) MaxReceivePayloadSize);
			var remoteEp = ParseEndPoint(slotIndex, (int) _msgs[slotIndex].msg_hdr.msg_namelen);
			if (remoteEp == null)
				return null;

			var buf = ArrayPool<byte>.Shared.Rent(ReceiveBufferSize);
			BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(0, DnsRawPackage.LENGTH_HEADER_LENGTH), (ushort) len);
			_payloadSlab.AsSpan(slotIndex * MaxReceivePayloadSize, len).CopyTo(buf.AsSpan(DnsRawPackage.LENGTH_HEADER_LENGTH));

			var conn = transport.RentConnection();
			conn.Reset(buf, len, remoteEp, localEndpoint);
			return conn;
		}

		private IPEndPoint? ParseEndPoint(int slotIndex, int nameLen)
		{
			var sa = _sockAddrs.AsSpan(slotIndex * SockAddrStorageSize, Math.Min(nameLen, SockAddrStorageSize));
			if (sa.Length < 2)
				return null;

			var family = BinaryPrimitives.ReadUInt16LittleEndian(sa);
			if (family == AfInet && sa.Length >= 16)
			{
				var port = BinaryPrimitives.ReadUInt16BigEndian(sa.Slice(2, 2));
				var addrBytes = sa.Slice(4, 4);
				var rawAddr = MemoryMarshal.Read<uint>(addrBytes);
				var slotIdx = (int) ((rawAddr ^ port) & EndPointCacheMask);
				ref var epEntry = ref _v4EndPointCache[slotIdx];
				if (epEntry.EndPoint != null && epEntry.Addr == rawAddr && epEntry.Port == port)
					return epEntry.EndPoint;

				var ip = _cachedV4Ip != null && _cachedV4Addr == rawAddr
					? _cachedV4Ip
					: (_cachedV4Ip = new IPAddress(addrBytes));
				_cachedV4Addr = rawAddr;
				var ep = new IPEndPoint(ip, port);
				epEntry.Addr = rawAddr;
				epEntry.Port = port;
				epEntry.EndPoint = ep;
				return ep;
			}

			if (family == AfInet6 && sa.Length >= 28)
			{
				var port = BinaryPrimitives.ReadUInt16BigEndian(sa.Slice(2, 2));
				var addrBytes = sa.Slice(8, 16);
				var scopeId = BinaryPrimitives.ReadUInt32LittleEndian(sa.Slice(24, 4));
				if (scopeId != 0)
					return new IPEndPoint(new IPAddress(addrBytes, scopeId), port);

				var v6Key = MemoryMarshal.Read<UInt128>(addrBytes);
				var slotIdx = (int) ((v6Key.GetHashCode() ^ port) & EndPointCacheMask);
				ref var epEntry = ref _v6EndPointCache[slotIdx];
				if (epEntry.EndPoint != null && epEntry.Addr == v6Key && epEntry.Port == port)
					return epEntry.EndPoint;

				var ip = _cachedV6Ip != null && _cachedV6Key == v6Key
					? _cachedV6Ip
					: (_cachedV6Ip = new IPAddress(addrBytes));
				_cachedV6Key = v6Key;
				var ep = new IPEndPoint(ip, port);
				epEntry.Addr = v6Key;
				epEntry.Port = port;
				epEntry.EndPoint = ep;
				return ep;
			}

			return null;
		}
	}

	private struct PendingSendItem
	{
		public IPEndPoint RemoteEndPoint;
		public byte[]? PooledBuffer;
		public int PayloadLength;
		public DnsRawPackage? Package;

		public readonly ReadOnlySpan<byte> PayloadSpan =>
			PooledBuffer != null
				? PooledBuffer.AsSpan(DnsRawPackage.LENGTH_HEADER_LENGTH, PayloadLength)
				: Package!.PayloadSpan;

		public readonly ReadOnlyMemory<byte> PayloadMemory =>
			PooledBuffer != null
				? PooledBuffer.AsMemory(DnsRawPackage.LENGTH_HEADER_LENGTH, PayloadLength)
				: Package!.PayloadMemory;

		public void ReturnBuffer()
		{
			if (PooledBuffer != null)
			{
				ArrayPool<byte>.Shared.Return(PooledBuffer);
				PooledBuffer = null;
			}
			else
			{
				Package?.ReturnPooledBuffer();
			}
		}
	}

	private sealed unsafe class LinuxBatchSender
	{
		private readonly byte[] _sockAddrs;
		private readonly IoVec[] _ioVecs;
		private readonly MMsgHdr[] _msgs;
		private readonly MemoryHandle[] _pinHandles;

		public LinuxBatchSender()
		{
			_sockAddrs = GC.AllocateUninitializedArray<byte>(BatchSize * SockAddrStorageSize, pinned: true);
			_ioVecs = GC.AllocateUninitializedArray<IoVec>(BatchSize, pinned: true);
			_msgs = GC.AllocateUninitializedArray<MMsgHdr>(BatchSize, pinned: true);
			_pinHandles = new MemoryHandle[BatchSize];

			fixed (byte* saPtr = _sockAddrs)
			fixed (IoVec* iovPtr = _ioVecs)
			fixed (MMsgHdr* msgPtr = _msgs)
			{
				for (var i = 0; i < BatchSize; i++)
				{
					msgPtr[i] = default;
					msgPtr[i].msg_hdr.msg_name = saPtr + (i * SockAddrStorageSize);
					msgPtr[i].msg_hdr.msg_iov = iovPtr + i;
					msgPtr[i].msg_hdr.msg_iovlen = 1;
				}
			}
		}

		public int TrySendBatch(
			Socket socket,
			bool isV6Socket,
			bool isDualModeV6,
			ReadOnlySpan<PendingSendItem> items)
		{
			var count = items.Length;
			if (count <= 0)
				return 0;

			var sockHandle = socket.SafeHandle;
			var refAdded = false;
			var pinnedCount = 0;
			try
			{
				sockHandle.DangerousAddRef(ref refAdded);
				if (sockHandle.IsClosed || sockHandle.IsInvalid)
					return 0;

				var iovPtr = (IoVec*) Unsafe.AsPointer(ref MemoryMarshal.GetArrayDataReference(_ioVecs));
				var msgPtr = (MMsgHdr*) Unsafe.AsPointer(ref MemoryMarshal.GetArrayDataReference(_msgs));
				for (var i = 0; i < count; i++)
				{
					ref readonly var item = ref items[i];
					var saLen = FillSockAddr(_sockAddrs.AsSpan(i * SockAddrStorageSize, 28), isV6Socket, isDualModeV6, item.RemoteEndPoint);
					if (saLen == 0)
						return 0;

					var mem = item.PayloadMemory;
					var mh = mem.Pin();
					_pinHandles[pinnedCount++] = mh;
					iovPtr[i].iov_base = mh.Pointer;
					iovPtr[i].iov_len = (nuint) mem.Length;
					msgPtr[i].msg_hdr.msg_namelen = (uint) saLen;
					msgPtr[i].msg_hdr.msg_flags = 0;
					msgPtr[i].msg_len = 0;
				}

				var fd = (int) sockHandle.DangerousGetHandle();
				while (true)
				{
					var sent = SendMMsg(fd, msgPtr, (uint) count, MsgDontWait);
					if (sent >= 0)
						return sent;

					var err = Marshal.GetLastPInvokeError();
					if (err == LinuxEIntr)
						continue;

					return 0;
				}
			}
			finally
			{
				for (var i = 0; i < pinnedCount; i++)
					_pinHandles[i].Dispose();

				if (refAdded)
					sockHandle.DangerousRelease();
			}
		}
	}

	private sealed class LinuxBatchSession : IBatchServerSession
	{
		private readonly UdpServerTransport _transport;
		private readonly LinuxBatchReader _reader = new();
		private readonly LinuxBatchSender _sender = new();
		private readonly PendingSendItem[] _pendingSends = new PendingSendItem[BatchSize];
		private int _pendingCount;

		public LinuxBatchSession(UdpServerTransport transport)
		{
			_transport = transport;
		}

		public int DrainReady(Span<IServerConnection?> destination)
		{
			var count = 0;
			while (count < destination.Length && _transport._readyConnections.TryDequeue(out var ready))
			{
				destination[count++] = ready;
			}

			if (count == 0)
			{
				count = _reader.TryReceiveBatch(_transport, _transport._socket, _transport._endpoint, destination);
			}

			return count;
		}

		public bool TryEnqueueSend(IPEndPoint remoteEndpoint, DnsRawPackage package)
		{
			if (_pendingCount >= _pendingSends.Length)
				return false;

			_pendingSends[_pendingCount++] = new PendingSendItem
			{
				RemoteEndPoint = remoteEndpoint,
				Package = package,
			};
			return true;
		}

		public bool TryEnqueueSendBuffer(IPEndPoint remoteEndpoint, byte[] pooledBuffer, int payloadLength)
		{
			if (_pendingCount >= _pendingSends.Length)
				return false;

			_pendingSends[_pendingCount++] = new PendingSendItem
			{
				RemoteEndPoint = remoteEndpoint,
				PooledBuffer = pooledBuffer,
				PayloadLength = payloadLength,
			};
			return true;
		}

		public ValueTask FlushAsync(CancellationToken token = default)
		{
			var count = _pendingCount;
			if (count == 0)
				return ValueTask.CompletedTask;

			if (count == 1)
			{
				ref var single = ref _pendingSends[0];
				if (!token.IsCancellationRequested
					&& TrySendSync(_transport._socket, _transport._isV6Socket, _transport._isDualModeV6, single.PayloadSpan, single.RemoteEndPoint, out _))
				{
					single.ReturnBuffer();
					single = default;
					_pendingCount = 0;
					return ValueTask.CompletedTask;
				}

				return FlushRemainingAsync(0, count, token);
			}

			var sentCount = token.IsCancellationRequested
				? 0
				: _sender.TrySendBatch(_transport._socket, _transport._isV6Socket, _transport._isDualModeV6, _pendingSends.AsSpan(0, count));

			for (var i = 0; i < sentCount; i++)
			{
				_pendingSends[i].ReturnBuffer();
				_pendingSends[i] = default;
			}

			if (sentCount >= count)
			{
				_pendingCount = 0;
				return ValueTask.CompletedTask;
			}

			return FlushRemainingAsync(sentCount, count, token);
		}

		private async ValueTask FlushRemainingAsync(int startIndex, int count, CancellationToken token)
		{
			try
			{
				for (var i = startIndex; i < count; i++)
				{
					var item = _pendingSends[i];
					_pendingSends[i] = default;
					try
					{
						await _transport._socket.SendToAsync(item.PayloadMemory, SocketFlags.None, item.RemoteEndPoint, token).ConfigureAwait(false);
					}
					catch
					{
						// Ignore per-packet UDP send failure, matching SendValueTaskAsync behavior.
					}
					finally
					{
						item.ReturnBuffer();
					}
				}
			}
			finally
			{
				_pendingCount = 0;
			}
		}

		public void Dispose()
		{
			for (var i = 0; i < _pendingCount; i++)
			{
				_pendingSends[i].ReturnBuffer();
				_pendingSends[i] = default;
			}
			_pendingCount = 0;
		}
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

		public ValueTask<bool> SendValueTaskAsync(DnsRawPackage package, CancellationToken token = default)
		{
			if (s_useLinuxBatch && !token.IsCancellationRequested
				&& TrySendSync(_transport._socket, _transport._isV6Socket, _transport._isDualModeV6, package.PayloadSpan, _receivedRawPackage.RemoteEndpoint, out var sent))
			{
				return new ValueTask<bool>(sent);
			}

			return SendAsyncSlow(package, token);
		}

		private async ValueTask<bool> SendAsyncSlow(DnsRawPackage package, CancellationToken token)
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