using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;

namespace ARSoft.Tools.Net.Dns;

/// <summary>
///   A client transport using DNS over Dedicated QUIC Connections (DoQ, RFC 9250).
/// </summary>
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
[SupportedOSPlatform("windows")]
public class QuicClientTransport : IClientTransport, IValueTaskClientTransport
{
	/// <summary>
	///   The default UDP port for DoQ communication (RFC 9250 Section 4.1.1).
	/// </summary>
	public const int DEFAULT_PORT = 853;

	private static readonly SslApplicationProtocol _doqProtocol = new(DoQMessageHelper.DoqAlpn);

	private readonly int _port;
	private readonly SslClientAuthenticationOptions _sslOptions;
	private readonly ConcurrentDictionary<PoolKey, PooledQuicConnection> _connectionPool = new();
	private readonly CancellationTokenSource _disposeCts = new();

	private int _lastQueryTimeoutMs = 5000;
	private volatile bool _disposed;

	public ushort MaximumAllowedQuerySize => ushort.MaxValue;
	public bool SupportsReliableTransfer => true;
	public bool SupportsMulticastTransfer => false;
	public bool SupportsPooledConnections => true;

	/// <summary>
	///   Enables RFC 7830 / RFC 8467 EDNS(0) padding (128-octet blocks) on outbound queries when not TSIG-signed.
	///   Enabled by default per RFC 9250 Section 5.4.
	/// </summary>
	public bool EnablePadding { get; set; } = true;

	/// <summary>
	///   QUIC connection idle timeout advertised by the client (RFC 9250 Section 4.4).
	/// </summary>
	public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromSeconds(30);

	/// <summary>
	///   Maximum number of unsolicited server RESET_STREAM frames before closing the connection (RFC 9250 Section 4.3.2).
	/// </summary>
	public int MaxUnsolicitedStreamResetsPerConnection { get; set; } = 16;

	public QuicClientTransport(SslClientAuthenticationOptions sslOptions, int port = DEFAULT_PORT)
	{
		if (!QuicConnection.IsSupported)
			throw new PlatformNotSupportedException("QUIC is not supported on this platform.");

		ArgumentNullException.ThrowIfNull(sslOptions);

		if (port == 53)
			throw new ArgumentOutOfRangeException(nameof(port), port, "DoQ connections MUST NOT use UDP port 53 (RFC 9250 Section 4.1.1).");

		if (port < 1 || port > ushort.MaxValue)
			throw new ArgumentOutOfRangeException(nameof(port), port, "Port must be between 1 and 65535.");

		_port = port;
		_sslOptions = CloneClientSslOptions(sslOptions);
	}

	private static SslClientAuthenticationOptions CloneClientSslOptions(SslClientAuthenticationOptions source)
	{
		var apps = source.ApplicationProtocols;
		List<SslApplicationProtocol> clonedApps;
		if (apps == null || apps.Count == 0 || !apps.Contains(_doqProtocol))
		{
			clonedApps = new List<SslApplicationProtocol> { _doqProtocol };
		}
		else
		{
			clonedApps = new List<SslApplicationProtocol>(apps);
		}

		return new SslClientAuthenticationOptions
		{
			AllowRenegotiation = source.AllowRenegotiation,
			AllowTlsResume = source.AllowTlsResume,
			ApplicationProtocols = clonedApps,
			CertificateChainPolicy = source.CertificateChainPolicy,
			CertificateRevocationCheckMode = source.CertificateRevocationCheckMode,
			CipherSuitesPolicy = source.CipherSuitesPolicy,
			ClientCertificateContext = source.ClientCertificateContext,
			ClientCertificates = source.ClientCertificates,
			EnabledSslProtocols = SslProtocols.Tls13,
			EncryptionPolicy = source.EncryptionPolicy,
			LocalCertificateSelectionCallback = source.LocalCertificateSelectionCallback,
			RemoteCertificateValidationCallback = source.RemoteCertificateValidationCallback,
			TargetHost = source.TargetHost
		};
	}

	public Task<IClientConnection?> ConnectAsync(DnsClientEndpointInfo endpointInfo, int queryTimeout, CancellationToken token = default)
		=> ConnectValueTaskAsync(endpointInfo, queryTimeout, token).AsTask();

	public async ValueTask<IClientConnection?> ConnectValueTaskAsync(DnsClientEndpointInfo endpointInfo, int queryTimeout, CancellationToken token = default)
	{
		if (_disposed)
			return null;

		if (endpointInfo.IsMulticast)
			throw new NotSupportedException("Multicast is not supported on DoQ transports.");

		int effectiveTimeout = queryTimeout > 0 ? queryTimeout : 5000;
		Volatile.Write(ref _lastQueryTimeoutMs, effectiveTimeout);

		var key = new PoolKey(endpointInfo.DestinationAddress, endpointInfo.LocalAddress);

		for (int attempt = 0; attempt < 3 && !_disposed; attempt++)
		{
			var pooled = _connectionPool.GetOrAdd(key, k => CreatePooledConnection(k, effectiveTimeout));

			if (ShouldEvictBeforeUse(pooled))
			{
				EvictFromPool(key, pooled);
				_ = pooled.CloseAsync(DoQErrorCode.NoError);
				continue;
			}

			try
			{
				var conn = await pooled.ConnectTask.WaitAsync(token).ConfigureAwait(false);
				if (conn == null || _disposed || pooled.IsInvalidated)
				{
					EvictFromPool(key, pooled);
					if (conn != null)
						_ = pooled.CloseAsync(DoQErrorCode.NoError);

					if (pooled.IsProtocolOrFatalFailure)
						return null;

					if (token.IsCancellationRequested || _disposed)
						return null;

					// Only retry creation if a stale completed connection was invalidated right before WaitAsync
					if (pooled.ConnectTask.IsCompletedSuccessfully)
						continue;

					return null;
				}

				return pooled.RentConnection(this, conn, effectiveTimeout);
			}
			catch (OperationCanceledException) when (token.IsCancellationRequested)
			{
				return null;
			}
			catch
			{
				EvictFromPool(key, pooled);
				return null;
			}
		}

		return null;
	}

	public Task<IClientConnection?> GetPooledConnectionAsync(DnsClientEndpointInfo endpointInfo, CancellationToken token = default)
		=> GetPooledConnectionValueTaskAsync(endpointInfo, token).AsTask();

	public ValueTask<IClientConnection?> GetPooledConnectionValueTaskAsync(DnsClientEndpointInfo endpointInfo, CancellationToken token = default)
	{
		if (_disposed || endpointInfo.IsMulticast)
			return default;

		var key = new PoolKey(endpointInfo.DestinationAddress, endpointInfo.LocalAddress);

		if (!_connectionPool.TryGetValue(key, out var pooled))
			return default;

		if (ShouldEvictBeforeUse(pooled))
		{
			EvictFromPool(key, pooled);
			_ = pooled.CloseAsync(DoQErrorCode.NoError);
			return default;
		}

		if (pooled.ConnectTask.IsCompletedSuccessfully)
		{
			var conn = pooled.ConnectTask.Result;
			if (conn == null || _disposed || pooled.IsInvalidated)
			{
				EvictFromPool(key, pooled);
				if (conn != null)
					_ = pooled.CloseAsync(DoQErrorCode.NoError);
				return default;
			}

			int timeoutMs = Volatile.Read(ref _lastQueryTimeoutMs);
			return new ValueTask<IClientConnection?>(pooled.RentConnection(this, conn, timeoutMs));
		}

		return AwaitPooledConnectionAsync(key, pooled, token);
	}

	private async ValueTask<IClientConnection?> AwaitPooledConnectionAsync(PoolKey key, PooledQuicConnection pooled, CancellationToken token)
	{
		try
		{
			var conn = await pooled.ConnectTask.WaitAsync(token).ConfigureAwait(false);
			if (conn == null || _disposed || pooled.IsInvalidated)
			{
				EvictFromPool(key, pooled);
				if (conn != null)
					_ = pooled.CloseAsync(DoQErrorCode.NoError);
				return null;
			}

			int timeoutMs = Volatile.Read(ref _lastQueryTimeoutMs);
			return pooled.RentConnection(this, conn, timeoutMs);
		}
		catch
		{
			EvictFromPool(key, pooled);
			return null;
		}
	}

	private bool ShouldEvictBeforeUse(PooledQuicConnection pooled)
	{
		if (pooled.IsInvalidated)
			return true;

		if (pooled.ConnectTask.IsFaulted || pooled.ConnectTask.IsCanceled)
			return true;

		if (pooled.ConnectTask.IsCompletedSuccessfully && pooled.ConnectTask.Result == null)
			return true;

		TimeSpan idle = IdleTimeout;
		if (idle > TimeSpan.Zero && pooled.ActiveStreamCount == 0)
		{
			long thresholdMs = Math.Max(50, (long) (idle.TotalMilliseconds * 0.9));
			if (pooled.IdleMilliseconds >= thresholdMs)
				return true;
		}

		return false;
	}

	private PooledQuicConnection CreatePooledConnection(PoolKey key, int connectTimeoutMs)
	{
		var holder = new PooledQuicConnection(key);
		holder.StartConnect(async () =>
		{
			CancellationTokenSource? connectCts = null;
			QuicConnection? connection = null;
			try
			{
				connectCts = CancellationTokenSource.CreateLinkedTokenSource(_disposeCts.Token);
				if (connectTimeoutMs > 0)
					connectCts.CancelAfter(connectTimeoutMs);

				var connOptions = new QuicClientConnectionOptions
				{
					DefaultStreamErrorCode = (long) DoQErrorCode.RequestCancelled,
					DefaultCloseErrorCode = (long) DoQErrorCode.NoError,
					// RFC 9250 Section 3.4 & 4.3.3: server-initiated transactions are prohibited.
					MaxInboundBidirectionalStreams = 0,
					MaxInboundUnidirectionalStreams = 0,
					IdleTimeout = IdleTimeout > TimeSpan.Zero ? IdleTimeout : Timeout.InfiniteTimeSpan,
					ClientAuthenticationOptions = _sslOptions,
					RemoteEndPoint = new IPEndPoint(key.RemoteAddress, _port)
				};

				if (!key.LocalAddress.Equals(IPAddress.Any) && !key.LocalAddress.Equals(IPAddress.IPv6Any))
				{
					connOptions.LocalEndPoint = new IPEndPoint(key.LocalAddress, 0);
				}

				connection = await QuicConnection.ConnectAsync(connOptions, connectCts.Token).ConfigureAwait(false);

				if (_disposed)
				{
					await SafeCloseAndDisposeAsync(connection, DoQErrorCode.NoError).ConfigureAwait(false);
					return null;
				}

				// RFC 9250 Section 4.1: negotiated ALPN MUST be "doq"
				if (connection.NegotiatedApplicationProtocol != _doqProtocol)
				{
					holder.IsProtocolOrFatalFailure = true;
					await SafeCloseAndDisposeAsync(connection, DoQErrorCode.ProtocolError).ConfigureAwait(false);
					return null;
				}

				holder.SetConnected(connection);
				_ = MonitorConnectionAsync(holder, connection);
				return connection;
			}
			catch (Exception ex)
			{
				if (!_disposed)
				{
					Debug.WriteLine($"[DoQ] QUIC client connect failed: {ex}");
					Trace.TraceError($"[DoQ] QUIC client connect failed: {ex}");
				}

				if (connection != null)
					await SafeDisposeAsync(connection).ConfigureAwait(false);

				holder.IsProtocolOrFatalFailure = true;
				holder.MarkInvalidated();
				EvictFromPool(key, holder);
				return null;
			}
			finally
			{
				connectCts?.Dispose();
			}
		});

		return holder;
	}

	private async Task MonitorConnectionAsync(PooledQuicConnection pooled, QuicConnection connection)
	{
		try
		{
			while (!_disposed && !pooled.IsInvalidated)
			{
				// With MaxInbound*Streams = 0, AcceptInboundStreamAsync blocks until connection closes
				// or throws if the peer somehow opens a stream or closes the connection.
				var unexpectedStream = await connection.AcceptInboundStreamAsync(_disposeCts.Token).ConfigureAwait(false);
				_ = SafeDisposeStreamAsync(unexpectedStream);
				await AbortPooledConnectionAsync(pooled, DoQErrorCode.ProtocolError).ConfigureAwait(false);
				break;
			}
		}
		catch (InvalidOperationException)
		{
			// Some MsQuic/platform builds disallow AcceptInboundStreamAsync when MaxInbound*Streams == 0;
			// connection liveness is still handled on SendAsync/ReceiveAsync.
		}
		catch
		{
			pooled.MarkInvalidated();
			EvictFromPool(pooled.Key, pooled);
		}
	}

	internal void EvictFromPool(PoolKey key, PooledQuicConnection pooled)
	{
		_connectionPool.TryRemove(new KeyValuePair<PoolKey, PooledQuicConnection>(key, pooled));
	}

	internal async Task AbortPooledConnectionAsync(PooledQuicConnection pooled, DoQErrorCode errorCode)
	{
		pooled.MarkInvalidated();
		EvictFromPool(pooled.Key, pooled);
		await pooled.CloseAsync(errorCode).ConfigureAwait(false);
	}

	private static async Task SafeCloseAndDisposeAsync(QuicConnection connection, DoQErrorCode errorCode)
	{
		try
		{
			await connection.CloseAsync((long) errorCode).ConfigureAwait(false);
		}
		catch
		{
			// ignored
		}

		await SafeDisposeAsync(connection).ConfigureAwait(false);
	}

	private static async Task SafeDisposeAsync(QuicConnection connection)
	{
		try
		{
			await connection.DisposeAsync().ConfigureAwait(false);
		}
		catch
		{
			// ignored
		}
	}

	private static async Task SafeDisposeStreamAsync(QuicStream stream)
	{
		try
		{
			await stream.DisposeAsync().ConfigureAwait(false);
		}
		catch
		{
			// ignored
		}
	}

	public void Dispose()
	{
		if (_disposed)
			return;

		_disposed = true;
		_disposeCts.Cancel();

		foreach (var kvp in _connectionPool)
		{
			if (_connectionPool.TryRemove(kvp.Key, out var pooled))
			{
				_ = pooled.CloseAsync(DoQErrorCode.NoError);
			}
		}

		GC.SuppressFinalize(this);
	}

	internal readonly record struct PoolKey(IPAddress RemoteAddress, IPAddress LocalAddress);

	internal sealed class PooledQuicConnection
	{
		private const int MaxPooledClientConnections = 64;

		private long _lastActivityTicks = Environment.TickCount64;
		private int _invalidated;
		private int _closed;
		private int _activeStreamCount;
		private int _unsolicitedResetCount;
		private QuicConnection? _connection;
		private readonly ConcurrentQueue<QuicClientConnection> _connectionItemPool = new();
		private int _connectionItemPoolCount;

		public PoolKey Key { get; }
		public Task<QuicConnection?> ConnectTask { get; private set; } = null!;
		public IPEndPoint? LocalEndPoint { get; private set; }
		public IPEndPoint? RemoteEndPoint { get; private set; }
		public bool IsProtocolOrFatalFailure { get; set; }

		public bool IsInvalidated => Volatile.Read(ref _invalidated) != 0;
		public int ActiveStreamCount => Volatile.Read(ref _activeStreamCount);
		public long IdleMilliseconds => Environment.TickCount64 - Volatile.Read(ref _lastActivityTicks);

		public PooledQuicConnection(PoolKey key)
		{
			Key = key;
		}

		public void StartConnect(Func<Task<QuicConnection?>> connectFactory)
		{
			ConnectTask = Task.Run(connectFactory);
		}

		public void SetConnected(QuicConnection connection)
		{
			_connection = connection;
			try
			{
				LocalEndPoint = (IPEndPoint) connection.LocalEndPoint;
			}
			catch
			{
				LocalEndPoint = new IPEndPoint(IPAddress.Any, 0);
			}
			try
			{
				RemoteEndPoint = (IPEndPoint) connection.RemoteEndPoint;
			}
			catch
			{
				RemoteEndPoint = new IPEndPoint(Key.RemoteAddress, 0);
			}
			TouchActivity();
		}

		public void TouchActivity()
		{
			Volatile.Write(ref _lastActivityTicks, Environment.TickCount64);
		}

		public void IncrementStreams() => Interlocked.Increment(ref _activeStreamCount);
		public void DecrementStreams() => Interlocked.Decrement(ref _activeStreamCount);

		public int IncrementUnsolicitedResets() => Interlocked.Increment(ref _unsolicitedResetCount);
		public void ResetUnsolicitedResets() => Interlocked.Exchange(ref _unsolicitedResetCount, 0);

		public void MarkInvalidated()
		{
			Interlocked.Exchange(ref _invalidated, 1);
		}

		public QuicClientConnection RentConnection(QuicClientTransport transport, QuicConnection connection, int queryTimeout)
		{
			if (_connectionItemPool.TryDequeue(out var item))
			{
				Interlocked.Decrement(ref _connectionItemPoolCount);
				item.ResetForReuse(queryTimeout);
				return item;
			}

			return new QuicClientConnection(transport, this, connection, queryTimeout);
		}

		public bool TryReturnConnection(QuicClientConnection item)
		{
			if (IsInvalidated || Interlocked.Increment(ref _connectionItemPoolCount) > MaxPooledClientConnections)
			{
				Interlocked.Decrement(ref _connectionItemPoolCount);
				return false;
			}

			_connectionItemPool.Enqueue(item);
			return true;
		}

		public async Task CloseAsync(DoQErrorCode errorCode)
		{
			MarkInvalidated();
			if (Interlocked.Exchange(ref _closed, 1) != 0)
				return;

			while (_connectionItemPool.TryDequeue(out var pooledItem))
			{
				Interlocked.Decrement(ref _connectionItemPoolCount);
				pooledItem.DisposePermanent();
			}

			QuicConnection? conn = _connection;
			if (conn == null)
			{
				try
				{
					conn = await ConnectTask.ConfigureAwait(false);
				}
				catch
				{
					return;
				}
			}

			if (conn != null)
				await SafeCloseAndDisposeAsync(conn, errorCode).ConfigureAwait(false);
		}
	}

	internal sealed class QuicClientConnection : IClientConnection, IPooledReconnectHint, IValueTaskClientConnection
	{
		private readonly QuicClientTransport _transport;
		private readonly PooledQuicConnection _pooled;
		private readonly QuicConnection _connection;
		private readonly IPEndPoint _remoteEndpoint;
		private readonly IPEndPoint _localEndpoint;
		private readonly byte[] _lenScratch = new byte[2];

		private int _queryTimeout;
		private DnsReceivedRawPackage? _reusableResponsePackage;
		private CancellationTokenSource? _requestCts;
		private CancellationTokenRegistration _disposeCtsReg;
		private CancellationTokenRegistration _externalCtsReg;
		private bool _requestTokenPrepared;
		private bool _externalTokenLinked;
		private int _peerSentStopSending;
		private bool _writesClosedHooked;

		private QuicStream? _stream;
		private ushort _originalTxId;
		private bool _streamRegistered;
		private bool _streamReadsCompleted;
		private volatile bool _streamAborted;
		private volatile bool _protocolError;
		private bool _receivedAnyXfrChunk;
		private int _disposed;

		public IClientTransport Transport => _transport;
		public bool IsFaulty { get; private set; }
		public bool ShouldReconnectOnFailure => _pooled.IsInvalidated && !_protocolError;

		public QuicClientConnection(
			QuicClientTransport transport,
			PooledQuicConnection pooled,
			QuicConnection connection,
			int queryTimeout)
		{
			_transport = transport;
			_pooled = pooled;
			_connection = connection;
			_queryTimeout = queryTimeout > 0 ? queryTimeout : 5000;
			_remoteEndpoint = pooled.RemoteEndPoint ?? new IPEndPoint(pooled.Key.RemoteAddress, transport._port);
			_localEndpoint = pooled.LocalEndPoint ?? new IPEndPoint(IPAddress.Any, 0);
		}

		internal void ResetForReuse(int queryTimeout)
		{
			_queryTimeout = queryTimeout > 0 ? queryTimeout : 5000;
			IsFaulty = false;
			_peerSentStopSending = 0;
			_writesClosedHooked = false;
			_requestTokenPrepared = false;
			_externalTokenLinked = false;
			_stream = null;
			_originalTxId = 0;
			_streamRegistered = false;
			_streamReadsCompleted = false;
			_streamAborted = false;
			_protocolError = false;
			_receivedAnyXfrChunk = false;
			if (_reusableResponsePackage != null)
				_reusableResponsePackage.PreParsedMessage = null;
			Volatile.Write(ref _disposed, 0);
		}

		private CancellationToken GetOrCreateRequestToken(CancellationToken externalToken)
		{
			if (!_requestTokenPrepared)
			{
				_requestTokenPrepared = true;
				var cts = _requestCts;
				if (cts == null || !cts.TryReset())
				{
					cts?.Dispose();
					cts = new CancellationTokenSource();
					_requestCts = cts;
				}

				_disposeCtsReg = _transport._disposeCts.Token.UnsafeRegister(
					static state => ((CancellationTokenSource) state!).Cancel(),
					cts);
				if (externalToken.CanBeCanceled)
				{
					_externalTokenLinked = true;
					_externalCtsReg = externalToken.UnsafeRegister(
						static state => ((CancellationTokenSource) state!).Cancel(),
						cts);
				}
			}
			else if (externalToken.CanBeCanceled && !_externalTokenLinked)
			{
				_externalTokenLinked = true;
				_externalCtsReg = externalToken.UnsafeRegister(
					static state => ((CancellationTokenSource) state!).Cancel(),
					_requestCts!);
			}

			_requestCts!.CancelAfter(_queryTimeout);
			return _requestCts.Token;
		}

		public Task<bool> SendAsync(DnsRawPackage package, CancellationToken token = default)
			=> SendValueTaskAsync(package, token).AsTask();

		public async ValueTask<bool> SendValueTaskAsync(DnsRawPackage package, CancellationToken token = default)
		{
			if (Volatile.Read(ref _disposed) != 0 || _pooled.IsInvalidated)
			{
				MarkFaulty();
				return false;
			}

			byte[]? wirePacket = DoQMessageHelper.PrepareOutboundFramedPacketRented(package, isQuery: true, _transport.EnablePadding, out _originalTxId, out int framedLength);
			if (wirePacket == null)
			{
				MarkFaulty();
				return false;
			}

			try
			{
				var requestToken = GetOrCreateRequestToken(token);

				_stream = await _connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, requestToken).ConfigureAwait(false);
				_pooled.IncrementStreams();
				_streamRegistered = true;

				await _stream.WriteAsync(wirePacket.AsMemory(0, framedLength), completeWrites: true, requestToken).ConfigureAwait(false);
				if (_stream.WritesClosed.IsFaulted &&
				    _stream.WritesClosed.Exception?.InnerException is QuicException wqe &&
				    wqe.QuicError == QuicError.StreamAborted)
				{
					_streamAborted = true;
					_protocolError = true;
					await _transport.AbortPooledConnectionAsync(_pooled, DoQErrorCode.ProtocolError).ConfigureAwait(false);
					MarkFaulty();
					return false;
				}
				return true;
			}
			catch (QuicException qe)
			{
				await HandleQuicExceptionAsync(qe, isDuringWrite: true).ConfigureAwait(false);
				MarkFaulty();
				return false;
			}
			catch (ObjectDisposedException)
			{
				_pooled.MarkInvalidated();
				_transport.EvictFromPool(_pooled.Key, _pooled);
				MarkFaulty();
				return false;
			}
			catch (OperationCanceledException)
			{
				if (_stream != null &&
				    _stream.WritesClosed.IsFaulted &&
				    _stream.WritesClosed.Exception?.InnerException is QuicException wqe &&
				    wqe.QuicError == QuicError.StreamAborted)
				{
					_streamAborted = true;
					_protocolError = true;
					await _transport.AbortPooledConnectionAsync(_pooled, DoQErrorCode.ProtocolError).ConfigureAwait(false);
					MarkFaulty();
					return false;
				}

				AbortCurrentStream(QuicAbortDirection.Both, DoQErrorCode.RequestCancelled);
				MarkFaulty();
				return false;
			}
			catch
			{
				MarkFaulty();
				return false;
			}
			finally
			{
				ArrayPool<byte>.Shared.Return(wirePacket);
			}
		}

		public Task<DnsReceivedRawPackage?> ReceiveAsync(DnsMessageIdentification identification, CancellationToken token = default)
			=> ReceiveValueTaskAsync(identification, token).AsTask();

		public async ValueTask<DnsReceivedRawPackage?> ReceiveValueTaskAsync(DnsMessageIdentification identification, CancellationToken token = default)
		{
			if (_stream == null || Volatile.Read(ref _disposed) != 0)
				return null;

			bool receivedCompleteResponse = false;
			byte[]? fullBuf = null;
			bool handedOffBuffer = false;

			try
			{
				var readToken = GetOrCreateRequestToken(token);
				if (!_writesClosedHooked && !_stream.WritesClosed.IsCompletedSuccessfully)
				{
					_writesClosedHooked = true;
					_ = _stream.WritesClosed.ContinueWith((t, state) =>
					{
						var self = (QuicClientConnection) state!;
						if (!self._streamAborted && t.IsFaulted && t.Exception?.InnerException is QuicException wqe && wqe.QuicError == QuicError.StreamAborted)
						{
							Interlocked.Exchange(ref self._peerSentStopSending, 1);
							try { self._requestCts?.Cancel(); } catch { }
						}
					}, this, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
				}

				int lengthRead = await ReadAtMostOrExactNoAbortAsync(_stream, _lenScratch.AsMemory(0, 2), readToken).ConfigureAwait(false);
				if (lengthRead < 2)
				{
					// RFC 9250 Section 4.3.3: premature STREAM FIN before response (or before all expected responses)
					await FailProtocolErrorAsync().ConfigureAwait(false);
					return null;
				}

				int length = BinaryPrimitives.ReadUInt16BigEndian(_lenScratch.AsSpan(0, 2));
				if (length < DoQMessageHelper.MinimumDnsMessageLength)
				{
					await FailProtocolErrorAsync().ConfigureAwait(false);
					return null;
				}

				fullBuf = ArrayPool<byte>.Shared.Rent(length + 2);
				fullBuf[0] = _lenScratch[0];
				fullBuf[1] = _lenScratch[1];

				int payloadRead = await ReadAtMostOrExactNoAbortAsync(_stream, fullBuf.AsMemory(2, length), readToken).ConfigureAwait(false);
				if (payloadRead != length)
				{
					// RFC 9250 Section 4.3.3: STREAM FIN before receiving all bytes indicated in 2-octet length
					await FailProtocolErrorAsync().ConfigureAwait(false);
					return null;
				}

				// Validate wire DNS structure, Message ID == 0, and absence of edns-tcp-keepalive
				var validation = DoQMessageHelper.ValidateWireMessage(fullBuf.AsSpan(2, length), requireZeroMessageId: true);
				if (!validation.IsValid || validation.HasTcpKeepAlive)
				{
					await FailProtocolErrorAsync().ConfigureAwait(false);
					return null;
				}

				bool expectMoreResponses = false;
				DnsMessageBase? parsedMessage = null;
				try
				{
					parsedMessage = DnsMessageBase.CreateByFlag(new ArraySegment<byte>(fullBuf, 2, length), null, null);
				}
				catch
				{
					await FailProtocolErrorAsync().ConfigureAwait(false);
					return null;
				}

				if (identification.Question?.RecordType is RecordType.Axfr or RecordType.Ixfr)
				{
					expectMoreResponses = parsedMessage.IsNextMessageWaiting(_receivedAnyXfrChunk);
				}

				if (expectMoreResponses)
				{
					_receivedAnyXfrChunk = true;
				}
				else
				{
					// RFC 9250 Section 4.2 & 4.3.3: verify server sent STREAM FIN and no extra responses/bytes
					receivedCompleteResponse = true;
					int extra = await ReadOnceNoAbortAsync(_stream, _lenScratch.AsMemory(0, 1), readToken).ConfigureAwait(false);
					if (extra != 0)
					{
						await FailProtocolErrorAsync().ConfigureAwait(false);
						return null;
					}
					_streamReadsCompleted = true;
				}

				// Restore caller's TransactionID so DnsClientBase / ValidateResponse correlates cleanly
				BinaryPrimitives.WriteUInt16BigEndian(fullBuf.AsSpan(2, 2), _originalTxId);
				if (parsedMessage != null)
					parsedMessage.TransactionID = _originalTxId;
				_pooled.TouchActivity();
				_pooled.ResetUnsolicitedResets();

				handedOffBuffer = true;
				var responsePkg = _reusableResponsePackage;
				if (responsePkg == null)
				{
					responsePkg = new DnsReceivedRawPackage(fullBuf, length, _remoteEndpoint, _localEndpoint, isPooled: true);
					_reusableResponsePackage = responsePkg;
				}
				else
				{
					responsePkg.ResetPooled(fullBuf, length, _remoteEndpoint, _localEndpoint);
				}

				responsePkg.PreParsedMessage = parsedMessage is { TSigOptions: null } ? parsedMessage : null;
				return responsePkg;
			}
			catch (QuicException qe)
			{
				await HandleQuicExceptionAsync(qe, isDuringWrite: false).ConfigureAwait(false);
				MarkFaulty();
				return null;
			}
			catch (ObjectDisposedException)
			{
				_pooled.MarkInvalidated();
				_transport.EvictFromPool(_pooled.Key, _pooled);
				MarkFaulty();
				return null;
			}
			catch (OperationCanceledException)
			{
				if (Volatile.Read(ref _peerSentStopSending) != 0 ||
				    (receivedCompleteResponse && !token.IsCancellationRequested && !_transport._disposed))
				{
					// RFC 9250 Section 4.3.3: server sent STOP_SENDING or failed to send STREAM FIN -> Protocol Error
					await FailProtocolErrorAsync().ConfigureAwait(false);
					return null;
				}

				// RFC 9250 Section 4.3.1: client MUST issue STOP_SENDING with DOQ_REQUEST_CANCELLED (0x3)
				AbortCurrentStream(QuicAbortDirection.Read, DoQErrorCode.RequestCancelled);
				MarkFaulty();
				return null;
			}
			catch
			{
				MarkFaulty();
				return null;
			}
			finally
			{
				if (!handedOffBuffer && fullBuf != null)
					ArrayPool<byte>.Shared.Return(fullBuf);
			}
		}

		private async Task FailProtocolErrorAsync()
		{
			_streamAborted = true;
			_protocolError = true;
			MarkFaulty();
			await _transport.AbortPooledConnectionAsync(_pooled, DoQErrorCode.ProtocolError).ConfigureAwait(false);
		}

		private async Task HandleQuicExceptionAsync(QuicException qe, bool isDuringWrite)
		{
			switch (qe.QuicError)
			{
				case QuicError.StreamAborted:
					_streamAborted = true;
					// RFC 9250 Section 4.3.3: receiving STOP_SENDING on client write side is a protocol error
					if (isDuringWrite)
					{
						_protocolError = true;
						await _transport.AbortPooledConnectionAsync(_pooled, DoQErrorCode.ProtocolError).ConfigureAwait(false);
						break;
					}

					// Server sent RESET_STREAM (e.g. DOQ_INTERNAL_ERROR 0x1). Normalize unknown codes to UnspecifiedError (0x5).
					_ = DoQErrorCodeExtensions.Normalize(qe.ApplicationErrorCode ?? (long) DoQErrorCode.UnspecifiedError);
					int resets = _pooled.IncrementUnsolicitedResets();
					if (_transport.MaxUnsolicitedStreamResetsPerConnection > 0 && resets >= _transport.MaxUnsolicitedStreamResetsPerConnection)
					{
						_protocolError = true;
						await _transport.AbortPooledConnectionAsync(_pooled, DoQErrorCode.ProtocolError).ConfigureAwait(false);
					}
					break;

				case QuicError.OperationAborted:
					if (_pooled.IsInvalidated || _transport._disposed)
					{
						_pooled.MarkInvalidated();
						_transport.EvictFromPool(_pooled.Key, _pooled);
					}
					break;

				default:
					// Connection-level failure (ConnectionIdle, ConnectionAborted, ConnectionRefused, etc.)
					_pooled.MarkInvalidated();
					_transport.EvictFromPool(_pooled.Key, _pooled);
					break;
			}
		}

		private void AbortCurrentStream(QuicAbortDirection direction, DoQErrorCode errorCode)
		{
			_streamAborted = true;
			var stream = _stream;
			if (stream != null)
			{
				try
				{
					stream.Abort(direction, (long) errorCode);
				}
				catch
				{
					// ignored
				}
			}
		}

		private static ValueTask<int> ReadOnceNoAbortAsync(Stream stream, Memory<byte> buffer, CancellationToken token)
		{
			ValueTask<int> readVt = stream.ReadAsync(buffer, CancellationToken.None);
			if (readVt.IsCompleted)
				return readVt;

			Task<int> readTask = readVt.AsTask();
			ObserveExceptions(readTask);
			return new ValueTask<int>(readTask.WaitAsync(token));
		}

		private static async ValueTask<int> ReadAtMostOrExactNoAbortAsync(Stream stream, Memory<byte> buffer, CancellationToken token)
		{
			int totalRead = 0;
			while (totalRead < buffer.Length)
			{
				int read = await ReadOnceNoAbortAsync(stream, buffer.Slice(totalRead), token).ConfigureAwait(false);
				if (read == 0)
					return totalRead;

				totalRead += read;
			}

			return totalRead;
		}

		private static void ObserveExceptions(Task task)
		{
			if (task.IsCompleted)
			{
				_ = task.Exception;
				return;
			}

			_ = task.ContinueWith(
				static t => _ = t.Exception,
				CancellationToken.None,
				TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
				TaskScheduler.Default);
		}

		public void RestartIdleTimeout(TimeSpan? timeout)
		{
			// RFC 9250 Section 5.5.2: edns-tcp-keepalive is ignored/prohibited on DoQ
		}

		public void MarkFaulty()
		{
			IsFaulty = true;
		}

		public void Dispose()
		{
			if (Interlocked.Exchange(ref _disposed, 1) != 0)
				return;

			_externalCtsReg.Dispose();
			_externalCtsReg = default;
			_disposeCtsReg.Dispose();
			_disposeCtsReg = default;
			try
			{
				_requestCts?.CancelAfter(Timeout.Infinite);
			}
			catch (ObjectDisposedException)
			{
				// ignored
			}

			bool canReuse = !IsFaulty && !_protocolError && !_streamAborted && !_pooled.IsInvalidated;
			var stream = _stream;
			_stream = null;
			if (stream != null)
			{
				if (!_streamReadsCompleted && !_streamAborted)
				{
					canReuse = false;
					try
					{
						stream.Abort(QuicAbortDirection.Read, (long) DoQErrorCode.RequestCancelled);
					}
					catch
					{
						// ignored
					}
				}

				if (_writesClosedHooked && !stream.WritesClosed.IsCompleted)
					canReuse = false;

				if (_streamRegistered)
					_pooled.DecrementStreams();

				_ = SafeDisposeStreamAsync(stream);
			}

			if (canReuse && _pooled.TryReturnConnection(this))
				return;

			DisposePermanent();
		}

		internal void DisposePermanent()
		{
			_externalCtsReg.Dispose();
			_externalCtsReg = default;
			_disposeCtsReg.Dispose();
			_disposeCtsReg = default;
			_requestCts?.Dispose();
			_requestCts = null;
			_reusableResponsePackage = null;
		}
	}
}
