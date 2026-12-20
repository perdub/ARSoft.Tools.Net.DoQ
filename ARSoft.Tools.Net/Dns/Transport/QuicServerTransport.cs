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
using System.Threading.Channels;
using System.Threading.Tasks;
using CommunityToolkit.HighPerformance.Buffers;

namespace ARSoft.Tools.Net.Dns;

/// <summary>
///   A server transport using DNS over Dedicated QUIC Connections (DoQ, RFC 9250).
/// </summary>
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
[SupportedOSPlatform("windows")]
public class QuicServerTransport : IServerTransport, IValueTaskServerTransport, IServerTransportExceptionSource
{
	/// <summary>
	///   The default UDP port for DoQ communication (RFC 9250 Section 4.1.1).
	/// </summary>
	public const int DEFAULT_PORT = 853;

	private static readonly SslApplicationProtocol _doqProtocol = new(DoQMessageHelper.DoqAlpn);
	private static int _activeStreamsCount;

	/// <summary>
	///   Current number of active inbound QUIC streams across all server transport instances.
	/// </summary>
	public static int ActiveStreamsCount => Volatile.Read(ref _activeStreamsCount);

	private readonly IPEndPoint _endpoint;
	private readonly QuicServerConnectionOptions _options;
	private readonly int _timeoutMilliseconds;
	private readonly ConcurrentDictionary<QuicConnection, byte> _activeConnections = new();
	private int _instanceActiveStreams;

	private QuicListener? _listener;
	private Channel<QuicServerConnection> _connectionQueue = Channel.CreateUnbounded<QuicServerConnection>();
	private CancellationTokenSource _cts = new();
	private Task? _acceptLoopTask;
	private int _closed;
	private Action<Exception>? _dnsServerExceptionHandler;

	/// <summary>
	///   Fired when an incoming QUIC connection accept or TLS/ALPN handshake fails.
	/// </summary>
	public event EventHandler<ExceptionEventArgs>? AcceptException;

	event Action<Exception>? IServerTransportExceptionSource.ExceptionThrown
	{
		add => _dnsServerExceptionHandler += value;
		remove => _dnsServerExceptionHandler -= value;
	}

	public ushort DefaultAllowedResponseSize => ushort.MaxValue;
	public bool SupportsMultipleResponses => true;
	public bool AllowTruncatedResponses => false;
	public TransportProtocol TransportProtocol => TransportProtocol.Quic;

	/// <summary>
	///   Current number of active inbound QUIC streams for this server transport instance.
	/// </summary>
	public int CurrentActiveStreams => Volatile.Read(ref _instanceActiveStreams);

	/// <summary>
	///   The actual local endpoint the listener is bound to (useful when binding to port 0).
	/// </summary>
	public IPEndPoint? LocalEndPoint => _listener?.LocalEndPoint;

	/// <summary>
	///   Enables RFC 7830 / RFC 8467 EDNS(0) padding (468-octet blocks) on outbound responses when not TSIG-signed.
	///   Enabled by default per RFC 9250 Section 5.4.
	/// </summary>
	public bool EnablePadding { get; set; } = true;

	/// <summary>
	///   QUIC connection idle timeout advertised by the server (RFC 9250 Section 4.4).
	/// </summary>
	public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromSeconds(30);

	/// <summary>
	///   Maximum number of dangling (incomplete / missing FIN) streams allowed per connection before closing it (RFC 9250 Section 4.2).
	/// </summary>
	public int MaxDanglingStreamsPerConnection { get; set; } = 64;

	/// <summary>
	///   Maximum number of stream cancellations allowed per connection before closing with DOQ_EXCESSIVE_LOAD (RFC 9250 Section 4.3.1).
	///   0 disables the limit.
	/// </summary>
	public int MaxStreamCancellationsPerConnection { get; set; } = 0;

	public QuicServerTransport(IPAddress bindAddress, SslServerAuthenticationOptions sslOptions, int maxInboundBidirectionalStreams = 32768, int timeout = 5000)
		: this(new IPEndPoint(bindAddress, DEFAULT_PORT), sslOptions, maxInboundBidirectionalStreams, timeout)
	{
	}

	public QuicServerTransport(IPEndPoint endpoint, SslServerAuthenticationOptions sslOptions, int maxInboundBidirectionalStreams = 32768, int timeout = 5000)
	{
		if (!QuicListener.IsSupported)
			throw new PlatformNotSupportedException("QUIC listener is not supported on this platform.");

		ArgumentNullException.ThrowIfNull(endpoint);
		ArgumentNullException.ThrowIfNull(sslOptions);

		if (endpoint.Port == 53)
			throw new ArgumentOutOfRangeException(nameof(endpoint), endpoint, "DoQ connections MUST NOT use UDP port 53 (RFC 9250 Section 4.1.1).");

		if (maxInboundBidirectionalStreams < 1)
			throw new ArgumentOutOfRangeException(nameof(maxInboundBidirectionalStreams));

		_endpoint = endpoint;
		_timeoutMilliseconds = timeout > 0 ? timeout : 5000;

		var clonedSslOptions = CloneServerSslOptions(sslOptions);

		_options = new QuicServerConnectionOptions
		{
			DefaultStreamErrorCode = (long) DoQErrorCode.InternalError,
			DefaultCloseErrorCode = (long) DoQErrorCode.NoError,
			MaxInboundBidirectionalStreams = maxInboundBidirectionalStreams,
			MaxInboundUnidirectionalStreams = 0,
			ServerAuthenticationOptions = clonedSslOptions
		};
	}

	private static SslServerAuthenticationOptions CloneServerSslOptions(SslServerAuthenticationOptions source)
	{
		return new SslServerAuthenticationOptions
		{
			AllowRenegotiation = source.AllowRenegotiation,
			AllowTlsResume = source.AllowTlsResume,
			ApplicationProtocols = new List<SslApplicationProtocol> { _doqProtocol },
			CertificateRevocationCheckMode = source.CertificateRevocationCheckMode,
			CipherSuitesPolicy = source.CipherSuitesPolicy,
			ClientCertificateRequired = source.ClientCertificateRequired,
			EnabledSslProtocols = SslProtocols.Tls13,
			EncryptionPolicy = source.EncryptionPolicy,
			RemoteCertificateValidationCallback = source.RemoteCertificateValidationCallback,
			ServerCertificate = source.ServerCertificate,
			ServerCertificateContext = source.ServerCertificateContext,
			ServerCertificateSelectionCallback = source.ServerCertificateSelectionCallback
		};
	}

	public void Bind()
	{
		if (Volatile.Read(ref _closed) != 0)
		{
			_cts = new CancellationTokenSource();
			_connectionQueue = Channel.CreateUnbounded<QuicServerConnection>();
			Volatile.Write(ref _closed, 0);
		}

		_options.IdleTimeout = IdleTimeout > TimeSpan.Zero ? IdleTimeout : Timeout.InfiniteTimeSpan;

		_listener = QuicListener.ListenAsync(new QuicListenerOptions
		{
			ListenEndPoint = _endpoint,
			ApplicationProtocols = new List<SslApplicationProtocol> { _doqProtocol },
			ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(_options)
		}).AsTask().GetAwaiter().GetResult();

		_acceptLoopTask = Task.Run(AcceptConnectionsLoop);
	}

	private async Task AcceptConnectionsLoop()
	{
		var ct = _cts.Token;
		var listener = _listener;
		if (listener == null)
			return;

		while (!ct.IsCancellationRequested)
		{
			QuicConnection connection;
			try
			{
				connection = await listener.AcceptConnectionAsync(ct).ConfigureAwait(false);
			}
			catch (OperationCanceledException) when (ct.IsCancellationRequested)
			{
				break;
			}
			catch (ObjectDisposedException) when (ct.IsCancellationRequested || Volatile.Read(ref _closed) != 0)
			{
				break;
			}
			catch (Exception ex)
			{
				// Handshake / ALPN / TLS errors from individual clients must not kill the accept loop
				if (ct.IsCancellationRequested)
					break;

				OnAcceptException(ex);
				continue;
			}

			_ = Task.Run(() => ProcessConnectionAsync(connection));
		}
	}

	private void OnAcceptException(Exception ex)
	{
		Debug.WriteLine($"[DoQ] QUIC accept/handshake failed: {ex}");

		var serverHandler = _dnsServerExceptionHandler;
		if (serverHandler != null)
		{
			// DnsServer.OnExceptionThrownAsync traces the error and raises DnsServer.ExceptionThrown
			try
			{
				serverHandler(ex);
			}
			catch
			{
				// Accept loop must stay alive even if an ExceptionThrown subscriber throws
			}
		}
		else
		{
			Trace.TraceError($"[DoQ] QUIC accept/handshake failed: {ex}");
		}

		var transportHandler = AcceptException;
		if (transportHandler != null)
		{
			try
			{
				transportHandler(this, new ExceptionEventArgs(ex));
			}
			catch
			{
				// Accept loop must stay alive even if an AcceptException subscriber throws
			}
		}
	}

	private async Task ProcessConnectionAsync(QuicConnection connection)
	{
		_activeConnections.TryAdd(connection, 0);
		var state = new ConnectionState(connection);

		try
		{
			if (connection.NegotiatedApplicationProtocol != _doqProtocol)
			{
				await AbortConnectionAsync(state, DoQErrorCode.ProtocolError).ConfigureAwait(false);
				return;
			}

			while (!_cts.Token.IsCancellationRequested && !state.IsAborted)
			{
				var stream = await connection.AcceptInboundStreamAsync(_cts.Token).ConfigureAwait(false);

				if (stream.Type != QuicStreamType.Bidirectional)
				{
					_ = SafeDisposeStreamAsync(stream);
					await AbortConnectionAsync(state, DoQErrorCode.ProtocolError).ConfigureAwait(false);
					break;
				}

				_ = HandleStreamAsync(stream, state);
			}
		}
		catch
		{
			// Connection closed by peer, idle timeout, or transport shutdown
		}
		finally
		{
			_activeConnections.TryRemove(connection, out _);
			await state.WaitForAbortAsync().ConfigureAwait(false);
			await SafeDisposeConnectionAsync(connection).ConfigureAwait(false);
		}
	}

	private async Task HandleStreamAsync(QuicStream stream, ConnectionState state)
	{
		Interlocked.Increment(ref _activeStreamsCount);
		Interlocked.Increment(ref _instanceActiveStreams);
		bool handedOffToServer = false;
		bool receivedCompleteMessageBytes = false;
		CancellationTokenSource? timeoutCts = null;
		byte[] scratchBuf = ArrayPool<byte>.Shared.Rent(2);
		byte[]? fullBuf = null;

		try
		{
			var shutdownToken = _cts.Token;
			timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
			timeoutCts.CancelAfter(_timeoutMilliseconds);

			int lengthRead = await ReadAtMostOrExactNoAbortAsync(stream, scratchBuf.AsMemory(0, 2), timeoutCts.Token).ConfigureAwait(false);
			if (lengthRead < 2)
			{
				// Empty stream + FIN or 1-byte length + FIN -> RFC 9250 Section 4.3.3 Protocol Error
				await AbortConnectionAsync(state, DoQErrorCode.ProtocolError).ConfigureAwait(false);
				return;
			}

			int length = BinaryPrimitives.ReadUInt16BigEndian(scratchBuf.AsSpan(0, 2));
			if (length < DoQMessageHelper.MinimumDnsMessageLength)
			{
				await AbortConnectionAsync(state, DoQErrorCode.ProtocolError).ConfigureAwait(false);
				return;
			}

			fullBuf = await ReadPayloadIncrementalRentedAsync(stream, scratchBuf, length, timeoutCts.Token).ConfigureAwait(false);
			if (fullBuf == null)
			{
				// Truncated payload + FIN -> RFC 9250 Section 4.3.3 Protocol Error
				await AbortConnectionAsync(state, DoQErrorCode.ProtocolError).ConfigureAwait(false);
				return;
			}

			receivedCompleteMessageBytes = true;

			// RFC 9250 Section 4.2 & 4.3.3: client MUST indicate STREAM FIN and MUST NOT send multiple queries on one stream
			int extra = await ReadOnceNoAbortAsync(stream, scratchBuf.AsMemory(0, 1), timeoutCts.Token).ConfigureAwait(false);
			if (extra != 0)
			{
				await AbortConnectionAsync(state, DoQErrorCode.ProtocolError).ConfigureAwait(false);
				return;
			}

			// Validate DNS wire format, Message ID == 0, absence of edns-tcp-keepalive, and valid RDATA semantics
			var validation = DoQMessageHelper.ValidateWireMessage(fullBuf.AsSpan(2, length), requireZeroMessageId: true);
			if (!validation.IsValid || validation.HasTcpKeepAlive || !DoQMessageHelper.ValidateDnsPayloadSemantics(new ArraySegment<byte>(fullBuf, 2, length), out var parsedMessage))
			{
				await AbortConnectionAsync(state, DoQErrorCode.ProtocolError).ConfigureAwait(false);
				return;
			}

			var rawPackage = new DnsReceivedRawPackage(fullBuf, length, state.RemoteEndPoint, state.LocalEndPoint, isPooled: true)
			{
				PreParsedMessage = parsedMessage is { TSigOptions: null } ? parsedMessage : null
			};
			var serverCon = new QuicServerConnection(this, state, stream, rawPackage);

			if (!_connectionQueue.Writer.TryWrite(serverCon))
			{
				handedOffToServer = true;
				serverCon.Dispose();
				return;
			}

			handedOffToServer = true;
		}
		catch (QuicException qe) when (qe.QuicError == QuicError.StreamAborted)
		{
			// RFC 9250 Section 4.3.1: client sent RESET_STREAM before STREAM FIN or cancelled via STOP_SENDING.
			// Must abandon this transaction and respond with RESET_STREAM without closing the connection
			// unless excessive cancellation limit is exceeded.
			try
			{
				stream.Abort(QuicAbortDirection.Write, (long) DoQErrorCode.RequestCancelled);
			}
			catch
			{
				// ignored
			}

			int cancels = state.IncrementCancellations();
			if (MaxStreamCancellationsPerConnection > 0 && cancels >= MaxStreamCancellationsPerConnection)
			{
				await AbortConnectionAsync(state, DoQErrorCode.ExcessiveLoad).ConfigureAwait(false);
			}
		}
		catch (OperationCanceledException) when (!_cts.Token.IsCancellationRequested)
		{
			// If complete message arrived without STREAM FIN -> Protocol Error per RFC 9250 Section 4.3.3;
			// otherwise count as dangling incomplete stream per RFC 9250 Section 4.2.
			if (receivedCompleteMessageBytes)
			{
				await AbortConnectionAsync(state, DoQErrorCode.ProtocolError).ConfigureAwait(false);
			}
			else
			{
				try
				{
					stream.Abort(QuicAbortDirection.Both, (long) DoQErrorCode.ProtocolError);
				}
				catch
				{
					// ignored
				}

				int dangling = state.IncrementDangling();
				if (MaxDanglingStreamsPerConnection > 0 && dangling >= MaxDanglingStreamsPerConnection)
				{
					await AbortConnectionAsync(state, DoQErrorCode.ProtocolError).ConfigureAwait(false);
				}
			}
		}
		catch
		{
			// Connection aborted or transport closed
		}
		finally
		{
			ArrayPool<byte>.Shared.Return(scratchBuf);
			timeoutCts?.Dispose();
			if (!handedOffToServer)
			{
				if (fullBuf != null)
					ArrayPool<byte>.Shared.Return(fullBuf);
				Interlocked.Decrement(ref _activeStreamsCount);
				Interlocked.Decrement(ref _instanceActiveStreams);
				await SafeDisposeStreamAsync(stream).ConfigureAwait(false);
			}
		}
	}

	private static async ValueTask<byte[]?> ReadPayloadIncrementalRentedAsync(QuicStream stream, byte[] lengthBuf, int expectedLength, CancellationToken token)
	{
		if (expectedLength <= 1024)
		{
			var fullBuf = ArrayPool<byte>.Shared.Rent(expectedLength + 2);
			fullBuf[0] = lengthBuf[0];
			fullBuf[1] = lengthBuf[1];
			int read = await ReadAtMostOrExactNoAbortAsync(stream, fullBuf.AsMemory(2, expectedLength), token).ConfigureAwait(false);
			if (read == expectedLength)
				return fullBuf;

			ArrayPool<byte>.Shared.Return(fullBuf);
			return null;
		}

		// Incremental read avoids pre-allocating 64KB before payload bytes arrive (Slowloris mitigation)
		using var writer = new ArrayPoolBufferWriter<byte>(Math.Min(expectedLength, 4096) + 2);
		lengthBuf.AsSpan(0, 2).CopyTo(writer.GetSpan(2));
		writer.Advance(2);

		int remaining = expectedLength;
		while (remaining > 0)
		{
			int chunkSize = Math.Min(remaining, 4096);
			Memory<byte> mem = writer.GetMemory(chunkSize);
			int read = await ReadOnceNoAbortAsync(stream, mem.Slice(0, chunkSize), token).ConfigureAwait(false);
			if (read == 0)
				return null;

			writer.Advance(read);
			remaining -= read;
		}

		byte[] resultBuf = ArrayPool<byte>.Shared.Rent(expectedLength + 2);
		writer.WrittenSpan.CopyTo(resultBuf);
		return resultBuf;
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

	private async Task AbortConnectionAsync(ConnectionState state, DoQErrorCode errorCode)
	{
		if (!state.TryMarkAborted())
			return;

		_activeConnections.TryRemove(state.Connection, out _);

		try
		{
			await state.Connection.CloseAsync((long) errorCode).ConfigureAwait(false);
		}
		catch
		{
			// ignored
		}
		finally
		{
			state.CompleteAbort();
		}

		await SafeDisposeConnectionAsync(state.Connection).ConfigureAwait(false);
	}

	private static async Task SafeDisposeConnectionAsync(QuicConnection connection)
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

	public void Close()
	{
		if (Interlocked.Exchange(ref _closed, 1) != 0)
			return;

		_cts.Cancel();
		_connectionQueue.Writer.TryComplete();

		while (_connectionQueue.Reader.TryRead(out var queued))
		{
			queued.Dispose();
		}

		var closeTasks = new List<Task>();
		foreach (var kvp in _activeConnections)
		{
			if (_activeConnections.TryRemove(kvp.Key, out _))
			{
				closeTasks.Add(CloseAndDisposeSafeAsync(kvp.Key));
			}
		}

		var listener = Interlocked.Exchange(ref _listener, null);
		if (listener != null)
		{
			try
			{
				listener.DisposeAsync().AsTask().Wait(TimeSpan.FromSeconds(2));
			}
			catch
			{
				// ignored
			}
		}

		if (closeTasks.Count > 0)
		{
			try
			{
				Task.WhenAll(closeTasks).Wait(TimeSpan.FromSeconds(2));
			}
			catch
			{
				// ignored
			}
		}

		var acceptTask = Interlocked.Exchange(ref _acceptLoopTask, null);
		if (acceptTask != null)
		{
			try
			{
				acceptTask.Wait(TimeSpan.FromSeconds(1));
			}
			catch
			{
				// ignored
			}
		}
	}

	private static async Task CloseAndDisposeSafeAsync(QuicConnection connection)
	{
		try
		{
			await connection.CloseAsync((long) DoQErrorCode.NoError).ConfigureAwait(false);
		}
		catch
		{
			// ignored
		}

		await SafeDisposeConnectionAsync(connection).ConfigureAwait(false);
	}

	int IValueTaskServerTransport.PreferredConcurrency => Math.Clamp(Environment.ProcessorCount, 2, 8);

	public Task<IServerConnection?> AcceptConnectionAsync(CancellationToken token = default)
		=> AcceptConnectionValueTaskAsync(token).AsTask();

	public ValueTask<IServerConnection?> AcceptConnectionValueTaskAsync(CancellationToken token = default)
	{
		if (Volatile.Read(ref _closed) != 0)
			return default;

		if (_connectionQueue.Reader.TryRead(out var ready))
			return new ValueTask<IServerConnection?>(ready);

		return AcceptConnectionSlowAsync(token);
	}

	private async ValueTask<IServerConnection?> AcceptConnectionSlowAsync(CancellationToken token)
	{
		if (Volatile.Read(ref _closed) != 0)
			return null;

		try
		{
			using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(token, _cts.Token);
			if (!await _connectionQueue.Reader.WaitToReadAsync(linkedCts.Token).ConfigureAwait(false))
				return null;

			return _connectionQueue.Reader.TryRead(out var connection) ? connection : null;
		}
		catch (OperationCanceledException)
		{
			return null;
		}
		catch (ChannelClosedException)
		{
			return null;
		}
		catch (ObjectDisposedException)
		{
			return null;
		}
	}

	public void Dispose()
	{
		Close();
		GC.SuppressFinalize(this);
	}

	private sealed class ConnectionState
	{
		private int _aborted;
		private int _danglingCount;
		private int _cancellationCount;
		private readonly TaskCompletionSource _abortTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);

		public QuicConnection Connection { get; }
		public IPEndPoint RemoteEndPoint { get; }
		public IPEndPoint LocalEndPoint { get; }

		public bool IsAborted => Volatile.Read(ref _aborted) != 0;

		public ConnectionState(QuicConnection connection)
		{
			Connection = connection;
			RemoteEndPoint = SafeGetEndPoint(() => (IPEndPoint) connection.RemoteEndPoint);
			LocalEndPoint = SafeGetEndPoint(() => (IPEndPoint) connection.LocalEndPoint);
		}

		private static IPEndPoint SafeGetEndPoint(Func<IPEndPoint> getter)
		{
			try
			{
				return getter();
			}
			catch
			{
				return new IPEndPoint(IPAddress.None, 0);
			}
		}

		public bool TryMarkAborted() => Interlocked.Exchange(ref _aborted, 1) == 0;
		public void CompleteAbort() => _abortTcs.TrySetResult();
		public Task WaitForAbortAsync() => IsAborted ? _abortTcs.Task : Task.CompletedTask;
		public int IncrementDangling() => Interlocked.Increment(ref _danglingCount);
		public int IncrementCancellations() => Interlocked.Increment(ref _cancellationCount);
	}

	private sealed class QuicServerConnection : IServerConnection, IValueTaskServerConnection
	{
		private readonly QuicServerTransport _transport;
		private readonly ConnectionState _state;
		private readonly QuicStream _stream;
		private readonly DnsReceivedRawPackage _query;

		private bool _hasSentAnyResponse;
		private bool _abortedOrFailed;
		private DoQErrorCode _abortCode = DoQErrorCode.InternalError;
		private int _disposed;

		public IServerTransport Transport => _transport;
		public IPEndPoint RemoteEndPoint => _query.RemoteEndpoint;
		public IPEndPoint LocalEndPoint => _query.LocalEndpoint;
		public bool CanRead { get; private set; } = true;

		public QuicServerConnection(QuicServerTransport transport, ConnectionState state, QuicStream stream, DnsReceivedRawPackage query)
		{
			_transport = transport;
			_state = state;
			_stream = stream;
			_query = query;
		}

		public Task<bool> InitializeAsync(CancellationToken token = default) => Task.FromResult(true);
		public ValueTask<bool> InitializeValueTaskAsync(CancellationToken token = default) => new(true);

		public Task<DnsReceivedRawPackage?> ReceiveAsync(CancellationToken token = default)
		{
			if (CanRead)
			{
				CanRead = false;
				return Task.FromResult<DnsReceivedRawPackage?>(_query);
			}

			return Task.FromResult<DnsReceivedRawPackage?>(null);
		}

		public ValueTask<DnsReceivedRawPackage?> ReceiveValueTaskAsync(CancellationToken token = default)
		{
			if (CanRead)
			{
				CanRead = false;
				return new ValueTask<DnsReceivedRawPackage?>(_query);
			}

			return default;
		}

		public Task<bool> SendAsync(DnsRawPackage package, CancellationToken token = default)
			=> SendValueTaskAsync(package, token).AsTask();

		public async ValueTask<bool> SendValueTaskAsync(DnsRawPackage package, CancellationToken token = default)
		{
			if (Volatile.Read(ref _disposed) != 0 || _abortedOrFailed)
				return false;

			byte[]? wirePacket = DoQMessageHelper.PrepareOutboundFramedPacketRented(package, isQuery: false, _transport.EnablePadding, out _, out int framedLength);
			if (wirePacket == null)
			{
				_abortedOrFailed = true;
				_abortCode = DoQErrorCode.InternalError;
				return false;
			}

			try
			{
				// Do NOT call CompleteWrites() here: AXFR/IXFR may call SendAsync multiple times for one query.
				// STREAM FIN is emitted once in Dispose() after all responses have been written.
				await _stream.WriteAsync(wirePacket.AsMemory(0, framedLength), token).ConfigureAwait(false);
				_hasSentAnyResponse = true;
				return true;
			}
			catch (QuicException qe) when (qe.QuicError == QuicError.StreamAborted)
			{
				_abortedOrFailed = true;
				_abortCode = DoQErrorCode.RequestCancelled;
				int cancels = _state.IncrementCancellations();
				if (_transport.MaxStreamCancellationsPerConnection > 0 && cancels >= _transport.MaxStreamCancellationsPerConnection)
				{
					_ = _transport.AbortConnectionAsync(_state, DoQErrorCode.ExcessiveLoad);
				}
				return false;
			}
			catch
			{
				_abortedOrFailed = true;
				_abortCode = DoQErrorCode.InternalError;
				return false;
			}
			finally
			{
				ArrayPool<byte>.Shared.Return(wirePacket);
			}
		}

		public void Dispose()
		{
			if (Interlocked.Exchange(ref _disposed, 1) != 0)
				return;

			_query.ReturnPooledBuffer();
			Interlocked.Decrement(ref _activeStreamsCount);
			Interlocked.Decrement(ref _transport._instanceActiveStreams);

			if (_hasSentAnyResponse && !_abortedOrFailed)
			{
				try
				{
					_stream.CompleteWrites();
				}
				catch
				{
					// ignored
				}
			}
			else
			{
				// Failed before sending any response (e.g. RefuseConnect / internal error) or stream aborted:
				// signal RESET_STREAM instead of emitting an empty 0-byte FIN.
				try
				{
					_stream.Abort(QuicAbortDirection.Write, (long) _abortCode);
				}
				catch
				{
					// ignored
				}
			}

			_ = SafeDisposeStreamAsync(_stream);
		}
	}
}
