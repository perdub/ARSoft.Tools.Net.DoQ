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

using System.Collections.Concurrent;
using System.Net;
using System.Threading;
using System.Threading.Tasks.Sources;

namespace ARSoft.Tools.Net.Dns;

/// <summary>
///   Abstract implementation of a pipelined client transport
/// </summary>
public abstract class PipelinedClientTransportBase : IClientTransport, IValueTaskClientTransport
{
	private sealed class PoolEntry
	{
		private Task<PipelinedClientConnection?>? _connectTask;

		public Task<PipelinedClientConnection?>? ConnectTask => Volatile.Read(ref _connectTask);

		public Task<PipelinedClientConnection?> GetOrStart(PipelinedClientTransportBase transport, DnsClientEndpointInfo endpointInfo, int queryTimeout)
		{
			var existing = Volatile.Read(ref _connectTask);
			if (existing != null)
				return existing;

			lock (this)
			{
				return _connectTask ??= transport.CreateConnectTask(endpointInfo, queryTimeout);
			}
		}
	}

	private readonly ConcurrentDictionary<IPAddress, PoolEntry> _pool = new();
	private readonly int _port;

	/// <summary>
	///   Gets or sets the idle timeout for pooled connections
	/// </summary>
	public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromSeconds(10);

	/// <summary>
	///   The maximum allowed size of queries in bytes
	/// </summary>
	public abstract ushort MaximumAllowedQuerySize { get; }

	/// <summary>
	///   Returns a value indicating if the transport is reliable
	/// </summary>
	public bool SupportsReliableTransfer => true;

	/// <summary>
	///   Returns a value indicating if the transport supports multicast communication
	/// </summary>
	public bool SupportsMulticastTransfer => false;

	/// <summary>
	///   Returns a value indicating if the transport supports pooled connections
	/// </summary>
	public bool SupportsPooledConnections => true;

	protected PipelinedClientTransportBase(int port)
	{
		_port = port;
	}

	/// <summary>
	///   Creates a new connection to a server
	/// </summary>
	/// <param name="endpointInfo">The endpoint to connect to</param>
	/// <param name="queryTimeout">The query timeout in milliseconds</param>
	/// <param name="token"> The token to monitor cancellation requests </param>
	/// <returns>A connection to the specified server or null, if the connection could not be established</returns>
	public Task<IClientConnection?> ConnectAsync(DnsClientEndpointInfo endpointInfo, int queryTimeout, CancellationToken token = default)
		=> ConnectValueTaskAsync(endpointInfo, queryTimeout, token).AsTask();

	ValueTask<IClientConnection?> IValueTaskClientTransport.ConnectValueTaskAsync(DnsClientEndpointInfo endpointInfo, int queryTimeout, CancellationToken token)
		=> ConnectValueTaskAsync(endpointInfo, queryTimeout, token);

	internal ValueTask<IClientConnection?> ConnectValueTaskAsync(DnsClientEndpointInfo endpointInfo, int queryTimeout, CancellationToken token = default)
	{
		if (endpointInfo.IsMulticast)
			throw new NotSupportedException("Multicast is not supported on pipelined transports");

		if (token.IsCancellationRequested)
			return ValueTask.FromCanceled<IClientConnection?>(token);

		var address = endpointInfo.DestinationAddress;
		if (_pool.TryGetValue(address, out var entry) && entry.ConnectTask is { IsCompleted: true } completedTask)
		{
			var existingCon = completedTask.IsCompletedSuccessfully ? completedTask.Result : null;
			if (existingCon == null || !existingCon.IsAlive)
			{
				_pool.TryRemove(new KeyValuePair<IPAddress, PoolEntry>(address, entry));
				existingCon?.MarkFaulty();
				entry = null;
			}
		}

		entry ??= _pool.GetOrAdd(address, static _ => new PoolEntry());
		var connectTask = entry.GetOrStart(this, endpointInfo, queryTimeout);

		if (connectTask.IsCompletedSuccessfully)
		{
			var con = connectTask.Result;
			if (con == null || !con.IsAlive)
			{
				_pool.TryRemove(new KeyValuePair<IPAddress, PoolEntry>(address, entry));
				con?.MarkFaulty();
				return new ValueTask<IClientConnection?>(result: null);
			}

			return new ValueTask<IClientConnection?>(con);
		}

		return AwaitConnectAsync(address, entry, connectTask, token);
	}

	private async ValueTask<IClientConnection?> AwaitConnectAsync(IPAddress address, PoolEntry entry, Task<PipelinedClientConnection?> connectTask, CancellationToken token)
	{
		var con = await connectTask.WaitAsync(token);
		if (con == null || !con.IsAlive)
		{
			_pool.TryRemove(new KeyValuePair<IPAddress, PoolEntry>(address, entry));
			con?.MarkFaulty();
			return null;
		}

		return con;
	}

	private async Task<PipelinedClientConnection?> CreateConnectTask(DnsClientEndpointInfo endpointInfo, int queryTimeout)
	{
		var connection = await ConnectInternalAsync(endpointInfo, queryTimeout, CancellationToken.None);
		return connection == null ? null : new PipelinedClientConnection(this, connection, endpointInfo.DestinationAddress);
	}

	protected abstract Task<IPipelineableClientConnection?> ConnectInternalAsync(DnsClientEndpointInfo endpointInfo, int queryTimeout, CancellationToken token);

	/// <summary>
	///   Gets connection from the pool
	/// </summary>
	/// <param name="endpointInfo">The endpoint of the connection</param>
	/// <param name="token"> The token to monitor cancellation requests </param>
	/// <returns>A pooled connection or null, if no connection to the specified endpoint exists in the pool</returns>
	public Task<IClientConnection?> GetPooledConnectionAsync(DnsClientEndpointInfo endpointInfo, CancellationToken token = default)
		=> GetPooledConnectionValueTaskAsync(endpointInfo, token).AsTask();

	ValueTask<IClientConnection?> IValueTaskClientTransport.GetPooledConnectionValueTaskAsync(DnsClientEndpointInfo endpointInfo, CancellationToken token)
		=> GetPooledConnectionValueTaskAsync(endpointInfo, token);

	internal ValueTask<IClientConnection?> GetPooledConnectionValueTaskAsync(DnsClientEndpointInfo endpointInfo, CancellationToken token = default)
	{
		if (!_pool.TryGetValue(endpointInfo.DestinationAddress, out var entry))
			return new ValueTask<IClientConnection?>(result: null);

		var connectTask = entry.ConnectTask;
		if (connectTask == null)
			return new ValueTask<IClientConnection?>(result: null);

		if (connectTask.IsCompleted)
		{
			var con = connectTask.IsCompletedSuccessfully ? connectTask.Result : null;
			if (con == null || !con.IsAlive)
			{
				_pool.TryRemove(new KeyValuePair<IPAddress, PoolEntry>(endpointInfo.DestinationAddress, entry));
				con?.MarkFaulty();
				return new ValueTask<IClientConnection?>(result: null);
			}

			return new ValueTask<IClientConnection?>(con);
		}

		return AwaitPooledConnectionAsync(connectTask, token);
	}

	private static async ValueTask<IClientConnection?> AwaitPooledConnectionAsync(Task<PipelinedClientConnection?> connectTask, CancellationToken token)
	{
		var con = await connectTask.WaitAsync(token);
		return con != null && con.IsAlive ? con : null;
	}

	private void RemoveFromPool(PipelinedClientConnection connection)
	{
		if (_pool.TryGetValue(connection.DestinationAddress, out var entry)
		    && entry.ConnectTask is { IsCompletedSuccessfully: true } connTask
		    && ReferenceEquals(connTask.Result, connection))
		{
			_pool.TryRemove(new KeyValuePair<IPAddress, PoolEntry>(connection.DestinationAddress, entry));
		}
	}

	public void Dispose()
	{
		foreach (var kvp in _pool)
		{
			if (_pool.TryRemove(kvp) && kvp.Value.ConnectTask is { } conTask)
			{
				if (conTask.IsCompletedSuccessfully)
				{
					conTask.Result?.MarkFaulty();
				}
				else
				{
					_ = conTask.ContinueWith(static c => c.Result?.MarkFaulty(), TaskContinuationOptions.OnlyOnRanToCompletion);
				}
			}
		}
	}

	private sealed class PipelinedClientConnection : IClientConnection, IValueTaskClientConnection
	{
		private const int MaxPooledWaiters = 32;

		private sealed class ReceiveWaiter : IValueTaskSource<DnsReceivedRawPackage?>
		{
			private ManualResetValueTaskSourceCore<DnsReceivedRawPackage?> _core;
			private PipelinedClientConnection? _owner;
			private DnsMessageIdentification? _identification;
			private CancellationToken _token;
			private CancellationTokenRegistration _ctr;
			private int _state;

			public ReceiveWaiter()
			{
				_core.RunContinuationsAsynchronously = true;
			}

			public short Version => _core.Version;

			public bool IsCompleted => Volatile.Read(ref _state) != 0;

			public void Prepare(PipelinedClientConnection owner, DnsMessageIdentification identification, CancellationToken token)
			{
				_owner = owner;
				_identification = identification;
				_token = token;
				Volatile.Write(ref _state, 0);
			}

			public void SetRegistration(CancellationTokenRegistration ctr)
			{
				_ctr = ctr;
			}

			public bool TrySetResult(DnsReceivedRawPackage? package)
			{
				if (Interlocked.CompareExchange(ref _state, 1, 0) != 0)
					return false;

				_core.SetResult(package);
				return true;
			}

			public void Cancel()
			{
				var owner = _owner;
				var id = _identification;
				if (owner != null && id != null)
				{
					owner.RemoveCanceledWaiter(id, this);
				}

				if (Interlocked.CompareExchange(ref _state, 1, 0) == 0)
				{
					_core.SetException(new OperationCanceledException(_token));
				}
			}

			public DnsReceivedRawPackage? GetResult(short token)
			{
				var owner = _owner;
				try
				{
					return _core.GetResult(token);
				}
				finally
				{
					_ctr.Dispose();
					_ctr = default;
					_owner = null;
					_identification = null;
					_token = default;
					_core.Reset();
					owner?.ReturnWaiter(this);
				}
			}

			public ValueTaskSourceStatus GetStatus(short token) => _core.GetStatus(token);

			public void OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags)
				=> _core.OnCompleted(continuation, state, token, flags);
		}

		private sealed class ReaderWakeSource : IValueTaskSource<bool>
		{
			private ManualResetValueTaskSourceCore<bool> _core;
			private bool _waiting;
			private bool _signaled;

			public ReaderWakeSource()
			{
				_core.RunContinuationsAsynchronously = true;
			}

			public ValueTask<bool> WaitLocked()
			{
				if (_signaled)
				{
					_signaled = false;
					return new ValueTask<bool>(true);
				}

				_core.Reset();
				_waiting = true;
				return new ValueTask<bool>(this, _core.Version);
			}

			public void SignalLocked(bool continueRunning = true)
			{
				if (_waiting)
				{
					_waiting = false;
					_core.SetResult(continueRunning);
				}
				else if (continueRunning)
				{
					_signaled = true;
				}
			}

			public bool GetResult(short token) => _core.GetResult(token);
			public ValueTaskSourceStatus GetStatus(short token) => _core.GetStatus(token);
			public void OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags)
				=> _core.OnCompleted(continuation, state, token, flags);
		}

		private readonly PipelinedClientTransportBase _transport;
		private readonly IPipelineableClientConnection _connection;
		internal IPAddress DestinationAddress { get; }

		private readonly SemaphoreSlim _sendLock = new(1, 1);
		private readonly Dictionary<DnsMessageIdentification, ReceiveWaiter> _receivers = new();
		private List<(DnsMessageIdentification Id, DnsReceivedRawPackage Package)>? _unmatchedResponses;
		private readonly ReaderWakeSource _wakeSource = new();
		private readonly ConcurrentStack<ReceiveWaiter> _waiterPool = new();
		private readonly CancellationTokenSource _receiveCts = new();
		private readonly CancellationToken _receiveToken;
		private readonly Timer _idleTimer;
		private long _lastActivityTicks;
		private long _idleTimeoutMs;
		private int _waiterPoolCount;
		private int _isDisposed;

		public PipelinedClientConnection(PipelinedClientTransportBase transport, IPipelineableClientConnection connection, IPAddress destinationAddress)
		{
			_transport = transport;
			_connection = connection;
			DestinationAddress = destinationAddress;
			_receiveToken = _receiveCts.Token;

			var idleTimeout = transport.IdleTimeout > TimeSpan.Zero ? transport.IdleTimeout : TimeSpan.FromSeconds(10);
			_idleTimeoutMs = Math.Max(1, (long) idleTimeout.TotalMilliseconds);
			_lastActivityTicks = Environment.TickCount64;
			_idleTimer = new Timer(static state => ((PipelinedClientConnection) state!).CheckIdle(), this, _idleTimeoutMs, _idleTimeoutMs);

			_ = Task.Run(ReceiveLoopAsync);
		}

		private void CheckIdle()
		{
			if (Volatile.Read(ref _isDisposed) != 0)
				return;

			lock (_receivers)
			{
				if (_receivers.Count > 0)
					return;
			}

			var timeoutMs = Volatile.Read(ref _idleTimeoutMs);
			if (timeoutMs <= 0)
			{
				MarkFaulty();
				return;
			}

			var elapsed = Environment.TickCount64 - Volatile.Read(ref _lastActivityTicks);
			if (elapsed >= timeoutMs)
			{
				MarkFaulty();
				return;
			}

			var remaining = Math.Max(1, timeoutMs - elapsed);
			try
			{
				_idleTimer.Change(remaining, timeoutMs);
			}
			catch (ObjectDisposedException)
			{
				// ignored
			}
		}

		public IClientTransport Transport => _transport;

		public bool IsAlive => Volatile.Read(ref _isDisposed) == 0 && _connection.IsAlive;

		public Task<bool> SendAsync(DnsRawPackage package, CancellationToken token = new())
			=> SendValueTaskAsync(package, token).AsTask();

		public ValueTask<bool> SendValueTaskAsync(DnsRawPackage package, CancellationToken token = default)
		{
			if (Volatile.Read(ref _isDisposed) != 0)
				return new ValueTask<bool>(false);

			if (_sendLock.Wait(0))
			{
				ValueTask<bool> vt;
				try
				{
					if (Volatile.Read(ref _isDisposed) != 0)
					{
						_sendLock.Release();
						return new ValueTask<bool>(false);
					}

					Volatile.Write(ref _lastActivityTicks, Environment.TickCount64);
					vt = _connection is IValueTaskClientConnection vtConn
						? vtConn.SendValueTaskAsync(package, token)
						: new ValueTask<bool>(_connection.SendAsync(package, token));
				}
				catch
				{
					_sendLock.Release();
					throw;
				}

				if (vt.IsCompleted)
				{
					_sendLock.Release();
					return vt;
				}

				return AwaitSendReleaseLockAsync(vt);
			}

			return SendSlowAsync(package, token);
		}

		private async ValueTask<bool> AwaitSendReleaseLockAsync(ValueTask<bool> sendTask)
		{
			try
			{
				return await sendTask;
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
				if (Volatile.Read(ref _isDisposed) != 0)
					return false;

				Volatile.Write(ref _lastActivityTicks, Environment.TickCount64);
				if (_connection is IValueTaskClientConnection vtConn)
					return await vtConn.SendValueTaskAsync(package, token);

				return await _connection.SendAsync(package, token);
			}
			finally
			{
				_sendLock.Release();
			}
		}

		private ReceiveWaiter RentWaiter()
		{
			if (_waiterPool.TryPop(out var waiter))
			{
				Interlocked.Decrement(ref _waiterPoolCount);
				return waiter;
			}

			return new ReceiveWaiter();
		}

		private void ReturnWaiter(ReceiveWaiter waiter)
		{
			if (Volatile.Read(ref _isDisposed) == 0 && Volatile.Read(ref _waiterPoolCount) < MaxPooledWaiters)
			{
				Interlocked.Increment(ref _waiterPoolCount);
				_waiterPool.Push(waiter);
			}
		}

		private async Task ReceiveLoopAsync()
		{
			var vtPipe = _connection as IValueTaskPipelineableClientConnection;

			try
			{
				while (!_receiveToken.IsCancellationRequested)
				{
					bool shouldWait = false;
					ValueTask<bool> wakeTask = default;
					lock (_receivers)
					{
						if (Volatile.Read(ref _isDisposed) != 0)
							break;

						if (_receivers.Count == 0)
						{
							shouldWait = true;
							wakeTask = _wakeSource.WaitLocked();
						}
					}

					if (shouldWait && !await wakeTask)
						break;

					var package = vtPipe != null
						? await vtPipe.ReceiveSingleValueTaskAsync(_receiveToken)
						: await _connection.ReceiveAsync(_receiveToken);

					if (package == null)
						break;

					DnsMessageIdentification? packageId;
					try
					{
						packageId = package.MessageIdentification;
					}
					catch
					{
						package.ReturnPooledBuffer();
						break;
					}

					ReceiveWaiter? waiter = null;
					bool buffered = false;
					Volatile.Write(ref _lastActivityTicks, Environment.TickCount64);
					lock (_receivers)
					{
						if (!_receivers.Remove(packageId, out waiter) && Volatile.Read(ref _isDisposed) == 0)
						{
							_unmatchedResponses ??= new List<(DnsMessageIdentification, DnsReceivedRawPackage)>(4);
							if (_unmatchedResponses.Count < 64)
							{
								_unmatchedResponses.Add((packageId, package));
								buffered = true;
							}
						}
					}

					if (waiter != null)
					{
						if (!waiter.TrySetResult(package))
							package.ReturnPooledBuffer();
					}
					else if (!buffered)
					{
						package.ReturnPooledBuffer();
					}
				}
			}
			catch
			{
				// Connection failure or shutdown
			}
			finally
			{
				MarkFaulty();
			}
		}

		private DnsReceivedRawPackage? TryTakeUnmatchedLocked(DnsMessageIdentification identification)
		{
			var list = _unmatchedResponses;
			if (list == null || list.Count == 0)
				return null;

			for (int i = 0; i < list.Count; i++)
			{
				if (list[i].Id.Equals(identification))
				{
					var pkg = list[i].Package;
					list.RemoveAt(i);
					return pkg;
				}
			}

			return null;
		}

		public Task<DnsReceivedRawPackage?> ReceiveAsync(DnsMessageIdentification identification, CancellationToken token = default)
			=> ReceiveValueTaskAsync(identification, token).AsTask();

		public ValueTask<DnsReceivedRawPackage?> ReceiveValueTaskAsync(DnsMessageIdentification identification, CancellationToken token = default)
		{
			if (token.IsCancellationRequested)
			{
				lock (_receivers)
				{
					TryTakeUnmatchedLocked(identification)?.ReturnPooledBuffer();
				}
				return ValueTask.FromCanceled<DnsReceivedRawPackage?>(token);
			}

			Volatile.Write(ref _lastActivityTicks, Environment.TickCount64);

			if (!token.CanBeCanceled)
			{
				ReceiveWaiter waiterFast;
				bool duplicateFast = false;

				lock (_receivers)
				{
					var early = TryTakeUnmatchedLocked(identification);
					if (early != null)
						return new ValueTask<DnsReceivedRawPackage?>(early);

					if (Volatile.Read(ref _isDisposed) != 0)
						return new ValueTask<DnsReceivedRawPackage?>(result: null);

					waiterFast = RentWaiter();
					waiterFast.Prepare(this, identification, default);
					if (!_receivers.TryAdd(identification, waiterFast))
					{
						duplicateFast = true;
					}
					else if (_receivers.Count == 1)
					{
						_wakeSource.SignalLocked(continueRunning: true);
					}
				}

				if (duplicateFast)
					waiterFast.TrySetResult(null);

				return new ValueTask<DnsReceivedRawPackage?>(waiterFast, waiterFast.Version);
			}

			lock (_receivers)
			{
				var early = TryTakeUnmatchedLocked(identification);
				if (early != null)
					return new ValueTask<DnsReceivedRawPackage?>(early);

				if (Volatile.Read(ref _isDisposed) != 0)
					return new ValueTask<DnsReceivedRawPackage?>(result: null);
			}

			var waiter = RentWaiter();
			waiter.Prepare(this, identification, token);

			CancellationTokenRegistration ctr = token.Register(static state => ((ReceiveWaiter) state!).Cancel(), waiter);

			DnsReceivedRawPackage? lateEarly = null;
			bool disposed = false;
			bool duplicateId = false;

			lock (_receivers)
			{
				lateEarly = TryTakeUnmatchedLocked(identification);
				if (lateEarly != null)
				{
					// delivered below
				}
				else if (Volatile.Read(ref _isDisposed) != 0)
				{
					disposed = true;
				}
				else if (waiter.IsCompleted || token.IsCancellationRequested)
				{
					ctr.Dispose();
					return new ValueTask<DnsReceivedRawPackage?>(waiter, waiter.Version);
				}
				else if (!_receivers.TryAdd(identification, waiter))
				{
					duplicateId = true;
				}
				else
				{
					waiter.SetRegistration(ctr);
					if (_receivers.Count == 1)
						_wakeSource.SignalLocked(continueRunning: true);
				}
			}

			if (lateEarly != null)
			{
				ctr.Dispose();
				if (!waiter.TrySetResult(lateEarly))
					lateEarly.ReturnPooledBuffer();
				return new ValueTask<DnsReceivedRawPackage?>(waiter, waiter.Version);
			}

			if (disposed || duplicateId)
			{
				ctr.Dispose();
				waiter.TrySetResult(null);
			}

			return new ValueTask<DnsReceivedRawPackage?>(waiter, waiter.Version);
		}

		private void RemoveCanceledWaiter(DnsMessageIdentification identification, ReceiveWaiter expectedWaiter)
		{
			lock (_receivers)
			{
				if (_receivers.TryGetValue(identification, out var current) && ReferenceEquals(current, expectedWaiter))
				{
					_receivers.Remove(identification);
				}
			}
		}

		public void RestartIdleTimeout(TimeSpan? timeout)
		{
			if (!timeout.HasValue)
				return;

			var newMs = timeout.Value > TimeSpan.Zero ? Math.Max(1, (long) timeout.Value.TotalMilliseconds) : 0;
			var prevMs = Interlocked.Exchange(ref _idleTimeoutMs, newMs);
			Volatile.Write(ref _lastActivityTicks, Environment.TickCount64);

			if (newMs != prevMs && Volatile.Read(ref _isDisposed) == 0)
			{
				bool hasPending;
				lock (_receivers)
					hasPending = _receivers.Count > 0;

				if (!hasPending)
				{
					var period = newMs > 0 ? newMs : 1;
					try
					{
						_idleTimer.Change(period, period);
					}
					catch (ObjectDisposedException)
					{
						// ignored
					}
				}
			}

			_connection.RestartIdleTimeout(timeout);
		}

		public bool IsFaulty => Volatile.Read(ref _isDisposed) != 0 || _connection.IsFaulty;

		public void MarkFaulty()
		{
			if (Interlocked.Exchange(ref _isDisposed, 1) != 0)
				return;

			_transport.RemoveFromPool(this);
			_receiveCts.Cancel();
			_connection.MarkFaulty();
			_idleTimer.TryDispose();
			_connection.TryDispose();

			ReceiveWaiter[]? pending = null;
			List<(DnsMessageIdentification Id, DnsReceivedRawPackage Package)>? unmatched = null;
			lock (_receivers)
			{
				_wakeSource.SignalLocked(continueRunning: false);

				if (_receivers.Count > 0)
				{
					pending = new ReceiveWaiter[_receivers.Count];
					int i = 0;
					foreach (var waiter in _receivers.Values)
						pending[i++] = waiter;
					_receivers.Clear();
				}

				if (_unmatchedResponses is { Count: > 0 })
				{
					unmatched = _unmatchedResponses;
					_unmatchedResponses = null;
				}
			}

			if (unmatched != null)
			{
				for (int i = 0; i < unmatched.Count; i++)
				{
					unmatched[i].Package.ReturnPooledBuffer();
				}
			}

			if (pending != null)
			{
				for (int i = 0; i < pending.Length; i++)
				{
					pending[i].TrySetResult(null);
				}
			}
		}

		public void Dispose()
		{
			// Do nothing as the DnsClient does Dispose the connection after each request
		}
	}
}