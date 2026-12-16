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
using System.Net.Sockets;

namespace ARSoft.Tools.Net.Dns
{
	/// <summary>
	///   <para>Recursive resolver</para>
	///   <para>
	///     Defined in
	///     <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>.
	///   </para>
	/// </summary>
	public class RecursiveDnsResolver : IDnsResolver
	{
		private sealed class ResolveContext
		{
			public int QueryCount;
			public readonly ResolveLoopProtector LoopProtector;

			public ResolveContext()
			{
				LoopProtector = new ResolveLoopProtector();
			}

			private ResolveContext(int queryCount, ResolveLoopProtector loopProtector)
			{
				QueryCount = queryCount;
				LoopProtector = loopProtector;
			}

			public ResolveContext Fork()
				=> new ResolveContext(Volatile.Read(ref QueryCount), new ResolveLoopProtector(LoopProtector));

			public void AbsorbQueryCount(ResolveContext branchA, ResolveContext branchB, int baseCount)
			{
				int deltaA = Math.Max(0, branchA.QueryCount - baseCount);
				int deltaB = Math.Max(0, branchB.QueryCount - baseCount);
				QueryCount += deltaA + deltaB;
			}
		}

		private readonly record struct InflightKey(DomainName Name, RecordType RecordType, RecordClass RecordClass, Type ResultType);

		private static readonly DnsQueryOptions _recursiveQueryOptions = new()
		{
			IsRecursionDesired = false,
			EDnsOptions = DnsQueryOptions.DefaultQueryOptions.EDnsOptions
		};

		private DnsCache _cache = new DnsCache();
		private NameserverCache _nameserverCache = new NameserverCache();
		private readonly IClientTransport[] _transports;
		private readonly ResolverServerTracker _serverTracker = new();
		private readonly DnsClient _client;
		private readonly ConcurrentDictionary<InflightKey, Lazy<Task<object>>> _inflightQueries = new();
		private readonly bool _hasLoopbackIPv6Hint;

		private readonly IResolverHintStore _resolverHintStore;

		/// <summary>
		///   Provides a new instance with custom root server hints
		/// </summary>
		/// <param name="resolverHintStore"> The resolver hint store with the IP addresses of the root server hints</param>
		public RecursiveDnsResolver(IResolverHintStore? resolverHintStore = null)
			: this(resolverHintStore, new IClientTransport[] { new UdpClientTransport(), new TcpClientTransport() })
		{
		}

		internal RecursiveDnsResolver(IResolverHintStore? resolverHintStore, IClientTransport[] transports)
		{
			_resolverHintStore = resolverHintStore ?? new StaticResolverHintStore();
			_transports = transports;
			_hasLoopbackIPv6Hint = ResolverServerTracker.HasLoopbackIPv6Hint(_resolverHintStore);
			_client = new DnsClient(_transports, 2000);
			IsResponseValidationEnabled = true;
			QueryTimeout = 2000;
			MaximumReferalCount = 20;
		}

		/// <summary>
		///   Gets or sets a value indicating how much referals for a single query could be performed
		/// </summary>
		public int MaximumReferalCount { get; set; }

		/// <summary>
		///   Milliseconds after which a query times out.
		/// </summary>
		public int QueryTimeout { get; set; }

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

		/// <summary>
		///   Clears the record cache
		/// </summary>
		public void ClearCache()
		{
			_cache = new DnsCache();
			_nameserverCache = new NameserverCache();
			_serverTracker.Clear();
			_inflightQueries.Clear();
		}

		/// <summary>
		///   Resolves specified records.
		/// </summary>
		/// <typeparam name="T"> Type of records, that should be returned </typeparam>
		/// <param name="name"> Domain, that should be queried </param>
		/// <param name="recordType"> Type the should be queried </param>
		/// <param name="recordClass"> Class the should be queried </param>
		/// <returns> A list of matching <see cref="DnsRecordBase">records</see> </returns>
		public List<T> Resolve<T>(DomainName name, RecordType recordType = RecordType.A, RecordClass recordClass = RecordClass.INet)
			where T : DnsRecordBase
		{
			return ResolveAsync<T>(name, recordType, recordClass).GetAwaiter().GetResult();
		}

		/// <summary>
		///   Resolves specified records as an asynchronous operation.
		/// </summary>
		/// <typeparam name="T"> Type of records, that should be returned </typeparam>
		/// <param name="name"> Domain, that should be queried </param>
		/// <param name="recordType"> Type the should be queried </param>
		/// <param name="recordClass"> Class the should be queried </param>
		/// <param name="token"> The token to monitor cancellation requests </param>
		/// <returns> A list of matching <see cref="DnsRecordBase">records</see> </returns>
		public Task<List<T>> ResolveAsync<T>(DomainName name, RecordType recordType = RecordType.A, RecordClass recordClass = RecordClass.INet, CancellationToken token = default(CancellationToken))
			where T : DnsRecordBase
		{
			_ = name ?? throw new ArgumentNullException(nameof(name), "Name must be provided");

			if (token.IsCancellationRequested)
				return Task.FromCanceled<List<T>>(token);

			if (_cache.TryGetRecords(name, recordType, recordClass, out List<T>? cachedResults))
				return Task.FromResult(cachedResults!);

			return ResolveCoalescedAsync<T>(name, recordType, recordClass, token);
		}

		private async Task<List<T>> ResolveCoalescedAsync<T>(DomainName name, RecordType recordType, RecordClass recordClass, CancellationToken token)
			where T : DnsRecordBase
		{
			var key = new InflightKey(name, recordType, recordClass, typeof(T));
			Lazy<Task<object>>? created = null;
			created = new Lazy<Task<object>>(() => RunSingleflightAsync<T>(key, created!, name, recordType, recordClass));
			var entry = _inflightQueries.GetOrAdd(key, created);

			var sharedTask = entry.Value;
			var result = (List<T>) await (token.CanBeCanceled ? sharedTask.WaitAsync(token) : sharedTask);
			return new List<T>(result);
		}

		private async Task<object> RunSingleflightAsync<T>(InflightKey key, Lazy<Task<object>> entry, DomainName name, RecordType recordType, RecordClass recordClass)
			where T : DnsRecordBase
		{
			try
			{
				return await ResolveAsyncInternal<T>(name, recordType, recordClass, new ResolveContext(), CancellationToken.None);
			}
			finally
			{
				_inflightQueries.TryRemove(new KeyValuePair<InflightKey, Lazy<Task<object>>>(key, entry));
			}
		}

		private async Task<DnsMessage> ResolveMessageAsync(DomainName name, RecordType recordType, RecordClass recordClass, ResolveContext state, CancellationToken token)
		{
			for (; state.QueryCount <= MaximumReferalCount; state.QueryCount++)
			{
				var servers = _serverTracker.GetBestNameservers(_nameserverCache, _resolverHintStore, recordType == RecordType.Ds ? name.GetParentName() : name);
				DnsMessage? msg = await _client.ResolveToServersValueTaskAsync(
					name,
					recordType,
					recordClass,
					_recursiveQueryOptions,
					servers,
					QueryTimeout,
					IsResponseValidationEnabled,
					Is0x20ValidationEnabled,
					_serverTracker.MetricCallback,
					token);

				if ((msg != null) && ((msg.ReturnCode == ReturnCode.NoError) || (msg.ReturnCode == ReturnCode.NxDomain)))
				{
					if (msg.IsAuthoritiveAnswer)
						return msg;

					var referalRecords = ResolverServerTracker.CollectMatchingReferrals(msg, name, out bool hasSingleZone, out DomainName? zone);

					if (referalRecords != null && hasSingleZone)
					{
						int glueCount = ResolverServerTracker.TryAddGlueFromAdditional(msg, referalRecords, zone!, _nameserverCache);
						if (glueCount > 0)
						{
							continue;
						}

						bool resolvedGlue = false;
						for (int i = 0; i < referalRecords.Count; i++)
						{
							var referral = referalRecords[i];
							try
							{
								var newLookedUpServers = await ResolveHostWithTtlAsync(referral.NameServer, state, token);
								if (newLookedUpServers.Count > 0)
								{
									for (int j = 0; j < newLookedUpServers.Count; j++)
									{
										var (addr, ttl) = newLookedUpServers[j];
										_nameserverCache.Add(referral.Name, addr, Math.Min(referral.TimeToLive, ttl));
									}

									resolvedGlue = true;
									break;
								}
							}
							catch (OperationCanceledException) when (token.IsCancellationRequested)
							{
								throw;
							}
							catch
							{
								// Try next referral nameserver
							}
						}

						if (resolvedGlue)
							continue;
					}

					// Response of best known server is not authoritive and has no referrals --> No chance to get a result
					throw new Exception("Could not resolve " + name.ToString(false));
				}
			}

			// query limit reached without authoritive answer
			throw new Exception("Could not resolve " + name.ToString(false));
		}

		private async Task<List<T>> ResolveAsyncInternal<T>(DomainName name, RecordType recordType, RecordClass recordClass, ResolveContext context, CancellationToken token)
			where T : DnsRecordBase
		{
			using (context.LoopProtector.AddOrThrow(name, recordType, recordClass))
			{
				if (_cache.TryGetRecords(name, recordType, recordClass, out List<T>? cachedResults))
				{
					return cachedResults!;
				}

				if (_cache.TryGetRecords(name, RecordType.CName, recordClass, out List<CNameRecord>? cachedCNames))
				{
					var canonicalName = cachedCNames![0].CanonicalName;
					return await ResolveAsyncInternal<T>(canonicalName, recordType, recordClass, context, token);
				}

				DnsMessage msg = await ResolveMessageAsync(name, recordType, recordClass, context, token);

				// check for cname
				var cNameRecords = ResolverServerTracker.CollectMatchingAnswerRecords(msg, name, RecordType.CName, recordClass, out int cNameMinTtl);
				if (cNameRecords != null)
				{
					_cache.Add(name, RecordType.CName, recordClass, cNameRecords, DnsSecValidationResult.Indeterminate, cNameMinTtl);

					DomainName canonicalName = ((CNameRecord) cNameRecords[0]).CanonicalName;

					var matchingAdditionalRecords = ResolverServerTracker.CollectMatchingAnswerRecords(msg, canonicalName, recordType, recordClass, out int additionalMinTtl);
					if (matchingAdditionalRecords != null)
					{
						_cache.Add(canonicalName, recordType, recordClass, matchingAdditionalRecords, DnsSecValidationResult.Indeterminate, additionalMinTtl);
						return ResolverServerTracker.CopyTypedRecords<T>(matchingAdditionalRecords);
					}

					return await ResolveAsyncInternal<T>(canonicalName, recordType, recordClass, context, token);
				}

				// check for "normal" answer
				var answerRecords = ResolverServerTracker.CollectMatchingAnswerRecords(msg, name, recordType, recordClass, out int answerMinTtl);
				if (answerRecords != null)
				{
					_cache.Add(name, recordType, recordClass, answerRecords, DnsSecValidationResult.Indeterminate, answerMinTtl);
					return ResolverServerTracker.CopyTypedRecords<T>(answerRecords);
				}

				// check for negative answer
				SoaRecord? soaRecord = ResolverServerTracker.FindAuthoritySoa(msg, name);

				if (soaRecord != null)
				{
					_cache.Add(name, recordType, recordClass, Array.Empty<DnsRecordBase>(), DnsSecValidationResult.Indeterminate, soaRecord.NegativeCachingTTL);
					return new List<T>();
				}

				// authoritive response does not contain answer
				throw new Exception("Could not resolve " + name.ToString(false));
			}
		}

		private async Task<List<(IPAddress Address, int TimeToLive)>> ResolveHostWithTtlAsync(DomainName name, ResolveContext state, CancellationToken token)
		{
			var result = new List<(IPAddress Address, int TimeToLive)>(4);

			if (DnsClientBase.HasGlobalIPv6 || _hasLoopbackIPv6Hint)
			{
				int baseCount = state.QueryCount;
				var aContext = state.Fork();
				var aaaaContext = state.Fork();
				var aTask = ResolveHostRecordsSafeAsync<ARecord>(name, RecordType.A, aContext, token);
				var aaaaTask = ResolveHostRecordsSafeAsync<AaaaRecord>(name, RecordType.Aaaa, aaaaContext, token);

				await Task.WhenAll(aTask, aaaaTask);
				state.AbsorbQueryCount(aContext, aaaaContext, baseCount);

				var aaaaRecords = aaaaTask.Result;
				if (aaaaRecords != null)
				{
					for (int i = 0; i < aaaaRecords.Count; i++)
						result.Add((aaaaRecords[i].Address, aaaaRecords[i].TimeToLive));
				}

				var aRecords = aTask.Result;
				if (aRecords != null)
				{
					for (int i = 0; i < aRecords.Count; i++)
						result.Add((aRecords[i].Address, aRecords[i].TimeToLive));
				}
			}
			else
			{
				var aRecords = await ResolveHostRecordsSafeAsync<ARecord>(name, RecordType.A, state, token);
				if (aRecords != null)
				{
					for (int i = 0; i < aRecords.Count; i++)
						result.Add((aRecords[i].Address, aRecords[i].TimeToLive));
				}
			}

			return result;
		}

		private async Task<List<TRecord>?> ResolveHostRecordsSafeAsync<TRecord>(DomainName name, RecordType recordType, ResolveContext context, CancellationToken token)
			where TRecord : DnsRecordBase
		{
			try
			{
				return await ResolveAsyncInternal<TRecord>(name, recordType, RecordClass.INet, context, token);
			}
			catch (OperationCanceledException) when (token.IsCancellationRequested)
			{
				throw;
			}
			catch
			{
				return null;
			}
		}

		void IDisposable.Dispose()
		{
			Dispose(true);
			GC.SuppressFinalize(this);
		}

		protected virtual void Dispose(bool isDisposing)
		{
			foreach (var transport in _transports)
			{
				transport.Dispose();
			}
		}

		~RecursiveDnsResolver()
		{
			Dispose(false);
		}
	}
}