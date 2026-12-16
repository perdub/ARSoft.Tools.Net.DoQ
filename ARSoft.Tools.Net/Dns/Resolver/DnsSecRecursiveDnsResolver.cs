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

using System.Net;
using System.Net.Sockets;

namespace ARSoft.Tools.Net.Dns;

/// <summary>
///   <para>Recursive resolver</para>
///   <para>
///     Defined in
///     <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>.
///   </para>
/// </summary>
public class DnsSecRecursiveDnsResolver : IDnsSecResolver, IInternalDnsSecResolver<DnsSecRecursiveDnsResolver.ResolveContext>
{
	private class ResolveContext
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

	private static readonly DnsQueryOptions _dnsSecQueryOptions = new()
	{
		IsRecursionDesired = false,
		IsCheckingDisabled = true,
		EDnsOptions = DnsQueryOptions.DefaultDnsSecQueryOptions.EDnsOptions
	};

	private DnsCache _cache = new();
	private readonly DnsSecValidator<ResolveContext> _validator;
	private NameserverCache _nameserverCache = new();
	private readonly IClientTransport[] _transports = { new UdpClientTransport(), new TcpClientTransport() };
	private readonly ResolverServerTracker _serverTracker = new();
	private readonly DnsClient _client;
	private readonly bool _hasLoopbackIPv6Hint;

	private readonly IResolverHintStore _resolverHintStore;

	/// <summary>
	///   Provides a new instance with custom root server hints
	/// </summary>
	/// <param name="resolverHintStore"> The resolver hint store with the IP addresses of the root server and root DnsKey hints</param>
	public DnsSecRecursiveDnsResolver(IResolverHintStore? resolverHintStore = null)
	{
		_resolverHintStore = resolverHintStore ?? new StaticResolverHintStore();
		_hasLoopbackIPv6Hint = ResolverServerTracker.HasLoopbackIPv6Hint(_resolverHintStore);
		_client = new DnsClient(_transports, 2000);
		_validator = new DnsSecValidator<ResolveContext>(this, _resolverHintStore);
		IsResponseValidationEnabled = true;
		QueryTimeout = 2000;
		MaximumReferralCount = 20;
	}

	/// <summary>
	///   Gets or sets a value indicating how much referrals for a single query could be performed
	/// </summary>
	public int MaximumReferralCount { get; set; }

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
	public async Task<List<T>> ResolveAsync<T>(DomainName name, RecordType recordType = RecordType.A, RecordClass recordClass = RecordClass.INet, CancellationToken token = default)
		where T : DnsRecordBase
	{
		var res = await ResolveSecureAsync<T>(name, recordType, recordClass, token);
		return res.Records;
	}

	/// <summary>
	///   Resolves specified records.
	/// </summary>
	/// <typeparam name="T"> Type of records, that should be returned </typeparam>
	/// <param name="name"> Domain, that should be queried </param>
	/// <param name="recordType"> Type the should be queried </param>
	/// <param name="recordClass"> Class the should be queried </param>
	/// <returns> A list of matching <see cref="DnsRecordBase">records</see> </returns>
	public DnsSecResult<T> ResolveSecure<T>(DomainName name, RecordType recordType = RecordType.A, RecordClass recordClass = RecordClass.INet)
		where T : DnsRecordBase
	{
		return ResolveSecureAsync<T>(name, recordType, recordClass).GetAwaiter().GetResult();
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
	public Task<DnsSecResult<T>> ResolveSecureAsync<T>(DomainName name, RecordType recordType = RecordType.A, RecordClass recordClass = RecordClass.INet, CancellationToken token = default)
		where T : DnsRecordBase
	{
		_ = name ?? throw new ArgumentNullException(nameof(name), "Name must be provided");

		return ResolveAsyncInternal<T>(name, recordType, recordClass, new ResolveContext(), token);
	}

	private async Task<DnsMessage?> ResolveMessageAsync(DomainName name, RecordType recordType, RecordClass recordClass, ResolveContext resolveContext, CancellationToken token)
	{
		for (; resolveContext.QueryCount <= MaximumReferralCount; resolveContext.QueryCount++)
		{
			var servers = _serverTracker.GetBestNameservers(_nameserverCache, _resolverHintStore, recordType == RecordType.Ds ? name.GetParentName() : name);
			DnsMessage? msg = await _client.ResolveToServersValueTaskAsync(
				name,
				recordType,
				recordClass,
				_dnsSecQueryOptions,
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

				var referralRecords = ResolverServerTracker.CollectMatchingReferrals(msg, name, out bool hasSingleZone, out DomainName? zone);

				if (referralRecords != null && hasSingleZone)
				{
					int glueCount = ResolverServerTracker.TryAddGlueFromAdditional(msg, referralRecords, zone!, _nameserverCache);
					if (glueCount > 0)
					{
						continue;
					}

					bool resolvedGlue = false;
					for (int i = 0; i < referralRecords.Count; i++)
					{
						var referral = referralRecords[i];
						try
						{
							var newLookedUpServers = await ResolveHostWithTtlAsync(referral.NameServer, resolveContext, token);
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

	private async Task<DnsSecResult<T>> ResolveAsyncInternal<T>(DomainName name, RecordType recordType, RecordClass recordClass, ResolveContext resolveContext, CancellationToken token)
		where T : DnsRecordBase
	{
		using (resolveContext.LoopProtector.AddOrThrow(name, recordType, recordClass))
		{
			if (_cache.TryGetRecords(name, recordType, recordClass, out DnsCacheRecordList<T>? cachedResults))
			{
				return new DnsSecResult<T>(cachedResults!, cachedResults!.ValidationResult);
			}

			if (_cache.TryGetRecords(name, RecordType.CName, recordClass, out DnsCacheRecordList<CNameRecord>? cachedCNames))
			{
				var canonicalName = cachedCNames![0].CanonicalName;
				var cNameResult = await ResolveAsyncInternal<T>(canonicalName, recordType, recordClass, resolveContext, token);
				return new DnsSecResult<T>(cNameResult.Records, cachedCNames!.ValidationResult == cNameResult.ValidationResult ? cachedCNames.ValidationResult : DnsSecValidationResult.Unsigned);
			}

			var msg = await ResolveMessageAsync(name, recordType, recordClass, resolveContext, token);

			// check for cname
			int cNameMinTtl = 0;
			var cNameRecords = msg != null
				? ResolverServerTracker.CollectMatchingAnswerRecords(msg, name, RecordType.CName, recordClass, out cNameMinTtl)
				: null;

			if (msg != null && cNameRecords != null)
			{
				var cNameValidationResult = await _validator.ValidateAsync(name, RecordType.CName, recordClass, msg, cNameRecords, resolveContext, token);
				if ((cNameValidationResult == DnsSecValidationResult.Bogus) || (cNameValidationResult == DnsSecValidationResult.Indeterminate))
					throw new DnsSecValidationException("CNAME record could not be validated");

				_cache.Add(name, RecordType.CName, recordClass, cNameRecords, cNameValidationResult, cNameMinTtl);

				var canonicalName = ((CNameRecord) cNameRecords[0]).CanonicalName;

				var matchingAdditionalRecords = ResolverServerTracker.CollectMatchingAnswerRecords(msg, canonicalName, recordType, recordClass, out int additionalMinTtl);
				if (matchingAdditionalRecords != null)
				{
					var matchingValidationResult = await _validator.ValidateAsync(canonicalName, recordType, recordClass, msg, matchingAdditionalRecords, resolveContext, token);
					if ((matchingValidationResult == DnsSecValidationResult.Bogus) || (matchingValidationResult == DnsSecValidationResult.Indeterminate))
						throw new DnsSecValidationException("CNAME matching records could not be validated");

					var validationResult = cNameValidationResult == matchingValidationResult ? cNameValidationResult : DnsSecValidationResult.Unsigned;
					_cache.Add(canonicalName, recordType, recordClass, matchingAdditionalRecords, validationResult, additionalMinTtl);

					return new DnsSecResult<T>(ResolverServerTracker.CopyTypedRecords<T>(matchingAdditionalRecords), validationResult);
				}

				var cNameResults = await ResolveAsyncInternal<T>(canonicalName, recordType, recordClass, resolveContext, token);
				return new DnsSecResult<T>(cNameResults.Records, cNameValidationResult == cNameResults.ValidationResult ? cNameValidationResult : DnsSecValidationResult.Unsigned);
			}

			// check for "normal" answer
			int answerMinTtl = 0;
			var answerRecords = msg != null
				? ResolverServerTracker.CollectMatchingAnswerRecords(msg, name, recordType, recordClass, out answerMinTtl)
				: null;
			if (msg != null && answerRecords != null)
			{
				var validationResult = await _validator.ValidateAsync(name, recordType, recordClass, msg, answerRecords, resolveContext, token);
				if ((validationResult == DnsSecValidationResult.Bogus) || (validationResult == DnsSecValidationResult.Indeterminate))
					throw new DnsSecValidationException("Response records could not be validated");

				_cache.Add(name, recordType, recordClass, answerRecords, validationResult, answerMinTtl);
				return new DnsSecResult<T>(ResolverServerTracker.CopyTypedRecords<T>(answerRecords), validationResult);
			}

			// check for negative answer
			var soaRecord = ResolverServerTracker.FindAuthoritySoa(msg, name);

			if (soaRecord != null)
			{
				var validationResult = await _validator.ValidateAsync(name, recordType, recordClass, msg!, new List<DnsRecordBase>(), resolveContext, token);
				if ((validationResult == DnsSecValidationResult.Bogus) || (validationResult == DnsSecValidationResult.Indeterminate))
					throw new DnsSecValidationException("Negative answer could not be validated");

				_cache.Add(name, recordType, recordClass, Array.Empty<DnsRecordBase>(), validationResult, soaRecord.NegativeCachingTTL);
				return new DnsSecResult<T>(new List<T>(), validationResult);
			}

			// authoritive response does not contain answer
			throw new Exception("Could not resolve " + name.ToString(false));
		}
	}


	private async Task<List<(IPAddress Address, int TimeToLive)>> ResolveHostWithTtlAsync(DomainName name, ResolveContext resolveContext, CancellationToken token)
	{
		var result = new List<(IPAddress Address, int TimeToLive)>(4);

		if (DnsClientBase.HasGlobalIPv6 || _hasLoopbackIPv6Hint)
		{
			int baseCount = resolveContext.QueryCount;
			var aContext = resolveContext.Fork();
			var aaaaContext = resolveContext.Fork();
			var aTask = ResolveHostRecordsSafeAsync<ARecord>(name, RecordType.A, aContext, token);
			var aaaaTask = ResolveHostRecordsSafeAsync<AaaaRecord>(name, RecordType.Aaaa, aaaaContext, token);

			await Task.WhenAll(aTask, aaaaTask);
			resolveContext.AbsorbQueryCount(aContext, aaaaContext, baseCount);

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
			var aRecords = await ResolveHostRecordsSafeAsync<ARecord>(name, RecordType.A, resolveContext, token);
			if (aRecords != null)
			{
				for (int i = 0; i < aRecords.Count; i++)
					result.Add((aRecords[i].Address, aRecords[i].TimeToLive));
			}
		}

		return result;
	}

	private async Task<List<TRecord>?> ResolveHostRecordsSafeAsync<TRecord>(DomainName name, RecordType recordType, ResolveContext resolveContext, CancellationToken token)
		where TRecord : DnsRecordBase
	{
		try
		{
			var res = await ResolveAsyncInternal<TRecord>(name, recordType, RecordClass.INet, resolveContext, token);
			return res.Records;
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

	Task<DnsMessage?> IInternalDnsSecResolver<ResolveContext>.ResolveMessageAsync(DomainName name, RecordType recordType, RecordClass recordClass, ResolveContext resolveContext, CancellationToken token)
	{
		return ResolveMessageAsync(name, recordType, recordClass, resolveContext, token);
	}

	Task<DnsSecResult<TRecord>> IInternalDnsSecResolver<ResolveContext>.ResolveSecureAsync<TRecord>(DomainName name, RecordType recordType, RecordClass recordClass, ResolveContext resolveContext, CancellationToken token)
	{
		return ResolveAsyncInternal<TRecord>(name, recordType, recordClass, resolveContext, token);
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

	~DnsSecRecursiveDnsResolver()
	{
		Dispose(false);
	}
}