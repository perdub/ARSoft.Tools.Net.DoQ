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
using BitFaster.Caching.Lfu;

namespace ARSoft.Tools.Net.Dns;

/// <summary>
///   Shared SRTT/backoff tracker and zero-LINQ helpers for recursive resolvers.
/// </summary>
internal sealed class ResolverServerTracker
{
	private const double DefaultUnmeasuredRttMs = 50.0;
	private const double FailureRttPenaltyMs = 2000.0;
	private const long InitialBackoffMs = 5000;
	private const long MaxBackoffMs = 30000;

	private sealed class ServerRttEntry
	{
		private long _srttMicros;
		private long _backoffUntilTickMs;
		private int _consecutiveFailures;

		public void RecordSuccess(double elapsedMs)
		{
			double clampedMs = Math.Clamp(elapsedMs, 0.5, 10_000.0);
			long sampleMicros = (long) (clampedMs * 1000.0);

			long prevMicros = Volatile.Read(ref _srttMicros);
			long nextMicros = prevMicros == 0
				? sampleMicros
				: (long) (prevMicros * 0.75 + sampleMicros * 0.25);

			Volatile.Write(ref _srttMicros, Math.Max(500, nextMicros));
			Volatile.Write(ref _consecutiveFailures, 0);
			Volatile.Write(ref _backoffUntilTickMs, 0);
		}

		public void RecordFailure(double elapsedMs)
		{
			int failures = Interlocked.Increment(ref _consecutiveFailures);
			long backoffMs = Math.Min(MaxBackoffMs, InitialBackoffMs << Math.Min(failures - 1, 3));
			Volatile.Write(ref _backoffUntilTickMs, Environment.TickCount64 + backoffMs);

			double clampedMs = Math.Clamp(elapsedMs, 1.0, 10_000.0);
			long penaltyMicros = (long) ((clampedMs + FailureRttPenaltyMs) * 1000.0);
			long prevMicros = Volatile.Read(ref _srttMicros);
			long nextMicros = prevMicros == 0 ? penaltyMicros : Math.Max(prevMicros, penaltyMicros);
			Volatile.Write(ref _srttMicros, Math.Min(nextMicros, 30_000_000));
		}

		public double GetScoreMs(long nowTickMs)
		{
			long backoffUntil = Volatile.Read(ref _backoffUntilTickMs);
			int failures = Volatile.Read(ref _consecutiveFailures);
			if (nowTickMs < backoffUntil)
			{
				return 100_000.0 + failures * 10_000.0;
			}

			long srttMicros = Volatile.Read(ref _srttMicros);
			if (srttMicros == 0)
				return DefaultUnmeasuredRttMs;

			double srttMs = srttMicros / 1000.0;
			return failures > 0 ? Math.Max(500.0, srttMs) : srttMs;
		}
	}

	private readonly ConcurrentLfu<IPAddress, ServerRttEntry> _stats = new(16384);

	public Action<IPAddress, double, bool> MetricCallback { get; }

	public ResolverServerTracker()
	{
		MetricCallback = RecordMetric;
	}

	public void RecordMetric(IPAddress address, double elapsedMs, bool succeeded)
	{
		var entry = _stats.GetOrAdd(address, static _ => new ServerRttEntry());
		if (succeeded)
			entry.RecordSuccess(elapsedMs);
		else
			entry.RecordFailure(elapsedMs);
	}

	public void Clear()
	{
		_stats.Clear();
	}

	public static bool HasLoopbackIPv6Hint(IResolverHintStore hintStore)
	{
		var roots = hintStore.RootServers;
		for (int i = 0; i < roots.Count; i++)
		{
			if (roots[i].Equals(IPAddress.IPv6Loopback))
				return true;
		}

		return false;
	}

	public List<IPAddress> GetBestNameservers(NameserverCache cache, IResolverHintStore hintStore, DomainName name)
	{
		while (name.LabelCount > 0)
		{
			if (cache.TryGetAddresses(name, out var cachedAddresses) && cachedAddresses != null)
			{
				return SortByRtt(cachedAddresses);
			}

			name = name.GetParentName();
		}

		return SortByRtt(hintStore.RootServers);
	}

	internal List<IPAddress> SortByRtt(IReadOnlyCollection<IPAddress> addresses)
	{
		var result = new List<IPAddress>(addresses.Count);
		foreach (var addr in addresses)
		{
			if (addr.AddressFamily == AddressFamily.InterNetworkV6 && !DnsClientBase.CanUseIPv6Endpoint(addr))
				continue;

			result.Add(addr);
		}

		int count = result.Count;
		if (count <= 1)
			return result;

		long now = Environment.TickCount64;
		var rnd = Random.Shared;
		Span<double> scores = count <= 64 ? stackalloc double[count] : new double[count];

		for (int i = 0; i < count; i++)
		{
			double baseScore = _stats.TryGet(result[i], out var entry)
				? entry.GetScoreMs(now)
				: DefaultUnmeasuredRttMs;

			// Add light jitter so unmeasured/similar servers spread load and periodically re-probe
			scores[i] = baseScore + rnd.NextDouble() * 15.0;
		}

		// Insertion sort is zero-allocation and optimal for small DNS nameserver sets (typically 2-26 entries)
		for (int i = 1; i < count; i++)
		{
			double keyScore = scores[i];
			IPAddress keyAddr = result[i];
			int j = i - 1;
			while (j >= 0 && scores[j] > keyScore)
			{
				scores[j + 1] = scores[j];
				result[j + 1] = result[j];
				j--;
			}
			scores[j + 1] = keyScore;
			result[j + 1] = keyAddr;
		}

		return result;
	}

	public static List<NsRecord>? CollectMatchingReferrals(DnsMessage msg, DomainName name, out bool hasSingleZone, out DomainName? zoneName)
	{
		List<NsRecord>? referrals = null;
		zoneName = null;
		hasSingleZone = false;

		var authRecords = msg.AuthorityRecords;
		for (int i = 0; i < authRecords.Count; i++)
		{
			if (authRecords[i] is NsRecord ns && (name.Equals(ns.Name) || name.IsSubDomainOf(ns.Name)))
			{
				referrals ??= new List<NsRecord>(4);
				referrals.Add(ns);

				if (zoneName == null)
				{
					zoneName = ns.Name;
					hasSingleZone = true;
				}
				else if (!zoneName.Equals(ns.Name))
				{
					hasSingleZone = false;
				}
			}
		}

		return referrals;
	}

	public static int TryAddGlueFromAdditional(DnsMessage msg, List<NsRecord> referrals, DomainName zoneName, NameserverCache cache)
	{
		int added = 0;
		var additionalRecords = msg.AdditionalRecords;
		for (int ai = 0; ai < additionalRecords.Count; ai++)
		{
			if (additionalRecords[ai] is not AddressRecordBase addrRecord)
				continue;

			for (int ri = 0; ri < referrals.Count; ri++)
			{
				var ns = referrals[ri];
				if (ns.NameServer.Equals(addrRecord.Name))
				{
					cache.Add(zoneName, addrRecord.Address, Math.Min(ns.TimeToLive, addrRecord.TimeToLive));
					added++;
					break;
				}
			}
		}

		return added;
	}

	public static List<DnsRecordBase>? CollectMatchingAnswerRecords(DnsMessage msg, DomainName name, RecordType recordType, RecordClass recordClass, out int minTtl)
	{
		List<DnsRecordBase>? matches = null;
		minTtl = int.MaxValue;

		var answers = msg.AnswerRecords;
		for (int i = 0; i < answers.Count; i++)
		{
			var record = answers[i];
			if (record.RecordType == recordType && record.RecordClass == recordClass && record.Name.Equals(name))
			{
				matches ??= new List<DnsRecordBase>(4);
				matches.Add(record);
				if (record.TimeToLive < minTtl)
					minTtl = record.TimeToLive;
			}
		}

		return matches;
	}

	public static List<T> CopyTypedRecords<T>(List<DnsRecordBase> records)
		where T : DnsRecordBase
	{
		var typed = new List<T>(records.Count);
		for (int i = 0; i < records.Count; i++)
		{
			if (records[i] is T match)
				typed.Add(match);
		}

		return typed;
	}

	public static SoaRecord? FindAuthoritySoa(DnsMessage? msg, DomainName name)
	{
		if (msg == null)
			return null;

		var authRecords = msg.AuthorityRecords;
		for (int i = 0; i < authRecords.Count; i++)
		{
			if (authRecords[i] is SoaRecord soa && (name.Equals(soa.Name) || name.IsSubDomainOf(soa.Name)))
				return soa;
		}

		return null;
	}
}
