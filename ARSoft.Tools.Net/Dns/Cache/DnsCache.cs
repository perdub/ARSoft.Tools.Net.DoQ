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

using System;
using System.Collections.Generic;
using BitFaster.Caching.Lfu;

namespace ARSoft.Tools.Net.Dns
{
	internal class DnsCacheRecordList<T> : List<T>
	{
		public DnsSecValidationResult ValidationResult { get; set; }
	}

	internal class DnsCache
	{
		private readonly struct CacheKey : IEquatable<CacheKey>
		{
			private readonly DomainName _name;
			private readonly RecordClass _recordClass;
			private readonly int _hashCode;
			private readonly RecordType _recordType;

			public CacheKey(DomainName name, RecordType recordType, RecordClass recordClass)
			{
				_name = name;
				_recordClass = recordClass;
				_recordType = recordType;

				_hashCode = name.GetHashCode() ^ (7 * (int) recordType) ^ (11 * (int) recordClass);
			}

			public override int GetHashCode()
			{
				return _hashCode;
			}

			public bool Equals(CacheKey other)
			{
				return (_recordType == other._recordType) && (_recordClass == other._recordClass) && (_name.Equals(other._name));
			}

			public override bool Equals(object? obj)
			{
				return obj is CacheKey other && Equals(other);
			}

			public override string ToString()
			{
				return _name.ToString(true) + " " + _recordClass.ToShortString() + " " + _recordType.ToShortString();
			}
		}

		private sealed class CacheValue
		{
			public DateTime ExpireDateUtc { get; }
			public DnsCacheRecordList<DnsRecordBase> Records { get; }

			public CacheValue(DnsCacheRecordList<DnsRecordBase> records, int timeToLive)
			{
				Records = records;
				ExpireDateUtc = DateTime.UtcNow.AddSeconds(timeToLive);
			}
		}

		private readonly ConcurrentLfu<CacheKey, CacheValue> _cache;

		public DnsCache()
			: this(65536)
		{
		}

		public DnsCache(int capacity)
		{
			_cache = new ConcurrentLfu<CacheKey, CacheValue>(capacity);
		}

		public void Add<TRecord>(DomainName name, RecordType recordType, RecordClass recordClass, IEnumerable<TRecord> records, DnsSecValidationResult validationResult, int timeToLive)
			where TRecord : DnsRecordBase
		{
			DnsCacheRecordList<DnsRecordBase> cacheValues = new DnsCacheRecordList<DnsRecordBase>();
			cacheValues.AddRange(records);
			cacheValues.ValidationResult = validationResult;

			Add(name, recordType, recordClass, cacheValues, timeToLive);
		}

		public void Add(DomainName name, RecordType recordType, RecordClass recordClass, DnsCacheRecordList<DnsRecordBase> records, int timeToLive)
		{
			CacheKey key = new CacheKey(name, recordType, recordClass);
			_cache.AddOrUpdate(key, new CacheValue(records, timeToLive));
		}

		public bool TryGetRecords<TRecord>(DomainName name, RecordType recordType, RecordClass recordClass, out List<TRecord>? records)
			where TRecord : DnsRecordBase
		{
			return TryGetRecordsCore<TRecord, List<TRecord>>(name, recordType, recordClass, out records, out _);
		}

		public bool TryGetRecords<TRecord>(DomainName name, RecordType recordType, RecordClass recordClass, out DnsCacheRecordList<TRecord>? records)
			where TRecord : DnsRecordBase
		{
			if (TryGetRecordsCore<TRecord, DnsCacheRecordList<TRecord>>(name, recordType, recordClass, out var result, out var validationResult))
			{
				result!.ValidationResult = validationResult;
				records = result;
				return true;
			}

			records = null;
			return false;
		}

		private bool TryGetRecordsCore<TRecord, TList>(DomainName name, RecordType recordType, RecordClass recordClass, out TList? records, out DnsSecValidationResult validationResult)
			where TRecord : DnsRecordBase
			where TList : List<TRecord>, new()
		{
			CacheKey key = new CacheKey(name, recordType, recordClass);
			DateTime utcNow = DateTime.UtcNow;

			if (_cache.TryGet(key, out CacheValue? cacheValue))
			{
				if (cacheValue.ExpireDateUtc < utcNow)
				{
					_cache.TryRemove(key);
					records = null;
					validationResult = default;
					return false;
				}

				int ttl = (int) (cacheValue.ExpireDateUtc - utcNow).TotalSeconds;
				var source = cacheValue.Records;
				var list = new TList();
				if (source.Count > 0)
					list.EnsureCapacity(source.Count);

				for (int i = 0; i < source.Count; i++)
				{
					if (source[i] is TRecord typed)
					{
						TRecord record = typed.Clone<TRecord>();
						record.TimeToLive = ttl;
						list.Add(record);
					}
				}

				records = list;
				validationResult = source.ValidationResult;
				return true;
			}

			records = null;
			validationResult = default;
			return false;
		}

		public void RemoveExpiredItems()
		{
			DateTime utcNow = DateTime.UtcNow;

			foreach (var kvp in _cache)
			{
				if (kvp.Value.ExpireDateUtc < utcNow)
					_cache.TryRemove(kvp.Key);
			}
		}
	}
}