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
using System.Collections;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using System.Xml;
using ARSoft.Tools.Net.Dns.DynamicUpdate;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

namespace ARSoft.Tools.Net.Dns
{
	/// <summary>
	///   Base class for a dns message
	/// </summary>
	[JsonConverter(typeof(Rfc8427JsonConverter<DnsMessageBase>))]
	public abstract class DnsMessageBase
	{
		private const int WireDomainCacheSize = 4096;
		private const int WireDomainCacheMask = WireDomainCacheSize - 1;

		private sealed class WireDomainCacheEntry
		{
			public readonly byte[] WireBytes;
			public readonly DomainName Name;

			public WireDomainCacheEntry(byte[] wireBytes, DomainName name)
			{
				WireBytes = wireBytes;
				Name = name;
			}
		}

		private static readonly WireDomainCacheEntry?[] s_wireDomainCache = new WireDomainCacheEntry?[WireDomainCacheSize];

		[ThreadStatic]
		private static Dictionary<DomainName, ushort>? _compressionDictionary;

		private static int _txCounter = RandomNumberGenerator.GetInt32(0, 65536);
		private static readonly int _txSalt = RandomNumberGenerator.GetInt32(0, 65536);

		internal static ushort NextTransactionId()
		{
			while (true)
			{
				uint seq = (uint) Interlocked.Increment(ref _txCounter);
				ushort id = (ushort) (unchecked(seq * 40503u) ^ (uint) _txSalt);
				if (id != 0)
					return id;
			}
		}

		protected ushort Flags;

		private List<DnsRecordBase>? _additionalRecords;

		internal List<DnsRecordBase>? RawAdditionalRecords => _additionalRecords;
		internal int AdditionalRecordCount => _additionalRecords?.Count ?? 0;

		/// <summary>
		///   Gets or sets the raw DNS packet wire bytes associated with the message while a server request is in progress
		/// </summary>
		public ReadOnlyMemory<byte> RawPacketBytes { get; internal set; }

		/// <summary>
		///   Gets or sets the entries in the additional records section
		/// </summary>
		public List<DnsRecordBase> AdditionalRecords
		{
			get => _additionalRecords ??= new();
			set => _additionalRecords = value;
		}

		internal abstract bool IsReliableSendingRequested { get; }
		internal abstract bool IsReliableResendingRequested { get; }
		internal abstract bool IsNextMessageWaiting(bool isSubsequentResponseMessage);

		protected internal abstract DnsMessageBase CreateFailureResponse();

		#region Header
		/// <summary>
		///   Gets or sets the transaction identifier (ID) of the message
		/// </summary>
		public ushort TransactionID { get; set; }

		protected DnsMessageBase()
			: this(initializeTransactionId: true) { }

		private protected DnsMessageBase(bool initializeTransactionId)
		{
			if (initializeTransactionId)
			{
				TransactionID = NextTransactionId();
			}
		}

		/// <summary>
		///   Gets or sets the query (QR) flag
		/// </summary>
		public bool IsQuery
		{
			get => (Flags & 0x8000) == 0;
			set
			{
				if (value)
				{
					Flags &= 0x7fff;
				}
				else
				{
					Flags |= 0x8000;
				}
			}
		}

		protected OperationCode OperationCodeInternal
		{
			get => (OperationCode) ((Flags & 0x7800) >> 11);
			set
			{
				var clearedOp = (ushort) (Flags & 0x8700);
				Flags = (ushort) (clearedOp | (ushort) value << 11);
			}
		}

		protected internal bool AAFlagInternal
		{
			get => (Flags & 0x0400) != 0;
			set
			{
				if (value)
				{
					Flags |= 0x0400;
				}
				else
				{
					Flags &= 0xfbff;
				}
			}
		}

		protected internal bool TCFlagInternal
		{
			get => (Flags & 0x0200) != 0;
			set
			{
				if (value)
				{
					Flags |= 0x0200;
				}
				else
				{
					Flags &= 0xfdff;
				}
			}
		}

		protected internal bool RDFlagInternal
		{
			get => (Flags & 0x0100) != 0;
			set
			{
				if (value)
				{
					Flags |= 0x0100;
				}
				else
				{
					Flags &= 0xfeff;
				}
			}
		}

		protected internal bool RAFlagInternal
		{
			get => (Flags & 0x0080) != 0;
			set
			{
				if (value)
				{
					Flags |= 0x0080;
				}
				else
				{
					Flags &= 0xff7f;
				}
			}
		}

		protected internal bool ADFlagInternal
		{
			get => (Flags & 0x0020) != 0;
			set
			{
				if (value)
				{
					Flags |= 0x0020;
				}
				else
				{
					Flags &= 0xffdf;
				}
			}
		}

		protected internal bool CDFlagInternal
		{
			get => (Flags & 0x0010) != 0;
			set
			{
				if (value)
				{
					Flags |= 0x0010;
				}
				else
				{
					Flags &= 0xffef;
				}
			}
		}

		/// <summary>
		///   Gets or sets the return code (RCODE)
		/// </summary>
		public ReturnCode ReturnCode
		{
			get
			{
				var rcode = (ReturnCode) (Flags & 0x000f);

				var ednsOptions = EDnsOptions;
				if (ednsOptions == null)
				{
					return rcode;
				}
				else
				{
					// ReSharper disable once BitwiseOperatorOnEnumWithoutFlags
					return (rcode | ednsOptions.ExtendedReturnCode);
				}
			}
			set
			{
				var ednsOptions = EDnsOptions;

				if ((ushort) value > 15)
				{
					if (ednsOptions == null)
					{
						throw new ArgumentOutOfRangeException(nameof(value), "ReturnCodes greater than 15 only allowed in edns messages");
					}
					else
					{
						ednsOptions.ExtendedReturnCode = value;
					}
				}
				else
				{
					if (ednsOptions != null)
					{
						ednsOptions.ExtendedReturnCode = 0;
					}
				}

				var clearedOp = (ushort) (Flags & 0xfff0);
				Flags = (ushort) (clearedOp | ((ushort) value & 0x0f));
			}
		}
		#endregion

		#region EDNS
		private int FindOptRecordIndex()
		{
			var records = _additionalRecords;
			if (records == null)
				return -1;

			for (int i = 0; i < records.Count; i++)
			{
				if (records[i].RecordType == RecordType.Opt)
					return i;
			}

			return -1;
		}

		/// <summary>
		///   Enables or disables EDNS
		/// </summary>
		public bool IsEDnsEnabled
		{
			get => FindOptRecordIndex() >= 0;
			set
			{
				if (value)
				{
					if (FindOptRecordIndex() < 0)
						AdditionalRecords.Add(new OptRecord());
				}
				else if (_additionalRecords != null)
				{
					for (int i = _additionalRecords.Count - 1; i >= 0; i--)
					{
						if (_additionalRecords[i].RecordType == RecordType.Opt)
							_additionalRecords.RemoveAt(i);
					}
				}
			}
		}

		/// <summary>
		///   Gets or set the OptRecord for the EDNS options
		/// </summary>
		public OptRecord? EDnsOptions
		{
			get
			{
				int idx = FindOptRecordIndex();
				return idx >= 0 ? (OptRecord) AdditionalRecords[idx] : null;
			}
			set
			{
				if (value == null)
				{
					IsEDnsEnabled = false;
				}
				else
				{
					int pos = FindOptRecordIndex();
					if (pos >= 0)
					{
						AdditionalRecords[pos] = value;
					}
					else
					{
						AdditionalRecords.Add(value);
					}
				}
			}
		}
		#endregion

		#region TSig
		/// <summary>
		///   Gets or set the TSigRecord for the tsig signed messages
		/// </summary>
		// ReSharper disable once InconsistentNaming
		public TSigRecord? TSigOptions { get; set; }
		#endregion

		internal static DnsMessageBase CreateByFlag(byte[] package, DnsServer.SelectTsigKey? tsigKeySelector, byte[]? originalMac)
		{
			return CreateByFlagSpan(package.AsSpan(), package, null, tsigKeySelector, originalMac);
		}

		internal static DnsMessageBase CreateByFlag(ArraySegment<byte> package, DnsServer.SelectTsigKey? tsigKeySelector, byte[]? originalMac)
		{
			return CreateByFlagSpan(package.AsSpan(), null, package, tsigKeySelector, originalMac);
		}

		internal static DnsMessageBase CreateByFlag(IList<byte> package, DnsServer.SelectTsigKey? tsigKeySelector, byte[]? originalMac)
		{
			if (package is byte[] arr)
				return CreateByFlag(arr, tsigKeySelector, originalMac);
			if (package is ArraySegment<byte> seg)
				return CreateByFlagSpan(seg.AsSpan(), package, null, tsigKeySelector, originalMac);

			var flagPosition = 2;
			var flags = ParseUShort(package, ref flagPosition);

			DnsMessageBase res = (OperationCode) ((flags & 0x7800) >> 11) switch
			{
				OperationCode.Update => new DnsUpdateMessage(initializeTransactionId: false),
				_ => new DnsMessage(initializeTransactionId: false)
			};

			res.ParseInternal(package, tsigKeySelector, originalMac);
			return res;
		}

		private static DnsMessageBase CreateByFlagSpan(ReadOnlySpan<byte> span, IList<byte>? dataList, ArraySegment<byte>? segment, DnsServer.SelectTsigKey? tsigKeySelector, byte[]? originalMac)
		{
			if (span.Length < 12)
				throw new ArgumentOutOfRangeException(nameof(span), "DNS header requires at least 12 bytes.");

			ushort flags = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(2, 2));

			DnsMessageBase res = (OperationCode) ((flags & 0x7800) >> 11) switch
			{
				OperationCode.Update => new DnsUpdateMessage(initializeTransactionId: false),
				_ => new DnsMessage(initializeTransactionId: false)
			};

			res.ParseInternal(span, dataList, segment, tsigKeySelector, originalMac);
			return res;
		}

		#region Parsing
		internal static TMessage Parse<TMessage>(byte[] package)
			where TMessage : DnsMessageBase, new()
		{
			return Parse<TMessage>(package, null, null);
		}

		internal static TMessage Parse<TMessage>(ArraySegment<byte> package)
			where TMessage : DnsMessageBase, new()
		{
			return Parse<TMessage>(package, null, null);
		}

		internal static TMessage Parse<TMessage>(IList<byte> package)
			where TMessage : DnsMessageBase, new()
		{
			return Parse<TMessage>(package, null, null);
		}

		internal static TMessage Parse<TMessage>(byte[] data, DnsServer.SelectTsigKey? tsigKeySelector, byte[]? originalMac)
			where TMessage : DnsMessageBase, new()
		{
			var result = CreateEmptyForParsing<TMessage>();
			result.ParseInternal(data.AsSpan(), data, null, tsigKeySelector, originalMac);
			return result;
		}

		internal static TMessage Parse<TMessage>(ArraySegment<byte> data, DnsServer.SelectTsigKey? tsigKeySelector, byte[]? originalMac)
			where TMessage : DnsMessageBase, new()
		{
			var result = CreateEmptyForParsing<TMessage>();
			result.ParseInternal(data.AsSpan(), null, data, tsigKeySelector, originalMac);
			return result;
		}

		internal static TMessage Parse<TMessage>(IList<byte> data, DnsServer.SelectTsigKey? tsigKeySelector, byte[]? originalMac)
			where TMessage : DnsMessageBase, new()
		{
			if (data is byte[] arr)
				return Parse<TMessage>(arr, tsigKeySelector, originalMac);

			var result = CreateEmptyForParsing<TMessage>();
			if (data is ArraySegment<byte> seg)
				result.ParseInternal(seg.AsSpan(), data, null, tsigKeySelector, originalMac);
			else
				result.ParseInternal(data, tsigKeySelector, originalMac);
			return result;
		}

		private static TMessage CreateEmptyForParsing<TMessage>()
			where TMessage : DnsMessageBase, new()
		{
			if (typeof(TMessage) == typeof(DnsMessage))
				return (TMessage) (object) new DnsMessage(initializeTransactionId: false);
			if (typeof(TMessage) == typeof(DnsUpdateMessage))
				return (TMessage) (object) new DnsUpdateMessage(initializeTransactionId: false);
			return new TMessage();
		}

		internal void ReparseSpan(ReadOnlySpan<byte> span, ArraySegment<byte>? segment, DnsServer.SelectTsigKey? tsigKeySelector, byte[]? originalMac)
		{
			TSigOptions = null;
			RawPacketBytes = ReadOnlyMemory<byte>.Empty;
			ClearSectionsForPool(keepQuestionSlot: true);
			ParseInternal(span, null, segment, tsigKeySelector, originalMac);
		}

		internal void ResetForPool()
		{
			TSigOptions = null;
			RawPacketBytes = ReadOnlyMemory<byte>.Empty;
			ClearSectionsForPool(keepQuestionSlot: true);
			if (_additionalRecords != null && _additionalRecords.Count > 0)
				_additionalRecords.Clear();
		}

		private void ParseInternal(ReadOnlySpan<byte> span, IList<byte>? dataList, ArraySegment<byte>? segment, DnsServer.SelectTsigKey? tsigKeySelector, byte[]? originalMac)
		{
			int currentPosition = 0;

			ParseHeaderSpan(span, ref currentPosition, out int questionCount, out int answerRecordCount, out int authorityRecordCount, out int additionalRecordCount);

			if (questionCount == 0)
			{
				ClearSectionsForPool(keepQuestionSlot: false);
			}
			else if (questionCount == 1 && TryReuseSingleQuestion(span, ref currentPosition))
			{
				// Single pooled DnsQuestion updated in place.
			}
			else
			{
				var targetQuestions = GetOrPrepareQuestionList(questionCount);
				if (targetQuestions != null)
				{
					for (var i = 0; i < questionCount; i++)
					{
						targetQuestions.Add(DnsQuestion.Parse(span, ref currentPosition));
					}
				}
				else
				{
					dataList ??= segment!.Value;
					ParseQuestionSection(dataList, ref currentPosition, questionCount);
				}
			}

			if (answerRecordCount > 0)
			{
				ParseAnswerSectionSpan(span, ref currentPosition, answerRecordCount, ref dataList, segment);
			}

			if (authorityRecordCount > 0)
			{
				ParseAuthoritySectionSpan(span, ref currentPosition, authorityRecordCount, ref dataList, segment);
			}

			if (additionalRecordCount > 0)
			{
				var add = _additionalRecords;
				if (add == null)
				{
					add = _additionalRecords = new List<DnsRecordBase>(additionalRecordCount);
				}
				else
				{
					if (add.Count > 0)
						add.Clear();
					add.EnsureCapacity(additionalRecordCount);
				}
				ParseRecordSectionIntoSpan(add, span, ref currentPosition, additionalRecordCount, ref dataList, segment);
				if (add.Count > 0 && add[^1].RecordType == RecordType.TSig)
				{
					dataList ??= segment!.Value;
					ValidateTrailingTSig(dataList, tsigKeySelector, originalMac);
				}
			}
			else if (_additionalRecords != null && _additionalRecords.Count > 0)
			{
				_additionalRecords.Clear();
			}
		}

		private void ParseInternal(IList<byte> data, DnsServer.SelectTsigKey? tsigKeySelector, byte[]? originalMac)
		{
			int currentPosition = 0;

			ParseHeader(data, ref currentPosition, out int questionCount, out int answerRecordCount, out int authorityRecordCount, out int additionalRecordCount);

			ParseQuestionSection(data, ref currentPosition, questionCount);
			ParseAnswerSection(data, ref currentPosition, answerRecordCount);
			ParseAuthoritySection(data, ref currentPosition, authorityRecordCount);
			if (additionalRecordCount > 0)
			{
				var add = _additionalRecords;
				if (add == null)
				{
					add = _additionalRecords = new List<DnsRecordBase>(additionalRecordCount);
				}
				else
				{
					if (add.Count > 0)
						add.Clear();
					add.EnsureCapacity(additionalRecordCount);
				}
				ParseRecordSectionInto(add, data, ref currentPosition, additionalRecordCount);
				ValidateTrailingTSig(data, tsigKeySelector, originalMac);
			}
			else if (_additionalRecords != null && _additionalRecords.Count > 0)
			{
				_additionalRecords.Clear();
			}
		}

		private void ValidateTrailingTSig(IList<byte> data, DnsServer.SelectTsigKey? tsigKeySelector, byte[]? originalMac)
		{
			if (_additionalRecords != null && _additionalRecords.Count > 0)
			{
				int tSigPos = -1;
				for (int i = 0; i < _additionalRecords.Count; i++)
				{
					if (_additionalRecords[i].RecordType == RecordType.TSig)
					{
						tSigPos = i;
						break;
					}
				}

				if (tSigPos == (_additionalRecords.Count - 1))
				{
					TSigOptions = (TSigRecord) _additionalRecords[tSigPos];

					_additionalRecords.RemoveAt(tSigPos);

					TSigOptions.ValidationResult = TSigOptions.ValidateTSig(data, _additionalRecords.Count, tsigKeySelector, originalMac);
				}
			}
		}

		private void ParseHeader(IList<byte> data, ref int currentPosition, out int questionCount, out int answerRecordCount, out int authorityRecordCount, out int additionalRecordCount)
		{
			if (data is byte[] byteArray)
			{
				ParseHeaderSpan(byteArray.AsSpan(), ref currentPosition, out questionCount, out answerRecordCount, out authorityRecordCount, out additionalRecordCount);
			}
			else if (data is ArraySegment<byte> arraySegment)
			{
				ParseHeaderSpan(arraySegment.AsSpan(), ref currentPosition, out questionCount, out answerRecordCount, out authorityRecordCount, out additionalRecordCount);
			}
			else
			{
				TransactionID = ParseUShort(data, ref currentPosition);
				Flags = ParseUShort(data, ref currentPosition);
				questionCount = ParseUShort(data, ref currentPosition);
				answerRecordCount = ParseUShort(data, ref currentPosition);
				authorityRecordCount = ParseUShort(data, ref currentPosition);
				additionalRecordCount = ParseUShort(data, ref currentPosition);
			}
		}

		private void ParseHeaderSpan(ReadOnlySpan<byte> data, ref int currentPosition, out int questionCount, out int answerRecordCount, out int authorityRecordCount, out int additionalRecordCount)
		{
			if (data.Length - currentPosition < 12)
				throw new ArgumentOutOfRangeException(nameof(data), "DNS header requires at least 12 bytes.");

			var header = data.Slice(currentPosition, 12);
			TransactionID = BinaryPrimitives.ReadUInt16BigEndian(header);
			Flags = BinaryPrimitives.ReadUInt16BigEndian(header.Slice(2));
			questionCount = BinaryPrimitives.ReadUInt16BigEndian(header.Slice(4));
			answerRecordCount = BinaryPrimitives.ReadUInt16BigEndian(header.Slice(6));
			authorityRecordCount = BinaryPrimitives.ReadUInt16BigEndian(header.Slice(8));
			additionalRecordCount = BinaryPrimitives.ReadUInt16BigEndian(header.Slice(10));
			currentPosition += 12;
		}

		internal virtual List<DnsQuestion>? GetOrPrepareQuestionList(int capacity) => null;

		internal virtual bool TryReuseSingleQuestion(ReadOnlySpan<byte> span, ref int currentPosition) => false;

		internal virtual void ClearSectionsForPool(bool keepQuestionSlot) { }

		protected void ParseQuestionSection(IList<byte> data, ref int currentPosition, int recordCount)
		{
			if (recordCount == 0)
				return;

			var targetList = GetOrPrepareQuestionList(recordCount);
			if (targetList != null)
			{
				for (var i = 0; i < recordCount; i++)
				{
					targetList.Add(DnsQuestion.Parse(data, ref currentPosition));
				}

				return;
			}

			var questions = new List<DnsQuestion>(recordCount);

			for (var i = 0; i < recordCount; i++)
			{
				questions.Add(DnsQuestion.Parse(data, ref currentPosition));
			}

			SetQuestionSection(questions);
		}

		protected abstract void ParseAnswerSection(IList<byte> data, ref int currentPosition, int recordCount);

		internal virtual void ParseAnswerSectionSpan(ReadOnlySpan<byte> data, ref int currentPosition, int recordCount, ref IList<byte>? lazyDataList, ArraySegment<byte>? segment)
		{
			lazyDataList ??= segment!.Value;
			ParseAnswerSection(lazyDataList, ref currentPosition, recordCount);
		}

		protected abstract void ParseAuthoritySection(IList<byte> data, ref int currentPosition, int recordCount);

		internal virtual void ParseAuthoritySectionSpan(ReadOnlySpan<byte> data, ref int currentPosition, int recordCount, ref IList<byte>? lazyDataList, ArraySegment<byte>? segment)
		{
			lazyDataList ??= segment!.Value;
			ParseAuthoritySection(lazyDataList, ref currentPosition, recordCount);
		}

		internal static void ParseRecordSectionIntoSpan(List<DnsRecordBase> target, ReadOnlySpan<byte> resultData, ref int currentPosition, int recordCount, ref IList<byte>? lazyDataList, ArraySegment<byte>? segment)
		{
			for (var i = 0; i < recordCount; i++)
			{
				target.Add(DnsRecordBase.ParseRecordFromMessage(resultData, ref currentPosition, ref lazyDataList, segment));
			}
		}

		protected static void ParseRecordSectionInto(List<DnsRecordBase> target, IList<byte> resultData, ref int currentPosition, int recordCount)
		{
			for (var i = 0; i < recordCount; i++)
			{
				target.Add(DnsRecordBase.ParseRecordFromMessage(resultData, ref currentPosition));
			}
		}

		protected static List<DnsRecordBase> ParseRecordSection(IList<byte> resultData, ref int currentPosition, int recordCount)
		{
			var sectionList = new List<DnsRecordBase>(recordCount);
			ParseRecordSectionInto(sectionList, resultData, ref currentPosition, recordCount);
			return sectionList;
		}

		#region Helper methods for parsing records
		internal static string ParseText(ReadOnlySpan<byte> resultData, ref int currentPosition)
		{
			int length = resultData[currentPosition++];
			return ParseText(resultData, ref currentPosition, length);
		}

		internal static string ParseText(ReadOnlySpan<byte> resultData, ref int currentPosition, int length)
		{
			if (length == 0)
				return String.Empty;

			var str = Encoding.ASCII.GetString(resultData.Slice(currentPosition, length));
			currentPosition += length;
			return str;
		}

		internal static string ParseText(IList<byte> resultData, ref int currentPosition)
		{
			int length = resultData[currentPosition++];
			return ParseText(resultData, ref currentPosition, length);
		}

		internal static string ParseText(IList<byte> resultData, ref int currentPosition, int length)
		{
			if (length == 0)
				return String.Empty;

			if (resultData is byte[] byteArray)
			{
				var str = Encoding.ASCII.GetString(byteArray.AsSpan(currentPosition, length));
				currentPosition += length;
				return str;
			}
			else if (resultData is ArraySegment<byte> arraySegment)
			{
				var str = Encoding.ASCII.GetString(arraySegment.AsSpan(currentPosition, length));
				currentPosition += length;
				return str;
			}

			return Encoding.ASCII.GetString(ParseByteData(resultData, ref currentPosition, length));
		}

		internal static DomainName ParseDomainName(byte[] resultData, ref int currentPosition)
			=> ParseDomainName(resultData.AsSpan(), ref currentPosition);

		internal static DomainName ParseDomainName(ReadOnlySpan<byte> resultData, ref int currentPosition)
		{
			DomainName res = ParseDomainName(resultData, currentPosition, out var firstLabelLength);
			currentPosition += firstLabelLength;
			return res;
		}

		internal static DomainName ParseDomainName(IList<byte> resultData, ref int currentPosition)
		{
			if (resultData is byte[] byteArray)
				return ParseDomainName(byteArray.AsSpan(), ref currentPosition);

			if (resultData is ArraySegment<byte> arraySegment)
				return ParseDomainName(arraySegment.AsSpan(), ref currentPosition);

			DomainName res = ParseDomainName(resultData, currentPosition, out var firstLabelLength);
			currentPosition += firstLabelLength;
			return res;
		}

		internal static ushort ParseUShort(byte[] resultData, ref int currentPosition)
			=> ParseUShort(resultData.AsSpan(), ref currentPosition);

		internal static ushort ParseUShort(ReadOnlySpan<byte> resultData, ref int currentPosition)
		{
			ushort res = BinaryPrimitives.ReadUInt16BigEndian(resultData.Slice(currentPosition, 2));
			currentPosition += 2;
			return res;
		}

		internal static ushort ParseUShort(IList<byte> resultData, ref int currentPosition)
		{
			if (resultData is byte[] byteArray)
			{
				ushort res = BinaryPrimitives.ReadUInt16BigEndian(byteArray.AsSpan(currentPosition, 2));
				currentPosition += 2;
				return res;
			}
			else if (resultData is ArraySegment<byte> arraySegment)
			{
				ushort res = BinaryPrimitives.ReadUInt16BigEndian(arraySegment.AsSpan(currentPosition, 2));
				currentPosition += 2;
				return res;
			}

			if (BitConverter.IsLittleEndian)
				return (ushort) ((resultData[currentPosition++] << 8) | resultData[currentPosition++]);

			return (ushort) (resultData[currentPosition++] | (resultData[currentPosition++] << 8));
		}

		internal static int ParseInt(ReadOnlySpan<byte> resultData, ref int currentPosition)
		{
			int res = BinaryPrimitives.ReadInt32BigEndian(resultData.Slice(currentPosition, 4));
			currentPosition += 4;
			return res;
		}

		internal static int ParseInt(IList<byte> resultData, ref int currentPosition)
		{
			if (resultData is byte[] byteArray)
			{
				int res = BinaryPrimitives.ReadInt32BigEndian(byteArray.AsSpan(currentPosition, 4));
				currentPosition += 4;
				return res;
			}
			else if (resultData is ArraySegment<byte> arraySegment)
			{
				int res = BinaryPrimitives.ReadInt32BigEndian(arraySegment.AsSpan(currentPosition, 4));
				currentPosition += 4;
				return res;
			}

			if (BitConverter.IsLittleEndian)
				return ((resultData[currentPosition++] << 24) | (resultData[currentPosition++] << 16) | (resultData[currentPosition++] << 8) | resultData[currentPosition++]);

			return (resultData[currentPosition++] | (resultData[currentPosition++] << 8) | (resultData[currentPosition++] << 16) | (resultData[currentPosition++] << 24));
		}

		internal static uint ParseUInt(IList<byte> resultData, ref int currentPosition)
		{
			if (resultData is byte[] byteArray)
			{
				uint res = BinaryPrimitives.ReadUInt32BigEndian(byteArray.AsSpan(currentPosition, 4));
				currentPosition += 4;
				return res;
			}
			else if (resultData is ArraySegment<byte> arraySegment)
			{
				uint res = BinaryPrimitives.ReadUInt32BigEndian(arraySegment.AsSpan(currentPosition, 4));
				currentPosition += 4;
				return res;
			}

			if (BitConverter.IsLittleEndian)
				return (((uint) resultData[currentPosition++] << 24) | ((uint) resultData[currentPosition++] << 16) | ((uint) resultData[currentPosition++] << 8) | resultData[currentPosition++]);

			return (resultData[currentPosition++] | ((uint) resultData[currentPosition++] << 8) | ((uint) resultData[currentPosition++] << 16) | ((uint) resultData[currentPosition++] << 24));
		}

		internal static ulong ParseULong(IList<byte> resultData, ref int currentPosition)
		{
			if (resultData is byte[] byteArray)
			{
				ulong res = BinaryPrimitives.ReadUInt64BigEndian(byteArray.AsSpan(currentPosition, 8));
				currentPosition += 8;
				return res;
			}
			else if (resultData is ArraySegment<byte> arraySegment)
			{
				ulong res = BinaryPrimitives.ReadUInt64BigEndian(arraySegment.AsSpan(currentPosition, 8));
				currentPosition += 8;
				return res;
			}

			if (BitConverter.IsLittleEndian)
				return ((ulong) ParseUInt(resultData, ref currentPosition) << 32) | ParseUInt(resultData, ref currentPosition);

			return ParseUInt(resultData, ref currentPosition) | ((ulong) ParseUInt(resultData, ref currentPosition) << 32);
		}

		[InlineArray(8)]
		private struct LabelBuffer8
		{
			private string _element0;
		}

		private static DomainName ParseDomainName(ReadOnlySpan<byte> resultData, int currentPosition, out int uncompressedLabelBytes)
		{
			int scanPos = currentPosition;
			int maxPos = resultData.Length;
			uint hash = 2166136261u;
			int wireLen = 0;

			while (scanPos < maxPos)
			{
				byte len = resultData[scanPos++];
				wireLen++;
				hash = (hash ^ len) * 16777619u;

				if (len == 0)
				{
					if (wireLen == 1)
					{
						uncompressedLabelBytes = 1;
						return DomainName.Root;
					}

					if (wireLen <= 128)
					{
						var wireSpan = resultData.Slice(currentPosition, wireLen);
						var slotIdx = (int) (hash & WireDomainCacheMask);
						var cached = Volatile.Read(ref s_wireDomainCache[slotIdx]);
						if (cached != null && cached.WireBytes.AsSpan().SequenceEqual(wireSpan))
						{
							uncompressedLabelBytes = wireLen;
							return cached.Name;
						}

						var parsed = ParseDomainNameUncached(resultData, currentPosition, out uncompressedLabelBytes);
						if (uncompressedLabelBytes == wireLen && parsed != DomainName.Root)
						{
							Volatile.Write(ref s_wireDomainCache[slotIdx], new WireDomainCacheEntry(wireSpan.ToArray(), parsed));
						}
						return parsed;
					}

					break;
				}

				if (len >= 64 || scanPos + len > maxPos || wireLen + len > 128)
					break;

				var labelSlice = resultData.Slice(scanPos, len);
				for (int k = 0; k < labelSlice.Length; k++)
					hash = (hash ^ labelSlice[k]) * 16777619u;

				scanPos += len;
				wireLen += len;
			}

			return ParseDomainNameUncached(resultData, currentPosition, out uncompressedLabelBytes);
		}

		private static DomainName ParseDomainNameUncached(ReadOnlySpan<byte> resultData, int currentPosition, out int uncompressedLabelBytes)
		{
			LabelBuffer8 inlineLabels = default;
			int labelCount = 0;
			List<string>? overflowLabels = null;

			bool isInUncompressedSpace = true;
			uncompressedLabelBytes = 0;

			for (int i = 0; i < 127; i++) // max is 127 labels (see RFC 2065)
			{
				byte currentByte = resultData[currentPosition++];
				if (currentByte == 0)
				{
					// end of domain, RFC1035
					if (isInUncompressedSpace)
						uncompressedLabelBytes += 1;

					if (labelCount == 0 && overflowLabels == null)
						return DomainName.Root;

					if (overflowLabels != null)
						return new DomainName(overflowLabels.ToArray());

					string[] labelsArr = new string[labelCount];
					((ReadOnlySpan<string>) inlineLabels).Slice(0, labelCount).CopyTo(labelsArr);
					return new DomainName(labelsArr);
				}
				else if (currentByte >= 192)
				{
					// Pointer, RFC1035
					if (isInUncompressedSpace)
					{
						uncompressedLabelBytes += 2;
						isInUncompressedSpace = false;
					}

					int pointer = ((currentByte - 192) << 8) | resultData[currentPosition];
					currentPosition = pointer;
				}
				else if (currentByte == 65)
				{
					// binary EDNS label, RFC2673, RFC3363, RFC3364
					int length = resultData[currentPosition++];
					if (isInUncompressedSpace)
						uncompressedLabelBytes += 1;
					if (length == 0)
						length = 256;

					StringBuilder sb = new StringBuilder();
					sb.Append(@"\[x");
					string suffix = "/" + length + "]";

					do
					{
						currentByte = resultData[currentPosition++];
						if (isInUncompressedSpace)
							uncompressedLabelBytes += 1;

						if (length < 8)
						{
							currentByte &= (byte) (0xff >> (8 - length));
						}

						sb.Append(currentByte.ToString("x2"));
						length -= 8;
					} while (length > 0);

					sb.Append(suffix);
					string binaryLabel = sb.ToString();
					if (overflowLabels == null && labelCount < 8)
						inlineLabels[labelCount++] = binaryLabel;
					else
						AddLabelOverflow(binaryLabel, ref inlineLabels, ref labelCount, ref overflowLabels);
				}
				else if (currentByte >= 64)
				{
					// extended dns label RFC 2671
					throw new NotSupportedException("Unsupported extended dns label");
				}
				else
				{
					if (isInUncompressedSpace)
						uncompressedLabelBytes += 1 + currentByte;

					string label = currentByte == 0
						? String.Empty
						: DomainName.LabelPool.GetOrAdd(resultData.Slice(currentPosition, currentByte), Encoding.ASCII);
					currentPosition += currentByte;
					if (overflowLabels == null && labelCount < 8)
						inlineLabels[labelCount++] = label;
					else
						AddLabelOverflow(label, ref inlineLabels, ref labelCount, ref overflowLabels);
				}
			}

			throw new FormatException("Domain name could not be parsed. Invalid message?");
		}

		[MethodImpl(MethodImplOptions.NoInlining)]
		private static void AddLabelOverflow(string label, ref LabelBuffer8 inlineLabels, ref int labelCount, ref List<string>? overflowLabels)
		{
			if (overflowLabels == null)
			{
				overflowLabels = new List<string>(16);
				for (int i = 0; i < 8; i++)
					overflowLabels.Add(inlineLabels[i]);
			}

			overflowLabels.Add(label);
		}

		private static DomainName ParseDomainName(IList<byte> resultData, int currentPosition, out int uncompressedLabelBytes)
		{
			List<string> labels = new List<string>();

			bool isInUncompressedSpace = true;
			uncompressedLabelBytes = 0;

			for (int i = 0; i < 127; i++) // max is 127 labels (see RFC 2065)
			{
				byte currentByte = resultData[currentPosition++];
				if (currentByte == 0)
				{
					// end of domain, RFC1035
					if (isInUncompressedSpace)
						uncompressedLabelBytes += 1;

					return labels.Count == 0 ? DomainName.Root : new DomainName(labels.ToArray());
				}
				else if (currentByte >= 192)
				{
					// Pointer, RFC1035

					if (isInUncompressedSpace)
					{
						uncompressedLabelBytes += 2;
						isInUncompressedSpace = false;
					}

					int pointer;
					if (BitConverter.IsLittleEndian)
					{
						pointer = (ushort) (((currentByte - 192) << 8) | resultData[currentPosition]);
					}
					else
					{
						pointer = (ushort) ((currentByte - 192) | (resultData[currentPosition] << 8));
					}

					currentPosition = pointer;
				}
				else if (currentByte == 65)
				{
					// binary EDNS label, RFC2673, RFC3363, RFC3364
					int length = resultData[currentPosition++];
					if (isInUncompressedSpace)
						uncompressedLabelBytes += 1;
					if (length == 0)
						length = 256;

					StringBuilder sb = new StringBuilder();

					sb.Append(@"\[x");
					string suffix = "/" + length + "]";

					do
					{
						currentByte = resultData[currentPosition++];
						if (isInUncompressedSpace)
							uncompressedLabelBytes += 1;

						if (length < 8)
						{
							currentByte &= (byte) (0xff >> (8 - length));
						}

						sb.Append(currentByte.ToString("x2"));

						length = length - 8;
					} while (length > 0);

					sb.Append(suffix);

					labels.Add(sb.ToString());
				}
				else if (currentByte >= 64)
				{
					// extended dns label RFC 2671
					throw new NotSupportedException("Unsupported extended dns label");
				}
				else
				{
					// append additional text part
					if (isInUncompressedSpace)
						uncompressedLabelBytes += 1 + currentByte;

					labels.Add(ParseText(resultData, ref currentPosition, currentByte));
				}
			}

			throw new FormatException("Domain name could not be parsed. Invalid message?");
		}

		internal static byte[] ParseByteData(IList<byte> resultData, ref int currentPosition, int length)
		{
			if (length == 0)
			{
				return Array.Empty<byte>();
			}
			else
			{
				if (resultData is ArraySegment<byte> arraySegment)
				{
					var res = arraySegment.AsSpan(currentPosition, length).ToArray();
					currentPosition += length;
					return res;
				}
				else if (resultData is byte[] byteArray)
				{
					var res = new byte[length];
					Buffer.BlockCopy(byteArray, currentPosition, res, 0, length);
					currentPosition += length;
					return res;
				}
				else
				{
					var res = new byte[length];
					for (var i = 0; i < length; i++)
					{
						res[i] = resultData[currentPosition++];
					}

					return res;
				}
			}
		}
		#endregion
		#endregion

		#region Serializing
		protected virtual void PrepareEncoding() { }

		internal DnsRawPackage Encode()
		{
			return Encode(null, false, out _);
		}

		internal DnsRawPackage Encode(byte[]? originalTsigMac)
		{
			return Encode(originalTsigMac, false, out _);
		}

		protected abstract int GetSectionsMaxLength();

		protected abstract void EncodeSections(IList<byte> messageData, ref int position, Dictionary<DomainName, ushort> domainNames);

		internal virtual bool TryEncodeSectionsSpan(byte[] buffer, int messageOffset, int messageLength, ref int position, Dictionary<DomainName, ushort> domainNames)
			=> false;

		internal DnsRawPackage Encode(byte[]? originalTsigMac, bool isSubSequentResponse, out byte[]? newTSigMac)
		{
			int messageOffset = DnsRawPackage.LENGTH_HEADER_LENGTH;
			int maxLength = DnsRawPackage.LENGTH_HEADER_LENGTH;

			originalTsigMac ??= Array.Empty<byte>();

			if (TSigOptions != null)
			{
				if (!IsQuery)
				{
					messageOffset += 2 + originalTsigMac.Length;
					maxLength += 2 + originalTsigMac.Length;
				}

				maxLength += TSigOptions.MaximumLength;
			}

			maxLength += GetSectionsMaxLength();

			byte[] buffer = ArrayPool<byte>.Shared.Rent(maxLength);
			var domainNames = _compressionDictionary;
			if (domainNames != null)
			{
				_compressionDictionary = null;
				domainNames.Clear();
			}
			else
			{
				domainNames = new Dictionary<DomainName, ushort>(16);
			}

			try
			{
				int messageLength = maxLength - messageOffset;
				Span<byte> msgSpan = buffer.AsSpan(messageOffset, messageLength);

				int currentMessageDataPosition = 0;
				EncodeUShortSpan(msgSpan, ref currentMessageDataPosition, TransactionID);
				EncodeUShortSpan(msgSpan, ref currentMessageDataPosition, Flags);

				IList<byte>? boxedMessageData = null;
				if (!TryEncodeSectionsSpan(buffer, messageOffset, messageLength, ref currentMessageDataPosition, domainNames))
				{
					boxedMessageData = new ArraySegment<byte>(buffer, messageOffset, messageLength);
					EncodeSections(boxedMessageData, ref currentMessageDataPosition, domainNames);
				}

				if (TSigOptions == null)
				{
					newTSigMac = null;
				}
				else
				{
					if (!IsQuery)
					{
						BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(DnsRawPackage.LENGTH_HEADER_LENGTH, 2), (ushort) originalTsigMac.Length);
						Buffer.BlockCopy(originalTsigMac, 0, buffer, DnsRawPackage.LENGTH_HEADER_LENGTH + 2, originalTsigMac.Length);
					}

					boxedMessageData ??= new ArraySegment<byte>(buffer, messageOffset, messageLength);
					BinaryPrimitives.WriteUInt16BigEndian(msgSpan.Slice(0, 2), TSigOptions.OriginalID);

					int tsigVariablesPosition = currentMessageDataPosition;

					if (isSubSequentResponse)
					{
						TSigRecord.EncodeDateTime(boxedMessageData, ref tsigVariablesPosition, TSigOptions.TimeSigned);
						EncodeUShortSpan(msgSpan, ref tsigVariablesPosition, (ushort) TSigOptions.Fudge.TotalSeconds);
					}
					else
					{
						EncodeDomainNameSpan(msgSpan, ref tsigVariablesPosition, TSigOptions.Name, null, false);
						EncodeUShortSpan(msgSpan, ref tsigVariablesPosition, (ushort) TSigOptions.RecordClass);
						EncodeIntSpan(msgSpan, ref tsigVariablesPosition, (ushort) TSigOptions.TimeToLive);
						EncodeDomainNameSpan(msgSpan, ref tsigVariablesPosition, TSigAlgorithmHelper.GetDomainName(TSigOptions.Algorithm), null, false);
						TSigRecord.EncodeDateTime(boxedMessageData, ref tsigVariablesPosition, TSigOptions.TimeSigned);
						EncodeUShortSpan(msgSpan, ref tsigVariablesPosition, (ushort) TSigOptions.Fudge.TotalSeconds);
						EncodeUShortSpan(msgSpan, ref tsigVariablesPosition, (ushort) TSigOptions.Error);
						EncodeUShortSpan(msgSpan, ref tsigVariablesPosition, (ushort) TSigOptions.OtherData.Length);
						TSigOptions.OtherData.CopyTo(msgSpan.Slice(tsigVariablesPosition));
						tsigVariablesPosition += TSigOptions.OtherData.Length;
					}

					var hashAlgorithm = TSigAlgorithmHelper.GetHashAlgorithm(TSigOptions.Algorithm);
					if ((hashAlgorithm != null) && (TSigOptions.KeyData != null) && (TSigOptions.KeyData.Length > 0))
					{
						hashAlgorithm.Init(new KeyParameter(TSigOptions.KeyData));
						newTSigMac = new byte[hashAlgorithm.GetMacSize()];
						hashAlgorithm.BlockUpdate(buffer, DnsRawPackage.LENGTH_HEADER_LENGTH, tsigVariablesPosition + messageOffset - DnsRawPackage.LENGTH_HEADER_LENGTH);
						hashAlgorithm.DoFinal(newTSigMac, 0);

						if (!IsQuery && originalTsigMac.Length != 0 && originalTsigMac.Length < hashAlgorithm.GetMacSize())
						{
							newTSigMac = newTSigMac[..originalTsigMac.Length];
						}
					}
					else
					{
						newTSigMac = Array.Empty<byte>();
					}

					BinaryPrimitives.WriteUInt16BigEndian(msgSpan.Slice(0, 2), TransactionID);
					BinaryPrimitives.WriteUInt16BigEndian(msgSpan.Slice(10, 2), (ushort) (AdditionalRecords.Count + 1));

					TSigOptions.Encode(boxedMessageData, ref currentMessageDataPosition, domainNames, newTSigMac);
				}

				int frameOffset = messageOffset - DnsRawPackage.LENGTH_HEADER_LENGTH;
				int framedLength = currentMessageDataPosition + DnsRawPackage.LENGTH_HEADER_LENGTH;
				BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(frameOffset, DnsRawPackage.LENGTH_HEADER_LENGTH), (ushort) currentMessageDataPosition);

				return new DnsRawPackage(new ArraySegment<byte>(buffer, frameOffset, framedLength), currentMessageDataPosition, buffer);
			}
			catch
			{
				ArrayPool<byte>.Shared.Return(buffer);
				throw;
			}
			finally
			{
				if (domainNames.Count <= 512)
				{
					domainNames.Clear();
					_compressionDictionary ??= domainNames;
				}
			}
		}

		internal static void EncodeUShortSpan(Span<byte> buffer, ref int currentPosition, ushort value)
		{
			BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(currentPosition, 2), value);
			currentPosition += 2;
		}

		internal static void EncodeIntSpan(Span<byte> buffer, ref int currentPosition, int value)
		{
			BinaryPrimitives.WriteInt32BigEndian(buffer.Slice(currentPosition, 4), value);
			currentPosition += 4;
		}

		internal static void EncodeUShort(IList<byte> buffer, int currentPosition, ushort value)
		{
			EncodeUShort(buffer, ref currentPosition, value);
		}

		internal static void EncodeUShort(IList<byte> buffer, ref int currentPosition, ushort value)
		{
			if (buffer is ArraySegment<byte> seg)
			{
				BinaryPrimitives.WriteUInt16BigEndian(seg.AsSpan(currentPosition, 2), value);
				currentPosition += 2;
				return;
			}
			else if (buffer is byte[] arr)
			{
				BinaryPrimitives.WriteUInt16BigEndian(arr.AsSpan(currentPosition, 2), value);
				currentPosition += 2;
				return;
			}

			if (BitConverter.IsLittleEndian)
			{
				buffer[currentPosition++] = (byte) ((value >> 8) & 0xff);
				buffer[currentPosition++] = (byte) (value & 0xff);
			}
			else
			{
				buffer[currentPosition++] = (byte) (value & 0xff);
				buffer[currentPosition++] = (byte) ((value >> 8) & 0xff);
			}
		}

		internal static void EncodeInt(IList<byte> buffer, ref int currentPosition, int value)
		{
			if (buffer is ArraySegment<byte> seg)
			{
				BinaryPrimitives.WriteInt32BigEndian(seg.AsSpan(currentPosition, 4), value);
				currentPosition += 4;
				return;
			}
			else if (buffer is byte[] arr)
			{
				BinaryPrimitives.WriteInt32BigEndian(arr.AsSpan(currentPosition, 4), value);
				currentPosition += 4;
				return;
			}

			if (BitConverter.IsLittleEndian)
			{
				buffer[currentPosition++] = (byte) ((value >> 24) & 0xff);
				buffer[currentPosition++] = (byte) ((value >> 16) & 0xff);
				buffer[currentPosition++] = (byte) ((value >> 8) & 0xff);
				buffer[currentPosition++] = (byte) (value & 0xff);
			}
			else
			{
				buffer[currentPosition++] = (byte) (value & 0xff);
				buffer[currentPosition++] = (byte) ((value >> 8) & 0xff);
				buffer[currentPosition++] = (byte) ((value >> 16) & 0xff);
				buffer[currentPosition++] = (byte) ((value >> 24) & 0xff);
			}
		}

		internal static void EncodeUInt(IList<byte> buffer, ref int currentPosition, uint value)
		{
			if (buffer is ArraySegment<byte> seg)
			{
				BinaryPrimitives.WriteUInt32BigEndian(seg.AsSpan(currentPosition, 4), value);
				currentPosition += 4;
				return;
			}
			else if (buffer is byte[] arr)
			{
				BinaryPrimitives.WriteUInt32BigEndian(arr.AsSpan(currentPosition, 4), value);
				currentPosition += 4;
				return;
			}

			if (BitConverter.IsLittleEndian)
			{
				buffer[currentPosition++] = (byte) ((value >> 24) & 0xff);
				buffer[currentPosition++] = (byte) ((value >> 16) & 0xff);
				buffer[currentPosition++] = (byte) ((value >> 8) & 0xff);
				buffer[currentPosition++] = (byte) (value & 0xff);
			}
			else
			{
				buffer[currentPosition++] = (byte) (value & 0xff);
				buffer[currentPosition++] = (byte) ((value >> 8) & 0xff);
				buffer[currentPosition++] = (byte) ((value >> 16) & 0xff);
				buffer[currentPosition++] = (byte) ((value >> 24) & 0xff);
			}
		}

		internal static void EncodeULong(IList<byte> buffer, ref int currentPosition, ulong value)
		{
			if (buffer is ArraySegment<byte> seg)
			{
				BinaryPrimitives.WriteUInt64BigEndian(seg.AsSpan(currentPosition, 8), value);
				currentPosition += 8;
				return;
			}
			else if (buffer is byte[] arr)
			{
				BinaryPrimitives.WriteUInt64BigEndian(arr.AsSpan(currentPosition, 8), value);
				currentPosition += 8;
				return;
			}

			if (BitConverter.IsLittleEndian)
			{
				EncodeUInt(buffer, ref currentPosition, (uint) ((value >> 32) & 0xffffffff));
				EncodeUInt(buffer, ref currentPosition, (uint) (value & 0xffffffff));
			}
			else
			{
				EncodeUInt(buffer, ref currentPosition, (uint) (value & 0xffffffff));
				EncodeUInt(buffer, ref currentPosition, (uint) ((value >> 32) & 0xffffffff));
			}
		}

		internal static void EncodeDomainName(IList<byte> messageData, ref int currentPosition, DomainName name, Dictionary<DomainName, ushort>? domainNames, bool useCanonical)
		{
			if (messageData is ArraySegment<byte> seg)
			{
				EncodeDomainNameSpan(seg.AsSpan(), ref currentPosition, name, domainNames, useCanonical);
				return;
			}
			else if (messageData is byte[] arr)
			{
				EncodeDomainNameSpan(arr.AsSpan(), ref currentPosition, name, domainNames, useCanonical);
				return;
			}

			if (name.LabelCount == 0)
			{
				messageData[currentPosition++] = 0;
				return;
			}

			var isCompressionAllowed = !useCanonical && (domainNames != null);

			if (isCompressionAllowed && domainNames!.TryGetValue(name, out var pointer))
			{
				EncodeUShort(messageData, ref currentPosition, pointer);
				return;
			}

			var label = name.Labels[0];

			if (isCompressionAllowed)
				domainNames![name] = (ushort) (currentPosition | 0xc000);

			messageData[currentPosition++] = (byte) label.Length;

			if (useCanonical)
				label = label.ToLowerInvariant();

			EncodeByteArray(messageData, ref currentPosition, Encoding.ASCII.GetBytes(label));

			EncodeDomainName(messageData, ref currentPosition, name.GetParentName(), domainNames, useCanonical);
		}

		internal static void EncodeDomainNameSpan(Span<byte> dest, ref int currentPosition, DomainName name, Dictionary<DomainName, ushort>? domainNames, bool useCanonical)
		{
			string[] labels = name.Labels;
			if (labels.Length == 0)
			{
				dest[currentPosition++] = 0;
				return;
			}

			bool isCompressionAllowed = !useCanonical && (domainNames != null);
			DomainName? currentName = name;

			for (int i = 0; i < labels.Length; i++)
			{
				if (isCompressionAllowed)
				{
					if (domainNames!.TryGetValue(currentName!, out var pointer))
					{
						BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(currentPosition, 2), pointer);
						currentPosition += 2;
						return;
					}

					domainNames[currentName!] = (ushort) (currentPosition | 0xc000);
				}

				string label = labels[i];
				dest[currentPosition++] = (byte) label.Length;

				int bytesWritten = Encoding.ASCII.GetBytes(label, dest.Slice(currentPosition));
				if (useCanonical)
				{
					Span<byte> labelSpan = dest.Slice(currentPosition, bytesWritten);
					for (int j = 0; j < labelSpan.Length; j++)
					{
						byte b = labelSpan[j];
						if (b is >= (byte) 'A' and <= (byte) 'Z')
							labelSpan[j] = (byte) (b + 0x20);
					}
				}

				currentPosition += bytesWritten;

				if (isCompressionAllowed && i + 1 < labels.Length)
				{
					currentName = currentName!.GetParentName();
				}
			}

			dest[currentPosition++] = 0;
		}

		internal static void EncodeTextBlock(IList<byte> messageData, ref int currentPosition, string text)
		{
			if (messageData is ArraySegment<byte> seg)
			{
				EncodeTextBlockSpan(seg.AsSpan(), ref currentPosition, text);
				return;
			}
			else if (messageData is byte[] arr)
			{
				EncodeTextBlockSpan(arr.AsSpan(), ref currentPosition, text);
				return;
			}

			var textData = Encoding.ASCII.GetBytes(text);

			var blockLength = Math.Min(255, textData.Length);
			messageData[currentPosition++] = (byte) blockLength;
			EncodeByteArray(messageData, ref currentPosition, textData, 0, blockLength);
		}

		internal static void EncodeTextBlockSpan(Span<byte> dest, ref int currentPosition, string text)
		{
			int byteCount = Encoding.ASCII.GetByteCount(text);
			if (byteCount <= 255)
			{
				dest[currentPosition++] = (byte) byteCount;
				currentPosition += Encoding.ASCII.GetBytes(text, dest.Slice(currentPosition));
				return;
			}

			byte[]? rented = byteCount <= 1024 ? null : ArrayPool<byte>.Shared.Rent(byteCount);
			try
			{
				Span<byte> tmp = rented != null ? rented.AsSpan(0, byteCount) : stackalloc byte[byteCount];
				Encoding.ASCII.GetBytes(text, tmp);
				dest[currentPosition++] = 255;
				tmp.Slice(0, 255).CopyTo(dest.Slice(currentPosition));
				currentPosition += 255;
			}
			finally
			{
				if (rented != null)
					ArrayPool<byte>.Shared.Return(rented);
			}
		}

		internal static void EncodeTextWithoutLength(IList<byte> messageData, ref int currentPosition, string text)
		{
			if (messageData is ArraySegment<byte> seg)
			{
				currentPosition += Encoding.ASCII.GetBytes(text, seg.AsSpan(currentPosition));
				return;
			}
			else if (messageData is byte[] arr)
			{
				currentPosition += Encoding.ASCII.GetBytes(text, arr.AsSpan(currentPosition));
				return;
			}

			byte[] textData = Encoding.ASCII.GetBytes(text);
			EncodeByteArray(messageData, ref currentPosition, textData, textData.Length);
		}

		internal static void EncodeByteSpan(IList<byte> messageData, ref int currentPosition, ReadOnlySpan<byte> data)
		{
			if (data.IsEmpty)
				return;

			if (messageData is ArraySegment<byte> arraySegment)
			{
				data.CopyTo(arraySegment.AsSpan(currentPosition));
				currentPosition += data.Length;
			}
			else if (messageData is byte[] byteArray)
			{
				data.CopyTo(byteArray.AsSpan(currentPosition));
				currentPosition += data.Length;
			}
			else
			{
				for (int i = 0; i < data.Length; i++)
				{
					messageData[currentPosition++] = data[i];
				}
			}
		}

		internal static void EncodeByteArray(IList<byte> messageData, ref int currentPosition, byte[]? data)
		{
			if (data != null)
			{
				EncodeByteArray(messageData, ref currentPosition, data, data.Length);
			}
		}

		internal static void EncodeByteArray(IList<byte> messageData, ref int currentPosition, byte[] data, int count)
		{
			EncodeByteArray(messageData, ref currentPosition, data, 0, count);
		}

		internal static void EncodeByteArray(IList<byte> messageData, ref int currentPosition, byte[] data, int dataOffset, int count)
		{
			try
			{
				if ((data != null) && (count > 0))
				{
					if (messageData is ArraySegment<byte> arraySegment)
					{
						Buffer.BlockCopy(data, dataOffset, arraySegment.Array!, arraySegment.Offset + currentPosition, count);
						currentPosition += count;
					}
					else if (messageData is byte[] byteArray)
					{
						Buffer.BlockCopy(data, dataOffset, byteArray, currentPosition, count);
						currentPosition += count;
					}
					else
					{
						for (var i = dataOffset; i < (dataOffset + count); i++)
						{
							messageData[currentPosition++] = data[i];
						}
					}
				}
			}
			catch
			{
				throw;
			}
		}

		internal static void EncodeByteList(IList<byte> messageData, ref int currentPosition, IList<byte> data, int dataOffset, int count)
		{
			if (data is ArraySegment<byte> arraySegment)
			{
				if (arraySegment.Array != null)
				{
					EncodeByteArray(messageData, ref currentPosition, arraySegment.Array, arraySegment.Offset + dataOffset, count);
				}
			}
			else if (data is byte[] byteArray)
			{
				EncodeByteArray(messageData, ref currentPosition, byteArray, dataOffset, count);
			}
			else
			{
				for (var i = dataOffset; i < (dataOffset + count); i++)
				{
					messageData[currentPosition++] = data[i];
				}
			}
		}

		internal abstract bool ValidateResponse(DnsMessageBase response);
		#endregion

		protected internal abstract void Add0x20Bits();

		protected internal abstract void AddSubsequentResponse(DnsMessageBase respone);

		protected internal abstract bool AllowMultipleResponses { get; }

		protected internal abstract IEnumerable<DnsMessageBase> SplitResponse();

		internal void WriteRfc8427Json(Utf8JsonWriter writer, JsonSerializerOptions options)
		{
			writer.WriteStartObject();

			writer.WriteNumber("ID", TransactionID);
			writer.WriteNumber("QR", IsQuery ? 0 : 1);
			writer.WriteNumber("Opcode", (ushort) OperationCodeInternal);
			writer.WriteNumber("AA", AAFlagInternal ? 1 : 0);
			writer.WriteNumber("TC", TCFlagInternal ? 1 : 0);
			writer.WriteNumber("RD", RDFlagInternal ? 1 : 0);
			writer.WriteNumber("RA", RAFlagInternal ? 1 : 0);
			writer.WriteNumber("AD", ADFlagInternal ? 1 : 0);
			writer.WriteNumber("CD", CDFlagInternal ? 1 : 0);
			writer.WriteNumber("RCODE", ((ushort) ReturnCode) & 0xf);

			WriteRfc8427JsonSections(writer, options);

			writer.WriteEndObject();
		}

		protected abstract void WriteRfc8427JsonSections(Utf8JsonWriter writer, JsonSerializerOptions options);

		protected void WriteRfc8427JsonSection<T>(string name, List<T> records, Utf8JsonWriter writer, JsonSerializerOptions options)
			where T : DnsMessageEntryBase
		{
			if (records.Count == 0)
				return;

			writer.WriteStartArray(name);

			foreach (var record in records)
			{
				record.WriteRfc8427Json(writer, options);
			}

			writer.WriteEndArray();
		}

		internal static TMessage ParseRfc8427Json<TMessage>(JsonElement json)
			where TMessage : DnsMessageBase, new()
		{
			var msg = new TMessage();

			DomainName? qname = null;
			var qclass = RecordClass.Invalid;
			var qtype = RecordType.Invalid;

			foreach (var prop in json.EnumerateObject())
			{
				if (prop.Value.ValueKind == JsonValueKind.Null)
					continue;

				switch (prop.Name)
				{
					case "ID":
						msg.TransactionID = prop.Value.GetUInt16();
						break;
					case "QR":
						msg.IsQuery = !ReadBoolFlag(prop.Value);
						break;
					case "Opcode":
						msg.OperationCodeInternal = (OperationCode) prop.Value.GetUInt16();
						break;
					case "AA":
						msg.AAFlagInternal = ReadBoolFlag(prop.Value);
						break;
					case "TC":
						msg.TCFlagInternal = ReadBoolFlag(prop.Value);
						break;
					case "RD":
						msg.RDFlagInternal = ReadBoolFlag(prop.Value);
						break;
					case "RA":
						msg.RAFlagInternal = ReadBoolFlag(prop.Value);
						break;
					case "AD":
						msg.ADFlagInternal = ReadBoolFlag(prop.Value);
						break;
					case "CD":
						msg.CDFlagInternal = ReadBoolFlag(prop.Value);
						break;
					case "RCODE":
						msg.ReturnCode = (ReturnCode) prop.Value.GetUInt16();
						break;
					case "QNAME":
						qname = DomainName.Parse(prop.Value.GetString() ?? String.Empty);
						break;
					case "QTYPE":
						qtype = (RecordType) prop.Value.GetUInt16();
						break;
					case "QTYPEname":
						qtype = RecordTypeHelper.ParseShortString(prop.Value.GetString() ?? String.Empty);
						break;
					case "QCLASS":
						qclass = (RecordClass) prop.Value.GetUInt16();
						break;
					case "QCLASSname":
						qclass = RecordClassHelper.ParseShortString(prop.Value.GetString() ?? String.Empty);
						break;
					case "questionRRs":
						msg.ParseRfc8427JsonQuestionSection(prop.Value);
						break;
					case "answerRRs":
						msg.ParseRfc8427JsonAnswerSection(prop.Value);
						break;
					case "authorityRRs":
						msg.ParseRfc8427JsonAuthoritySection(prop.Value);
						break;
					case "additionalRRs":
						msg.AdditionalRecords = ParseRfc8427JsonRecordSection(prop.Value);
						break;
					case "messageOctetsHEX":
						msg.ParseInternal(prop.Value.GetString()!.FromBase16String(), null, null);
						return msg;
				}
			}

			if (!json.TryGetProperty("questionRRs", out _) && (qname != null || qtype != RecordType.Invalid || qclass != RecordClass.Invalid))
				msg.SetQuestionSection(new List<DnsQuestion>() { new(qname ?? DomainName.Root, qtype, qclass) });

			return msg;
		}

		private void ParseRfc8427JsonQuestionSection(JsonElement json)
		{
			var questions = new List<DnsQuestion>();

			foreach (var questionJson in json.EnumerateArray())
			{
				questions.Add(DnsQuestion.ParseRfc8427Json(questionJson));
			}

			SetQuestionSection(questions);
		}

		protected static List<DnsRecordBase> ParseRfc8427JsonRecordSection(JsonElement json)
		{
			var sectionList = new List<DnsRecordBase>();

			foreach (var recordJson in json.EnumerateArray())
			{
				if (recordJson.TryGetProperty("rrSet", out var rrsetArrayJson))
				{
					foreach (var rrsetJson in rrsetArrayJson.EnumerateArray())
					{
						sectionList.Add(DnsRecordBase.ParseRfc8427Json(recordJson, rrsetJson));
					}
				}
				else
				{
					sectionList.Add(DnsRecordBase.ParseRfc8427Json(recordJson, recordJson));
				}
			}

			return sectionList;
		}

		protected abstract void ParseRfc8427JsonAnswerSection(JsonElement json);

		protected abstract void ParseRfc8427JsonAuthoritySection(JsonElement json);

		protected abstract void SetQuestionSection(List<DnsQuestion> questionSection);

		private static bool ReadBoolFlag(JsonElement json)
		{
			switch (json.GetInt32())
			{
				case 0: return false;
				case 1: return true;
				default: throw new JsonException("Not a valid boolean flag: '" + json.GetRawText() + "'");
			}
		}
	}
}