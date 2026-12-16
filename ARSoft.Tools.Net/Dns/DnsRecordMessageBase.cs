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
using System.Buffers.Binary;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ARSoft.Tools.Net.Dns;

[JsonConverter(typeof(Rfc8427JsonConverter<DnsRecordMessageBase>))]
public abstract class DnsRecordMessageBase : DnsMessageBase
{
	protected DnsRecordMessageBase()
		: base() { }

	private protected DnsRecordMessageBase(bool initializeTransactionId)
		: base(initializeTransactionId) { }

	internal override List<DnsQuestion>? ReuseQuestionList => Questions;
	/// <summary>
	///   Gets or sets the Operation Code (OPCODE)
	/// </summary>
	public OperationCode OperationCode
	{
		get => OperationCodeInternal;
		set => OperationCodeInternal = value;
	}

	/// <summary>
	///   Gets or sets the entries in the question section
	/// </summary>
	public List<DnsQuestion> Questions { get; set; } = new();

	/// <summary>
	///   Gets or sets the entries in the answer records section
	/// </summary>
	public List<DnsRecordBase> AnswerRecords { get; set; } = new();

	/// <summary>
	///   Gets or sets the entries in the authority records section
	/// </summary>
	public List<DnsRecordBase> AuthorityRecords { get; set; } = new();

	protected override void ParseAnswerSection(IList<byte> data, ref int currentPosition, int recordCount)
	{
		if (recordCount > 0)
		{
			if (AnswerRecords.Count > 0)
				AnswerRecords.Clear();
			AnswerRecords.EnsureCapacity(recordCount);
			ParseRecordSectionInto(AnswerRecords, data, ref currentPosition, recordCount);
		}
	}

	internal override void ParseAnswerSectionSpan(ReadOnlySpan<byte> data, ref int currentPosition, int recordCount, ref IList<byte>? lazyDataList, ArraySegment<byte>? segment)
	{
		if (recordCount > 0)
		{
			if (AnswerRecords.Count > 0)
				AnswerRecords.Clear();
			AnswerRecords.EnsureCapacity(recordCount);
			ParseRecordSectionIntoSpan(AnswerRecords, data, ref currentPosition, recordCount, ref lazyDataList, segment);
		}
	}

	protected override void ParseAuthoritySection(IList<byte> data, ref int currentPosition, int recordCount)
	{
		if (recordCount > 0)
		{
			if (AuthorityRecords.Count > 0)
				AuthorityRecords.Clear();
			AuthorityRecords.EnsureCapacity(recordCount);
			ParseRecordSectionInto(AuthorityRecords, data, ref currentPosition, recordCount);
		}
	}

	internal override void ParseAuthoritySectionSpan(ReadOnlySpan<byte> data, ref int currentPosition, int recordCount, ref IList<byte>? lazyDataList, ArraySegment<byte>? segment)
	{
		if (recordCount > 0)
		{
			if (AuthorityRecords.Count > 0)
				AuthorityRecords.Clear();
			AuthorityRecords.EnsureCapacity(recordCount);
			ParseRecordSectionIntoSpan(AuthorityRecords, data, ref currentPosition, recordCount, ref lazyDataList, segment);
		}
	}

	protected override int GetSectionsMaxLength()
	{
		int total = 12;
		for (int i = 0; i < Questions.Count; i++)
			total += Questions[i].MaximumLength;
		for (int i = 0; i < AnswerRecords.Count; i++)
			total += AnswerRecords[i].MaximumLength;
		for (int i = 0; i < AuthorityRecords.Count; i++)
			total += AuthorityRecords[i].MaximumLength;
		for (int i = 0; i < AdditionalRecords.Count; i++)
			total += AdditionalRecords[i].MaximumLength;
		return total;
	}

	protected override void EncodeSections(IList<byte> messageData, ref int currentPosition, Dictionary<DomainName, ushort> domainNames)
	{
		EncodeUShort(messageData, ref currentPosition, (ushort) Questions.Count);
		EncodeUShort(messageData, ref currentPosition, (ushort) AnswerRecords.Count);
		EncodeUShort(messageData, ref currentPosition, (ushort) AuthorityRecords.Count);
		EncodeUShort(messageData, ref currentPosition, (ushort) AdditionalRecords.Count);

		for (int i = 0; i < Questions.Count; i++)
		{
			Questions[i].Encode(messageData, ref currentPosition, domainNames);
		}

		for (int i = 0; i < AnswerRecords.Count; i++)
		{
			AnswerRecords[i].Encode(messageData, ref currentPosition, domainNames);
		}

		for (int i = 0; i < AuthorityRecords.Count; i++)
		{
			AuthorityRecords[i].Encode(messageData, ref currentPosition, domainNames);
		}

		for (int i = 0; i < AdditionalRecords.Count; i++)
		{
			AdditionalRecords[i].Encode(messageData, ref currentPosition, domainNames);
		}
	}

	internal override bool TryEncodeSectionsSpan(byte[] buffer, int messageOffset, int messageLength, ref int currentPosition, Dictionary<DomainName, ushort> domainNames)
	{
		var span = buffer.AsSpan(messageOffset, messageLength);
		BinaryPrimitives.WriteUInt16BigEndian(span.Slice(currentPosition, 2), (ushort) Questions.Count);
		BinaryPrimitives.WriteUInt16BigEndian(span.Slice(currentPosition + 2, 2), (ushort) AnswerRecords.Count);
		BinaryPrimitives.WriteUInt16BigEndian(span.Slice(currentPosition + 4, 2), (ushort) AuthorityRecords.Count);
		BinaryPrimitives.WriteUInt16BigEndian(span.Slice(currentPosition + 6, 2), (ushort) AdditionalRecords.Count);
		currentPosition += 8;

		for (int i = 0; i < Questions.Count; i++)
		{
			Questions[i].Encode(span, ref currentPosition, domainNames);
		}

		IList<byte>? lazyBoxed = null;
		for (int i = 0; i < AnswerRecords.Count; i++)
		{
			AnswerRecords[i].EncodeSpan(buffer, messageOffset, messageLength, ref currentPosition, domainNames, false, ref lazyBoxed);
		}

		for (int i = 0; i < AuthorityRecords.Count; i++)
		{
			AuthorityRecords[i].EncodeSpan(buffer, messageOffset, messageLength, ref currentPosition, domainNames, false, ref lazyBoxed);
		}

		for (int i = 0; i < AdditionalRecords.Count; i++)
		{
			AdditionalRecords[i].EncodeSpan(buffer, messageOffset, messageLength, ref currentPosition, domainNames, false, ref lazyBoxed);
		}

		return true;
	}

	internal override bool ValidateResponse(DnsMessageBase responseBase)
	{
		if (responseBase is not DnsRecordMessageBase response)
			return false;

		if (TransactionID != response.TransactionID)
			return false;

		if (response.ReturnCode is ReturnCode.NoError or ReturnCode.NxDomain)
		{
			if ((Questions.Count != response.Questions.Count))
				return false;

			for (var j = 0; j < Questions.Count; j++)
			{
				var queryQuestion = Questions[j];
				var responseQuestion = response.Questions[j];

				if ((queryQuestion.RecordClass != responseQuestion.RecordClass)
				    || (queryQuestion.RecordType != responseQuestion.RecordType)
				    || (!queryQuestion.Name.Equals(responseQuestion.Name, false)))
				{
					return false;
				}
			}
		}

		return true;
	}

	protected internal override void Add0x20Bits()
	{
		Questions = Questions.Select(q => new DnsQuestion(q.Name.Add0x20Bits(), q.RecordType, q.RecordClass)).ToList();
	}

	protected internal override void AddSubsequentResponse(DnsMessageBase response)
	{
		AnswerRecords.AddRange(((DnsRecordMessageBase) response).AnswerRecords);
	}

	protected internal override bool AllowMultipleResponses => IsQuery == false && (Questions.Count == 0 || Questions[0].RecordType is RecordType.Axfr or RecordType.Ixfr);

	protected internal override IEnumerable<DnsMessageBase> SplitResponse() => new SplitResponseEnumerable(this);

	private class SplitResponseEnumerable : IEnumerable<DnsMessageBase>
	{
		private class SplitResponseEnumerator : IEnumerator<DnsMessageBase>
		{
			private readonly List<DnsRecordBase> _answerRecords;
			private int _recordOffset;
			private readonly DnsRecordMessageBase _current;

			public SplitResponseEnumerator(DnsRecordMessageBase response)
			{
				_current = response;
				_answerRecords = response.AnswerRecords;
			}

			public DnsMessageBase Current => _current;

			object IEnumerator.Current => Current;

			public void Dispose()
			{
				_current.AnswerRecords = _answerRecords;
			}

			public bool MoveNext()
			{
				if (_recordOffset >= _answerRecords.Count)
					return false;

				var batch = new List<DnsRecordBase>();
				var maxBatchOffset = Math.Min(_recordOffset + 100, _answerRecords.Count);
				var batchRecordMaxLength = 0;
				for (; _recordOffset < maxBatchOffset && batchRecordMaxLength < 32000; _recordOffset++)
				{
					var record = _answerRecords[_recordOffset];
					batchRecordMaxLength += record.MaximumLength;
					batch.Add(record);
				}

				_current.AnswerRecords = batch;
				return true;
			}

			public void Reset() { }
		}

		private readonly DnsRecordMessageBase _response;

		public SplitResponseEnumerable(DnsRecordMessageBase response)
		{
			_response = response;
		}

		public IEnumerator<DnsMessageBase> GetEnumerator()
		{
			return new SplitResponseEnumerator(_response);
		}

		IEnumerator IEnumerable.GetEnumerator()
		{
			return GetEnumerator();
		}
	}

	protected override void SetQuestionSection(List<DnsQuestion> questionSection)
	{
		Questions = questionSection;
	}

	protected override void ParseRfc8427JsonAnswerSection(JsonElement json)
	{
		AnswerRecords = ParseRfc8427JsonRecordSection(json);
	}

	protected override void ParseRfc8427JsonAuthoritySection(JsonElement json)
	{
		AuthorityRecords = ParseRfc8427JsonRecordSection(json);
	}

	protected override void WriteRfc8427JsonSections(Utf8JsonWriter writer, JsonSerializerOptions options)
	{
		writer.WriteNumber("QDCOUNT", Questions.Count);
		writer.WriteNumber("ANCOUNT", AnswerRecords.Count);
		writer.WriteNumber("NSCOUNT", AuthorityRecords.Count);
		writer.WriteNumber("ARCOUNT", AdditionalRecords.Count);

		if (Questions.Count == 1)
		{
			var question = Questions[0];
			writer.WriteString("QNAME", question.Name.ToString(true));
			writer.WriteNumber("QTYPE", (ushort) question.RecordType);
			writer.WriteString("QTYPEname", question.RecordType.ToShortString());
			writer.WriteNumber("QCLASS", (ushort) question.RecordClass);
			writer.WriteString("QCLASSname", question.RecordClass.ToShortString());
		}
		else
		{
			WriteRfc8427JsonSection("questionRRs", Questions, writer, options);
		}

		WriteRfc8427JsonSection("answerRRs", AnswerRecords, writer, options);
		WriteRfc8427JsonSection("authorityRRs", AuthorityRecords, writer, options);
		WriteRfc8427JsonSection("additionalRRs", AdditionalRecords, writer, options);
	}
}