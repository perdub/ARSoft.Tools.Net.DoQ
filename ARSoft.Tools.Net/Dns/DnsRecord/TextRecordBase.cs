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
using System.Linq;

namespace ARSoft.Tools.Net.Dns
{
	/// <summary>
	///   Base record class for storing text labels (TxtRecord and SpfRecord)
	/// </summary>
	public abstract class TextRecordBase : DnsRecordBase, ITextRecord
	{
		protected TextRecordBase(DomainName name, RecordType recordType, RecordClass recordClass, int timeToLive, ReadOnlySpan<byte> resultData, int currentPosition, int length)
			: base(name, recordType, recordClass, timeToLive)
		{
			if (length == 0)
			{
				TextParts = Array.Empty<string>();
				return;
			}

			int endPosition = currentPosition + length;
			int firstPartLen = resultData[currentPosition];
			if (currentPosition + 1 + firstPartLen == endPosition)
			{
				TextParts = new[] { DnsMessageBase.ParseText(resultData, ref currentPosition) };
				return;
			}

			List<string> textParts = new List<string>();
			while (currentPosition < endPosition)
			{
				textParts.Add(DnsMessageBase.ParseText(resultData, ref currentPosition));
			}

			TextParts = textParts;
		}

		protected TextRecordBase(DomainName name, RecordType recordType, RecordClass recordClass, int timeToLive, IList<byte> resultData, int currentPosition, int length)
			: base(name, recordType, recordClass, timeToLive)
		{
			int endPosition = currentPosition + length;

			List<string> textParts = new List<string>();
			while (currentPosition < endPosition)
			{
				textParts.Add(DnsMessageBase.ParseText(resultData, ref currentPosition));
			}

			TextParts = textParts;
		}

		internal TextRecordBase(DomainName name, RecordType recordType, RecordClass recordClass, int timeToLive, DomainName origin, string[] stringRepresentation)
			: base(name, recordType, recordClass, timeToLive)
		{
			if (stringRepresentation.Length == 0)
				throw new FormatException();

			TextParts = stringRepresentation;
		}

		protected TextRecordBase(DomainName name, RecordType recordType, int timeToLive, string textData)
			: this(name, recordType, timeToLive, new[] { textData ?? String.Empty }) { }

		protected TextRecordBase(DomainName name, RecordType recordType, int timeToLive, IEnumerable<string> textParts)
			: base(name, recordType, RecordClass.INet, timeToLive)
		{
			TextParts = new List<string>(textParts);
		}

		/// <summary>
		///   Text data
		/// </summary>
		public string TextData => String.Join(String.Empty, TextParts);

		/// <summary>
		///   The single parts of the text data
		/// </summary>
		public IEnumerable<string> TextParts { get; protected set; }

		protected internal override int MaximumRecordDataLength
		{
			get
			{
				int total = 0;
				if (TextParts is IList<string> partsList)
				{
					for (int i = 0; i < partsList.Count; i++)
					{
						int len = partsList[i].Length;
						total += len + (len / 255) + (len % 255 == 0 ? 0 : 1);
					}
				}
				else
				{
					foreach (var p in TextParts)
					{
						int len = p.Length;
						total += len + (len / 255) + (len % 255 == 0 ? 0 : 1);
					}
				}

				return total;
			}
		}

		internal override string RecordDataToString()
		{
			return String.Join(" ", TextParts.Select(x => "\"" + x.ToMasterfileLabelRepresentation() + "\""));
		}

		protected internal override void EncodeRecordData(IList<byte> messageData, ref int currentPosition, Dictionary<DomainName, ushort>? domainNames, bool useCanonical)
		{
			if (TextParts is IList<string> partsList)
			{
				for (int i = 0; i < partsList.Count; i++)
				{
					DnsMessageBase.EncodeTextBlock(messageData, ref currentPosition, partsList[i]);
				}
			}
			else
			{
				foreach (var part in TextParts)
				{
					DnsMessageBase.EncodeTextBlock(messageData, ref currentPosition, part);
				}
			}
		}

		protected internal override bool TryEncodeRecordDataSpan(Span<byte> messageData, ref int currentPosition, Dictionary<DomainName, ushort>? domainNames, bool useCanonical)
		{
			if (TextParts is IList<string> partsList)
			{
				for (int i = 0; i < partsList.Count; i++)
				{
					DnsMessageBase.EncodeTextBlockSpan(messageData, ref currentPosition, partsList[i]);
				}
			}
			else
			{
				foreach (var part in TextParts)
				{
					DnsMessageBase.EncodeTextBlockSpan(messageData, ref currentPosition, part);
				}
			}

			return true;
		}
	}
}