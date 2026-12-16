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
using System.Net;
using System.Text;

namespace ARSoft.Tools.Net.Dns
{
	/// <summary>
	///   Base record class for storing host to ip allocation (ARecord and AaaaRecord)
	/// </summary>
	public abstract class AddressRecordBase : DnsRecordBase, IAddressRecord
	{
		/// <summary>
		///   IP address of the host
		/// </summary>
		public IPAddress Address { get; private set; }

		protected AddressRecordBase(DomainName name, RecordType recordType, RecordClass recordClass, int timeToLive, ReadOnlySpan<byte> resultData, int currentPosition, int length)
			: base(name, recordType, recordClass, timeToLive)
		{
			int expectedLength = MaximumRecordDataLength;
			if (length != expectedLength)
				throw new FormatException($"Invalid address record length: {length}");

			Address = new IPAddress(resultData.Slice(currentPosition, expectedLength));
		}

		protected AddressRecordBase(DomainName name, RecordType recordType, RecordClass recordClass, int timeToLive, IList<byte> resultData, int currentPosition, int length)
			: base(name, recordType, recordClass, timeToLive)
		{
			int expectedLength = MaximumRecordDataLength;
			if (length != expectedLength)
				throw new FormatException($"Invalid address record length: {length}");

			if (resultData is byte[] byteArray)
			{
				Address = new IPAddress(byteArray.AsSpan(currentPosition, expectedLength));
			}
			else if (resultData is ArraySegment<byte> arraySegment)
			{
				Address = new IPAddress(arraySegment.AsSpan(currentPosition, expectedLength));
			}
			else
			{
				Address = new IPAddress(DnsMessageBase.ParseByteData(resultData, ref currentPosition, expectedLength));
			}
		}

		protected AddressRecordBase(DomainName name, RecordType recordType, RecordClass recordClass, int timeToLive, DomainName origin, string[] stringRepresentation)
			: base(name, recordType, recordClass, timeToLive)
		{
			if (stringRepresentation.Length != 1)
				throw new FormatException();

			Address = IPAddress.Parse(stringRepresentation[0]);
		}

		protected AddressRecordBase(DomainName name, RecordType recordType, int timeToLive, IPAddress address)
			: base(name, recordType, RecordClass.INet, timeToLive)
		{
			Address = address;
		}

		internal override string RecordDataToString()
		{
			return Address.ToString();
		}

		protected internal override void EncodeRecordData(IList<byte> messageData, ref int currentPosition, Dictionary<DomainName, ushort>? domainNames, bool useCanonical)
		{
			Span<byte> addrBytes = stackalloc byte[16];
			if (Address.TryWriteBytes(addrBytes, out int bytesWritten))
			{
				DnsMessageBase.EncodeByteSpan(messageData, ref currentPosition, addrBytes.Slice(0, bytesWritten));
			}
			else
			{
				DnsMessageBase.EncodeByteArray(messageData, ref currentPosition, Address.GetAddressBytes());
			}
		}

		protected internal override bool TryEncodeRecordDataSpan(Span<byte> messageData, ref int currentPosition, Dictionary<DomainName, ushort>? domainNames, bool useCanonical)
		{
			if (Address.TryWriteBytes(messageData.Slice(currentPosition), out int bytesWritten))
			{
				currentPosition += bytesWritten;
				return true;
			}

			return false;
		}
	}
}