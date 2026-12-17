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
using System.Net;
using System.Net.Sockets;

namespace ARSoft.Tools.Net.Dns
{
	/// <summary>
	///   Event arguments of <see cref="DnsServer.QueryReceived" /> event.
	/// </summary>
	public class QueryReceivedEventArgs : EventArgs
	{
		/// <summary>
		///   Original query, which the client provided
		/// </summary>
		public DnsMessageBase Query { get; private set; }

		/// <summary>
		///   Protocol used by the client
		/// </summary>
		[Obsolete("Use property TransportProtocol instead")]
		public ProtocolType ProtocolType => TransportProtocol.ToProtocolType();

		/// <summary>
		///   Protocol used by the client
		/// </summary>
		public TransportProtocol TransportProtocol { get; private set; }

		/// <summary>
		///   Remote endpoint of the client
		/// </summary>
		public IPEndPoint RemoteEndpoint { get; private set; }

		/// <summary>
		///   The response, which should be sent to the client
		/// </summary>
		public DnsMessageBase? Response { get; set; }

		private byte[]? _rawResponseBuffer;
		private int _rawResponseLength;
		private DnsRawPackage? _reusableRawPackage;
		private DnsRawPackage? _rawResponsePackage;

		internal DnsRawPackage? RawResponsePackage
		{
			get
			{
				if (_rawResponsePackage != null)
					return _rawResponsePackage;

				if (_rawResponseBuffer != null)
				{
					var pkg = _reusableRawPackage;
					if (pkg == null)
					{
						pkg = _reusableRawPackage = new DnsRawPackage(
							new ArraySegment<byte>(_rawResponseBuffer, 0, DnsRawPackage.LENGTH_HEADER_LENGTH + _rawResponseLength),
							_rawResponseLength,
							_rawResponseBuffer);
					}
					else
					{
						pkg.ResetPooled(_rawResponseBuffer, _rawResponseLength);
					}

					_rawResponseBuffer = null;
					_rawResponseLength = 0;
					_rawResponsePackage = pkg;
					return pkg;
				}

				return null;
			}
		}

		internal bool TryDetachPreEncodedBuffer(out byte[] buffer, out int payloadLength)
		{
			if (_rawResponseBuffer != null)
			{
				buffer = _rawResponseBuffer;
				payloadLength = _rawResponseLength;
				_rawResponseBuffer = null;
				_rawResponseLength = 0;
				return true;
			}

			buffer = null!;
			payloadLength = 0;
			return false;
		}

		internal void Reset(DnsMessageBase query, TransportProtocol transportProtocol, IPEndPoint remoteEndpoint)
		{
			Query = query;
			TransportProtocol = transportProtocol;
			RemoteEndpoint = remoteEndpoint;
			Response = null;
			_rawResponseBuffer = null;
			_rawResponseLength = 0;
			_rawResponsePackage = null;
		}

		/// <summary>
		///   Attaches a pre-encoded DNS wire response buffer (starting at offset <see cref="DnsRawPackage.LENGTH_HEADER_LENGTH" />) to skip <see cref="DnsMessageBase" /> encoding
		/// </summary>
		public void SetPreEncodedResponse(byte[] bufferWithLengthHeader, int payloadLength, bool isPooledBuffer = true)
		{
			ArgumentNullException.ThrowIfNull(bufferWithLengthHeader);
			if (payloadLength < 12 || DnsRawPackage.LENGTH_HEADER_LENGTH + payloadLength > bufferWithLengthHeader.Length)
				throw new ArgumentOutOfRangeException(nameof(payloadLength));

			BinaryPrimitives.WriteUInt16BigEndian(bufferWithLengthHeader.AsSpan(0, DnsRawPackage.LENGTH_HEADER_LENGTH), (ushort) payloadLength);
			if (isPooledBuffer)
			{
				_rawResponsePackage = null;
				_rawResponseBuffer = bufferWithLengthHeader;
				_rawResponseLength = payloadLength;
			}
			else
			{
				_rawResponseBuffer = null;
				_rawResponseLength = 0;
				_rawResponsePackage = new DnsRawPackage(
					new ArraySegment<byte>(bufferWithLengthHeader, 0, DnsRawPackage.LENGTH_HEADER_LENGTH + payloadLength),
					payloadLength,
					null);
			}
		}

		public QueryReceivedEventArgs(DnsMessageBase query, TransportProtocol transportProtocol, IPEndPoint remoteEndpoint)
		{
			Query = query;
			TransportProtocol = transportProtocol;
			RemoteEndpoint = remoteEndpoint;
		}
	}
}
