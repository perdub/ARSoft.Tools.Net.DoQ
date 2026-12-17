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
using System.Text;

namespace ARSoft.Tools.Net.Dns;

/// <summary>
///   A wrapper around the buffer of a raw DNS package byte buffer
///   The first two bytes are reserved for the length header
/// </summary>
public class DnsRawPackage
{
	/// <summary>
	///   Length of the length header
	/// </summary>
	public const int LENGTH_HEADER_LENGTH = sizeof(ushort);

	private ArraySegment<byte> _dataWithLengthHeader;
	private byte[]? _pooledBuffer;
	private int _length;
	private DnsMessageIdentification? _messageIdentification;

	/// <summary>
	///   The identification of the dns message
	/// </summary>
	public DnsMessageIdentification MessageIdentification => _messageIdentification ?? InitializeMessageIdentification();

	private DnsMessageIdentification InitializeMessageIdentification()
	{
		var parsed = DnsMessageIdentification.Parse(_dataWithLengthHeader.AsSpan(LENGTH_HEADER_LENGTH));
		return Interlocked.CompareExchange(ref _messageIdentification, parsed, null) ?? parsed;
	}

	internal void SetMessageIdentification(DnsMessageIdentification identification)
	{
		_messageIdentification = identification;
	}

	/// <summary>
	///   Gets the length of the raw DNS package without length header
	/// </summary>
	public int Length => _length;

	private int EffectivePayloadLength => Math.Min(_length, Math.Max(0, _dataWithLengthHeader.Count - LENGTH_HEADER_LENGTH));

	internal ReadOnlySpan<byte> PayloadSpan => _dataWithLengthHeader.AsSpan(LENGTH_HEADER_LENGTH, EffectivePayloadLength);

	internal ReadOnlyMemory<byte> PayloadMemory => _dataWithLengthHeader.AsMemory(LENGTH_HEADER_LENGTH, EffectivePayloadLength);

	internal ReadOnlyMemory<byte> FramedMemory
	{
		get
		{
			var payloadLen = EffectivePayloadLength;
			BinaryPrimitives.WriteUInt16BigEndian(_dataWithLengthHeader.AsSpan(0, LENGTH_HEADER_LENGTH), (ushort) payloadLen);
			return _dataWithLengthHeader.AsMemory(0, LENGTH_HEADER_LENGTH + payloadLen);
		}
	}

	/// <summary>
	///   Creates a new instance of the DnsRawPackage class
	/// </summary>
	/// <param name="buffer"> Raw data of the DNS package including the length header</param>
	public DnsRawPackage(byte[] buffer)
	{
		ArgumentNullException.ThrowIfNull(buffer);
		if (buffer.Length < LENGTH_HEADER_LENGTH + 12)
			throw new ArgumentException("Buffer is too short for a DNS message.", nameof(buffer));

		_length = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(0, LENGTH_HEADER_LENGTH));
		_dataWithLengthHeader = buffer;
	}

	internal DnsRawPackage(ArraySegment<byte> data, int length)
		: this(data, length, null)
	{
	}

	internal DnsRawPackage(ArraySegment<byte> data, int length, byte[]? pooledBuffer)
	{
		_length = length;
		_dataWithLengthHeader = data;
		_pooledBuffer = pooledBuffer;
	}

	internal void ResetPooled(byte[] pooledBuffer, int length)
	{
		_dataWithLengthHeader = new ArraySegment<byte>(pooledBuffer, 0, LENGTH_HEADER_LENGTH + length);
		_length = length;
		_pooledBuffer = pooledBuffer;
		_messageIdentification = null;
	}

	internal void ReturnPooledBuffer()
	{
		var buf = Interlocked.Exchange(ref _pooledBuffer, null);
		if (buf != null)
		{
			ArrayPool<byte>.Shared.Return(buf);
		}
	}

	/// <summary>
	///   Gets the data of the the raw DNS package
	/// </summary>
	/// <param name="includeLengthHeader"> A value indicating, if the length header should be included </param>
	/// <returns> The data of the raw DNS package </returns>
	public ArraySegment<byte> ToArraySegment(bool includeLengthHeader)
	{
		if (includeLengthHeader)
		{
			BinaryPrimitives.WriteUInt16BigEndian(_dataWithLengthHeader.AsSpan(0, LENGTH_HEADER_LENGTH), (ushort) Length);
			return _dataWithLengthHeader;
		}
		else
		{
			return _dataWithLengthHeader[LENGTH_HEADER_LENGTH..];
		}
	}
}