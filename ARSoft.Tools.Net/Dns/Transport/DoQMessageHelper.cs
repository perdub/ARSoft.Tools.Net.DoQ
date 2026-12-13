using System.Buffers.Binary;

namespace ARSoft.Tools.Net.Dns;

internal static class DoQMessageHelper
{
	public const int MinimumDnsMessageLength = 12;
	public const int QueryPaddingBlockSize = 128;
	public const int ResponsePaddingBlockSize = 468;
	public const string DoqAlpn = "doq";

	internal readonly struct WireValidationResult
	{
		public bool IsValid { get; init; }
		public ushort TransactionId { get; init; }
		public bool HasTsig { get; init; }
		public bool HasOpt { get; init; }
		public bool HasPadding { get; init; }
		public bool HasTcpKeepAlive { get; init; }
		public int OptRdLengthOffset { get; init; }
		public bool OptIsLastRecord { get; init; }
	}

	public static WireValidationResult ValidateWireMessage(ReadOnlySpan<byte> message, bool requireZeroMessageId)
	{
		if (message.Length < MinimumDnsMessageLength)
			return default;

		ushort txId = BinaryPrimitives.ReadUInt16BigEndian(message);
		if (requireZeroMessageId && txId != 0)
			return default;

		ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(4, 2));
		ushort anCount = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(6, 2));
		ushort nsCount = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(8, 2));
		ushort arCount = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(10, 2));

		int pos = MinimumDnsMessageLength;

		for (int i = 0; i < qdCount; i++)
		{
			if (!TrySkipDomainName(message, ref pos))
				return default;

			if (pos + 4 > message.Length)
				return default;

			pos += 4;
		}

		int nonAdditionalRrs = anCount + nsCount;
		for (int i = 0; i < nonAdditionalRrs; i++)
		{
			if (!TrySkipDomainName(message, ref pos))
				return default;

			if (pos + 10 > message.Length)
				return default;

			ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(pos + 8, 2));
			pos += 10;

			if (pos + rdLen > message.Length)
				return default;

			pos += rdLen;
		}

		bool hasTsig = false;
		bool hasOpt = false;
		bool hasPadding = false;
		bool hasTcpKeepAlive = false;
		int optRdLengthOffset = -1;
		bool optIsLastRecord = false;

		for (int i = 0; i < arCount; i++)
		{
			if (!TrySkipDomainName(message, ref pos))
				return default;

			if (pos + 10 > message.Length)
				return default;

			ushort rrType = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(pos, 2));
			ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(pos + 8, 2));
			int rdLengthOffset = pos + 8;
			pos += 10;

			if (pos + rdLen > message.Length)
				return default;

			if (rrType == (ushort) RecordType.Opt)
			{
				if (hasOpt)
					return default;

				hasOpt = true;
				optRdLengthOffset = rdLengthOffset;
				optIsLastRecord = (i == arCount - 1);

				int optPos = pos;
				int optEnd = pos + rdLen;
				while (optPos < optEnd)
				{
					if (optPos + 4 > optEnd)
						return default;

					ushort optCode = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(optPos, 2));
					ushort optLen = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(optPos + 2, 2));
					optPos += 4;

					if (optPos + optLen > optEnd)
						return default;

					if (optCode == (ushort) EDnsOptionType.TcpKeepAlive)
						hasTcpKeepAlive = true;
					else if (optCode == (ushort) EDnsOptionType.Padding)
						hasPadding = true;

					optPos += optLen;
				}
			}
			else if (rrType == (ushort) RecordType.TSig)
			{
				if (i != arCount - 1)
					return default;

				hasTsig = true;
			}

			pos += rdLen;
		}

		if (pos != message.Length)
			return default;

		return new WireValidationResult
		{
			IsValid = true,
			TransactionId = txId,
			HasTsig = hasTsig,
			HasOpt = hasOpt,
			HasPadding = hasPadding,
			HasTcpKeepAlive = hasTcpKeepAlive,
			OptRdLengthOffset = optRdLengthOffset,
			OptIsLastRecord = optIsLastRecord,
		};
	}

	private static bool TrySkipDomainName(ReadOnlySpan<byte> data, ref int pos)
	{
		int cursor = pos;
		bool jumped = false;
		int totalUncompressedBytes = 0;

		for (int hops = 0; hops < 127; hops++)
		{
			if ((uint) cursor >= (uint) data.Length)
				return false;

			byte len = data[cursor++];
			if (len == 0)
			{
				if (!jumped)
					pos = cursor;

				return true;
			}

			if (len >= 192)
			{
				if ((uint) cursor >= (uint) data.Length)
					return false;

				int pointer = ((len - 192) << 8) | data[cursor++];
				if (!jumped)
				{
					pos = cursor;
					jumped = true;
				}

				if ((uint) pointer >= (uint) data.Length)
					return false;

				cursor = pointer;
			}
			else if (len == 65)
			{
				if ((uint) cursor >= (uint) data.Length)
					return false;

				int bitLen = data[cursor++];
				if (bitLen == 0)
					bitLen = 256;

				int byteLen = (bitLen + 7) >> 3;
				if (cursor + byteLen > data.Length)
					return false;

				cursor += byteLen;
				if (!jumped)
					totalUncompressedBytes += 1 + byteLen;
			}
			else if (len >= 64)
			{
				return false;
			}
			else
			{
				if (cursor + len > data.Length)
					return false;

				cursor += len;
				if (!jumped)
				{
					totalUncompressedBytes += 1 + len;
					if (totalUncompressedBytes > 255)
						return false;
				}
			}
		}

		return false;
	}

	/// <summary>
	///   Validates, sets DNS Message ID = 0, ensures no edns-tcp-keepalive option is emitted,
	///   and applies RFC 7830 / RFC 8467 EDNS(0) padding when enabled.
	///   Returns a newly allocated framed buffer [2-byte length][DNS message], or null if invalid/rejected.
	/// </summary>
	public static byte[]? PrepareOutboundFramedPacket(DnsRawPackage package, bool isQuery, bool enablePadding, out ushort originalTxId)
	{
		originalTxId = 0;

		int msgLen = package.Length;
		if (msgLen < MinimumDnsMessageLength || msgLen > ushort.MaxValue)
			return null;

		ArraySegment<byte> rawSegment = package.ToArraySegment(true);
		int expectedCount = 2 + msgLen;
		if (rawSegment.Count < expectedCount)
			return null;

		byte[] framed = new byte[expectedCount];
		rawSegment.AsSpan(0, expectedCount).CopyTo(framed);

		originalTxId = BinaryPrimitives.ReadUInt16BigEndian(framed.AsSpan(2, 2));
		// RFC 9250 Section 4.2.1: DNS Message ID MUST be set to 0
		framed[2] = 0;
		framed[3] = 0;

		var validation = ValidateWireMessage(framed.AsSpan(2), requireZeroMessageId: true);
		if (!validation.IsValid)
			return null;

		if (validation.HasTcpKeepAlive)
		{
			if (validation.HasTsig)
				return null;

			byte[]? stripped = StripTcpKeepAlive(framed.AsSpan(2));
			if (stripped == null)
				return null;

			framed = stripped;
			validation = ValidateWireMessage(framed.AsSpan(2), requireZeroMessageId: true);
			if (!validation.IsValid || validation.HasTcpKeepAlive)
				return null;
		}

		if (!enablePadding || validation.HasTsig || validation.HasPadding)
			return framed;

		int blockSize = isQuery ? QueryPaddingBlockSize : ResponsePaddingBlockSize;
		return ApplyPadding(framed, validation, blockSize);
	}

	public static bool ValidateDnsPayloadSemantics(byte[] wireMessage)
	{
		try
		{
			_ = DnsMessageBase.CreateByFlag(wireMessage, null, null);
			return true;
		}
		catch
		{
			return false;
		}
	}

	private static byte[]? StripTcpKeepAlive(ReadOnlySpan<byte> wireMessage)
	{
		try
		{
			var parsed = DnsMessageBase.CreateByFlag(wireMessage.ToArray(), null, null);
			if (parsed.EDnsOptions != null)
			{
				parsed.EDnsOptions.Options.RemoveAll(o => o.Type == EDnsOptionType.TcpKeepAlive);
			}
			parsed.TransactionID = 0;
			var encoded = parsed.Encode(null, false, out _);
			return encoded.ToArraySegment(true).ToArray();
		}
		catch
		{
			return null;
		}
	}

	private static byte[] ApplyPadding(byte[] framed, in WireValidationResult info, int blockSize)
	{
		int msgLen = framed.Length - 2;

		if (!info.HasOpt)
		{
			const int newOptAndPaddingHeader = 11 + 4;
			if (msgLen + newOptAndPaddingHeader > ushort.MaxValue)
				return framed;

			int targetMsgLen = AlignUpClamped(msgLen + newOptAndPaddingHeader, blockSize);
			int padDataLen = targetMsgLen - (msgLen + newOptAndPaddingHeader);

			byte[] padded = new byte[2 + targetMsgLen];
			BinaryPrimitives.WriteUInt16BigEndian(padded.AsSpan(0, 2), (ushort) targetMsgLen);
			framed.AsSpan(2).CopyTo(padded.AsSpan(2));

			// Increment ARCOUNT (header bytes 10..11, offset +2 for frame prefix)
			ushort arCount = BinaryPrimitives.ReadUInt16BigEndian(padded.AsSpan(2 + 10, 2));
			BinaryPrimitives.WriteUInt16BigEndian(padded.AsSpan(2 + 10, 2), (ushort) (arCount + 1));

			int pos = 2 + msgLen;
			padded[pos++] = 0x00; // Root name
			BinaryPrimitives.WriteUInt16BigEndian(padded.AsSpan(pos, 2), (ushort) RecordType.Opt);
			pos += 2;
			BinaryPrimitives.WriteUInt16BigEndian(padded.AsSpan(pos, 2), 4096); // UDP payload size
			pos += 2;
			BinaryPrimitives.WriteInt32BigEndian(padded.AsSpan(pos, 4), 0); // Extended RCODE + EDNS version + flags
			pos += 4;
			BinaryPrimitives.WriteUInt16BigEndian(padded.AsSpan(pos, 2), (ushort) (4 + padDataLen)); // OPT RDLENGTH
			pos += 2;
			BinaryPrimitives.WriteUInt16BigEndian(padded.AsSpan(pos, 2), (ushort) EDnsOptionType.Padding);
			pos += 2;
			BinaryPrimitives.WriteUInt16BigEndian(padded.AsSpan(pos, 2), (ushort) padDataLen);

			return padded;
		}

		if (info.OptIsLastRecord)
		{
			const int paddingOptionHeader = 4;
			if (msgLen + paddingOptionHeader > ushort.MaxValue)
				return framed;

			int targetMsgLen = AlignUpClamped(msgLen + paddingOptionHeader, blockSize);
			int padDataLen = targetMsgLen - (msgLen + paddingOptionHeader);

			byte[] padded = new byte[2 + targetMsgLen];
			BinaryPrimitives.WriteUInt16BigEndian(padded.AsSpan(0, 2), (ushort) targetMsgLen);
			framed.AsSpan(2).CopyTo(padded.AsSpan(2));

			int rdLenFrameOffset = 2 + info.OptRdLengthOffset;
			ushort oldRdLen = BinaryPrimitives.ReadUInt16BigEndian(padded.AsSpan(rdLenFrameOffset, 2));
			BinaryPrimitives.WriteUInt16BigEndian(padded.AsSpan(rdLenFrameOffset, 2), (ushort) (oldRdLen + paddingOptionHeader + padDataLen));

			int pos = 2 + msgLen;
			BinaryPrimitives.WriteUInt16BigEndian(padded.AsSpan(pos, 2), (ushort) EDnsOptionType.Padding);
			pos += 2;
			BinaryPrimitives.WriteUInt16BigEndian(padded.AsSpan(pos, 2), (ushort) padDataLen);

			return padded;
		}

		// Slow path: OPT exists in the middle of Additional section (e.g. followed by glue records)
		return ApplyPaddingViaReencode(framed, blockSize);
	}

	private static byte[] ApplyPaddingViaReencode(byte[] framed, int blockSize)
	{
		try
		{
			var parsed = DnsMessageBase.CreateByFlag(framed.AsSpan(2).ToArray(), null, null);
			if (parsed.EDnsOptions == null)
				return framed;

			// Compute unpadded encoded length first
			var baseline = parsed.Encode(null, false, out _);
			int baseLen = baseline.Length;
			const int paddingOptionHeader = 4;
			if (baseLen + paddingOptionHeader > ushort.MaxValue)
				return framed;

			int targetMsgLen = AlignUpClamped(baseLen + paddingOptionHeader, blockSize);
			int padDataLen = targetMsgLen - (baseLen + paddingOptionHeader);

			var padOption = new PaddingOption(new byte[padDataLen]);
			parsed.EDnsOptions.Options.Add(padOption);

			var reencoded = parsed.Encode(null, false, out _);
			if (reencoded.Length > ushort.MaxValue)
			{
				parsed.EDnsOptions.Options.Remove(padOption);
				return framed;
			}

			// If adding the option altered compression slightly, adjust padDataLen once
			int delta = targetMsgLen - reencoded.Length;
			if (delta != 0 && padDataLen + delta >= 0)
			{
				parsed.EDnsOptions.Options.Remove(padOption);
				parsed.EDnsOptions.Options.Add(new PaddingOption(new byte[padDataLen + delta]));
				reencoded = parsed.Encode(null, false, out _);
			}

			return reencoded.Length <= ushort.MaxValue ? reencoded.ToArraySegment(true).ToArray() : framed;
		}
		catch
		{
			return framed;
		}
	}

	private static int AlignUpClamped(int minimumLength, int blockSize)
	{
		int aligned = ((minimumLength + blockSize - 1) / blockSize) * blockSize;
		return Math.Min(ushort.MaxValue, aligned);
	}
}
