using System.Buffers.Binary;
using System.Runtime.Versioning;
using ARSoft.Tools.Net.Dns;
using Xunit;

namespace ARSoft.Tools.Net.Tests;

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
[SupportedOSPlatform("windows")]
public class DoQMessageHelperTests
{
	[Theory]
	[InlineData(0)]
	[InlineData(1)]
	[InlineData(2)]
	[InlineData(11)]
	public void ValidateWireMessage_RejectsMessagesShorterThanDnsHeader(int length)
	{
		byte[] bytes = new byte[length];
		var res = DoQMessageHelper.ValidateWireMessage(bytes, requireZeroMessageId: true);
		Assert.False(res.IsValid);
	}

	[Fact]
	public void ValidateWireMessage_AcceptsMinimalValid12ByteHeader_WithZeroId()
	{
		byte[] bytes = new byte[12]; // ID=0, QD=0, AN=0, NS=0, AR=0
		var res = DoQMessageHelper.ValidateWireMessage(bytes, requireZeroMessageId: true);
		Assert.True(res.IsValid);
		Assert.Equal(0, res.TransactionId);
		Assert.False(res.HasOpt);
		Assert.False(res.HasPadding);
		Assert.False(res.HasTcpKeepAlive);
		Assert.False(res.HasTsig);
	}

	[Theory]
	[InlineData((ushort) 0x0001)]
	[InlineData((ushort) 0x1234)]
	[InlineData((ushort) 0xFFFF)]
	public void ValidateWireMessage_RejectsNonZeroMessageId_WhenRequired(ushort id)
	{
		byte[] wire = DoQTestHelpers.BuildQueryWireBytes(id);
		var res = DoQMessageHelper.ValidateWireMessage(wire, requireZeroMessageId: true);
		Assert.False(res.IsValid);
	}

	[Fact]
	public void ValidateWireMessage_RejectsCompressionPointerLoop()
	{
		byte[] msg = new byte[16];
		BinaryPrimitives.WriteUInt16BigEndian(msg.AsSpan(4, 2), 1); // QDCOUNT = 1
		msg[12] = 0xC0;
		msg[13] = 0x0C; // points to offset 12 (self-loop)
		var res = DoQMessageHelper.ValidateWireMessage(msg, requireZeroMessageId: true);
		Assert.False(res.IsValid);
	}

	[Fact]
	public void ValidateWireMessage_RejectsOutOfBoundsCompressionPointer()
	{
		byte[] msg = new byte[18];
		BinaryPrimitives.WriteUInt16BigEndian(msg.AsSpan(4, 2), 1); // QDCOUNT = 1
		msg[12] = 0xC0;
		msg[13] = 0x50; // out of bounds
		var res = DoQMessageHelper.ValidateWireMessage(msg, requireZeroMessageId: true);
		Assert.False(res.IsValid);
	}

	[Theory]
	[InlineData((byte) 0x40)] // reserved extended label
	[InlineData((byte) 0x80)] // reserved extended label
	public void ValidateWireMessage_RejectsInvalidLabelType(byte labelByte)
	{
		byte[] msg = new byte[18];
		BinaryPrimitives.WriteUInt16BigEndian(msg.AsSpan(4, 2), 1);
		msg[12] = labelByte;
		var res = DoQMessageHelper.ValidateWireMessage(msg, requireZeroMessageId: true);
		Assert.False(res.IsValid);
	}

	[Fact]
	public void ValidateWireMessage_RejectsTrailingGarbageInsideDeclaredFrame()
	{
		byte[] valid = DoQTestHelpers.BuildQueryWireBytes(0);
		byte[] withTrailing = new byte[valid.Length + 5];
		valid.CopyTo(withTrailing, 0);

		var res = DoQMessageHelper.ValidateWireMessage(withTrailing, requireZeroMessageId: true);
		Assert.False(res.IsValid);
	}

	[Fact]
	public void ValidateWireMessage_RejectsDuplicateOptRecords()
	{
		var msg = new DnsMessage
		{
			TransactionID = 0,
			IsQuery = true
		};
		msg.Questions.Add(new DnsQuestion(DomainName.Parse("example.com"), RecordType.A, RecordClass.INet));
		msg.AdditionalRecords.Add(new OptRecord());
		msg.AdditionalRecords.Add(new OptRecord());
		byte[] wire = msg.Encode(null, false, out _).ToArraySegment(false).ToArray();

		var res = DoQMessageHelper.ValidateWireMessage(wire, requireZeroMessageId: true);
		Assert.False(res.IsValid);
	}

	[Fact]
	public void ValidateWireMessage_RejectsTruncatedOptOption()
	{
		byte[] wire = DoQTestHelpers.BuildQueryWireBytes(0, edns: new OptRecord());
		// Corrupt OPT RDLENGTH to 4 without option bytes
		wire[^2] = 0x00;
		wire[^1] = 0x04;

		var res = DoQMessageHelper.ValidateWireMessage(wire, requireZeroMessageId: true);
		Assert.False(res.IsValid);
	}

	[Fact]
	public void ValidateWireMessage_DetectsTcpKeepAliveAndPadding()
	{
		var opt = new OptRecord(4096, new TcpKeepAliveOption(TimeSpan.FromSeconds(30)), new PaddingOption(new byte[8]));
		byte[] wire = DoQTestHelpers.BuildQueryWireBytes(0, edns: opt);

		var res = DoQMessageHelper.ValidateWireMessage(wire, requireZeroMessageId: true);
		Assert.True(res.IsValid);
		Assert.True(res.HasOpt);
		Assert.True(res.HasTcpKeepAlive);
		Assert.True(res.HasPadding);
	}

	[Fact]
	public void PrepareOutboundFramedPacket_ZeroesTxIdWithoutMutatingOriginalPackage_AndApplies128Padding()
	{
		var msg = new DnsMessage
		{
			TransactionID = 0x4242,
			IsQuery = true,
			IsRecursionDesired = true,
			IsEDnsEnabled = true
		};
		msg.Questions.Add(new DnsQuestion(DomainName.Parse("example.com"), RecordType.A, RecordClass.INet));
		var rawPkg = msg.Encode(null, false, out _);

		byte[]? prepared = DoQMessageHelper.PrepareOutboundFramedPacket(rawPkg, isQuery: true, enablePadding: true, out ushort origTxId);

		Assert.NotNull(prepared);
		Assert.Equal((ushort) 0x4242, origTxId);
		// Original DnsRawPackage must remain untouched for transport fallback!
		var origSegment = rawPkg.ToArraySegment(false);
		Assert.Equal(0x4242, BinaryPrimitives.ReadUInt16BigEndian(origSegment.AsSpan(0, 2)));

		// Outbound DoQ wire packet MUST have ID=0 and length multiple of 128
		int wireMsgLen = BinaryPrimitives.ReadUInt16BigEndian(prepared.AsSpan(0, 2));
		Assert.Equal(prepared.Length - 2, wireMsgLen);
		Assert.Equal(0, BinaryPrimitives.ReadUInt16BigEndian(prepared.AsSpan(2, 2)));
		Assert.Equal(0, wireMsgLen % 128);

		var parsed = DnsMessageBase.CreateByFlag(prepared.AsSpan(2).ToArray(), null, null);
		Assert.True(parsed.IsEDnsEnabled);
		Assert.Contains(parsed.EDnsOptions!.Options, o => o is PaddingOption);
	}

	[Fact]
	public void PrepareOutboundFramedPacket_PadsResponsesTo468Bytes_WithoutOptRecordInitially()
	{
		byte[] wire = DoQTestHelpers.BuildResponseWireBytes(0x1234, edns: null);
		var rawPkg = new DnsRawPackage(DoQTestHelpers.Frame(wire));

		byte[]? prepared = DoQMessageHelper.PrepareOutboundFramedPacket(rawPkg, isQuery: false, enablePadding: true, out ushort origTxId);
		Assert.NotNull(prepared);
		Assert.Equal((ushort) 0x1234, origTxId);

		int wireMsgLen = BinaryPrimitives.ReadUInt16BigEndian(prepared.AsSpan(0, 2));
		Assert.Equal(0, wireMsgLen % 468);

		var parsed = DnsMessageBase.CreateByFlag(prepared.AsSpan(2).ToArray(), null, null);
		Assert.Equal(0, parsed.TransactionID);
		Assert.Single(parsed.EDnsOptions!.Options.OfType<PaddingOption>());
	}

	[Fact]
	public void PrepareOutboundFramedPacket_PadsWhenOptIsFollowedByOtherAdditionalRecords()
	{
		var msg = new DnsMessage
		{
			TransactionID = 0x1122,
			IsQuery = false
		};
		msg.Questions.Add(new DnsQuestion(DomainName.Parse("example.com"), RecordType.A, RecordClass.INet));
		msg.AdditionalRecords.Add(new OptRecord(4096));
		msg.AdditionalRecords.Add(new ARecord(DomainName.Parse("ns1.example.com"), 60, System.Net.IPAddress.Loopback));

		var rawPkg = msg.Encode(null, false, out _);
		byte[]? prepared = DoQMessageHelper.PrepareOutboundFramedPacket(rawPkg, isQuery: false, enablePadding: true, out _);
		Assert.NotNull(prepared);

		int wireMsgLen = BinaryPrimitives.ReadUInt16BigEndian(prepared.AsSpan(0, 2));
		Assert.Equal(0, wireMsgLen % 468);

		var parsed = DnsMessageBase.CreateByFlag(prepared.AsSpan(2).ToArray(), null, null);
		Assert.Equal(2, parsed.AdditionalRecords.Count);
		Assert.Single(parsed.EDnsOptions!.Options.OfType<PaddingOption>());
	}

	[Fact]
	public void PrepareOutboundFramedPacket_ClampsPaddingAt65535Bytes()
	{
		// Build a query just below 65535 (e.g. ~65500 bytes via large Padding or TXT in Additional)
		var msg = new DnsMessage { TransactionID = 1, IsQuery = true };
		msg.Questions.Add(new DnsQuestion(DomainName.Parse("example.com"), RecordType.A, RecordClass.INet));
		msg.EDnsOptions = new OptRecord(4096);
		// Add an UnknownOption of 65450 bytes so message is close to 65535 without PaddingOption
		msg.EDnsOptions.Options.Add(new UnknownOption((EDnsOptionType) 65001, new byte[65450]));

		var rawPkg = msg.Encode(null, false, out _);
		Assert.True(rawPkg.Length > 65400 && rawPkg.Length < 65535);

		byte[]? prepared = DoQMessageHelper.PrepareOutboundFramedPacket(rawPkg, isQuery: true, enablePadding: true, out _);
		Assert.NotNull(prepared);

		int wireMsgLen = BinaryPrimitives.ReadUInt16BigEndian(prepared.AsSpan(0, 2));
		Assert.Equal(ushort.MaxValue, wireMsgLen);
		Assert.Equal(2 + ushort.MaxValue, prepared.Length);
	}

	[Fact]
	public void PrepareOutboundFramedPacket_StripsTcpKeepAlive_OnUnsignedMessage()
	{
		var opt = new OptRecord(4096, new TcpKeepAliveOption(TimeSpan.FromSeconds(10)));
		var rawPkg = new DnsRawPackage(DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0x5555, edns: opt)));

		byte[]? prepared = DoQMessageHelper.PrepareOutboundFramedPacket(rawPkg, isQuery: true, enablePadding: true, out _);
		Assert.NotNull(prepared);

		var validation = DoQMessageHelper.ValidateWireMessage(prepared.AsSpan(2), requireZeroMessageId: true);
		Assert.True(validation.IsValid);
		Assert.False(validation.HasTcpKeepAlive);
	}

	[Fact]
	public void PrepareOutboundFramedPacket_RejectsTcpKeepAlive_WhenTsigSigned()
	{
		byte[] key = new byte[32];
		Array.Fill<byte>(key, 0xAB);
		var opt = new OptRecord(4096, new TcpKeepAliveOption(TimeSpan.FromSeconds(10)));
		var tsig = new TSigRecord(DomainName.Parse("test.key."), TSigAlgorithm.Sha256, DateTime.UtcNow, TimeSpan.FromMinutes(5), 0x5555, ReturnCode.NoError, null, key);

		byte[] wire = DoQTestHelpers.BuildQueryWireBytes(0x5555, edns: opt, tsig: tsig);
		var rawPkg = new DnsRawPackage(DoQTestHelpers.Frame(wire));

		byte[]? prepared = DoQMessageHelper.PrepareOutboundFramedPacket(rawPkg, isQuery: true, enablePadding: true, out _);
		Assert.Null(prepared);
	}

	[Theory]
	[InlineData(0x0L, DoQErrorCode.NoError)]
	[InlineData(0x1L, DoQErrorCode.InternalError)]
	[InlineData(0x2L, DoQErrorCode.ProtocolError)]
	[InlineData(0x3L, DoQErrorCode.RequestCancelled)]
	[InlineData(0x4L, DoQErrorCode.ExcessiveLoad)]
	[InlineData(0x5L, DoQErrorCode.UnspecifiedError)]
	[InlineData(0xd098ea5eL, DoQErrorCode.UnspecifiedError)]
	[InlineData(0x6L, DoQErrorCode.UnspecifiedError)]
	[InlineData(0x3fffffffffffffffL, DoQErrorCode.UnspecifiedError)]
	public void ErrorCodeNormalization_MatchesRfc9250Section434(long wireCode, DoQErrorCode expected)
	{
		Assert.Equal(expected, DoQErrorCodeExtensions.Normalize(wireCode));
	}
}
