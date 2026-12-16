using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ARSoft.Tools.Net.Dns;
using Xunit;
using TxtRecord = ARSoft.Tools.Net.Dns.TxtRecord;

namespace ARSoft.Tools.Net.Tests;

public class DnsPacketEdgeCasesTests
{
	[Fact]
	public void EmptyAndTooShortBuffers_ThrowCleanly()
	{
		Assert.ThrowsAny<Exception>(() => DnsMessage.Parse(Array.Empty<byte>()));
		Assert.ThrowsAny<Exception>(() => DnsMessage.Parse(new byte[1]));
		Assert.ThrowsAny<Exception>(() => DnsMessage.Parse(new byte[11]));
		Assert.ThrowsAny<Exception>(() => DnsMessageBase.CreateByFlag(new byte[11], null, null));
		Assert.ThrowsAny<Exception>(() => new DnsRawPackage(Array.Empty<byte>()));
		Assert.ThrowsAny<Exception>(() => new DnsRawPackage(new byte[] { 0x00, 0x0C, 0x00 }));
	}

	[Fact]
	public void Minimal12ByteHeaderWithZeroCounts_RoundTripsCleanly()
	{
		var msg = new DnsMessage
		{
			TransactionID = 0,
			IsQuery = true,
			OperationCode = OperationCode.Status
		};

		var pkg = msg.Encode();
		Assert.Equal(12, pkg.Length);
		Assert.Equal((ushort) 0, pkg.MessageIdentification.TransactionID);
		Assert.Null(pkg.MessageIdentification.Question);

		var parsed = DnsMessage.Parse(pkg.ToArraySegment(false));
		Assert.Equal((ushort) 0, parsed.TransactionID);
		Assert.Equal(OperationCode.Status, parsed.OperationCode);
		Assert.Empty(parsed.Questions);
		Assert.Empty(parsed.AnswerRecords);
		Assert.Empty(parsed.AuthorityRecords);
		Assert.Empty(parsed.AdditionalRecords);
	}

	[Fact]
	public void DomainName_MaxLabelLength63_AndMaxWireLength255_Boundary()
	{
		// 63-byte single label succeeds; 64-byte label fails
		string label63 = new('a', 63);
		string label64 = new('a', 64);

		Assert.True(DomainName.TryParse($"{label63}.example", out var valid63));
		Assert.Equal(label63, valid63!.Labels[0]);
		Assert.False(DomainName.TryParse($"{label64}.example", out _));

		// Max total length: 63 + 63 + 63 + 61 (+ 4 label len bytes + 1 root = 255 wire octets)
		string label61 = new('b', 61);
		string maxDomainStr = $"{label63}.{label63}.{label63}.{label61}";
		Assert.True(DomainName.TryParse(maxDomainStr, out var maxDomain));

		var msg = new DnsMessage { TransactionID = 1, IsQuery = true };
		msg.Questions.Add(new DnsQuestion(maxDomain!, RecordType.A, RecordClass.INet));
		var wire = msg.Encode().ToArraySegment(false);
		var parsed = DnsMessage.Parse(wire);
		Assert.Equal(maxDomain, parsed.Questions[0].Name);

		// Exceeding 255 octets fails TryParse
		string overLimit = $"{label63}.{label63}.{label63}.{label63}";
		Assert.False(DomainName.TryParse(overLimit, out _));
	}

	[Fact]
	public void DomainName_DeepLabelsUnder127_AndOver127Limit()
	{
		// 120 labels + root (within 127 loop limit; total wire length: 120 * 2 + 1 = 241 <= 255)
		string[] labels120 = Enumerable.Repeat("a", 120).ToArray();
		var deepName = new DomainName(labels120);

		var msg = new DnsMessage { TransactionID = 9, IsQuery = true };
		msg.Questions.Add(new DnsQuestion(deepName, RecordType.A, RecordClass.INet));
		var wire = msg.Encode().ToArraySegment(false);
		var parsed = DnsMessage.Parse(wire);
		Assert.Equal(120, parsed.Questions[0].Name.LabelCount);

		// 128 labels on wire exceeds ParseDomainName 127-label limit -> throws FormatException
		byte[] wire128 = new byte[12 + 128 * 2 + 1 + 4];
		BinaryPrimitives.WriteUInt16BigEndian(wire128.AsSpan(4, 2), 1); // QDCOUNT = 1
		int pos = 12;
		for (int i = 0; i < 128; i++)
		{
			wire128[pos++] = 1;
			wire128[pos++] = (byte) 'a';
		}
		wire128[pos++] = 0; // root
		wire128[pos++] = 0; wire128[pos++] = 1; // TYPE A
		wire128[pos++] = 0; wire128[pos++] = 1; // CLASS IN

		Assert.Throws<FormatException>(() => DnsMessage.Parse(wire128));
	}

	[Fact]
	public void CompressionPointers_MultiHopChainSucceeds_AndLoopsOrBadOffsetsThrow()
	{
		// Multi-hop compression pointer chain:
		// offset 12: 3com0 (12..16), QTYPE=A, QCLASS=IN (17..20)
		// offset 21: 3sub + ptr(12) -> sub.com
		// offset 27: 1a + ptr(21)   -> a.sub.com
		byte[] chainPacket =
		{
			0x00, 0x01, 0x01, 0x00,
			0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // QDCOUNT=3
			3, (byte) 'c', (byte) 'o', (byte) 'm', 0, 0, 1, 0, 1,
			3, (byte) 's', (byte) 'u', (byte) 'b', 0xC0, 12, 0, 1, 0, 1,
			1, (byte) 'a', 0xC0, 21, 0, 1, 0, 1
		};
		var parsed = DnsMessage.Parse(chainPacket);
		Assert.Equal(3, parsed.Questions.Count);
		Assert.Equal(DomainName.Parse("com"), parsed.Questions[0].Name);
		Assert.Equal(DomainName.Parse("sub.com"), parsed.Questions[1].Name);
		Assert.Equal(DomainName.Parse("a.sub.com"), parsed.Questions[2].Name);

		// Self-loop pointer at offset 12 -> 12
		byte[] selfLoop =
		{
			0x00, 0x01, 0x01, 0x00,
			0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01
		};
		Assert.Throws<FormatException>(() => DnsMessage.Parse(selfLoop));

		// Mutual 2-node loop: offset 12 -> 14, offset 14 -> 12
		byte[] mutualLoop =
		{
			0x00, 0x01, 0x01, 0x00,
			0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0xC0, 0x0E, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01
		};
		Assert.Throws<FormatException>(() => DnsMessage.Parse(mutualLoop));

		// Out-of-bounds compression pointer -> throws
		byte[] oobPointer =
		{
			0x00, 0x01, 0x01, 0x00,
			0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0xC0, 0xF0, 0x00, 0x01, 0x00, 0x01
		};
		Assert.ThrowsAny<Exception>(() => DnsMessage.Parse(oobPointer));

		// Unsupported extended label type (0x40 / 0x80) -> throws NotSupportedException
		byte[] extLabel =
		{
			0x00, 0x01, 0x01, 0x00,
			0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x80, 0x01, 0x00, 0x01, 0x00, 0x01
		};
		Assert.Throws<NotSupportedException>(() => DnsMessage.Parse(extLabel));
	}

	[Fact]
	public void TruncatedLabelsRecordsAndHugeHeaderCounts_ThrowWithoutHanging()
	{
		// Label declares 50 bytes, packet ends after 3 bytes
		byte[] truncatedLabel =
		{
			0x00, 0x01, 0x01, 0x00,
			0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			50, (byte) 'a', (byte) 'b', (byte) 'c'
		};
		Assert.ThrowsAny<Exception>(() => DnsMessage.Parse(truncatedLabel));

		// Header claims 65535 questions on a 12-byte packet -> fails fast
		byte[] hugeCount = new byte[12];
		BinaryPrimitives.WriteUInt16BigEndian(hugeCount.AsSpan(4, 2), ushort.MaxValue);
		Assert.ThrowsAny<Exception>(() => DnsMessage.Parse(hugeCount));

		// ARecord with RDLENGTH = 2 instead of 4
		byte[] badARecord =
		{
			0x00, 0x01, 0x81, 0x80,
			0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
			0x01, (byte) 'a', 0x00,
			0x00, 0x01, 0x00, 0x01,
			0x00, 0x00, 0x00, 0x3C,
			0x00, 0x02, 0x7F, 0x00
		};
		Assert.ThrowsAny<Exception>(() => DnsMessage.Parse(badARecord));

		// OptRecord with truncated option header (RDLENGTH = 2, needs >= 4)
		byte[] badOpt =
		{
			0x00, 0x01, 0x01, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
			0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x02, 0x00, 0x0A
		};
		Assert.ThrowsAny<Exception>(() => DnsMessage.Parse(badOpt));
	}

	[Fact]
	public void Max65535BytePacket_EncodeAndParseRoundTripsExactLength()
	{
		var msg = new DnsMessage
		{
			TransactionID = 0xFFFF,
			IsQuery = true,
			IsEDnsEnabled = true
		};
		msg.Questions.Add(new DnsQuestion(DomainName.Parse("max.example.com"), RecordType.Txt, RecordClass.INet));

		int baseLen = msg.Encode().Length;
		int unknownOptionDataLen = ushort.MaxValue - baseLen - 4;
		msg.EDnsOptions!.Options.Add(new UnknownOption((EDnsOptionType) 65002, new byte[unknownOptionDataLen]));

		var pkg = msg.Encode();
		Assert.Equal(ushort.MaxValue, pkg.Length);

		var framed = pkg.ToArraySegment(true);
		Assert.Equal(2 + ushort.MaxValue, framed.Count);
		Assert.Equal(ushort.MaxValue, BinaryPrimitives.ReadUInt16BigEndian(framed.AsSpan(0, 2)));

		var parsed = DnsMessage.Parse(pkg.ToArraySegment(false));
		Assert.Equal((ushort) 0xFFFF, parsed.TransactionID);
		Assert.True(parsed.IsEDnsEnabled);
		var opt = Assert.IsType<UnknownOption>(Assert.Single(parsed.EDnsOptions!.Options));
		Assert.NotNull(opt.Data);
		Assert.Equal(unknownOptionDataLen, opt.Data!.Length);
	}

	[Fact]
	public void TxtRecord_EmptyAndMax255SingleBlock_RoundTripsCorrectly()
	{
		string max255 = new('X', 255);
		var msg = new DnsMessage { TransactionID = 55, IsQuery = false };
		msg.Questions.Add(new DnsQuestion(DomainName.Parse("txt.example"), RecordType.Txt, RecordClass.INet));
		msg.AnswerRecords.Add(new TxtRecord(DomainName.Parse("txt.example"), 60, string.Empty));
		msg.AnswerRecords.Add(new TxtRecord(DomainName.Parse("txt.example"), 60, max255));
		msg.AnswerRecords.Add(new TxtRecord(DomainName.Parse("txt.example"), 60, Array.Empty<string>()));

		var parsed = DnsMessage.Parse(msg.Encode().ToArraySegment(false));
		Assert.Equal(3, parsed.AnswerRecords.Count);
		Assert.Equal(string.Empty, Assert.IsType<TxtRecord>(parsed.AnswerRecords[0]).TextData);
		Assert.Equal(max255, Assert.IsType<TxtRecord>(parsed.AnswerRecords[1]).TextData);
		Assert.Empty(Assert.IsType<TxtRecord>(parsed.AnswerRecords[2]).TextParts);
	}

	[Fact]
	public void OptRecord_NotLastInAdditionalSection_StillWorksForEdnsAndExtendedRcode()
	{
		var msg = new DnsMessage { TransactionID = 10, IsQuery = false };
		msg.Questions.Add(new DnsQuestion(DomainName.Parse("order.example"), RecordType.A, RecordClass.INet));
		msg.AdditionalRecords.Add(new OptRecord(2048, new NsIdOption(new byte[] { 1, 2 })) { IsDnsSecOk = true });
		msg.AdditionalRecords.Add(new ARecord(DomainName.Parse("glue.example"), 60, IPAddress.Loopback));
		msg.ReturnCode = ReturnCode.BadCookie;

		var parsed = DnsMessage.Parse(msg.Encode().ToArraySegment(false));
		Assert.Equal(2, parsed.AdditionalRecords.Count);
		Assert.True(parsed.IsEDnsEnabled);
		Assert.True(parsed.IsDnsSecOk);
		Assert.Equal(ReturnCode.BadCookie, parsed.ReturnCode);
		Assert.Equal((ushort) 2048, parsed.EDnsOptions!.UdpPayloadSize);
	}

	[Fact]
	public void EdnsGuards_ThrowWhenOptRecordMissing()
	{
		var msg = new DnsMessage { TransactionID = 1, IsQuery = false };
		Assert.False(msg.IsEDnsEnabled);
		Assert.Throws<ArgumentOutOfRangeException>(() => msg.ReturnCode = ReturnCode.BadVersion);
		Assert.Throws<ArgumentOutOfRangeException>(() => msg.IsDnsSecOk = true);
	}

	[Fact]
	public void SplitResponse_ChunksLargeAxfrAndRestoresOriginalAnswerRecords()
	{
		var zone = DomainName.Parse("zone.example");
		var soa = new SoaRecord(zone, 60, DomainName.Parse("ns1.zone.example"), DomainName.Parse("hostmaster.zone.example"), 1, 3600, 600, 86400, 60);

		var resp = new DnsMessage { TransactionID = 99, IsQuery = false, ReturnCode = ReturnCode.NoError };
		resp.Questions.Add(new DnsQuestion(zone, RecordType.Axfr, RecordClass.INet));
		resp.AnswerRecords.Add(soa);
		for (int i = 0; i < 250; i++)
			resp.AnswerRecords.Add(new ARecord(DomainName.Parse($"h{i}.zone.example"), 60, IPAddress.Parse("10.0.0.1")));
		resp.AnswerRecords.Add(soa);

		var originalList = resp.AnswerRecords;
		Assert.True(resp.AllowMultipleResponses);

		int chunkCount = 0;
		int totalAnswers = 0;
		foreach (var chunk in resp.SplitResponse())
		{
			chunkCount++;
			var d = Assert.IsType<DnsMessage>(chunk);
			Assert.True(d.AnswerRecords.Count > 0 && d.AnswerRecords.Count <= 100);
			totalAnswers += d.AnswerRecords.Count;
			Assert.True(d.Encode().Length <= ushort.MaxValue);
		}

		Assert.True(chunkCount >= 3);
		Assert.Equal(252, totalAnswers);
		Assert.Same(originalList, resp.AnswerRecords);
		Assert.Equal(252, resp.AnswerRecords.Count);
	}

	[Fact]
	public void ValidateResponse_ChecksTxIdAnd0x20CaseSensitivity()
	{
		var query = new DnsMessage { TransactionID = 42, IsQuery = true };
		query.Questions.Add(new DnsQuestion(DomainName.Parse("CaseTest.Example.COM"), RecordType.A, RecordClass.INet));

		var exactResp = query.CreateResponseInstance();
		Assert.True(query.ValidateResponse(exactResp));

		// Wrong case must fail ValidateResponse (used for 0x20 bit validation)
		var wrongCaseResp = new DnsMessage { TransactionID = 42, IsQuery = false, ReturnCode = ReturnCode.NoError };
		wrongCaseResp.Questions.Add(new DnsQuestion(DomainName.Parse("casetest.example.com"), RecordType.A, RecordClass.INet));
		Assert.False(query.ValidateResponse(wrongCaseResp));

		// Wrong TransactionID must fail
		var wrongTxResp = query.CreateResponseInstance();
		wrongTxResp.TransactionID = 43;
		Assert.False(query.ValidateResponse(wrongTxResp));

		// Add0x20Bits produces same case-insensitive name with ASCII letters only
		var pre0x20 = new DnsMessage { TransactionID = 77, IsQuery = true };
		pre0x20.Questions.Add(new DnsQuestion(DomainName.Parse("test0x20.example.org"), RecordType.A, RecordClass.INet));
		pre0x20.Add0x20Bits();
		Assert.True(pre0x20.Questions[0].Name.Equals(DomainName.Parse("test0x20.example.org"), ignoreCase: true));
	}

	[Fact]
	public void TSig_ErrorCasesAndNonLastPlacement_BehavePerRfc()
	{
		byte[] key = Encoding.UTF8.GetBytes("tsig-edge-key-bytes-123456789012");
		byte[] wrongKey = Encoding.UTF8.GetBytes("wrong-tsig-key-bytes-12345678901");
		var keyName = DomainName.Parse("edge.tsig.key.");

		var query = new DnsMessage
		{
			TransactionID = 0x7001,
			IsQuery = true,
			TSigOptions = new TSigRecord(keyName, TSigAlgorithm.Sha256, DateTime.UtcNow, TimeSpan.FromMinutes(5), 0x7001, ReturnCode.NoError, null, key)
		};
		query.Questions.Add(new DnsQuestion(DomainName.Parse("tsig-edge.example"), RecordType.A, RecordClass.INet));

		var pkg = query.Encode(null, false, out var origMac);
		byte[] wire = pkg.ToArraySegment(false).ToArray();

		// 1) Wrong key -> BadKey
		var badKeyParsed = DnsMessageBase.CreateByFlag(wire, (_, _, _) => null, null);
		Assert.Equal(ReturnCode.BadKey, badKeyParsed.TSigOptions!.ValidationResult);

		// 2) Wrong key data -> BadSig
		var badSigParsed = DnsMessageBase.CreateByFlag(wire, (_, _, _) => wrongKey, null);
		Assert.Equal(ReturnCode.BadSig, badSigParsed.TSigOptions!.ValidationResult);

		// 3) Tampered packet byte -> BadSig
		byte[] tampered = (byte[]) wire.Clone();
		tampered[2] ^= 0x01; // flip RD bit
		var tamperedParsed = DnsMessageBase.CreateByFlag(tampered, (_, _, _) => key, null);
		Assert.Equal(ReturnCode.BadSig, tamperedParsed.TSigOptions!.ValidationResult);

		// 4) Expired TimeSigned -> BadTime
		var expiredQuery = new DnsMessage
		{
			TransactionID = 0x7002,
			IsQuery = true,
			TSigOptions = new TSigRecord(keyName, TSigAlgorithm.Sha256, DateTime.UtcNow.AddHours(-2), TimeSpan.FromMinutes(5), 0x7002, ReturnCode.NoError, null, key)
		};
		expiredQuery.Questions.Add(new DnsQuestion(DomainName.Parse("expired.example"), RecordType.A, RecordClass.INet));
		var expiredWire = expiredQuery.Encode(null, false, out _).ToArraySegment(false).ToArray();
		var expiredParsed = DnsMessageBase.CreateByFlag(expiredWire, (_, _, _) => key, null);
		Assert.Equal(ReturnCode.BadTime, expiredParsed.TSigOptions!.ValidationResult);

		// 5) TSig response Encode sets messageOffset > 2 (Non-zero ArraySegment.Offset)
		var resp = ((DnsMessage) badKeyParsed).CreateResponseInstance();
		resp.TSigOptions = new TSigRecord(keyName, TSigAlgorithm.Sha256, DateTime.UtcNow, TimeSpan.FromMinutes(5), 0x7001, ReturnCode.NoError, null, key);
		var respPkg = resp.Encode(origMac, false, out _);
		var segWithLen = respPkg.ToArraySegment(true);
		Assert.True(segWithLen.Offset > 2);
		Assert.Equal(respPkg.Length + 2, segWithLen.Count);
		Assert.Equal(respPkg.Length, BinaryPrimitives.ReadUInt16BigEndian(segWithLen.AsSpan(0, 2)));

		// 6) TSig NOT last in AdditionalRecords is ignored
		var nonLastMsg = new DnsMessage { TransactionID = 0x7003, IsQuery = true };
		nonLastMsg.Questions.Add(new DnsQuestion(DomainName.Parse("nonlast.example"), RecordType.A, RecordClass.INet));
		nonLastMsg.AdditionalRecords.Add(new TSigRecord(keyName, TSigAlgorithm.Sha256, DateTime.UtcNow, TimeSpan.FromMinutes(5), 0x7003, ReturnCode.NoError, null, key));
		nonLastMsg.AdditionalRecords.Add(new ARecord(DomainName.Parse("extra.example"), 60, IPAddress.Loopback));
		var nonLastWire = nonLastMsg.Encode(null, false, out _).ToArraySegment(false).ToArray();
		var nonLastParsed = DnsMessageBase.CreateByFlag(nonLastWire, (_, _, _) => key, null);
		Assert.Null(nonLastParsed.TSigOptions);
	}

	[Fact]
	public void WksAndAplAndAddressRecords_IntoDirtyPooledBuffers_RoundTripCleanly()
	{
		// Pollute ArrayPool buckets to catch any encoder assuming zeroed buffers
		var polluted = new List<byte[]>();
		foreach (var size in new[] { 64, 128, 256, 512 })
		{
			for (var i = 0; i < 4; i++)
			{
				var buf = ArrayPool<byte>.Shared.Rent(size);
				Array.Fill(buf, (byte) 0xFF);
				polluted.Add(buf);
			}
		}
		foreach (var buf in polluted)
		{
			ArrayPool<byte>.Shared.Return(buf);
		}

		var name = DomainName.Parse("pooled-records.example.com");
		var msg = new DnsMessage { TransactionID = 0x5150, IsQuery = false, IsRecursionAllowed = true };
		msg.Questions.Add(new DnsQuestion(name, RecordType.Any, RecordClass.INet));

		// WksRecord: ports 80 and 443 leave gap octets in bitmap that must be zeroed
		msg.AnswerRecords.Add(new WksRecord(name, 60, IPAddress.Parse("198.51.100.10"), ProtocolType.Tcp, new List<ushort> { 80, 443 }));

		// AplRecord: mixed negated=false and negated=true prefixes (previously used |= on uninitialized byte)
		msg.AnswerRecords.Add(new AplRecord(name, 60, new List<AplRecord.AddressPrefix>
		{
			new(false, IPAddress.Parse("192.0.2.0"), 24),
			new(true, IPAddress.Parse("2001:db8::"), 32)
		}));

		msg.AnswerRecords.Add(new ARecord(name, 60, IPAddress.Parse("203.0.113.7")));
		msg.AnswerRecords.Add(new AaaaRecord(name, 60, IPAddress.Parse("2001:db8::1")));

		var pkg = msg.Encode();
		try
		{
			byte[] wire = pkg.ToArraySegment(false).ToArray();
			var parsed = DnsMessage.Parse(wire);

			var wks = Assert.IsType<WksRecord>(parsed.AnswerRecords[0]);
			Assert.Equal(IPAddress.Parse("198.51.100.10"), wks.Address);
			Assert.Equal(ProtocolType.Tcp, wks.Protocol);
			Assert.Equal(new ushort[] { 80, 443 }, wks.Ports);

			var apl = Assert.IsType<AplRecord>(parsed.AnswerRecords[1]);
			Assert.Equal(2, apl.Prefixes.Count);
			Assert.False(apl.Prefixes[0].IsNegated);
			Assert.Equal(IPAddress.Parse("192.0.2.0"), apl.Prefixes[0].Address);
			Assert.Equal((byte) 24, apl.Prefixes[0].Prefix);
			Assert.True(apl.Prefixes[1].IsNegated);
			Assert.Equal(IPAddress.Parse("2001:db8::"), apl.Prefixes[1].Address);
			Assert.Equal((byte) 32, apl.Prefixes[1].Prefix);

			Assert.Equal(IPAddress.Parse("203.0.113.7"), Assert.IsType<ARecord>(parsed.AnswerRecords[2]).Address);
			Assert.Equal(IPAddress.Parse("2001:db8::1"), Assert.IsType<AaaaRecord>(parsed.AnswerRecords[3]).Address);
		}
		finally
		{
			pkg.ReturnPooledBuffer();
		}
	}

	[Fact]
	public void DomainName_MoreThan8Labels_And_GetParentName_And_IdempotentReturn()
	{
		var deepLower = DomainName.Parse("l1.l2.l3.l4.l5.l6.l7.l8.l9.l10.example.com");
		var deepUpper = DomainName.Parse("L1.L2.L3.L4.L5.L6.L7.L8.L9.L10.EXAMPLE.COM");

		Assert.Equal(12, deepLower.LabelCount);
		Assert.Equal(0, deepLower.CompareTo(deepUpper));
		Assert.Equal(deepLower.GetHashCode(), deepUpper.GetHashCode());
		Assert.Equal(deepLower, deepLower.GetParentName(0));
		Assert.Equal(DomainName.Parse("l2.l3.l4.l5.l6.l7.l8.l9.l10.example.com"), deepLower.GetParentName(1));
		Assert.Same(deepLower.GetParentName(1), deepLower.GetParentName(1));
		Assert.Same(DomainName.Root, deepLower.GetParentName(12));

		var msg = new DnsMessage { TransactionID = 0x6262, IsQuery = true };
		msg.Questions.Add(new DnsQuestion(deepLower, RecordType.A, RecordClass.INet));

		var pkg = msg.Encode();
		byte[] wire = pkg.ToArraySegment(false).ToArray();

		// Idempotent buffer return must not throw
		pkg.ReturnPooledBuffer();
		pkg.ReturnPooledBuffer();

		var parsed = DnsMessage.Parse(wire);
		Assert.Equal(deepUpper, parsed.Questions[0].Name);
		Assert.Equal(12, parsed.Questions[0].Name.LabelCount);
	}

	[Fact]
	public async Task UdpTransport_Loopback_RoundTripsQueries()
	{
		int port;
		using (var probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
		{
			probe.Bind(new IPEndPoint(IPAddress.Loopback, 0));
			port = ((IPEndPoint) probe.LocalEndPoint!).Port;
		}

		using var serverTransport = new UdpServerTransport(new IPEndPoint(IPAddress.Loopback, port));
		using var server = new DnsServer(serverTransport);
		server.QueryReceived += (_, e) =>
		{
			var query = (DnsMessage) e.Query;
			var resp = query.CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			resp.AnswerRecords.Add(new ARecord(query.Questions[0].Name, 60, IPAddress.Parse("127.0.0.2")));
			e.Response = resp;
			return Task.CompletedTask;
		};
		server.Start();

		try
		{
			using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { new UdpClientTransport(port) }, disposeTransport: true, queryTimeout: 5000);
			for (int i = 0; i < 5; i++)
			{
				var res = await client.ResolveAsync(DomainName.Parse($"udp{i}.example.test"), RecordType.A);
				Assert.NotNull(res);
				Assert.Equal(ReturnCode.NoError, res!.ReturnCode);
				var a = Assert.Single(res.AnswerRecords.OfType<ARecord>());
				Assert.Equal(IPAddress.Parse("127.0.0.2"), a.Address);
			}
		}
		finally
		{
			server.Stop();
		}
	}

	[Fact]
	public async Task TcpTransport_Loopback_PooledAndPipelined_RoundTripsQueries()
	{
		int port;
		using (var probe = new TcpListener(IPAddress.Loopback, 0))
		{
			probe.Start();
			port = ((IPEndPoint) probe.LocalEndpoint).Port;
		}

		using var serverTransport = new TcpServerTransport(new IPEndPoint(IPAddress.Loopback, port));
		using var server = new DnsServer(serverTransport);
		server.QueryReceived += (_, e) =>
		{
			var query = (DnsMessage) e.Query;
			var resp = query.CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			resp.AnswerRecords.Add(new ARecord(query.Questions[0].Name, 60, IPAddress.Parse("127.0.0.3")));
			e.Response = resp;
			return Task.CompletedTask;
		};
		server.Start();

		try
		{
			using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { new TcpClientTransport(port) }, disposeTransport: true, queryTimeout: 5000);

			// Sequential (exercises connection pooling + IValueTaskClientTransport.GetPooledConnectionValueTaskAsync)
			for (int i = 0; i < 3; i++)
			{
				var res = await client.ResolveAsync(DomainName.Parse($"tcp-seq{i}.example.test"), RecordType.A);
				Assert.NotNull(res);
				Assert.Equal(ReturnCode.NoError, res!.ReturnCode);
			}

			// Parallel (exercises pipelined multiplexing + pooled receive buffer return)
			var tasks = Enumerable.Range(0, 5)
				.Select(i => client.ResolveAsync(DomainName.Parse($"tcp-par{i}.example.test"), RecordType.A))
				.ToArray();
			var results = await Task.WhenAll(tasks);
			Assert.All(results, res =>
			{
				Assert.NotNull(res);
				Assert.Equal(ReturnCode.NoError, res!.ReturnCode);
				var a = Assert.Single(res.AnswerRecords.OfType<ARecord>());
				Assert.Equal(IPAddress.Parse("127.0.0.3"), a.Address);
			});
		}
		finally
		{
			server.Stop();
		}
	}

	[Fact]
	public void Cache_LoopProtector_IsMulticast_And_TSigSha384_WorkCleanly()
	{
		// TSig Sha384 now uses Sha384Digest (48 bytes) instead of Sha256Digest (32 bytes)
		Assert.Equal(48, TSigAlgorithmHelper.GetMaxHashSize(TSigAlgorithm.Sha384));
		Assert.Equal(48, TSigAlgorithmHelper.GetHashAlgorithm(TSigAlgorithm.Sha384)!.GetMacSize());
		var keyName = DomainName.Parse("sha384.key.test");
		var key = new byte[48];
		Random.Shared.NextBytes(key);
		var tsigMsg = new DnsMessage
		{
			TransactionID = 0x7788,
			IsQuery = true,
			TSigOptions = new TSigRecord(keyName, TSigAlgorithm.Sha384, DateTime.UtcNow, TimeSpan.FromMinutes(5), 0x7788, ReturnCode.NoError, null, key)
		};
		tsigMsg.Questions.Add(new DnsQuestion(DomainName.Parse("tsig384.example"), RecordType.A, RecordClass.INet));
		var pkg = tsigMsg.Encode(null, false, out var mac);
		try
		{
			Assert.Equal(48, mac!.Length);
			var parsed = DnsMessageBase.CreateByFlag(pkg.ToArraySegment(false), (_, _, _) => key, null);
			Assert.Equal(ReturnCode.NoError, parsed.TSigOptions!.ValidationResult);
		}
		finally
		{
			pkg.ReturnPooledBuffer();
		}

		// DnsCache struct CacheKey & typed retrieval without LINQ
		var cache = new DnsCache();
		var recName = DomainName.Parse("cache.example");
		cache.Add(recName, RecordType.A, RecordClass.INet, new List<DnsRecordBase>
		{
			new ARecord(recName, 60, IPAddress.Parse("192.0.2.1"))
		}, DnsSecValidationResult.Signed, 60);

		Assert.True(cache.TryGetRecords<ARecord>(DomainName.Parse("CACHE.EXAMPLE"), RecordType.A, RecordClass.INet, out List<ARecord>? list));
		Assert.Single(list!);
		Assert.True(cache.TryGetRecords<ARecord>(recName, RecordType.A, RecordClass.INet, out DnsCacheRecordList<ARecord>? secList));
		Assert.Equal(DnsSecValidationResult.Signed, secList!.ValidationResult);

		// ResolveLoopProtector struct Scope
		var protector = new ResolveLoopProtector();
		using (protector.AddOrThrow(recName, RecordType.A, RecordClass.INet))
		{
			Assert.Throws<Exception>(() => protector.AddOrThrow(recName, RecordType.A, RecordClass.INet));
		}
		using (protector.AddOrThrow(recName, RecordType.A, RecordClass.INet)) { }

		// IPAddressExtensions.IsMulticast
		Assert.True(IPAddress.Parse("224.0.0.251").IsMulticast());
		Assert.False(IPAddress.Parse("1.1.1.1").IsMulticast());
		Assert.True(IPAddress.Parse("ff02::fb").IsMulticast());
		Assert.False(IPAddress.Parse("2001:db8::1").IsMulticast());

		// NameserverCache struct CacheValue deduplication & expiration
		var nsCache = new NameserverCache();
		var zone = DomainName.Parse("zone.example");
		nsCache.Add(zone, IPAddress.Parse("192.0.2.10"), 60);
		nsCache.Add(zone, IPAddress.Parse("192.0.2.10"), 60);
		nsCache.Add(zone, IPAddress.Parse("192.0.2.11"), 60);
		Assert.True(nsCache.TryGetAddresses(zone, out var nsList));
		Assert.Equal(2, nsList!.Count);

		var expiredZone = DomainName.Parse("expired-ns.example");
		nsCache.Add(expiredZone, IPAddress.Parse("192.0.2.12"), -1);
		nsCache.RemoveExpiredItems();
		Assert.False(nsCache.TryGetAddresses(expiredZone, out _));

		// Bounded DnsCache (ConcurrentLfu) expiration & capacity
		var boundedCache = new DnsCache(capacity: 4);
		var expName = DomainName.Parse("expired.example");
		boundedCache.Add(expName, RecordType.A, RecordClass.INet, new List<DnsRecordBase>
		{
			new ARecord(expName, 1, IPAddress.Parse("192.0.2.2"))
		}, DnsSecValidationResult.Unsigned, -1);
		boundedCache.RemoveExpiredItems();
		Assert.False(boundedCache.TryGetRecords<ARecord>(expName, RecordType.A, RecordClass.INet, out List<ARecord>? _));

		for (int i = 0; i < 16; i++)
		{
			var itemName = DomainName.Parse($"item-{i}.bounded.example");
			boundedCache.Add(itemName, RecordType.A, RecordClass.INet, new List<DnsRecordBase>
			{
				new ARecord(itemName, 60, IPAddress.Parse("192.0.2.3"))
			}, DnsSecValidationResult.Unsigned, 60);
		}
	}

	[Fact]
	public void DomainName_TryParse_FastAndSlowPaths_MatchEdgeCases()
	{
		Assert.False(DomainName.TryParse("", out _));
		Assert.False(DomainName.TryParse(null!, out _));
		Assert.True(DomainName.TryParse(".", out var root));
		Assert.Same(DomainName.Root, root);

		Assert.True(DomainName.TryParse("example.com.", out var trailingDot));
		Assert.Equal(2, trailingDot!.LabelCount);
		Assert.Equal("example", trailingDot.Labels[0]);
		Assert.Equal("com", trailingDot.Labels[1]);

		Assert.True(DomainName.TryParse("single", out var single));
		Assert.Single(single!.Labels);
		Assert.Equal("single", single.Labels[0]);

		Assert.False(DomainName.TryParse(".leading.com", out _));
		Assert.False(DomainName.TryParse("double..dot.com", out _));
		Assert.False(DomainName.TryParse("trailing.double..", out _));
		Assert.False(DomainName.TryParse(new string('a', 64) + ".com", out _));
		Assert.True(DomainName.TryParse(new string('a', 63) + ".com", out _));

		// Max wire length 255 (effectiveLen = 254 -> 254 + 1 = 255 valid; 255 + 1 = 256 invalid)
		string label63 = new('a', 63);
		string label61 = new('b', 61);
		string maxValid = $"{label63}.{label63}.{label63}.{label61}"; // 63+1+63+1+63+1+61 = 253 => 254 wire (+1 root = 255)
		Assert.True(DomainName.TryParse(maxValid, out _));
		string tooLong = $"{label63}.{label63}.{label63}.{label63}"; // 255 => 256 > 255
		Assert.False(DomainName.TryParse(tooLong, out _));

		// Slow path: escapes, quotes, IDN
		Assert.True(DomainName.TryParse(@"foo\.bar.example.com", out var escaped));
		Assert.Equal(3, escaped!.LabelCount);
		Assert.Equal("foo.bar", escaped.Labels[0]);

		Assert.True(DomainName.TryParse("пример.рф", out var idn));
		Assert.StartsWith("xn--", idn!.Labels[0], StringComparison.Ordinal);

		// Fast ASCII path & ParseDomainName preserve exact casing (required for 0x20 validation)
		var lower = DomainName.Parse("labelpool-case.example");
		var mixed = DomainName.Parse("LaBeLpOoL-cAsE.ExAmPlE");
		Assert.Equal("labelpool-case", lower.Labels[0]);
		Assert.Equal("LaBeLpOoL-cAsE", mixed.Labels[0]);
		Assert.Equal("ExAmPlE", mixed.Labels[1]);

		var wireMsg = new DnsMessage { IsQuery = true };
		wireMsg.Questions.Add(new DnsQuestion(mixed, RecordType.A, RecordClass.INet));
		var wirePkg = wireMsg.Encode();
		try
		{
			var reparsed = DnsMessage.Parse(wirePkg.ToArraySegment(false));
			Assert.Equal("LaBeLpOoL-cAsE", reparsed.Questions[0].Name.Labels[0]);
			Assert.Equal("ExAmPlE", reparsed.Questions[0].Name.Labels[1]);
		}
		finally
		{
			wirePkg.ReturnPooledBuffer();
		}
	}

	[Fact]
	public async Task UdpServerTransport_AcceptsEdnsQueryLargerThan512Bytes()
	{
		int port;
		using (var probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
		{
			probe.Bind(new IPEndPoint(IPAddress.Loopback, 0));
			port = ((IPEndPoint) probe.LocalEndPoint!).Port;
		}

		using var serverTransport = new UdpServerTransport(new IPEndPoint(IPAddress.Loopback, port));
		using var server = new DnsServer(serverTransport);
		server.QueryReceived += (_, e) =>
		{
			var query = (DnsMessage) e.Query;
			var resp = query.CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			resp.AnswerRecords.Add(new ARecord(query.Questions[0].Name, 60, IPAddress.Parse("127.0.0.4")));
			e.Response = resp;
			return Task.CompletedTask;
		};
		server.Start();

		try
		{
			var bigQuery = new DnsMessage { TransactionID = 0x4242, IsQuery = true, IsEDnsEnabled = true };
			bigQuery.Questions.Add(new DnsQuestion(DomainName.Parse("big-udp.example.test"), RecordType.A, RecordClass.INet));
			bigQuery.EDnsOptions!.UdpPayloadSize = 4096;
			bigQuery.AdditionalRecords.Add(new TxtRecord(DomainName.Parse("pad.example.test"), 0, new[] { new string('p', 220), new string('q', 220), new string('r', 220) }));

			var pkg = bigQuery.Encode();
			byte[] wire;
			try
			{
				wire = pkg.ToArraySegment(false).ToArray();
			}
			finally
			{
				pkg.ReturnPooledBuffer();
			}
			Assert.True(wire.Length > 650);

			using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
			udp.ReceiveTimeout = 5000;
			var ep = new IPEndPoint(IPAddress.Loopback, port);
			await udp.SendToAsync(wire, SocketFlags.None, ep);

			var recvBuf = new byte[4096];
			var res = await udp.ReceiveFromAsync(recvBuf, SocketFlags.None, new IPEndPoint(IPAddress.Loopback, 0));
			var parsed = DnsMessage.Parse(new ArraySegment<byte>(recvBuf, 0, res.ReceivedBytes));
			Assert.Equal((ushort) 0x4242, parsed.TransactionID);
			Assert.Equal(ReturnCode.NoError, parsed.ReturnCode);
			Assert.Equal(IPAddress.Parse("127.0.0.4"), Assert.Single(parsed.AnswerRecords.OfType<ARecord>()).Address);
		}
		finally
		{
			server.Stop();
		}
	}
}
