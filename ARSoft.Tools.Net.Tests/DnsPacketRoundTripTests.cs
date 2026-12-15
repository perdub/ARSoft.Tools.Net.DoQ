using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ARSoft.Tools.Net.Dns;
using ARSoft.Tools.Net.Dns.DynamicUpdate;
using Xunit;
using CNameRecord = ARSoft.Tools.Net.Dns.CNameRecord;
using MxRecord = ARSoft.Tools.Net.Dns.MxRecord;
using NsRecord = ARSoft.Tools.Net.Dns.NsRecord;
using PtrRecord = ARSoft.Tools.Net.Dns.PtrRecord;
using SrvRecord = ARSoft.Tools.Net.Dns.SrvRecord;
using TxtRecord = ARSoft.Tools.Net.Dns.TxtRecord;

namespace ARSoft.Tools.Net.Tests;

public class DnsPacketRoundTripTests
{
	[Fact]
	public void HeaderFlagsAndFields_RoundTripCorrectly()
	{
		var query = new DnsMessage
		{
			TransactionID = 0xBEEF,
			IsQuery = true,
			OperationCode = OperationCode.Query,
			IsRecursionDesired = true,
			IsCheckingDisabled = true,
			IsAuthenticData = true
		};
		query.Questions.Add(new DnsQuestion(DomainName.Parse("example.com"), RecordType.A, RecordClass.INet));

		var pkg = query.Encode();
		var decoded = DnsMessage.Parse(pkg.ToArraySegment(false));

		Assert.Equal((ushort) 0xBEEF, decoded.TransactionID);
		Assert.True(decoded.IsQuery);
		Assert.Equal(OperationCode.Query, decoded.OperationCode);
		Assert.True(decoded.IsRecursionDesired);
		Assert.True(decoded.IsCheckingDisabled);
		Assert.True(decoded.IsAuthenticData);
		Assert.False(decoded.IsAuthoritiveAnswer);
		Assert.False(decoded.IsTruncated);
		Assert.False(decoded.IsRecursionAllowed);
		Assert.Equal(ReturnCode.NoError, decoded.ReturnCode);
		Assert.Single(decoded.Questions);
		Assert.Equal(DomainName.Parse("example.com"), decoded.Questions[0].Name);
		Assert.Equal(RecordType.A, decoded.Questions[0].RecordType);
		Assert.Equal(RecordClass.INet, decoded.Questions[0].RecordClass);

		var resp = new DnsMessage
		{
			TransactionID = 0x1234,
			IsQuery = false,
			OperationCode = OperationCode.Notify,
			IsAuthoritiveAnswer = true,
			IsTruncated = true,
			IsRecursionDesired = false,
			IsRecursionAllowed = true,
			ReturnCode = ReturnCode.NxDomain
		};
		resp.Questions.Add(new DnsQuestion(DomainName.Parse("sub.example.org"), RecordType.Aaaa, RecordClass.Chaos));

		var respPkg = resp.Encode();
		var decodedResp = DnsMessage.Parse(respPkg.ToArraySegment(false));

		Assert.Equal((ushort) 0x1234, decodedResp.TransactionID);
		Assert.False(decodedResp.IsQuery);
		Assert.Equal(OperationCode.Notify, decodedResp.OperationCode);
		Assert.True(decodedResp.IsAuthoritiveAnswer);
		Assert.True(decodedResp.IsTruncated);
		Assert.False(decodedResp.IsRecursionDesired);
		Assert.True(decodedResp.IsRecursionAllowed);
		Assert.Equal(ReturnCode.NxDomain, decodedResp.ReturnCode);
		Assert.Single(decodedResp.Questions);
		Assert.Equal(RecordClass.Chaos, decodedResp.Questions[0].RecordClass);
		Assert.Equal(RecordType.Aaaa, decodedResp.Questions[0].RecordType);
	}

	[Fact]
	public void StandardAndModernRecordTypes_RoundTripCorrectly()
	{
		var zone = DomainName.Parse("example.com");
		var host = DomainName.Parse("www.example.com");

		var msg = new DnsMessage
		{
			TransactionID = 0x0042,
			IsQuery = false,
			IsAuthoritiveAnswer = true,
			IsRecursionDesired = true,
			IsRecursionAllowed = true,
			ReturnCode = ReturnCode.NoError
		};

		msg.Questions.Add(new DnsQuestion(host, RecordType.A, RecordClass.INet));

		msg.AnswerRecords.Add(new ARecord(host, 300, IPAddress.Parse("93.184.216.34")));
		msg.AnswerRecords.Add(new AaaaRecord(host, 300, IPAddress.Parse("2606:2800:220:1:248:1893:25c8:1946")));
		msg.AnswerRecords.Add(new CNameRecord(DomainName.Parse("alias.example.com"), 120, host));
		msg.AnswerRecords.Add(new PtrRecord(DomainName.Parse("34.216.184.93.in-addr.arpa"), 600, host));
		msg.AnswerRecords.Add(new DNameRecord(DomainName.Parse("old.example.com"), 600, DomainName.Parse("new.example.com")));
		msg.AnswerRecords.Add(new MxRecord(zone, 3600, 10, DomainName.Parse("mail.example.com")));
		msg.AnswerRecords.Add(new TxtRecord(zone, 60, new[] { "v=spf1 include:_spf.example.com ~all", "extra-part" }));
		msg.AnswerRecords.Add(new SrvRecord(DomainName.Parse("_dns._tcp.example.com"), 1800, 10, 20, 853, host));
		msg.AnswerRecords.Add(new CAARecord(zone, 3600, 0, "issue", "letsencrypt.org"));
		msg.AnswerRecords.Add(new TlsaRecord(
			DomainName.Parse("_853._tcp.www.example.com"),
			3600,
			TlsaRecord.TlsaCertificateUsage.DaneEE,
			TlsaRecord.TlsaSelector.SubjectPublicKeyInfo,
			TlsaRecord.TlsaMatchingType.Sha256Hash,
			new byte[] { 0x01, 0x02, 0xAB, 0xCD }));
		msg.AnswerRecords.Add(new HttpsRecord(
			host,
			300,
			1,
			DomainName.Root,
			new Dictionary<ServiceBindingParameterKey, ServiceBindingParameterBase>
			{
				[ServiceBindingParameterKey.ALPN] = new ALPNServiceBindingParameter(new[] { Encoding.ASCII.GetBytes("h2"), Encoding.ASCII.GetBytes("doq") }),
				[ServiceBindingParameterKey.Port] = new PortServiceBindingParameter(8443),
				[ServiceBindingParameterKey.IPv4Hint] = new IPv4HintBindingParameter(new[] { IPAddress.Parse("192.0.2.10") })
			}));
		msg.AnswerRecords.Add(new UnknownRecord(host, (RecordType) 65001, RecordClass.INet, 45, new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }));

		msg.AuthorityRecords.Add(new NsRecord(zone, 86400, DomainName.Parse("ns1.example.com")));
		msg.AuthorityRecords.Add(new SoaRecord(
			zone,
			3600,
			DomainName.Parse("ns1.example.com"),
			DomainName.Parse("hostmaster.example.com"),
			3_000_000_123u,
			7200,
			900,
			1_209_600,
			300));

		msg.AdditionalRecords.Add(new ARecord(DomainName.Parse("ns1.example.com"), 86400, IPAddress.Parse("198.51.100.1")));

		var wire = msg.Encode().ToArraySegment(false);
		var parsed = DnsMessage.Parse(wire);

		Assert.Equal(msg.AnswerRecords.Count, parsed.AnswerRecords.Count);
		Assert.Equal(msg.AuthorityRecords.Count, parsed.AuthorityRecords.Count);
		Assert.Equal(msg.AdditionalRecords.Count, parsed.AdditionalRecords.Count);

		var a = Assert.IsType<ARecord>(parsed.AnswerRecords[0]);
		Assert.Equal(IPAddress.Parse("93.184.216.34"), a.Address);
		Assert.Equal(300, a.TimeToLive);

		var aaaa = Assert.IsType<AaaaRecord>(parsed.AnswerRecords[1]);
		Assert.Equal(IPAddress.Parse("2606:2800:220:1:248:1893:25c8:1946"), aaaa.Address);

		var cname = Assert.IsType<CNameRecord>(parsed.AnswerRecords[2]);
		Assert.Equal(host, cname.CanonicalName);

		var ptr = Assert.IsType<PtrRecord>(parsed.AnswerRecords[3]);
		Assert.Equal(host, ptr.PointerDomainName);

		var dname = Assert.IsType<DNameRecord>(parsed.AnswerRecords[4]);
		Assert.Equal(DomainName.Parse("new.example.com"), dname.Target);

		var mx = Assert.IsType<MxRecord>(parsed.AnswerRecords[5]);
		Assert.Equal((ushort) 10, mx.Preference);
		Assert.Equal(DomainName.Parse("mail.example.com"), mx.ExchangeDomainName);

		var txt = Assert.IsType<TxtRecord>(parsed.AnswerRecords[6]);
		Assert.Equal(new[] { "v=spf1 include:_spf.example.com ~all", "extra-part" }, txt.TextParts);
		Assert.Equal("v=spf1 include:_spf.example.com ~allextra-part", txt.TextData);

		var srv = Assert.IsType<SrvRecord>(parsed.AnswerRecords[7]);
		Assert.Equal((ushort) 10, srv.Priority);
		Assert.Equal((ushort) 20, srv.Weight);
		Assert.Equal((ushort) 853, srv.Port);
		Assert.Equal(host, srv.Target);

		var caa = Assert.IsType<CAARecord>(parsed.AnswerRecords[8]);
		Assert.Equal((byte) 0, caa.Flags);
		Assert.Equal("issue", caa.Tag);
		Assert.Equal("letsencrypt.org", caa.Value);

		var tlsa = Assert.IsType<TlsaRecord>(parsed.AnswerRecords[9]);
		Assert.Equal(TlsaRecord.TlsaCertificateUsage.DaneEE, tlsa.CertificateUsage);
		Assert.Equal(TlsaRecord.TlsaSelector.SubjectPublicKeyInfo, tlsa.Selector);
		Assert.Equal(TlsaRecord.TlsaMatchingType.Sha256Hash, tlsa.MatchingType);
		Assert.Equal(new byte[] { 0x01, 0x02, 0xAB, 0xCD }, tlsa.CertificateAssociationData);

		var https = Assert.IsType<HttpsRecord>(parsed.AnswerRecords[10]);
		Assert.Equal((ushort) 1, https.Priority);
		Assert.Equal(DomainName.Root, https.Target);
		Assert.Equal((ushort) 8443, Assert.IsType<PortServiceBindingParameter>(https.Parameters[ServiceBindingParameterKey.Port]).Port);
		var alpnParam = Assert.IsType<ALPNServiceBindingParameter>(https.Parameters[ServiceBindingParameterKey.ALPN]);
		Assert.Equal(2, alpnParam.ALPNIdentifier.Length);
		Assert.Equal("h2", Encoding.ASCII.GetString(alpnParam.ALPNIdentifier[0]));
		Assert.Equal("doq", Encoding.ASCII.GetString(alpnParam.ALPNIdentifier[1]));
		var v4Hint = Assert.IsType<IPv4HintBindingParameter>(https.Parameters[ServiceBindingParameterKey.IPv4Hint]);
		Assert.Equal(new[] { IPAddress.Parse("192.0.2.10") }, v4Hint.IPv4Hints);

		var unknown = Assert.IsType<UnknownRecord>(parsed.AnswerRecords[11]);
		Assert.Equal((RecordType) 65001, unknown.RecordType);
		Assert.Equal(new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }, unknown.RecordData);

		var ns = Assert.IsType<NsRecord>(parsed.AuthorityRecords[0]);
		Assert.Equal(DomainName.Parse("ns1.example.com"), ns.NameServer);

		var soa = Assert.IsType<SoaRecord>(parsed.AuthorityRecords[1]);
		Assert.Equal(3_000_000_123u, soa.SerialNumber);
		Assert.Equal(7200, soa.RefreshInterval);
		Assert.Equal(900, soa.RetryInterval);
		Assert.Equal(1_209_600, soa.ExpireInterval);
		Assert.Equal(300, soa.NegativeCachingTTL);
	}

	[Fact]
	public void Edns0OptionsAndExtendedRcode_RoundTripCorrectly()
	{
		var clientCookie = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
		var serverCookie = new byte[] { 9, 10, 11, 12, 13, 14, 15, 16 };

		var msg = new DnsMessage
		{
			TransactionID = 777,
			IsQuery = false,
			EDnsOptions = new OptRecord(
				1232,
				new ClientSubnetOption(24, 24, IPAddress.Parse("198.51.100.0")),
				new ClientSubnetOption(56, 48, IPAddress.Parse("2001:db8:abcd::")),
				new CookieOption(clientCookie, serverCookie),
				new NsIdOption(Encoding.ASCII.GetBytes("node-eu-1")),
				new TcpKeepAliveOption(TimeSpan.FromSeconds(12.5)),
				new PaddingOption(new byte[10]),
				new UnknownOption((EDnsOptionType) 65123, new byte[] { 0xCA, 0xFE }))
			{
				Version = 1,
				IsDnsSecOk = true
			},
			ReturnCode = ReturnCode.BadVersion
		};
		msg.Questions.Add(new DnsQuestion(DomainName.Parse("edns.example.com"), RecordType.A, RecordClass.INet));

		var wire = msg.Encode().ToArraySegment(false);
		var parsed = DnsMessage.Parse(wire);

		Assert.True(parsed.IsEDnsEnabled);
		Assert.NotNull(parsed.EDnsOptions);
		Assert.Equal((ushort) 1232, parsed.EDnsOptions!.UdpPayloadSize);
		Assert.Equal((byte) 1, parsed.EDnsOptions.Version);
		Assert.True(parsed.IsDnsSecOk);
		Assert.Equal(ReturnCode.BadVersion, parsed.ReturnCode);
		Assert.Equal(7, parsed.EDnsOptions.Options.Count);

		var ecs4 = Assert.IsType<ClientSubnetOption>(parsed.EDnsOptions.Options[0]);
		Assert.Equal(24, ecs4.SourceNetmask);
		Assert.Equal(24, ecs4.ScopeNetmask);
		Assert.Equal(IPAddress.Parse("198.51.100.0"), ecs4.Address);

		var ecs6 = Assert.IsType<ClientSubnetOption>(parsed.EDnsOptions.Options[1]);
		Assert.Equal(56, ecs6.SourceNetmask);
		Assert.Equal(48, ecs6.ScopeNetmask);
		Assert.Equal(IPAddress.Parse("2001:db8:abcd::"), ecs6.Address);

		var cookie = Assert.IsType<CookieOption>(parsed.EDnsOptions.Options[2]);
		Assert.Equal(clientCookie, cookie.ClientCookie);
		Assert.Equal(serverCookie, cookie.ServerCookie);

		var nsid = Assert.IsType<NsIdOption>(parsed.EDnsOptions.Options[3]);
		Assert.Equal("node-eu-1", Encoding.ASCII.GetString(nsid.Payload));

		var ka = Assert.IsType<TcpKeepAliveOption>(parsed.EDnsOptions.Options[4]);
		Assert.Equal(TimeSpan.FromSeconds(12.5), ka.Timeout);

		var pad = Assert.IsType<PaddingOption>(parsed.EDnsOptions.Options[5]);
		Assert.Equal(10, pad.Padding!.Length);

		var unk = Assert.IsType<UnknownOption>(parsed.EDnsOptions.Options[6]);
		Assert.Equal((EDnsOptionType) 65123, unk.Type);
		Assert.Equal(new byte[] { 0xCA, 0xFE }, unk.Data);
	}

	[Fact]
	public void DomainNameCompression_ReducesSizeAndPreservesLabels()
	{
		var msg = new DnsMessage { TransactionID = 1, IsQuery = false };
		var sub = DomainName.Parse("api.prod.internal.example.com");
		var sibling = DomainName.Parse("db.prod.internal.example.com");
		var parent = DomainName.Parse("internal.example.com");

		msg.Questions.Add(new DnsQuestion(sub, RecordType.A, RecordClass.INet));
		msg.AnswerRecords.Add(new CNameRecord(sub, 60, sibling));
		msg.AnswerRecords.Add(new ARecord(sibling, 60, IPAddress.Parse("10.0.0.1")));
		msg.AuthorityRecords.Add(new NsRecord(parent, 300, DomainName.Parse("ns1.prod.internal.example.com")));
		msg.AdditionalRecords.Add(new ARecord(DomainName.Parse("ns1.prod.internal.example.com"), 300, IPAddress.Parse("10.0.0.2")));

		var wire = msg.Encode().ToArraySegment(false);
		// Uncompressed would repeat "prod.internal.example.com" (27 bytes) 5 times + "internal.example.com"
		Assert.True(wire.Count < 140, $"Expected compressed wire packet < 140 bytes, got {wire.Count}");

		// Wire must contain compression pointers (>= 0xC0)
		Assert.Contains(wire.ToArray(), b => b >= 0xC0);

		var parsed = DnsMessage.Parse(wire);
		Assert.Equal(sub, parsed.Questions[0].Name);
		Assert.Equal(sibling, Assert.IsType<CNameRecord>(parsed.AnswerRecords[0]).CanonicalName);
		Assert.Equal(sibling, parsed.AnswerRecords[1].Name);
		Assert.Equal(parent, parsed.AuthorityRecords[0].Name);
		Assert.Equal(DomainName.Parse("ns1.prod.internal.example.com"), parsed.AdditionalRecords[0].Name);
	}

	[Fact]
	public void DomainName_ParsingEqualityAndParentOperations_WorkCorrectly()
	{
		Assert.True(DomainName.TryParse(".", out var root));
		Assert.Same(DomainName.Root, root);
		Assert.Equal(0, root!.LabelCount);
		Assert.Equal(".", root.ToString(true));

		var mixed = DomainName.Parse("WwW.ExAmPlE.CoM.");
		var lower = DomainName.Parse("www.example.com");
		Assert.True(mixed.Equals(lower)); // case-insensitive by default
		Assert.False(mixed.Equals(lower, ignoreCase: false));
		Assert.False(mixed == lower); // == operator is case-sensitive
		Assert.Equal(mixed.GetHashCode(), lower.GetHashCode());

		var parent = lower.GetParentName();
		Assert.Equal(DomainName.Parse("example.com"), parent);
		Assert.True(lower.IsSubDomainOf(parent));
		Assert.True(lower.IsEqualOrSubDomainOf(lower));
		Assert.False(lower.IsSubDomainOf(lower));

		// Escaped dot inside single label + escaped numeric byte \065 ('A')
		var escaped = DomainName.Parse(@"first\.label.\065bc.example");
		Assert.Equal(3, escaped.LabelCount);
		Assert.Equal("first.label", escaped.Labels[0]);
		Assert.Equal("Abc", escaped.Labels[1]);
		Assert.Equal("example", escaped.Labels[2]);
		Assert.Equal(@"first\.label.Abc.example.", escaped.ToString(true));

		// IDN punycode label
		var idn = DomainName.Parse("bücher.example");
		Assert.Equal("xn--bcher-kva", idn.Labels[0]);
	}

	[Fact]
	public void TSig_ValidQueryAndResponseValidation_Succeeds()
	{
		byte[] key = Encoding.UTF8.GetBytes("super-secret-tsig-key-material-32b");
		var keyName = DomainName.Parse("tsig.example.com.");

		var query = new DnsMessage
		{
			TransactionID = 0x55AA,
			IsQuery = true,
			IsRecursionDesired = true,
			TSigOptions = new TSigRecord(keyName, TSigAlgorithm.Sha256, DateTime.UtcNow, TimeSpan.FromMinutes(5), 0x55AA, ReturnCode.NoError, null, key)
		};
		query.Questions.Add(new DnsQuestion(DomainName.Parse("signed.example.com"), RecordType.A, RecordClass.INet));

		var queryPkg = query.Encode(null, false, out var queryMac);
		Assert.NotNull(queryMac);
		Assert.Equal(32, queryMac!.Length);

		DnsServer.SelectTsigKey selector = (alg, truncated, name) =>
			alg == TSigAlgorithm.Sha256 && !truncated && name.Equals(keyName) ? key : null;

		var parsedQuery = DnsMessageBase.CreateByFlag(queryPkg.ToArraySegment(false), selector, null);
		Assert.NotNull(parsedQuery.TSigOptions);
		Assert.Equal(ReturnCode.NoError, parsedQuery.TSigOptions!.ValidationResult);

		var resp = ((DnsMessage) parsedQuery).CreateResponseInstance();
		resp.ReturnCode = ReturnCode.NoError;
		resp.AnswerRecords.Add(new ARecord(DomainName.Parse("signed.example.com"), 60, IPAddress.Parse("192.0.2.55")));
		resp.TSigOptions = new TSigRecord(keyName, TSigAlgorithm.Sha256, DateTime.UtcNow, TimeSpan.FromMinutes(5), parsedQuery.TransactionID, ReturnCode.NoError, null, key);

		var respPkg = resp.Encode(parsedQuery.TSigOptions.Mac, false, out var respMac);
		Assert.NotNull(respMac);

		var parsedResp = DnsMessageBase.Parse<DnsMessage>(respPkg.ToArraySegment(false), selector, queryMac);
		Assert.NotNull(parsedResp.TSigOptions);
		Assert.Equal(ReturnCode.NoError, parsedResp.TSigOptions!.ValidationResult);
	}

	[Fact]
	public void DnsUpdateMessage_RoundTripsPrerequisitesAndUpdates()
	{
		var zone = DomainName.Parse("dyn.example.com");
		var update = new DnsUpdateMessage
		{
			TransactionID = 0x3344,
			IsQuery = true,
			ZoneName = zone
		};
		update.Prequisites.Add(new NameIsInUsePrequisite(DomainName.Parse("exists.dyn.example.com")));
		update.Prequisites.Add(new NameIsNotInUsePrequisite(DomainName.Parse("free.dyn.example.com")));
		update.Updates.Add(new AddRecordUpdate(new ARecord(DomainName.Parse("host.dyn.example.com"), 120, IPAddress.Parse("10.20.30.40"))));
		update.Updates.Add(new DeleteAllRecordsUpdate(DomainName.Parse("old.dyn.example.com"), RecordType.Txt));

		byte[] wire = update.Encode().ToArraySegment(false).ToArray();
		var parsed = Assert.IsType<DnsUpdateMessage>(DnsMessageBase.CreateByFlag(wire, null, null));

		Assert.Equal((ushort) 0x3344, parsed.TransactionID);
		Assert.Equal((int) OperationCode.Update, (wire[2] >> 3) & 0x0F);
		Assert.Equal(zone, parsed.ZoneName);
		Assert.Equal(2, parsed.Prequisites.Count);
		Assert.IsType<NameIsInUsePrequisite>(parsed.Prequisites[0]);
		Assert.IsType<NameIsNotInUsePrequisite>(parsed.Prequisites[1]);
		Assert.Equal(2, parsed.Updates.Count);
		var add = Assert.IsType<AddRecordUpdate>(parsed.Updates[0]);
		var addedA = Assert.IsType<ARecord>(add.Record);
		Assert.Equal(IPAddress.Parse("10.20.30.40"), addedA.Address);
		var del = Assert.IsType<DeleteAllRecordsUpdate>(parsed.Updates[1]);
		Assert.Equal(RecordType.Txt, del.RecordType);
	}

	[Fact]
	public void DnsRawPackageAndMessageIdentification_WorkWithLengthPrefixAndSlices()
	{
		var msg = new DnsMessage { TransactionID = 0xABCD, IsQuery = true };
		msg.Questions.Add(new DnsQuestion(DomainName.Parse("MiXeD.Example.Com"), RecordType.Mx, RecordClass.INet));

		var pkg = msg.Encode();
		var withLen = pkg.ToArraySegment(true);
		var withoutLen = pkg.ToArraySegment(false);

		Assert.Equal(pkg.Length + 2, withLen.Count);
		Assert.Equal(pkg.Length, withoutLen.Count);
		Assert.Equal(pkg.Length, BinaryPrimitives.ReadUInt16BigEndian(withLen.AsSpan(0, 2)));

		Assert.Equal((ushort) 0xABCD, pkg.MessageIdentification.TransactionID);
		Assert.NotNull(pkg.MessageIdentification.Question);
		Assert.Equal(RecordType.Mx, pkg.MessageIdentification.Question!.RecordType);

		var sameCaseId = new DnsMessageIdentification(
			0xABCD,
			new DnsQuestion(DomainName.Parse("MiXeD.Example.Com"), RecordType.Mx, RecordClass.INet));

		Assert.True(pkg.MessageIdentification.Equals(sameCaseId));
		Assert.Equal(pkg.MessageIdentification.GetHashCode(), sameCaseId.GetHashCode());

		var lowerId = new DnsMessageIdentification(
			0xABCD,
			new DnsQuestion(DomainName.Parse("mixed.example.com"), RecordType.Mx, RecordClass.INet));

		Assert.True(pkg.MessageIdentification.Equals(lowerId));
		Assert.Equal(pkg.MessageIdentification.GetHashCode(), lowerId.GetHashCode());

		// Also verify DnsRawPackage(byte[]) parses length header and body cleanly
		var copy = withLen.ToArray();
		var repacked = new DnsRawPackage(copy);
		Assert.Equal(pkg.Length, repacked.Length);
		Assert.Equal(pkg.MessageIdentification, repacked.MessageIdentification);
	}

	[Fact]
	public void Rfc8427Json_RoundTripsBasicMessage()
	{
		var msg = new DnsMessage
		{
			TransactionID = 123,
			IsQuery = false,
			IsRecursionDesired = true,
			IsRecursionAllowed = true,
			ReturnCode = ReturnCode.NoError
		};
		msg.Questions.Add(new DnsQuestion(DomainName.Parse("json.example.com"), RecordType.A, RecordClass.INet));
		msg.AnswerRecords.Add(new ARecord(DomainName.Parse("json.example.com"), 60, IPAddress.Parse("127.0.0.1")));

		string json = JsonSerializer.Serialize(msg);
		var deserialized = JsonSerializer.Deserialize<DnsMessage>(json);

		Assert.NotNull(deserialized);
		Assert.Equal((ushort) 123, deserialized!.TransactionID);
		Assert.False(deserialized.IsQuery);
		Assert.Single(deserialized.Questions);
		Assert.Single(deserialized.AnswerRecords);
		Assert.Equal(IPAddress.Parse("127.0.0.1"), Assert.IsType<ARecord>(deserialized.AnswerRecords[0]).Address);
	}

	[Fact]
	public async Task UdpAndTcpTransports_BasicAndPipelinedAndTruncationFallback_WorkEndToEnd()
	{
		int udpPort = GetUnusedUdpPort();
		int tcpPort = GetUnusedTcpPort();

		using var udpServerTransport = new UdpServerTransport(new IPEndPoint(IPAddress.Loopback, udpPort));
		using var tcpServerTransport = new TcpServerTransport(new IPEndPoint(IPAddress.Loopback, tcpPort));
		using var server = new DnsServer(udpServerTransport, tcpServerTransport);

		server.QueryReceived += (_, e) =>
		{
			var q = (DnsMessage) e.Query;
			var resp = q.CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;

			if (q.Questions[0].Name.Equals(DomainName.Parse("big-udp.example")))
			{
				// Exceeds 512 bytes over UDP -> forces truncation + TCP retry
				string payload = new('T', 200);
				for (int i = 0; i < 6; i++)
					resp.AnswerRecords.Add(new TxtRecord(q.Questions[0].Name, 60, payload));
			}
			else
			{
				resp.AnswerRecords.Add(new ARecord(q.Questions[0].Name, 60, IPAddress.Parse("10.10.10.10")));
			}

			e.Response = resp;
			return Task.CompletedTask;
		};
		server.Start();

		// 1) UDP + TCP fallback when UDP response > 512 bytes
		using var client = new DnsClient(
			new[] { IPAddress.Loopback },
			new IClientTransport[] { new UdpClientTransport(udpPort), new TcpClientTransport(tcpPort) },
			disposeTransport: true,
			queryTimeout: 3000)
		{
			IsResponseValidationEnabled = true
		};

		var small = await client.ResolveAsync(DomainName.Parse("small-udp.example"), RecordType.A);
		Assert.NotNull(small);
		Assert.Equal(ReturnCode.NoError, small!.ReturnCode);
		Assert.Single(small.AnswerRecords);

		var big = await client.ResolveAsync(DomainName.Parse("big-udp.example"), RecordType.Txt, options: new DnsQueryOptions());
		Assert.NotNull(big);
		Assert.Equal(ReturnCode.NoError, big!.ReturnCode);
		Assert.False(big.IsTruncated);
		Assert.Equal(6, big.AnswerRecords.Count);

		// 2) Concurrent pipelining over TCP transport
		using var tcpOnlyClient = new DnsClient(
			new[] { IPAddress.Loopback },
			new IClientTransport[] { new TcpClientTransport(tcpPort) },
			disposeTransport: true,
			queryTimeout: 3000);

		var tasks = Enumerable.Range(0, 12)
			.Select(i => tcpOnlyClient.ResolveAsync(DomainName.Parse($"pipe-{i}.example"), RecordType.A))
			.ToArray();

		var responses = await Task.WhenAll(tasks);
		Assert.All(responses, r =>
		{
			Assert.NotNull(r);
			Assert.Equal(ReturnCode.NoError, r!.ReturnCode);
		});
	}

	private static int GetUnusedUdpPort()
	{
		using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
		socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
		return ((IPEndPoint) socket.LocalEndPoint!).Port;
	}

	private static int GetUnusedTcpPort()
	{
		using var listener = new TcpListener(IPAddress.Loopback, 0);
		listener.Start();
		int port = ((IPEndPoint) listener.LocalEndpoint).Port;
		listener.Stop();
		return port;
	}
}
