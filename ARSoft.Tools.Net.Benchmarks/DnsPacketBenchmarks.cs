using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using ARSoft.Tools.Net.Dns;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Configs;
using BenchmarkDotNet.Order;
using MxRecord = ARSoft.Tools.Net.Dns.MxRecord;
using NsRecord = ARSoft.Tools.Net.Dns.NsRecord;
using TxtRecord = ARSoft.Tools.Net.Dns.TxtRecord;

namespace ARSoft.Tools.Net.Benchmarks;

[MemoryDiagnoser]
[GroupBenchmarksBy(BenchmarkLogicalGroupRule.ByCategory)]
[CategoriesColumn]
[Orderer(SummaryOrderPolicy.FastestToSlowest)]
public class DnsPacketBenchmarks
{
	private static readonly IPAddress _responseIp = IPAddress.Parse("93.184.216.34");
	private static readonly IPAddress _responseIp6 = IPAddress.Parse("2606:2800:220:1:248:1893:25c8:1946");

	private byte[] _smallQueryWire = null!;
	private byte[] _complexResponseWire = null!;
	private byte[] _framedResponsePacket = null!;
	private DnsMessage _prebuiltComplexMessage = null!;
	private DomainName _compareName = null!;
	private DomainName _cacheLookupName = null!;
	private DnsCache _dnsCache = null!;

	[GlobalSetup]
	public void GlobalSetup()
	{
		BaselineBridge.EnsureInitialized();

		_compareName = DomainName.Parse("WWW.API.EXAMPLE.COM");
		_cacheLookupName = DomainName.Parse("CACHE.BENCH.EXAMPLE.COM");

		var query = new DnsMessage { TransactionID = 0x1020, IsQuery = true, IsRecursionDesired = true, IsEDnsEnabled = true };
		query.Questions.Add(new DnsQuestion(DomainName.Parse("www.api.example.com"), RecordType.A, RecordClass.INet));
		var queryPkg = query.Encode();
		_smallQueryWire = queryPkg.ToArraySegment(false).ToArray();
		queryPkg.ReturnPooledBuffer();

		var resp = new DnsMessage { TransactionID = 0x1234, IsQuery = false, IsRecursionDesired = true, IsRecursionAllowed = true };
		var qName = DomainName.Parse("www.api.example.com");
		resp.Questions.Add(new DnsQuestion(qName, RecordType.A, RecordClass.INet));
		resp.AnswerRecords.Add(new ARecord(qName, 300, _responseIp));
		resp.AnswerRecords.Add(new ARecord(qName, 300, IPAddress.Parse("93.184.216.35")));
		resp.AnswerRecords.Add(new AaaaRecord(qName, 300, _responseIp6));
		resp.AnswerRecords.Add(new MxRecord(qName, 300, 10, DomainName.Parse("mail1.example.com")));
		resp.AnswerRecords.Add(new MxRecord(qName, 300, 20, DomainName.Parse("mail2.example.com")));
		resp.AnswerRecords.Add(new TxtRecord(qName, 300, "v=spf1 include:_spf.example.com ~all"));
		resp.AuthorityRecords.Add(new NsRecord(DomainName.Parse("example.com"), 3600, DomainName.Parse("ns1.example.com")));
		resp.AuthorityRecords.Add(new NsRecord(DomainName.Parse("example.com"), 3600, DomainName.Parse("ns2.example.com")));
		resp.IsEDnsEnabled = true;
		_prebuiltComplexMessage = resp;

		var respPkg = resp.Encode();
		_complexResponseWire = respPkg.ToArraySegment(false).ToArray();
		_framedResponsePacket = respPkg.ToArraySegment(true).ToArray();
		respPkg.ReturnPooledBuffer();

		_dnsCache = new DnsCache();
		_dnsCache.Add(
			DomainName.Parse("cache.bench.example.com"),
			RecordType.A,
			RecordClass.INet,
			new List<ARecord> { new ARecord(_cacheLookupName, 300, _responseIp) },
			DnsSecValidationResult.Signed,
			300);
	}

	[Benchmark(Baseline = true, Description = "Default 3.6.1")]
	[BenchmarkCategory("Parse_SmallQuery")]
	public int ParseSmallQuery_Default()
		=> BaselineBridge.ParseSmallQuery(_smallQueryWire);

	[Benchmark(Description = "Optimized fork2")]
	[BenchmarkCategory("Parse_SmallQuery")]
	public int ParseSmallQuery_Optimized()
	{
		var msg = DnsMessage.Parse(_smallQueryWire);
		return msg.TransactionID + msg.Questions.Count;
	}

	[Benchmark(Baseline = true, Description = "Default 3.6.1")]
	[BenchmarkCategory("Parse_ComplexResponse")]
	public int ParseComplexResponse_Default()
		=> BaselineBridge.ParseComplexResponse(_complexResponseWire);

	[Benchmark(Description = "Optimized fork2")]
	[BenchmarkCategory("Parse_ComplexResponse")]
	public int ParseComplexResponse_Optimized()
	{
		var msg = DnsMessage.Parse(_complexResponseWire);
		return msg.AnswerRecords.Count + msg.AuthorityRecords.Count + msg.AdditionalRecords.Count;
	}

	[Benchmark(Baseline = true, Description = "Default 3.6.1")]
	[BenchmarkCategory("Server_Receive_Parse_CreateResp_Encode")]
	public int ServerParseAndEncode_Default()
		=> BaselineBridge.ServerCreateByFlagAndEncodeResponse(_smallQueryWire);

	[Benchmark(Description = "Optimized fork2")]
	[BenchmarkCategory("Server_Receive_Parse_CreateResp_Encode")]
	public int ServerParseAndEncode_Optimized()
	{
		var query = (DnsMessage) DnsMessageBase.CreateByFlag(new ArraySegment<byte>(_smallQueryWire), null, null);
		var resp = query.CreateResponseInstance();
		resp.ReturnCode = ReturnCode.NoError;
		resp.AnswerRecords.Add(new ARecord(resp.Questions[0].Name, 60, _responseIp));
		var pkg = resp.Encode();
		int len = pkg.Length;
		pkg.ReturnPooledBuffer();
		return len;
	}

	[Benchmark(Baseline = true, Description = "Default 3.6.1")]
	[BenchmarkCategory("Encode_ComplexResponse")]
	public int EncodeComplexResponse_Default()
		=> BaselineBridge.EncodeComplexResponse();

	[Benchmark(Description = "Optimized fork2")]
	[BenchmarkCategory("Encode_ComplexResponse")]
	public int EncodeComplexResponse_Optimized()
	{
		var pkg = _prebuiltComplexMessage.Encode();
		int len = pkg.Length;
		pkg.ReturnPooledBuffer();
		return len;
	}

	[Benchmark(Baseline = true, Description = "Default 3.6.1")]
	[BenchmarkCategory("RawPackage_Construct_LazyId")]
	public int RawPackageConstruct_Default()
		=> BaselineBridge.RawPackageConstruct(_framedResponsePacket);

	[Benchmark(Description = "Optimized fork2")]
	[BenchmarkCategory("RawPackage_Construct_LazyId")]
	public int RawPackageConstruct_Optimized()
	{
		var pkg = new DnsRawPackage(_framedResponsePacket);
		return pkg.Length;
	}

	[Benchmark(Baseline = true, Description = "Default 3.6.1")]
	[BenchmarkCategory("DomainName_Parse_Hash_Compare")]
	public int DomainNameOps_Default()
		=> BaselineBridge.DomainNameParseHashCompare("www.api.example.com");

	[Benchmark(Description = "Optimized fork2")]
	[BenchmarkCategory("DomainName_Parse_Hash_Compare")]
	public int DomainNameOps_Optimized()
	{
		var name = DomainName.Parse("www.api.example.com");
		var parent = name.GetParentName(1);
		return name.GetHashCode() ^ name.CompareTo(_compareName) ^ parent.LabelCount;
	}

	[Benchmark(Baseline = true, Description = "Default 3.6.1")]
	[BenchmarkCategory("DnsCache_Hit")]
	public int DnsCacheHit_Default()
		=> BaselineBridge.DnsCacheTryGetHit();

	[Benchmark(Description = "Optimized fork2")]
	[BenchmarkCategory("DnsCache_Hit")]
	public int DnsCacheHit_Optimized()
	{
		return _dnsCache.TryGetRecords<ARecord>(_cacheLookupName, RecordType.A, RecordClass.INet, out List<ARecord>? records)
			? records!.Count
			: 0;
	}
}
