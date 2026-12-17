using System.Net;
using System.Net.Sockets;
using System.Reflection;
using ARSoft.Tools.Net;
using ARSoft.Tools.Net.Dns;
using MxRecord = ARSoft.Tools.Net.Dns.MxRecord;
using NsRecord = ARSoft.Tools.Net.Dns.NsRecord;
using TxtRecord = ARSoft.Tools.Net.Dns.TxtRecord;

namespace ARSoft.Tools.Net.Benchmarks.Baseline;

public static class BaselineWorkloads
{
	private static readonly Func<DnsMessageBase, DnsRawPackage> _encodeDelegate =
		(Func<DnsMessageBase, DnsRawPackage>) Delegate.CreateDelegate(
			typeof(Func<DnsMessageBase, DnsRawPackage>),
			typeof(DnsMessageBase).GetMethod("Encode", BindingFlags.Instance | BindingFlags.NonPublic, Type.EmptyTypes)!);

	private static readonly Func<IList<byte>, DnsServer.SelectTsigKey?, byte[]?, DnsMessageBase> _createByFlagDelegate =
		(Func<IList<byte>, DnsServer.SelectTsigKey?, byte[]?, DnsMessageBase>) Delegate.CreateDelegate(
			typeof(Func<IList<byte>, DnsServer.SelectTsigKey?, byte[]?, DnsMessageBase>),
			typeof(DnsMessageBase).GetMethod("CreateByFlag", BindingFlags.Static | BindingFlags.NonPublic)!);

	private static readonly IPAddress _responseIp = IPAddress.Parse("93.184.216.34");
	private static readonly IPAddress _responseIp6 = IPAddress.Parse("2606:2800:220:1:248:1893:25c8:1946");

	private static DnsMessage _prebuiltComplexMessage = null!;
	private static DomainName _compareName = null!;
	private static DomainName _cacheLookupName = null!;

	private static object _dnsCache = null!;
	private delegate bool TryGetRecordsDelegate(DomainName name, RecordType recordType, RecordClass recordClass, out List<ARecord>? records);
	private static TryGetRecordsDelegate _cacheTryGetDelegate = null!;

	private static DnsServer? _udpServer;
	private static DnsClient? _udpClient;
	private static DomainName? _loopbackQueryName;

	private static DnsServer? _tcpServer;
	private static DnsClient? _tcpClient;

	private const int BurstSize = 64;
	private static readonly Task<DnsMessage?>[] _udpBurstTasks = new Task<DnsMessage?>[BurstSize];
	private static readonly Task<DnsMessage?>[] _tcpBurstTasks = new Task<DnsMessage?>[BurstSize];

	public static void InitStaticData()
	{
		_compareName = DomainName.Parse("WWW.API.EXAMPLE.COM");
		_cacheLookupName = DomainName.Parse("CACHE.BENCH.EXAMPLE.COM");

		var msg = new DnsMessage { TransactionID = 0x1234, IsQuery = false, IsRecursionDesired = true, IsRecursionAllowed = true };
		var qName = DomainName.Parse("www.api.example.com");
		msg.Questions.Add(new DnsQuestion(qName, RecordType.A, RecordClass.INet));
		msg.AnswerRecords.Add(new ARecord(qName, 300, _responseIp));
		msg.AnswerRecords.Add(new ARecord(qName, 300, IPAddress.Parse("93.184.216.35")));
		msg.AnswerRecords.Add(new AaaaRecord(qName, 300, _responseIp6));
		msg.AnswerRecords.Add(new MxRecord(qName, 300, 10, DomainName.Parse("mail1.example.com")));
		msg.AnswerRecords.Add(new MxRecord(qName, 300, 20, DomainName.Parse("mail2.example.com")));
		msg.AnswerRecords.Add(new TxtRecord(qName, 300, "v=spf1 include:_spf.example.com ~all"));
		msg.AuthorityRecords.Add(new NsRecord(DomainName.Parse("example.com"), 3600, DomainName.Parse("ns1.example.com")));
		msg.AuthorityRecords.Add(new NsRecord(DomainName.Parse("example.com"), 3600, DomainName.Parse("ns2.example.com")));
		msg.IsEDnsEnabled = true;
		_prebuiltComplexMessage = msg;

		var dnsCacheType = typeof(DnsMessage).Assembly.GetType("ARSoft.Tools.Net.Dns.DnsCache")!;
		_dnsCache = Activator.CreateInstance(dnsCacheType)!;
		var addMethod = dnsCacheType.GetMethods(BindingFlags.Instance | BindingFlags.Public)
			.Single(m => m.Name == "Add" && m.IsGenericMethodDefinition)!
			.MakeGenericMethod(typeof(ARecord));
		addMethod.Invoke(_dnsCache, new object[]
		{
			DomainName.Parse("cache.bench.example.com"),
			RecordType.A,
			RecordClass.INet,
			new List<ARecord> { new ARecord(_cacheLookupName, 300, _responseIp) },
			DnsSecValidationResult.Signed,
			300
		});

		var tryGetMethod = dnsCacheType.GetMethods(BindingFlags.Instance | BindingFlags.Public)
			.Single(m => m.Name == "TryGetRecords" && m.GetParameters()[3].ParameterType.GetElementType()!.GetGenericTypeDefinition() == typeof(List<>))
			.MakeGenericMethod(typeof(ARecord));
		_cacheTryGetDelegate = (TryGetRecordsDelegate) Delegate.CreateDelegate(typeof(TryGetRecordsDelegate), _dnsCache, tryGetMethod);
	}

	public static int ParseSmallQuery(byte[] queryWire)
	{
		var msg = DnsMessage.Parse(queryWire);
		return msg.TransactionID + msg.Questions.Count;
	}

	public static int ParseComplexResponse(byte[] complexResponseWire)
	{
		var msg = DnsMessage.Parse(complexResponseWire);
		return msg.AnswerRecords.Count + msg.AuthorityRecords.Count + msg.AdditionalRecords.Count;
	}

	public static int ServerCreateByFlagAndEncodeResponse(byte[] queryWire)
	{
		var query = (DnsMessage) _createByFlagDelegate(new ArraySegment<byte>(queryWire), null, null);
		var resp = query.CreateResponseInstance();
		resp.ReturnCode = ReturnCode.NoError;
		resp.AnswerRecords.Add(new ARecord(resp.Questions[0].Name, 60, _responseIp));
		var pkg = _encodeDelegate(resp);
		return pkg.Length;
	}

	public static int EncodeComplexResponse()
	{
		var pkg = _encodeDelegate(_prebuiltComplexMessage);
		return pkg.Length;
	}

	public static int RawPackageConstruct(byte[] framedPacket)
	{
		var pkg = new DnsRawPackage(framedPacket);
		return pkg.Length;
	}

	public static int DomainNameParseHashCompare(string domainText)
	{
		var name = DomainName.Parse(domainText);
		var parent = name.GetParentName(1);
		return name.GetHashCode() ^ name.CompareTo(_compareName) ^ parent.LabelCount;
	}

	public static int DnsCacheTryGetHit()
	{
		return _cacheTryGetDelegate(_cacheLookupName, RecordType.A, RecordClass.INet, out var records)
			? records!.Count
			: 0;
	}

	public static void SetupLoopbackTransports()
	{
		_loopbackQueryName = DomainName.Parse("loopback.bench.example");

		int udpPort = GetFreeUdpPort();
		_udpServer = new DnsServer(new UdpServerTransport(new IPEndPoint(IPAddress.Loopback, udpPort)));
		_udpServer.QueryReceived += (_, e) =>
		{
			var q = (DnsMessage) e.Query;
			var r = q.CreateResponseInstance();
			r.ReturnCode = ReturnCode.NoError;
			r.AnswerRecords.Add(new ARecord(q.Questions[0].Name, 60, _responseIp));
			e.Response = r;
			return Task.CompletedTask;
		};
		_udpServer.Start();
		_udpClient = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { new UdpClientTransport(udpPort) }, disposeTransport: true, queryTimeout: 5000);
		_udpClient.ResolveAsync(_loopbackQueryName, RecordType.A).GetAwaiter().GetResult();

		int tcpPort = GetFreeTcpPort();
		_tcpServer = new DnsServer(new TcpServerTransport(new IPEndPoint(IPAddress.Loopback, tcpPort)));
		_tcpServer.QueryReceived += (_, e) =>
		{
			var q = (DnsMessage) e.Query;
			var r = q.CreateResponseInstance();
			r.ReturnCode = ReturnCode.NoError;
			r.AnswerRecords.Add(new ARecord(q.Questions[0].Name, 60, _responseIp));
			e.Response = r;
			return Task.CompletedTask;
		};
		_tcpServer.Start();
		_tcpClient = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { new TcpClientTransport(tcpPort) }, disposeTransport: true, queryTimeout: 5000);
		_tcpClient.ResolveAsync(_loopbackQueryName, RecordType.A).GetAwaiter().GetResult();
	}

	public static void CleanupLoopbackTransports()
	{
		((IDisposable?) _udpClient)?.Dispose();
		_udpServer?.Stop();
		((IDisposable?) _udpServer)?.Dispose();

		((IDisposable?) _tcpClient)?.Dispose();
		_tcpServer?.Stop();
		((IDisposable?) _tcpServer)?.Dispose();
	}

	public static int UdpLoopbackSingleQuery()
	{
		var res = _udpClient!.ResolveAsync(_loopbackQueryName!, RecordType.A).GetAwaiter().GetResult();
		return res?.AnswerRecords.Count ?? 0;
	}

	public static int TcpLoopbackPooledQuery()
	{
		var res = _tcpClient!.ResolveAsync(_loopbackQueryName!, RecordType.A).GetAwaiter().GetResult();
		return res?.AnswerRecords.Count ?? 0;
	}

	public static async Task<int> UdpLoopbackBurst64()
	{
		for (int i = 0; i < BurstSize; i++)
			_udpBurstTasks[i] = _udpClient!.ResolveAsync(_loopbackQueryName!, RecordType.A);

		var results = await Task.WhenAll(_udpBurstTasks).ConfigureAwait(false);
		int total = 0;
		for (int i = 0; i < results.Length; i++)
			total += results[i]?.AnswerRecords.Count ?? 0;
		return total;
	}

	public static async Task<int> TcpLoopbackBurst64()
	{
		for (int i = 0; i < BurstSize; i++)
			_tcpBurstTasks[i] = _tcpClient!.ResolveAsync(_loopbackQueryName!, RecordType.A);

		var results = await Task.WhenAll(_tcpBurstTasks).ConfigureAwait(false);
		int total = 0;
		for (int i = 0; i < results.Length; i++)
			total += results[i]?.AnswerRecords.Count ?? 0;
		return total;
	}

	private static int GetFreeUdpPort()
	{
		using var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
		s.Bind(new IPEndPoint(IPAddress.Loopback, 0));
		return ((IPEndPoint) s.LocalEndPoint!).Port;
	}

	private static int GetFreeTcpPort()
	{
		using var l = new TcpListener(IPAddress.Loopback, 0);
		l.Start();
		return ((IPEndPoint) l.LocalEndpoint).Port;
	}
}
