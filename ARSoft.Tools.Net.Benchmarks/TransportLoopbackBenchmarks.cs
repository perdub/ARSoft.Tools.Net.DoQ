using System.Buffers;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ARSoft.Tools.Net.Dns;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Configs;
using BenchmarkDotNet.Order;

namespace ARSoft.Tools.Net.Benchmarks;

[MemoryDiagnoser]
[GroupBenchmarksBy(BenchmarkLogicalGroupRule.ByCategory)]
[CategoriesColumn]
[Orderer(SummaryOrderPolicy.FastestToSlowest)]
public class TransportLoopbackBenchmarks
{
	private static readonly IPAddress _responseIp = IPAddress.Parse("93.184.216.34");

	private DomainName _queryName = null!;
	private DnsServer _udpServer = null!;
	private DnsClient _udpClient = null!;
	private DnsServer _tcpServer = null!;
	private DnsClient _tcpClient = null!;

	private X509Certificate2? _doqCert;
	private DnsServer? _doqServer;
	private DnsClient? _doqClient;
	private byte[] _doqQueryWire = null!;
	private byte[] _doqWireIdZeroMsg = null!;

	[GlobalSetup]
	public void GlobalSetup()
	{
		BaselineBridge.EnsureInitialized();
		BaselineBridge.SetupLoopbackTransports();

		_queryName = DomainName.Parse("loopback.bench.example");

		int udpPort = GetFreeUdpPort();
		_udpServer = new DnsServer(new UdpServerTransport(new IPEndPoint(IPAddress.Loopback, udpPort)));
		_udpServer.QueryReceived += OnQueryReceived;
		_udpServer.Start();
		_udpClient = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { new UdpClientTransport(udpPort) }, disposeTransport: true, queryTimeout: 5000);
		_udpClient.ResolveAsync(_queryName, RecordType.A).GetAwaiter().GetResult();

		int tcpPort = GetFreeTcpPort();
		_tcpServer = new DnsServer(new TcpServerTransport(new IPEndPoint(IPAddress.Loopback, tcpPort)));
		_tcpServer.QueryReceived += OnQueryReceived;
		_tcpServer.Start();
		_tcpClient = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { new TcpClientTransport(tcpPort) }, disposeTransport: true, queryTimeout: 5000);
		_tcpClient.ResolveAsync(_queryName, RecordType.A).GetAwaiter().GetResult();

		var q = new DnsMessage { TransactionID = 0, IsQuery = true, IsRecursionDesired = true, IsEDnsEnabled = true };
		q.Questions.Add(new DnsQuestion(_queryName, RecordType.A, RecordClass.INet));
		var qPkg = q.Encode();
		_doqQueryWire = qPkg.ToArraySegment(true).ToArray();
		_doqWireIdZeroMsg = qPkg.ToArraySegment(false).ToArray();
		qPkg.ReturnPooledBuffer();

		if ((OperatingSystem.IsWindows() || OperatingSystem.IsLinux() || OperatingSystem.IsMacOS()) && QuicListener.IsSupported && QuicConnection.IsSupported)
		{
			SetupDoQLoopback();
		}
	}

	[SupportedOSPlatform("windows")]
	[SupportedOSPlatform("linux")]
	[SupportedOSPlatform("macos")]
	private void SetupDoQLoopback()
	{
		int doqPort = GetFreeUdpPort();
		_doqCert = GenerateSelfSignedCert("localhost");

		var serverSsl = new SslServerAuthenticationOptions
		{
			ServerCertificate = _doqCert,
			ApplicationProtocols = new List<SslApplicationProtocol> { new("doq") }
		};
		_doqServer = new DnsServer(new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, doqPort), serverSsl));
		_doqServer.QueryReceived += OnQueryReceived;
		_doqServer.Start();

		var clientSsl = new SslClientAuthenticationOptions
		{
			TargetHost = "localhost",
			RemoteCertificateValidationCallback = (_, _, _, _) => true,
			ApplicationProtocols = new List<SslApplicationProtocol> { new("doq") }
		};
		_doqClient = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { new QuicClientTransport(clientSsl, doqPort) }, disposeTransport: true, queryTimeout: 5000);
		_doqClient.ResolveAsync(_queryName, RecordType.A).GetAwaiter().GetResult();
	}

	[GlobalCleanup]
	public void GlobalCleanup()
	{
		BaselineBridge.CleanupLoopbackTransports();

		((IDisposable) _udpClient).Dispose();
		_udpServer.Stop();
		((IDisposable) _udpServer).Dispose();

		((IDisposable) _tcpClient).Dispose();
		_tcpServer.Stop();
		((IDisposable) _tcpServer).Dispose();

		((IDisposable?) _doqClient)?.Dispose();
		_doqServer?.Stop();
		((IDisposable?) _doqServer)?.Dispose();
		_doqCert?.Dispose();
	}

	private static Task OnQueryReceived(object sender, QueryReceivedEventArgs e)
	{
		if (e.Query is DnsMessage q && q.Questions.Count > 0)
		{
			var r = q.CreateResponseInstance();
			r.ReturnCode = ReturnCode.NoError;
			r.AnswerRecords.Add(new ARecord(q.Questions[0].Name, 60, _responseIp));
			e.Response = r;
		}

		return Task.CompletedTask;
	}

	[Benchmark(Baseline = true, Description = "Default 3.6.1")]
	[BenchmarkCategory("Udp_Loopback_Query")]
	public int UdpLoopback_Default()
		=> BaselineBridge.UdpLoopbackSingleQuery();

	[Benchmark(Description = "Optimized fork2")]
	[BenchmarkCategory("Udp_Loopback_Query")]
	public int UdpLoopback_Optimized()
	{
		var res = _udpClient.ResolveAsync(_queryName, RecordType.A).GetAwaiter().GetResult();
		return res?.AnswerRecords.Count ?? 0;
	}

	[Benchmark(Baseline = true, Description = "Default 3.6.1")]
	[BenchmarkCategory("Tcp_Loopback_Pooled")]
	public int TcpLoopbackPooled_Default()
		=> BaselineBridge.TcpLoopbackPooledQuery();

	[Benchmark(Description = "Optimized fork2")]
	[BenchmarkCategory("Tcp_Loopback_Pooled")]
	public int TcpLoopbackPooled_Optimized()
	{
		var res = _tcpClient.ResolveAsync(_queryName, RecordType.A).GetAwaiter().GetResult();
		return res?.AnswerRecords.Count ?? 0;
	}

	[Benchmark(Description = "Optimized fork2 (DoQ)")]
	[BenchmarkCategory("DoQ_Operations")]
	public int DoQWireValidateAndSingleParse()
	{
		var validation = DoQMessageHelper.ValidateWireMessage(_doqWireIdZeroMsg, requireZeroMessageId: true);
		if (!validation.IsValid || validation.HasTcpKeepAlive)
			return -1;
		return DoQMessageHelper.ValidateDnsPayloadSemantics(new ArraySegment<byte>(_doqWireIdZeroMsg), out var parsed)
			? (parsed?.TransactionID ?? 0) + 1
			: -1;
	}

	[Benchmark(Description = "Optimized fork2 (DoQ)")]
	[BenchmarkCategory("DoQ_Operations")]
	public int DoQPrepareOutboundFramedRented()
	{
		var rawPkg = new DnsRawPackage(_doqQueryWire);
		byte[]? rented = DoQMessageHelper.PrepareOutboundFramedPacketRented(rawPkg, isQuery: true, enablePadding: true, out _, out int framedLen);
		if (rented != null)
			ArrayPool<byte>.Shared.Return(rented);
		return framedLen;
	}

	[Benchmark(Description = "Optimized fork2 (DoQ)")]
	[BenchmarkCategory("DoQ_Loopback_Pooled")]
	public int DoQLoopbackPooled_Optimized()
	{
		if (_doqClient == null)
			return 0;

		var res = _doqClient.ResolveAsync(_queryName, RecordType.A).GetAwaiter().GetResult();
		return res?.AnswerRecords.Count ?? 0;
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

	private static X509Certificate2 GenerateSelfSignedCert(string hostName)
	{
		using var rsa = RSA.Create(2048);
		var req = new CertificateRequest($"CN={hostName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
		var san = new SubjectAlternativeNameBuilder();
		san.AddDnsName(hostName);
		san.AddIpAddress(IPAddress.Loopback);
		req.CertificateExtensions.Add(san.Build());
		using var ephemeral = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
		return X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pfx), null);
	}
}
