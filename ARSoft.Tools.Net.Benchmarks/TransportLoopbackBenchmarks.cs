using System.Buffers;
using System.Buffers.Binary;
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

	private const int BurstSize = 64;
	private readonly Task<DnsMessage?>[] _udpBurstTasks = new Task<DnsMessage?>[BurstSize];
	private readonly Task<DnsMessage?>[] _udpPreEncodedBurstTasks = new Task<DnsMessage?>[BurstSize];
	private readonly Task<DnsMessage?>[] _tcpBurstTasks = new Task<DnsMessage?>[BurstSize];
	private readonly Task<DnsMessage?>[] _doqBurstTasks = new Task<DnsMessage?>[BurstSize];

	private DomainName _queryName = null!;
	private DnsServer _udpServer = null!;
	private DnsClient _udpClient = null!;
	private DnsServer _udpPreEncodedServer = null!;
	private DnsClient _udpPreEncodedClient = null!;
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

		int udpPrePort = GetFreeUdpPort();
		_udpPreEncodedServer = new DnsServer(new UdpServerTransport(new IPEndPoint(IPAddress.Loopback, udpPrePort)));
		_udpPreEncodedServer.QueryReceived += OnQueryReceivedPreEncoded;
		_udpPreEncodedServer.Start();
		_udpPreEncodedClient = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { new UdpClientTransport(udpPrePort) }, disposeTransport: true, queryTimeout: 5000);
		_udpPreEncodedClient.ResolveAsync(_queryName, RecordType.A).GetAwaiter().GetResult();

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

		((IDisposable) _udpPreEncodedClient).Dispose();
		_udpPreEncodedServer.Stop();
		((IDisposable) _udpPreEncodedServer).Dispose();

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

	private static Task OnQueryReceivedPreEncoded(object sender, QueryReceivedEventArgs e)
	{
		if (e.Query is DnsMessage q && !q.RawPacketBytes.IsEmpty)
		{
			var raw = q.RawPacketBytes.Span;
			int pos = 12;
			while ((uint) pos < (uint) raw.Length && raw[pos] != 0)
			{
				pos += 1 + raw[pos];
			}

			int qEnd = pos + 5; // 0x00 + QTYPE(2) + QCLASS(2)
			if (qEnd <= raw.Length)
			{
				int totalLen = qEnd + 16;
				byte[] buf = ArrayPool<byte>.Shared.Rent(totalLen + 2);
				Span<byte> msg = buf.AsSpan(2, totalLen);
				raw.Slice(0, qEnd).CopyTo(msg);
				msg[2] = (byte) (0x80 | (raw[2] & 0x01));
				msg[3] = 0; // NoError
				BinaryPrimitives.WriteUInt16BigEndian(msg.Slice(4, 2), 1);
				BinaryPrimitives.WriteUInt16BigEndian(msg.Slice(6, 2), 1);
				BinaryPrimitives.WriteUInt16BigEndian(msg.Slice(8, 2), 0);
				BinaryPrimitives.WriteUInt16BigEndian(msg.Slice(10, 2), 0);

				Span<byte> ans = msg.Slice(qEnd, 16);
				ans[0] = 0xC0;
				ans[1] = 0x0C;
				ans[2] = 0;
				ans[3] = 1; // A
				ans[4] = 0;
				ans[5] = 1; // IN
				BinaryPrimitives.WriteInt32BigEndian(ans.Slice(6, 4), 60);
				ans[10] = 0;
				ans[11] = 4;
				_responseIp.TryWriteBytes(ans.Slice(12, 4), out _);

				e.SetPreEncodedResponse(buf, totalLen, isPooledBuffer: true);
				return Task.CompletedTask;
			}
		}

		return OnQueryReceived(sender, e);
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

	[Benchmark(Baseline = true, Description = "Default 3.6.1")]
	[BenchmarkCategory("Udp_Loopback_Burst64")]
	public Task<int> UdpLoopbackBurst64_Default()
		=> BaselineBridge.UdpLoopbackBurst64();

	[Benchmark(Description = "Optimized fork2")]
	[BenchmarkCategory("Udp_Loopback_Burst64")]
	public async Task<int> UdpLoopbackBurst64_Optimized()
	{
		for (int i = 0; i < BurstSize; i++)
			_udpBurstTasks[i] = _udpClient.ResolveAsync(_queryName, RecordType.A);

		var results = await Task.WhenAll(_udpBurstTasks).ConfigureAwait(false);
		int total = 0;
		for (int i = 0; i < results.Length; i++)
			total += results[i]?.AnswerRecords.Count ?? 0;
		return total;
	}

	[Benchmark(Description = "Optimized fork2 (PreEncoded)")]
	[BenchmarkCategory("Udp_Loopback_Burst64")]
	public async Task<int> UdpLoopbackBurst64_PreEncoded()
	{
		for (int i = 0; i < BurstSize; i++)
			_udpPreEncodedBurstTasks[i] = _udpPreEncodedClient.ResolveAsync(_queryName, RecordType.A);

		var results = await Task.WhenAll(_udpPreEncodedBurstTasks).ConfigureAwait(false);
		int total = 0;
		for (int i = 0; i < results.Length; i++)
			total += results[i]?.AnswerRecords.Count ?? 0;
		return total;
	}

	[Benchmark(Baseline = true, Description = "Default 3.6.1")]
	[BenchmarkCategory("Tcp_Loopback_Burst64")]
	public Task<int> TcpLoopbackBurst64_Default()
		=> BaselineBridge.TcpLoopbackBurst64();

	[Benchmark(Description = "Optimized fork2")]
	[BenchmarkCategory("Tcp_Loopback_Burst64")]
	public async Task<int> TcpLoopbackBurst64_Optimized()
	{
		for (int i = 0; i < BurstSize; i++)
			_tcpBurstTasks[i] = _tcpClient.ResolveAsync(_queryName, RecordType.A);

		var results = await Task.WhenAll(_tcpBurstTasks).ConfigureAwait(false);
		int total = 0;
		for (int i = 0; i < results.Length; i++)
			total += results[i]?.AnswerRecords.Count ?? 0;
		return total;
	}

	[Benchmark(Description = "Optimized fork2 (DoQ)")]
	[BenchmarkCategory("DoQ_Loopback_Burst64")]
	public async Task<int> DoQLoopbackBurst64_Optimized()
	{
		if (_doqClient == null)
			return 0;

		for (int i = 0; i < BurstSize; i++)
			_doqBurstTasks[i] = _doqClient.ResolveAsync(_queryName, RecordType.A);

		var results = await Task.WhenAll(_doqBurstTasks).ConfigureAwait(false);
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
