using System.Diagnostics;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using ARSoft.Tools.Net.Dns;
using Xunit;
using MxRecord = ARSoft.Tools.Net.Dns.MxRecord;
using TxtRecord = ARSoft.Tools.Net.Dns.TxtRecord;

namespace ARSoft.Tools.Net.Tests;

[Collection("DoQ")]
public class KdigInteroperabilityTests
{
	public sealed class KdigFactAttribute : FactAttribute
	{
		private static readonly Lazy<KdigEndpoint?> _detected = new(DetectKdig);

		public KdigFactAttribute()
		{
			if (Environment.GetEnvironmentVariable("REQUIRE_KDIG_TESTS") == "1")
				return;

			if (_detected.Value == null)
				Skip = "Knot DNS 'kdig' is not available on this host (native PATH or WSL).";
		}

		internal static KdigEndpoint EnsureKdigAvailable()
		{
			return _detected.Value
			       ?? throw new InvalidOperationException("Knot DNS 'kdig' was required (REQUIRE_KDIG_TESTS=1) but was not found on PATH.");
		}
	}

	internal sealed record KdigEndpoint(string Executable, bool ViaWsl, string VersionBanner);

	internal sealed record KdigResult(int ExitCode, string StdOut, string StdErr);

	private static KdigEndpoint? DetectKdig()
	{
		if (TryProbeCommand("kdig", "-V", viaWsl: false, out var nativeBanner))
			return new KdigEndpoint("kdig", ViaWsl: false, nativeBanner);

		if (OperatingSystem.IsWindows() && TryProbeCommand("wsl", "kdig -V", viaWsl: true, out var wslBanner))
			return new KdigEndpoint("wsl", ViaWsl: true, wslBanner);

		return null;
	}

	private static bool TryProbeCommand(string exe, string args, bool viaWsl, out string versionBanner)
	{
		versionBanner = string.Empty;
		try
		{
			var psi = new ProcessStartInfo(exe, args)
			{
				RedirectStandardOutput = true,
				RedirectStandardError = true,
				UseShellExecute = false,
				CreateNoWindow = true
			};
			using var proc = Process.Start(psi);
			if (proc == null)
				return false;

			var stdout = proc.StandardOutput.ReadToEnd();
			var stderr = proc.StandardError.ReadToEnd();
			if (!proc.WaitForExit(3000) || proc.ExitCode != 0)
				return false;

			var combined = (stdout + "\n" + stderr).Trim();
			if (!combined.Contains("kdig", StringComparison.OrdinalIgnoreCase))
				return false;

			if (viaWsl && !CanWslReachWindowsLoopback())
				return false;

			versionBanner = combined;
			return true;
		}
		catch
		{
			return false;
		}
	}

	private static bool CanWslReachWindowsLoopback()
	{
		// Verify WSL shares/forwards loopback with Windows host (mirrored networking or localhostForwarding)
		try
		{
			using var listener = new TcpListener(IPAddress.Loopback, 0);
			listener.Start();
			int port = ((IPEndPoint) listener.LocalEndpoint).Port;

			var acceptTask = listener.AcceptTcpClientAsync();
			var psi = new ProcessStartInfo("wsl", $"timeout 2 bash -c \"exec 3<>/dev/tcp/127.0.0.1/{port}\"")
			{
				RedirectStandardOutput = true,
				RedirectStandardError = true,
				UseShellExecute = false,
				CreateNoWindow = true
			};
			using var proc = Process.Start(psi);
			if (proc == null || !proc.WaitForExit(4000))
				return false;

			if (proc.ExitCode == 0 && acceptTask.Wait(1000))
			{
				acceptTask.Result.Dispose();
				return true;
			}

			return false;
		}
		catch
		{
			return false;
		}
	}

	private static async Task<KdigResult> RunKdigAsync(KdigEndpoint endpoint, params string[] kdigArgs)
	{
		var psi = new ProcessStartInfo
		{
			FileName = endpoint.Executable,
			RedirectStandardOutput = true,
			RedirectStandardError = true,
			UseShellExecute = false,
			CreateNoWindow = true
		};

		if (endpoint.ViaWsl)
		{
			psi.ArgumentList.Add("kdig");
		}

		foreach (var arg in kdigArgs)
		{
			psi.ArgumentList.Add(arg);
		}

		using var proc = Process.Start(psi)
		                 ?? throw new InvalidOperationException("Failed to start kdig process.");

		var stdoutTask = proc.StandardOutput.ReadToEndAsync();
		var stderrTask = proc.StandardError.ReadToEndAsync();

		using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
		await proc.WaitForExitAsync(cts.Token);

		return new KdigResult(proc.ExitCode, await stdoutTask, await stderrTask);
	}

	private static string ToKdigPath(KdigEndpoint endpoint, string localPath)
	{
		if (!endpoint.ViaWsl)
			return localPath;

		string full = Path.GetFullPath(localPath);
		if (full.Length >= 2 && full[1] == ':')
		{
			char drive = char.ToLowerInvariant(full[0]);
			string rest = full[2..].Replace('\\', '/');
			return $"/mnt/{drive}{rest}";
		}

		return full.Replace('\\', '/');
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

	private static int GetFreeDualPort()
	{
		for (int attempt = 0; attempt < 20; attempt++)
		{
			int port = GetFreeUdpPort();
			try
			{
				using var l = new TcpListener(IPAddress.Loopback, port);
				l.Start();
				return port;
			}
			catch
			{
				// Retry if TCP port already in use
			}
		}

		throw new InvalidOperationException("Could not find a free port for both UDP and TCP.");
	}

	private static (X509Certificate2 CaCert, X509Certificate2 LeafCert) CreateCaAndLeafCertificates(string hostname = "localhost")
	{
		using var caRsa = RSA.Create(2048);
		var caReq = new CertificateRequest($"CN={hostname}-Test-CA", caRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
		caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
		caReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));

		var nb = DateTimeOffset.UtcNow.AddMinutes(-5);
		var na = DateTimeOffset.UtcNow.AddDays(1);
		using var caRaw = caReq.CreateSelfSigned(nb, na);

		using var leafRsa = RSA.Create(2048);
		var leafReq = new CertificateRequest($"CN={hostname}", leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
		leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: false, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
		leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, critical: true));
		leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, critical: false));

		var san = new SubjectAlternativeNameBuilder();
		san.AddDnsName(hostname);
		san.AddIpAddress(IPAddress.Loopback);
		san.AddIpAddress(IPAddress.IPv6Loopback);
		leafReq.CertificateExtensions.Add(san.Build());

		Span<byte> serial = stackalloc byte[8];
		RandomNumberGenerator.Fill(serial);
		serial[0] &= 0x7F;

		using var signedLeaf = leafReq.Create(caRaw, nb, na, serial);
		using var leafWithKey = signedLeaf.CopyWithPrivateKey(leafRsa);

		var caPublic = X509CertificateLoader.LoadCertificate(caRaw.RawData);
		var leafExportable = X509CertificateLoader.LoadPkcs12(leafWithKey.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable);
		return (caPublic, leafExportable);
	}

	private static Task HandleSampleDnsQueryAsync(object _, QueryReceivedEventArgs e)
	{
		if (e.Query is not DnsMessage q || q.Questions.Count == 0)
			return Task.CompletedTask;

		var question = q.Questions[0];
		var resp = q.CreateResponseInstance();
		resp.IsAuthoritiveAnswer = true;
		resp.IsRecursionAllowed = true;

		if (question.Name.Equals(DomainName.Parse("missing.kdig.test")))
		{
			resp.ReturnCode = ReturnCode.NxDomain;
			resp.AuthorityRecords.Add(new SoaRecord(
				DomainName.Parse("kdig.test"), 60,
				DomainName.Parse("ns1.kdig.test"),
				DomainName.Parse("hostmaster.kdig.test"),
				1, 3600, 600, 86400, 60));
			e.Response = resp;
			return Task.CompletedTask;
		}

		resp.ReturnCode = ReturnCode.NoError;
		switch (question.RecordType)
		{
			case RecordType.A:
				resp.AnswerRecords.Add(new ARecord(question.Name, 120, IPAddress.Parse("192.0.2.77")));
				break;
			case RecordType.Aaaa:
				resp.AnswerRecords.Add(new AaaaRecord(question.Name, 120, IPAddress.Parse("2001:db8::77")));
				break;
			case RecordType.Txt:
				resp.AnswerRecords.Add(new TxtRecord(question.Name, 120, "hello-from-arsoft-kdig"));
				break;
			case RecordType.Mx:
				resp.AnswerRecords.Add(new MxRecord(question.Name, 120, 10, DomainName.Parse("mail.kdig.test")));
				break;
		}

		e.Response = resp;
		return Task.CompletedTask;
	}

	[KdigFact]
	public async Task Kdig_Udp_QueriesMultipleRecordTypesAndNxDomain()
	{
		var kdig = KdigFactAttribute.EnsureKdigAvailable();
		int port = GetFreeUdpPort();

		using var server = new DnsServer(new UdpServerTransport(new IPEndPoint(IPAddress.Loopback, port)));
		server.QueryReceived += HandleSampleDnsQueryAsync;
		server.Start();

		try
		{
			var aRes = await RunKdigAsync(kdig, "@127.0.0.1", "-p", port.ToString(), "+notcp", "+timeout=3", "+short", "www.kdig.test", "A");
			Assert.True(aRes.ExitCode == 0, $"kdig UDP A failed ({aRes.ExitCode}): {aRes.StdErr}");
			Assert.Contains("192.0.2.77", aRes.StdOut, StringComparison.Ordinal);

			var aaaaRes = await RunKdigAsync(kdig, "@127.0.0.1", "-p", port.ToString(), "+notcp", "+timeout=3", "+short", "www.kdig.test", "AAAA");
			Assert.True(aaaaRes.ExitCode == 0, $"kdig UDP AAAA failed ({aaaaRes.ExitCode}): {aaaaRes.StdErr}");
			Assert.Contains("2001:db8::77", aaaaRes.StdOut, StringComparison.Ordinal);

			var txtRes = await RunKdigAsync(kdig, "@127.0.0.1", "-p", port.ToString(), "+notcp", "+timeout=3", "+short", "www.kdig.test", "TXT");
			Assert.True(txtRes.ExitCode == 0, $"kdig UDP TXT failed ({txtRes.ExitCode}): {txtRes.StdErr}");
			Assert.Contains("hello-from-arsoft-kdig", txtRes.StdOut, StringComparison.Ordinal);

			var nxRes = await RunKdigAsync(kdig, "@127.0.0.1", "-p", port.ToString(), "+notcp", "+timeout=3", "missing.kdig.test", "A");
			Assert.True(nxRes.ExitCode == 0, $"kdig UDP NXDOMAIN failed ({nxRes.ExitCode}): {nxRes.StdErr}");
			Assert.Contains("NXDOMAIN", nxRes.StdOut, StringComparison.Ordinal);
		}
		finally
		{
			server.Stop();
		}
	}

	[KdigFact]
	public async Task Kdig_Tcp_KeepOpenPipelinedQueriesAndTruncatedUdpFallbackWork()
	{
		var kdig = KdigFactAttribute.EnsureKdigAvailable();
		int port = GetFreeDualPort();

		int udpCount = 0;
		int tcpCount = 0;

		var endpoint = new IPEndPoint(IPAddress.Loopback, port);
		using var server = new DnsServer(new UdpServerTransport(endpoint), new TcpServerTransport(endpoint));
		server.QueryReceived += (_, e) =>
		{
			var q = (DnsMessage) e.Query;
			var r = q.CreateResponseInstance();
			r.ReturnCode = ReturnCode.NoError;
			r.IsAuthoritiveAnswer = true;

			if (e.TransportProtocol == TransportProtocol.Udp)
				Interlocked.Increment(ref udpCount);
			else if (e.TransportProtocol == TransportProtocol.Tcp)
				Interlocked.Increment(ref tcpCount);

			if (q.Questions[0].Name.Equals(DomainName.Parse("big-trunc.kdig.test")))
			{
				// Large answer (> 512B) forces UDP TC=1 when +noedns is used so kdig falls back to TCP
				for (int i = 0; i < 40; i++)
					r.AnswerRecords.Add(new ARecord(q.Questions[0].Name, 60, IPAddress.Parse($"192.0.2.{10 + i}")));
			}
			else if (q.Questions[0].RecordType == RecordType.Mx)
			{
				r.AnswerRecords.Add(new MxRecord(q.Questions[0].Name, 60, 10, DomainName.Parse("mail.kdig.test")));
			}
			else
			{
				r.AnswerRecords.Add(new ARecord(q.Questions[0].Name, 60, IPAddress.Parse("198.51.100.42")));
			}

			e.Response = r;
			return Task.CompletedTask;
		};
		server.Start();

		try
		{
			// 1) Explicit TCP with +keepopen issuing two queries back-to-back on the same socket
			var tcpRes = await RunKdigAsync(
				kdig,
				$"@127.0.0.1", "-p", port.ToString(), "+tcp", "+keepopen", "+timeout=3",
				"first.kdig.test", "A",
				"second.kdig.test", "MX");

			Assert.True(tcpRes.ExitCode == 0, $"kdig TCP failed ({tcpRes.ExitCode}): {tcpRes.StdErr}");
			Assert.Contains("198.51.100.42", tcpRes.StdOut, StringComparison.Ordinal);
			Assert.Contains("mail.kdig.test", tcpRes.StdOut, StringComparison.Ordinal);
			Assert.True(Volatile.Read(ref tcpCount) >= 2);

			int prevTcp = Volatile.Read(ref tcpCount);

			// 2) Default UDP query with +noedns exceeds 512B -> server truncates with TC=1 -> kdig retries automatically over TCP
			var truncRes = await RunKdigAsync(
				kdig,
				"@127.0.0.1", "-p", port.ToString(), "+noedns", "+timeout=3",
				"big-trunc.kdig.test", "A");

			Assert.True(truncRes.ExitCode == 0, $"kdig truncated fallback failed ({truncRes.ExitCode}): {truncRes.StdErr}\n{truncRes.StdOut}");
			Assert.Contains("192.0.2.49", truncRes.StdOut, StringComparison.Ordinal);
			Assert.True(Volatile.Read(ref udpCount) >= 1);
			Assert.True(Volatile.Read(ref tcpCount) > prevTcp);
		}
		finally
		{
			server.Stop();
		}
	}

	[KdigFact]
	public async Task Kdig_Tls_DoT_StrictCaVerification_ReturnsAnswer()
	{
		var kdig = KdigFactAttribute.EnsureKdigAvailable();
		var (caCert, leafCert) = CreateCaAndLeafCertificates("localhost");
		using var caDispose = caCert;
		using var leafDispose = leafCert;

		string caPemPath = Path.Combine(Path.GetTempPath(), $"arsoft-kdig-ca-{Guid.NewGuid():N}.pem");
		await File.WriteAllTextAsync(caPemPath, caCert.ExportCertificatePem(), Encoding.ASCII);

		int port = GetFreeTcpPort();
		var sslOpts = new SslServerAuthenticationOptions
		{
			ServerCertificate = leafCert,
			EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
		};

		try
		{
			using var server = new DnsServer(new TlsServerTransport(new IPEndPoint(IPAddress.Loopback, port), sslOpts));
			server.QueryReceived += HandleSampleDnsQueryAsync;
			server.Start();

			try
			{
				var dotRes = await RunKdigAsync(
					kdig,
					"@127.0.0.1", "-p", port.ToString(),
					"+tls",
					$"+tls-ca={ToKdigPath(kdig, caPemPath)}",
					"+tls-hostname=localhost",
					"+timeout=5",
					"dot.kdig.test", "A");

				Assert.True(dotRes.ExitCode == 0, $"kdig DoT failed ({dotRes.ExitCode}): {dotRes.StdErr}\n{dotRes.StdOut}");
				Assert.Contains("192.0.2.77", dotRes.StdOut, StringComparison.Ordinal);
				Assert.Contains("TLS", dotRes.StdOut, StringComparison.OrdinalIgnoreCase);
			}
			finally
			{
				server.Stop();
			}
		}
		finally
		{
			try { File.Delete(caPemPath); } catch { }
		}
	}

	[KdigFact]
	[SupportedOSPlatform("linux")]
	[SupportedOSPlatform("macos")]
	[SupportedOSPlatform("windows")]
	public async Task Kdig_Quic_DoQ_RealClientTalksToQuicServerTransport_WithTls12CallerConfig_AndStrictCa()
	{
		if (!QuicListener.IsSupported)
			return;

		var kdig = KdigFactAttribute.EnsureKdigAvailable();
		var (caCert, leafCert) = CreateCaAndLeafCertificates("localhost");
		using var caDispose = caCert;
		using var leafDispose = leafCert;

		string caPemPath = Path.Combine(Path.GetTempPath(), $"arsoft-kdig-doq-ca-{Guid.NewGuid():N}.pem");
		await File.WriteAllTextAsync(caPemPath, caCert.ExportCertificatePem(), Encoding.ASCII);

		// Intentionally pass SslProtocols.Tls12 (typical DoT setting) to verify QuicServerTransport normalizes to TLS 1.3
		var serverSsl = new SslServerAuthenticationOptions
		{
			ServerCertificate = leafCert,
			EnabledSslProtocols = SslProtocols.Tls12
		};

		var exceptions = new List<Exception>();
		int quicQueries = 0;

		try
		{
			using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), serverSsl);
			using var server = new DnsServer(serverTransport);
			server.ExceptionThrown += (_, e) =>
			{
				lock (exceptions) exceptions.Add(e.Exception);
				return Task.CompletedTask;
			};
			server.QueryReceived += (sender, e) =>
			{
				if (e.TransportProtocol == TransportProtocol.Quic)
					Interlocked.Increment(ref quicQueries);

				return HandleSampleDnsQueryAsync(sender, e);
			};
			server.Start();

			try
			{
				int port = serverTransport.LocalEndPoint!.Port;
				string kdigCaPath = ToKdigPath(kdig, caPemPath);

				// 1) Opportunistic +quic with multiple queries in one connection
				var oppRes = await RunKdigAsync(
					kdig,
					"@127.0.0.1", "-p", port.ToString(),
					"+quic", "+timeout=5", "+padding",
					"doq.kdig.test", "A",
					"doq.kdig.test", "TXT",
					"missing.kdig.test", "A");

				Assert.True(oppRes.ExitCode == 0, $"kdig DoQ opportunistic failed ({oppRes.ExitCode}): {oppRes.StdErr}\n{oppRes.StdOut}");
				Assert.Contains("192.0.2.77", oppRes.StdOut, StringComparison.Ordinal);
				Assert.Contains("hello-from-arsoft-kdig", oppRes.StdOut, StringComparison.Ordinal);
				Assert.Contains("NXDOMAIN", oppRes.StdOut, StringComparison.Ordinal);

				// 2) Strict certificate verification (+tls-ca +tls-hostname=localhost)
				var verifiedRes = await RunKdigAsync(
					kdig,
					"@127.0.0.1", "-p", port.ToString(),
					"+quic",
					$"+tls-ca={kdigCaPath}",
					"+tls-hostname=localhost",
					"+timeout=5",
					"strict.kdig.test", "AAAA");

				Assert.True(verifiedRes.ExitCode == 0, $"kdig DoQ strict CA failed ({verifiedRes.ExitCode}): {verifiedRes.StdErr}\n{verifiedRes.StdOut}");
				Assert.Contains("2001:db8::77", verifiedRes.StdOut, StringComparison.Ordinal);

				// 3) Three concurrent kdig +quic clients against the same QuicServerTransport
				var burstTasks = Enumerable.Range(0, 3).Select(i => RunKdigAsync(
					kdig,
					"@127.0.0.1", "-p", port.ToString(),
					"+quic",
					$"+tls-ca={kdigCaPath}",
					"+tls-hostname=localhost",
					"+timeout=5", "+short",
					$"burst-{i}.kdig.test", "A")).ToArray();
				var burstResults = await Task.WhenAll(burstTasks);
				foreach (var b in burstResults)
				{
					Assert.True(b.ExitCode == 0, $"kdig DoQ burst failed ({b.ExitCode}): {b.StdErr}");
					Assert.Contains("192.0.2.77", b.StdOut, StringComparison.Ordinal);
				}

				Assert.Equal(7, Volatile.Read(ref quicQueries));
				lock (exceptions)
				{
					Assert.Empty(exceptions);
				}
			}
			finally
			{
				server.Stop();
			}
		}
		finally
		{
			try { File.Delete(caPemPath); } catch { }
		}
	}

	[KdigFact]
	public async Task Kdig_Https_DoH_PostAndGet_StrictCaVerification_ReturnAnswers()
	{
		var kdig = KdigFactAttribute.EnsureKdigAvailable();
		var (caCert, leafCert) = CreateCaAndLeafCertificates("localhost");
		using var caDispose = caCert;
		using var leafDispose = leafCert;

		string caPemPath = Path.Combine(Path.GetTempPath(), $"arsoft-kdig-doh-ca-{Guid.NewGuid():N}.pem");
		await File.WriteAllTextAsync(caPemPath, caCert.ExportCertificatePem(), Encoding.ASCII);

		int port = GetFreeTcpPort();
		int httpsQueries = 0;

		try
		{
			using var server = new DnsServer(new HttpsServerTransport(leafCert, port));
			server.QueryReceived += (sender, e) =>
			{
				if (e.TransportProtocol == TransportProtocol.Https)
					Interlocked.Increment(ref httpsQueries);

				return HandleSampleDnsQueryAsync(sender, e);
			};
			server.Start();

			// HttpsServerTransport.Bind() starts Kestrel asynchronously
			for (int i = 0; i < 40; i++)
			{
				try
				{
					using var probe = new TcpClient();
					await probe.ConnectAsync(IPAddress.Loopback, port);
					break;
				}
				catch
				{
					await Task.Delay(50);
				}
			}

			try
			{
				string kdigCaPath = ToKdigPath(kdig, caPemPath);

				var postRes = await RunKdigAsync(
					kdig,
					"@127.0.0.1", "-p", port.ToString(),
					"+https=/dns-query",
					$"+tls-ca={kdigCaPath}",
					"+tls-hostname=localhost",
					"+timeout=5",
					"doh-post.kdig.test", "A");

				Assert.True(postRes.ExitCode == 0, $"kdig DoH POST failed ({postRes.ExitCode}): {postRes.StdErr}\n{postRes.StdOut}");
				Assert.Contains("192.0.2.77", postRes.StdOut, StringComparison.Ordinal);

				var getRes = await RunKdigAsync(
					kdig,
					"@127.0.0.1", "-p", port.ToString(),
					"+https=/dns-query", "+https-get",
					$"+tls-ca={kdigCaPath}",
					"+tls-hostname=localhost",
					"+timeout=5",
					"doh-get.kdig.test", "TXT");

				Assert.True(getRes.ExitCode == 0, $"kdig DoH GET failed ({getRes.ExitCode}): {getRes.StdErr}\n{getRes.StdOut}");
				Assert.Contains("hello-from-arsoft-kdig", getRes.StdOut, StringComparison.Ordinal);
				Assert.Equal(2, Volatile.Read(ref httpsQueries));
			}
			finally
			{
				server.Stop();
			}
		}
		finally
		{
			try { File.Delete(caPemPath); } catch { }
		}
	}
}
