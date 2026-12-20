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
public class KnotdInteroperabilityTests
{
	public sealed class KnotdFactAttribute : FactAttribute
	{
		private static readonly Lazy<KnotdEndpoint?> _detected = new(DetectKnotd);

		public KnotdFactAttribute()
		{
			if (Environment.GetEnvironmentVariable("REQUIRE_KNOTD_TESTS") == "1")
				return;

			if (_detected.Value == null)
				Skip = "Knot DNS 'knotd' server is not available on this host (native PATH or WSL).";
		}

		internal static KnotdEndpoint EnsureKnotdAvailable()
		{
			return _detected.Value
			       ?? throw new InvalidOperationException("Knot DNS 'knotd' was required (REQUIRE_KNOTD_TESTS=1) but was not found on PATH.");
		}
	}

	internal sealed record KnotdEndpoint(string Executable, bool ViaWsl, string VersionBanner, bool SupportsTlsListener);

	private static KnotdEndpoint? DetectKnotd()
	{
		if (TryProbeCommand("knotd", "-V", viaWsl: false, out var nativeBanner, out bool nativeSupportsTls))
			return new KnotdEndpoint("knotd", ViaWsl: false, nativeBanner, nativeSupportsTls);

		if (OperatingSystem.IsWindows() && TryProbeCommand("wsl", "knotd -V", viaWsl: true, out var wslBanner, out bool wslSupportsTls))
			return new KnotdEndpoint("wsl", ViaWsl: true, wslBanner, wslSupportsTls);

		return null;
	}

	private static bool TryProbeCommand(string exe, string args, bool viaWsl, out string versionBanner, out bool supportsTlsListener)
	{
		versionBanner = string.Empty;
		supportsTlsListener = false;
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
			if (!combined.Contains("knotd", StringComparison.OrdinalIgnoreCase))
				return false;

			supportsTlsListener = ParseKnotVersion(combined) >= new Version(3, 4);
			versionBanner = combined;
			return true;
		}
		catch
		{
			return false;
		}
	}

	private static Version ParseKnotVersion(string banner)
	{
		foreach (var token in banner.Split(new[] { ' ', '\t', '\r', '\n', ',' }, StringSplitOptions.RemoveEmptyEntries))
		{
			if (Version.TryParse(token, out var ver))
				return ver;
		}

		return new Version(0, 0);
	}

	private static string ToKnotPath(KnotdEndpoint endpoint, string localPath)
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
		for (int attempt = 0; attempt < 25; attempt++)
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
				// Retry if TCP port in use
			}
		}

		throw new InvalidOperationException("Could not find a free port for both UDP and TCP.");
	}

	private static (X509Certificate2 CaCert, string LeafCertPem, string LeafKeyPem) CreateCaAndLeafPem(string hostname = "localhost")
	{
		using var caRsa = RSA.Create(2048);
		var caReq = new CertificateRequest($"CN={hostname}-Knotd-CA", caRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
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
		var caPublic = X509CertificateLoader.LoadCertificate(caRaw.RawData);
		return (caPublic, signedLeaf.ExportCertificatePem(), leafRsa.ExportPkcs8PrivateKeyPem());
	}

	private sealed class KnotdInstance : IAsyncDisposable
	{
		private readonly string _workDir;
		private readonly string? _unixRuntimeRoot;
		private readonly KnotdEndpoint _endpoint;
		private readonly Process _process;
		private readonly StringBuilder _stderr = new();

		public int UdpTcpPort { get; }
		public int? DotPort { get; }
		public int DoqPort { get; }
		public X509Certificate2 CaCert { get; }

		private KnotdInstance(
			string workDir,
			string? unixRuntimeRoot,
			KnotdEndpoint endpoint,
			Process process,
			StringBuilder stderr,
			int udpTcpPort,
			int? dotPort,
			int doqPort,
			X509Certificate2 caCert)
		{
			_workDir = workDir;
			_unixRuntimeRoot = unixRuntimeRoot;
			_endpoint = endpoint;
			_process = process;
			_stderr = stderr;
			UdpTcpPort = udpTcpPort;
			DotPort = dotPort;
			DoqPort = doqPort;
			CaCert = caCert;
		}

		public static async Task<KnotdInstance> StartAsync(KnotdEndpoint endpoint)
		{
			int udpTcpPort = GetFreeDualPort();
			int? dotPort = endpoint.SupportsTlsListener ? GetFreeTcpPort() : null;
			int doqPort = GetFreeUdpPort();

			string id = Guid.NewGuid().ToString("N");
			string workDir = Path.Combine(Path.GetTempPath(), $"arsoft-knotd-{id}");
			Directory.CreateDirectory(workDir);

			var (caCert, leafCertPem, leafKeyPem) = CreateCaAndLeafPem("localhost");

			string certPath = Path.Combine(workDir, "cert.pem");
			string keyPath = Path.Combine(workDir, "key.pem");
			string zonePath = Path.Combine(workDir, "knot.test.zone");
			string confPath = Path.Combine(workDir, "knot.conf");

			await File.WriteAllTextAsync(certPath, leafCertPem, Encoding.ASCII);
			await File.WriteAllTextAsync(keyPath, leafKeyPem, Encoding.ASCII);
			await File.WriteAllTextAsync(zonePath, BuildSampleZone(), Encoding.ASCII);

			string? unixRuntimeRoot = endpoint.ViaWsl ? $"/tmp/arsoft-knotd-{id}" : null;
			string runDir = unixRuntimeRoot != null ? $"{unixRuntimeRoot}/run" : Path.Combine(workDir, "run");
			string storageDir = unixRuntimeRoot != null ? $"{unixRuntimeRoot}/storage" : Path.Combine(workDir, "storage");

			if (unixRuntimeRoot != null)
			{
				using var mk = Process.Start(new ProcessStartInfo("wsl", $"mkdir -p {runDir} {storageDir}")
				{
					UseShellExecute = false,
					CreateNoWindow = true
				});
				mk?.WaitForExit(3000);
			}
			else
			{
				Directory.CreateDirectory(runDir);
				Directory.CreateDirectory(storageDir);
			}

			string tlsDirective = dotPort.HasValue ? $"\n  listen-tls: 127.0.0.1@{dotPort.Value}" : string.Empty;
			string confText = $$"""
server:
  rundir: "{{runDir}}"
  listen: 127.0.0.1@{{udpTcpPort}}{{tlsDirective}}
  listen-quic: 127.0.0.1@{{doqPort}}
  cert-file: "{{ToKnotPath(endpoint, certPath)}}"
  key-file: "{{ToKnotPath(endpoint, keyPath)}}"

database:
  storage: "{{storageDir}}"

log:
  - target: stderr
    any: info

template:
  - id: default
    storage: "{{ToKnotPath(endpoint, workDir)}}"

zone:
  - domain: knot.test
    file: "knot.test.zone"
""";
			await File.WriteAllTextAsync(confPath, confText.Replace("\r\n", "\n"), Encoding.ASCII);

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
				psi.ArgumentList.Add("knotd");
			}
			psi.ArgumentList.Add("-c");
			psi.ArgumentList.Add(ToKnotPath(endpoint, confPath));

			var stderr = new StringBuilder();
			var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
			proc.ErrorDataReceived += (_, e) =>
			{
				if (e.Data != null)
				{
					lock (stderr) stderr.AppendLine(e.Data);
				}
			};
			proc.OutputDataReceived += (_, _) => { };

			if (!proc.Start())
				throw new InvalidOperationException("Failed to start knotd.");

			proc.BeginErrorReadLine();
			proc.BeginOutputReadLine();

			var instance = new KnotdInstance(workDir, unixRuntimeRoot, endpoint, proc, stderr, udpTcpPort, dotPort, doqPort, caCert);
			await instance.WaitUntilReadyAsync();
			return instance;
		}

		private async Task WaitUntilReadyAsync()
		{
			var sw = Stopwatch.StartNew();
			while (sw.ElapsedMilliseconds < 8000)
			{
				if (_process.HasExited)
				{
					string logs;
					lock (_stderr) logs = _stderr.ToString();
					throw new InvalidOperationException($"knotd exited prematurely with code {_process.ExitCode}:\n{logs}");
				}

				if (await CanConnectTcpAsync(UdpTcpPort) && (!DotPort.HasValue || await CanConnectTcpAsync(DotPort.Value)))
					return;

				await Task.Delay(50);
			}

			string timeoutLogs;
			lock (_stderr) timeoutLogs = _stderr.ToString();
			throw new TimeoutException($"Timed out waiting for knotd listeners on {UdpTcpPort}/{DotPort}. Logs:\n{timeoutLogs}");
		}

		private static async Task<bool> CanConnectTcpAsync(int port)
		{
			try
			{
				using var tcp = new TcpClient();
				await tcp.ConnectAsync(IPAddress.Loopback, port);
				return true;
			}
			catch
			{
				return false;
			}
		}

		private static string BuildSampleZone()
		{
			var sb = new StringBuilder();
			sb.AppendLine("$ORIGIN knot.test.");
			sb.AppendLine("$TTL 120");
			sb.AppendLine("@ IN SOA ns1.knot.test. hostmaster.knot.test. 1 3600 600 86400 60");
			sb.AppendLine("@ IN NS ns1.knot.test.");
			sb.AppendLine("ns1 IN A 127.0.0.1");
			sb.AppendLine("www IN A 192.0.2.88");
			sb.AppendLine("www IN AAAA 2001:db8::88");
			sb.AppendLine("www IN TXT \"hello-from-real-knotd\"");
			sb.AppendLine("www IN MX 10 mail.knot.test.");
			sb.AppendLine("mail IN A 192.0.2.89");
			for (int i = 0; i < 40; i++)
			{
				sb.AppendLine($"big IN A 198.51.100.{10 + i}");
			}
			return sb.ToString();
		}

		public ValueTask DisposeAsync()
		{
			try
			{
				if (!_process.HasExited)
					_process.Kill(entireProcessTree: true);
				_process.WaitForExit(2000);
			}
			catch
			{
				// ignored
			}
			finally
			{
				_process.Dispose();
				CaCert.Dispose();
				try { Directory.Delete(_workDir, recursive: true); } catch { }
				if (_unixRuntimeRoot != null && _endpoint.ViaWsl)
				{
					try
					{
						using var rm = Process.Start(new ProcessStartInfo("wsl", $"rm -rf {_unixRuntimeRoot}")
						{
							UseShellExecute = false,
							CreateNoWindow = true
						});
						rm?.WaitForExit(2000);
					}
					catch { }
				}
			}

			return ValueTask.CompletedTask;
		}
	}

	private static RemoteCertificateValidationCallback CreateStrictCaValidator(X509Certificate2 caCert)
	{
		return (_, cert, _, _) =>
		{
			if (cert == null)
				return false;

			using var x509 = cert as X509Certificate2 ?? new X509Certificate2(cert);
			using var chain = new X509Chain();
			chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
			chain.ChainPolicy.CustomTrustStore.Add(caCert);
			chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
			return chain.Build(x509);
		};
	}

	[KnotdFact]
	[SupportedOSPlatform("linux")]
	[SupportedOSPlatform("macos")]
	[SupportedOSPlatform("windows")]
	public async Task LibraryClients_QueryRealKnotdServer_OverUdpTcpDotAndDoQ()
	{
		var endpoint = KnotdFactAttribute.EnsureKnotdAvailable();
		await using var knotd = await KnotdInstance.StartAsync(endpoint);

		var serverAddr = new[] { IPAddress.Loopback };

		// 1. UdpClientTransport (A, AAAA, TXT, NXDOMAIN + ValueTask overload)
		using (var udpClient = new DnsClient(serverAddr, new IClientTransport[] { new UdpClientTransport(knotd.UdpTcpPort) }, disposeTransport: true, queryTimeout: 5000)
		{
			IsResponseValidationEnabled = true
		})
		{
			var aRes = await udpClient.ResolveValueTaskAsync(DomainName.Parse("www.knot.test"), RecordType.A);
			Assert.NotNull(aRes);
			Assert.Equal(ReturnCode.NoError, aRes.ReturnCode);
			Assert.Equal(IPAddress.Parse("192.0.2.88"), Assert.Single(aRes.AnswerRecords.OfType<ARecord>()).Address);

			var aaaaRes = await udpClient.ResolveAsync(DomainName.Parse("www.knot.test"), RecordType.Aaaa);
			Assert.NotNull(aaaaRes);
			Assert.Equal(IPAddress.Parse("2001:db8::88"), Assert.Single(aaaaRes.AnswerRecords.OfType<AaaaRecord>()).Address);

			var txtRes = await udpClient.ResolveAsync(DomainName.Parse("www.knot.test"), RecordType.Txt);
			Assert.NotNull(txtRes);
			Assert.Contains("hello-from-real-knotd", Assert.Single(txtRes.AnswerRecords.OfType<TxtRecord>()).TextData);

			var nxRes = await udpClient.ResolveAsync(DomainName.Parse("does-not-exist.knot.test"), RecordType.A);
			Assert.NotNull(nxRes);
			Assert.Equal(ReturnCode.NxDomain, nxRes.ReturnCode);
		}

		// 2. TcpClientTransport + automatic UDP TC=1 -> TCP fallback
		using (var fallbackClient = new DnsClient(
			serverAddr,
			new IClientTransport[] { new UdpClientTransport(knotd.UdpTcpPort), new TcpClientTransport(knotd.UdpTcpPort) },
			disposeTransport: true,
			queryTimeout: 5000))
		{
			// Query without EDNS so knotd sets TC=1 on 40-record 'big.knot.test' response and client falls back to TCP
			var noEdnsOpts = new DnsQueryOptions { EDnsOptions = null, IsRecursionDesired = true };
			var bigRes = await fallbackClient.ResolveValueTaskAsync(DomainName.Parse("big.knot.test"), RecordType.A, options: noEdnsOpts);
			Assert.NotNull(bigRes);
			Assert.Equal(ReturnCode.NoError, bigRes.ReturnCode);
			Assert.False(bigRes.IsTruncated);
			Assert.Equal(40, bigRes.AnswerRecords.OfType<ARecord>().Count());
		}

		using (var tcpClient = new DnsClient(serverAddr, new IClientTransport[] { new TcpClientTransport(knotd.UdpTcpPort) }, disposeTransport: true, queryTimeout: 5000))
		{
			var burst = await Task.WhenAll(Enumerable.Range(0, 8)
				.Select(_ => tcpClient.ResolveValueTaskAsync(DomainName.Parse("www.knot.test"), RecordType.Mx).AsTask()));
			Assert.All(burst, r =>
			{
				Assert.NotNull(r);
				Assert.Equal(DomainName.Parse("mail.knot.test"), Assert.Single(r!.AnswerRecords.OfType<MxRecord>()).ExchangeDomainName);
			});
		}

		// 3. TlsClientTransport (DoT with strict CA validation on Knot >= 3.4)
		if (knotd.DotPort.HasValue)
		{
			var dotSsl = new SslClientAuthenticationOptions
			{
				TargetHost = "localhost",
				RemoteCertificateValidationCallback = CreateStrictCaValidator(knotd.CaCert)
			};
			using var dotClient = new DnsClient(serverAddr, new IClientTransport[] { new TlsClientTransport(dotSsl, knotd.DotPort.Value) }, disposeTransport: true, queryTimeout: 5000);
			var dotBurst = await Task.WhenAll(Enumerable.Range(0, 4)
				.Select(_ => dotClient.ResolveValueTaskAsync(DomainName.Parse("www.knot.test"), RecordType.A).AsTask()));
			Assert.All(dotBurst, r =>
			{
				Assert.NotNull(r);
				Assert.Equal(IPAddress.Parse("192.0.2.88"), Assert.Single(r!.AnswerRecords.OfType<ARecord>()).Address);
			});
		}

		// 4. QuicClientTransport (DoQ RFC 9250 against real C knotd server, including Tls12 caller option normalization)
		if (QuicConnection.IsSupported)
		{
			var doqSsl = new SslClientAuthenticationOptions
			{
				TargetHost = "localhost",
				EnabledSslProtocols = SslProtocols.Tls12,
				RemoteCertificateValidationCallback = CreateStrictCaValidator(knotd.CaCert)
			};

			using var quicTransport = new QuicClientTransport(doqSsl, knotd.DoqPort);
			using var doqClient = new DnsClient(serverAddr, new IClientTransport[] { quicTransport }, disposeTransport: false, queryTimeout: 5000);

			Assert.Equal(SslProtocols.Tls12, doqSsl.EnabledSslProtocols);

			var doqBurst = await Task.WhenAll(
				doqClient.ResolveValueTaskAsync(DomainName.Parse("www.knot.test"), RecordType.A).AsTask(),
				doqClient.ResolveValueTaskAsync(DomainName.Parse("www.knot.test"), RecordType.Aaaa).AsTask(),
				doqClient.ResolveValueTaskAsync(DomainName.Parse("www.knot.test"), RecordType.Txt).AsTask(),
				doqClient.ResolveValueTaskAsync(DomainName.Parse("missing.knot.test"), RecordType.A).AsTask());

			Assert.Equal(IPAddress.Parse("192.0.2.88"), Assert.Single(doqBurst[0]!.AnswerRecords.OfType<ARecord>()).Address);
			Assert.Equal(IPAddress.Parse("2001:db8::88"), Assert.Single(doqBurst[1]!.AnswerRecords.OfType<AaaaRecord>()).Address);
			Assert.Contains("hello-from-real-knotd", Assert.Single(doqBurst[2]!.AnswerRecords.OfType<TxtRecord>()).TextData);
			Assert.Equal(ReturnCode.NxDomain, doqBurst[3]!.ReturnCode);
		}
	}
}
