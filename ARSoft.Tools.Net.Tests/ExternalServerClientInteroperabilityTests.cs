using System.Diagnostics;
using System.Net;
using System.Net.Http;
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
using TxtRecord = ARSoft.Tools.Net.Dns.TxtRecord;

namespace ARSoft.Tools.Net.Tests;

[Collection("DoQ")]
public class ExternalServerClientInteroperabilityTests
{
	public sealed class PythonFactAttribute : FactAttribute
	{
		private static readonly Lazy<string?> _pythonExe = new(DetectPython);

		public PythonFactAttribute()
		{
			if (Environment.GetEnvironmentVariable("REQUIRE_PYTHON_DNS_TESTS") == "1")
				return;

			if (_pythonExe.Value == null)
				Skip = "Python 3 executable was not found on PATH.";
		}

		internal static string EnsurePythonAvailable()
		{
			return _pythonExe.Value
			       ?? throw new InvalidOperationException("Python 3 was required but was not found on PATH.");
		}
	}

	private static string? DetectPython()
	{
		foreach (var candidate in new[] { "python3", "python" })
		{
			try
			{
				var psi = new ProcessStartInfo(candidate, "--version")
				{
					RedirectStandardOutput = true,
					RedirectStandardError = true,
					UseShellExecute = false,
					CreateNoWindow = true
				};
				using var p = Process.Start(psi);
				if (p != null && p.WaitForExit(3000) && p.ExitCode == 0)
				{
					string ver = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
					if (ver.Contains("Python 3.", StringComparison.OrdinalIgnoreCase))
						return candidate;
				}
			}
			catch
			{
				// Try next candidate
			}
		}

		return null;
	}

	private static int GetFreeTcpPort()
	{
		using var l = new TcpListener(IPAddress.Loopback, 0);
		l.Start();
		return ((IPEndPoint) l.LocalEndpoint).Port;
	}

	private static (X509Certificate2 CaCert, X509Certificate2 LeafCert, string LeafCertPem, string LeafKeyPem) CreateCaAndLeafCertificates(string hostname = "localhost")
	{
		using var caRsa = RSA.Create(2048);
		var caReq = new CertificateRequest($"CN={hostname}-ExtServer-CA", caRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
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
		return (caPublic, leafExportable, signedLeaf.ExportCertificatePem(), leafRsa.ExportPkcs8PrivateKeyPem());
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

	private const string PythonDnsServerScript = """
import ipaddress
import socket
import ssl
import struct
import sys
import threading

cert_file = sys.argv[1]
key_file = sys.argv[2]

def read_qname(data, offset):
    labels = []
    pos = offset
    while pos < len(data):
        length = data[pos]
        pos += 1
        if length == 0:
            break
        labels.append(data[pos:pos + length].decode("ascii", errors="replace"))
        pos += length
    return ".".join(labels).lower(), pos

def build_dns_response(query, via_udp):
    txid, flags, qdcount, _an, _ns, _ar = struct.unpack("!HHHHHH", query[:12])
    if qdcount < 1:
        return b""
    qname, pos = read_qname(query, 12)
    qtype, qclass = struct.unpack("!HH", query[pos:pos + 4])
    question_raw = query[12:pos + 4]
    rd = flags & 0x0100
    # Preserve exact wire QNAME bytes from query at offset 12 via compression pointer 0xC00C
    ptr = b"\xC0\x0C"

    if qname == "missing.py.test":
        resp_flags = 0x8400 | rd | 3  # QR=1, AA=1, NXDOMAIN
        return struct.pack("!HHHHHH", txid, resp_flags, 1, 0, 0, 0) + question_raw

    if via_udp and qname == "trunc.py.test":
        resp_flags = 0x8600 | rd  # QR=1, AA=1, TC=1
        return struct.pack("!HHHHHH", txid, resp_flags, 1, 0, 0, 0) + question_raw

    resp_flags = 0x8400 | rd  # QR=1, AA=1, NOERROR
    answers = []
    if qname == "trunc.py.test" and qtype == 1:
        for i in range(5):
            rdata = ipaddress.IPv4Address(f"198.51.100.{20 + i}").packed
            answers.append(ptr + struct.pack("!HHIH", 1, qclass, 60, len(rdata)) + rdata)
    elif qtype == 1:  # A
        rdata = ipaddress.IPv4Address("198.51.100.88").packed
        answers.append(ptr + struct.pack("!HHIH", 1, qclass, 60, len(rdata)) + rdata)
    elif qtype == 28:  # AAAA
        rdata = ipaddress.IPv6Address("2001:db8::88").packed
        answers.append(ptr + struct.pack("!HHIH", 28, qclass, 60, len(rdata)) + rdata)
    elif qtype == 16:  # TXT
        txt = b"hello-from-python-dns-server"
        rdata = bytes([len(txt)]) + txt
        answers.append(ptr + struct.pack("!HHIH", 16, qclass, 60, len(rdata)) + rdata)

    return struct.pack("!HHHHHH", txid, resp_flags, 1, len(answers), 0, 0) + question_raw + b"".join(answers)

def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)

def handle_stream_client(conn):
    send_lock = threading.Lock()
    def process_one(payload):
        resp = build_dns_response(payload, via_udp=False)
        if resp:
            frame = struct.pack("!H", len(resp)) + resp
            with send_lock:
                conn.sendall(frame)
    try:
        while True:
            hdr = recv_exact(conn, 2)
            if not hdr:
                break
            length = struct.unpack("!H", hdr)[0]
            payload = recv_exact(conn, length)
            if not payload:
                break
            process_one(payload)
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass

def udp_loop(sock):
    while True:
        try:
            data, addr = sock.recvfrom(4096)
            resp = build_dns_response(data, via_udp=True)
            if resp:
                sock.sendto(resp, addr)
        except Exception:
            break

def tcp_accept_loop(sock):
    while True:
        try:
            conn, _ = sock.accept()
            threading.Thread(target=handle_stream_client, args=(conn,), daemon=True).start()
        except Exception:
            break

def tls_accept_loop(sock, ctx):
    while True:
        try:
            raw_conn, _ = sock.accept()
            try:
                tls_conn = ctx.wrap_socket(raw_conn, server_side=True)
            except Exception:
                raw_conn.close()
                continue
            threading.Thread(target=handle_stream_client, args=(tls_conn,), daemon=True).start()
        except Exception:
            break

udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp_sock.bind(("127.0.0.1", 0))
udp_port = udp_sock.getsockname()[1]

tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp_sock.bind(("127.0.0.1", 0))
tcp_sock.listen(64)
tcp_port = tcp_sock.getsockname()[1]

tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
tls_ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
tls_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tls_sock.bind(("127.0.0.1", 0))
tls_sock.listen(64)
dot_port = tls_sock.getsockname()[1]

threading.Thread(target=udp_loop, args=(udp_sock,), daemon=True).start()
threading.Thread(target=tcp_accept_loop, args=(tcp_sock,), daemon=True).start()
threading.Thread(target=tls_accept_loop, args=(tls_sock, tls_ctx), daemon=True).start()

print(f"READY {udp_port} {tcp_port} {dot_port}", flush=True)
sys.stdin.read()
""";

	[PythonFact]
	public async Task LibraryClients_QueryExternalPythonDnsServer_OverUdpTcpAndDoT()
	{
		string pythonExe = PythonFactAttribute.EnsurePythonAvailable();
		string tempDir = Path.Combine(Path.GetTempPath(), $"arsoft-py-dns-{Guid.NewGuid():N}");
		Directory.CreateDirectory(tempDir);

		var (caCert, leafCert, certPem, keyPem) = CreateCaAndLeafCertificates("localhost");
		using var caDispose = caCert;
		using var leafDispose = leafCert;

		string certPath = Path.Combine(tempDir, "cert.pem");
		string keyPath = Path.Combine(tempDir, "key.pem");
		string scriptPath = Path.Combine(tempDir, "dns_server.py");

		await File.WriteAllTextAsync(certPath, certPem, Encoding.ASCII);
		await File.WriteAllTextAsync(keyPath, keyPem, Encoding.ASCII);
		await File.WriteAllTextAsync(scriptPath, PythonDnsServerScript, Encoding.UTF8);

		Process? proc = null;
		try
		{
			var psi = new ProcessStartInfo(pythonExe)
			{
				RedirectStandardInput = true,
				RedirectStandardOutput = true,
				RedirectStandardError = true,
				UseShellExecute = false,
				CreateNoWindow = true
			};
			psi.ArgumentList.Add(scriptPath);
			psi.ArgumentList.Add(certPath);
			psi.ArgumentList.Add(keyPath);

			proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start Python DNS server.");
			using var startupCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
			string? readyLine = await proc.StandardOutput.ReadLineAsync(startupCts.Token);
			if (readyLine == null || !readyLine.StartsWith("READY ", StringComparison.Ordinal))
			{
				string err = await proc.StandardError.ReadToEndAsync();
				Assert.Fail($"Python DNS server failed to start cleanly: stdout='{readyLine}', stderr='{err}'");
			}

			string[] parts = readyLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
			int udpPort = int.Parse(parts[1]);
			int tcpPort = int.Parse(parts[2]);
			int dotPort = int.Parse(parts[3]);
			var serverAddr = new[] { IPAddress.Loopback };

			// 1. Library UdpClientTransport queries Python UDP server
			using (var udpClient = new DnsClient(serverAddr, new IClientTransport[] { new UdpClientTransport(udpPort) }, disposeTransport: true, queryTimeout: 5000)
			{
				IsResponseValidationEnabled = true
			})
			{
				var aRes = await udpClient.ResolveValueTaskAsync(DomainName.Parse("www.py.test"), RecordType.A);
				Assert.NotNull(aRes);
				Assert.Equal(IPAddress.Parse("198.51.100.88"), Assert.Single(aRes.AnswerRecords.OfType<ARecord>()).Address);

				var aaaaRes = await udpClient.ResolveAsync(DomainName.Parse("www.py.test"), RecordType.Aaaa);
				Assert.NotNull(aaaaRes);
				Assert.Equal(IPAddress.Parse("2001:db8::88"), Assert.Single(aaaaRes.AnswerRecords.OfType<AaaaRecord>()).Address);

				var txtRes = await udpClient.ResolveAsync(DomainName.Parse("www.py.test"), RecordType.Txt);
				Assert.NotNull(txtRes);
				Assert.Contains("hello-from-python-dns-server", Assert.Single(txtRes.AnswerRecords.OfType<TxtRecord>()).TextData);

				var nxRes = await udpClient.ResolveAsync(DomainName.Parse("missing.py.test"), RecordType.A);
				Assert.NotNull(nxRes);
				Assert.Equal(ReturnCode.NxDomain, nxRes.ReturnCode);
			}

			// 2. Python sets TC=1 over UDP on trunc.py.test -> ARSoft DnsClient automatically falls back to TcpClientTransport
			using (var fallbackClient = new DnsClient(
				serverAddr,
				new IClientTransport[] { new UdpClientTransport(udpPort), new TcpClientTransport(tcpPort) },
				disposeTransport: true,
				queryTimeout: 5000))
			{
				var truncRes = await fallbackClient.ResolveValueTaskAsync(DomainName.Parse("trunc.py.test"), RecordType.A);
				Assert.NotNull(truncRes);
				Assert.False(truncRes.IsTruncated);
				Assert.Equal(5, truncRes.AnswerRecords.OfType<ARecord>().Count());
			}

			// 3. Library TcpClientTransport concurrent pooled burst against Python TCP server
			using (var tcpClient = new DnsClient(serverAddr, new IClientTransport[] { new TcpClientTransport(tcpPort) }, disposeTransport: true, queryTimeout: 5000))
			{
				var tcpBurst = await Task.WhenAll(Enumerable.Range(0, 8)
					.Select(i => tcpClient.ResolveValueTaskAsync(DomainName.Parse($"pipe-{i}.py.test"), RecordType.A).AsTask()));
				Assert.All(tcpBurst, r =>
				{
					Assert.NotNull(r);
					Assert.Equal(IPAddress.Parse("198.51.100.88"), Assert.Single(r!.AnswerRecords.OfType<ARecord>()).Address);
				});
			}

			// 4. Library TlsClientTransport (DoT TLS 1.3 with strict CA) against Python TLS 1.3 server
			var dotSsl = new SslClientAuthenticationOptions
			{
				TargetHost = "localhost",
				RemoteCertificateValidationCallback = CreateStrictCaValidator(caCert)
			};
			using (var dotClient = new DnsClient(serverAddr, new IClientTransport[] { new TlsClientTransport(dotSsl, dotPort) }, disposeTransport: true, queryTimeout: 5000))
			{
				var dotBurst = await Task.WhenAll(Enumerable.Range(0, 4)
					.Select(i => dotClient.ResolveValueTaskAsync(DomainName.Parse($"dot-{i}.py.test"), RecordType.Txt).AsTask()));
				Assert.All(dotBurst, r =>
				{
					Assert.NotNull(r);
					Assert.Contains("hello-from-python-dns-server", Assert.Single(r!.AnswerRecords.OfType<TxtRecord>()).TextData);
				});
			}
		}
		finally
		{
			if (proc != null)
			{
				try
				{
					if (!proc.HasExited)
						proc.Kill(entireProcessTree: true);
					proc.WaitForExit(2000);
				}
				catch { }
				proc.Dispose();
			}

			try { Directory.Delete(tempDir, recursive: true); } catch { }
		}
	}

	[Fact]
	public async Task DnsClient_TlsClientTransport_QueriesTlsServerWithStrictCaAndKeepAlive()
	{
		var (caCert, leafCert, _, _) = CreateCaAndLeafCertificates("localhost");
		using var caDispose = caCert;
		using var leafDispose = leafCert;

		int port = GetFreeTcpPort();
		var serverSsl = new SslServerAuthenticationOptions
		{
			ServerCertificate = leafCert,
			EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
		};

		using var server = new DnsServer(new TlsServerTransport(new IPEndPoint(IPAddress.Loopback, port), serverSsl));
		server.QueryReceived += (_, e) =>
		{
			var q = (DnsMessage) e.Query;
			var r = q.CreateResponseInstance();
			r.ReturnCode = ReturnCode.NoError;
			r.AnswerRecords.Add(new ARecord(q.Questions[0].Name, 60, IPAddress.Parse("192.0.2.153")));
			e.Response = r;
			return Task.CompletedTask;
		};
		server.Start();

		try
		{
			var clientSsl = new SslClientAuthenticationOptions
			{
				TargetHost = "localhost",
				RemoteCertificateValidationCallback = CreateStrictCaValidator(caCert)
			};

			using var dotTransport = new TlsClientTransport(clientSsl, port);
			using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { dotTransport }, disposeTransport: false, queryTimeout: 5000);

			var tasks = Enumerable.Range(0, 8)
				.Select(i => client.ResolveValueTaskAsync(DomainName.Parse($"dot-{i}.loopback.test"), RecordType.A).AsTask())
				.ToArray();
			var results = await Task.WhenAll(tasks);

			Assert.All(results, r =>
			{
				Assert.NotNull(r);
				Assert.Equal(IPAddress.Parse("192.0.2.153"), Assert.Single(r!.AnswerRecords.OfType<ARecord>()).Address);
			});
		}
		finally
		{
			server.Stop();
		}
	}

	[Fact]
	public async Task DnsClient_HttpsClientTransport_QueriesHttpsServerWithStrictCaOverHttp2()
	{
		var (caCert, leafCert, _, _) = CreateCaAndLeafCertificates("localhost");
		using var caDispose = caCert;
		using var leafDispose = leafCert;

		int port = GetFreeTcpPort();
		using var server = new DnsServer(new HttpsServerTransport(leafCert, port));
		server.QueryReceived += (_, e) =>
		{
			var q = (DnsMessage) e.Query;
			var r = q.CreateResponseInstance();
			r.ReturnCode = ReturnCode.NoError;
			r.AnswerRecords.Add(new TxtRecord(q.Questions[0].Name, 60, "doh-end-to-end-ok"));
			e.Response = r;
			return Task.CompletedTask;
		};
		server.Start();

		// HttpsServerTransport.Bind() starts Kestrel asynchronously
		for (int i = 0; i < 40; i++)
		{
			try
			{
				using var tcp = new TcpClient();
				await tcp.ConnectAsync(IPAddress.Loopback, port);
				break;
			}
			catch
			{
				await Task.Delay(50);
			}
		}

		try
		{
			var handler = new HttpClientHandler
			{
				ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
					CreateStrictCaValidator(caCert)(this, cert, null, SslPolicyErrors.None)
			};

			var uri = new Uri($"https://localhost:{port}/dns-query");
			using var dohTransport = new HttpsClientTransport(uri, handler, disposeHandler: true);
			using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { dohTransport }, disposeTransport: false, queryTimeout: 5000);

			var res = await client.ResolveValueTaskAsync(DomainName.Parse("doh.loopback.test"), RecordType.Txt);
			Assert.NotNull(res);
			Assert.Equal(ReturnCode.NoError, res.ReturnCode);
			Assert.Contains("doh-end-to-end-ok", Assert.Single(res.AnswerRecords.OfType<TxtRecord>()).TextData);
		}
		finally
		{
			server.Stop();
		}
	}

	[Fact]
	public async Task TlsServerTransport_AutoSendsEdnsKeepAlive_AndTimesOutStalledHandshake_AndReconnectsAfterIdle()
	{
		var (caCert, leafCert, _, _) = CreateCaAndLeafCertificates("localhost");
		using var caDispose = caCert;
		using var leafDispose = leafCert;

		int port = GetFreeTcpPort();
		var serverSsl = new SslServerAuthenticationOptions
		{
			ServerCertificate = leafCert,
			EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
		};

		int serverAccepts = 0;
		using var serverTransport = new TlsServerTransport(new IPEndPoint(IPAddress.Loopback, port), serverSsl, timeout: 400, keepAlive: 500);
		using var server = new DnsServer(serverTransport);
		server.ClientConnected += (_, _) =>
		{
			Interlocked.Increment(ref serverAccepts);
			return Task.CompletedTask;
		};
		server.QueryReceived += (_, e) =>
		{
			var q = (DnsMessage) e.Query;
			var r = q.CreateResponseInstance();
			r.ReturnCode = ReturnCode.NoError;
			r.AnswerRecords.Add(new ARecord(q.Questions[0].Name, 60, IPAddress.Parse("192.0.2.200")));

			if (q.Questions[0].Name.Equals(DomainName.Parse("custom-ka.dot.test")) && r.IsEDnsEnabled && r.EDnsOptions != null)
			{
				r.EDnsOptions.Options.Add(new TcpKeepAliveOption(TimeSpan.FromMilliseconds(1200)));
			}

			e.Response = r;
			return Task.CompletedTask;
		};
		server.Start();

		try
		{
			// 1. Stalled raw TCP client (sends no TLS ClientHello) must be closed by handshake timeout
			using (var stalledClient = new TcpClient())
			{
				await stalledClient.ConnectAsync(IPAddress.Loopback, port);
				var buf = new byte[1];
				using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
				int n = await stalledClient.GetStream().ReadAsync(buf, readCts.Token);
				Assert.Equal(0, n);
			}

			var clientSsl = new SslClientAuthenticationOptions
			{
				TargetHost = "localhost",
				RemoteCertificateValidationCallback = CreateStrictCaValidator(caCert)
			};

			using var dotTransport = new TlsClientTransport(clientSsl, port);
			using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { dotTransport }, disposeTransport: false, queryTimeout: 3000);

			// 2. Query without TcpKeepAliveOption -> server MUST NOT inject one
			var noKaOpts = new DnsQueryOptions { EDnsOptions = new OptRecord(1232) };
			var noKaResp = await client.ResolveValueTaskAsync(DomainName.Parse("noka.dot.test"), RecordType.A, options: noKaOpts);
			Assert.NotNull(noKaResp);
			Assert.Null(noKaResp!.EDnsOptions?.Options.OfType<TcpKeepAliveOption>().FirstOrDefault());

			// 3. Query WITH empty TcpKeepAliveOption -> server auto-populates its KeepAlive (500ms)
			var kaOpts = new DnsQueryOptions { EDnsOptions = new OptRecord(1232, new TcpKeepAliveOption()) };
			var kaResp = await client.ResolveValueTaskAsync(DomainName.Parse("ka.dot.test"), RecordType.A, options: kaOpts);
			Assert.NotNull(kaResp);
			var echoedKa = Assert.Single(kaResp!.EDnsOptions!.Options.OfType<TcpKeepAliveOption>());
			Assert.Equal(TimeSpan.FromMilliseconds(500), echoedKa.Timeout);

			// 4. Handler-supplied TcpKeepAliveOption (1200ms) must NOT be overridden
			var customKaOpts = new DnsQueryOptions { EDnsOptions = new OptRecord(1232, new TcpKeepAliveOption()) };
			var customKaResp = await client.ResolveValueTaskAsync(DomainName.Parse("custom-ka.dot.test"), RecordType.A, options: customKaOpts);
			Assert.NotNull(customKaResp);
			var customEchoed = Assert.Single(customKaResp!.EDnsOptions!.Options.OfType<TcpKeepAliveOption>());
			Assert.Equal(TimeSpan.FromMilliseconds(1200), customEchoed.Timeout);

			// 5. Wait past server's 500ms KeepAlive so server closes idle TLS socket with close_notify; next query must reconnect cleanly
			await Task.Delay(700);
			var afterIdleResp = await client.ResolveValueTaskAsync(DomainName.Parse("after-idle.dot.test"), RecordType.A, options: noKaOpts);
			Assert.NotNull(afterIdleResp);
			Assert.Equal(IPAddress.Parse("192.0.2.200"), Assert.Single(afterIdleResp!.AnswerRecords.OfType<ARecord>()).Address);
			Assert.True(Volatile.Read(ref serverAccepts) >= 2);
		}
		finally
		{
			server.Stop();
		}
	}
}
