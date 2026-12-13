using System.Buffers.Binary;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ARSoft.Tools.Net.Dns;
using Xunit;

namespace ARSoft.Tools.Net.Tests;

[CollectionDefinition("DoQ", DisableParallelization = true)]
public sealed class DoQTestCollection
{
}

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
[SupportedOSPlatform("windows")]
internal static class DoQTestHelpers
{
	public static X509Certificate2 CreateSelfSignedCert(
		string commonName = "localhost",
		string[]? dnsSans = null,
		DateTimeOffset? notBefore = null,
		DateTimeOffset? notAfter = null)
	{
		using var rsa = RSA.Create(2048);
		var request = new CertificateRequest($"CN={commonName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

		var sanBuilder = new SubjectAlternativeNameBuilder();
		if (dnsSans != null && dnsSans.Length > 0)
		{
			foreach (var san in dnsSans)
				sanBuilder.AddDnsName(san);
		}
		else
		{
			sanBuilder.AddDnsName(commonName);
			sanBuilder.AddIpAddress(IPAddress.Loopback);
			sanBuilder.AddIpAddress(IPAddress.IPv6Loopback);
		}
		request.CertificateExtensions.Add(sanBuilder.Build());

		var nb = notBefore ?? DateTimeOffset.UtcNow.AddMinutes(-5);
		var na = notAfter ?? DateTimeOffset.UtcNow.AddDays(1);
		using var rawCert = request.CreateSelfSigned(nb, na);
		byte[] pfxBytes = rawCert.Export(X509ContentType.Pkcs12);
		return X509CertificateLoader.LoadPkcs12(pfxBytes, password: null, X509KeyStorageFlags.Exportable);
	}

	public static SslServerAuthenticationOptions CreateServerSslOptions(X509Certificate2 cert, params string[] alpns)
	{
		var protocols = alpns.Length > 0
			? alpns.Select(a => new SslApplicationProtocol(a)).ToList()
			: new List<SslApplicationProtocol> { new("doq") };

		return new SslServerAuthenticationOptions
		{
			ServerCertificate = cert,
			ApplicationProtocols = protocols
		};
	}

	public static SslClientAuthenticationOptions CreateClientSslOptions(
		string targetHost = "localhost",
		bool trustAll = true,
		params string[] alpns)
	{
		var protocols = alpns.Length > 0
			? alpns.Select(a => new SslApplicationProtocol(a)).ToList()
			: new List<SslApplicationProtocol> { new("doq") };

		return new SslClientAuthenticationOptions
		{
			TargetHost = targetHost,
			ApplicationProtocols = protocols,
			RemoteCertificateValidationCallback = trustAll ? (_, _, _, _) => true : null
		};
	}

	public static int GetUnusedUdpPort()
	{
		using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
		socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
		return ((IPEndPoint) socket.LocalEndPoint!).Port;
	}

	public static byte[] BuildQueryWireBytes(
		ushort transactionId,
		string domain = "example.com",
		RecordType recordType = RecordType.A,
		OperationCode opcode = OperationCode.Query,
		OptRecord? edns = null,
		TSigRecord? tsig = null)
	{
		var msg = new DnsMessage
		{
			TransactionID = transactionId,
			IsQuery = true,
			OperationCode = opcode,
			IsRecursionDesired = true,
			IsEDnsEnabled = edns != null
		};

		if (edns != null)
			msg.EDnsOptions = edns;

		if (tsig != null)
			msg.TSigOptions = tsig;

		msg.Questions.Add(new DnsQuestion(DomainName.Parse(domain), recordType, RecordClass.INet));
		var pkg = msg.Encode(null, false, out _);
		return pkg.ToArraySegment(false).ToArray();
	}

	public static byte[] BuildResponseWireBytes(
		ushort transactionId,
		string domain = "example.com",
		RecordType recordType = RecordType.A,
		ReturnCode returnCode = ReturnCode.NoError,
		IPAddress? address = null,
		OptRecord? edns = null)
	{
		var msg = new DnsMessage
		{
			TransactionID = transactionId,
			IsQuery = false,
			OperationCode = OperationCode.Query,
			IsRecursionDesired = true,
			IsRecursionAllowed = true,
			ReturnCode = returnCode,
			IsEDnsEnabled = edns != null
		};

		if (edns != null)
			msg.EDnsOptions = edns;

		msg.Questions.Add(new DnsQuestion(DomainName.Parse(domain), recordType, RecordClass.INet));
		if (returnCode == ReturnCode.NoError && recordType == RecordType.A)
		{
			msg.AnswerRecords.Add(new ARecord(DomainName.Parse(domain), 60, address ?? IPAddress.Parse("93.184.216.34")));
		}

		var pkg = msg.Encode(null, false, out _);
		return pkg.ToArraySegment(false).ToArray();
	}

	public static byte[] Frame(byte[] payload)
	{
		byte[] framed = new byte[2 + payload.Length];
		BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort) payload.Length);
		payload.CopyTo(framed, 2);
		return framed;
	}

	public static async Task<QuicConnection> ConnectRawAsync(
		IPEndPoint remoteEndPoint,
		string targetHost = "localhost",
		string[]? alpns = null,
		int maxInboundBidi = 0,
		int maxInboundUni = 0,
		TimeSpan? idleTimeout = null,
		CancellationToken token = default)
	{
		var ssl = new SslClientAuthenticationOptions
		{
			TargetHost = targetHost,
			ApplicationProtocols = alpns != null
				? alpns.Select(a => new SslApplicationProtocol(a)).ToList()
				: new List<SslApplicationProtocol> { new("doq") },
			RemoteCertificateValidationCallback = (_, _, _, _) => true
		};

		var options = new QuicClientConnectionOptions
		{
			DefaultStreamErrorCode = (long) DoQErrorCode.RequestCancelled,
			DefaultCloseErrorCode = (long) DoQErrorCode.NoError,
			MaxInboundBidirectionalStreams = maxInboundBidi,
			MaxInboundUnidirectionalStreams = maxInboundUni,
			IdleTimeout = idleTimeout ?? TimeSpan.FromSeconds(10),
			ClientAuthenticationOptions = ssl,
			RemoteEndPoint = remoteEndPoint
		};

		return await QuicConnection.ConnectAsync(options, token);
	}

	public static async Task<(byte[]? Payload, bool GotCleanEof, QuicError? Error, long? AppErrorCode)> ReadFramedFromStreamAsync(
		QuicStream stream,
		CancellationToken token)
	{
		try
		{
			byte[] lenBuf = new byte[2];
			int readLen = await ReadExactOrPartialAsync(stream, lenBuf, token);
			if (readLen == 0)
				return (null, true, null, null);
			if (readLen < 2)
				return (null, false, null, null);

			int payloadLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
			byte[] payload = new byte[payloadLen];
			int readPayload = await ReadExactOrPartialAsync(stream, payload, token);
			if (readPayload < payloadLen)
				return (payload[..readPayload], false, null, null);

			byte[] one = new byte[1];
			int extra = await stream.ReadAsync(one, token);
			return (payload, extra == 0, null, null);
		}
		catch (QuicException qe)
		{
			return (null, false, qe.QuicError, qe.ApplicationErrorCode);
		}
	}

	private static async Task<int> ReadExactOrPartialAsync(Stream stream, Memory<byte> buffer, CancellationToken token)
	{
		int total = 0;
		while (total < buffer.Length)
		{
			int n = await stream.ReadAsync(buffer.Slice(total), token);
			if (n == 0)
				return total;
			total += n;
		}
		return total;
	}

	public static byte[] BuildMalformedRDataQueryBytes()
	{
		// Valid header (ID=0, QD=0, AN=1, NS=0, AR=0) + 1 A-record claiming RDLENGTH=2 (invalid for IPv4)
		return new byte[]
		{
			0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
			0x03, (byte) 'b', (byte) 'a', (byte) 'd', 0x00,
			0x00, 0x01, // TYPE A
			0x00, 0x01, // CLASS IN
			0x00, 0x00, 0x00, 0x3C, // TTL
			0x00, 0x02, // RDLENGTH = 2 (corrupt for A record!)
			0x0A, 0x00
		};
	}

	public static byte[] BuildMalformedRDataResponseBytes()
	{
		// Response header (ID=0, QR=1, QD=1, AN=1) + example.com A question + corrupt A-record RDLENGTH=2
		byte[] q = BuildQueryWireBytes(0, "bad-rdata.example", RecordType.A);
		// Set QR=1, ANCOUNT=1
		q[2] = 0x81;
		q[3] = 0x80;
		q[7] = 0x01;
		byte[] corruptAnswer =
		{
			0xC0, 0x0C, // pointer to example.com at offset 12
			0x00, 0x01, // TYPE A
			0x00, 0x01, // CLASS IN
			0x00, 0x00, 0x00, 0x3C,
			0x00, 0x02, // RDLENGTH = 2 (corrupt!)
			0x7F, 0x00
		};
		return q.Concat(corruptAnswer).ToArray();
	}

	public static async Task AssertConnectionClosedWithErrorAsync(
		QuicConnection connection,
		DoQErrorCode expectedError,
		int timeoutMs = 4000)
	{
		using var cts = new CancellationTokenSource(timeoutMs);
		try
		{
			await using var probe = await connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, cts.Token);
			byte[] buf = new byte[1];
			while (!cts.IsCancellationRequested)
			{
				int n = await probe.ReadAsync(buf, cts.Token);
				if (n == 0)
					await Task.Delay(25, cts.Token);
			}

			Assert.Fail($"Expected connection close with error {expectedError}, but timed out.");
		}
		catch (OperationCanceledException)
		{
			Assert.Fail($"Timed out after {timeoutMs}ms waiting for connection close with error {expectedError}.");
		}
		catch (QuicException qe)
		{
			Assert.Equal(QuicError.ConnectionAborted, qe.QuicError);
			Assert.Equal((long) expectedError, qe.ApplicationErrorCode);
		}
	}

	public static async Task WaitUntilAsync(Func<bool> predicate, int timeoutMs = 4000)
	{
		var sw = System.Diagnostics.Stopwatch.StartNew();
		while (sw.ElapsedMilliseconds < timeoutMs)
		{
			if (predicate())
				return;
			await Task.Delay(20);
		}
		Assert.True(predicate(), $"Condition did not become true within {timeoutMs}ms.");
	}
}
