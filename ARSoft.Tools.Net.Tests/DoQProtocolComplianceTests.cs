using System.Buffers.Binary;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using ARSoft.Tools.Net.Dns;
using Xunit;

namespace ARSoft.Tools.Net.Tests;

[Collection("DoQ")]
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
[SupportedOSPlatform("windows")]
public class DoQProtocolComplianceTests
{
	// =========================================================================
	// 1. PORT SELECTION (RFC 9250 §4.1.1)
	// =========================================================================

	[Fact]
	public void PortSelection_DefaultPortIs853_AndPort53IsRejected()
	{
		Assert.Equal(853, QuicClientTransport.DEFAULT_PORT);
		Assert.Equal(853, QuicServerTransport.DEFAULT_PORT);

		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		var clientSsl = DoQTestHelpers.CreateClientSslOptions();
		var serverSsl = DoQTestHelpers.CreateServerSslOptions(cert);

		Assert.Throws<ArgumentOutOfRangeException>(() => new QuicClientTransport(clientSsl, 53));
		Assert.Throws<ArgumentOutOfRangeException>(() => new QuicClientTransport(clientSsl, 0));
		Assert.Throws<ArgumentOutOfRangeException>(() => new QuicClientTransport(clientSsl, 65536));
		Assert.Throws<ArgumentOutOfRangeException>(() => new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 53), serverSsl));
	}

	[Fact]
	public async Task PortSelection_CustomEphemeralPortWorksEndToEnd()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var server = new DnsServer(serverTransport);
		server.QueryReceived += (_, e) =>
		{
			var resp = ((DnsMessage) e.Query).CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			resp.AnswerRecords.Add(new ARecord(((DnsMessage) e.Query).Questions[0].Name, 60, IPAddress.Parse("1.2.3.4")));
			e.Response = resp;
			return Task.CompletedTask;
		};
		server.Start();

		int port = serverTransport.LocalEndPoint!.Port;
		Assert.NotEqual(0, port);
		Assert.NotEqual(53, port);

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport });

		var res = await client.ResolveAsync(DomainName.Parse("port-test.example"), RecordType.A);
		Assert.NotNull(res);
		Assert.Equal(ReturnCode.NoError, res.ReturnCode);
		Assert.Single(res.AnswerRecords);
	}

	// =========================================================================
	// 2. ALPN NEGOTIATION & TLS AUTHENTICATION (RFC 9250 §4.1, §5.1, §5.2)
	// =========================================================================

	[Theory]
	[InlineData("h3")]
	[InlineData("dot")]
	[InlineData("http/1.1")]
	[InlineData("DOQ")] // ALPN is case-sensitive per RFC 9250 §8.1
	public async Task Server_RejectsWrongAlpn_AndAcceptsSubsequentValidClient(string badAlpn)
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var server = new DnsServer(serverTransport);
		server.QueryReceived += (_, e) =>
		{
			var resp = ((DnsMessage) e.Query).CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			e.Response = resp;
			return Task.CompletedTask;
		};
		server.Start();

		var endpoint = serverTransport.LocalEndPoint!;

		// Connect raw client with wrong ALPN
		await Assert.ThrowsAnyAsync<Exception>(async () =>
		{
			await using var badConn = await DoQTestHelpers.ConnectRawAsync(endpoint, alpns: new[] { badAlpn });
		});

		// Empty ALPN must also fail
		await Assert.ThrowsAnyAsync<Exception>(async () =>
		{
			await using var emptyConn = await DoQTestHelpers.ConnectRawAsync(endpoint, alpns: Array.Empty<string>());
		});

		// Valid DoQ client still connects cleanly after failed handshakes
		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), endpoint.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport });
		var ok = await client.ResolveAsync(DomainName.Parse("after-bad-alpn.example"), RecordType.A);
		Assert.NotNull(ok);
		Assert.Equal(ReturnCode.NoError, ok.ReturnCode);
	}

	[Fact]
	public async Task Client_RejectsServerNegotiatingWrongAlpn_WithProtocolError_AndDoesNotMutateCallerSslOptions()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		var serverOpts = new QuicServerConnectionOptions
		{
			DefaultStreamErrorCode = 0,
			DefaultCloseErrorCode = 0,
			MaxInboundBidirectionalStreams = 16,
			MaxInboundUnidirectionalStreams = 0,
			ServerAuthenticationOptions = new SslServerAuthenticationOptions
			{
				ServerCertificate = cert,
				ApplicationProtocols = new List<SslApplicationProtocol> { new("h3") }
			}
		};

		await using var listener = await QuicListener.ListenAsync(new QuicListenerOptions
		{
			ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
			ApplicationProtocols = new List<SslApplicationProtocol> { new("h3") },
			ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(serverOpts)
		});

		var acceptTask = Task.Run(async () =>
		{
			await using var serverConn = await listener.AcceptConnectionAsync();
			await DoQTestHelpers.AssertConnectionClosedWithErrorAsync(serverConn, DoQErrorCode.ProtocolError);
		});

		var callerSsl = DoQTestHelpers.CreateClientSslOptions(alpns: new[] { "h3", "doq" });
		var originalListRef = callerSsl.ApplicationProtocols;
		using var clientTransport = new QuicClientTransport(callerSsl, listener.LocalEndPoint.Port);

		var conn = await clientTransport.ConnectAsync(new DnsClientEndpointInfo(false, IPAddress.Loopback, IPAddress.Any), 3000);
		Assert.Null(conn);

		// Caller's ApplicationProtocols must not be mutated
		Assert.Same(originalListRef, callerSsl.ApplicationProtocols);
		Assert.Equal(2, callerSsl.ApplicationProtocols!.Count);

		await acceptTask;
	}

	[Fact]
	public async Task Client_RejectsUntrustedOrMismatchedCertificate_AndDoesNotPoisonPool()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert("wrong-host.example", new[] { "wrong-host.example" });
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var server = new DnsServer(serverTransport);
		server.Start();

		// Strict validation (no RemoteCertificateValidationCallback override)
		var strictSsl = DoQTestHelpers.CreateClientSslOptions("localhost", trustAll: false);
		using var clientTransport = new QuicClientTransport(strictSsl, serverTransport.LocalEndPoint!.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 1500);

		var res = await client.ResolveAsync(DomainName.Parse("strict.example"), RecordType.A);
		Assert.Null(res);
		// Pooled lookup must also be null (failed connect was evicted)
		var pooled = await clientTransport.GetPooledConnectionAsync(new DnsClientEndpointInfo(false, IPAddress.Loopback, IPAddress.Any));
		Assert.Null(pooled);
	}

	// =========================================================================
	// 3. STREAM TYPES & STREAM IDS (RFC 9250 §3.4, §4.2, §4.3.3)
	// =========================================================================

	[Fact]
	public async Task StreamMapping_SequentialClientStreamIds_AndUnidirectionalRejectedOnBothSides()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		var observedStreamIds = new List<long>();

		var serverOpts = new QuicServerConnectionOptions
		{
			DefaultStreamErrorCode = (long) DoQErrorCode.InternalError,
			DefaultCloseErrorCode = (long) DoQErrorCode.NoError,
			MaxInboundBidirectionalStreams = 16,
			MaxInboundUnidirectionalStreams = 16, // Allow in raw listener so we can test server trying uni stream too
			ServerAuthenticationOptions = DoQTestHelpers.CreateServerSslOptions(cert)
		};

		await using var listener = await QuicListener.ListenAsync(new QuicListenerOptions
		{
			ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
			ApplicationProtocols = new List<SslApplicationProtocol> { new("doq") },
			ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(serverOpts)
		});

		var serverTask = Task.Run(async () =>
		{
			await using var serverConn = await listener.AcceptConnectionAsync();

			// Client must advertise MaxInboundBidirectionalStreams = 0 & MaxInboundUnidirectionalStreams = 0
			using var blockCts = new CancellationTokenSource(200);
			await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
				await serverConn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, blockCts.Token));

			using var uniCts = new CancellationTokenSource(200);
			await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
				await serverConn.OpenOutboundStreamAsync(QuicStreamType.Unidirectional, uniCts.Token));

			for (int i = 0; i < 3; i++)
			{
				await using var s = await serverConn.AcceptInboundStreamAsync();
				observedStreamIds.Add(s.Id);
				var (req, _, _, _) = await DoQTestHelpers.ReadFramedFromStreamAsync(s, CancellationToken.None);
				Assert.NotNull(req);
				byte[] resp = DoQTestHelpers.Frame(DoQTestHelpers.BuildResponseWireBytes(0));
				await s.WriteAsync(resp, completeWrites: true);
			}
		});

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), listener.LocalEndPoint.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport });

		for (int i = 0; i < 3; i++)
		{
			var r = await client.ResolveAsync(DomainName.Parse($"stream-{i}.example"), RecordType.A);
			Assert.NotNull(r);
		}

		await serverTask;
		Assert.Equal(new long[] { 0, 4, 8 }, observedStreamIds);
	}

	[Fact]
	public async Task Server_BlocksClientUnidirectionalStreams()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var server = new DnsServer(serverTransport);
		server.Start();

		await using var rawConn = await DoQTestHelpers.ConnectRawAsync(serverTransport.LocalEndPoint!);
		using var cts = new CancellationTokenSource(250);
		await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
			await rawConn.OpenOutboundStreamAsync(QuicStreamType.Unidirectional, cts.Token));
	}

	// =========================================================================
	// 4. FRAMING, MESSAGE ID = 0, MISSING FIN, MULTIPLE QUERIES, KEEPALIVE
	// =========================================================================

	public static IEnumerable<object[]> BadClientFramingPayloads()
	{
		// Empty stream + FIN
		yield return new object[] { "EmptyStream", Array.Empty<byte>() };
		// 1-byte length header + FIN
		yield return new object[] { "OneByteLength", new byte[] { 0x00 } };
		// Zero length 0x0000 + FIN
		yield return new object[] { "ZeroLength", new byte[] { 0x00, 0x00 } };
		// Length 1..11 (< 12-byte DNS header) + FIN
		yield return new object[] { "TooShort1Byte", new byte[] { 0x00, 0x01, 0xAA } };
		yield return new object[] { "TooShort11Bytes", new byte[] { 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } };
		// Truncated payload (declares 20 bytes, sends 19) + FIN
		yield return new object[] { "TruncatedPayload", new byte[] { 0x00, 0x14 }.Concat(new byte[19]).ToArray() };
		// Non-zero DNS Message ID (0x0001 and 0xFFFF)
		yield return new object[] { "NonZeroId_1", DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0x0001)) };
		yield return new object[] { "NonZeroId_FFFF", DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0xFFFF)) };
		// Malformed DNS compression pointer loop >= 12 bytes
		yield return new object[] { "CompressionLoop", DoQTestHelpers.Frame(new byte[] { 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1 }) };
		// Trailing junk inside declared length
		yield return new object[] { "TrailingJunkInFrame", DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0).Concat(new byte[] { 1, 2, 3 }).ToArray()) };
		// Multiple queries on one stream
		yield return new object[]
		{
			"TwoQueriesOneStream",
			DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0, "q1.example"))
				.Concat(DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0, "q2.example"))).ToArray()
		};
		// Extra byte after valid query before FIN
		yield return new object[]
		{
			"ExtraByteAfterQuery",
			DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0)).Concat(new byte[] { 0x00 }).ToArray()
		};
		// edns-tcp-keepalive (empty and 2-byte)
		yield return new object[]
		{
			"TcpKeepAliveEmpty",
			DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0, edns: new OptRecord(4096, new TcpKeepAliveOption(null))))
		};
		yield return new object[]
		{
			"TcpKeepAliveTimeout",
			DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0, edns: new OptRecord(4096, new TcpKeepAliveOption(TimeSpan.FromSeconds(10)))))
		};
	}

	[Theory]
	[MemberData(nameof(BadClientFramingPayloads))]
	public async Task Server_AbortsConnectionWithProtocolError_OnInvalidClientStream(string caseName, byte[] streamBytes)
	{
		_ = caseName;
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert), timeout: 1500);
		using var server = new DnsServer(serverTransport);
		int queriesHandled = 0;
		server.QueryReceived += (_, e) =>
		{
			Interlocked.Increment(ref queriesHandled);
			return Task.CompletedTask;
		};
		server.Start();

		await using var rawConn = await DoQTestHelpers.ConnectRawAsync(serverTransport.LocalEndPoint!);
		await using var stream = await rawConn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
		if (streamBytes.Length > 0)
			await stream.WriteAsync(streamBytes, completeWrites: true);
		else
			stream.CompleteWrites();

		await DoQTestHelpers.AssertConnectionClosedWithErrorAsync(rawConn, DoQErrorCode.ProtocolError);
		Assert.Equal(0, queriesHandled);
		await DoQTestHelpers.WaitUntilAsync(() => serverTransport.CurrentActiveStreams == 0);
	}

	[Fact]
	public async Task Server_AbortsConnectionWithProtocolError_WhenClientOmitsStreamFinAfterQuery()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert), timeout: 250);
		using var server = new DnsServer(serverTransport);
		int queriesHandled = 0;
		server.QueryReceived += (_, e) =>
		{
			Interlocked.Increment(ref queriesHandled);
			return Task.CompletedTask;
		};
		server.Start();

		await using var rawConn = await DoQTestHelpers.ConnectRawAsync(serverTransport.LocalEndPoint!);
		await using var stream = await rawConn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
		// Write complete valid query WITHOUT completeWrites (no STREAM FIN!)
		await stream.WriteAsync(DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0)), completeWrites: false);

		await DoQTestHelpers.AssertConnectionClosedWithErrorAsync(rawConn, DoQErrorCode.ProtocolError);
		Assert.Equal(0, queriesHandled);
		await DoQTestHelpers.WaitUntilAsync(() => serverTransport.CurrentActiveStreams == 0);
	}

	public static IEnumerable<object[]> BadServerResponsePayloads()
	{
		yield return new object[] { "EmptyResponseFin", Array.Empty<byte>(), true };
		yield return new object[] { "OneByteLengthFin", new byte[] { 0x00 }, true };
		yield return new object[] { "ZeroLengthFin", new byte[] { 0x00, 0x00 }, true };
		yield return new object[] { "Short5BytesFin", new byte[] { 0x00, 0x05, 0, 0, 0, 0, 0 }, true };
		yield return new object[] { "TruncatedPayloadFin", new byte[] { 0x00, 0x20 }.Concat(new byte[15]).ToArray(), true };
		yield return new object[] { "NonZeroResponseId", DoQTestHelpers.Frame(DoQTestHelpers.BuildResponseWireBytes(0x1234)), true };
		yield return new object[] { "TrailingJunkInFrame", DoQTestHelpers.Frame(DoQTestHelpers.BuildResponseWireBytes(0).Concat(new byte[] { 9, 9 }).ToArray()), true };
		yield return new object[]
		{
			"UnexpectedSecondResponse",
			DoQTestHelpers.Frame(DoQTestHelpers.BuildResponseWireBytes(0))
				.Concat(DoQTestHelpers.Frame(DoQTestHelpers.BuildResponseWireBytes(0))).ToArray(),
			true
		};
		yield return new object[]
		{
			"ResponseTcpKeepAlive",
			DoQTestHelpers.Frame(DoQTestHelpers.BuildResponseWireBytes(0, edns: new OptRecord(4096, new TcpKeepAliveOption(TimeSpan.FromSeconds(15))))),
			true
		};
		yield return new object[]
		{
			"MissingStreamFin",
			DoQTestHelpers.Frame(DoQTestHelpers.BuildResponseWireBytes(0)),
			false
		};
	}

	[Theory]
	[MemberData(nameof(BadServerResponsePayloads))]
	public async Task Client_AbortsConnectionWithProtocolError_OnInvalidServerResponse(string caseName, byte[] responseBytes, bool sendFin)
	{
		_ = caseName;
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		var serverOpts = new QuicServerConnectionOptions
		{
			DefaultStreamErrorCode = 0,
			DefaultCloseErrorCode = 0,
			MaxInboundBidirectionalStreams = 16,
			MaxInboundUnidirectionalStreams = 0,
			ServerAuthenticationOptions = DoQTestHelpers.CreateServerSslOptions(cert)
		};

		await using var listener = await QuicListener.ListenAsync(new QuicListenerOptions
		{
			ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
			ApplicationProtocols = new List<SslApplicationProtocol> { new("doq") },
			ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(serverOpts)
		});

		var serverTask = Task.Run(async () =>
		{
			await using var serverConn = await listener.AcceptConnectionAsync();
			await using var s = await serverConn.AcceptInboundStreamAsync();
			_ = await DoQTestHelpers.ReadFramedFromStreamAsync(s, CancellationToken.None);

			if (responseBytes.Length > 0)
				await s.WriteAsync(responseBytes, completeWrites: sendFin);
			else if (sendFin)
				s.CompleteWrites();

			await DoQTestHelpers.AssertConnectionClosedWithErrorAsync(serverConn, DoQErrorCode.ProtocolError, timeoutMs: 4000);
		});

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), listener.LocalEndPoint.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 350);

		var result = await client.ResolveAsync(DomainName.Parse("bad-resp.example"), RecordType.A);
		Assert.Null(result);

		await serverTask;
	}

	[Fact]
	public async Task FragmentedOneByteAtATimeReads_SucceedOnBothClientAndServer()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();

		// 1) Test server receiving 1-byte-at-a-time fragmented query
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var server = new DnsServer(serverTransport);
		server.QueryReceived += (_, e) =>
		{
			var resp = ((DnsMessage) e.Query).CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			resp.AnswerRecords.Add(new ARecord(((DnsMessage) e.Query).Questions[0].Name, 60, IPAddress.Parse("10.20.30.40")));
			e.Response = resp;
			return Task.CompletedTask;
		};
		server.Start();

		await using (var rawConn = await DoQTestHelpers.ConnectRawAsync(serverTransport.LocalEndPoint!))
		{
			await using var stream = await rawConn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
			byte[] framedQuery = DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0, "frag.example"));
			for (int i = 0; i < framedQuery.Length; i++)
			{
				await stream.WriteAsync(framedQuery.AsMemory(i, 1), completeWrites: i == framedQuery.Length - 1);
				if (i < 4) await Task.Delay(5);
			}

			var (respPayload, gotCleanEof, err, _) = await DoQTestHelpers.ReadFramedFromStreamAsync(stream, CancellationToken.None);
			Assert.Null(err);
			Assert.True(gotCleanEof);
			Assert.NotNull(respPayload);
			var parsed = DnsMessageBase.CreateByFlag(respPayload, null, null);
			Assert.Equal(0, parsed.TransactionID);
			Assert.Equal(ReturnCode.NoError, parsed.ReturnCode);
		}

		// 2) Test client receiving 1-byte-at-a-time fragmented response
		var serverOpts = new QuicServerConnectionOptions
		{
			DefaultStreamErrorCode = 0,
			DefaultCloseErrorCode = 0,
			MaxInboundBidirectionalStreams = 16,
			MaxInboundUnidirectionalStreams = 0,
			ServerAuthenticationOptions = DoQTestHelpers.CreateServerSslOptions(cert)
		};
		await using var rawListener = await QuicListener.ListenAsync(new QuicListenerOptions
		{
			ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
			ApplicationProtocols = new List<SslApplicationProtocol> { new("doq") },
			ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(serverOpts)
		});

		var rawServerTask = Task.Run(async () =>
		{
			await using var sc = await rawListener.AcceptConnectionAsync();
			await using var s = await sc.AcceptInboundStreamAsync();
			_ = await DoQTestHelpers.ReadFramedFromStreamAsync(s, CancellationToken.None);

			byte[] resp = DoQTestHelpers.Frame(DoQTestHelpers.BuildResponseWireBytes(0, "frag-client.example"));
			for (int i = 0; i < resp.Length; i++)
			{
				await s.WriteAsync(resp.AsMemory(i, 1), completeWrites: i == resp.Length - 1);
				if (i < 4) await Task.Delay(5);
			}
		});

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), rawListener.LocalEndPoint.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport });
		var clientResp = await client.ResolveAsync(DomainName.Parse("frag-client.example"), RecordType.A);
		Assert.NotNull(clientResp);
		Assert.Equal(ReturnCode.NoError, clientResp.ReturnCode);
		await rawServerTask;
	}

	[Fact]
	public async Task OutboundSanitization_StripsTcpKeepAliveFromUnsignedQuery_AndNeverSendsOnWire()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		byte[]? observedWirePayload = null;

		var serverOpts = new QuicServerConnectionOptions
		{
			DefaultStreamErrorCode = 0,
			DefaultCloseErrorCode = 0,
			MaxInboundBidirectionalStreams = 16,
			MaxInboundUnidirectionalStreams = 0,
			ServerAuthenticationOptions = DoQTestHelpers.CreateServerSslOptions(cert)
		};
		await using var listener = await QuicListener.ListenAsync(new QuicListenerOptions
		{
			ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
			ApplicationProtocols = new List<SslApplicationProtocol> { new("doq") },
			ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(serverOpts)
		});

		var serverTask = Task.Run(async () =>
		{
			await using var sc = await listener.AcceptConnectionAsync();
			await using var s = await sc.AcceptInboundStreamAsync();
			(observedWirePayload, _, _, _) = await DoQTestHelpers.ReadFramedFromStreamAsync(s, CancellationToken.None);
			await s.WriteAsync(DoQTestHelpers.Frame(DoQTestHelpers.BuildResponseWireBytes(0, "keepalive-strip.example")), completeWrites: true);
		});

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), listener.LocalEndPoint.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport });

		var opts = new DnsQueryOptions
		{
			EDnsOptions = new OptRecord(4096, new TcpKeepAliveOption(TimeSpan.FromSeconds(10)))
		};
		var res = await client.ResolveAsync(DomainName.Parse("keepalive-strip.example"), RecordType.A, options: opts);
		Assert.NotNull(res);
		await serverTask;

		Assert.NotNull(observedWirePayload);
		var wireCheck = DoQMessageHelper.ValidateWireMessage(observedWirePayload, requireZeroMessageId: true);
		Assert.True(wireCheck.IsValid);
		Assert.False(wireCheck.HasTcpKeepAlive);
	}

	// =========================================================================
	// 5. ERROR CODES, CANCELLATION & RESETS (RFC 9250 §4.3.1–§4.3.4)
	// =========================================================================

	[Fact]
	public async Task ClientCancellation_SendsStopSending_DoQRequestCancelled_AndKeepsConnectionHealthy()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		var serverOpts = new QuicServerConnectionOptions
		{
			DefaultStreamErrorCode = 0,
			DefaultCloseErrorCode = 0,
			MaxInboundBidirectionalStreams = 16,
			MaxInboundUnidirectionalStreams = 0,
			ServerAuthenticationOptions = DoQTestHelpers.CreateServerSslOptions(cert)
		};
		await using var listener = await QuicListener.ListenAsync(new QuicListenerOptions
		{
			ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
			ApplicationProtocols = new List<SslApplicationProtocol> { new("doq") },
			ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(serverOpts)
		});

		var stopSendingSeen = new TaskCompletionSource<long?>(TaskCreationOptions.RunContinuationsAsynchronously);

		var serverTask = Task.Run(async () =>
		{
			await using var sc = await listener.AcceptConnectionAsync();

			// Warmup stream so handshake does not race with the 120ms cancel token
			await using (var warmup = await sc.AcceptInboundStreamAsync())
			{
				_ = await DoQTestHelpers.ReadFramedFromStreamAsync(warmup, CancellationToken.None);
				await warmup.WriteAsync(DoQTestHelpers.Frame(DoQTestHelpers.BuildResponseWireBytes(0, "warmup.example")), completeWrites: true);
			}

			// Stream 1: client cancels while waiting for server write
			await using (var s1 = await sc.AcceptInboundStreamAsync())
			{
				_ = await DoQTestHelpers.ReadFramedFromStreamAsync(s1, CancellationToken.None);
				try
				{
					// Wait until client sends STOP_SENDING(0x3) -> WritesClosed fires or WriteAsync throws StreamAborted
					await s1.WritesClosed.WaitAsync(TimeSpan.FromSeconds(4));
					// Trigger write to observe error code or read WritesClosed exception
					await s1.WriteAsync(new byte[] { 0x00 });
				}
				catch (QuicException qe) when (qe.QuicError == QuicError.StreamAborted)
				{
					stopSendingSeen.TrySetResult(qe.ApplicationErrorCode);
				}
			}

			// Stream 2: subsequent query on the SAME connection MUST still succeed
			await using (var s2 = await sc.AcceptInboundStreamAsync())
			{
				_ = await DoQTestHelpers.ReadFramedFromStreamAsync(s2, CancellationToken.None);
				await s2.WriteAsync(DoQTestHelpers.Frame(DoQTestHelpers.BuildResponseWireBytes(0, "after-cancel.example")), completeWrites: true);
			}
		});

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), listener.LocalEndPoint.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 5000);

		Assert.NotNull(await client.ResolveAsync(DomainName.Parse("warmup.example"), RecordType.A));

		using (var cancelCts = new CancellationTokenSource(120))
		{
			var cancelledRes = await client.ResolveAsync(DomainName.Parse("cancel-me.example"), RecordType.A, token: cancelCts.Token);
			Assert.Null(cancelledRes);
		}

		long? code = await stopSendingSeen.Task.WaitAsync(TimeSpan.FromSeconds(4));
		Assert.Equal((long) DoQErrorCode.RequestCancelled, code);

		// Second query reuses connection and succeeds
		var okRes = await client.ResolveAsync(DomainName.Parse("after-cancel.example"), RecordType.A);
		Assert.NotNull(okRes);
		Assert.Equal(ReturnCode.NoError, okRes.ReturnCode);

		await serverTask;
	}

	[Fact]
	public async Task Server_HandlesClientResetStreamBeforeFin_WithoutInvokingHandlerOrClosingConnection()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var server = new DnsServer(serverTransport);
		int queriesHandled = 0;
		server.QueryReceived += (_, e) =>
		{
			Interlocked.Increment(ref queriesHandled);
			var resp = ((DnsMessage) e.Query).CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			e.Response = resp;
			return Task.CompletedTask;
		};
		server.Start();

		await using var rawConn = await DoQTestHelpers.ConnectRawAsync(serverTransport.LocalEndPoint!);

		// Stream 1: partial bytes, then client RESET_STREAM before FIN
		await using (var s1 = await rawConn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional))
		{
			await s1.WriteAsync(new byte[] { 0x00, 0x20, 0x00, 0x00 }, completeWrites: false);
			s1.Abort(QuicAbortDirection.Write, (long) DoQErrorCode.RequestCancelled);

			// Server MUST respond with RESET_STREAM without closing the connection
			var (_, _, err, appCode) = await DoQTestHelpers.ReadFramedFromStreamAsync(s1, CancellationToken.None);
			Assert.Equal(QuicError.StreamAborted, err);
			Assert.Equal((long) DoQErrorCode.RequestCancelled, appCode);
		}

		Assert.Equal(0, queriesHandled);

		// Stream 2: normal query on the SAME connection MUST succeed
		await using (var s2 = await rawConn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional))
		{
			await s2.WriteAsync(DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0, "ok-after-reset.example")), completeWrites: true);
			var (resp, gotEof, err, _) = await DoQTestHelpers.ReadFramedFromStreamAsync(s2, CancellationToken.None);
			Assert.Null(err);
			Assert.True(gotEof);
			Assert.NotNull(resp);
		}

		Assert.Equal(1, queriesHandled);
		await DoQTestHelpers.WaitUntilAsync(() => serverTransport.CurrentActiveStreams == 0);
	}

	[Fact]
	public async Task Server_ClosesWithExcessiveLoad_WhenCancellationLimitExceeded()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert))
		{
			MaxStreamCancellationsPerConnection = 3
		};
		using var server = new DnsServer(serverTransport);
		server.Start();

		await using var rawConn = await DoQTestHelpers.ConnectRawAsync(serverTransport.LocalEndPoint!);
		for (int i = 0; i < 3; i++)
		{
			await using var s = await rawConn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
			await s.WriteAsync(new byte[] { 0x00, 0x20 }, completeWrites: false);
			s.Abort(QuicAbortDirection.Write, (long) DoQErrorCode.RequestCancelled);
		}

		await DoQTestHelpers.AssertConnectionClosedWithErrorAsync(rawConn, DoQErrorCode.ExcessiveLoad);
	}

	[Fact]
	public async Task Client_TreatsServerStopSendingAsProtocolError()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		var serverOpts = new QuicServerConnectionOptions
		{
			DefaultStreamErrorCode = 0,
			DefaultCloseErrorCode = 0,
			MaxInboundBidirectionalStreams = 16,
			MaxInboundUnidirectionalStreams = 0,
			InitialReceiveWindowSizes = new QuicReceiveWindowSizes
			{
				Connection = 65536,
				RemotelyInitiatedBidirectionalStream = 1024
			},
			ServerAuthenticationOptions = DoQTestHelpers.CreateServerSslOptions(cert)
		};
		await using var listener = await QuicListener.ListenAsync(new QuicListenerOptions
		{
			ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
			ApplicationProtocols = new List<SslApplicationProtocol> { new("doq") },
			ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(serverOpts)
		});

		var serverTask = Task.Run(async () =>
		{
			await using var sc = await listener.AcceptConnectionAsync();
			await using var s = await sc.AcceptInboundStreamAsync();
			// Server aborts reading (STOP_SENDING) instead of reading query!
			s.Abort(QuicAbortDirection.Read, (long) DoQErrorCode.InternalError);
			await DoQTestHelpers.AssertConnectionClosedWithErrorAsync(sc, DoQErrorCode.ProtocolError);
		});

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), listener.LocalEndPoint.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 1000);

		// Send huge query or normal query; wait until client observes STOP_SENDING or EOF
		var opts = new DnsQueryOptions { EDnsOptions = new OptRecord(4096, new UnknownOption((EDnsOptionType) 65001, new byte[60000])) };
		var res = await client.ResolveAsync(DomainName.Parse("stop-sending.example"), RecordType.A, options: opts);
		Assert.Null(res);
		await serverTask;
	}

	[Fact]
	public async Task Server_RefuseConnect_EmitsResetStreamInternalError_InsteadOfEmptyFin_AndDoesNotLeakStreams()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var server = new DnsServer(serverTransport);
		server.ClientConnected += (_, e) =>
		{
			e.RefuseConnect = true;
			return Task.CompletedTask;
		};
		server.Start();

		await using var rawConn = await DoQTestHelpers.ConnectRawAsync(serverTransport.LocalEndPoint!);
		await using var s = await rawConn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
		await s.WriteAsync(DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0)), completeWrites: true);

		var (_, _, err, appCode) = await DoQTestHelpers.ReadFramedFromStreamAsync(s, CancellationToken.None);
		Assert.Equal(QuicError.StreamAborted, err);
		Assert.Equal((long) DoQErrorCode.InternalError, appCode);
		await DoQTestHelpers.WaitUntilAsync(() => serverTransport.CurrentActiveStreams == 0);
	}

	[Theory]
	[InlineData((long) DoQErrorCode.InternalError)]
	[InlineData((long) DoQErrorCode.ErrorReserved)]
	[InlineData(0x40L)]
	[InlineData(0x12345678L)]
	public async Task Client_HandlesServerResetStreamWithReservedOrUnknownErrorCodes_WithoutPoisoningHealthyPool(long serverResetCode)
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		var serverOpts = new QuicServerConnectionOptions
		{
			DefaultStreamErrorCode = 0,
			DefaultCloseErrorCode = 0,
			MaxInboundBidirectionalStreams = 16,
			MaxInboundUnidirectionalStreams = 0,
			ServerAuthenticationOptions = DoQTestHelpers.CreateServerSslOptions(cert)
		};
		await using var listener = await QuicListener.ListenAsync(new QuicListenerOptions
		{
			ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
			ApplicationProtocols = new List<SslApplicationProtocol> { new("doq") },
			ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(serverOpts)
		});

		var serverTask = Task.Run(async () =>
		{
			await using var sc = await listener.AcceptConnectionAsync();

			// Stream 1: partial bytes + RESET_STREAM with custom error code
			await using (var s1 = await sc.AcceptInboundStreamAsync())
			{
				_ = await DoQTestHelpers.ReadFramedFromStreamAsync(s1, CancellationToken.None);
				await s1.WriteAsync(new byte[] { 0x00, 0x20 }, completeWrites: false);
				s1.Abort(QuicAbortDirection.Write, serverResetCode);
			}

			// Stream 2: normal response succeeds on the SAME connection
			await using (var s2 = await sc.AcceptInboundStreamAsync())
			{
				_ = await DoQTestHelpers.ReadFramedFromStreamAsync(s2, CancellationToken.None);
				await s2.WriteAsync(DoQTestHelpers.Frame(DoQTestHelpers.BuildResponseWireBytes(0, "after-reset.example")), completeWrites: true);
			}
		});

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), listener.LocalEndPoint.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 2000);

		var first = await client.ResolveAsync(DomainName.Parse("reset-stream.example"), RecordType.A);
		Assert.Null(first);

		var second = await client.ResolveAsync(DomainName.Parse("after-reset.example"), RecordType.A);
		Assert.NotNull(second);
		Assert.Equal(ReturnCode.NoError, second.ReturnCode);

		await serverTask;
	}

	[Fact]
	public async Task Client_ClosesConnection_WhenExcessiveUnsolicitedResetsReceived()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		var serverOpts = new QuicServerConnectionOptions
		{
			DefaultStreamErrorCode = 0,
			DefaultCloseErrorCode = 0,
			MaxInboundBidirectionalStreams = 16,
			MaxInboundUnidirectionalStreams = 0,
			ServerAuthenticationOptions = DoQTestHelpers.CreateServerSslOptions(cert)
		};
		await using var listener = await QuicListener.ListenAsync(new QuicListenerOptions
		{
			ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
			ApplicationProtocols = new List<SslApplicationProtocol> { new("doq") },
			ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(serverOpts)
		});

		int acceptedStreams = 0;
		var serverTask = Task.Run(async () =>
		{
			await using var sc = await listener.AcceptConnectionAsync();
			for (int i = 0; i < 3; i++)
			{
				await using var s = await sc.AcceptInboundStreamAsync();
				acceptedStreams++;
				_ = await DoQTestHelpers.ReadFramedFromStreamAsync(s, CancellationToken.None);
				s.Abort(QuicAbortDirection.Write, (long) DoQErrorCode.InternalError);
			}

			await DoQTestHelpers.AssertConnectionClosedWithErrorAsync(sc, DoQErrorCode.ProtocolError);
		});

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), listener.LocalEndPoint.Port)
		{
			MaxUnsolicitedStreamResetsPerConnection = 3
		};
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 2000);

		for (int i = 0; i < 3; i++)
		{
			var r = await client.ResolveAsync(DomainName.Parse($"reset-{i}.example"), RecordType.A);
			Assert.Null(r);
		}

		await serverTask;
		Assert.Equal(3, acceptedStreams);
	}

	[Fact]
	public async Task Server_HandlesPostFinStopSending_AndLimitsExcessivePostFinCancellations()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert))
		{
			MaxStreamCancellationsPerConnection = 2
		};
		using var server = new DnsServer(serverTransport);

		var handlerGates = new List<TaskCompletionSource>();
		server.QueryReceived += async (_, e) =>
		{
			var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
			lock (handlerGates) handlerGates.Add(tcs);
			await tcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
			var resp = ((DnsMessage) e.Query).CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			e.Response = resp;
		};
		server.Start();

		await using var rawConn = await DoQTestHelpers.ConnectRawAsync(serverTransport.LocalEndPoint!);
		for (int i = 0; i < 2; i++)
		{
			await using var s = await rawConn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
			await s.WriteAsync(DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0, $"postfin-{i}.example")), completeWrites: true);
			s.Abort(QuicAbortDirection.Read, (long) DoQErrorCode.RequestCancelled);
		}

		// Wait until server entered both handlers, then unblock writes so SendAsync observes StreamAborted
		await DoQTestHelpers.WaitUntilAsync(() => { lock (handlerGates) return handlerGates.Count == 2; });
		lock (handlerGates)
		{
			foreach (var g in handlerGates)
				g.TrySetResult();
		}

		await DoQTestHelpers.AssertConnectionClosedWithErrorAsync(rawConn, DoQErrorCode.ExcessiveLoad);
		await DoQTestHelpers.WaitUntilAsync(() => serverTransport.CurrentActiveStreams == 0);
	}

	[Fact]
	public async Task MalformedDnsRData_TriggersProtocolError_OnBothServerAndClient()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();

		// 1) Client sends corrupt RDLENGTH in A-record -> Server closes connection with DOQ_PROTOCOL_ERROR
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var server = new DnsServer(serverTransport);
		int serverHandled = 0;
		server.QueryReceived += (_, _) =>
		{
			Interlocked.Increment(ref serverHandled);
			return Task.CompletedTask;
		};
		server.Start();

		await using (var rawConn = await DoQTestHelpers.ConnectRawAsync(serverTransport.LocalEndPoint!))
		{
			await using var s = await rawConn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
			await s.WriteAsync(DoQTestHelpers.Frame(DoQTestHelpers.BuildMalformedRDataQueryBytes()), completeWrites: true);
			await DoQTestHelpers.AssertConnectionClosedWithErrorAsync(rawConn, DoQErrorCode.ProtocolError);
		}
		Assert.Equal(0, serverHandled);

		// 2) Server sends corrupt RDLENGTH in A-record -> Client closes connection with DOQ_PROTOCOL_ERROR
		var serverOpts = new QuicServerConnectionOptions
		{
			DefaultStreamErrorCode = 0,
			DefaultCloseErrorCode = 0,
			MaxInboundBidirectionalStreams = 16,
			MaxInboundUnidirectionalStreams = 0,
			ServerAuthenticationOptions = DoQTestHelpers.CreateServerSslOptions(cert)
		};
		await using var listener = await QuicListener.ListenAsync(new QuicListenerOptions
		{
			ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
			ApplicationProtocols = new List<SslApplicationProtocol> { new("doq") },
			ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(serverOpts)
		});

		var rawServerTask = Task.Run(async () =>
		{
			await using var sc = await listener.AcceptConnectionAsync();
			await using var s = await sc.AcceptInboundStreamAsync();
			_ = await DoQTestHelpers.ReadFramedFromStreamAsync(s, CancellationToken.None);
			await s.WriteAsync(DoQTestHelpers.Frame(DoQTestHelpers.BuildMalformedRDataResponseBytes()), completeWrites: true);
			await DoQTestHelpers.AssertConnectionClosedWithErrorAsync(sc, DoQErrorCode.ProtocolError);
		});

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), listener.LocalEndPoint.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 2000);
		Assert.Null(await client.ResolveAsync(DomainName.Parse("bad-rdata.example"), RecordType.A));
		await rawServerTask;
	}

	[Fact]
	public async Task EnablePaddingFalse_DoesNotInjectPaddingOptionOnWire()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert))
		{
			EnablePadding = false
		};
		using var server = new DnsServer(serverTransport);
		server.QueryReceived += (_, e) =>
		{
			var q = (DnsMessage) e.Query;
			var resp = q.CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			resp.AnswerRecords.Add(new ARecord(q.Questions[0].Name, 60, IPAddress.Loopback));
			e.Response = resp;
			return Task.CompletedTask;
		};
		server.Start();

		await using var rawConn = await DoQTestHelpers.ConnectRawAsync(serverTransport.LocalEndPoint!);
		await using var s = await rawConn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
		await s.WriteAsync(DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0, "nopad.example")), completeWrites: true);
		var (respPayload, gotEof, err, _) = await DoQTestHelpers.ReadFramedFromStreamAsync(s, CancellationToken.None);
		Assert.Null(err);
		Assert.True(gotEof);
		Assert.NotNull(respPayload);
		Assert.True(respPayload.Length < 100);
		var parsed = DnsMessageBase.CreateByFlag(respPayload, null, null);
		Assert.False(parsed.IsEDnsEnabled);
	}

	// =========================================================================
	// 6. PADDING WIRE VERIFICATION (RFC 9250 §5.4, RFC 7830, RFC 8467)
	// =========================================================================

	[Fact]
	public async Task WirePadding_ClientPadsQueriesTo128_ServerPadsResponsesTo468_AndPreservesEdnsOptions()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();

		// 1) Client -> Raw Server (inspect query wire bytes)
		var serverOpts = new QuicServerConnectionOptions
		{
			DefaultStreamErrorCode = 0,
			DefaultCloseErrorCode = 0,
			MaxInboundBidirectionalStreams = 16,
			MaxInboundUnidirectionalStreams = 0,
			ServerAuthenticationOptions = DoQTestHelpers.CreateServerSslOptions(cert)
		};
		await using var rawListener = await QuicListener.ListenAsync(new QuicListenerOptions
		{
			ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
			ApplicationProtocols = new List<SslApplicationProtocol> { new("doq") },
			ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(serverOpts)
		});

		byte[]? receivedQueryWire = null;
		var rawServerTask = Task.Run(async () =>
		{
			await using var sc = await rawListener.AcceptConnectionAsync();
			await using var s = await sc.AcceptInboundStreamAsync();
			(receivedQueryWire, _, _, _) = await DoQTestHelpers.ReadFramedFromStreamAsync(s, CancellationToken.None);
			// Send response with non-zero padding bytes (toleration per RFC 7830)
			byte[] nonZeroPad = { 0xAA, 0xBB, 0xCC, 0xDD };
			var respWire = DoQTestHelpers.BuildResponseWireBytes(0, "pad.example", edns: new OptRecord(4096, new PaddingOption(nonZeroPad)));
			await s.WriteAsync(DoQTestHelpers.Frame(respWire), completeWrites: true);
		});

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), rawListener.LocalEndPoint.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport });
		var qOpts = new DnsQueryOptions
		{
			EDnsOptions = new OptRecord(512, new NsIdOption(new byte[] { 1, 2, 3, 4 })) { IsDnsSecOk = true }
		};
		var cResp = await client.ResolveAsync(DomainName.Parse("pad.example"), RecordType.A, options: qOpts);
		Assert.NotNull(cResp);
		await rawServerTask;

		Assert.NotNull(receivedQueryWire);
		Assert.Equal(0, receivedQueryWire.Length % 128);
		var parsedQuery = Assert.IsType<DnsMessage>(DnsMessageBase.CreateByFlag(receivedQueryWire, null, null));
		Assert.Equal(0, parsedQuery.TransactionID);
		Assert.True(parsedQuery.IsDnsSecOk);
		Assert.Single(parsedQuery.EDnsOptions!.Options.OfType<NsIdOption>());
		Assert.Single(parsedQuery.EDnsOptions!.Options.OfType<PaddingOption>());

		// 2) Raw Client -> ServerTransport (inspect NXDOMAIN / SERVFAIL response wire bytes)
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var dnsServer = new DnsServer(serverTransport);
		dnsServer.QueryReceived += (_, e) =>
		{
			var resp = ((DnsMessage) e.Query).CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NxDomain;
			e.Response = resp;
			return Task.CompletedTask;
		};
		dnsServer.Start();

		await using var rawClient = await DoQTestHelpers.ConnectRawAsync(serverTransport.LocalEndPoint!);
		await using var sOut = await rawClient.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
		await sOut.WriteAsync(DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0, "nx.example")), completeWrites: true);
		var (respPayload, gotEof, err, _) = await DoQTestHelpers.ReadFramedFromStreamAsync(sOut, CancellationToken.None);
		Assert.Null(err);
		Assert.True(gotEof);
		Assert.NotNull(respPayload);
		Assert.Equal(0, respPayload.Length % 468);
		var parsedResp = DnsMessageBase.CreateByFlag(respPayload, null, null);
		Assert.Equal(ReturnCode.NxDomain, parsedResp.ReturnCode);
		Assert.Single(parsedResp.EDnsOptions!.Options.OfType<PaddingOption>());
	}

	[Fact]
	public async Task ServerAndClient_ForceTls13_EvenWhenCallerSuppliesTls12Options_WithoutMutatingCallerOptions()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();

		var serverSsl = DoQTestHelpers.CreateServerSslOptions(cert);
		serverSsl.EnabledSslProtocols = SslProtocols.Tls12;

		var clientSsl = DoQTestHelpers.CreateClientSslOptions();
		clientSsl.EnabledSslProtocols = SslProtocols.Tls12;

		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), serverSsl);
		using var dnsServer = new DnsServer(serverTransport);
		dnsServer.QueryReceived += (_, e) =>
		{
			var resp = ((DnsMessage) e.Query).CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			resp.AnswerRecords.Add(new ARecord(((DnsMessage) e.Query).Questions[0].Name, 60, IPAddress.Parse("192.0.2.85")));
			e.Response = resp;
			return Task.CompletedTask;
		};
		dnsServer.Start();

		// Caller SSL option objects must stay untouched
		Assert.Equal(SslProtocols.Tls12, serverSsl.EnabledSslProtocols);

		using var clientTransport = new QuicClientTransport(clientSsl, serverTransport.LocalEndPoint!.Port);
		Assert.Equal(SslProtocols.Tls12, clientSsl.EnabledSslProtocols);

		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 5000);
		var res = await client.ResolveAsync(DomainName.Parse("tls13-forced.example"), RecordType.A);
		Assert.NotNull(res);
		Assert.Equal(ReturnCode.NoError, res.ReturnCode);
		Assert.Equal(IPAddress.Parse("192.0.2.85"), Assert.Single(res.AnswerRecords.OfType<ARecord>()).Address);
	}

	[Fact]
	public async Task Server_ReportsAcceptAndHandshakeExceptions_ViaTransportEventAndDnsServerExceptionThrown()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		var serverSsl = DoQTestHelpers.CreateServerSslOptions(cert);
		// Require client cert on handshake, then connect without one so TLS handshake fails inside AcceptConnectionAsync
		serverSsl.ClientCertificateRequired = true;
		serverSsl.RemoteCertificateValidationCallback = (_, _, _, _) => false;

		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), serverSsl);
		using var dnsServer = new DnsServer(serverTransport);

		Exception? transportException = null;
		Exception? serverException = null;

		serverTransport.AcceptException += (_, e) => Interlocked.CompareExchange(ref transportException, e.Exception, null);
		dnsServer.ExceptionThrown += (_, e) =>
		{
			Interlocked.CompareExchange(ref serverException, e.Exception, null);
			return Task.CompletedTask;
		};
		dnsServer.QueryReceived += (_, e) =>
		{
			var resp = ((DnsMessage) e.Query).CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			e.Response = resp;
			return Task.CompletedTask;
		};
		dnsServer.Start();

		await Assert.ThrowsAnyAsync<Exception>(async () =>
		{
			await using var badConn = await DoQTestHelpers.ConnectRawAsync(serverTransport.LocalEndPoint!);
			// Complete TLS post-handshake wait if MsQuic delays alert delivery onto first stream write
			await using var s = await badConn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
			await s.WriteAsync(new byte[] { 0x00, 0x01 }, completeWrites: true);
		});

		await DoQTestHelpers.WaitUntilAsync(() =>
			Volatile.Read(ref transportException) != null &&
			Volatile.Read(ref serverException) != null);

		Assert.NotNull(Volatile.Read(ref transportException));
		Assert.Same(Volatile.Read(ref transportException), Volatile.Read(ref serverException));

		// Even after failed handshakes, accept loop remains healthy
		await Assert.ThrowsAnyAsync<Exception>(async () =>
		{
			await using var badConn2 = await DoQTestHelpers.ConnectRawAsync(serverTransport.LocalEndPoint!);
			await using var s2 = await badConn2.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
			await s2.WriteAsync(new byte[] { 0x00, 0x01 }, completeWrites: true);
		});
	}
}
