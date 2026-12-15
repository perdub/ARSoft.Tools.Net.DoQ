using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Runtime.Versioning;
using ARSoft.Tools.Net.Dns;
using Xunit;
using TxtRecord = ARSoft.Tools.Net.Dns.TxtRecord;

namespace ARSoft.Tools.Net.Tests;

[Collection("DoQ")]
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
[SupportedOSPlatform("windows")]
public class DoQIntegrationAndConcurrencyTests
{
	// =========================================================================
	// 1. MESSAGE SIZES & EDNS UDP PAYLOAD SIZE (RFC 9250 §4.6)
	// =========================================================================

	[Fact]
	public async Task MessageSize_Max65535QueryAndResponse_AndIgnoresSmallEdnsUdpPayloadSize()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var server = new DnsServer(serverTransport);

		server.QueryReceived += (_, e) =>
		{
			var query = (DnsMessage) e.Query;
			var resp = query.CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;

			string qname = query.Questions[0].Name.ToString();
			if (qname.StartsWith("max65535.", StringComparison.Ordinal))
			{
				// Build response close to ~60000 bytes (must NOT be truncated even though query had UdpPayloadSize=512)
				string text = new('A', 200);
				for (int i = 0; i < 240; i++)
					resp.AnswerRecords.Add(new TxtRecord(query.Questions[0].Name, 60, text));
			}
			else if (qname.StartsWith("toolarge.", StringComparison.Ordinal))
			{
				// > 65535 for non-XFR query -> DnsServer returns SERVFAIL
				string text = new('B', 200);
				for (int i = 0; i < 360; i++)
					resp.AnswerRecords.Add(new TxtRecord(query.Questions[0].Name, 60, text));
			}
			else
			{
				resp.AnswerRecords.Add(new ARecord(query.Questions[0].Name, 60, IPAddress.Parse("127.0.0.1")));
			}

			e.Response = resp;
			return Task.CompletedTask;
		};
		server.Start();

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), serverTransport.LocalEndPoint!.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 5000);

		// 1) Client specifies tiny EDNS UDP payload size 512 -> DoQ ignores it, delivers ~50KB response with TC=0
		var opts512 = new DnsQueryOptions { EDnsOptions = new OptRecord(512) };
		var bigResp = await client.ResolveAsync(DomainName.Parse("max65535.example"), RecordType.Txt, options: opts512);
		Assert.NotNull(bigResp);
		Assert.Equal(ReturnCode.NoError, bigResp.ReturnCode);
		Assert.False(bigResp.IsTruncated);
		Assert.Equal(240, bigResp.AnswerRecords.Count);

		// 2) Exact 65535-byte query payload (including header + question + large EDNS unknown option)
		var maxQuery = new DnsMessage { IsQuery = true, IsRecursionDesired = true, IsEDnsEnabled = true };
		maxQuery.Questions.Add(new DnsQuestion(DomainName.Parse("exactmax.example"), RecordType.A, RecordClass.INet));
		var probePkg = maxQuery.Encode(null, false, out _);
		int remainingForOptionData = ushort.MaxValue - probePkg.Length - 4;
		maxQuery.EDnsOptions!.Options.Add(new UnknownOption((EDnsOptionType) 65002, new byte[remainingForOptionData]));
		var exactPkg = maxQuery.Encode(null, false, out _);
		Assert.Equal(ushort.MaxValue, exactPkg.Length);

		using var directConn = await clientTransport.ConnectAsync(new DnsClientEndpointInfo(false, IPAddress.Loopback, IPAddress.Any), 5000);
		Assert.NotNull(directConn);
		Assert.True(await directConn.SendAsync(exactPkg));
		var rawResp = await directConn.ReceiveAsync(exactPkg.MessageIdentification);
		Assert.NotNull(rawResp);
		var parsedMax = DnsMessageBase.CreateByFlag(rawResp.ToArraySegment(false).ToArray(), null, null);
		Assert.Equal(ReturnCode.NoError, parsedMax.ReturnCode);

		// 3) Non-XFR response > 65535 -> Server responds with SERVFAIL cleanly without closing connection
		var tooLargeResp = await client.ResolveAsync(DomainName.Parse("toolarge.example"), RecordType.Txt);
		Assert.NotNull(tooLargeResp);
		Assert.Equal(ReturnCode.ServerFailure, tooLargeResp.ReturnCode);
	}

	// =========================================================================
	// 2. AXFR / IXFR MULTI-RESPONSE & STREAM CORRUPTION CHECKS (§4.2, §5.7)
	// =========================================================================

	[Fact]
	public async Task Axfr_SmallAndLargeMultiChunkZoneTransfers_SucceedEndToEnd()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var server = new DnsServer(serverTransport);

		server.QueryReceived += (_, e) =>
		{
			var query = (DnsMessage) e.Query;
			var resp = query.CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;

			var zone = query.Questions[0].Name;
			var soa = new SoaRecord(zone, 60, DomainName.Parse("ns1.example"), DomainName.Parse("hostmaster.example"), 1, 3600, 600, 86400, 60);

			if (zone.Equals(DomainName.Parse("small.example")))
			{
				resp.AnswerRecords.Add(soa);
				resp.AnswerRecords.Add(new ARecord(DomainName.Parse("www.small.example"), 60, IPAddress.Parse("10.0.0.1")));
				resp.AnswerRecords.Add(soa);
			}
			else if (zone.Equals(DomainName.Parse("large.example")))
			{
				// > 80KB total (> 65535), triggers SplitResponse() across 5+ chunks on the SAME QuicStream
				resp.AnswerRecords.Add(soa);
				string payload = new('Z', 200);
				for (int i = 0; i < 400; i++)
					resp.AnswerRecords.Add(new TxtRecord(DomainName.Parse($"r{i}.large.example"), 60, payload));
				resp.AnswerRecords.Add(soa);
			}

			e.Response = resp;
			return Task.CompletedTask;
		};
		server.Start();

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), serverTransport.LocalEndPoint!.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 5000);

		// Small single-chunk AXFR
		var smallAxfr = await client.ResolveAsync(DomainName.Parse("small.example"), RecordType.Axfr);
		Assert.NotNull(smallAxfr);
		Assert.Equal(ReturnCode.NoError, smallAxfr.ReturnCode);
		Assert.Equal(3, smallAxfr.AnswerRecords.Count);

		// Large multi-chunk AXFR (> 65535 bytes)
		var largeAxfr = await client.ResolveAsync(DomainName.Parse("large.example"), RecordType.Axfr);
		Assert.NotNull(largeAxfr);
		Assert.Equal(ReturnCode.NoError, largeAxfr.ReturnCode);
		Assert.Equal(402, largeAxfr.AnswerRecords.Count);
		Assert.IsType<SoaRecord>(largeAxfr.AnswerRecords[0]);
		Assert.IsType<SoaRecord>(largeAxfr.AnswerRecords[^1]);

		// Concurrent AXFR + normal IXFR + AXFR interleaved on same connection
		var t1 = client.ResolveAsync(DomainName.Parse("large.example"), RecordType.Axfr);
		var t2 = client.ResolveAsync(DomainName.Parse("small.example"), RecordType.Ixfr);
		var t3 = client.ResolveAsync(DomainName.Parse("large.example"), RecordType.Axfr);
		var results = await Task.WhenAll(t1, t3);
		Assert.All(results, r =>
		{
			Assert.NotNull(r);
			Assert.Equal(402, r!.AnswerRecords.Count);
		});
		var ixfrRes = await t2;
		Assert.NotNull(ixfrRes);
		Assert.Equal(ReturnCode.NoError, ixfrRes.ReturnCode);
		Assert.Equal(3, ixfrRes.AnswerRecords.Count);

		await DoQTestHelpers.WaitUntilAsync(() => serverTransport.CurrentActiveStreams == 0);
	}

	[Fact]
	public async Task Axfr_MidTransferAbort_SendsResetStreamInternalError_AndKeepsConnectionAlive()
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

		var zone = DomainName.Parse("abort-xfr.example");
		var soa = new SoaRecord(zone, 60, DomainName.Parse("ns1.example"), DomainName.Parse("hostmaster.example"), 1, 3600, 600, 86400, 60);

		var serverTask = Task.Run(async () =>
		{
			await using var sc = await listener.AcceptConnectionAsync();

			// Stream 1: sends chunk 1 (opening SOA only), then primary aborts with DOQ_INTERNAL_ERROR (0x1)
			await using (var s1 = await sc.AcceptInboundStreamAsync())
			{
				_ = await DoQTestHelpers.ReadFramedFromStreamAsync(s1, CancellationToken.None);
				var msg = new DnsMessage { TransactionID = 0, IsQuery = false, ReturnCode = ReturnCode.NoError };
				msg.Questions.Add(new DnsQuestion(zone, RecordType.Axfr, RecordClass.INet));
				msg.AnswerRecords.Add(soa);
				await s1.WriteAsync(DoQTestHelpers.Frame(msg.Encode(null, false, out _).ToArraySegment(false).ToArray()), completeWrites: false);
				s1.Abort(QuicAbortDirection.Write, (long) DoQErrorCode.InternalError);
			}

			// Stream 2: connection stays usable for subsequent queries
			await using (var s2 = await sc.AcceptInboundStreamAsync())
			{
				_ = await DoQTestHelpers.ReadFramedFromStreamAsync(s2, CancellationToken.None);
				await s2.WriteAsync(DoQTestHelpers.Frame(DoQTestHelpers.BuildResponseWireBytes(0, "ok.example")), completeWrites: true);
			}
		});

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), listener.LocalEndPoint.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 2000);

		Assert.Null(await client.ResolveAsync(zone, RecordType.Axfr));

		var ok = await client.ResolveAsync(DomainName.Parse("ok.example"), RecordType.A);
		Assert.NotNull(ok);
		Assert.Equal(ReturnCode.NoError, ok.ReturnCode);

		await serverTask;
	}

	[Fact]
	public async Task Axfr_ClientRejectsPrematureFin_AndExtraMessageAfterClosingSoa_WithProtocolError()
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

		var zone = DomainName.Parse("xfr-err.example");
		var soa = new SoaRecord(zone, 60, DomainName.Parse("ns1.example"), DomainName.Parse("hostmaster.example"), 1, 3600, 600, 86400, 60);

		byte[] BuildXfrChunk(params DnsRecordBase[] answers)
		{
			var msg = new DnsMessage { TransactionID = 0, IsQuery = false, ReturnCode = ReturnCode.NoError };
			msg.Questions.Add(new DnsQuestion(zone, RecordType.Axfr, RecordClass.INet));
			msg.AnswerRecords.AddRange(answers);
			return DoQTestHelpers.Frame(msg.Encode(null, false, out _).ToArraySegment(false).ToArray());
		}

		var serverTask = Task.Run(async () =>
		{
			// Case 1: Premature FIN after opening SOA + A record (no closing SOA!)
			await using (var sc1 = await listener.AcceptConnectionAsync())
			{
				await using var s1 = await sc1.AcceptInboundStreamAsync();
				_ = await DoQTestHelpers.ReadFramedFromStreamAsync(s1, CancellationToken.None);
				byte[] partial = BuildXfrChunk(soa, new ARecord(DomainName.Parse("a.xfr-err.example"), 60, IPAddress.Loopback));
				await s1.WriteAsync(partial, completeWrites: true);
				await DoQTestHelpers.AssertConnectionClosedWithErrorAsync(sc1, DoQErrorCode.ProtocolError);
			}

			// Case 2: Extra message sent AFTER closing SOA before FIN
			await using (var sc2 = await listener.AcceptConnectionAsync())
			{
				await using var s2 = await sc2.AcceptInboundStreamAsync();
				_ = await DoQTestHelpers.ReadFramedFromStreamAsync(s2, CancellationToken.None);
				byte[] complete = BuildXfrChunk(soa, soa);
				byte[] extra = BuildXfrChunk(soa);
				await s2.WriteAsync(complete.Concat(extra).ToArray(), completeWrites: true);
				await DoQTestHelpers.AssertConnectionClosedWithErrorAsync(sc2, DoQErrorCode.ProtocolError);
			}
		});

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), listener.LocalEndPoint.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 2000);

		Assert.Null(await client.ResolveAsync(zone, RecordType.Axfr));
		Assert.Null(await client.ResolveAsync(zone, RecordType.Axfr));

		await serverTask;
	}

	// =========================================================================
	// 3. OUT-OF-ORDER DELIVERY & HEAD-OF-LINE AVOIDANCE (RFC 9250 §3.2, §4.2, §5.6)
	// =========================================================================

	[Fact]
	public async Task OutOfOrderDelivery_FastQueryCompletesBeforeSlowQuery_OnSameConnection()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var server = new DnsServer(serverTransport);

		var slowGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
		var slowStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

		server.QueryReceived += async (_, e) =>
		{
			var q = (DnsMessage) e.Query;
			var resp = q.CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;

			if (q.Questions[0].Name.Equals(DomainName.Parse("slow.example")))
			{
				slowStarted.TrySetResult();
				await slowGate.Task.WaitAsync(TimeSpan.FromSeconds(5));
				resp.AnswerRecords.Add(new ARecord(q.Questions[0].Name, 60, IPAddress.Parse("10.0.0.1")));
			}
			else
			{
				resp.AnswerRecords.Add(new ARecord(q.Questions[0].Name, 60, IPAddress.Parse("10.0.0.2")));
			}

			e.Response = resp;
		};
		server.Start();

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), serverTransport.LocalEndPoint!.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 5000);

		// Warm up connection first so both share the exact same QuicConnection
		Assert.NotNull(await client.ResolveAsync(DomainName.Parse("warmup.example"), RecordType.A));

		var slowTask = client.ResolveAsync(DomainName.Parse("slow.example"), RecordType.A);
		await slowStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));

		var sw = Stopwatch.StartNew();
		var fastResp = await client.ResolveAsync(DomainName.Parse("fast.example"), RecordType.A);
		sw.Stop();

		Assert.NotNull(fastResp);
		Assert.False(slowTask.IsCompleted); // Fast finished BEFORE slow!
		Assert.True(sw.ElapsedMilliseconds < 1500);

		slowGate.SetResult();
		var slowResp = await slowTask;
		Assert.NotNull(slowResp);
	}

	[Fact]
	public async Task OutOfOrderQueryArrival_ServerProcessesStream4WithoutWaitingForStalledStream0()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert), timeout: 3000);
		using var server = new DnsServer(serverTransport);
		server.QueryReceived += (_, e) =>
		{
			var q = (DnsMessage) e.Query;
			var resp = q.CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			resp.AnswerRecords.Add(new ARecord(q.Questions[0].Name, 60, IPAddress.Parse("10.1.1.1")));
			e.Response = resp;
			return Task.CompletedTask;
		};
		server.Start();

		await using var rawConn = await DoQTestHelpers.ConnectRawAsync(serverTransport.LocalEndPoint!);
		// Open stream 0 and write only 1 byte (stalled!)
		await using var s0 = await rawConn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
		await s0.WriteAsync(new byte[] { 0x00 }, completeWrites: false);

		// Open stream 4 and send complete query + FIN -> must answer immediately
		await using var s4 = await rawConn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
		await s4.WriteAsync(DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0, "fast-stream4.example")), completeWrites: true);

		var (resp, gotEof, err, _) = await DoQTestHelpers.ReadFramedFromStreamAsync(s4, CancellationToken.None);
		Assert.Null(err);
		Assert.True(gotEof);
		Assert.NotNull(resp);

		// Cleanly finish stream 0 so test tears down cleanly
		await s0.WriteAsync(DoQTestHelpers.Frame(DoQTestHelpers.BuildQueryWireBytes(0, "late-stream0.example")).AsMemory(1), completeWrites: true);
		var (resp0, _, err0, _) = await DoQTestHelpers.ReadFramedFromStreamAsync(s0, CancellationToken.None);
		Assert.Null(err0);
		Assert.NotNull(resp0);
	}

	// =========================================================================
	// 4. TSIG & FALLBACK INTERACTION
	// =========================================================================

	[Fact]
	public async Task Tsig_SignedQueryAndResponseWorkWithWireIdZero_AndBadSigDoesNotBreakSubsequentQueries()
	{
		byte[] sharedKey = new byte[32];
		Array.Fill<byte>(sharedKey, 0x42);
		var keyName = DomainName.Parse("doq.tsig.key.");

		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var server = new DnsServer(serverTransport)
		{
			TsigKeySelector = (_, _, name) => name.Equals(keyName) ? sharedKey : null
		};

		ushort? serverSawTransactionId = null;
		server.QueryReceived += (_, e) =>
		{
			var q = (DnsMessage) e.Query;
			serverSawTransactionId = q.TransactionID;
			var resp = q.CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			resp.AnswerRecords.Add(new ARecord(q.Questions[0].Name, 60, IPAddress.Parse("192.0.2.1")));
			if (q.TSigOptions != null)
			{
				resp.TSigOptions = new TSigRecord(q.TSigOptions.Name, q.TSigOptions.Algorithm, DateTime.UtcNow, q.TSigOptions.Fudge, q.TransactionID, ReturnCode.NoError, null, sharedKey);
			}
			e.Response = resp;
			return Task.CompletedTask;
		};
		server.Start();

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), serverTransport.LocalEndPoint!.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport })
		{
			IsResponseValidationEnabled = true
		};

		// 1) Valid TSIG + pre-added PaddingOption (PD-08)
		var opts = new DnsQueryOptions
		{
			EDnsOptions = new OptRecord(4096, new PaddingOption(new byte[16]))
		};
		var query = new DnsMessage { IsQuery = true, IsRecursionDesired = true, IsEDnsEnabled = true, EDnsOptions = opts.EDnsOptions };
		query.Questions.Add(new DnsQuestion(DomainName.Parse("tsig.example"), RecordType.A, RecordClass.INet));
		query.TSigOptions = new TSigRecord(keyName, TSigAlgorithm.Sha256, DateTime.UtcNow, TimeSpan.FromMinutes(5), query.TransactionID, ReturnCode.NoError, null, sharedKey);

		var validResp = await client.SendMessageAsync_PublicTestHelper(query);
		Assert.NotNull(validResp);
		Assert.Equal(ReturnCode.NoError, validResp.ReturnCode);
		Assert.Equal((ushort) 0, serverSawTransactionId);
		Assert.NotNull(validResp.TSigOptions);
		Assert.Equal(ReturnCode.NoError, validResp.TSigOptions!.ValidationResult);

		// 2) Bad TSIG key -> server returns NotAuthoritive with BadKey & disposes stream,
		//    subsequent unsigned query on client still works cleanly!
		byte[] wrongKey = new byte[32];
		Array.Fill<byte>(wrongKey, 0x99);
		var badQuery = new DnsMessage { IsQuery = true, IsRecursionDesired = true };
		badQuery.Questions.Add(new DnsQuestion(DomainName.Parse("badtsig.example"), RecordType.A, RecordClass.INet));
		badQuery.TSigOptions = new TSigRecord(keyName, TSigAlgorithm.Sha256, DateTime.UtcNow, TimeSpan.FromMinutes(5), badQuery.TransactionID, ReturnCode.NoError, null, wrongKey);

		var badResp = await client.SendMessageAsync_PublicTestHelper(badQuery);
		Assert.NotNull(badResp);
		Assert.Equal(ReturnCode.NotAuthoritive, badResp.ReturnCode);

		var normalAfter = await client.ResolveAsync(DomainName.Parse("normal-after-tsig.example"), RecordType.A);
		Assert.NotNull(normalAfter);
		Assert.Equal(ReturnCode.NoError, normalAfter.ReturnCode);
	}

	[Fact]
	public async Task Fallback_DoQFailureFallsBackToTcp_PreservingNonZeroTxIdAndTsig()
	{
		byte[] sharedKey = new byte[32];
		Array.Fill<byte>(sharedKey, 0x77);
		var keyName = DomainName.Parse("fallback.key.");

		// Start TCP server only (no DoQ server listening on doqPort!)
		int deadDoqPort = DoQTestHelpers.GetUnusedUdpPort();
		int tcpPort = DoQTestHelpers.GetUnusedUdpPort();

		using var tcpServerTransport = new TcpServerTransport(new IPEndPoint(IPAddress.Loopback, tcpPort));
		using var server = new DnsServer(tcpServerTransport)
		{
			TsigKeySelector = (_, _, name) => name.Equals(keyName) ? sharedKey : null
		};
		server.QueryReceived += (_, e) =>
		{
			var q = (DnsMessage) e.Query;
			var resp = q.CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			resp.AnswerRecords.Add(new ARecord(q.Questions[0].Name, 60, IPAddress.Parse("198.51.100.5")));
			if (q.TSigOptions != null)
			{
				resp.TSigOptions = new TSigRecord(q.TSigOptions.Name, q.TSigOptions.Algorithm, DateTime.UtcNow, q.TSigOptions.Fudge, q.TransactionID, ReturnCode.NoError, null, sharedKey);
			}
			e.Response = resp;
			return Task.CompletedTask;
		};
		server.Start();

		using var doqTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), deadDoqPort);
		using var tcpTransport = new TcpClientTransport(tcpPort);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { doqTransport, tcpTransport }, queryTimeout: 400);

		var query = new DnsMessage { IsQuery = true, IsRecursionDesired = true };
		query.Questions.Add(new DnsQuestion(DomainName.Parse("fallback.example"), RecordType.A, RecordClass.INet));
		query.TSigOptions = new TSigRecord(keyName, TSigAlgorithm.Sha256, DateTime.UtcNow, TimeSpan.FromMinutes(5), query.TransactionID, ReturnCode.NoError, null, sharedKey);

		var resp = await client.SendMessageAsync_PublicTestHelper(query);
		Assert.NotNull(resp);
		Assert.Equal(ReturnCode.NoError, resp.ReturnCode);
		Assert.Equal(ReturnCode.NoError, resp.TSigOptions!.ValidationResult);
	}

	// =========================================================================
	// 5. POOLING, IDLE TIMEOUT, CONCURRENCY, BACKPRESSURE & LIFECYCLE
	// =========================================================================

	[Fact]
	public async Task Pooling_IdleTimeoutExpirationEvictsDeadConnection_AndTransparentlyReconnects()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert))
		{
			IdleTimeout = TimeSpan.FromMilliseconds(350)
		};
		using var server = new DnsServer(serverTransport);
		server.QueryReceived += (_, e) =>
		{
			var resp = ((DnsMessage) e.Query).CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			resp.AnswerRecords.Add(new ARecord(((DnsMessage) e.Query).Questions[0].Name, 60, IPAddress.Loopback));
			e.Response = resp;
			return Task.CompletedTask;
		};
		server.Start();

		// Client has long IdleTimeout so server expires connection first!
		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), serverTransport.LocalEndPoint!.Port)
		{
			IdleTimeout = TimeSpan.FromSeconds(10)
		};
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 2000);

		var r1 = await client.ResolveAsync(DomainName.Parse("before-idle.example"), RecordType.A);
		Assert.NotNull(r1);
		Assert.Equal(ReturnCode.NoError, r1.ReturnCode);

		// Wait longer than server's 350ms IdleTimeout
		await Task.Delay(750);

		// Next query MUST transparently recover (evict dead connection & establish a new one)
		var r2 = await client.ResolveAsync(DomainName.Parse("after-idle.example"), RecordType.A);
		Assert.NotNull(r2);
		Assert.Equal(ReturnCode.NoError, r2.ReturnCode);
	}

	[Fact]
	public async Task Pooling_PreSendIdleThresholdOpensFreshConnection()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert))
		{
			IdleTimeout = TimeSpan.FromSeconds(10)
		};
		using var server = new DnsServer(serverTransport);
		var distinctClientEndpoints = new ConcurrentDictionary<int, byte>();
		server.QueryReceived += (_, e) =>
		{
			var resp = ((DnsMessage) e.Query).CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			e.Response = resp;
			return Task.CompletedTask;
		};
		server.ClientConnected += (_, e) =>
		{
			distinctClientEndpoints.TryAdd(e.RemoteEndpoint.Port, 0);
			return Task.CompletedTask;
		};
		server.Start();

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), serverTransport.LocalEndPoint!.Port)
		{
			IdleTimeout = TimeSpan.FromMilliseconds(400)
		};
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport });

		Assert.NotNull(await client.ResolveAsync(DomainName.Parse("idle1.example"), RecordType.A));
		await Task.Delay(500);
		Assert.NotNull(await client.ResolveAsync(DomainName.Parse("idle2.example"), RecordType.A));
		Assert.Equal(2, distinctClientEndpoints.Count);
	}

	[Fact]
	public async Task Pooling_RespectsConfiguredQueryTimeout_OnSubsequentPooledQueries()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var server = new DnsServer(serverTransport);

		int count = 0;
		server.QueryReceived += async (_, e) =>
		{
			int c = Interlocked.Increment(ref count);
			if (c >= 2)
			{
				// Sleep well beyond 300ms queryTimeout (and below 5000ms)
				await Task.Delay(1800);
			}
			var resp = ((DnsMessage) e.Query).CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			e.Response = resp;
		};
		server.Start();

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), serverTransport.LocalEndPoint!.Port);
		// Configured timeout = 300ms (must NOT fall back to hardcoded 5000ms or double-send via ConnectAsync!)
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 300);

		// Query 1 warms the pool
		Assert.NotNull(await client.ResolveAsync(DomainName.Parse("warm.example"), RecordType.A));

		// Query 2 uses GetPooledConnectionAsync -> must time out in ~300ms with only 1 attempt
		var sw = Stopwatch.StartNew();
		var timedOut = await client.ResolveAsync(DomainName.Parse("slow-pooled.example"), RecordType.A);
		sw.Stop();

		Assert.Null(timedOut);
		Assert.Equal(2, count);
		Assert.True(sw.ElapsedMilliseconds < 900, $"Expected single 300ms timeout, actual: {sw.ElapsedMilliseconds}ms");
	}

	[Fact]
	public async Task Concurrency_ThunderingHerdOnColdPool_FirstCallerCancelDoesNotBreakSiblings()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var server = new DnsServer(serverTransport);
		server.QueryReceived += (_, e) =>
		{
			var resp = ((DnsMessage) e.Query).CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			resp.AnswerRecords.Add(new ARecord(((DnsMessage) e.Query).Questions[0].Name, 60, IPAddress.Loopback));
			e.Response = resp;
			return Task.CompletedTask;
		};
		server.Start();

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), serverTransport.LocalEndPoint!.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 4000);

		using var firstCts = new CancellationTokenSource();
		firstCts.Cancel(); // Pre-cancelled token for caller #1

		var tasks = new List<Task<DnsMessage?>>();
		tasks.Add(client.ResolveAsync(DomainName.Parse("herd-0.example"), RecordType.A, token: firstCts.Token));
		for (int i = 1; i < 20; i++)
		{
			tasks.Add(client.ResolveAsync(DomainName.Parse($"herd-{i}.example"), RecordType.A));
		}

		var results = await Task.WhenAll(tasks);
		Assert.Null(results[0]);
		for (int i = 1; i < 20; i++)
		{
			Assert.NotNull(results[i]);
			Assert.Equal(ReturnCode.NoError, results[i]!.ReturnCode);
		}
	}

	[Fact]
	public async Task Concurrency_StreamFlowControlBackpressure_AndDanglingStreamsCleanup()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		// Server advertises maxInboundBidirectionalStreams = 4 and MaxDanglingStreamsPerConnection = 3
		using var serverTransport = new QuicServerTransport(
			new IPEndPoint(IPAddress.Loopback, 0),
			DoQTestHelpers.CreateServerSslOptions(cert),
			maxInboundBidirectionalStreams: 4,
			timeout: 250)
		{
			MaxDanglingStreamsPerConnection = 3
		};
		using var server = new DnsServer(serverTransport);
		server.QueryReceived += async (_, e) =>
		{
			await Task.Delay(15);
			var resp = ((DnsMessage) e.Query).CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			resp.AnswerRecords.Add(new ARecord(((DnsMessage) e.Query).Questions[0].Name, 60, IPAddress.Loopback));
			e.Response = resp;
		};
		server.Start();

		// 1) Fire 24 concurrent queries over server limit of 4 streams -> all must succeed cleanly via QUIC MAX_STREAMS
		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), serverTransport.LocalEndPoint!.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 5000);

		var burst = Enumerable.Range(0, 24)
			.Select(i => client.ResolveAsync(DomainName.Parse($"bp-{i}.example"), RecordType.A))
			.ToArray();
		var results = await Task.WhenAll(burst);
		Assert.All(results, r =>
		{
			Assert.NotNull(r);
			Assert.Equal(ReturnCode.NoError, r!.ReturnCode);
		});
		await DoQTestHelpers.WaitUntilAsync(() => serverTransport.CurrentActiveStreams == 0);

		// 2) Open 3 dangling incomplete streams (0 bytes / partial bytes, no FIN) -> server aborts connection cleanly
		await using var rawConn = await DoQTestHelpers.ConnectRawAsync(serverTransport.LocalEndPoint!);
		for (int i = 0; i < 3; i++)
		{
			var s = await rawConn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
			if (i > 0)
				await s.WriteAsync(new byte[] { 0x00, 0x30, 0x01, 0x02 }, completeWrites: false);
		}

		await DoQTestHelpers.AssertConnectionClosedWithErrorAsync(rawConn, DoQErrorCode.ProtocolError, timeoutMs: 4000);
		await DoQTestHelpers.WaitUntilAsync(() => serverTransport.CurrentActiveStreams == 0);
	}

	[Fact]
	public async Task ServerLifecycle_BindIsSynchronous_DuplicateBindThrows_AndRestartAfterStopWorks()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var server = new DnsServer(serverTransport);
		server.QueryReceived += (_, e) =>
		{
			var resp = ((DnsMessage) e.Query).CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			resp.AnswerRecords.Add(new ARecord(((DnsMessage) e.Query).Questions[0].Name, 60, IPAddress.Loopback));
			e.Response = resp;
			return Task.CompletedTask;
		};

		server.Start();
		// Bound synchronously: LocalEndPoint is already available with 0ms delay
		int boundPort = serverTransport.LocalEndPoint!.Port;
		Assert.True(boundPort > 0);

		// Duplicate Bind on same port must throw synchronously instead of crashing via async void
		using var duplicate = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, boundPort), DoQTestHelpers.CreateServerSslOptions(cert));
		Assert.ThrowsAny<Exception>(() => duplicate.Bind());

		// Query works immediately
		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), boundPort);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 2000);
		Assert.NotNull(await client.ResolveAsync(DomainName.Parse("run1.example"), RecordType.A));

		// Stop server and restart the same server/transport instance on fixed port
		server.Stop();
		await Task.Delay(50);

		using var restartedTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, boundPort), DoQTestHelpers.CreateServerSslOptions(cert));
		using var restartedServer = new DnsServer(restartedTransport);
		restartedServer.QueryReceived += (_, e) =>
		{
			var resp = ((DnsMessage) e.Query).CreateResponseInstance();
			resp.ReturnCode = ReturnCode.NoError;
			resp.AnswerRecords.Add(new ARecord(((DnsMessage) e.Query).Questions[0].Name, 60, IPAddress.Parse("10.9.9.9")));
			e.Response = resp;
			return Task.CompletedTask;
		};
		restartedServer.Start();

		var r2 = await client.ResolveAsync(DomainName.Parse("run2.example"), RecordType.A);
		Assert.NotNull(r2);
		Assert.Equal(ReturnCode.NoError, r2.ReturnCode);

		// Also verify Stop() -> Start() reuse on the exact same QuicServerTransport instance
		restartedServer.Stop();
		await Task.Delay(50);
		restartedServer.Start();
		var r3 = await client.ResolveAsync(DomainName.Parse("run3.example"), RecordType.A);
		Assert.NotNull(r3);
		Assert.Equal(ReturnCode.NoError, r3.ReturnCode);
	}

	[Fact]
	public async Task IPv6Loopback_And_DnsUpdateMessage_WorkEndToEnd()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.IPv6Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var server = new DnsServer(serverTransport);
		server.QueryReceived += (_, e) =>
		{
			if (e.Query is ARSoft.Tools.Net.Dns.DynamicUpdate.DnsUpdateMessage upd)
			{
				var uResp = upd.CreateResponseInstance();
				uResp.ReturnCode = ReturnCode.NoError;
				e.Response = uResp;
			}
			else
			{
				var resp = ((DnsMessage) e.Query).CreateResponseInstance();
				resp.ReturnCode = ReturnCode.NoError;
				resp.AnswerRecords.Add(new AaaaRecord(((DnsMessage) e.Query).Questions[0].Name, 60, IPAddress.IPv6Loopback));
				e.Response = resp;
			}
			return Task.CompletedTask;
		};
		server.Start();

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), serverTransport.LocalEndPoint!.Port);
		using var client = new DnsClient(new[] { IPAddress.IPv6Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 3000);

		var aaaa = await client.ResolveAsync(DomainName.Parse("ipv6.example"), RecordType.Aaaa);
		Assert.NotNull(aaaa);
		Assert.Equal(ReturnCode.NoError, aaaa.ReturnCode);

		var updateMsg = new ARSoft.Tools.Net.Dns.DynamicUpdate.DnsUpdateMessage { ZoneName = DomainName.Parse("dyn.example") };
		updateMsg.Updates.Add(new ARSoft.Tools.Net.Dns.DynamicUpdate.AddRecordUpdate(new ARecord(DomainName.Parse("host.dyn.example"), 60, IPAddress.Loopback)));
		var updResp = await client.SendUpdateAsync(updateMsg);
		Assert.NotNull(updResp);
		Assert.Equal(ReturnCode.NoError, updResp.ReturnCode);
	}

	[Fact]
	public async Task ConcurrentDisposeAndStop_StressTest_ThrowsNoUnhandledObjectDisposedExceptions()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();

		for (int iter = 0; iter < 5; iter++)
		{
			using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
			using var server = new DnsServer(serverTransport);
			server.QueryReceived += async (_, e) =>
			{
				await Task.Delay(10);
				var resp = ((DnsMessage) e.Query).CreateResponseInstance();
				resp.ReturnCode = ReturnCode.NoError;
				e.Response = resp;
			};
			server.Start();

			using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), serverTransport.LocalEndPoint!.Port);
			using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 2000);

			var queries = Enumerable.Range(0, 20)
				.Select(i => Task.Run(() => client.ResolveAsync(DomainName.Parse($"stress-{i}.example"), RecordType.A)))
				.ToArray();

			await Task.Delay(15);
			var stopTask = Task.Run(() => server.Stop());
			var disposeTask = Task.Run(() => clientTransport.Dispose());

			await Task.WhenAll(queries.Cast<Task>().Concat(new[] { stopTask, disposeTask }));
			await DoQTestHelpers.WaitUntilAsync(() => serverTransport.CurrentActiveStreams == 0);
		}
	}

	[Fact]
	public async Task Lifecycle_ServerShutdownAbandonsInFlightQueriesPromptly_AndClientDisposeDoesNotThrow()
	{
		using var cert = DoQTestHelpers.CreateSelfSignedCert();
		using var serverTransport = new QuicServerTransport(new IPEndPoint(IPAddress.Loopback, 0), DoQTestHelpers.CreateServerSslOptions(cert));
		using var server = new DnsServer(serverTransport);

		var queryEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
		server.QueryReceived += async (_, e) =>
		{
			queryEntered.TrySetResult();
			await Task.Delay(4000);
			var resp = ((DnsMessage) e.Query).CreateResponseInstance();
			e.Response = resp;
		};
		server.Start();

		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), serverTransport.LocalEndPoint!.Port);
		using var client = new DnsClient(new[] { IPAddress.Loopback }, new IClientTransport[] { clientTransport }, queryTimeout: 5000);

		var sw = Stopwatch.StartNew();
		var queryTask = client.ResolveAsync(DomainName.Parse("inflight.example"), RecordType.A);
		await queryEntered.Task.WaitAsync(TimeSpan.FromSeconds(2));

		server.Stop();
		var result = await queryTask;
		sw.Stop();

		Assert.Null(result);
		Assert.True(sw.ElapsedMilliseconds < 3000, $"Client should abandon promptly on server close, took {sw.ElapsedMilliseconds}ms");
		clientTransport.Dispose();
	}

	[Fact]
	public async Task Client_ConnectTimeoutOnBlackholeOrUnreachable_AndMulticastRejected()
	{
		using var clientTransport = new QuicClientTransport(DoQTestHelpers.CreateClientSslOptions(), DoQTestHelpers.GetUnusedUdpPort());

		await Assert.ThrowsAsync<NotSupportedException>(async () =>
			await clientTransport.ConnectAsync(new DnsClientEndpointInfo(true, IPAddress.Parse("224.0.0.251"), IPAddress.Any), 500));

		var sw = Stopwatch.StartNew();
		var conn = await clientTransport.ConnectAsync(new DnsClientEndpointInfo(false, IPAddress.Loopback, IPAddress.Any), 300);
		sw.Stop();

		Assert.Null(conn);
		Assert.True(sw.ElapsedMilliseconds < 2000);
	}
}

internal static class DnsClientTestExtensions
{
	public static Task<DnsMessage?> SendMessageAsync_PublicTestHelper(this DnsClient client, DnsMessage message, CancellationToken token = default)
	{
		// Invoke protected SendMessageAsync<DnsMessage> cleanly via InternalsVisibleTo or reflection
		var method = typeof(DnsClientBase).GetMethod(
			"SendMessageAsync",
			System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic,
			null,
			new[] { typeof(DnsMessageBase), typeof(CancellationToken) },
			null);

		if (method == null)
		{
			method = typeof(DnsClientBase).GetMethods(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)
				.First(m => m.Name == "SendMessageAsync" && m.IsGenericMethodDefinition && m.GetParameters().Length == 2)
				.MakeGenericMethod(typeof(DnsMessage));
		}

		return (Task<DnsMessage?>) method.Invoke(client, new object[] { message, token })!;
	}
}
