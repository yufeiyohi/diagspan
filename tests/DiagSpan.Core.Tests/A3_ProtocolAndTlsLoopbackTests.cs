using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Protocol;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Tests.TestSupport;
using DiagSpan.Core.Transport;
using Xunit;

namespace DiagSpan.Core.Tests;

/// <summary>
/// A3 (v0.1.2): Bounded framing (64 KiB cap before allocation, v2 version enforcement, timeouts),
/// mutual TLS validation, server fingerprint first-time confirmation (default reject) + pinning +
/// mismatch blocking + explicit reset, approval rejection/cancel/timeout, and zero pre-auth collection.
/// </summary>
public sealed class A3_ProtocolAndTlsLoopbackTests
{
    [Fact]
    public async Task ReadEnvelopeAsync_RejectsOversizedFrameBeforeAllocation()
    {
        var headerOnly = new byte[ProtocolConstants.LengthPrefixBytes];
        BinaryPrimitives.WriteInt32BigEndian(headerOnly, ProtocolConstants.MaxMessageBytes + 1);

        await using var stream = new MemoryStream(headerOnly);

        var ex = await Assert.ThrowsAsync<ProtocolException>(
            () => BoundedMessageFramer.ReadEnvelopeAsync(stream, TimeSpan.FromSeconds(2), CancellationToken.None));

        Assert.Equal(SafeErrorCategory.MessageTooLarge, ex.ErrorCategory);
    }

    [Fact]
    public async Task ReadEnvelopeAsync_RejectsLegacyV1UnknownVersionAndUnknownMessageType()
    {
        const string legacyV1Json = """{"Version":1,"Type":1,"Payload":{}}""";
        await using var legacyStream = BuildRawFrameStream(legacyV1Json);
        var legacyEx = await Assert.ThrowsAsync<ProtocolException>(
            () => BoundedMessageFramer.ReadEnvelopeAsync(legacyStream, TimeSpan.FromSeconds(2), CancellationToken.None));
        Assert.Equal(SafeErrorCategory.ProtocolViolation, legacyEx.ErrorCategory);

        const string legacyV2Json = """{"Version":2,"Type":1,"Payload":{}}""";
        await using var legacyV2Stream = BuildRawFrameStream(legacyV2Json);
        var legacyV2Ex = await Assert.ThrowsAsync<ProtocolException>(
            () => BoundedMessageFramer.ReadEnvelopeAsync(legacyV2Stream, TimeSpan.FromSeconds(2), CancellationToken.None));
        Assert.Equal(SafeErrorCategory.ProtocolViolation, legacyV2Ex.ErrorCategory);

        const string badVersionJson = """{"Version":99,"Type":1,"Payload":{}}""";
        await using var badVersionStream = BuildRawFrameStream(badVersionJson);
        var badVersionEx = await Assert.ThrowsAsync<ProtocolException>(
            () => BoundedMessageFramer.ReadEnvelopeAsync(badVersionStream, TimeSpan.FromSeconds(2), CancellationToken.None));
        Assert.Equal(SafeErrorCategory.ProtocolViolation, badVersionEx.ErrorCategory);

        const string badTypeJson = """{"Version":3,"Type":999,"Payload":{}}""";
        await using var badTypeStream = BuildRawFrameStream(badTypeJson);
        var badTypeEx = await Assert.ThrowsAsync<ProtocolException>(
            () => BoundedMessageFramer.ReadEnvelopeAsync(badTypeStream, TimeSpan.FromSeconds(2), CancellationToken.None));
        Assert.Equal(SafeErrorCategory.ProtocolViolation, badTypeEx.ErrorCategory);
    }

    [Fact]
    public async Task ReadEnvelopeAsync_TimesOutSafelyOnStalledStream()
    {
        await using var stalledStream = new NeverCompletingReadStream();

        var ex = await Assert.ThrowsAsync<ProtocolException>(
            () => BoundedMessageFramer.ReadEnvelopeAsync(
                stalledStream,
                TimeSpan.FromMilliseconds(100),
                CancellationToken.None));

        Assert.Equal(SafeErrorCategory.Timeout, ex.ErrorCategory);
    }

    [Fact]
    public async Task LoopbackMtls_FirstTimeFingerprintConfirmedAndServerApproved_SucceedsAndDeliversOverview()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
            },
            timeProvider: clock);

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var pinStore = new InMemoryServerFingerprintPinStore();
        ServerFingerprintChallenge? seenChallenge = null;
        var collector = new SyntheticOverviewCollector(computerName: "LOOPBACK-PC-01", clientVersion: "0.1.2", timeProvider: clock);

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
                ConfirmServerFingerprint = challenge =>
                {
                    seenChallenge = challenge;
                    return string.Equals(challenge.FingerprintHex, server.ServerFingerprintHex, StringComparison.OrdinalIgnoreCase);
                },
            },
            collector,
            clock);

        var auth = await EphemeralTestPki.ConnectAndApproveAsync(server, client);

        Assert.True(auth.Succeeded);
        Assert.NotNull(seenChallenge);
        Assert.Equal($"127.0.0.1:{server.BoundEndPoint.Port}", seenChallenge.EndpointKey);
        Assert.Equal(server.ServerFingerprintHex, pinStore.GetPinnedFingerprint("127.0.0.1", server.BoundEndPoint.Port));
        Assert.Equal(SessionState.Connected, client.State);
        Assert.Equal(1, collector.InvocationCount);

        var session = server.SessionManager.GetSession(auth.SessionId!);
        Assert.NotNull(session);
        Assert.Equal(pki.ClientKeyIdA, session.ClientKeyId);
        Assert.Equal("LOOPBACK-PC-01", session.LatestOverview?.ComputerName.Value);
    }

    [Fact]
    public async Task LoopbackMtls_DefaultOrRejectedServerFingerprint_BlocksBeforeRequestOrCollection()
    {
        using var pki = EphemeralTestPki.Create();

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
            });

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var pinStore = new InMemoryServerFingerprintPinStore();
        var collector = new SyntheticOverviewCollector(computerName: "SHOULD-NOT-COLLECT");

        // No confirmation callback supplied -> defaults to reject
        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
            },
            collector);

        var auth = await client.ConnectAsync();

        Assert.False(auth.Succeeded);
        Assert.Equal(SafeErrorCategory.CertificateValidationFailed, auth.ErrorCategory);
        Assert.Null(pinStore.GetPinnedFingerprint("127.0.0.1", server.BoundEndPoint.Port));
        Assert.Equal(0, collector.InvocationCount);
        Assert.Empty(server.SessionManager.GetPendingApprovals());
        Assert.Equal(0, server.SessionManager.GetOnlineCount());
    }

    [Fact]
    public async Task LoopbackMtls_ServerFingerprintMismatch_BlocksUntilExplicitReset()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();

        // Bind a server presenting AlternateServerCert while pinStore has ServerCert pinned
        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.AlternateServerCert,
            },
            timeProvider: clock);

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint.Port, pki.ServerFingerprintHex);

        var promptInvoked = false;
        var collector = new SyntheticOverviewCollector(computerName: "PIN-TEST-PC", timeProvider: clock);

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
                ConfirmServerFingerprint = _ =>
                {
                    promptInvoked = true;
                    return true;
                },
            },
            collector,
            clock);

        var mismatch = await client.ConnectAsync();
        Assert.False(mismatch.Succeeded);
        Assert.Equal(SafeErrorCategory.ServerFingerprintMismatch, mismatch.ErrorCategory);
        Assert.False(promptInvoked);
        Assert.Equal(0, collector.InvocationCount);
        Assert.Equal(pki.ServerFingerprintHex, pinStore.GetPinnedFingerprint("127.0.0.1", server.BoundEndPoint.Port));

        // After explicit reset, user can confirm the new fingerprint and connect
        Assert.True(pinStore.ResetPin("127.0.0.1", server.BoundEndPoint.Port));
        var approved = await EphemeralTestPki.ConnectAndApproveAsync(server, client);
        Assert.True(approved.Succeeded);
        Assert.True(promptInvoked);
        Assert.Equal(pki.AlternateServerFingerprintHex, pinStore.GetPinnedFingerprint("127.0.0.1", server.BoundEndPoint.Port));
    }

    [Theory]
    [InlineData("expired-server")]
    [InlineData("wrong-eku-server")]
    [InlineData("expired-client")]
    [InlineData("wrong-eku-client")]
    public async Task LoopbackMtls_InvalidPeerCertificates_FailHandshakeWithoutCollectingOverview(string scenario)
    {
        using var pki = EphemeralTestPki.Create();
        var serverCert = scenario switch
        {
            "expired-server" => pki.ExpiredServerCert,
            "wrong-eku-server" => pki.WrongEkuServerCert,
            _ => pki.ServerCert,
        };
        var clientCert = scenario switch
        {
            "expired-client" => pki.ExpiredClientCert,
            "wrong-eku-client" => pki.WrongEkuClientCert,
            _ => pki.ClientCertA,
        };

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = serverCert,
            });

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var pinStore = new InMemoryServerFingerprintPinStore();
        var collector = new SyntheticOverviewCollector(computerName: "SHOULD-NOT-COLLECT");

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = clientCert,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
                ConfirmServerFingerprint = _ => true,
            },
            collector);

        var result = await client.ConnectAsync();

        Assert.False(result.Succeeded);
        Assert.Equal(0, collector.InvocationCount);
        Assert.Equal(0, server.SessionManager.GetOnlineCount());
        Assert.Empty(server.SessionManager.GetPendingApprovals());
    }

    [Fact]
    public async Task LoopbackMtls_ApprovalRejectedCancelledAndTimedOut_NeverTrustOrCollect()
    {
        using var pki = EphemeralTestPki.Create();

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
                ApprovalOptions = new ApprovalOptions
                {
                    ApprovalTimeout = TimeSpan.FromMilliseconds(350),
                },
            });

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint.Port, pki.ServerFingerprintHex);

        // 1. Server explicitly rejects pending approval
        var rejectCollector = new SyntheticOverviewCollector("REJECT-PC");
        await using (var clientReject = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
            },
            rejectCollector))
        {
            var pendingTask = EphemeralTestPki.WaitForPendingApprovalAsync(server, pki.ClientKeyIdA, TimeSpan.FromSeconds(5));
            var connectTask = clientReject.ConnectAsync();

            var pending = await pendingTask;
            Assert.True(await server.RejectPendingRequestAsync(pending.RequestId));

            var rejected = await connectTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.False(rejected.Succeeded);
            Assert.Equal(SafeErrorCategory.ApprovalRejected, rejected.ErrorCategory);
            Assert.Equal(0, rejectCollector.InvocationCount);
            Assert.False(server.SessionManager.IsTrusted(pki.ClientKeyIdA));
        }

        // 2. Client cancels during approval wait
        var cancelCollector = new SyntheticOverviewCollector("CANCEL-PC");
        await using (var clientCancel = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertB,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
            },
            cancelCollector))
        {
            var clearedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var pendingTask = EphemeralTestPki.WaitForPendingApprovalAsync(server, pki.ClientKeyIdB, TimeSpan.FromSeconds(5));
            var connectTask = clientCancel.ConnectAsync();

            var pending = await pendingTask;
            server.PendingApprovalsChanged += () =>
            {
                if (server.SessionManager.GetPendingApprovals().All(p => p.RequestId != pending.RequestId))
                {
                    clearedTcs.TrySetResult();
                }
            };

            clientCancel.CancelPendingConnect();
            var cancelled = await connectTask.WaitAsync(TimeSpan.FromSeconds(5));
            await clearedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));

            Assert.False(cancelled.Succeeded);
            Assert.Equal(0, cancelCollector.InvocationCount);
            Assert.False(server.SessionManager.IsTrusted(pki.ClientKeyIdB));
            Assert.False(await server.ApprovePendingRequestAsync(pending.RequestId));
        }

        // 3. Approval times out on server (350ms configured for this test)
        var timeoutCollector = new SyntheticOverviewCollector("TIMEOUT-PC");
        await using (var clientTimeout = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
            },
            timeoutCollector))
        {
            var timedOut = await clientTimeout.ConnectAsync();
            Assert.False(timedOut.Succeeded);
            Assert.Equal(SafeErrorCategory.ApprovalTimedOut, timedOut.ErrorCategory);
            Assert.Equal(0, timeoutCollector.InvocationCount);
            Assert.False(server.SessionManager.IsTrusted(pki.ClientKeyIdA));
        }
    }

    [Fact]
    public async Task LoopbackMtls_OutOfOrderOverviewBeforeConnect_RejectedWithoutAffectingHealthySession()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
            },
            timeProvider: clock);

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint.Port, pki.ServerFingerprintHex);

        var healthyCollector = new SyntheticOverviewCollector(computerName: "HEALTHY-PC", timeProvider: clock);
        await using var healthyClient = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
            },
            healthyCollector,
            clock);

        var healthyAuth = await EphemeralTestPki.ConnectAndApproveAsync(server, healthyClient);
        Assert.True(healthyAuth.Succeeded);

        // Rogue mTLS client sends OverviewSnapshot before ConnectRequest
        using (var rogueTcp = new TcpClient())
        {
            await rogueTcp.ConnectAsync(IPAddress.Loopback, server.BoundEndPoint.Port);
            await using var rogueSsl = new SslStream(
                rogueTcp.GetStream(),
                leaveInnerStreamOpen: false,
                (_, cert, _, _) => cert is not null &&
                    string.Equals(
                        SpkiFingerprint.ComputeHex(X509CertificateLoader.LoadCertificate(cert.Export(X509ContentType.Cert))),
                        pki.ServerFingerprintHex,
                        StringComparison.OrdinalIgnoreCase));

            await rogueSsl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "127.0.0.1",
                ClientCertificates = new X509CertificateCollection { pki.ClientCertB },
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            });

            var fakeOverview = await new SyntheticOverviewCollector("ROGUE-PC").CollectAsync("spoofed-id", CancellationToken.None);
            var outOfOrder = BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.OverviewSnapshot,
                new OverviewSnapshotPayload(0, fakeOverview));
            await BoundedMessageFramer.WriteEnvelopeAsync(rogueSsl, outOfOrder, TimeSpan.FromSeconds(5), CancellationToken.None);

            var reply = await BoundedMessageFramer.ReadEnvelopeAsync(rogueSsl, TimeSpan.FromSeconds(5), CancellationToken.None);
            Assert.NotNull(reply);
            Assert.Equal(ProtocolMessageType.ErrorNotice, reply.Type);
            var err = BoundedMessageFramer.DeserializePayload<ErrorNoticePayload>(reply);
            Assert.Equal(SafeErrorCategory.ProtocolViolation, err.ErrorCategory);
        }

        // Healthy session remains unaffected and can still refresh
        Assert.Equal(1, server.SessionManager.GetOnlineCount());
        Assert.True(await server.RequestOverviewRefreshAsync(healthyAuth.SessionId!));
        Assert.Equal(2, healthyCollector.InvocationCount);
    }

    [Fact]
    public async Task LoopbackMtls_FirstTimeConfirmationNotCutByShortTcpTimeout_AndCancelNeverWritesPin()
    {
        using var pki = EphemeralTestPki.Create();

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
                HandshakeTimeout = TimeSpan.FromSeconds(10),
            });

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        // 1. Slow human confirmation (350ms) exceeds short ConnectTimeout (150ms) -> must still succeed!
        var pinStore1 = new InMemoryServerFingerprintPinStore();
        await using (var slowConfirmClient = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.1.2",
                PinStore = pinStore1,
                ConnectTimeout = TimeSpan.FromMilliseconds(150),
                FirstTimeConfirmationTimeout = TimeSpan.FromSeconds(10),
                ConfirmServerFingerprint = _ =>
                {
                    Thread.Sleep(350);
                    return true;
                },
            },
            new SyntheticOverviewCollector("SLOW-CONFIRM-PC")))
        {
            var approved = await EphemeralTestPki.ConnectAndApproveAsync(server, slowConfirmClient);
            Assert.True(approved.Succeeded);
            Assert.Equal(pki.ServerFingerprintHex, pinStore1.GetPinnedFingerprint("127.0.0.1", server.BoundEndPoint.Port));
        }

        // 2. Cancelling while confirmation is in progress must NEVER save a pin even if callback returns true!
        var pinStore2 = new InMemoryServerFingerprintPinStore();
        var enteredConfirm = new ManualResetEventSlim(false);
        var releaseConfirm = new ManualResetEventSlim(false);

        await using (var cancelConfirmClient = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertB,
                ClientVersion = "0.1.2",
                PinStore = pinStore2,
                ConfirmServerFingerprint = _ =>
                {
                    enteredConfirm.Set();
                    releaseConfirm.Wait(TimeSpan.FromSeconds(5));
                    return true;
                },
            },
            new SyntheticOverviewCollector("CANCEL-CONFIRM-PC")))
        {
            var connectTask = cancelConfirmClient.ConnectAsync();
            Assert.True(enteredConfirm.Wait(TimeSpan.FromSeconds(5)));

            cancelConfirmClient.CancelPendingConnect();
            releaseConfirm.Set();

            var result = await connectTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.False(result.Succeeded);
            Assert.Null(pinStore2.GetPinnedFingerprint("127.0.0.1", server.BoundEndPoint.Port));
        }
    }

    [Fact]
    public void FileServerFingerprintPinStore_ThrowsOnCorruptFile_AndRollsBackOnWriteFailure()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"diagspan-pinstore-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            // 1. Corrupt JSON must throw (never silently fall back to empty!)
            var corruptPath = Path.Combine(tempRoot, "corrupt.json");
            File.WriteAllText(corruptPath, "{ not valid json");
            Assert.Throws<InvalidDataException>(() => new FileServerFingerprintPinStore(corruptPath));

            // 2. Invalid fingerprint entry must throw
            var invalidEntryPath = Path.Combine(tempRoot, "invalid-entry.json");
            File.WriteAllText(invalidEntryPath, """{"127.0.0.1:8443":"not-a-sha256"}""");
            Assert.Throws<InvalidDataException>(() => new FileServerFingerprintPinStore(invalidEntryPath));

            // 3. Conflicting save must not overwrite existing pin, and IO failure must fail safely without stale cache or bypass
            var validPath = Path.Combine(tempRoot, "pins.json");
            var store = new FileServerFingerprintPinStore(validPath);
            const string fp1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
            const string fp2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
            store.SavePin("127.0.0.1", 8443, fp1);
            Assert.Equal(fp1, store.GetPinnedFingerprint("127.0.0.1", 8443));

            Assert.ThrowsAny<InvalidOperationException>(() => store.SavePin("127.0.0.1", 8443, fp2));
            Assert.Equal(fp1, store.GetPinnedFingerprint("127.0.0.1", 8443));

            // Replace file with a directory of the same name to force disk IO failure
            File.Delete(validPath);
            Directory.CreateDirectory(validPath);

            Assert.ThrowsAny<IOException>(() => store.SavePin("127.0.0.1", 9443, fp2));
            Assert.ThrowsAny<IOException>(() => store.GetPinnedFingerprint("127.0.0.1", 8443));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task LoopbackMtls_ApprovalWithoutEncryptedConnectConfirm_NeverPersistsTrustOrLeavesGhostSession()
    {
        using var pki = EphemeralTestPki.Create();

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
                IoTimeout = TimeSpan.FromSeconds(2),
            });

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        // Raw mTLS client sends ConnectRequest, receives ConnectPending, reads ConnectResponse,
        // and immediately closes WITHOUT sending ConnectConfirm!
        using var rawTcp = new TcpClient();
        await rawTcp.ConnectAsync(IPAddress.Loopback, server.BoundEndPoint.Port);
        await using var rawSsl = new SslStream(
            rawTcp.GetStream(),
            leaveInnerStreamOpen: false,
            (_, cert, _, _) => cert is not null &&
                string.Equals(
                    SpkiFingerprint.ComputeHex(X509CertificateLoader.LoadCertificate(cert.Export(X509ContentType.Cert))),
                    pki.ServerFingerprintHex,
                    StringComparison.OrdinalIgnoreCase));

        await rawSsl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "127.0.0.1",
            ClientCertificates = new X509CertificateCollection { pki.ClientCertA },
            AllowTlsResume = false,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        });

        var pendingTask = EphemeralTestPki.WaitForPendingApprovalAsync(server, pki.ClientKeyIdA, TimeSpan.FromSeconds(5));
        await BoundedMessageFramer.WriteEnvelopeAsync(
            rawSsl,
            BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.ConnectRequest, new ConnectRequestPayload("0.1.2")),
            TimeSpan.FromSeconds(5),
            CancellationToken.None);

        var pendingFrame = await BoundedMessageFramer.ReadEnvelopeAsync(rawSsl, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.NotNull(pendingFrame);
        Assert.Equal(ProtocolMessageType.ConnectPending, pendingFrame.Type);

        var pending = await pendingTask;

        // Server approves while client reads ConnectResponse and immediately drops without sending ConnectConfirm
        var approveTask = server.ApprovePendingRequestAsync(pending.RequestId);
        var respFrame = await BoundedMessageFramer.ReadEnvelopeAsync(rawSsl, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.NotNull(respFrame);
        Assert.Equal(ProtocolMessageType.ConnectResponse, respFrame.Type);

        // Drop without ConnectConfirm!
        rawTcp.Close();

        var approved = await approveTask;
        Assert.False(approved);
        Assert.False(server.SessionManager.IsTrusted(pki.ClientKeyIdA));
        Assert.Equal(0, server.SessionManager.GetOnlineCount());
        Assert.Empty(server.SessionManager.GetPendingApprovals());
    }

    private static MemoryStream BuildRawFrameStream(string json)
    {
        var payload = Encoding.UTF8.GetBytes(json);
        var buffer = new byte[ProtocolConstants.LengthPrefixBytes + payload.Length];
        BinaryPrimitives.WriteInt32BigEndian(buffer, payload.Length);
        Buffer.BlockCopy(payload, 0, buffer, ProtocolConstants.LengthPrefixBytes, payload.Length);
        return new MemoryStream(buffer);
    }

    private sealed class NeverCompletingReadStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override Task<int> ReadAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken)
            => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return 0;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
