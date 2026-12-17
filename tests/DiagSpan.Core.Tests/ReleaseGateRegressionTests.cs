using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Protocol;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Storage;
using DiagSpan.Core.Tests.TestSupport;
using DiagSpan.Core.Transport;
using Xunit;

namespace DiagSpan.Core.Tests;

/// <summary>
/// Release-gate TDD regression tests for v0.1.2:
/// 1. ConnectReady(sessionId) final receipt after server commit/registration/verification.
/// 2. ConnectAsync cancellation throughout initial collection, write, and ACK wait without breaking healthy sessions.
/// 3. FileServerFingerprintPinStore cross-instance strict disk reload, merge, conflict protection, and safe failure.
/// </summary>
public sealed class ReleaseGateRegressionTests
{
    [Fact]
    public async Task ReleaseGate_FirstTimeApproval_ClientDoesNotCollectUntilServerCommitsAndSendsConnectReady()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();
        using var innerStore = SqliteTrustedDeviceStore.CreateInMemory();
        var upsertEntered = new ManualResetEventSlim(false);
        var allowUpsertToFinish = new ManualResetEventSlim(false);
        using var blockingStore = new BlockingTrustedDeviceStore(
            innerStore,
            onBeforeUpsert: () =>
            {
                upsertEntered.Set();
                allowUpsertToFinish.Wait(TimeSpan.FromSeconds(5));
            });

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
                TrustedDeviceStore = blockingStore,
            },
            timeProvider: clock);

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint.Port, pki.ServerFingerprintHex);

        var collector = new SyntheticOverviewCollector("READY-FIRST-PC", clientVersion: "0.1.2", timeProvider: clock);
        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
            },
            collector,
            clock);

        var pendingTask = EphemeralTestPki.WaitForPendingApprovalAsync(server, pki.ClientKeyIdA, TimeSpan.FromSeconds(5));
        var connectTask = client.ConnectAsync();

        var pending = await pendingTask;
        var approveTask = server.ApprovePendingRequestAsync(pending.RequestId);

        // Wait until server received ConnectConfirm and entered UpsertApprovedDevice (not yet committed!).
        Assert.True(upsertEntered.Wait(TimeSpan.FromSeconds(5)));

        // Give client a deterministic window to misbehave if it collected right after ConnectConfirm.
        await Task.Delay(200);
        Assert.Equal(0, collector.InvocationCount);
        Assert.NotEqual(SessionState.Connected, client.State);
        Assert.False(connectTask.IsCompleted);

        // Allow server trust commit to complete and send ConnectReady(sessionId).
        allowUpsertToFinish.Set();

        Assert.True(await approveTask.WaitAsync(TimeSpan.FromSeconds(5)));
        var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.True(auth.Succeeded);
        Assert.Equal(SessionState.Connected, client.State);
        Assert.Equal(1, collector.InvocationCount);
        Assert.True(server.SessionManager.IsTrusted(pki.ClientKeyIdA));

        var session = server.SessionManager.GetSession(auth.SessionId!);
        Assert.NotNull(session);
        Assert.Equal("READY-FIRST-PC", session.LatestOverview?.ComputerName.Value);
    }

    [Fact]
    public async Task ReleaseGate_TrustedDirectConnect_ClientDoesNotCollectUntilServerCommitsAndSendsConnectReady()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();
        using var innerStore = SqliteTrustedDeviceStore.CreateInMemory();
        innerStore.UpsertApprovedDevice(pki.ClientKeyIdA, "READY-TRUSTED-PC", "127.0.0.1", "0.1.2", clock.GetUtcNow());

        var updateEntered = new ManualResetEventSlim(false);
        var allowUpdateToFinish = new ManualResetEventSlim(false);
        var blockedOnce = 0;
        using var blockingStore = new BlockingTrustedDeviceStore(
            innerStore,
            onBeforeUpdateMetadata: () =>
            {
                if (Interlocked.Exchange(ref blockedOnce, 1) == 0)
                {
                    updateEntered.Set();
                    allowUpdateToFinish.Wait(TimeSpan.FromSeconds(5));
                }
            });

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
                TrustedDeviceStore = blockingStore,
            },
            timeProvider: clock);

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint.Port, pki.ServerFingerprintHex);

        var collector = new SyntheticOverviewCollector("READY-TRUSTED-PC", clientVersion: "0.1.2", timeProvider: clock);
        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
            },
            collector,
            clock);

        var connectTask = client.ConnectAsync();

        // Wait until server received ConnectConfirm and entered trusted commit (UpdateDeviceMetadata).
        Assert.True(updateEntered.Wait(TimeSpan.FromSeconds(5)));

        await Task.Delay(200);
        Assert.Equal(0, collector.InvocationCount);
        Assert.NotEqual(SessionState.Connected, client.State);
        Assert.False(connectTask.IsCompleted);

        allowUpdateToFinish.Set();

        var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(auth.Succeeded);
        Assert.Equal(SessionState.Connected, client.State);
        Assert.Equal(1, collector.InvocationCount);
        Assert.Equal(1, server.SessionManager.GetOnlineCount());
    }

    [Theory]
    [InlineData("missing-ready")]
    [InlineData("mismatched-session")]
    [InlineData("timeout")]
    public async Task ReleaseGate_ConnectReady_MissingMismatchedOrTimedOut_NeverCollectsAndCleansUp(string mode)
    {
        using var pki = EphemeralTestPki.Create();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var serverCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serverTask = Task.Run(async () =>
        {
            using var tcp = await listener.AcceptTcpClientAsync(serverCts.Token);
            await using var ssl = new SslStream(
                tcp.GetStream(),
                leaveInnerStreamOpen: false,
                (_, cert, _, _) => ValidateExpectedClientCertificate(cert, pki.ClientKeyIdA));
            await ssl.AuthenticateAsServerAsync(
                new SslServerAuthenticationOptions
                {
                    ServerCertificate = pki.ServerCert,
                    ClientCertificateRequired = true,
                    AllowTlsResume = false,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                },
                serverCts.Token);

            var req = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), serverCts.Token);
            Assert.NotNull(req);
            Assert.Equal(ProtocolMessageType.ConnectRequest, req.Type);

            var expectedSessionId = "sess-expected-001";
            var resp = BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.ConnectResponse,
                new ConnectResponsePayload(
                    Approved: true,
                    SessionId: expectedSessionId,
                    ResumeToken: Guid.NewGuid().ToString("N"),
                    SessionExpiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(10),
                    ErrorCategory: SafeErrorCategory.None,
                    SafeMessage: string.Empty));
            await BoundedMessageFramer.WriteEnvelopeAsync(ssl, resp, TimeSpan.FromSeconds(5), serverCts.Token);

            var confirm = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), serverCts.Token);
            Assert.NotNull(confirm);
            Assert.Equal(ProtocolMessageType.ConnectConfirm, confirm.Type);

            if (mode == "missing-ready")
            {
                // Close immediately without sending ConnectReady.
                return;
            }

            if (mode == "mismatched-session")
            {
                await BoundedMessageFramer.WriteEnvelopeAsync(
                    ssl,
                    BoundedMessageFramer.CreateEnvelope(
                        ProtocolMessageType.ConnectReady,
                        new ConnectReadyPayload("sess-wrong-999")),
                    TimeSpan.FromSeconds(5),
                    serverCts.Token);
                try
                {
                    await Task.Delay(300, serverCts.Token);
                }
                catch (OperationCanceledException)
                {
                }

                return;
            }

            // "timeout": hold connection open without sending ConnectReady until client IoTimeout expires.
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(5), serverCts.Token);
            }
            catch (OperationCanceledException)
            {
            }
        });

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", port, pki.ServerFingerprintHex);

        var collector = new SyntheticOverviewCollector("MUST-NOT-COLLECT");
        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
                IoTimeout = mode == "timeout" ? TimeSpan.FromMilliseconds(350) : TimeSpan.FromSeconds(3),
            },
            collector);

        var auth = await client.ConnectAsync().WaitAsync(TimeSpan.FromSeconds(5));
        await serverCts.CancelAsync();
        await serverTask.WaitAsync(TimeSpan.FromSeconds(3));

        Assert.False(auth.Succeeded);
        Assert.Equal(0, collector.InvocationCount);
        Assert.Equal(SessionState.Disconnected, client.State);
        Assert.False(client.CanAttemptResume);
        Assert.Null(client.ActiveSessionId);
        if (mode == "timeout")
        {
            Assert.Equal(SafeErrorCategory.Timeout, auth.ErrorCategory);
        }
        else
        {
            Assert.Equal(SafeErrorCategory.ProtocolViolation, auth.ErrorCategory);
        }
    }

    [Fact]
    public async Task ReleaseGate_CancelPendingConnect_DuringInitialOverviewCollection_CancelsPromptlyClosesAndBlocksReconnect()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        store.UpsertApprovedDevice(pki.ClientKeyIdA, "INITIAL-CANCEL-PC", "127.0.0.1", "0.1.2", clock.GetUtcNow());

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
                TrustedDeviceStore = store,
            },
            timeProvider: clock);

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint.Port, pki.ServerFingerprintHex);

        var collectionStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var collectionCancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var collector = new SyntheticOverviewCollector(async (_, _, ct) =>
        {
            collectionStarted.TrySetResult();
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            }
            catch (OperationCanceledException)
            {
                collectionCancelled.TrySetResult();
                throw;
            }

            throw new InvalidOperationException("Unreachable");
        });

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
                IoTimeout = TimeSpan.FromSeconds(10),
            },
            collector,
            clock);

        var observedStates = new ConcurrentQueue<SessionState>();
        client.StateChanged += (state, _) => observedStates.Enqueue(state);

        var connectTask = client.ConnectAsync();
        await collectionStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));

        client.CancelPendingConnect();

        await collectionCancelled.Task.WaitAsync(TimeSpan.FromSeconds(3));
        var result = await connectTask.WaitAsync(TimeSpan.FromSeconds(3));

        Assert.False(result.Succeeded);
        Assert.Equal(SafeErrorCategory.ApprovalCancelled, result.ErrorCategory);
        Assert.Equal(SessionState.Disconnected, client.State);
        Assert.False(client.CanAttemptResume);
        Assert.Null(client.ActiveSessionId);
        Assert.DoesNotContain(SessionState.TemporarilyOffline, observedStates);

        // Resume must be impossible after cancelled initial connect.
        var resume = await client.TryResumeAsync();
        Assert.False(resume.Succeeded);

        // Server must observe connection drop and have no uploaded overview.
        var deadline = DateTimeOffset.UtcNow.AddSeconds(3);
        while (server.SessionManager.GetOnlineCount() > 0 && DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(30);
        }

        Assert.Equal(0, server.SessionManager.GetOnlineCount());
        var managed = Assert.Single(server.SessionManager.GetAllManagedDevices());
        Assert.Null(managed.LatestOverview);
    }

    [Fact]
    public async Task ReleaseGate_CancelPendingConnect_WhileAwaitingInitialAck_AndPostSuccessSessionUnbroken()
    {
        using var pki = EphemeralTestPki.Create();

        // Part A: Cancel while waiting for initial OverviewAck must abort promptly and never allow reconnect.
        using (var listener = new TcpListener(IPAddress.Loopback, 0))
        {
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var snapshotReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var serverCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

            var fakeServerTask = Task.Run(async () =>
            {
                using var tcp = await listener.AcceptTcpClientAsync(serverCts.Token);
                await using var ssl = new SslStream(
                    tcp.GetStream(),
                    leaveInnerStreamOpen: false,
                    (_, cert, _, _) => ValidateExpectedClientCertificate(cert, pki.ClientKeyIdA));
                await ssl.AuthenticateAsServerAsync(
                    new SslServerAuthenticationOptions
                    {
                        ServerCertificate = pki.ServerCert,
                        ClientCertificateRequired = true,
                        AllowTlsResume = false,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    },
                    serverCts.Token);

                var req = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), serverCts.Token);
                Assert.NotNull(req);
                Assert.Equal(ProtocolMessageType.ConnectRequest, req.Type);

                const string sid = "sess-ack-cancel-001";
                await BoundedMessageFramer.WriteEnvelopeAsync(
                    ssl,
                    BoundedMessageFramer.CreateEnvelope(
                        ProtocolMessageType.ConnectResponse,
                        new ConnectResponsePayload(
                            true,
                            sid,
                            Guid.NewGuid().ToString("N"),
                            DateTimeOffset.UtcNow.AddMinutes(10),
                            SafeErrorCategory.None,
                            string.Empty)),
                    TimeSpan.FromSeconds(5),
                    serverCts.Token);

                var confirm = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), serverCts.Token);
                Assert.NotNull(confirm);
                Assert.Equal(ProtocolMessageType.ConnectConfirm, confirm.Type);

                await BoundedMessageFramer.WriteEnvelopeAsync(
                    ssl,
                    BoundedMessageFramer.CreateEnvelope(
                        ProtocolMessageType.ConnectReady,
                        new ConnectReadyPayload(sid)),
                    TimeSpan.FromSeconds(5),
                    serverCts.Token);

                var snapshot = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), serverCts.Token);
                Assert.NotNull(snapshot);
                Assert.Equal(ProtocolMessageType.OverviewSnapshot, snapshot.Type);
                snapshotReceived.TrySetResult();

                // Intentionally hold without sending OverviewAck until cancelled.
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(10), serverCts.Token);
                }
                catch (OperationCanceledException)
                {
                }
            });

            var pinStore = new InMemoryServerFingerprintPinStore();
            pinStore.SavePin("127.0.0.1", port, pki.ServerFingerprintHex);

            await using var client = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = "127.0.0.1",
                    Port = port,
                    ClientCertificate = pki.ClientCertA,
                    ClientVersion = "0.1.2",
                    PinStore = pinStore,
                    IoTimeout = TimeSpan.FromSeconds(10),
                },
                new SyntheticOverviewCollector("ACK-CANCEL-PC"));

            var connectTask = client.ConnectAsync();
            await snapshotReceived.Task.WaitAsync(TimeSpan.FromSeconds(5));

            client.CancelPendingConnect();

            var result = await connectTask.WaitAsync(TimeSpan.FromSeconds(3));
            await serverCts.CancelAsync();
            await fakeServerTask.WaitAsync(TimeSpan.FromSeconds(3));

            Assert.False(result.Succeeded);
            Assert.Equal(SafeErrorCategory.ApprovalCancelled, result.ErrorCategory);
            Assert.Equal(SessionState.Disconnected, client.State);
            Assert.False(client.CanAttemptResume);
            Assert.Null(client.ActiveSessionId);
        }

        // Part B: Calling CancelPendingConnect AFTER ConnectAsync succeeds must NOT disturb the healthy session.
        await using var realServer = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
            });
        await realServer.StartAsync();

        var healthyPins = new InMemoryServerFingerprintPinStore();
        healthyPins.SavePin("127.0.0.1", realServer.BoundEndPoint!.Port, pki.ServerFingerprintHex);
        var healthyCollector = new SyntheticOverviewCollector("HEALTHY-AFTER-CONNECT");

        await using var healthyClient = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = realServer.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertB,
                ClientVersion = "0.1.2",
                PinStore = healthyPins,
            },
            healthyCollector);

        var ok = await EphemeralTestPki.ConnectAndApproveAsync(realServer, healthyClient);
        Assert.True(ok.Succeeded);

        healthyClient.CancelPendingConnect();

        Assert.Equal(SessionState.Connected, healthyClient.State);
        Assert.True(healthyClient.CanAttemptResume);
        Assert.True(await realServer.RequestOverviewRefreshAsync(ok.SessionId!));
        Assert.Equal(2, healthyCollector.InvocationCount);
    }

    [Fact]
    public void ReleaseGate_FilePinStore_TwoInstances_MergeDifferentEndpoints_RejectConflict_AndResetDoesNotResurrect()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"diagspan-rg-pins-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        var pinPath = Path.Combine(tempRoot, "server-pins.json");

        const string fp1 = "1111111111111111111111111111111111111111111111111111111111111111";
        const string fp2 = "2222222222222222222222222222222222222222222222222222222222222222";
        const string fp3 = "3333333333333333333333333333333333333333333333333333333333333333";

        try
        {
            var storeA = new FileServerFingerprintPinStore(pinPath);
            var storeB = new FileServerFingerprintPinStore(pinPath);

            // 1. Two instances write different endpoints -> strict disk reload + merge preserves both.
            storeA.SavePin("10.0.0.1", 8443, fp1);
            storeB.SavePin("10.0.0.2", 8443, fp2);

            Assert.Equal(fp1, storeA.GetPinnedFingerprint("10.0.0.1", 8443));
            Assert.Equal(fp2, storeA.GetPinnedFingerprint("10.0.0.2", 8443));
            Assert.Equal(fp1, storeB.GetPinnedFingerprint("10.0.0.1", 8443));
            Assert.Equal(fp2, storeB.GetPinnedFingerprint("10.0.0.2", 8443));

            // 2. Same endpoint with different fingerprint must NOT overwrite without explicit reset.
            Assert.ThrowsAny<InvalidOperationException>(() => storeA.SavePin("10.0.0.2", 8443, fp3));
            Assert.Equal(fp2, storeA.GetPinnedFingerprint("10.0.0.2", 8443));
            Assert.Equal(fp2, storeB.GetPinnedFingerprint("10.0.0.2", 8443));

            // Idempotent re-save of identical fingerprint succeeds.
            storeA.SavePin("10.0.0.2", 8443, fp2);
            Assert.Equal(fp2, storeB.GetPinnedFingerprint("10.0.0.2", 8443));

            // 3. Reset in storeA must be visible in storeB and NOT resurrected when storeB saves another endpoint.
            Assert.True(storeA.ResetPin("10.0.0.1", 8443));
            Assert.Null(storeB.GetPinnedFingerprint("10.0.0.1", 8443));

            storeB.SavePin("10.0.0.3", 8443, fp3);
            Assert.Null(storeA.GetPinnedFingerprint("10.0.0.1", 8443));
            Assert.Null(storeB.GetPinnedFingerprint("10.0.0.1", 8443));
            Assert.Equal(fp3, storeA.GetPinnedFingerprint("10.0.0.3", 8443));

            // 4. After explicit reset, saving a new fingerprint for the reset endpoint succeeds.
            storeB.SavePin("10.0.0.1", 8443, fp3);
            Assert.Equal(fp3, storeA.GetPinnedFingerprint("10.0.0.1", 8443));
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
    public async Task ReleaseGate_FilePinStore_CorruptOrUnreadableAfterInit_FailsSafelyWithoutBypassOrUnhandledException()
    {
        using var pki = EphemeralTestPki.Create();
        var tempRoot = Path.Combine(Path.GetTempPath(), $"diagspan-rg-corrupt-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        var pinPath = Path.Combine(tempRoot, "server-pins.json");

        try
        {
            await using var server = new DiagSpanTlsServer(
                new DiagSpanServerOptions
                {
                    BindAddress = IPAddress.Loopback,
                    Port = 0,
                    ServerCertificate = pki.ServerCert,
                });
            await server.StartAsync();
            Assert.NotNull(server.BoundEndPoint);

            var store = new FileServerFingerprintPinStore(pinPath);
            store.SavePin("127.0.0.1", server.BoundEndPoint.Port, pki.ServerFingerprintHex);

            // Corrupt the file on disk AFTER store construction.
            File.WriteAllText(pinPath, "{ corrupted json");

            Assert.Throws<InvalidDataException>(() => store.GetPinnedFingerprint("127.0.0.1", server.BoundEndPoint.Port));
            Assert.Throws<InvalidDataException>(() => store.SavePin("127.0.0.1", 9999, pki.ServerFingerprintHex));
            Assert.Throws<InvalidDataException>(() => store.ResetPin("127.0.0.1", server.BoundEndPoint.Port));
            Assert.Throws<InvalidDataException>(() => store.GetAllPins());

            var promptInvoked = false;
            var collector = new SyntheticOverviewCollector("CORRUPT-PIN-PC");
            await using var client = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = "127.0.0.1",
                    Port = server.BoundEndPoint.Port,
                    ClientCertificate = pki.ClientCertA,
                    ClientVersion = "0.1.2",
                    PinStore = store,
                    ConfirmServerFingerprint = _ =>
                    {
                        promptInvoked = true;
                        return true;
                    },
                },
                collector);

            // Must fail safely with SessionAuthResult instead of throwing unhandled exception or bypassing to TOFU.
            var result = await client.ConnectAsync().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.False(result.Succeeded);
            Assert.Equal(SafeErrorCategory.CertificateValidationFailed, result.ErrorCategory);
            Assert.False(promptInvoked);
            Assert.Equal(0, collector.InvocationCount);
            Assert.Equal(SessionState.Disconnected, client.State);

            // Replace file with a directory to force IO read failure: must also fail safely without bypass.
            File.Delete(pinPath);
            Directory.CreateDirectory(pinPath);

            Assert.ThrowsAny<IOException>(() => store.GetPinnedFingerprint("127.0.0.1", server.BoundEndPoint.Port));
            var ioFailure = await client.ConnectAsync().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.False(ioFailure.Succeeded);
            Assert.Equal(SafeErrorCategory.CertificateValidationFailed, ioFailure.ErrorCategory);
            Assert.False(promptInvoked);
            Assert.Equal(0, collector.InvocationCount);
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
    public void ReleaseGate_FilePinStore_DuplicateJsonKeyWithDifferentValue_ThrowsInvalidDataException()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"diagspan-rg-dupkey-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        var pinPath = Path.Combine(tempRoot, "server-pins.json");

        const string fp1 = "1111111111111111111111111111111111111111111111111111111111111111";
        const string fp2 = "2222222222222222222222222222222222222222222222222222222222222222";
        var duplicateJson = $"{{\"127.0.0.1:8443\":\"{fp1}\",\"127.0.0.1:8443\":\"{fp2}\"}}";

        try
        {
            var store = new FileServerFingerprintPinStore(pinPath);
            File.WriteAllText(pinPath, duplicateJson);

            Assert.Throws<InvalidDataException>(() => new FileServerFingerprintPinStore(pinPath));
            Assert.Throws<InvalidDataException>(() => store.GetPinnedFingerprint("127.0.0.1", 8443));
            Assert.Throws<InvalidDataException>(() => store.SavePin("127.0.0.1", 9443, fp1));
            Assert.Throws<InvalidDataException>(() => store.ResetPin("127.0.0.1", 8443));
            Assert.Throws<InvalidDataException>(() => store.GetAllPins());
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
    public void ReleaseGate_FilePinStore_ParentPathIsRegularFile_ThrowsIOException()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"diagspan-rg-parentfile-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        var blockingFile = Path.Combine(tempRoot, "parent-is-file");
        var pinPathUnderFile = Path.Combine(blockingFile, "server-pins.json");
        var nestedPinPathUnderFile = Path.Combine(blockingFile, "nested", "server-pins.json");
        var switchedParent = Path.Combine(tempRoot, "switched-parent");
        var switchedPinPath = Path.Combine(switchedParent, "server-pins.json");

        const string fp1 = "1111111111111111111111111111111111111111111111111111111111111111";

        try
        {
            File.WriteAllText(blockingFile, "not a directory");

            Assert.ThrowsAny<IOException>(() => new FileServerFingerprintPinStore(pinPathUnderFile));
            Assert.ThrowsAny<IOException>(() => new FileServerFingerprintPinStore(nestedPinPathUnderFile));

            // Also verify an already-constructed store rejects read/write/reset if its parent directory becomes a file.
            var store = new FileServerFingerprintPinStore(switchedPinPath);
            store.SavePin("127.0.0.1", 8443, fp1);

            Directory.Delete(switchedParent, recursive: true);
            File.WriteAllText(switchedParent, "replaced with regular file");

            Assert.ThrowsAny<IOException>(() => store.GetPinnedFingerprint("127.0.0.1", 8443));
            Assert.ThrowsAny<IOException>(() => store.SavePin("127.0.0.1", 9443, fp1));
            Assert.ThrowsAny<IOException>(() => store.ResetPin("127.0.0.1", 8443));
            Assert.ThrowsAny<IOException>(() => store.GetAllPins());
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
    public async Task FinalGate_ServerRefreshGate_BlocksRefreshBeforeConnectReadyAndResumeResponseAreWritten()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();
        using var innerStore = SqliteTrustedDeviceStore.CreateInMemory();

        var postUpsertVerifyEntered = new ManualResetEventSlim(false);
        var allowConnectReadyWrite = new ManualResetEventSlim(false);
        var upsertDone = 0;
        var connectReadyGateArmed = 0;

        var postResumeUpdateVerifyEntered = new ManualResetEventSlim(false);
        var allowResumeResponseWrite = new ManualResetEventSlim(false);
        var resumeGateArmed = 0;
        var resumeUpdateDone = 0;

        using var blockingStore = new BlockingTrustedDeviceStore(
            innerStore,
            onAfterUpsert: () => Volatile.Write(ref upsertDone, 1),
            onAfterUpdateMetadata: () =>
            {
                if (Volatile.Read(ref resumeGateArmed) != 0)
                {
                    Volatile.Write(ref resumeUpdateDone, 1);
                }
            },
            onBeforeIsTrusted: () =>
            {
                if (Volatile.Read(ref upsertDone) != 0
                    && Interlocked.Exchange(ref connectReadyGateArmed, 1) == 0)
                {
                    postUpsertVerifyEntered.Set();
                    allowConnectReadyWrite.Wait(TimeSpan.FromSeconds(5));
                }
                else if (Volatile.Read(ref resumeUpdateDone) != 0
                    && Interlocked.Exchange(ref resumeGateArmed, 2) == 1)
                {
                    postResumeUpdateVerifyEntered.Set();
                    allowResumeResponseWrite.Wait(TimeSpan.FromSeconds(5));
                }
            });

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
                TrustedDeviceStore = blockingStore,
                IoTimeout = TimeSpan.FromSeconds(5),
                SessionOptions = new SessionOptions { RequestTimeout = TimeSpan.FromSeconds(2) },
            },
            timeProvider: clock);

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint.Port, pki.ServerFingerprintHex);

        // Part A: Initial ConnectReady refresh gate
        var collector = new SyntheticOverviewCollector("GATE-CONNECT-PC", clientVersion: "0.1.2", timeProvider: clock);
        await using (var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
                IoTimeout = TimeSpan.FromSeconds(5),
            },
            collector,
            clock))
        {
            var pendingTask = EphemeralTestPki.WaitForPendingApprovalAsync(server, pki.ClientKeyIdA, TimeSpan.FromSeconds(5));
            var connectTask = client.ConnectAsync();

            var pending = await pendingTask;
            var approveTask = server.ApprovePendingRequestAsync(pending.RequestId);

            // Blocked inside RegisterVerifyAndSendConnectReadyAsync: connection is registered, ConnectReady NOT yet written!
            Assert.True(postUpsertVerifyEntered.Wait(TimeSpan.FromSeconds(5)));

            var registeredSession = Assert.Single(server.SessionManager.GetVisibleSessions());
            var prematureRefreshTask = server.RequestOverviewRefreshAsync(registeredSession.SessionId);

            // Must be rejected immediately by the refresh gate instead of racing ahead of ConnectReady.
            var prematureCompleted = await Task.WhenAny(prematureRefreshTask, Task.Delay(TimeSpan.FromMilliseconds(500)));
            Assert.Same(prematureRefreshTask, prematureCompleted);
            Assert.False(await prematureRefreshTask);

            allowConnectReadyWrite.Set();

            Assert.True(await approveTask.WaitAsync(TimeSpan.FromSeconds(5)));
            var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(auth.Succeeded);
            Assert.Equal(1, collector.InvocationCount);

            // Once ConnectReady is written, refresh must succeed normally.
            Assert.True(await server.RequestOverviewRefreshAsync(auth.SessionId!));
            Assert.Equal(2, collector.InvocationCount);

            await client.DisconnectAsync();
        }

        // Part B: ResumeResponse refresh gate (using trusted ClientCertB via deterministic SessionManager + raw mTLS ResumeRequest)
        innerStore.UpsertApprovedDevice(pki.ClientKeyIdB, "GATE-RESUME-PC", "127.0.0.1", "0.1.2", clock.GetUtcNow());
        var initialTrusted = server.SessionManager.TryConnectTrusted(pki.ClientKeyIdB, "127.0.0.1", "0.1.2");
        Assert.True(initialTrusted.Succeeded);
        Assert.True(server.SessionManager.MarkTemporarilyOffline(initialTrusted.SessionId!));

        Volatile.Write(ref resumeGateArmed, 1);

        using var resumeTcp = new TcpClient();
        await resumeTcp.ConnectAsync(IPAddress.Loopback, server.BoundEndPoint.Port);
        await using var resumeSsl = new SslStream(
            resumeTcp.GetStream(),
            leaveInnerStreamOpen: false,
            (_, cert, _, _) => cert is not null &&
                ValidateExpectedServerCertificate(cert, pki.ServerFingerprintHex));

        await resumeSsl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "127.0.0.1",
            ClientCertificates = new X509CertificateCollection { pki.ClientCertB },
            AllowTlsResume = false,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        });

        await BoundedMessageFramer.WriteEnvelopeAsync(
            resumeSsl,
            BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.ResumeRequest,
                new ResumeRequestPayload(initialTrusted.SessionId!, initialTrusted.ResumeToken!)),
            TimeSpan.FromSeconds(5),
            CancellationToken.None);

        // Blocked inside RegisterAndSendResumeResponseAsync: connection registered, ResumeResponse NOT yet written!
        Assert.True(postResumeUpdateVerifyEntered.Wait(TimeSpan.FromSeconds(5)));

        var prematureResumeRefreshTask = server.RequestOverviewRefreshAsync(initialTrusted.SessionId!);
        var prematureResumeCompleted = await Task.WhenAny(prematureResumeRefreshTask, Task.Delay(TimeSpan.FromMilliseconds(500)));
        Assert.Same(prematureResumeRefreshTask, prematureResumeCompleted);
        Assert.False(await prematureResumeRefreshTask);

        allowResumeResponseWrite.Set();

        // First envelope on stream MUST be ResumeResponse, never RefreshOverviewRequest!
        var firstReply = await BoundedMessageFramer.ReadEnvelopeAsync(resumeSsl, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.NotNull(firstReply);
        Assert.Equal(ProtocolMessageType.ResumeResponse, firstReply.Type);
        var resumeResp = BoundedMessageFramer.DeserializePayload<ResumeResponsePayload>(firstReply);
        Assert.True(resumeResp.Succeeded);
    }

    [Fact]
    public async Task FinalGate_ClientInitialAckFollowedByImmediateEofOrEndNotice_TransitionsCleanlyWithoutStaleConnectedOrResurrection()
    {
        using var pki = EphemeralTestPki.Create();

        // Part A: Initial OverviewAck(0, true) immediately followed by EOF (5 iterations for deterministic catch).
        for (var i = 0; i < 5; i++)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            using var serverCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

            var fakeServerTask = Task.Run(async () =>
            {
                using var tcp = await listener.AcceptTcpClientAsync(serverCts.Token);
                await using var ssl = new SslStream(
                    tcp.GetStream(),
                    leaveInnerStreamOpen: false,
                    (_, cert, _, _) => ValidateExpectedClientCertificate(cert, pki.ClientKeyIdA));
                await ssl.AuthenticateAsServerAsync(
                    new SslServerAuthenticationOptions
                    {
                        ServerCertificate = pki.ServerCert,
                        ClientCertificateRequired = true,
                        AllowTlsResume = false,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    },
                    serverCts.Token);

                var req = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), serverCts.Token);
                Assert.NotNull(req);
                Assert.Equal(ProtocolMessageType.ConnectRequest, req.Type);

                var sid = $"sess-ack-eof-{i}";
                await BoundedMessageFramer.WriteEnvelopeAsync(
                    ssl,
                    BoundedMessageFramer.CreateEnvelope(
                        ProtocolMessageType.ConnectResponse,
                        new ConnectResponsePayload(
                            true,
                            sid,
                            Guid.NewGuid().ToString("N"),
                            DateTimeOffset.UtcNow.AddMinutes(10),
                            SafeErrorCategory.None,
                            string.Empty)),
                    TimeSpan.FromSeconds(5),
                    serverCts.Token);

                var confirm = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), serverCts.Token);
                Assert.NotNull(confirm);
                Assert.Equal(ProtocolMessageType.ConnectConfirm, confirm.Type);

                await BoundedMessageFramer.WriteEnvelopeAsync(
                    ssl,
                    BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.ConnectReady, new ConnectReadyPayload(sid)),
                    TimeSpan.FromSeconds(5),
                    serverCts.Token);

                var snapshot = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), serverCts.Token);
                Assert.NotNull(snapshot);
                Assert.Equal(ProtocolMessageType.OverviewSnapshot, snapshot.Type);

                // Write OverviewAck(0, true) and immediately close TLS/TCP (EOF).
                await BoundedMessageFramer.WriteEnvelopeAsync(
                    ssl,
                    BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.OverviewAck, new OverviewAckPayload(0, true)),
                    TimeSpan.FromSeconds(5),
                    serverCts.Token);
                await ssl.ShutdownAsync();
            });

            var pinStore = new InMemoryServerFingerprintPinStore();
            pinStore.SavePin("127.0.0.1", port, pki.ServerFingerprintHex);

            var offlineTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            await using var client = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = "127.0.0.1",
                    Port = port,
                    ClientCertificate = pki.ClientCertA,
                    ClientVersion = "0.1.2",
                    PinStore = pinStore,
                },
                new SyntheticOverviewCollector("EOF-AFTER-ACK-PC"));

            client.StateChanged += (state, _) =>
            {
                if (state == SessionState.TemporarilyOffline)
                {
                    offlineTcs.TrySetResult();
                }
            };

            var auth = await client.ConnectAsync().WaitAsync(TimeSpan.FromSeconds(5));
            await fakeServerTask.WaitAsync(TimeSpan.FromSeconds(5));

            Assert.True(auth.Succeeded);
            await offlineTcs.Task.WaitAsync(TimeSpan.FromSeconds(2));
            Assert.Equal(SessionState.TemporarilyOffline, client.State);
            Assert.True(client.CanAttemptResume);
        }

        // Part B: Initial OverviewAck(0, true) immediately followed by EndSessionNotice must end cleanly and NEVER resurrect reconnect.
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            using var serverCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

            var fakeServerTask = Task.Run(async () =>
            {
                using var tcp = await listener.AcceptTcpClientAsync(serverCts.Token);
                await using var ssl = new SslStream(
                    tcp.GetStream(),
                    leaveInnerStreamOpen: false,
                    (_, cert, _, _) => ValidateExpectedClientCertificate(cert, pki.ClientKeyIdA));
                await ssl.AuthenticateAsServerAsync(
                    new SslServerAuthenticationOptions
                    {
                        ServerCertificate = pki.ServerCert,
                        ClientCertificateRequired = true,
                        AllowTlsResume = false,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    },
                    serverCts.Token);

                var req = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), serverCts.Token);
                Assert.NotNull(req);
                Assert.Equal(ProtocolMessageType.ConnectRequest, req.Type);

                const string sid = "sess-ack-end-001";
                await BoundedMessageFramer.WriteEnvelopeAsync(
                    ssl,
                    BoundedMessageFramer.CreateEnvelope(
                        ProtocolMessageType.ConnectResponse,
                        new ConnectResponsePayload(
                            true,
                            sid,
                            Guid.NewGuid().ToString("N"),
                            DateTimeOffset.UtcNow.AddMinutes(10),
                            SafeErrorCategory.None,
                            string.Empty)),
                    TimeSpan.FromSeconds(5),
                    serverCts.Token);

                var confirm = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), serverCts.Token);
                Assert.NotNull(confirm);
                Assert.Equal(ProtocolMessageType.ConnectConfirm, confirm.Type);

                await BoundedMessageFramer.WriteEnvelopeAsync(
                    ssl,
                    BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.ConnectReady, new ConnectReadyPayload(sid)),
                    TimeSpan.FromSeconds(5),
                    serverCts.Token);

                var snapshot = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), serverCts.Token);
                Assert.NotNull(snapshot);
                Assert.Equal(ProtocolMessageType.OverviewSnapshot, snapshot.Type);

                await BoundedMessageFramer.WriteEnvelopeAsync(
                    ssl,
                    BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.OverviewAck, new OverviewAckPayload(0, true)),
                    TimeSpan.FromSeconds(5),
                    serverCts.Token);
                await BoundedMessageFramer.WriteEnvelopeAsync(
                    ssl,
                    BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.EndSessionNotice, new EndSessionPayload(SessionEndReason.ServerRevoked)),
                    TimeSpan.FromSeconds(5),
                    serverCts.Token);
                await ssl.ShutdownAsync();
            });

            var pinStore = new InMemoryServerFingerprintPinStore();
            pinStore.SavePin("127.0.0.1", port, pki.ServerFingerprintHex);

            var endedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var observedStates = new ConcurrentQueue<SessionState>();

            await using var client = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = "127.0.0.1",
                    Port = port,
                    ClientCertificate = pki.ClientCertA,
                    ClientVersion = "0.1.2",
                    PinStore = pinStore,
                },
                new SyntheticOverviewCollector("END-AFTER-ACK-PC"));

            client.StateChanged += (state, _) =>
            {
                observedStates.Enqueue(state);
                if (state == SessionState.Ended)
                {
                    endedTcs.TrySetResult();
                }
            };

            _ = await client.ConnectAsync().WaitAsync(TimeSpan.FromSeconds(5));
            await fakeServerTask.WaitAsync(TimeSpan.FromSeconds(5));
            await endedTcs.Task.WaitAsync(TimeSpan.FromSeconds(2));

            Assert.Equal(SessionState.Ended, client.State);
            Assert.False(client.CanAttemptResume);
            Assert.Null(client.ActiveSessionId);
            Assert.DoesNotContain(SessionState.TemporarilyOffline, observedStates);
            Assert.False((await client.TryResumeAsync()).Succeeded);
        }
    }

    [Fact]
    public void FinalGate_FilePinStore_StableLockFileExclusive_EnforcesBoundedTimeoutAndAllowsAfterRelease()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"diagspan-fg-lockfile-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        var pinPath = Path.Combine(tempRoot, "server-pins.json");
        var lockPath = $"{pinPath}.lock";

        const string fp1 = "1111111111111111111111111111111111111111111111111111111111111111";
        const string fp2 = "2222222222222222222222222222222222222222222222222222222222222222";

        try
        {
            var store = new FileServerFingerprintPinStore(pinPath, TimeSpan.FromMilliseconds(200));
            store.SavePin("10.0.0.1", 8443, fp1);

            // Stable .lock file must remain in place (never deleted after operations).
            Assert.True(File.Exists(lockPath));

            // Holding the stable .lock file exclusively (simulating another login session / process) must block with bounded TimeoutException.
            using (var externalLock = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
            {
                Assert.Throws<TimeoutException>(() => store.GetPinnedFingerprint("10.0.0.1", 8443));
                Assert.Throws<TimeoutException>(() => store.SavePin("10.0.0.2", 8443, fp2));
                Assert.Throws<TimeoutException>(() => store.ResetPin("10.0.0.1", 8443));
            }

            // Once released, reads/writes succeed immediately and .lock file stays present.
            Assert.Equal(fp1, store.GetPinnedFingerprint("10.0.0.1", 8443));
            store.SavePin("10.0.0.2", 8443, fp2);
            Assert.Equal(fp2, store.GetPinnedFingerprint("10.0.0.2", 8443));
            Assert.True(File.Exists(lockPath));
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
    public async Task EdgeGate_CancelPendingConnect_BetweenInitialAckAndFinalCommit_LinearizesWithoutSwallowingPostSuccessEof()
    {
        using var pki = EphemeralTestPki.Create();

        // Part A: Block 2nd SharingOverview, hold _sessionSync synchronously while releasing callback, cancel before final commit lock.
        {
            var allowServerEof = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var serverCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var fakeServerTask = RunAckThenHoldEofServerAsync(listener, pki, "sess-edge-cancel-race", allowServerEof.Task, serverCts.Token);

            var pinStore = new InMemoryServerFingerprintPinStore();
            pinStore.SavePin("127.0.0.1", port, pki.ServerFingerprintHex);

            var secondSharingEntered = new ManualResetEventSlim(false);
            var releaseSecondSharing = new ManualResetEventSlim(false);
            var sharingCount = 0;

            await using var client = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = "127.0.0.1",
                    Port = port,
                    ClientCertificate = pki.ClientCertA,
                    ClientVersion = "0.1.2",
                    PinStore = pinStore,
                },
                new SyntheticOverviewCollector("EDGE-CANCEL-PC"));

            var sessionSyncField = typeof(DiagSpanTlsClient).GetField("_sessionSync", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(sessionSyncField);
            var sessionSync = sessionSyncField.GetValue(client);
            Assert.NotNull(sessionSync);

            client.StateChanged += (state, taskKey) =>
            {
                if (state == SessionState.Connected
                    && string.Equals(taskKey, "Status.SharingOverview", StringComparison.Ordinal)
                    && Interlocked.Increment(ref sharingCount) == 2)
                {
                    secondSharingEntered.Set();
                    releaseSecondSharing.Wait(TimeSpan.FromSeconds(5));
                }
            };

            var connectTask = client.ConnectAsync();
            Assert.True(secondSharingEntered.Wait(TimeSpan.FromSeconds(5)));

            // Synchronously hold _sessionSync (never await inside lock!) while releasing the 2nd SharingOverview callback,
            // wait briefly so ConnectAsync reaches the final commit lock, then cancel before releasing _sessionSync.
            lock (sessionSync)
            {
                releaseSecondSharing.Set();
                Thread.Sleep(50);
                client.CancelPendingConnect();
            }

            allowServerEof.TrySetResult();

            var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(5));
            await fakeServerTask.WaitAsync(TimeSpan.FromSeconds(5));

            Assert.False(auth.Succeeded);
            Assert.Equal(SafeErrorCategory.ApprovalCancelled, auth.ErrorCategory);
            Assert.Equal(SessionState.Disconnected, client.State);
            Assert.False(client.CanAttemptResume);
            Assert.Null(client.ActiveSessionId);
        }

        // Part B: CancelPendingConnect AFTER ConnectAsync commits must NOT swallow a subsequent EOF.
        {
            var allowServerEof = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var serverCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var fakeServerTask = RunAckThenHoldEofServerAsync(listener, pki, "sess-edge-post-commit-eof", allowServerEof.Task, serverCts.Token);

            var pinStore = new InMemoryServerFingerprintPinStore();
            pinStore.SavePin("127.0.0.1", port, pki.ServerFingerprintHex);

            var offlineTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            await using var client = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = "127.0.0.1",
                    Port = port,
                    ClientCertificate = pki.ClientCertA,
                    ClientVersion = "0.1.2",
                    PinStore = pinStore,
                },
                new SyntheticOverviewCollector("EDGE-POST-COMMIT-PC"));

            client.StateChanged += (state, _) =>
            {
                if (state == SessionState.TemporarilyOffline)
                {
                    offlineTcs.TrySetResult();
                }
            };

            var auth = await client.ConnectAsync().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(auth.Succeeded);

            client.CancelPendingConnect();
            allowServerEof.TrySetResult();

            await fakeServerTask.WaitAsync(TimeSpan.FromSeconds(5));
            await offlineTcs.Task.WaitAsync(TimeSpan.FromSeconds(2));
            Assert.Equal(SessionState.TemporarilyOffline, client.State);
            Assert.True(client.CanAttemptResume);
        }
    }

    [Fact]
    public async Task EdgeGate_StateChanged_OrderedAcrossConcurrentRefreshAckAndServerDisconnect_AndRefreshCannotResurrectEnded()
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

        var collector = new SyntheticOverviewCollector("EDGE-ORDER-PC", clientVersion: "0.1.2", timeProvider: clock);
        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
            },
            collector,
            clock);

        var thirdSharingEntered = new ManualResetEventSlim(false);
        var releaseThirdSharing = new ManualResetEventSlim(false);
        var sub1SharingCount = 0;
        var sub2SharingCount = 0;

        var sub1Events = new ConcurrentQueue<(SessionState State, string TaskKey)>();
        var sub2Events = new ConcurrentQueue<(SessionState State, string TaskKey)>();
        var sub2SawEnded = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sub2SawThirdSharing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        // Subscriber 1: blocks on the 3rd SharingOverview (after refresh ACK).
        client.StateChanged += (state, taskKey) =>
        {
            sub1Events.Enqueue((state, taskKey));
            if (state == SessionState.Connected
                && string.Equals(taskKey, "Status.SharingOverview", StringComparison.Ordinal)
                && Interlocked.Increment(ref sub1SharingCount) == 3)
            {
                thirdSharingEntered.Set();
                releaseThirdSharing.Wait(TimeSpan.FromSeconds(5));
            }
        };

        // Subscriber 2: records exact observed order.
        client.StateChanged += (state, taskKey) =>
        {
            sub2Events.Enqueue((state, taskKey));
            if (state == SessionState.Connected
                && string.Equals(taskKey, "Status.SharingOverview", StringComparison.Ordinal)
                && Interlocked.Increment(ref sub2SharingCount) == 3)
            {
                sub2SawThirdSharing.TrySetResult();
            }

            if (state == SessionState.Ended)
            {
                sub2SawEnded.TrySetResult();
            }
        };

        var auth = await EphemeralTestPki.ConnectAndApproveAsync(server, client);
        Assert.True(auth.Succeeded);

        var refreshTask = server.RequestOverviewRefreshAsync(auth.SessionId!);
        Assert.True(thirdSharingEntered.Wait(TimeSpan.FromSeconds(5)));

        // While Subscriber 1 is blocked on the 3rd SharingOverview, server actively disconnects the session.
        Assert.True(await server.DisconnectSessionAsync(auth.SessionId!));

        // Client State must transition to Ended promptly without waiting for Subscriber 1 to unblock.
        var deadline = DateTimeOffset.UtcNow.AddSeconds(3);
        while (client.State != SessionState.Ended && DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(20);
        }

        Assert.Equal(SessionState.Ended, client.State);

        // Unblock Subscriber 1 and wait until Subscriber 2 has seen BOTH the 3rd SharingOverview and Ended before comparing order.
        releaseThirdSharing.Set();
        _ = await refreshTask.WaitAsync(TimeSpan.FromSeconds(3));
        await Task.WhenAll(
            sub2SawThirdSharing.Task.WaitAsync(TimeSpan.FromSeconds(3)),
            sub2SawEnded.Task.WaitAsync(TimeSpan.FromSeconds(3)));

        var list1 = sub1Events.ToArray();
        var list2 = sub2Events.ToArray();

        Assert.NotEmpty(list1);
        Assert.Equal(list1, list2);
        Assert.Equal(SessionState.Ended, list2[^1].State);
        Assert.Equal(1, list2.Count(e => e.State == SessionState.Ended));
        Assert.Equal(SessionState.Ended, client.State);
        Assert.False(client.CanAttemptResume);
    }

    private static async Task RunAckThenHoldEofServerAsync(
        TcpListener listener,
        EphemeralTestPki pki,
        string sessionId,
        Task allowEofTask,
        CancellationToken ct)
    {
        using var tcp = await listener.AcceptTcpClientAsync(ct);
        await using var ssl = new SslStream(
            tcp.GetStream(),
            leaveInnerStreamOpen: false,
            (_, cert, _, _) => ValidateExpectedClientCertificate(cert, pki.ClientKeyIdA));
        await ssl.AuthenticateAsServerAsync(
            new SslServerAuthenticationOptions
            {
                ServerCertificate = pki.ServerCert,
                ClientCertificateRequired = true,
                AllowTlsResume = false,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            },
            ct);

        var req = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), ct);
        Assert.NotNull(req);
        Assert.Equal(ProtocolMessageType.ConnectRequest, req.Type);

        await BoundedMessageFramer.WriteEnvelopeAsync(
            ssl,
            BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.ConnectResponse,
                new ConnectResponsePayload(
                    true,
                    sessionId,
                    Guid.NewGuid().ToString("N"),
                    DateTimeOffset.UtcNow.AddMinutes(10),
                    SafeErrorCategory.None,
                    string.Empty)),
            TimeSpan.FromSeconds(5),
            ct);

        var confirm = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), ct);
        Assert.NotNull(confirm);
        Assert.Equal(ProtocolMessageType.ConnectConfirm, confirm.Type);

        await BoundedMessageFramer.WriteEnvelopeAsync(
            ssl,
            BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.ConnectReady, new ConnectReadyPayload(sessionId)),
            TimeSpan.FromSeconds(5),
            ct);

        var snapshot = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), ct);
        Assert.NotNull(snapshot);
        Assert.Equal(ProtocolMessageType.OverviewSnapshot, snapshot.Type);

        await BoundedMessageFramer.WriteEnvelopeAsync(
            ssl,
            BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.OverviewAck, new OverviewAckPayload(0, true)),
            TimeSpan.FromSeconds(5),
            ct);

        await allowEofTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
        try
        {
            await ssl.ShutdownAsync();
        }
        catch
        {
        }
    }

    [Fact]
    public void EdgeGate_FilePinStore_NonContentionLockIOException_FailsImmediatelyWithoutRetryTimeout()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"diagspan-eg-lockio-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            // 1. Non-contention lock file error must fail immediately (NOT retry for 5s into TimeoutException).
            var badPinPath = Path.Combine(tempRoot, "non-contention.json");
            var badLockPath = $"{badPinPath}.lock";
            var sw = Stopwatch.StartNew();

            if (OperatingSystem.IsWindows())
            {
                // Portable on Windows without symlink privileges: read-only lock file fails FileAccess.ReadWrite immediately.
                File.WriteAllText(badLockPath, string.Empty);
                File.SetAttributes(badLockPath, FileAttributes.ReadOnly);
                try
                {
                    Assert.Throws<UnauthorizedAccessException>(
                        () => new FileServerFingerprintPinStore(badPinPath, TimeSpan.FromSeconds(5)));
                }
                finally
                {
                    File.SetAttributes(badLockPath, FileAttributes.Normal);
                }
            }
            else
            {
                // On Unix/Linux: self-referencing .lock symlink produces ELOOP IOException (not a sharing conflict).
                File.CreateSymbolicLink(badLockPath, badLockPath);
                var ex = Assert.ThrowsAny<IOException>(
                    () => new FileServerFingerprintPinStore(badPinPath, TimeSpan.FromSeconds(5)));
                Assert.IsNotType<TimeoutException>(ex);
            }

            sw.Stop();
            Assert.True(
                sw.Elapsed < TimeSpan.FromSeconds(1),
                $"Expected immediate failure on non-contention lock error, but waited {sw.Elapsed.TotalMilliseconds:F0} ms.");

            // 2. Real FileShare.None contention must still retry boundedly and throw TimeoutException, then succeed after release.
            var realPinPath = Path.Combine(tempRoot, "real-contention.json");
            var realLockPath = $"{realPinPath}.lock";
            const string fp = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

            var store = new FileServerFingerprintPinStore(realPinPath, TimeSpan.FromMilliseconds(200));
            store.SavePin("10.0.0.9", 8443, fp);
            Assert.True(File.Exists(realLockPath));

            using (var held = new FileStream(realLockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
            {
                Assert.Throws<TimeoutException>(() => store.GetPinnedFingerprint("10.0.0.9", 8443));
            }

            Assert.Equal(fp, store.GetPinnedFingerprint("10.0.0.9", 8443));
            Assert.True(File.Exists(realLockPath));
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
    public async Task GracefulClose_ClientDisconnectAfterRefresh_WaitsForPeerCloseAndEndsAsClientDisconnected()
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

        var collector = new SyntheticOverviewCollector("GRACEFUL-CLOSE-PC", clientVersion: "0.1.2", timeProvider: clock);
        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
            },
            collector,
            clock);

        var auth = await EphemeralTestPki.ConnectAndApproveAsync(server, client);
        Assert.True(auth.Succeeded);

        var refreshGateArmed = 0;
        var serverPausedBeforeNextRead = new ManualResetEventSlim(false);
        var allowServerNextRead = new ManualResetEventSlim(false);
        var serverObservedFinalState = new TaskCompletionSource<DeviceSessionSnapshot>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        void OnServerSessionsChanged()
        {
            var latest = server.SessionManager.GetSession(auth.SessionId!);
            if (latest is { State: SessionState.Connected, RefreshSequence: > 0 }
                && Interlocked.CompareExchange(ref refreshGateArmed, 2, 1) == 1)
            {
                serverPausedBeforeNextRead.Set();
                allowServerNextRead.Wait(TimeSpan.FromSeconds(5));
                return;
            }

            if (latest is not null && latest.State != SessionState.Connected)
            {
                serverObservedFinalState.TrySetResult(latest);
            }
        }

        server.SessionsChanged += OnServerSessionsChanged;
        try
        {
            Volatile.Write(ref refreshGateArmed, 1);
            Assert.True(await server.RequestOverviewRefreshAsync(auth.SessionId!).WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.True(serverPausedBeforeNextRead.Wait(TimeSpan.FromSeconds(5)));

            // Client initiates graceful disconnect while server has NOT started its next ReadEnvelopeAsync yet.
            var disconnectTask = client.DisconnectAsync();

            // Must NOT tear down the stream prematurely before peer processes EndSessionNotice and closes.
            await Task.Delay(250);
            Assert.Equal(SessionState.Ended, client.State);
            Assert.False(client.CanAttemptResume);
            Assert.False(disconnectTask.IsCompleted);

            // Release server to read EndSessionNotice and close cleanly.
            allowServerNextRead.Set();

            await disconnectTask.WaitAsync(TimeSpan.FromSeconds(3));
            var finalSession = await serverObservedFinalState.Task.WaitAsync(TimeSpan.FromSeconds(3));

            Assert.Equal(SessionState.Ended, finalSession.State);
            Assert.Equal(SessionEndReason.ClientDisconnected, finalSession.EndReason);
            Assert.Equal(0, server.SessionManager.GetOnlineCount());
        }
        finally
        {
            allowServerNextRead.Set();
            server.SessionsChanged -= OnServerSessionsChanged;
        }
    }

    private static bool ValidateExpectedClientCertificate(X509Certificate? certificate, string expectedClientKeyId)
    {
        if (certificate is null)
        {
            return false;
        }

        using var cert2 = X509CertificateLoader.LoadCertificate(certificate.Export(X509ContentType.Cert));
        return string.Equals(SpkiFingerprint.ComputeHex(cert2), expectedClientKeyId, StringComparison.OrdinalIgnoreCase);
    }

    private static bool ValidateExpectedServerCertificate(X509Certificate? certificate, string expectedServerFingerprintHex)
    {
        if (certificate is null)
        {
            return false;
        }

        using var cert2 = X509CertificateLoader.LoadCertificate(certificate.Export(X509ContentType.Cert));
        return string.Equals(SpkiFingerprint.ComputeHex(cert2), expectedServerFingerprintHex, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class BlockingTrustedDeviceStore : ITrustedDeviceStore
    {
        private readonly ITrustedDeviceStore _inner;
        private readonly Action? _onBeforeUpsert;
        private readonly Action? _onAfterUpsert;
        private readonly Action? _onBeforeUpdateMetadata;
        private readonly Action? _onAfterUpdateMetadata;
        private readonly Action? _onBeforeIsTrusted;

        public BlockingTrustedDeviceStore(
            ITrustedDeviceStore inner,
            Action? onBeforeUpsert = null,
            Action? onAfterUpsert = null,
            Action? onBeforeUpdateMetadata = null,
            Action? onAfterUpdateMetadata = null,
            Action? onBeforeIsTrusted = null)
        {
            _inner = inner;
            _onBeforeUpsert = onBeforeUpsert;
            _onAfterUpsert = onAfterUpsert;
            _onBeforeUpdateMetadata = onBeforeUpdateMetadata;
            _onAfterUpdateMetadata = onAfterUpdateMetadata;
            _onBeforeIsTrusted = onBeforeIsTrusted;
        }

        public TrustedDeviceRecord? GetByKeyId(string clientKeyId) => _inner.GetByKeyId(clientKeyId);
        public IReadOnlyList<TrustedDeviceRecord> GetAll() => _inner.GetAll();

        public bool IsTrusted(string clientKeyId)
        {
            _onBeforeIsTrusted?.Invoke();
            return _inner.IsTrusted(clientKeyId);
        }

        public TrustedDeviceRecord UpsertApprovedDevice(
            string clientKeyId,
            string computerName,
            string lastIp,
            string clientVersion,
            DateTimeOffset approvedAtUtc)
        {
            _onBeforeUpsert?.Invoke();
            var result = _inner.UpsertApprovedDevice(clientKeyId, computerName, lastIp, clientVersion, approvedAtUtc);
            _onAfterUpsert?.Invoke();
            return result;
        }

        public bool UpdateDeviceMetadata(
            string clientKeyId,
            string? computerName,
            string? lastIp,
            string? clientVersion,
            DateTimeOffset lastSeenAtUtc)
        {
            _onBeforeUpdateMetadata?.Invoke();
            var result = _inner.UpdateDeviceMetadata(clientKeyId, computerName, lastIp, clientVersion, lastSeenAtUtc);
            _onAfterUpdateMetadata?.Invoke();
            return result;
        }

        public bool UpdateFriendlyName(string clientKeyId, string? friendlyName) => _inner.UpdateFriendlyName(clientKeyId, friendlyName);
        public bool Delete(string clientKeyId) => _inner.Delete(clientKeyId);
        public void Dispose() { }
    }
}
