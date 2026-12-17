using System.Net;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Storage;
using DiagSpan.Core.Tests.TestSupport;
using DiagSpan.Core.Transport;
using Xunit;

namespace DiagSpan.Core.Tests;

/// <summary>
/// A5 (v0.1.2): Resume token bound strictly to mTLS ClientKeyId + rotation + replay rejection,
/// grace & absolute session expiration, SQLite restart auto-reconnect without re-approval,
/// atomic delete/revoke disconnecting live sessions and requiring re-approval,
/// and disconnect cancellation of in-flight overview collection.
/// </summary>
public sealed class A5_SessionRecoveryAndCancellationTests
{
    [Fact]
    public void TryResume_SucceedsWithinGraceAndSessionLifetime_RotatesToken_RejectsReplayAndWrongDeviceKey()
    {
        var clock = new TestTimeProvider();
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        var manager = new SessionManager(
            store,
            new SessionOptions
            {
                SessionLifetime = TimeSpan.FromMinutes(30),
                DisconnectGracePeriod = TimeSpan.FromSeconds(45),
            },
            timeProvider: clock);

        const string keyA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const string keyB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        store.UpsertApprovedDevice(keyA, "HOST-01", "127.0.0.1", "0.1.2", clock.GetUtcNow());
        store.UpsertApprovedDevice(keyB, "HOST-02", "127.0.0.1", "0.1.2", clock.GetUtcNow());

        var connected = manager.TryConnectTrusted(keyA, "127.0.0.1", "0.1.2");
        Assert.True(connected.Succeeded);

        var originalExpiry = connected.SessionExpiresAtUtc;
        Assert.True(manager.MarkTemporarilyOffline(connected.SessionId!));
        Assert.Equal(0, manager.GetOnlineCount());

        // Another trusted device presenting keyA's sessionId + resumeToken MUST be rejected
        var stolenAttempt = manager.TryResume(keyB, connected.SessionId!, connected.ResumeToken!, "127.0.0.1");
        Assert.False(stolenAttempt.Succeeded);

        clock.Advance(TimeSpan.FromSeconds(20));
        var resumed = manager.TryResume(keyA, connected.SessionId!, connected.ResumeToken!, "127.0.0.1");

        Assert.True(resumed.Succeeded);
        Assert.NotNull(resumed.ResumeToken);
        Assert.NotEqual(connected.ResumeToken, resumed.ResumeToken);
        Assert.Equal(originalExpiry, resumed.SessionExpiresAtUtc);
        Assert.Equal(1, manager.GetOnlineCount());

        // Replaying the old resume token must fail
        Assert.True(manager.MarkTemporarilyOffline(connected.SessionId!));
        var replay = manager.TryResume(keyA, connected.SessionId!, connected.ResumeToken!, "127.0.0.1");
        Assert.False(replay.Succeeded);
    }

    [Fact]
    public void TryResume_FailsAfterGracePeriodOrAbsoluteSessionExpiry()
    {
        var clock = new TestTimeProvider();
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        var manager = new SessionManager(
            store,
            new SessionOptions
            {
                SessionLifetime = TimeSpan.FromMinutes(2),
                DisconnectGracePeriod = TimeSpan.FromSeconds(30),
            },
            timeProvider: clock);

        const string key1 = "1111111111111111111111111111111111111111111111111111111111111111";
        const string key2 = "2222222222222222222222222222222222222222222222222222222222222222";
        store.UpsertApprovedDevice(key1, "HOST-GRACE", "127.0.0.1", "0.1.2", clock.GetUtcNow());
        store.UpsertApprovedDevice(key2, "HOST-ABS", "127.0.0.1", "0.1.2", clock.GetUtcNow());

        var session1 = manager.TryConnectTrusted(key1, "127.0.0.1", "0.1.2");
        Assert.True(manager.MarkTemporarilyOffline(session1.SessionId!));

        clock.Advance(TimeSpan.FromSeconds(31));
        Assert.False(manager.TryResume(key1, session1.SessionId!, session1.ResumeToken!, "127.0.0.1").Succeeded);

        var session2 = manager.TryConnectTrusted(key2, "127.0.0.1", "0.1.2");
        clock.Advance(TimeSpan.FromMinutes(2) + TimeSpan.FromSeconds(1));
        Assert.False(manager.TryResume(key2, session2.SessionId!, session2.ResumeToken!, "127.0.0.1").Succeeded);
    }

    [Theory]
    [InlineData(SessionEndReason.ClientDisconnected)]
    [InlineData(SessionEndReason.ServerDisconnected)]
    [InlineData(SessionEndReason.ServerRevoked)]
    public void TryResume_FailsAfterExplicitDisconnectOrRevocation(SessionEndReason reason)
    {
        var clock = new TestTimeProvider();
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        var manager = new SessionManager(store, timeProvider: clock);

        const string key = "3333333333333333333333333333333333333333333333333333333333333333";
        store.UpsertApprovedDevice(key, "HOST-END", "127.0.0.1", "0.1.2", clock.GetUtcNow());
        var connected = manager.TryConnectTrusted(key, "127.0.0.1", "0.1.2");
        Assert.True(connected.Succeeded);

        Assert.True(manager.EndSession(connected.SessionId!, reason));
        Assert.False(manager.TryResume(key, connected.SessionId!, connected.ResumeToken!, "127.0.0.1").Succeeded);
    }

    [Fact]
    public void StopAll_InvalidatesActiveResumeTokensAndPendingApprovals()
    {
        var clock = new TestTimeProvider();
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        var manager = new SessionManager(store, timeProvider: clock);

        const string keyTrusted = "4444444444444444444444444444444444444444444444444444444444444444";
        const string keyPending = "5555555555555555555555555555555555555555555555555555555555555555";
        store.UpsertApprovedDevice(keyTrusted, "HOST-STOP", "127.0.0.1", "0.1.2", clock.GetUtcNow());

        var connected = manager.TryConnectTrusted(keyTrusted, "127.0.0.1", "0.1.2");
        Assert.True(connected.Succeeded);
        Assert.True(manager.TryCreatePendingApproval(keyPending, "127.0.0.1", "0.1.2", out var pending, out _));

        manager.StopAll();

        Assert.Equal(0, manager.GetOnlineCount());
        Assert.Empty(manager.GetPendingApprovals());
        Assert.False(manager.TryResume(keyTrusted, connected.SessionId!, connected.ResumeToken!, "127.0.0.1").Succeeded);
        Assert.False(manager.TryApprovePending(pending!.RequestId).Succeeded);
    }

    [Fact]
    public async Task LoopbackSqliteRestart_TrustedDeviceReconnectsAutomaticallyWithPreservedFriendlyName()
    {
        using var pki = EphemeralTestPki.Create();
        var dbPath = Path.Combine(Path.GetTempPath(), $"diagspan-restart-{Guid.NewGuid():N}.db");
        var pinStore = new InMemoryServerFingerprintPinStore();
        var collector = new SyntheticOverviewCollector("PERSIST-PC", clientVersion: "0.1.2");

        try
        {
            // Server 1: Approve device, set friendly name, disconnect & stop server
            using (var store1 = new SqliteTrustedDeviceStore(dbPath))
            await using (var server1 = new DiagSpanTlsServer(new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
                TrustedDeviceStore = store1,
            }))
            {
                await server1.StartAsync();
                pinStore.SavePin("127.0.0.1", server1.BoundEndPoint!.Port, pki.ServerFingerprintHex);

                await using var client1 = new DiagSpanTlsClient(
                    new DiagSpanClientOptions
                    {
                        TargetHost = "127.0.0.1",
                        Port = server1.BoundEndPoint.Port,
                        ClientCertificate = pki.ClientCertA,
                        ClientVersion = "0.1.2",
                        PinStore = pinStore,
                    },
                    collector);

                var firstAuth = await EphemeralTestPki.ConnectAndApproveAsync(server1, client1);
                Assert.True(firstAuth.Succeeded);
                Assert.True(server1.SessionManager.UpdateFriendlyName(pki.ClientKeyIdA, "Lab Workstation"));

                await client1.DisconnectAsync();
                await server1.StopAsync();
            }

            // Server 2: Restart against same SQLite DB & same server identity -> automatic reconnect without approval
            using (var store2 = new SqliteTrustedDeviceStore(dbPath))
            await using (var server2 = new DiagSpanTlsServer(new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
                TrustedDeviceStore = store2,
            }))
            {
                await server2.StartAsync();
                pinStore.SavePin("127.0.0.1", server2.BoundEndPoint!.Port, pki.ServerFingerprintHex);

                await using var client2 = new DiagSpanTlsClient(
                    new DiagSpanClientOptions
                    {
                        TargetHost = "127.0.0.1",
                        Port = server2.BoundEndPoint.Port,
                        ClientCertificate = pki.ClientCertA,
                        ClientVersion = "0.1.2",
                        PinStore = pinStore,
                    },
                    collector);

                // No approval step needed!
                var autoAuth = await client2.ConnectAsync();
                Assert.True(autoAuth.Succeeded);
                Assert.Empty(server2.SessionManager.GetPendingApprovals());
                Assert.Equal(1, server2.SessionManager.GetOnlineCount());

                var managed = Assert.Single(server2.SessionManager.GetAllManagedDevices());
                Assert.Equal("Lab Workstation", managed.DisplayName);
                Assert.Equal("PERSIST-PC", managed.ComputerName);
            }
        }
        finally
        {
            if (File.Exists(dbPath))
            {
                File.Delete(dbPath);
            }
        }
    }

    [Fact]
    public async Task LoopbackMtls_DeleteAndRevoke_DisconnectsLiveClientInvalidatesResumeAndRequiresReapproval()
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

        var collector = new SyntheticOverviewCollector(computerName: "REVOKE-HOST", timeProvider: clock);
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

        var endedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        client.StateChanged += (state, _) =>
        {
            if (state == SessionState.Ended)
            {
                endedTcs.TrySetResult();
            }
        };

        var auth = await EphemeralTestPki.ConnectAndApproveAsync(server, client);
        Assert.True(auth.Succeeded);

        var revoke = await server.RevokeAndDeleteDeviceAsync(pki.ClientKeyIdA);
        Assert.True(revoke.DeletedFromStore);
        Assert.Contains(auth.SessionId!, revoke.EndedSessionIds);

        await endedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(SessionState.Ended, client.State);
        Assert.Equal(0, server.SessionManager.GetOnlineCount());
        Assert.False(server.SessionManager.IsTrusted(pki.ClientKeyIdA));

        // Resume MUST fail
        var resume = await client.TryResumeAsync();
        Assert.False(resume.Succeeded);

        // Next connect MUST enter pending approval again (not auto-approved!)
        var reapprovalPending = EphemeralTestPki.WaitForPendingApprovalAsync(server, pki.ClientKeyIdA, TimeSpan.FromSeconds(5));
        var reconnectTask = client.ConnectAsync();

        var pending = await reapprovalPending;
        Assert.Equal(pki.ClientKeyIdA, pending.ClientKeyId);
        Assert.True(await server.ApprovePendingRequestAsync(pending.RequestId));

        var reapproved = await reconnectTask.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(reapproved.Succeeded);
    }

    [Fact]
    public async Task ClientDisconnect_CancelsInFlightOverviewCollection()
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

        var secondCollectionStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondCollectionCancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var collector = new SyntheticOverviewCollector(async (deviceId, count, ct) =>
        {
            if (count == 1)
            {
                return new SystemOverview
                {
                    DeviceId = deviceId,
                    ComputerName = OverviewField<string>.FromValue("CANCEL-HOST"),
                    WindowsVersion = OverviewField<string>.FromValue("Windows 11"),
                    WindowsBuild = OverviewField<string>.FromValue("26100.1"),
                    OsArchitecture = OverviewField<string>.FromValue("X64"),
                    Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(2)),
                    ClientVersion = "0.1.2",
                    CollectedAtUtc = clock.GetUtcNow(),
                };
            }

            secondCollectionStarted.TrySetResult();
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            }
            catch (OperationCanceledException)
            {
                secondCollectionCancelled.TrySetResult();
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
            },
            collector,
            clock);

        var auth = await EphemeralTestPki.ConnectAndApproveAsync(server, client);
        Assert.True(auth.Succeeded);

        var refreshTask = server.RequestOverviewRefreshAsync(auth.SessionId!);
        await secondCollectionStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));

        await client.DisconnectAsync();

        await secondCollectionCancelled.Task.WaitAsync(TimeSpan.FromSeconds(5));
        _ = await refreshTask;
        Assert.Equal(SessionState.Ended, client.State);
    }

    [Fact]
    public async Task LoopbackMtls_SessionExpiry_ActivelyDisconnectsClientNotifiesUiAndBlocksResume()
    {
        using var pki = EphemeralTestPki.Create();

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
                SessionOptions = new SessionOptions
                {
                    SessionLifetime = TimeSpan.FromSeconds(2),
                    DisconnectGracePeriod = TimeSpan.FromSeconds(1),
                },
            });

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint.Port, pki.ServerFingerprintHex);

        var collector = new SyntheticOverviewCollector(computerName: "EXPIRY-HOST", clientVersion: "0.1.2");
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

        var clientEndedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        client.StateChanged += (state, _) =>
        {
            if (state == SessionState.Ended)
            {
                clientEndedTcs.TrySetResult();
            }
        };

        var auth = await EphemeralTestPki.ConnectAndApproveAsync(server, client);
        Assert.True(auth.Succeeded);
        Assert.Equal(SessionState.Connected, client.State);
        Assert.Equal(1, server.SessionManager.GetOnlineCount());

        var serverUiRefreshedOnExpiry = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        server.SessionsChanged += () =>
        {
            var snap = server.SessionManager.GetSession(auth.SessionId!);
            if (snap is not null && snap.State == SessionState.Ended && snap.EndReason == SessionEndReason.SessionExpired)
            {
                serverUiRefreshedOnExpiry.TrySetResult();
            }
        };

        // Wait for CleanupLoop to expire the 2s session and actively terminate client + refresh server UI
        await Task.WhenAll(
            clientEndedTcs.Task.WaitAsync(TimeSpan.FromSeconds(6)),
            serverUiRefreshedOnExpiry.Task.WaitAsync(TimeSpan.FromSeconds(6)));

        Assert.Equal(SessionState.Ended, client.State);
        Assert.Equal(0, server.SessionManager.GetOnlineCount());
        Assert.False(client.CanAttemptResume);
        Assert.False((await client.TryResumeAsync()).Succeeded);
    }

    [Fact]
    public async Task LoopbackMtls_SessionExpiry_PreemptedByGetOnlineCount_StillActivelyDisconnectsClient()
    {
        using var pki = EphemeralTestPki.Create();

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
                SessionOptions = new SessionOptions
                {
                    SessionLifetime = TimeSpan.FromSeconds(2),
                    DisconnectGracePeriod = TimeSpan.FromSeconds(1),
                },
            });

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint.Port, pki.ServerFingerprintHex);

        var collector = new SyntheticOverviewCollector(computerName: "PREEMPT-EXPIRY-HOST", clientVersion: "0.1.2");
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

        var clientEndedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        client.StateChanged += (state, _) =>
        {
            if (state == SessionState.Ended)
            {
                clientEndedTcs.TrySetResult();
            }
        };

        var auth = await EphemeralTestPki.ConnectAndApproveAsync(server, client);
        Assert.True(auth.Succeeded);

        // Simulate aggressive UI polling calling GetOnlineCount() / GetSession() before CleanupLoop runs,
        // consuming ExpiredSessionIds first!
        var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        while (server.SessionManager.GetOnlineCount() > 0 && DateTimeOffset.UtcNow < deadline)
        {
            _ = server.SessionManager.GetSession(auth.SessionId!);
            _ = server.SessionManager.GetAllManagedDevices();
            await Task.Delay(50);
        }

        Assert.Equal(0, server.SessionManager.GetOnlineCount());

        // CleanupLoop must STILL reconcile registered connections and actively terminate client!
        await clientEndedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(SessionState.Ended, client.State);
        Assert.False(client.CanAttemptResume);
        Assert.False((await client.TryResumeAsync()).Succeeded);
    }
}
