using System.Net;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Storage;
using DiagSpan.Core.Tests.TestSupport;
using DiagSpan.Core.Transport;
using Xunit;

namespace DiagSpan.Core.Tests;

/// <summary>
/// A4 (v0.1.2): Two concurrent mTLS clients with identical computer names (and even spoofed payload IDs)
/// remain isolated by SPKI SHA-256, duplicate concurrent same-identity connections are rejected,
/// disconnect uses real server event assertions (A4 race fix preserved), normal disconnect preserves trust,
/// and late responses after switching/disconnecting cannot pollute current UI state.
/// </summary>
public sealed class A4_MultiClientIsolationTests
{
    [Fact]
    public async Task TwoLoopbackClientsWithSameComputerName_RemainIsolatedAcrossRefreshAndDisconnect()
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

        // Both clients report the exact same ComputerName AND spoof identical payload DeviceId;
        // server must identify and isolate strictly by mTLS SPKI SHA-256.
        var collectorA = new SyntheticOverviewCollector(( _, count, _) => Task.FromResult(new SystemOverview
        {
            DeviceId = "spoofed-identical-id",
            ComputerName = OverviewField<string>.FromValue("CORP-LAPTOP-SAME"),
            WindowsVersion = OverviewField<string>.FromValue("Windows 11 Enterprise"),
            WindowsBuild = OverviewField<string>.FromValue("26100.100"),
            OsArchitecture = OverviewField<string>.FromValue("X64"),
            Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(12) + TimeSpan.FromMinutes(count)),
            ClientVersion = "0.1.2",
            CollectedAtUtc = clock.GetUtcNow(),
        }));
        var collectorB = new SyntheticOverviewCollector((_, count, _) => Task.FromResult(new SystemOverview
        {
            DeviceId = "spoofed-identical-id",
            ComputerName = OverviewField<string>.FromValue("CORP-LAPTOP-SAME"),
            WindowsVersion = OverviewField<string>.FromValue("Windows 11 Enterprise"),
            WindowsBuild = OverviewField<string>.FromValue("26100.200"),
            OsArchitecture = OverviewField<string>.FromValue("X64"),
            Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(12) + TimeSpan.FromMinutes(count)),
            ClientVersion = "0.1.2",
            CollectedAtUtc = clock.GetUtcNow(),
        }));

        await using var clientA = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
            },
            collectorA,
            clock);

        await using var clientB = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertB,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
            },
            collectorB,
            clock);

        var authA = await EphemeralTestPki.ConnectAndApproveAsync(server, clientA);
        var authB = await EphemeralTestPki.ConnectAndApproveAsync(server, clientB);

        Assert.True(authA.Succeeded);
        Assert.True(authB.Succeeded);
        Assert.NotEqual(authA.SessionId, authB.SessionId);
        Assert.Equal(2, server.SessionManager.GetOnlineCount());
        Assert.Equal(2, server.SessionManager.GetVisibleSessions().Count);

        // Concurrent duplicate connection with ClientCertA must be rejected without overwriting active session A
        await using (var duplicateA = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.1.2",
                PinStore = pinStore,
            },
            new SyntheticOverviewCollector("DUP-A"),
            clock))
        {
            var dupResult = await duplicateA.ConnectAsync();
            Assert.False(dupResult.Succeeded);
            Assert.Equal(SafeErrorCategory.DuplicateIdentityActive, dupResult.ErrorCategory);
        }

        clock.Advance(TimeSpan.FromSeconds(10));
        Assert.True(await server.RequestOverviewRefreshAsync(authA.SessionId!));

        Assert.Equal(2, collectorA.InvocationCount);
        Assert.Equal(1, collectorB.InvocationCount);

        var sessionA = server.SessionManager.GetSession(authA.SessionId!);
        var sessionB = server.SessionManager.GetSession(authB.SessionId!);
        Assert.Equal(pki.ClientKeyIdA, sessionA?.ClientKeyId);
        Assert.Equal(pki.ClientKeyIdB, sessionB?.ClientKeyId);
        Assert.Equal("26100.100", sessionA?.LatestOverview?.WindowsBuild.Value);
        Assert.Equal("26100.200", sessionB?.LatestOverview?.WindowsBuild.Value);

        // Observe real server SessionsChanged event on disconnect (no sleep, no manual callback)
        var sessionAStateChanged = new TaskCompletionSource<DeviceSessionSnapshot>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        void OnSessionsChanged()
        {
            var latestA = server.SessionManager.GetSession(authA.SessionId!);
            if (latestA is not null && latestA.State != SessionState.Connected)
            {
                sessionAStateChanged.TrySetResult(latestA);
            }
        }

        server.SessionsChanged += OnSessionsChanged;
        try
        {
            await clientA.DisconnectAsync();

            var endedSessionA = await sessionAStateChanged.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(SessionState.Ended, endedSessionA.State);
            Assert.Equal(SessionEndReason.ClientDisconnected, endedSessionA.EndReason);
        }
        finally
        {
            server.SessionsChanged -= OnSessionsChanged;
        }

        Assert.Equal(1, server.SessionManager.GetOnlineCount());
        var visibleAfterDisconnect = server.SessionManager.GetVisibleSessions();
        Assert.Single(visibleAfterDisconnect);
        Assert.Equal(authB.SessionId, visibleAfterDisconnect[0].SessionId);

        Assert.False(clientA.CanAttemptResume);
        Assert.False((await clientA.TryResumeAsync()).Succeeded);
        Assert.False(await server.RequestOverviewRefreshAsync(authA.SessionId!));

        // Normal disconnect preserves trust in SQLite
        Assert.True(server.SessionManager.IsTrusted(pki.ClientKeyIdA));

        Assert.True(await server.RequestOverviewRefreshAsync(authB.SessionId!));
        Assert.Equal(2, collectorB.InvocationCount);
    }

    [Fact]
    public void SessionManager_PreventsCrossSessionOverwriteAndRejectsStaleRefreshResponses()
    {
        var clock = new TestTimeProvider();
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        var manager = new SessionManager(store, timeProvider: clock);

        const string keyA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const string keyB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        store.UpsertApprovedDevice(keyA, "SHARED-NAME", "127.0.0.1", "0.1.2", clock.GetUtcNow());
        store.UpsertApprovedDevice(keyB, "SHARED-NAME", "127.0.0.1", "0.1.2", clock.GetUtcNow());

        var connA = manager.TryConnectTrusted(keyA, "127.0.0.1", "0.1.2");
        var connB = manager.TryConnectTrusted(keyB, "127.0.0.1", "0.1.2");

        Assert.True(connA.Succeeded);
        Assert.True(connB.Succeeded);

        var seq1 = manager.BeginRefresh(connA.SessionId!);
        var seq2 = manager.BeginRefresh(connA.SessionId!);

        var latestOverview = CreateSyntheticOverview("spoof-b", "26100.2", clock.GetUtcNow());
        var staleOverview = CreateSyntheticOverview("spoof-b", "26100.1", clock.GetUtcNow().AddSeconds(-5));

        Assert.True(manager.TryUpdateOverview(connA.SessionId!, seq2, latestOverview));
        Assert.False(manager.TryUpdateOverview(connA.SessionId!, seq1, staleOverview));

        var sessionA = manager.GetSession(connA.SessionId!);
        Assert.Equal("26100.2", sessionA?.LatestOverview?.WindowsBuild.Value);
        Assert.Equal(keyA, sessionA?.LatestOverview?.DeviceId);

        // Session A's update must never touch Session B
        Assert.Null(manager.GetSession(connB.SessionId!)?.LatestOverview);
    }

    [Fact]
    public void DeviceSelectionGuard_DropsLateResponsesAfterSwitchingDeviceOrDisconnecting()
    {
        var guard = new DeviceSelectionGuard();

        guard.Select("session-a");
        var reqSeqA = guard.RecordRefreshRequest("session-a", 1);

        guard.Select("session-b");
        Assert.False(guard.ShouldApplyResponse("session-a", reqSeqA));

        var reqSeqB = guard.RecordRefreshRequest("session-b", 1);
        guard.NotifyDisconnected("session-b");
        Assert.False(guard.ShouldApplyResponse("session-b", reqSeqB));
    }

    private static SystemOverview CreateSyntheticOverview(string deviceId, string build, DateTimeOffset collectedAt) =>
        new()
        {
            DeviceId = deviceId,
            ComputerName = OverviewField<string>.FromValue("SHARED-NAME"),
            WindowsVersion = OverviewField<string>.FromValue("Windows 11"),
            WindowsBuild = OverviewField<string>.FromValue(build),
            OsArchitecture = OverviewField<string>.FromValue("X64"),
            Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(1)),
            ClientVersion = "0.1.2",
            CollectedAtUtc = collectedAt,
        };
}
