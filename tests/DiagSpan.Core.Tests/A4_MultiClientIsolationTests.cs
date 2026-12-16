using System.Net;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Tests.TestSupport;
using DiagSpan.Core.Transport;
using Xunit;

namespace DiagSpan.Core.Tests;

/// <summary>
/// A4: Two concurrent clients with identical computer names remain isolated,
/// refresh and disconnect independently, cannot cross-write sessions,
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
                ServerCertificate = pki.ValidLoopbackCert,
            },
            timeProvider: clock);

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var codeA = server.PairingCodeStore.IssueCode();
        var codeB = server.PairingCodeStore.IssueCode();

        var collectorA = new SyntheticOverviewCollector(
            computerName: "CORP-LAPTOP-SAME",
            windowsBuild: "26100.100",
            timeProvider: clock);
        var collectorB = new SyntheticOverviewCollector(
            computerName: "CORP-LAPTOP-SAME",
            windowsBuild: "26100.200",
            timeProvider: clock);

        await using var clientA = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                DeviceId = "dev-same-name-a",
                ClientVersion = "0.1.0",
                TestCertificateValidationCallback = pki.CreateStrictValidationCallback("127.0.0.1"),
            },
            collectorA,
            clock);

        await using var clientB = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                DeviceId = "dev-same-name-b",
                ClientVersion = "0.1.0",
                TestCertificateValidationCallback = pki.CreateStrictValidationCallback("127.0.0.1"),
            },
            collectorB,
            clock);

        var authA = await clientA.ConnectAndPairAsync(codeA.Code);
        var authB = await clientB.ConnectAndPairAsync(codeB.Code);

        Assert.True(authA.Succeeded);
        Assert.True(authB.Succeeded);
        Assert.NotEqual(authA.SessionId, authB.SessionId);
        Assert.Equal(2, server.SessionManager.GetOnlineCount());
        Assert.Equal(2, server.SessionManager.GetVisibleSessions().Count);

        clock.Advance(TimeSpan.FromSeconds(10));
        Assert.True(await server.RequestOverviewRefreshAsync(authA.SessionId!));

        Assert.Equal(2, collectorA.InvocationCount);
        Assert.Equal(1, collectorB.InvocationCount);

        var sessionA = server.SessionManager.GetSession(authA.SessionId!);
        var sessionB = server.SessionManager.GetSession(authB.SessionId!);
        Assert.Equal("26100.100", sessionA?.LatestOverview?.WindowsBuild.Value);
        Assert.Equal("26100.200", sessionB?.LatestOverview?.WindowsBuild.Value);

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

        Assert.True(await server.RequestOverviewRefreshAsync(authB.SessionId!));
        Assert.Equal(2, collectorB.InvocationCount);
    }

    [Fact]
    public void SessionManager_PreventsCrossSessionOverwriteAndRejectsStaleRefreshResponses()
    {
        var clock = new TestTimeProvider();
        var store = new DiagSpan.Core.Auth.PairingCodeStore(timeProvider: clock);
        var manager = new SessionManager(store, timeProvider: clock);

        var codeA = store.IssueCode();
        var codeB = store.IssueCode();

        var pairA = manager.TryPair(codeA.Code, "dev-a", "SHARED-NAME", "127.0.0.1");
        var pairB = manager.TryPair(codeB.Code, "dev-b", "SHARED-NAME", "127.0.0.1");

        Assert.True(pairA.Succeeded);
        Assert.True(pairB.Succeeded);

        var seq1 = manager.BeginRefresh(pairA.SessionId!);
        var seq2 = manager.BeginRefresh(pairA.SessionId!);

        var latestOverview = CreateSyntheticOverview("dev-a", "26100.2", clock.GetUtcNow());
        var staleOverview = CreateSyntheticOverview("dev-a", "26100.1", clock.GetUtcNow().AddSeconds(-5));

        Assert.True(manager.TryUpdateOverview(pairA.SessionId!, seq2, latestOverview));
        Assert.False(manager.TryUpdateOverview(pairA.SessionId!, seq1, staleOverview));
        Assert.Equal("26100.2", manager.GetSession(pairA.SessionId!)?.LatestOverview?.WindowsBuild.Value);

        // Session A's update must never touch Session B
        Assert.Null(manager.GetSession(pairB.SessionId!)?.LatestOverview);
    }

    [Fact]
    public void DeviceSelectionGuard_DropsLateResponsesAfterSwitchingDeviceOrDisconnecting()
    {
        var guard = new DeviceSelectionGuard();

        guard.Select("session-a");
        var reqSeqA = guard.RecordRefreshRequest("session-a", 1);

        // User switches to session B before session A's response returns
        guard.Select("session-b");
        Assert.False(guard.ShouldApplyResponse("session-a", reqSeqA));

        // User requests refresh on session B, then session B disconnects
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
            ClientVersion = "0.1.0",
            CollectedAtUtc = collectedAt,
        };
}
