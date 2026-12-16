using System.Net;
using DiagSpan.Core.Auth;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Tests.TestSupport;
using DiagSpan.Core.Transport;
using Xunit;

namespace DiagSpan.Core.Tests;

/// <summary>
/// A5: Temporary disconnect recovery within original session lifetime and grace window,
/// resume token rotation with replay rejection, no recovery after explicit end/expiry/revoke/stop,
/// and immediate cancellation of in-flight collection on disconnect.
/// </summary>
public sealed class A5_SessionRecoveryAndCancellationTests
{
    [Fact]
    public void TryResume_SucceedsWithinGraceAndSessionLifetime_RotatesToken_AndRejectsReplay()
    {
        var clock = new TestTimeProvider();
        var store = new PairingCodeStore(timeProvider: clock);
        var manager = new SessionManager(
            store,
            new SessionOptions
            {
                SessionLifetime = TimeSpan.FromMinutes(30),
                DisconnectGracePeriod = TimeSpan.FromSeconds(45),
            },
            timeProvider: clock);

        var code = store.IssueCode();
        var paired = manager.TryPair(code.Code, "dev-recover-01", "HOST-01", "127.0.0.1");
        Assert.True(paired.Succeeded);

        var originalExpiry = paired.SessionExpiresAtUtc;
        Assert.True(manager.MarkTemporarilyOffline(paired.SessionId!));
        Assert.Equal(0, manager.GetOnlineCount());

        clock.Advance(TimeSpan.FromSeconds(20));
        var resumed = manager.TryResume(paired.SessionId!, paired.ResumeToken!, "127.0.0.1");

        Assert.True(resumed.Succeeded);
        Assert.NotNull(resumed.ResumeToken);
        Assert.NotEqual(paired.ResumeToken, resumed.ResumeToken);
        Assert.Equal(originalExpiry, resumed.SessionExpiresAtUtc);
        Assert.Equal(1, manager.GetOnlineCount());

        // Replaying the old resume token must fail
        Assert.True(manager.MarkTemporarilyOffline(paired.SessionId!));
        var replay = manager.TryResume(paired.SessionId!, paired.ResumeToken!, "127.0.0.1");
        Assert.False(replay.Succeeded);
    }

    [Fact]
    public void TryResume_FailsAfterGracePeriodOrAbsoluteSessionExpiry()
    {
        var clock = new TestTimeProvider();
        var store = new PairingCodeStore(timeProvider: clock);
        var manager = new SessionManager(
            store,
            new SessionOptions
            {
                SessionLifetime = TimeSpan.FromMinutes(2),
                DisconnectGracePeriod = TimeSpan.FromSeconds(30),
            },
            timeProvider: clock);

        var code1 = store.IssueCode();
        var session1 = manager.TryPair(code1.Code, "dev-grace", "HOST-GRACE", "127.0.0.1");
        Assert.True(manager.MarkTemporarilyOffline(session1.SessionId!));

        clock.Advance(TimeSpan.FromSeconds(31));
        Assert.False(manager.TryResume(session1.SessionId!, session1.ResumeToken!, "127.0.0.1").Succeeded);

        var code2 = store.IssueCode();
        var session2 = manager.TryPair(code2.Code, "dev-abs", "HOST-ABS", "127.0.0.1");
        clock.Advance(TimeSpan.FromMinutes(2) + TimeSpan.FromSeconds(1));
        Assert.True(manager.MarkTemporarilyOffline(session2.SessionId!) || manager.GetSession(session2.SessionId!)?.State == SessionState.Ended);
        Assert.False(manager.TryResume(session2.SessionId!, session2.ResumeToken!, "127.0.0.1").Succeeded);
    }

    [Theory]
    [InlineData(SessionEndReason.ClientDisconnected)]
    [InlineData(SessionEndReason.ServerRevoked)]
    public void TryResume_FailsAfterExplicitDisconnectOrServerRevocation(SessionEndReason reason)
    {
        var clock = new TestTimeProvider();
        var store = new PairingCodeStore(timeProvider: clock);
        var manager = new SessionManager(store, timeProvider: clock);

        var code = store.IssueCode();
        var paired = manager.TryPair(code.Code, "dev-end", "HOST-END", "127.0.0.1");
        Assert.True(paired.Succeeded);

        Assert.True(manager.EndSession(paired.SessionId!, reason));
        var resume = manager.TryResume(paired.SessionId!, paired.ResumeToken!, "127.0.0.1");
        Assert.False(resume.Succeeded);
    }

    [Fact]
    public void StopAll_InvalidatesActiveResumeTokensAndPendingPairingCodes()
    {
        var clock = new TestTimeProvider();
        var store = new PairingCodeStore(timeProvider: clock);
        var manager = new SessionManager(store, timeProvider: clock);

        var activeCode = store.IssueCode();
        var pendingCode = store.IssueCode();
        var paired = manager.TryPair(activeCode.Code, "dev-stop", "HOST-STOP", "127.0.0.1");
        Assert.True(paired.Succeeded);

        manager.StopAll();

        Assert.Equal(0, manager.GetOnlineCount());
        Assert.False(manager.TryResume(paired.SessionId!, paired.ResumeToken!, "127.0.0.1").Succeeded);
        Assert.False(store.TryConsume(pendingCode.Code).Succeeded);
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
                ServerCertificate = pki.ValidLoopbackCert,
            },
            timeProvider: clock);

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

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
                    ClientVersion = "0.1.0",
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

        var issued = server.PairingCodeStore.IssueCode();

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                DeviceId = "dev-cancel-01",
                ClientVersion = "0.1.0",
                TestCertificateValidationCallback = pki.CreateStrictValidationCallback("127.0.0.1"),
            },
            collector,
            clock);

        var auth = await client.ConnectAndPairAsync(issued.Code);
        Assert.True(auth.Succeeded);

        var refreshTask = server.RequestOverviewRefreshAsync(auth.SessionId!);
        await secondCollectionStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));

        await client.DisconnectAsync();

        await secondCollectionCancelled.Task.WaitAsync(TimeSpan.FromSeconds(5));
        _ = await refreshTask;
        Assert.Equal(SessionState.Ended, client.State);
    }

    [Fact]
    public async Task LoopbackTls_ServerRevocation_EndsClientSessionAndPreventsResume()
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

        var issued = server.PairingCodeStore.IssueCode();
        var collector = new SyntheticOverviewCollector(computerName: "REVOKE-HOST", timeProvider: clock);
        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                DeviceId = "dev-revoke-01",
                ClientVersion = "0.1.0",
                TestCertificateValidationCallback = pki.CreateStrictValidationCallback("127.0.0.1"),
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

        var auth = await client.ConnectAndPairAsync(issued.Code);
        Assert.True(auth.Succeeded);

        Assert.True(await server.RevokeSessionAsync(auth.SessionId!));
        await endedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(SessionState.Ended, client.State);
        Assert.Equal(0, server.SessionManager.GetOnlineCount());

        var resume = await client.TryResumeAsync();
        Assert.False(resume.Succeeded);
    }
}
