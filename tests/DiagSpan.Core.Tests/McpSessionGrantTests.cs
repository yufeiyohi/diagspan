using DiagSpan.Core.Overview;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Storage;
using DiagSpan.Mcp;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class McpSessionGrantTests
{
    private const string KeyA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string KeyB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    private static readonly DateTimeOffset BaseTime = new(2026, 12, 21, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Activate_Fails_WhenNoSessionsSelected()
    {
        var grant = new McpSessionGrant();
        var live = new[] { CreateSession("sess-a1", KeyA, "PC-A", SessionState.Connected, BaseTime.AddHours(1), withOverview: true, withDiagnostics: true) };

        var nullResult = grant.Activate(null, live, BaseTime);
        Assert.False(nullResult.Succeeded);
        Assert.Equal(McpGrantActivationError.NoSessionsSelected, nullResult.Error);
        Assert.Empty(nullResult.GrantedSessionIds);
        Assert.False(grant.IsActive);

        var emptyResult = grant.Activate(Array.Empty<string>(), live, BaseTime);
        Assert.False(emptyResult.Succeeded);
        Assert.Equal(McpGrantActivationError.NoSessionsSelected, emptyResult.Error);
        Assert.False(grant.IsActive);

        var whitespaceResult = grant.Activate(new[] { "", "   " }, live, BaseTime);
        Assert.False(whitespaceResult.Succeeded);
        Assert.Equal(McpGrantActivationError.NoSessionsSelected, whitespaceResult.Error);
        Assert.False(grant.IsActive);
    }

    [Fact]
    public void Activate_Fails_WhenSelectedSessionsAreOfflineExpiredOrUnknown()
    {
        var grant = new McpSessionGrant();
        var sessions = new[]
        {
            CreateSession("sess-offline", KeyA, "PC-A", SessionState.TemporarilyOffline, BaseTime.AddHours(1), withOverview: true, withDiagnostics: true),
            CreateSession("sess-ended", KeyB, "PC-B", SessionState.Ended, BaseTime.AddHours(1), withOverview: true, withDiagnostics: true),
            CreateSession("sess-expired", KeyA, "PC-A", SessionState.Connected, BaseTime, withOverview: true, withDiagnostics: true),
        };

        var result = grant.Activate(
            new[] { "sess-offline", "sess-ended", "sess-expired", "sess-unknown" },
            sessions,
            BaseTime);

        Assert.False(result.Succeeded);
        Assert.Equal(McpGrantActivationError.NoEligibleOnlineSessions, result.Error);
        Assert.Empty(result.GrantedSessionIds);
        Assert.False(grant.IsActive);
    }

    [Fact]
    public void Activate_RejectsSessionWithBasicOverviewOnly_WhenDiagnosticsOptInIsNull()
    {
        var grant = new McpSessionGrant();
        var basicOnlySession = CreateSession("sess-basic-only", KeyA, "PC-Basic", SessionState.Connected, BaseTime.AddHours(1), withOverview: true, withDiagnostics: false);
        var noOverviewSession = CreateSession("sess-no-ov", KeyB, "PC-NoOv", SessionState.Connected, BaseTime.AddHours(1), withOverview: false, withDiagnostics: false);

        // Non-null basic overview without Diagnostics opt-in must NOT be selectable or activatable.
        Assert.False(McpSessionGrant.IsEligibleForMcp(basicOnlySession, BaseTime));
        Assert.Empty(McpSessionGrant.GetSelectableOnlineSessions(new[] { basicOnlySession, noOverviewSession }, BaseTime));

        var result = grant.Activate(
            new[] { "sess-basic-only", "sess-no-ov" },
            new[] { basicOnlySession, noOverviewSession },
            BaseTime);

        Assert.False(result.Succeeded);
        Assert.Equal(McpGrantActivationError.NoEligibleOnlineSessions, result.Error);
        Assert.False(grant.IsActive);
        Assert.Empty(grant.GrantedSessionIds);
    }

    [Fact]
    public void GetSelectableOnlineSessions_ReturnsOnlyLiveUnexpiredSessionsWithDiagnosticsOptIn()
    {
        var eligible = CreateSession("sess-ok", KeyA, "PC-OK", SessionState.Connected, BaseTime.AddHours(1), withOverview: true, withDiagnostics: true);
        var basicOnly = CreateSession("sess-basic", KeyB, "PC-Basic", SessionState.Connected, BaseTime.AddHours(1), withOverview: true, withDiagnostics: false);
        var noOverview = CreateSession("sess-no-ov", KeyB, "PC-NoOv", SessionState.Connected, BaseTime.AddHours(1), withOverview: false, withDiagnostics: false);
        var expired = CreateSession("sess-exp", KeyB, "PC-Exp", SessionState.Connected, BaseTime, withOverview: true, withDiagnostics: true);
        var offline = CreateSession("sess-off", KeyB, "PC-Off", SessionState.TemporarilyOffline, BaseTime.AddHours(1), withOverview: true, withDiagnostics: true);

        var selectable = McpSessionGrant.GetSelectableOnlineSessions(
            new[] { eligible, basicOnly, noOverview, expired, offline },
            BaseTime);

        Assert.Single(selectable);
        Assert.Equal("sess-ok", selectable[0].SessionId);
    }

    [Fact]
    public void Activate_FreezesSelectedSessionIds_AndCannotMutateWithoutStoppingFirst()
    {
        var grant = new McpSessionGrant();
        var sessionA = CreateSession("sess-a1", KeyA, "PC-A", SessionState.Connected, BaseTime.AddHours(1), withOverview: true, withDiagnostics: true);
        var sessionB = CreateSession("sess-b1", KeyB, "PC-B", SessionState.Connected, BaseTime.AddHours(1), withOverview: true, withDiagnostics: true);
        var mutableSelection = new List<string> { "sess-a1" };

        var activation = grant.Activate(mutableSelection, new[] { sessionA, sessionB }, BaseTime);
        Assert.True(activation.Succeeded);
        Assert.Equal(McpGrantActivationError.None, activation.Error);
        Assert.True(grant.IsActive);
        Assert.Equal(new[] { "sess-a1" }, grant.GrantedSessionIds.ToArray());

        // Mutating caller's input list must not alter the frozen grant.
        mutableSelection.Add("sess-b1");
        Assert.True(grant.IsSessionGranted("sess-a1"));
        Assert.False(grant.IsSessionGranted("sess-b1"));

        // Re-activating while active must be rejected without changing the existing frozen grant.
        var secondActivation = grant.Activate(new[] { "sess-b1" }, new[] { sessionA, sessionB }, BaseTime);
        Assert.False(secondActivation.Succeeded);
        Assert.Equal(McpGrantActivationError.AlreadyActive, secondActivation.Error);
        Assert.Equal(new[] { "sess-a1" }, grant.GrantedSessionIds.ToArray());

        var authorized = grant.GetAuthorizedSessions(new[] { sessionA, sessionB }, BaseTime);
        Assert.Single(authorized);
        Assert.Equal("sess-a1", authorized[0].SessionId);
    }

    [Fact]
    public void GetAuthorizedSessions_ReverifiesDiagnosticsOptInLiveStateAndExpiryOnEveryRead()
    {
        var grant = new McpSessionGrant();
        var sessGood = CreateSession("sess-good", KeyA, "PC-Good", SessionState.Connected, BaseTime.AddHours(1), withOverview: true, withDiagnostics: true);
        var sessBasicOnly = CreateSession("sess-basic", KeyB, "PC-Basic", SessionState.Connected, BaseTime.AddHours(1), withOverview: true, withDiagnostics: false);
        var sessUnselected = CreateSession("sess-unselected", KeyB, "PC-Other", SessionState.Connected, BaseTime.AddHours(1), withOverview: true, withDiagnostics: true);

        // Even if basic-only session ID is passed alongside an eligible one, ONLY the eligible one is frozen.
        var activation = grant.Activate(
            new[] { "sess-good", "sess-basic" },
            new[] { sessGood, sessBasicOnly, sessUnselected },
            BaseTime);
        Assert.True(activation.Succeeded);
        Assert.Equal(new[] { "sess-good" }, grant.GrantedSessionIds.ToArray());

        var initial = grant.GetAuthorizedSessions(new[] { sessGood, sessBasicOnly, sessUnselected }, BaseTime);
        Assert.Single(initial);
        Assert.Equal("sess-good", initial[0].SessionId);
        Assert.NotNull(grant.TryGetAuthorizedSession("sess-good", new[] { sessGood, sessBasicOnly, sessUnselected }, BaseTime));
        Assert.Null(grant.TryGetAuthorizedSession("sess-basic", new[] { sessGood, sessBasicOnly, sessUnselected }, BaseTime));
        Assert.Null(grant.TryGetAuthorizedSession("sess-unselected", new[] { sessGood, sessBasicOnly, sessUnselected }, BaseTime));

        // If a previously granted session later has Diagnostics == null (or LatestOverview == null), it MUST be excluded on read.
        var sessLostDiagnostics = sessGood with
        {
            LatestOverview = CreateOverview(KeyA, "PC-Good", BaseTime.AddSeconds(10), withDiagnostics: false),
        };
        Assert.Empty(grant.GetAuthorizedSessions(new[] { sessLostDiagnostics }, BaseTime.AddSeconds(10)));
        Assert.Null(grant.TryGetAuthorizedSession("sess-good", new[] { sessLostDiagnostics }, BaseTime.AddSeconds(10)));

        var sessLostOverview = sessGood with { LatestOverview = null };
        Assert.Empty(grant.GetAuthorizedSessions(new[] { sessLostOverview }, BaseTime.AddSeconds(10)));

        // TemporarilyOffline / Ended / Expired sessions are immediately excluded.
        var sessOffline = sessGood with { State = SessionState.TemporarilyOffline, OfflineSinceUtc = BaseTime.AddMinutes(1) };
        var sessEnded = sessGood with { State = SessionState.Ended, EndReason = SessionEndReason.ClientDisconnected };
        Assert.Empty(grant.GetAuthorizedSessions(new[] { sessOffline, sessEnded }, BaseTime.AddMinutes(1)));

        // At exact expiry timestamp (now >= ExpiresAtUtc), session is excluded even if State is still Connected.
        Assert.Empty(grant.GetAuthorizedSessions(new[] { sessGood }, BaseTime.AddHours(1)));
        Assert.Null(grant.TryGetAuthorizedSession("sess-good", new[] { sessGood }, BaseTime.AddHours(1)));
    }

    [Fact]
    public void ReconnectedDeviceWithNewSessionId_DoesNotInheritGrant()
    {
        var grant = new McpSessionGrant();
        var originalSession = CreateSession("sess-a1", KeyA, "PC-A", SessionState.Connected, BaseTime.AddHours(1), withOverview: true, withDiagnostics: true);

        Assert.True(grant.Activate(new[] { "sess-a1" }, new[] { originalSession }, BaseTime).Succeeded);

        // Same trusted device KeyA disconnects and reconnects with a brand-new session ID (even with Diagnostics opted in).
        var endedOriginal = originalSession with { State = SessionState.Ended, EndReason = SessionEndReason.ClientDisconnected };
        var reconnectedNew = CreateSession("sess-a2-new", KeyA, "PC-A", SessionState.Connected, BaseTime.AddHours(2), withOverview: true, withDiagnostics: true);

        var authorized = grant.GetAuthorizedSessions(new[] { endedOriginal, reconnectedNew }, BaseTime.AddMinutes(5));
        Assert.Empty(authorized);
        Assert.False(grant.IsSessionGranted("sess-a2-new"));
        Assert.Null(grant.TryGetAuthorizedSession("sess-a2-new", new[] { endedOriginal, reconnectedNew }, BaseTime.AddMinutes(5)));
    }

    [Fact]
    public void RevokeAll_ImmediatelyClosesGrant_AndIndependentRunsRemainIsolated()
    {
        var firstRunGrant = new McpSessionGrant();
        var sessionA = CreateSession("sess-a1", KeyA, "PC-A", SessionState.Connected, BaseTime.AddHours(1), withOverview: true, withDiagnostics: true);
        var sessionB = CreateSession("sess-b1", KeyB, "PC-B", SessionState.Connected, BaseTime.AddHours(1), withOverview: true, withDiagnostics: true);

        Assert.True(firstRunGrant.Activate(new[] { "sess-a1" }, new[] { sessionA, sessionB }, BaseTime).Succeeded);
        Assert.Single(firstRunGrant.GetAuthorizedSessions(new[] { sessionA, sessionB }, BaseTime));

        firstRunGrant.RevokeAll();

        Assert.False(firstRunGrant.IsActive);
        Assert.Empty(firstRunGrant.GrantedSessionIds);
        Assert.False(firstRunGrant.IsSessionGranted("sess-a1"));
        Assert.Empty(firstRunGrant.GetAuthorizedSessions(new[] { sessionA, sessionB }, BaseTime));
        Assert.Null(firstRunGrant.TryGetAuthorizedSession("sess-a1", new[] { sessionA, sessionB }, BaseTime));

        // A fresh grant instance for the next start operates independently without resurrecting prior grants.
        var secondRunGrant = new McpSessionGrant();
        var reactivated = secondRunGrant.Activate(new[] { "sess-b1" }, new[] { sessionA, sessionB }, BaseTime.AddMinutes(1));
        Assert.True(reactivated.Succeeded);
        var authorized = secondRunGrant.GetAuthorizedSessions(new[] { sessionA, sessionB }, BaseTime.AddMinutes(1));
        Assert.Single(authorized);
        Assert.Equal("sess-b1", authorized[0].SessionId);
        Assert.Empty(firstRunGrant.GetAuthorizedSessions(new[] { sessionA, sessionB }, BaseTime.AddMinutes(1)));
    }

    [Fact]
    public void SessionManagerIntegration_RespectsDiagnosticsOptInExpiryDisconnectReconnectAndRevoke()
    {
        var clock = new ManualTimeProvider(BaseTime);
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        var sessionManager = new SessionManager(
            store,
            new SessionOptions { SessionLifetime = TimeSpan.FromMinutes(30) },
            timeProvider: clock);
        var grant = new McpSessionGrant(clock);

        // Approve device A (with Diagnostics opt-in) and device B (basic overview only initially).
        Assert.True(sessionManager.TryCreatePendingApproval(KeyA, "10.0.0.1", "0.2.0", out var reqA, out _));
        var authA1 = sessionManager.TryApprovePending(reqA!.RequestId);
        Assert.True(authA1.Succeeded);
        Assert.True(sessionManager.TryUpdateOverview(authA1.SessionId!, 0, CreateOverview(KeyA, "PC-A", BaseTime, withDiagnostics: true)));

        Assert.True(sessionManager.TryCreatePendingApproval(KeyB, "10.0.0.2", "0.2.0", out var reqB, out _));
        var authB1 = sessionManager.TryApprovePending(reqB!.RequestId);
        Assert.True(authB1.Succeeded);
        Assert.True(sessionManager.TryUpdateOverview(authB1.SessionId!, 0, CreateOverview(KeyB, "PC-B", BaseTime, withDiagnostics: false)));

        // Only session A1 appears in selectable list because B1 lacks Diagnostics opt-in.
        var selectable = grant.GetSelectableOnlineSessions(sessionManager.GetVisibleSessions());
        Assert.Single(selectable);
        Assert.Equal(authA1.SessionId, selectable[0].SessionId);

        // Authorize session A1.
        var activation = grant.Activate(new[] { authA1.SessionId! }, sessionManager.GetVisibleSessions());
        Assert.True(activation.Succeeded);

        var visibleToMcp = grant.GetAuthorizedSessions(sessionManager);
        Assert.Single(visibleToMcp);
        Assert.Equal(authA1.SessionId, visibleToMcp[0].SessionId);
        Assert.NotNull(grant.TryGetAuthorizedSession(authA1.SessionId, sessionManager));
        Assert.Null(grant.TryGetAuthorizedSession(authB1.SessionId, sessionManager));

        // Device A disconnects and reconnects as a trusted device -> gets a NEW SessionId -> must NOT inherit grant.
        Assert.True(sessionManager.EndSession(authA1.SessionId!, SessionEndReason.ClientDisconnected));
        var authA2 = sessionManager.TryConnectTrusted(KeyA, "10.0.0.1", "0.2.0");
        Assert.True(authA2.Succeeded);
        Assert.NotEqual(authA1.SessionId, authA2.SessionId);
        Assert.True(sessionManager.TryUpdateOverview(authA2.SessionId!, 0, CreateOverview(KeyA, "PC-A", BaseTime.AddMinutes(1), withDiagnostics: true)));

        Assert.Empty(grant.GetAuthorizedSessions(sessionManager));
        Assert.Null(grant.TryGetAuthorizedSession(authA2.SessionId, sessionManager));

        // Next run: give B1 Diagnostics opt-in, authorize B1 on a fresh grant, then advance past 30-min lifetime -> expires out.
        Assert.True(sessionManager.TryUpdateOverview(authB1.SessionId!, 1, CreateOverview(KeyB, "PC-B", BaseTime.AddMinutes(1), withDiagnostics: true)));
        grant.RevokeAll();
        var secondGrant = new McpSessionGrant(clock);
        Assert.True(secondGrant.Activate(new[] { authB1.SessionId! }, sessionManager.GetVisibleSessions()).Succeeded);
        Assert.Single(secondGrant.GetAuthorizedSessions(sessionManager));

        clock.Advance(TimeSpan.FromMinutes(31));
        Assert.Empty(secondGrant.GetAuthorizedSessions(sessionManager));
        Assert.Null(secondGrant.TryGetAuthorizedSession(authB1.SessionId, sessionManager));
    }

    [Fact]
    public void PortValidation_AndLocalEndpointFormatting_EnforceRangeAndSeparation()
    {
        Assert.Equal(18765, McpSessionGrant.DefaultPort);

        Assert.True(McpSessionGrant.TryValidatePort("18765", deviceListenerPort: 8443, out var port, out var err));
        Assert.Equal(18765, port);
        Assert.Equal(McpPortValidationError.None, err);
        Assert.Equal("http://127.0.0.1:18765/mcp", McpSessionGrant.BuildLocalEndpointUrl(port));

        // Rejects port equal to the active diagnostic device listener port.
        Assert.False(McpSessionGrant.TryValidatePort("8443", deviceListenerPort: 8443, out _, out var conflictErr));
        Assert.Equal(McpPortValidationError.ConflictsWithDeviceListenerPort, conflictErr);

        // Rejects invalid ports.
        foreach (var bad in new[] { null, "", "   ", "0", "-1", "65536", "abc" })
        {
            Assert.False(McpSessionGrant.TryValidatePort(bad, deviceListenerPort: 8443, out _, out var invalidErr));
            Assert.Equal(McpPortValidationError.InvalidPort, invalidErr);
        }

        Assert.Throws<ArgumentOutOfRangeException>(() => McpSessionGrant.BuildLocalEndpointUrl(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => McpSessionGrant.BuildLocalEndpointUrl(70000));
    }

    [Fact]
    public async Task McpHostWiring_ExposesOpaqueDeviceIdOnlyForGrantedOptInSession_AndRevokeCutsOffImmediately()
    {
        var clock = new ManualTimeProvider(BaseTime);
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        var sessionManager = new SessionManager(store, timeProvider: clock);

        Assert.True(sessionManager.TryCreatePendingApproval(KeyA, "10.0.0.1", "0.2.0", out var reqA, out _));
        var authA = sessionManager.TryApprovePending(reqA!.RequestId);
        Assert.True(authA.Succeeded);
        Assert.True(sessionManager.TryUpdateOverview(authA.SessionId!, 0, CreateOverview(KeyA, "PC-A", BaseTime, withDiagnostics: true)));

        Assert.True(sessionManager.TryCreatePendingApproval(KeyB, "10.0.0.2", "0.2.0", out var reqB, out _));
        var authB = sessionManager.TryApprovePending(reqB!.RequestId);
        Assert.True(authB.Succeeded);
        Assert.True(sessionManager.TryUpdateOverview(authB.SessionId!, 0, CreateOverview(KeyB, "PC-B", BaseTime, withDiagnostics: false)));

        var runGrant = new McpSessionGrant(clock);
        Assert.True(runGrant.Activate(new[] { authA.SessionId!, authB.SessionId! }, sessionManager.GetVisibleSessions()).Succeeded);

        await using var host = new McpHost(
            sessionsProvider: () => runGrant.GetAuthorizedSessions(sessionManager),
            options: new McpHostOptions { Port = 0, ServerVersion = "0.2.0" },
            timeProvider: clock);

        await host.StartAsync();
        Assert.True(host.IsRunning);
        Assert.True(host.Port > 0);
        Assert.Equal($"http://127.0.0.1:{host.Port}/mcp", host.Endpoint);
        Assert.False(string.IsNullOrWhiteSpace(host.Token));

        var map = host.GetActiveDeviceIdMap();
        Assert.Single(map);
        Assert.True(map.TryGetValue(authA.SessionId!, out var opaqueIdA));
        Assert.StartsWith("dev_", opaqueIdA, StringComparison.Ordinal);
        Assert.False(map.ContainsKey(authB.SessionId!));

        // Revoking the grant immediately empties exposed mappings even before host.StopAsync().
        runGrant.RevokeAll();
        Assert.Empty(host.GetActiveDeviceIdMap());

        await host.StopAsync();
        Assert.False(host.IsRunning);
        Assert.Null(host.Token);
    }

    [Fact]
    public void FormatShortSessionId_ProducesCompactReadableIdentifier()
    {
        Assert.Equal("sess-01234567", McpSessionGrant.FormatShortSessionId("sess-0123456789abcdef01234567"));
        Assert.Equal("sess-abc", McpSessionGrant.FormatShortSessionId("sess-abc"));
        Assert.Equal(string.Empty, McpSessionGrant.FormatShortSessionId("  "));
    }

    private static DeviceSessionSnapshot CreateSession(
        string sessionId,
        string clientKeyId,
        string computerName,
        SessionState state,
        DateTimeOffset expiresAtUtc,
        bool withOverview,
        bool withDiagnostics = true)
    {
        return new DeviceSessionSnapshot(
            SessionId: sessionId,
            ClientKeyId: clientKeyId,
            ComputerName: computerName,
            FriendlyName: null,
            RemoteAddress: "127.0.0.1",
            ClientVersion: "0.2.0",
            ReadOnlyScope: SessionManager.DefaultReadOnlyScope,
            FirstApprovedAtUtc: BaseTime.AddDays(-1),
            ConnectedAtUtc: BaseTime.AddMinutes(-5),
            LastSeenAtUtc: BaseTime,
            ExpiresAtUtc: expiresAtUtc,
            OfflineSinceUtc: state == SessionState.TemporarilyOffline ? BaseTime : null,
            State: state,
            EndReason: state == SessionState.Ended ? SessionEndReason.ClientDisconnected : SessionEndReason.None,
            LatestOverview: withOverview ? CreateOverview(clientKeyId, computerName, BaseTime, withDiagnostics) : null,
            LastReceivedAtUtc: withOverview ? BaseTime : null,
            RefreshSequence: withOverview ? 1 : 0);
    }

    private static SystemOverview CreateOverview(
        string deviceId,
        string computerName,
        DateTimeOffset collectedAtUtc,
        bool withDiagnostics = true) =>
        new()
        {
            DeviceId = deviceId,
            ComputerName = OverviewField<string>.FromValue(computerName),
            WindowsVersion = OverviewField<string>.FromValue("Windows 11 Pro"),
            WindowsBuild = OverviewField<string>.FromValue("26100"),
            OsArchitecture = OverviewField<string>.FromValue("X64"),
            Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(4)),
            ClientVersion = "0.2.0",
            CollectedAtUtc = collectedAtUtc,
            Diagnostics = withDiagnostics ? CreateDiagnostics(collectedAtUtc) : null,
        };

    private static SystemDiagnosticsSummary CreateDiagnostics(DateTimeOffset collectedAtUtc) =>
        new()
        {
            CollectedAtUtc = collectedAtUtc,
            CpuUsage = OverviewField<CpuUsageSummary?>.FromValue(new CpuUsageSummary(18.5, 250)),
            PhysicalMemory = OverviewField<PhysicalMemorySummary?>.FromValue(new PhysicalMemorySummary(16L * 1024 * 1024 * 1024, 8L * 1024 * 1024 * 1024)),
            SystemDrive = OverviewField<SystemDriveSummary?>.FromValue(new SystemDriveSummary(500L * 1024 * 1024 * 1024, 120L * 1024 * 1024 * 1024)),
            Processes = OverviewField<ProcessSummary?>.FromValue(new ProcessSummary(120, Array.Empty<RankedProcessMemoryEntry>(), false)),
            Services = OverviewField<ServiceSummary?>.FromValue(new ServiceSummary(200, 90, 105, 5)),
            NetworkInterfaces = OverviewField<NetworkInterfaceSummary?>.FromValue(new NetworkInterfaceSummary(3, 1)),
            SystemEvents = OverviewField<EventLogChannelSummary?>.FromValue(new EventLogChannelSummary(24, 0, 1, 3, Array.Empty<EventIdCount>(), 20, false)),
            ApplicationEvents = OverviewField<EventLogChannelSummary?>.FromValue(new EventLogChannelSummary(24, 0, 0, 2, Array.Empty<EventIdCount>(), 15, false)),
        };

    private sealed class ManualTimeProvider(DateTimeOffset initialUtc) : TimeProvider
    {
        private DateTimeOffset _utcNow = initialUtc;

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
    }
}
