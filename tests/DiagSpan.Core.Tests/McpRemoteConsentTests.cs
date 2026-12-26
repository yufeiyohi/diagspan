using System.Buffers.Binary;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Protocol;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Storage;
using DiagSpan.Core.Tests.TestSupport;
using DiagSpan.Core.Transport;
using DiagSpan.Mcp;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class McpRemoteConsentTests
{
    private const string KeyA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string KeyB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private const string KeyC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    private const string KeyD = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    private static readonly DateTimeOffset BaseTime = new(2026, 12, 21, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task SystemOverview_RemoteMcpConsent_DefaultsFalse_OmitsFalseOnWire_AndRoundTripsTrueInProtocolV3()
    {
        Assert.Equal(4, ProtocolConstants.CurrentVersion);

        // 1. Default omitted value is false and must not serialize "RemoteMcpConsent"
        var defaultOverview = CreateOverview(KeyA, "PC-DEFAULT", BaseTime, withDiagnostics: true);
        Assert.False(defaultOverview.RemoteMcpConsent);

        var defaultJson = JsonSerializer.Serialize(defaultOverview);
        Assert.DoesNotContain("RemoteMcpConsent", defaultJson, StringComparison.Ordinal);

        var defaultEnvelope = BoundedMessageFramer.CreateEnvelope(
            ProtocolMessageType.OverviewSnapshot,
            new OverviewSnapshotPayload(0, defaultOverview));
        Assert.Equal(4, defaultEnvelope.Version);
        Assert.False(defaultEnvelope.Payload.GetProperty("Overview").TryGetProperty("RemoteMcpConsent", out _));

        // 2. Explicit false must also omit "RemoteMcpConsent" for strict v3 backward compatibility
        var explicitFalseOverview = defaultOverview with { RemoteMcpConsent = false };
        var explicitFalseJson = JsonSerializer.Serialize(explicitFalseOverview);
        Assert.DoesNotContain("RemoteMcpConsent", explicitFalseJson, StringComparison.Ordinal);

        var explicitFalseEnvelope = BoundedMessageFramer.CreateEnvelope(
            ProtocolMessageType.OverviewSnapshot,
            new OverviewSnapshotPayload(1, explicitFalseOverview));
        Assert.False(explicitFalseEnvelope.Payload.GetProperty("Overview").TryGetProperty("RemoteMcpConsent", out _));

        // 3. Explicit true serializes and round-trips over protocol v3 framing
        var remoteConsentOverview = defaultOverview with { RemoteMcpConsent = true };
        var remoteEnvelope = BoundedMessageFramer.CreateEnvelope(
            ProtocolMessageType.OverviewSnapshot,
            new OverviewSnapshotPayload(2, remoteConsentOverview));
        Assert.True(remoteEnvelope.Payload.GetProperty("Overview").TryGetProperty("RemoteMcpConsent", out var consentProp));
        Assert.Equal(JsonValueKind.True, consentProp.ValueKind);

        await using var ms = new MemoryStream();
        await BoundedMessageFramer.WriteEnvelopeAsync(ms, remoteEnvelope, TimeSpan.FromSeconds(2), CancellationToken.None);
        ms.Position = 0;

        var readEnvelope = await BoundedMessageFramer.ReadEnvelopeAsync(ms, TimeSpan.FromSeconds(2), CancellationToken.None);
        Assert.NotNull(readEnvelope);
        var roundTripped = BoundedMessageFramer.DeserializePayload<OverviewSnapshotPayload>(readEnvelope);
        Assert.True(roundTripped.Overview.RemoteMcpConsent);
        Assert.NotNull(roundTripped.Overview.Diagnostics);
    }

    [Fact]
    public async Task ProtocolV3_LegacyPayloadWithoutRemoteMcpConsent_DeserializesLocalOnly_AndRejectedByRemoteGrant()
    {
        // Build a v3 OverviewSnapshot payload matching an older client (no RemoteMcpConsent field at all).
        var overviewWithDiag = CreateOverview(KeyA, "OLD-CLIENT-PC", BaseTime, withDiagnostics: true);
        var envelope = BoundedMessageFramer.CreateEnvelope(
            ProtocolMessageType.OverviewSnapshot,
            new OverviewSnapshotPayload(0, overviewWithDiag));

        var rawEnvelopeJson = JsonSerializer.Serialize(envelope);
        Assert.DoesNotContain("RemoteMcpConsent", rawEnvelopeJson, StringComparison.Ordinal);

        var utf8 = Encoding.UTF8.GetBytes(rawEnvelopeJson);
        var frame = new byte[ProtocolConstants.LengthPrefixBytes + utf8.Length];
        BinaryPrimitives.WriteInt32BigEndian(frame, utf8.Length);
        Buffer.BlockCopy(utf8, 0, frame, ProtocolConstants.LengthPrefixBytes, utf8.Length);

        await using var stream = new MemoryStream(frame);
        var read = await BoundedMessageFramer.ReadEnvelopeAsync(stream, TimeSpan.FromSeconds(2), CancellationToken.None);
        Assert.NotNull(read);
        var payload = BoundedMessageFramer.DeserializePayload<OverviewSnapshotPayload>(read);

        Assert.NotNull(payload.Overview.Diagnostics);
        Assert.False(payload.Overview.RemoteMcpConsent);

        var legacySession = CreateSession(
            sessionId: "sess-legacy-v3",
            clientKeyId: KeyA,
            computerName: "OLD-CLIENT-PC",
            state: SessionState.Connected,
            expiresAtUtc: BaseTime.AddHours(1),
            overview: payload.Overview);

        // Local default mode allows old client with diagnostics
        Assert.True(McpSessionGrant.IsEligibleForMcp(legacySession, BaseTime));
        Assert.True(McpSessionGrant.IsEligibleForMcp(legacySession, BaseTime, requireRemoteConsent: false));
        Assert.Single(McpSessionGrant.GetSelectableOnlineSessions(new[] { legacySession }, BaseTime));

        // Remote mode strictly rejects old client (no RemoteMcpConsent)
        Assert.False(McpSessionGrant.IsEligibleForMcp(legacySession, BaseTime, requireRemoteConsent: true));
        Assert.Empty(McpSessionGrant.GetSelectableOnlineSessions(new[] { legacySession }, BaseTime, requireRemoteConsent: true));

        var remoteGrant = new McpSessionGrant(requireRemoteConsent: true);
        var activation = remoteGrant.Activate(new[] { "sess-legacy-v3" }, new[] { legacySession }, BaseTime);
        Assert.False(activation.Succeeded);
        Assert.Equal(McpGrantActivationError.NoEligibleOnlineSessions, activation.Error);
        Assert.False(remoteGrant.IsActive);
    }

    [Fact]
    public void Selection_LocalDefaultVsRemoteMode_EnforcesDiagnosticsAndRemoteConsentRules()
    {
        var clock = new TestTimeProvider(BaseTime);

        var remoteEligible = CreateSession("sess-remote-ok", KeyA, "PC-Remote", SessionState.Connected, BaseTime.AddHours(1),
            CreateOverview(KeyA, "PC-Remote", BaseTime, withDiagnostics: true, remoteMcpConsent: true));
        var localOnly = CreateSession("sess-local-only", KeyB, "PC-Local", SessionState.Connected, BaseTime.AddHours(1),
            CreateOverview(KeyB, "PC-Local", BaseTime, withDiagnostics: true, remoteMcpConsent: false));
        var noDiagForgedRemote = CreateSession("sess-nodiag-remote", KeyC, "PC-NoDiagRemote", SessionState.Connected, BaseTime.AddHours(1),
            CreateOverview(KeyC, "PC-NoDiagRemote", BaseTime, withDiagnostics: false, remoteMcpConsent: true));
        var basicOnly = CreateSession("sess-basic", KeyD, "PC-Basic", SessionState.Connected, BaseTime.AddHours(1),
            CreateOverview(KeyD, "PC-Basic", BaseTime, withDiagnostics: false, remoteMcpConsent: false));
        var noOverview = CreateSession("sess-no-ov", KeyD, "PC-NoOv", SessionState.Connected, BaseTime.AddHours(1), overview: null);
        var offlineRemote = CreateSession("sess-off-remote", KeyA, "PC-Off", SessionState.TemporarilyOffline, BaseTime.AddHours(1),
            CreateOverview(KeyA, "PC-Off", BaseTime, withDiagnostics: true, remoteMcpConsent: true));
        var endedRemote = CreateSession("sess-end-remote", KeyA, "PC-End", SessionState.Ended, BaseTime.AddHours(1),
            CreateOverview(KeyA, "PC-End", BaseTime, withDiagnostics: true, remoteMcpConsent: true));
        var expiredRemote = CreateSession("sess-exp-remote", KeyA, "PC-Exp", SessionState.Connected, BaseTime,
            CreateOverview(KeyA, "PC-Exp", BaseTime, withDiagnostics: true, remoteMcpConsent: true));

        var allSessions = new[]
        {
            remoteEligible,
            localOnly,
            noDiagForgedRemote,
            basicOnly,
            noOverview,
            offlineRemote,
            endedRemote,
            expiredRemote,
        };

        // 1. Default / local mode (original 2-arg static + false overload + default constructor)
        Assert.True(McpSessionGrant.IsEligibleForMcp(remoteEligible, BaseTime));
        Assert.True(McpSessionGrant.IsEligibleForMcp(localOnly, BaseTime));
        Assert.False(McpSessionGrant.IsEligibleForMcp(noDiagForgedRemote, BaseTime));
        Assert.False(McpSessionGrant.IsEligibleForMcp(basicOnly, BaseTime));

        var localSelectableStatic = McpSessionGrant.GetSelectableOnlineSessions(allSessions, BaseTime);
        var localSelectableOverload = McpSessionGrant.GetSelectableOnlineSessions(allSessions, BaseTime, requireRemoteConsent: false);
        var localGrant = new McpSessionGrant(clock);
        var localSelectableInstance = localGrant.GetSelectableOnlineSessions(allSessions);

        Assert.Equal(new[] { "sess-local-only", "sess-remote-ok" }, localSelectableStatic.Select(s => s.SessionId).ToArray());
        Assert.Equal(new[] { "sess-local-only", "sess-remote-ok" }, localSelectableOverload.Select(s => s.SessionId).ToArray());
        Assert.Equal(new[] { "sess-local-only", "sess-remote-ok" }, localSelectableInstance.Select(s => s.SessionId).ToArray());
        Assert.True(localGrant.IsEligibleForMcp(localOnly));
        Assert.True(localGrant.IsEligibleForMcp(remoteEligible));
        Assert.False(localGrant.IsEligibleForMcp(noDiagForgedRemote));

        // 2. Remote mode (3-arg static with true + constructor with requireRemoteConsent: true)
        Assert.True(McpSessionGrant.IsEligibleForMcp(remoteEligible, BaseTime, requireRemoteConsent: true));
        Assert.False(McpSessionGrant.IsEligibleForMcp(localOnly, BaseTime, requireRemoteConsent: true));
        Assert.False(McpSessionGrant.IsEligibleForMcp(noDiagForgedRemote, BaseTime, requireRemoteConsent: true));
        Assert.False(McpSessionGrant.IsEligibleForMcp(basicOnly, BaseTime, requireRemoteConsent: true));
        Assert.False(McpSessionGrant.IsEligibleForMcp(noOverview, BaseTime, requireRemoteConsent: true));
        Assert.False(McpSessionGrant.IsEligibleForMcp(offlineRemote, BaseTime, requireRemoteConsent: true));
        Assert.False(McpSessionGrant.IsEligibleForMcp(endedRemote, BaseTime, requireRemoteConsent: true));
        Assert.False(McpSessionGrant.IsEligibleForMcp(expiredRemote, BaseTime, requireRemoteConsent: true));

        var remoteSelectableStatic = McpSessionGrant.GetSelectableOnlineSessions(allSessions, BaseTime, requireRemoteConsent: true);
        var remoteGrant = new McpSessionGrant(clock, requireRemoteConsent: true);
        var remoteSelectableInstance = remoteGrant.GetSelectableOnlineSessions(allSessions);

        Assert.Equal(new[] { "sess-remote-ok" }, remoteSelectableStatic.Select(s => s.SessionId).ToArray());
        Assert.Equal(new[] { "sess-remote-ok" }, remoteSelectableInstance.Select(s => s.SessionId).ToArray());
        Assert.True(remoteGrant.IsEligibleForMcp(remoteEligible));
        Assert.False(remoteGrant.IsEligibleForMcp(localOnly));
        Assert.False(remoteGrant.IsEligibleForMcp(noDiagForgedRemote));
    }

    [Fact]
    public void RemoteGrant_ActivateAndReads_ReverifyRemoteConsentDiagnosticsLiveStateAndExpiry()
    {
        var remoteSelected = CreateSession("sess-remote-sel", KeyA, "PC-Sel", SessionState.Connected, BaseTime.AddHours(1),
            CreateOverview(KeyA, "PC-Sel", BaseTime, withDiagnostics: true, remoteMcpConsent: true));
        var remoteUnselected = CreateSession("sess-remote-unsel", KeyB, "PC-Unsel", SessionState.Connected, BaseTime.AddHours(1),
            CreateOverview(KeyB, "PC-Unsel", BaseTime, withDiagnostics: true, remoteMcpConsent: true));
        var localOnly = CreateSession("sess-local-only", KeyC, "PC-Local", SessionState.Connected, BaseTime.AddHours(1),
            CreateOverview(KeyC, "PC-Local", BaseTime, withDiagnostics: true, remoteMcpConsent: false));
        var noDiagForgedRemote = CreateSession("sess-nodiag-remote", KeyD, "PC-NoDiag", SessionState.Connected, BaseTime.AddHours(1),
            CreateOverview(KeyD, "PC-NoDiag", BaseTime, withDiagnostics: false, remoteMcpConsent: true));

        var allSessions = new[] { remoteSelected, remoteUnselected, localOnly, noDiagForgedRemote };
        var remoteGrant = new McpSessionGrant(requireRemoteConsent: true);

        // Selecting only ineligible sessions must fail activation
        var failResult = remoteGrant.Activate(new[] { "sess-local-only", "sess-nodiag-remote" }, allSessions, BaseTime);
        Assert.False(failResult.Succeeded);
        Assert.Equal(McpGrantActivationError.NoEligibleOnlineSessions, failResult.Error);
        Assert.False(remoteGrant.IsActive);

        // Selecting a mixed set freezes ONLY the eligible selected remote session
        var okResult = remoteGrant.Activate(
            new[] { "sess-remote-sel", "sess-local-only", "sess-nodiag-remote" },
            allSessions,
            BaseTime);
        Assert.True(okResult.Succeeded);
        Assert.Equal(McpGrantActivationError.None, okResult.Error);
        Assert.Equal(new[] { "sess-remote-sel" }, remoteGrant.GrantedSessionIds.ToArray());

        // Initial read returns only the selected remote session
        var initialAuthorized = remoteGrant.GetAuthorizedSessions(allSessions, BaseTime);
        Assert.Single(initialAuthorized);
        Assert.Equal("sess-remote-sel", initialAuthorized[0].SessionId);
        Assert.NotNull(remoteGrant.TryGetAuthorizedSession("sess-remote-sel", allSessions, BaseTime));
        Assert.Null(remoteGrant.TryGetAuthorizedSession("sess-remote-unsel", allSessions, BaseTime));
        Assert.Null(remoteGrant.TryGetAuthorizedSession("sess-local-only", allSessions, BaseTime));
        Assert.Null(remoteGrant.TryGetAuthorizedSession("sess-nodiag-remote", allSessions, BaseTime));

        // 1. Live re-check: RemoteMcpConsent drops to false (even with Diagnostics still present) -> excluded immediately
        var lostRemoteConsent = remoteSelected with
        {
            LatestOverview = CreateOverview(KeyA, "PC-Sel", BaseTime.AddSeconds(5), withDiagnostics: true, remoteMcpConsent: false),
        };
        Assert.Empty(remoteGrant.GetAuthorizedSessions(new[] { lostRemoteConsent }, BaseTime.AddSeconds(5)));
        Assert.Null(remoteGrant.TryGetAuthorizedSession("sess-remote-sel", new[] { lostRemoteConsent }, BaseTime.AddSeconds(5)));

        // 2. Live re-check: Diagnostics drops to null (even if RemoteMcpConsent stays true) -> excluded immediately
        var lostDiagnostics = remoteSelected with
        {
            LatestOverview = CreateOverview(KeyA, "PC-Sel", BaseTime.AddSeconds(10), withDiagnostics: false, remoteMcpConsent: true),
        };
        Assert.Empty(remoteGrant.GetAuthorizedSessions(new[] { lostDiagnostics }, BaseTime.AddSeconds(10)));
        Assert.Null(remoteGrant.TryGetAuthorizedSession("sess-remote-sel", new[] { lostDiagnostics }, BaseTime.AddSeconds(10)));

        // 3. Live re-check: LatestOverview becomes null -> excluded immediately
        var lostOverview = remoteSelected with { LatestOverview = null };
        Assert.Empty(remoteGrant.GetAuthorizedSessions(new[] { lostOverview }, BaseTime.AddSeconds(15)));

        // 4. Live re-check: TemporarilyOffline or Ended -> excluded immediately
        var offline = remoteSelected with { State = SessionState.TemporarilyOffline, OfflineSinceUtc = BaseTime.AddMinutes(1) };
        var ended = remoteSelected with { State = SessionState.Ended, EndReason = SessionEndReason.ClientDisconnected };
        Assert.Empty(remoteGrant.GetAuthorizedSessions(new[] { offline, ended }, BaseTime.AddMinutes(1)));
        Assert.Null(remoteGrant.TryGetAuthorizedSession("sess-remote-sel", new[] { offline }, BaseTime.AddMinutes(1)));

        // 5. Live re-check: Expiry boundary (now >= ExpiresAtUtc) -> excluded immediately
        Assert.Empty(remoteGrant.GetAuthorizedSessions(new[] { remoteSelected }, BaseTime.AddHours(1)));
        Assert.Null(remoteGrant.TryGetAuthorizedSession("sess-remote-sel", new[] { remoteSelected }, BaseTime.AddHours(1)));
    }

    [Fact]
    public void RemoteGrant_SessionManagerIntegration_RevokeAndDisconnectReconnectDoNotInherit()
    {
        var clock = new TestTimeProvider(BaseTime);
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        var sessionManager = new SessionManager(
            store,
            new SessionOptions { SessionLifetime = TimeSpan.FromMinutes(30) },
            timeProvider: clock);

        // Device A: Diagnostics + RemoteMcpConsent
        Assert.True(sessionManager.TryCreatePendingApproval(KeyA, "10.0.0.1", "0.2.0", out var reqA, out _));
        var authA1 = sessionManager.TryApprovePending(reqA!.RequestId);
        Assert.True(authA1.Succeeded);
        Assert.True(sessionManager.TryUpdateOverview(
            authA1.SessionId!,
            0,
            CreateOverview(KeyA, "PC-A", BaseTime, withDiagnostics: true, remoteMcpConsent: true)));

        // Device B: Diagnostics only (local AI only)
        Assert.True(sessionManager.TryCreatePendingApproval(KeyB, "10.0.0.2", "0.2.0", out var reqB, out _));
        var authB1 = sessionManager.TryApprovePending(reqB!.RequestId);
        Assert.True(authB1.Succeeded);
        Assert.True(sessionManager.TryUpdateOverview(
            authB1.SessionId!,
            0,
            CreateOverview(KeyB, "PC-B", BaseTime, withDiagnostics: true, remoteMcpConsent: false)));

        var remoteGrant = new McpSessionGrant(clock, requireRemoteConsent: true);

        // Remote selectable list contains ONLY A1
        var selectable = remoteGrant.GetSelectableOnlineSessions(sessionManager.GetVisibleSessions());
        Assert.Single(selectable);
        Assert.Equal(authA1.SessionId, selectable[0].SessionId);

        // Activate remote grant with both IDs -> freezes only A1
        var activation = remoteGrant.Activate(new[] { authA1.SessionId!, authB1.SessionId! }, sessionManager.GetVisibleSessions());
        Assert.True(activation.Succeeded);
        Assert.Equal(new[] { authA1.SessionId! }, remoteGrant.GrantedSessionIds.ToArray());

        Assert.Single(remoteGrant.GetAuthorizedSessions(sessionManager));
        Assert.NotNull(remoteGrant.TryGetAuthorizedSession(authA1.SessionId, sessionManager));
        Assert.Null(remoteGrant.TryGetAuthorizedSession(authB1.SessionId, sessionManager));

        // Disconnect A1 and reconnect same trusted device A -> new SessionId A2 with RemoteMcpConsent=true MUST NOT inherit grant
        Assert.True(sessionManager.EndSession(authA1.SessionId!, SessionEndReason.ClientDisconnected));
        var authA2 = sessionManager.TryConnectTrusted(KeyA, "10.0.0.1", "0.2.0");
        Assert.True(authA2.Succeeded);
        Assert.NotEqual(authA1.SessionId, authA2.SessionId);
        Assert.True(sessionManager.TryUpdateOverview(
            authA2.SessionId!,
            0,
            CreateOverview(KeyA, "PC-A", BaseTime.AddMinutes(1), withDiagnostics: true, remoteMcpConsent: true)));

        Assert.Empty(remoteGrant.GetAuthorizedSessions(sessionManager));
        Assert.Null(remoteGrant.TryGetAuthorizedSession(authA2.SessionId, sessionManager));

        // Fresh grant for A2 -> live refresh dropping RemoteMcpConsent cuts off read -> restoring resumes -> RevokeAll permanently closes
        var secondRemoteGrant = new McpSessionGrant(clock, requireRemoteConsent: true);
        Assert.True(secondRemoteGrant.Activate(new[] { authA2.SessionId! }, sessionManager.GetVisibleSessions()).Succeeded);
        Assert.Single(secondRemoteGrant.GetAuthorizedSessions(sessionManager));

        Assert.True(sessionManager.TryUpdateOverview(
            authA2.SessionId!,
            1,
            CreateOverview(KeyA, "PC-A", BaseTime.AddMinutes(2), withDiagnostics: true, remoteMcpConsent: false)));
        Assert.Empty(secondRemoteGrant.GetAuthorizedSessions(sessionManager));
        Assert.Null(secondRemoteGrant.TryGetAuthorizedSession(authA2.SessionId, sessionManager));

        Assert.True(sessionManager.TryUpdateOverview(
            authA2.SessionId!,
            2,
            CreateOverview(KeyA, "PC-A", BaseTime.AddMinutes(3), withDiagnostics: true, remoteMcpConsent: true)));
        Assert.Single(secondRemoteGrant.GetAuthorizedSessions(sessionManager));

        secondRemoteGrant.RevokeAll();
        Assert.False(secondRemoteGrant.IsActive);
        Assert.Empty(secondRemoteGrant.GrantedSessionIds);
        Assert.Empty(secondRemoteGrant.GetAuthorizedSessions(sessionManager));
        Assert.Null(secondRemoteGrant.TryGetAuthorizedSession(authA2.SessionId, sessionManager));
    }

    [Fact]
    public async Task CrossMachineIsolation_LocalVsRemoteGrants_AndMcpResponseFieldsUnchanged()
    {
        var clock = new TestTimeProvider(BaseTime);
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        var sessionManager = new SessionManager(store, timeProvider: clock);

        // Device A: Diagnostics + Local only (RemoteMcpConsent = false)
        Assert.True(sessionManager.TryCreatePendingApproval(KeyA, "10.0.0.1", "0.2.0", out var reqA, out _));
        var authA = sessionManager.TryApprovePending(reqA!.RequestId);
        Assert.True(authA.Succeeded);
        Assert.True(sessionManager.TryUpdateOverview(
            authA.SessionId!,
            0,
            CreateOverview(KeyA, "PC-LOCAL-ONLY", BaseTime, withDiagnostics: true, remoteMcpConsent: false)));

        // Device B: Diagnostics + Remote consented (RemoteMcpConsent = true)
        Assert.True(sessionManager.TryCreatePendingApproval(KeyB, "10.0.0.2", "0.2.0", out var reqB, out _));
        var authB = sessionManager.TryApprovePending(reqB!.RequestId);
        Assert.True(authB.Succeeded);
        Assert.True(sessionManager.TryUpdateOverview(
            authB.SessionId!,
            0,
            CreateOverview(KeyB, "PC-REMOTE-OK", BaseTime, withDiagnostics: true, remoteMcpConsent: true)));

        // Device C: Basic only (Diagnostics = null, RemoteMcpConsent = false)
        Assert.True(sessionManager.TryCreatePendingApproval(KeyC, "10.0.0.3", "0.2.0", out var reqC, out _));
        var authC = sessionManager.TryApprovePending(reqC!.RequestId);
        Assert.True(authC.Succeeded);
        Assert.True(sessionManager.TryUpdateOverview(
            authC.SessionId!,
            0,
            CreateOverview(KeyC, "PC-BASIC-ONLY", BaseTime, withDiagnostics: false, remoteMcpConsent: false)));

        // Device D: Forged remote without diagnostics (Diagnostics = null, RemoteMcpConsent = true)
        Assert.True(sessionManager.TryCreatePendingApproval(KeyD, "10.0.0.4", "0.2.0", out var reqD, out _));
        var authD = sessionManager.TryApprovePending(reqD!.RequestId);
        Assert.True(authD.Succeeded);
        Assert.True(sessionManager.TryUpdateOverview(
            authD.SessionId!,
            0,
            CreateOverview(KeyD, "PC-FORGED-REMOTE", BaseTime, withDiagnostics: false, remoteMcpConsent: true)));

        var allSelected = new[] { authA.SessionId!, authB.SessionId!, authC.SessionId!, authD.SessionId! };
        var visible = sessionManager.GetVisibleSessions();

        // Local default grant exposes A and B, never C or D
        var localGrant = new McpSessionGrant(clock);
        Assert.True(localGrant.Activate(allSelected, visible).Succeeded);
        var localAuthorized = localGrant.GetAuthorizedSessions(sessionManager);
        Assert.Equal(2, localAuthorized.Count);
        Assert.Contains(localAuthorized, s => s.SessionId == authA.SessionId);
        Assert.Contains(localAuthorized, s => s.SessionId == authB.SessionId);

        // Remote grant exposes ONLY B (strict cross-machine isolation of local-only session A)
        var remoteGrant = new McpSessionGrant(clock, requireRemoteConsent: true);
        Assert.True(remoteGrant.Activate(allSelected, visible).Succeeded);
        var remoteAuthorized = remoteGrant.GetAuthorizedSessions(sessionManager);
        Assert.Single(remoteAuthorized);
        Assert.Equal(authB.SessionId, remoteAuthorized[0].SessionId);

        // Wire remote grant into loopback McpHost and verify MCP responses contain NO new/altered fields
        await using var host = new McpHost(
            sessionsProvider: () => remoteGrant.GetAuthorizedSessions(sessionManager),
            options: new McpHostOptions { Port = 0, ServerVersion = "0.2.0" },
            timeProvider: clock);

        await host.StartAsync();

        var activeMap = host.GetActiveDeviceIdMap();
        Assert.Single(activeMap);
        Assert.True(activeMap.TryGetValue(authB.SessionId!, out var remoteDeviceIdB));
        Assert.False(activeMap.ContainsKey(authA.SessionId!));
        Assert.False(activeMap.ContainsKey(authC.SessionId!));
        Assert.False(activeMap.ContainsKey(authD.SessionId!));

        using var httpClient = new HttpClient();

        // 1. list_devices returns exact existing schema and ONLY device B
        var (listPayload, listRaw) = await CallMcpToolAsync(httpClient, host, "list_devices", new { });
        var devices = listPayload.GetProperty("devices").EnumerateArray().ToList();
        Assert.Single(devices);
        Assert.Equal(remoteDeviceIdB, devices[0].GetProperty("deviceId").GetString());

        var listFieldNames = devices[0].EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal).ToArray();
        Assert.Equal(
            new[] { "clientVersion", "collectedAtUtc", "deviceId", "hostname", "lastSeenUtc", "osArchitecture", "windowsMajorVersion" },
            listFieldNames);
        Assert.Equal(JsonValueKind.Null, devices[0].GetProperty("hostname").ValueKind);
        Assert.DoesNotContain("remoteMcpConsent", listRaw, StringComparison.OrdinalIgnoreCase);

        // 2. get_overview returns exact whitelisted schema (no remoteMcpConsent field added; identity restricted by default)
        var (overviewPayload, overviewRaw) = await CallMcpToolAsync(httpClient, host, "get_overview", new { deviceId = remoteDeviceIdB });
        var overviewFieldNames = overviewPayload.EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal).ToArray();
        Assert.Equal(
            new[]
            {
                "clientVersion",
                "collectedAtUtc",
                "deviceId",
                "diagnostics",
                "domainName",
                "hostname",
                "lastBootTime",
                "osArchitecture",
                "snapshotAgeSeconds",
                "uptimeSeconds",
                "windowsBuild",
                "windowsMajorVersion",
            },
            overviewFieldNames);
        Assert.Equal(JsonValueKind.Null, overviewPayload.GetProperty("hostname").GetProperty("value").ValueKind);
        Assert.Equal("RestrictedByPolicy", overviewPayload.GetProperty("hostname").GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Object, overviewPayload.GetProperty("diagnostics").ValueKind);
        Assert.DoesNotContain("remoteMcpConsent", overviewRaw, StringComparison.OrdinalIgnoreCase);

        // 3. Revoking remote grant immediately cuts off MCP access without affecting the independent local grant
        remoteGrant.RevokeAll();
        Assert.Empty(host.GetActiveDeviceIdMap());
        var (afterRevokeList, _) = await CallMcpToolAsync(httpClient, host, "list_devices", new { });
        Assert.Empty(afterRevokeList.GetProperty("devices").EnumerateArray());
        Assert.Equal(2, localGrant.GetAuthorizedSessions(sessionManager).Count);
    }

    [Fact]
    public async Task LoopbackMtls_PerSessionConsentReflectedOnInitialConnectAndManualRefresh()
    {
        // Issue and validate the loopback certificates against the same clock.
        var clock = new TestTimeProvider();
        using var pki = EphemeralTestPki.Create(clock);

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

        // Client A: Extended diagnostics + Remote MCP consent
        var collectorA = new ConsentBindingTestCollector("REMOTE-CLIENT-A", clock, includeDiagnostics: true, allowRemoteMcpConsent: true);
        await using var clientA = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.2.0",
                PinStore = pinStore,
            },
            collectorA,
            clock);

        var authA = await EphemeralTestPki.ConnectAndApproveAsync(server, clientA);
        Assert.True(authA.Succeeded);

        // Client B: Extended diagnostics ONLY (local AI only, no remote consent)
        var collectorB = new ConsentBindingTestCollector("LOCAL-CLIENT-B", clock, includeDiagnostics: true, allowRemoteMcpConsent: false);
        await using var clientB = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertB,
                ClientVersion = "0.2.0",
                PinStore = pinStore,
            },
            collectorB,
            clock);

        var authB = await EphemeralTestPki.ConnectAndApproveAsync(server, clientB);
        Assert.True(authB.Succeeded);

        // Initial connect reflects each client's consent accurately
        var sessionA = server.SessionManager.GetSession(authA.SessionId!);
        var sessionB = server.SessionManager.GetSession(authB.SessionId!);
        Assert.NotNull(sessionA?.LatestOverview?.Diagnostics);
        Assert.True(sessionA.LatestOverview.RemoteMcpConsent);
        Assert.NotNull(sessionB?.LatestOverview?.Diagnostics);
        Assert.False(sessionB.LatestOverview.RemoteMcpConsent);

        // Manual refreshes continue reflecting each session's consent
        clock.Advance(TimeSpan.FromSeconds(10));
        Assert.True(await server.RequestOverviewRefreshAsync(authA.SessionId!));
        Assert.True(await server.RequestOverviewRefreshAsync(authB.SessionId!));
        Assert.Equal(2, collectorA.CollectionCount);
        Assert.Equal(2, collectorB.CollectionCount);

        var refreshedA = server.SessionManager.GetSession(authA.SessionId!);
        var refreshedB = server.SessionManager.GetSession(authB.SessionId!);
        Assert.True(refreshedA!.LatestOverview!.RemoteMcpConsent);
        Assert.False(refreshedB!.LatestOverview!.RemoteMcpConsent);

        // Remote grant sees only A; local grant sees both A and B
        var remoteGrant = new McpSessionGrant(clock, requireRemoteConsent: true);
        var localGrant = new McpSessionGrant(clock, requireRemoteConsent: false);

        Assert.Equal(
            new[] { authA.SessionId! },
            remoteGrant.GetSelectableOnlineSessions(server.SessionManager.GetVisibleSessions()).Select(s => s.SessionId).ToArray());
        Assert.Equal(
            2,
            localGrant.GetSelectableOnlineSessions(server.SessionManager.GetVisibleSessions()).Count);
    }

    [Fact]
    public async Task TemporarilyOffline_InstantResumeSameSessionId_InvalidatesLocalAndRemoteGrantsWithoutPolling_UntilReauthorized()
    {
        var clock = new TestTimeProvider(BaseTime);
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        var sessionManager = new SessionManager(
            store,
            new SessionOptions { SessionLifetime = TimeSpan.FromMinutes(30), DisconnectGracePeriod = TimeSpan.FromSeconds(45) },
            timeProvider: clock);

        // Approve device A with Diagnostics + RemoteMcpConsent
        Assert.True(sessionManager.TryCreatePendingApproval(KeyA, "10.0.0.1", "0.2.0", out var reqA, out _));
        var authA = sessionManager.TryApprovePending(reqA!.RequestId);
        Assert.True(authA.Succeeded);
        var sessionId = authA.SessionId!;
        var resumeToken1 = authA.ResumeToken!;
        Assert.True(sessionManager.TryUpdateOverview(
            sessionId,
            0,
            CreateOverview(KeyA, "PC-RESUME", BaseTime, withDiagnostics: true, remoteMcpConsent: true)));

        // Activate both a local grant and a remote (LAN) grant on the same live session
        var localGrant = new McpSessionGrant(clock, requireRemoteConsent: false);
        var remoteGrant = new McpSessionGrant(clock, requireRemoteConsent: true);
        var initialVisible = sessionManager.GetVisibleSessions();
        Assert.True(localGrant.Activate(new[] { sessionId }, initialVisible).Succeeded);
        Assert.True(remoteGrant.Activate(new[] { sessionId }, initialVisible).Succeeded);

        // Wire remote grant into a loopback McpHost to verify end-to-end invalidation without polling during offline
        await using var host = new McpHost(
            sessionsProvider: () => remoteGrant.GetAuthorizedSessions(sessionManager),
            options: new McpHostOptions { Port = 0, ServerVersion = "0.2.0" },
            timeProvider: clock);
        await host.StartAsync();

        Assert.Single(localGrant.GetAuthorizedSessions(sessionManager));
        Assert.NotNull(localGrant.TryGetAuthorizedSession(sessionId, sessionManager));
        Assert.Single(remoteGrant.GetAuthorizedSessions(sessionManager));
        Assert.NotNull(remoteGrant.TryGetAuthorizedSession(sessionId, sessionManager));
        Assert.True(host.TryGetDeviceId(sessionId, out var initialDeviceId));

        // Disconnect (TemporarilyOffline) and IMMEDIATELY resume with the SAME SessionId — zero MCP polling in between!
        Assert.True(sessionManager.MarkTemporarilyOffline(sessionId));
        var resume1 = sessionManager.TryResume(KeyA, sessionId, resumeToken1, "10.0.0.1");
        Assert.True(resume1.Succeeded);
        Assert.Equal(sessionId, resume1.SessionId);
        Assert.False(string.IsNullOrWhiteSpace(resume1.ResumeToken));

        // Basic session resume still works (Connected, overview still updatable, generation incremented 0 -> 1)
        var resumedSnapshot = sessionManager.GetSession(sessionId);
        Assert.NotNull(resumedSnapshot);
        Assert.Equal(SessionState.Connected, resumedSnapshot.State);
        Assert.Null(resumedSnapshot.OfflineSinceUtc);
        Assert.Equal(1L, resumedSnapshot.ConnectionGeneration);
        Assert.True(sessionManager.TryUpdateOverview(
            sessionId,
            1,
            CreateOverview(KeyA, "PC-RESUME", BaseTime.AddSeconds(1), withDiagnostics: true, remoteMcpConsent: true)));

        var postResumeVisible = sessionManager.GetVisibleSessions();

        // Both local and remote grants MUST NOT inherit across TemporarilyOffline -> Resume on any entrypoint
        Assert.Empty(localGrant.GetAuthorizedSessions(sessionManager));
        Assert.Null(localGrant.TryGetAuthorizedSession(sessionId, sessionManager));
        Assert.Empty(localGrant.GetAuthorizedSessions(postResumeVisible));
        Assert.Null(localGrant.TryGetAuthorizedSession(sessionId, postResumeVisible));

        Assert.Empty(remoteGrant.GetAuthorizedSessions(sessionManager));
        Assert.Null(remoteGrant.TryGetAuthorizedSession(sessionId, sessionManager));
        Assert.Empty(remoteGrant.GetAuthorizedSessions(postResumeVisible));
        Assert.Null(remoteGrant.TryGetAuthorizedSession(sessionId, postResumeVisible));

        Assert.Empty(host.GetActiveDeviceIdMap());
        using var httpClient = new HttpClient();
        var (listAfterResume, _) = await CallMcpToolAsync(httpClient, host, "list_devices", new { });
        Assert.Empty(listAfterResume.GetProperty("devices").EnumerateArray());

        // Manually re-enabling authorization on the resumed session works according to current consent
        localGrant.RevokeAll();
        remoteGrant.RevokeAll();
        Assert.Single(localGrant.GetSelectableOnlineSessions(postResumeVisible));
        Assert.Single(remoteGrant.GetSelectableOnlineSessions(postResumeVisible));
        Assert.True(localGrant.Activate(new[] { sessionId }, postResumeVisible).Succeeded);
        Assert.True(remoteGrant.Activate(new[] { sessionId }, postResumeVisible).Succeeded);

        Assert.Single(localGrant.GetAuthorizedSessions(sessionManager));
        Assert.NotNull(localGrant.TryGetAuthorizedSession(sessionId, sessionManager));
        Assert.Single(remoteGrant.GetAuthorizedSessions(sessionManager));
        Assert.NotNull(remoteGrant.TryGetAuthorizedSession(sessionId, sessionManager));
        Assert.True(host.TryGetDeviceId(sessionId, out var reauthorizedDeviceId));
        Assert.NotEqual(initialDeviceId, reauthorizedDeviceId);

        // Second instant disconnect + resume invalidates the re-authorized grants as well (generation 1 -> 2)
        Assert.True(sessionManager.MarkTemporarilyOffline(sessionId));
        var resume2 = sessionManager.TryResume(KeyA, sessionId, resume1.ResumeToken!, "10.0.0.1");
        Assert.True(resume2.Succeeded);
        Assert.Equal(sessionId, resume2.SessionId);
        Assert.Equal(2L, sessionManager.GetSession(sessionId)!.ConnectionGeneration);

        Assert.Empty(localGrant.GetAuthorizedSessions(sessionManager));
        Assert.Null(localGrant.TryGetAuthorizedSession(sessionId, sessionManager));
        Assert.Empty(remoteGrant.GetAuthorizedSessions(sessionManager));
        Assert.Null(remoteGrant.TryGetAuthorizedSession(sessionId, sessionManager));

        // If resumed session now only consents to local AI (RemoteMcpConsent = false),
        // manual re-activation respects current consent (local allowed, remote denied)
        Assert.True(sessionManager.TryUpdateOverview(
            sessionId,
            2,
            CreateOverview(KeyA, "PC-RESUME", BaseTime.AddSeconds(2), withDiagnostics: true, remoteMcpConsent: false)));

        var afterSecondResumeVisible = sessionManager.GetVisibleSessions();
        var freshLocalGrant = new McpSessionGrant(clock, requireRemoteConsent: false);
        var freshRemoteGrant = new McpSessionGrant(clock, requireRemoteConsent: true);

        Assert.True(freshLocalGrant.Activate(new[] { sessionId }, afterSecondResumeVisible).Succeeded);
        Assert.Single(freshLocalGrant.GetAuthorizedSessions(sessionManager));

        var remoteReenable = freshRemoteGrant.Activate(new[] { sessionId }, afterSecondResumeVisible);
        Assert.False(remoteReenable.Succeeded);
        Assert.Equal(McpGrantActivationError.NoEligibleOnlineSessions, remoteReenable.Error);
        Assert.Empty(freshRemoteGrant.GetAuthorizedSessions(sessionManager));
    }

    [Fact]
    public void TemporarilyOffline_ResumeInvalidatesOnlyDisconnectedSession_AndFailedResumeDoesNotDisruptLiveGrant()
    {
        var clock = new TestTimeProvider(BaseTime);
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        var sessionManager = new SessionManager(
            store,
            new SessionOptions { SessionLifetime = TimeSpan.FromMinutes(30), DisconnectGracePeriod = TimeSpan.FromSeconds(45) },
            timeProvider: clock);

        // Approve device A and device B with Diagnostics + RemoteMcpConsent
        Assert.True(sessionManager.TryCreatePendingApproval(KeyA, "10.0.0.1", "0.2.0", out var reqA, out _));
        var authA = sessionManager.TryApprovePending(reqA!.RequestId);
        Assert.True(authA.Succeeded);
        Assert.True(sessionManager.TryUpdateOverview(
            authA.SessionId!,
            0,
            CreateOverview(KeyA, "PC-A", BaseTime, withDiagnostics: true, remoteMcpConsent: true)));

        Assert.True(sessionManager.TryCreatePendingApproval(KeyB, "10.0.0.2", "0.2.0", out var reqB, out _));
        var authB = sessionManager.TryApprovePending(reqB!.RequestId);
        Assert.True(authB.Succeeded);
        Assert.True(sessionManager.TryUpdateOverview(
            authB.SessionId!,
            0,
            CreateOverview(KeyB, "PC-B", BaseTime, withDiagnostics: true, remoteMcpConsent: true)));

        var localGrant = new McpSessionGrant(clock, requireRemoteConsent: false);
        var remoteGrant = new McpSessionGrant(clock, requireRemoteConsent: true);
        var visible = sessionManager.GetVisibleSessions();
        Assert.True(localGrant.Activate(new[] { authA.SessionId!, authB.SessionId! }, visible).Succeeded);
        Assert.True(remoteGrant.Activate(new[] { authA.SessionId!, authB.SessionId! }, visible).Succeeded);

        // A failed resume attempt against live session B must not increment generation or invalidate B's grant
        var failedResumeB = sessionManager.TryResume(KeyB, authB.SessionId!, "wrong-token", "10.0.0.2");
        Assert.False(failedResumeB.Succeeded);
        Assert.Equal(0L, sessionManager.GetSession(authB.SessionId!)!.ConnectionGeneration);

        // Session A drops and immediately resumes; session B stays connected
        Assert.True(sessionManager.MarkTemporarilyOffline(authA.SessionId!));
        var resumeA = sessionManager.TryResume(KeyA, authA.SessionId!, authA.ResumeToken!, "10.0.0.1");
        Assert.True(resumeA.Succeeded);
        Assert.Equal(1L, sessionManager.GetSession(authA.SessionId!)!.ConnectionGeneration);
        Assert.Equal(0L, sessionManager.GetSession(authB.SessionId!)!.ConnectionGeneration);

        // Session A is cut off from both grants; session B remains authorized in both grants
        var localAfter = localGrant.GetAuthorizedSessions(sessionManager);
        Assert.Single(localAfter);
        Assert.Equal(authB.SessionId, localAfter[0].SessionId);
        Assert.Null(localGrant.TryGetAuthorizedSession(authA.SessionId, sessionManager));
        Assert.NotNull(localGrant.TryGetAuthorizedSession(authB.SessionId, sessionManager));

        var remoteAfter = remoteGrant.GetAuthorizedSessions(sessionManager);
        Assert.Single(remoteAfter);
        Assert.Equal(authB.SessionId, remoteAfter[0].SessionId);
        Assert.Null(remoteGrant.TryGetAuthorizedSession(authA.SessionId, sessionManager));
        Assert.NotNull(remoteGrant.TryGetAuthorizedSession(authB.SessionId, sessionManager));
    }

    private static async Task<(JsonElement Payload, string RawResponse)> CallMcpToolAsync(
        HttpClient client,
        McpHost host,
        string toolName,
        object arguments)
    {
        var body = JsonSerializer.Serialize(new
        {
            jsonrpc = "2.0",
            id = 1,
            method = "tools/call",
            @params = new
            {
                name = toolName,
                arguments,
            },
        });

        using var req = new HttpRequestMessage(HttpMethod.Post, host.Endpoint);
        req.Headers.Host = $"127.0.0.1:{host.Port}";
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", host.Token);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        req.Content = new StringContent(body, Encoding.UTF8, "application/json");

        using var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        var raw = await resp.Content.ReadAsStringAsync();
        var jsonText = ExtractJsonRpcBody(raw);
        using var doc = JsonDocument.Parse(jsonText);
        var result = doc.RootElement.GetProperty("result");
        Assert.False(result.TryGetProperty("isError", out var isErr) && isErr.GetBoolean(), $"Unexpected tool error: {raw}");

        if (result.TryGetProperty("structuredContent", out var structured) && structured.ValueKind == JsonValueKind.Object)
        {
            return (structured.Clone(), raw);
        }

        var text = result.GetProperty("content")[0].GetProperty("text").GetString()!;
        using var inner = JsonDocument.Parse(text);
        return (inner.RootElement.Clone(), raw);
    }

    private static string ExtractJsonRpcBody(string raw)
    {
        var trimmed = raw.Trim();
        if (trimmed.StartsWith('{'))
        {
            return trimmed;
        }

        foreach (var line in trimmed.Split('\n'))
        {
            var l = line.Trim();
            if (l.StartsWith("data:", StringComparison.Ordinal))
            {
                var data = l["data:".Length..].Trim();
                if (data.StartsWith('{'))
                {
                    return data;
                }
            }
        }

        return trimmed;
    }

    [Fact]
    public void InternalDiagnostic_HttpsGrantDoesNotImplyLanHttpConsent()
    {
        var overview = CreateOverview("old", "test", BaseTime, remoteMcpConsent: true);
        var session = CreateSession("s1", KeyA, "test", SessionState.Connected, BaseTime.AddHours(1), overview);
        var clock = new TestTimeProvider(BaseTime);
        Assert.True(new McpSessionGrant(clock, true).IsEligibleForMcp(session));
        var grant = new McpSessionGrant(clock, requireRemoteConsent: true, requireHttpConsent: true);
        Assert.False(grant.IsEligibleForMcp(session));
        Assert.True(grant.IsEligibleForMcp(session with { LatestOverview = overview with { LanHttpConsent = true } }));
        Assert.False(grant.IsEligibleForMcp(session with { LatestOverview = overview with { RemoteMcpConsent = false, LanHttpConsent = true } }));
    }

    private static DeviceSessionSnapshot CreateSession(
        string sessionId,
        string clientKeyId,
        string computerName,
        SessionState state,
        DateTimeOffset expiresAtUtc,
        SystemOverview? overview)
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
            LatestOverview: overview,
            LastReceivedAtUtc: overview is not null ? BaseTime : null,
            RefreshSequence: overview is not null ? 1 : 0);
    }

    private static SystemOverview CreateOverview(
        string deviceId,
        string computerName,
        DateTimeOffset collectedAtUtc,
        bool withDiagnostics = true,
        bool remoteMcpConsent = false) =>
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
            RemoteMcpConsent = remoteMcpConsent,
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

    private sealed class ConsentBindingTestCollector(
        string computerName,
        TimeProvider timeProvider,
        bool includeDiagnostics,
        bool allowRemoteMcpConsent) : ISystemOverviewCollector
    {
        private readonly bool _effectiveRemoteConsent = includeDiagnostics && allowRemoteMcpConsent;
        private int _collectionCount;

        public int CollectionCount => Volatile.Read(ref _collectionCount);

        public Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref _collectionCount);
            var now = timeProvider.GetUtcNow();
            return Task.FromResult(CreateOverview(
                deviceId,
                computerName,
                now,
                withDiagnostics: includeDiagnostics,
                remoteMcpConsent: _effectiveRemoteConsent));
        }
    }
}
