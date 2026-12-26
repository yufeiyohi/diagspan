using System.Collections.Frozen;
using System.Globalization;
using DiagSpan.Core.Configuration;

namespace DiagSpan.Core.Sessions;

public enum McpPortValidationError
{
    None = 0,
    InvalidPort = 1,
    ConflictsWithDeviceListenerPort = 2,
}

public enum McpGrantActivationError
{
    None = 0,
    AlreadyActive = 1,
    NoSessionsSelected = 2,
    NoEligibleOnlineSessions = 3,
}

public sealed record McpGrantActivationResult(
    bool Succeeded,
    McpGrantActivationError Error,
    IReadOnlyCollection<string> GrantedSessionIds);

/// <summary>
/// Manages per-run, explicit session-ID-scoped read-only authorization for the MCP endpoint.
/// Grants are strictly bound to selected live, unexpired session IDs whose clients explicitly opted
/// into extended diagnostics / AI sharing (<c>LatestOverview?.Diagnostics is not null</c>), and in
/// remote mode additionally require per-connection remote MCP consent (<c>LatestOverview.RemoteMcpConsent</c>).
/// Grants are re-verified on every read and never inherit across offline/reconnect cycles or device trust.
/// </summary>
public sealed class McpSessionGrant
{
    public const int DefaultPort = 18765;
    public const string LoopbackHost = "127.0.0.1";
    public const string EndpointPath = "/mcp";

    private readonly object _sync = new();
    private readonly TimeProvider _timeProvider;
    private readonly bool _requireRemoteConsent;
    private readonly bool _requireHttpConsent;
    private bool _isActive;
    private FrozenDictionary<string, long> _grantedSessionGenerations = FrozenDictionary<string, long>.Empty;

    public McpSessionGrant(TimeProvider? timeProvider = null, bool requireRemoteConsent = false, bool requireHttpConsent = false)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
        _requireRemoteConsent = requireRemoteConsent || requireHttpConsent;
        _requireHttpConsent = requireHttpConsent;
    }

    public bool RequireRemoteConsent => _requireRemoteConsent;

    public bool IsActive
    {
        get
        {
            lock (_sync)
            {
                return _isActive;
            }
        }
    }

    public IReadOnlyCollection<string> GrantedSessionIds
    {
        get
        {
            lock (_sync)
            {
                return _grantedSessionGenerations.Keys;
            }
        }
    }

    public static bool IsEligibleForMcp(DeviceSessionSnapshot? snapshot, DateTimeOffset nowUtc)
        => IsEligibleForMcp(snapshot, nowUtc, requireRemoteConsent: false);

    public static bool IsEligibleForMcp(
        DeviceSessionSnapshot? snapshot,
        DateTimeOffset nowUtc,
        bool requireRemoteConsent, bool requireHttpConsent = false)
        => snapshot is not null
            && !string.IsNullOrWhiteSpace(snapshot.SessionId)
            && snapshot.State == SessionState.Connected
            && snapshot.EndReason == SessionEndReason.None
            && snapshot.OfflineSinceUtc is null
            && nowUtc < snapshot.ExpiresAtUtc
            && snapshot.LatestOverview is { Diagnostics: not null }
            && (!(requireRemoteConsent || requireHttpConsent) || snapshot.LatestOverview.RemoteMcpConsent)
            && (!requireHttpConsent || snapshot.LatestOverview.LanHttpConsent);

    public bool IsEligibleForMcp(DeviceSessionSnapshot? snapshot)
        => IsEligibleForMcp(snapshot, _timeProvider.GetUtcNow(), _requireRemoteConsent, _requireHttpConsent);

    public static IReadOnlyList<DeviceSessionSnapshot> GetSelectableOnlineSessions(
        IReadOnlyList<DeviceSessionSnapshot> currentSessions,
        DateTimeOffset nowUtc)
        => GetSelectableOnlineSessions(currentSessions, nowUtc, requireRemoteConsent: false);

    public static IReadOnlyList<DeviceSessionSnapshot> GetSelectableOnlineSessions(
        IReadOnlyList<DeviceSessionSnapshot> currentSessions,
        DateTimeOffset nowUtc,
        bool requireRemoteConsent, bool requireHttpConsent = false)
    {
        ArgumentNullException.ThrowIfNull(currentSessions);

        if (currentSessions.Count == 0)
        {
            return Array.Empty<DeviceSessionSnapshot>();
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var selectable = new List<DeviceSessionSnapshot>();
        foreach (var session in currentSessions)
        {
            if (IsEligibleForMcp(session, nowUtc, requireRemoteConsent, requireHttpConsent) && seen.Add(session!.SessionId))
            {
                selectable.Add(session);
            }
        }

        SortDeterministic(selectable);
        return selectable;
    }

    public IReadOnlyList<DeviceSessionSnapshot> GetSelectableOnlineSessions(
        IReadOnlyList<DeviceSessionSnapshot> currentSessions)
        => GetSelectableOnlineSessions(currentSessions, _timeProvider.GetUtcNow(), _requireRemoteConsent, _requireHttpConsent);

    public McpGrantActivationResult Activate(
        IEnumerable<string>? selectedSessionIds,
        IReadOnlyList<DeviceSessionSnapshot> currentSessions)
        => Activate(selectedSessionIds, currentSessions, _timeProvider.GetUtcNow());

    public McpGrantActivationResult Activate(
        IEnumerable<string>? selectedSessionIds,
        IReadOnlyList<DeviceSessionSnapshot> currentSessions,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(currentSessions);

        lock (_sync)
        {
            if (_isActive)
            {
                return new McpGrantActivationResult(
                    Succeeded: false,
                    Error: McpGrantActivationError.AlreadyActive,
                    GrantedSessionIds: _grantedSessionGenerations.Keys);
            }

            if (selectedSessionIds is null)
            {
                return new McpGrantActivationResult(
                    Succeeded: false,
                    Error: McpGrantActivationError.NoSessionsSelected,
                    GrantedSessionIds: FrozenSet<string>.Empty);
            }

            var requestedIds = new HashSet<string>(StringComparer.Ordinal);
            foreach (var rawId in selectedSessionIds)
            {
                if (!string.IsNullOrWhiteSpace(rawId))
                {
                    requestedIds.Add(rawId.Trim());
                }
            }

            if (requestedIds.Count == 0)
            {
                return new McpGrantActivationResult(
                    Succeeded: false,
                    Error: McpGrantActivationError.NoSessionsSelected,
                    GrantedSessionIds: FrozenSet<string>.Empty);
            }

            var eligibleGenerations = new Dictionary<string, long>(StringComparer.Ordinal);
            foreach (var session in currentSessions)
            {
                if (session is not null
                    && requestedIds.Contains(session.SessionId)
                    && IsEligibleForMcp(session, nowUtc, _requireRemoteConsent, _requireHttpConsent))
                {
                    eligibleGenerations.TryAdd(session.SessionId, session.ConnectionGeneration);
                }
            }

            if (eligibleGenerations.Count == 0)
            {
                return new McpGrantActivationResult(
                    Succeeded: false,
                    Error: McpGrantActivationError.NoEligibleOnlineSessions,
                    GrantedSessionIds: FrozenSet<string>.Empty);
            }

            _grantedSessionGenerations = eligibleGenerations.ToFrozenDictionary(StringComparer.Ordinal);
            _isActive = true;

            return new McpGrantActivationResult(
                Succeeded: true,
                Error: McpGrantActivationError.None,
                GrantedSessionIds: _grantedSessionGenerations.Keys);
        }
    }

    public bool IsSessionGranted(string? sessionId)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return false;
        }

        lock (_sync)
        {
            return _isActive && _grantedSessionGenerations.ContainsKey(sessionId.Trim());
        }
    }

    public IReadOnlyList<DeviceSessionSnapshot> GetAuthorizedSessions(
        IReadOnlyList<DeviceSessionSnapshot> currentSessions)
        => GetAuthorizedSessions(currentSessions, _timeProvider.GetUtcNow());

    public IReadOnlyList<DeviceSessionSnapshot> GetAuthorizedSessions(
        IReadOnlyList<DeviceSessionSnapshot> currentSessions,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(currentSessions);

        var (isActive, granted) = SnapshotState();
        if (!isActive || granted.Count == 0 || currentSessions.Count == 0)
        {
            return Array.Empty<DeviceSessionSnapshot>();
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var authorized = new List<DeviceSessionSnapshot>();
        foreach (var session in currentSessions)
        {
            if (IsSnapshotAuthorized(session, granted, nowUtc) && seen.Add(session!.SessionId))
            {
                authorized.Add(session);
            }
        }

        SortDeterministic(authorized);
        return authorized;
    }

    public IReadOnlyList<DeviceSessionSnapshot> GetAuthorizedSessions(SessionManager sessionManager)
    {
        ArgumentNullException.ThrowIfNull(sessionManager);

        var (isActive, granted) = SnapshotState();
        if (!isActive || granted.Count == 0)
        {
            return Array.Empty<DeviceSessionSnapshot>();
        }

        return GetAuthorizedSessions(sessionManager.GetVisibleSessions(), _timeProvider.GetUtcNow());
    }

    public DeviceSessionSnapshot? TryGetAuthorizedSession(
        string? sessionId,
        IReadOnlyList<DeviceSessionSnapshot> currentSessions)
        => TryGetAuthorizedSession(sessionId, currentSessions, _timeProvider.GetUtcNow());

    public DeviceSessionSnapshot? TryGetAuthorizedSession(
        string? sessionId,
        IReadOnlyList<DeviceSessionSnapshot> currentSessions,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(currentSessions);

        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return null;
        }

        var normalizedId = sessionId.Trim();
        var (isActive, granted) = SnapshotState();
        if (!isActive || !granted.ContainsKey(normalizedId))
        {
            return null;
        }

        foreach (var session in currentSessions)
        {
            if (session is not null
                && string.Equals(session.SessionId, normalizedId, StringComparison.Ordinal)
                && IsSnapshotAuthorized(session, granted, nowUtc))
            {
                return session;
            }
        }

        return null;
    }

    public DeviceSessionSnapshot? TryGetAuthorizedSession(string? sessionId, SessionManager sessionManager)
    {
        ArgumentNullException.ThrowIfNull(sessionManager);

        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return null;
        }

        var normalizedId = sessionId.Trim();
        var (isActive, granted) = SnapshotState();
        if (!isActive || !granted.ContainsKey(normalizedId))
        {
            return null;
        }

        var snapshot = sessionManager.GetSession(normalizedId);
        return IsSnapshotAuthorized(snapshot, granted, _timeProvider.GetUtcNow()) ? snapshot : null;
    }

    public void RevokeAll()
    {
        lock (_sync)
        {
            _isActive = false;
            _grantedSessionGenerations = FrozenDictionary<string, long>.Empty;
        }
    }

    public static bool TryValidatePort(
        string? rawPort,
        int? deviceListenerPort,
        out int port,
        out McpPortValidationError error)
    {
        if (!PortValidator.TryParsePort(rawPort, out var parsed))
        {
            port = 0;
            error = McpPortValidationError.InvalidPort;
            return false;
        }

        if (deviceListenerPort is int activeDevicePort && parsed == activeDevicePort)
        {
            port = 0;
            error = McpPortValidationError.ConflictsWithDeviceListenerPort;
            return false;
        }

        port = parsed;
        error = McpPortValidationError.None;
        return true;
    }

    public static string BuildLocalEndpointUrl(int port)
    {
        if (!PortValidator.IsValidPort(port))
        {
            throw new ArgumentOutOfRangeException(nameof(port), port, "Port must be between 1 and 65535.");
        }

        return string.Create(CultureInfo.InvariantCulture, $"http://{LoopbackHost}:{port}{EndpointPath}");
    }

    public static string FormatShortSessionId(string? sessionId)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return string.Empty;
        }

        var trimmed = sessionId.Trim();
        if (trimmed.StartsWith("sess-", StringComparison.OrdinalIgnoreCase))
        {
            return trimmed.Length > 13 ? trimmed[..13] : trimmed;
        }

        return trimmed.Length > 12 ? trimmed[..12] : trimmed;
    }

    private (bool IsActive, FrozenDictionary<string, long> GrantedGenerations) SnapshotState()
    {
        lock (_sync)
        {
            return (_isActive, _grantedSessionGenerations);
        }
    }

    private bool IsSnapshotAuthorized(
        DeviceSessionSnapshot? snapshot,
        FrozenDictionary<string, long> grantedSessionGenerations,
        DateTimeOffset nowUtc)
        => IsEligibleForMcp(snapshot, nowUtc, _requireRemoteConsent, _requireHttpConsent)
            && grantedSessionGenerations.TryGetValue(snapshot!.SessionId, out var grantedGeneration)
            && snapshot.ConnectionGeneration == grantedGeneration;

    private static void SortDeterministic(List<DeviceSessionSnapshot> sessions)
    {
        sessions.Sort(static (left, right) =>
        {
            var nameCompare = StringComparer.OrdinalIgnoreCase.Compare(left.DisplayName, right.DisplayName);
            return nameCompare != 0
                ? nameCompare
                : StringComparer.Ordinal.Compare(left.SessionId, right.SessionId);
        });
    }
}
