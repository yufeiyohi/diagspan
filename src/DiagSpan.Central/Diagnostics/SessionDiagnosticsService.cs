using DiagSpan.Central.Configuration;
using DiagSpan.Central.Devices;
using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;
using DiagSpan.Central.Security;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Storage;
using Microsoft.Extensions.Options;

namespace DiagSpan.Central.Diagnostics;

public sealed record DiagnosticsActorContext(
    AuthenticatedUser User,
    StaffAccessScope Scope,
    bool IsAuthorizedForAction = true);

public sealed record DiagnosticsServiceError(
    int StatusCode,
    string Message,
    string OutcomeCode);

public sealed record ScopedSessionReadResult(
    DiagnosticsServiceError? Error,
    DeviceSessionSnapshot? Session = null,
    string? GroupId = null,
    SessionOwnershipRecord? OwnerRecord = null,
    SessionWorkDto? Work = null);

public sealed record ScopedDeviceListResult(
    DiagnosticsServiceError? Error,
    IReadOnlyList<ScopedDeviceSummary>? Devices = null);

public sealed record ScopedSessionListResult(
    DiagnosticsServiceError? Error,
    AuthenticatedUser? User = null,
    IReadOnlyList<ScopedSessionSummary>? Sessions = null);

public sealed record ScopedDeviceSummary(
    string DeviceId,
    string ComputerName,
    string LastIp,
    string ClientVersion,
    DateTimeOffset LastSeenAtUtc,
    bool Online,
    string? GroupId,
    string? SessionId);

public sealed record ScopedSessionSummary(
    DeviceSessionSnapshot Session,
    string? GroupId,
    SessionOwnershipRecord? OwnerRecord);

public sealed record ConnectivityActionResult(
    DiagnosticsServiceError? Error,
    ConnectivityCheckResultDto? Result = null);

/// <summary>
/// Shared scoped diagnostics query and active action coordinator used by both M3 Web API endpoints
/// and M4 Central MCP tools (no loopback HTTP). Preserves client grants, session claim ownership
/// (including for admins), single-flight/cooldown guards, and pre/post-I/O mutation-gate checks.
/// </summary>
public sealed class SessionDiagnosticsService
{
    private readonly IDeviceServerAccessor _deviceServer;
    private readonly ITrustedDeviceStore _trustedDeviceStore;
    private readonly IDeviceGroupStore _deviceGroupStore;
    private readonly ISessionOwnershipStore _ownershipStore;
    private readonly ISessionWorkStore _workStore;
    private readonly CentralMutationGate _mutationGate;
    private readonly SessionActionGuard _actionGuard;
    private readonly IOptionsMonitor<CentralOptions> _optionsMonitor;

    public SessionDiagnosticsService(
        IDeviceServerAccessor deviceServer,
        ITrustedDeviceStore trustedDeviceStore,
        IDeviceGroupStore deviceGroupStore,
        ISessionOwnershipStore ownershipStore,
        ISessionWorkStore workStore,
        CentralMutationGate mutationGate,
        SessionActionGuard actionGuard,
        IOptionsMonitor<CentralOptions> optionsMonitor)
    {
        _deviceServer = deviceServer;
        _trustedDeviceStore = trustedDeviceStore;
        _deviceGroupStore = deviceGroupStore;
        _ownershipStore = ownershipStore;
        _workStore = workStore;
        _mutationGate = mutationGate;
        _actionGuard = actionGuard;
        _optionsMonitor = optionsMonitor;
    }

    public async Task<ScopedDeviceListResult> GetScopedDevicesUnderGateAsync(
        Func<CancellationToken, Task<DiagnosticsActorContext?>> resolveActorUnderGateAsync,
        CancellationToken ct)
    {
        using var mutationLock = await _mutationGate.AcquireAsync(ct).ConfigureAwait(false);

        var actor = await resolveActorUnderGateAsync(ct).ConfigureAwait(false);
        if (actor is null || !actor.IsAuthorizedForAction)
        {
            return new ScopedDeviceListResult(new DiagnosticsServiceError(
                StatusCodes.Status403Forbidden,
                "Access denied.",
                "denied"));
        }

        var devices = await GetScopedDevicesAsync(actor.User, actor.Scope, ct).ConfigureAwait(false);
        return new ScopedDeviceListResult(null, devices);
    }

    public async Task<ScopedSessionListResult> GetScopedSessionsUnderGateAsync(
        Func<CancellationToken, Task<DiagnosticsActorContext?>> resolveActorUnderGateAsync,
        CancellationToken ct)
    {
        using var mutationLock = await _mutationGate.AcquireAsync(ct).ConfigureAwait(false);

        var actor = await resolveActorUnderGateAsync(ct).ConfigureAwait(false);
        if (actor is null || !actor.IsAuthorizedForAction)
        {
            return new ScopedSessionListResult(new DiagnosticsServiceError(
                StatusCodes.Status403Forbidden,
                "Access denied.",
                "denied"));
        }

        var sessions = await GetScopedSessionsAsync(actor.User, actor.Scope, ct).ConfigureAwait(false);
        return new ScopedSessionListResult(null, actor.User, sessions);
    }

    public async Task<IReadOnlyList<ScopedDeviceSummary>> GetScopedDevicesAsync(
        AuthenticatedUser user,
        StaffAccessScope scope,
        CancellationToken ct)
    {
        if (!CentralAccessAuthorizer.CanViewScopedResources(user, scope))
        {
            return [];
        }

        var memberships = await _deviceGroupStore.GetAllDeviceMembershipsAsync(ct).ConfigureAwait(false);
        var sessionManager = _deviceServer.SessionManager;
        var result = new List<ScopedDeviceSummary>();

        if (sessionManager is not null)
        {
            foreach (var d in sessionManager.GetAllManagedDevices())
            {
                var groupId = memberships.TryGetValue(d.ClientKeyId, out var g) ? g : null;
                if (!scope.AllowsGroup(groupId))
                {
                    continue;
                }

                result.Add(new ScopedDeviceSummary(
                    DeviceId: d.ClientKeyId,
                    ComputerName: d.ComputerName,
                    LastIp: d.LastIp,
                    ClientVersion: d.ClientVersion,
                    LastSeenAtUtc: d.LastSeenAtUtc.ToUniversalTime(),
                    Online: d.IsOnline,
                    GroupId: groupId,
                    SessionId: d.IsOnline ? d.ActiveSessionId : null));
            }
        }
        else
        {
            foreach (var d in _trustedDeviceStore.GetAll())
            {
                var groupId = memberships.TryGetValue(d.ClientKeyId, out var g) ? g : null;
                if (!scope.AllowsGroup(groupId))
                {
                    continue;
                }

                result.Add(new ScopedDeviceSummary(
                    DeviceId: d.ClientKeyId,
                    ComputerName: d.ComputerName,
                    LastIp: d.LastIp,
                    ClientVersion: d.ClientVersion,
                    LastSeenAtUtc: d.LastSeenAtUtc.ToUniversalTime(),
                    Online: false,
                    GroupId: groupId,
                    SessionId: null));
            }
        }

        result.Sort(static (a, b) => StringComparer.Ordinal.Compare(a.DeviceId, b.DeviceId));
        return result;
    }

    public async Task<IReadOnlyList<ScopedSessionSummary>> GetScopedSessionsAsync(
        AuthenticatedUser user,
        StaffAccessScope scope,
        CancellationToken ct)
    {
        if (!CentralAccessAuthorizer.CanViewScopedResources(user, scope))
        {
            return [];
        }

        var sessionManager = _deviceServer.SessionManager;
        if (sessionManager is null)
        {
            return [];
        }

        var memberships = await _deviceGroupStore.GetAllDeviceMembershipsAsync(ct).ConfigureAwait(false);
        var scoped = new List<(DeviceSessionSnapshot Session, string? GroupId)>();

        foreach (var s in sessionManager.GetVisibleSessions()
            .Where(static s => s.State == SessionState.Connected)
            .OrderByDescending(static s => s.ConnectedAtUtc)
            .ThenBy(static s => s.SessionId, StringComparer.Ordinal))
        {
            var groupId = memberships.TryGetValue(s.ClientKeyId, out var g) ? g : null;
            if (!scope.AllowsGroup(groupId))
            {
                continue;
            }

            scoped.Add((s, groupId));
        }

        var owners = scoped.Count > 0
            ? await _ownershipStore.GetOwnersAsync(scoped.Select(static x => x.Session.SessionId), ct).ConfigureAwait(false)
            : new Dictionary<string, SessionOwnershipRecord>(StringComparer.Ordinal);

        return scoped
            .Select(x =>
            {
                owners.TryGetValue(x.Session.SessionId, out var ownerRecord);
                return new ScopedSessionSummary(x.Session, x.GroupId, ownerRecord);
            })
            .ToList();
    }

    public async Task<ScopedSessionReadResult> GetLiveScopedSessionAsync(
        string sessionId,
        Func<CancellationToken, Task<DiagnosticsActorContext?>> resolveActorAsync,
        CancellationToken ct,
        bool includeWork = false)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return new ScopedSessionReadResult(new DiagnosticsServiceError(
                StatusCodes.Status400BadRequest,
                "A valid sessionId is required.",
                "invalid_request"));
        }

        using var mutationLock = await _mutationGate.AcquireAsync(ct).ConfigureAwait(false);

        var actor = await resolveActorAsync(ct).ConfigureAwait(false);
        if (actor is null || !actor.IsAuthorizedForAction || !CentralAccessAuthorizer.CanViewScopedResources(actor.User, actor.Scope))
        {
            return new ScopedSessionReadResult(new DiagnosticsServiceError(
                StatusCodes.Status403Forbidden,
                "Access denied.",
                "denied"));
        }

        var (error, session, groupId) = await ResolveLiveScopedSessionInternalAsync(
            sessionId.Trim(),
            actor.Scope,
            ct).ConfigureAwait(false);
        if (error is not null)
        {
            return new ScopedSessionReadResult(error);
        }

        var ownerRecord = await _ownershipStore.GetOwnerAsync(session!.SessionId, ct).ConfigureAwait(false);
        var work = includeWork
            ? await _workStore.GetAsync(session.SessionId, ct).ConfigureAwait(false)
            : null;
        return new ScopedSessionReadResult(null, session, groupId, ownerRecord, work);
    }

    public async Task<ScopedSessionReadResult> ExecuteRefreshAsync(
        string sessionId,
        long generation,
        Func<CancellationToken, Task<DiagnosticsActorContext?>> resolveActorAsync,
        CancellationToken ct,
        Func<CancellationToken, Task<bool>>? refreshIdentityOutsideGateAsync = null,
        bool includeWork = false)
    {
        if (string.IsNullOrWhiteSpace(sessionId) || generation < 0)
        {
            return new ScopedSessionReadResult(new DiagnosticsServiceError(
                StatusCodes.Status400BadRequest,
                "A valid sessionId and non-negative generation are required.",
                "invalid_request"));
        }

        var cleanSessionId = sessionId.Trim();
        var diagOpts = _optionsMonitor.CurrentValue.Diagnostics;
        var timeout = TimeSpan.FromSeconds(Math.Clamp(diagOpts.ActionTimeoutSeconds, 1, 60));
        var cooldown = TimeSpan.FromMilliseconds(Math.Clamp(diagOpts.ActionCooldownMs, 0, 60_000));

        string? preGroupId;

        // Pre-I/O check inside CentralMutationGate; release gate BEFORE remote network wait.
        using (await _mutationGate.AcquireAsync(ct).ConfigureAwait(false))
        {
            var preCheck = await ValidateActiveOwnerActionInternalAsync(
                cleanSessionId,
                generation,
                resolveActorAsync,
                ct).ConfigureAwait(false);
            if (preCheck.Error is not null)
            {
                return preCheck;
            }

            var projectedDetails = SessionDiagnosticsProjector.ProjectSafeDetails(preCheck.Session!.LatestOverview?.Details);
            if (projectedDetails is null || !projectedDetails.Scopes.HasFlag(DiagnosticScopes.Refresh))
            {
                return new ScopedSessionReadResult(new DiagnosticsServiceError(
                    StatusCodes.Status403Forbidden,
                    "Refresh is not authorized by the client.",
                    "denied"));
            }

            if (!_actionGuard.TryBegin(cleanSessionId, SessionActionKind.Refresh, cooldown))
            {
                return new ScopedSessionReadResult(new DiagnosticsServiceError(
                    StatusCodes.Status429TooManyRequests,
                    "A refresh action is already in progress or cooling down.",
                    "rate_limited"));
            }

            preGroupId = preCheck.GroupId;
        }

        bool refreshed;
        bool timedOut;
        var recordCooldown = false;
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeout);

            var requestId = RequestJournal.NewId();
            refreshed = await _deviceServer.RefreshForMcpAsync(cleanSessionId, generation, requestId, timeoutCts.Token)
                .ConfigureAwait(false);
            timedOut = !refreshed && timeoutCts.IsCancellationRequested && !ct.IsCancellationRequested;
            recordCooldown = refreshed;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            refreshed = false;
            timedOut = true;
        }
        finally
        {
            _actionGuard.End(cleanSessionId, SessionActionKind.Refresh, recordCooldown);
        }

        if (timedOut)
        {
            return new ScopedSessionReadResult(new DiagnosticsServiceError(
                StatusCodes.Status504GatewayTimeout,
                "Diagnostic refresh timed out.",
                "timeout"));
        }

        // Re-resolve any external directory identity OUTSIDE CentralMutationGate before acquiring post-I/O gate.
        if (refreshIdentityOutsideGateAsync is not null
            && !await refreshIdentityOutsideGateAsync(ct).ConfigureAwait(false))
        {
            return new ScopedSessionReadResult(new DiagnosticsServiceError(
                StatusCodes.Status403Forbidden,
                "Access denied.",
                "denied"));
        }

        // Post-I/O recheck INSIDE CentralMutationGate before returning any updated diagnostics.
        using (await _mutationGate.AcquireAsync(ct).ConfigureAwait(false))
        {
            var postCheck = await ValidateActiveOwnerActionInternalAsync(
                cleanSessionId,
                generation,
                resolveActorAsync,
                ct).ConfigureAwait(false);
            if (postCheck.Error is not null)
            {
                return postCheck;
            }

            // Guard against handing post-I/O data across a changed group even if admin reclaims during remote wait.
            if (!string.Equals(postCheck.GroupId, preGroupId, StringComparison.Ordinal))
            {
                return new ScopedSessionReadResult(new DiagnosticsServiceError(
                    StatusCodes.Status409Conflict,
                    "Device group changed while refresh was in progress.",
                    "conflict"));
            }

            var projectedAfter = SessionDiagnosticsProjector.ProjectSafeDetails(postCheck.Session!.LatestOverview?.Details);
            if (!refreshed)
            {
                if (projectedAfter is null || !projectedAfter.Scopes.HasFlag(DiagnosticScopes.Refresh))
                {
                    return new ScopedSessionReadResult(new DiagnosticsServiceError(
                        StatusCodes.Status403Forbidden,
                        "Refresh is not authorized by the client.",
                        "denied"));
                }

                return new ScopedSessionReadResult(new DiagnosticsServiceError(
                    StatusCodes.Status502BadGateway,
                    "Diagnostic refresh failed.",
                    "error"));
            }

            var work = includeWork
                ? await _workStore.GetAsync(postCheck.Session!.SessionId, ct).ConfigureAwait(false)
                : null;
            return postCheck with { Work = work };
        }
    }

    public async Task<ConnectivityActionResult> ExecuteConnectivityCheckAsync(
        string sessionId,
        long generation,
        string requestedAlias,
        string method,
        Func<CancellationToken, Task<DiagnosticsActorContext?>> resolveActorAsync,
        CancellationToken ct,
        Func<CancellationToken, Task<bool>>? refreshIdentityOutsideGateAsync = null)
    {
        if (string.IsNullOrWhiteSpace(sessionId)
            || generation < 0
            || string.IsNullOrWhiteSpace(requestedAlias)
            || !IsValidConnectivityMethod(method))
        {
            return new ConnectivityActionResult(new DiagnosticsServiceError(
                StatusCodes.Status400BadRequest,
                "Valid sessionId, non-negative generation, configured alias, and lowercase method (dns|tcp|icmp) are required.",
                "invalid_request"));
        }

        var cleanSessionId = sessionId.Trim();
        var cleanAlias = requestedAlias.Trim();
        var diagOpts = _optionsMonitor.CurrentValue.Diagnostics;
        var timeout = TimeSpan.FromSeconds(Math.Clamp(diagOpts.ActionTimeoutSeconds, 1, 60));
        var cooldown = TimeSpan.FromMilliseconds(Math.Clamp(diagOpts.ActionCooldownMs, 0, 60_000));

        string canonicalAlias;
        string? preGroupId;

        // Pre-I/O check inside CentralMutationGate; release gate BEFORE remote network wait.
        using (await _mutationGate.AcquireAsync(ct).ConfigureAwait(false))
        {
            var preCheck = await ValidateActiveOwnerActionInternalAsync(
                cleanSessionId,
                generation,
                resolveActorAsync,
                ct).ConfigureAwait(false);
            if (preCheck.Error is not null)
            {
                return new ConnectivityActionResult(preCheck.Error);
            }

            var projectedDetails = SessionDiagnosticsProjector.ProjectSafeDetails(preCheck.Session!.LatestOverview?.Details);
            if (projectedDetails is null || !projectedDetails.Scopes.HasFlag(DiagnosticScopes.Connectivity))
            {
                return new ConnectivityActionResult(new DiagnosticsServiceError(
                    StatusCodes.Status403Forbidden,
                    "Connectivity checks are not authorized by the client.",
                    "denied"));
            }

            var approvedAliases = SessionDiagnosticsProjector.GetProbeAliases(projectedDetails);
            var matched = approvedAliases.FirstOrDefault(a => string.Equals(a, cleanAlias, StringComparison.OrdinalIgnoreCase));
            if (matched is null)
            {
                return new ConnectivityActionResult(new DiagnosticsServiceError(
                    StatusCodes.Status400BadRequest,
                    "Target alias is not configured on the client.",
                    "invalid_request"));
            }

            canonicalAlias = matched;

            if (!_actionGuard.TryBegin(cleanSessionId, SessionActionKind.ConnectivityCheck, cooldown))
            {
                return new ConnectivityActionResult(new DiagnosticsServiceError(
                    StatusCodes.Status429TooManyRequests,
                    "A connectivity check is already in progress or cooling down.",
                    "rate_limited"));
            }

            preGroupId = preCheck.GroupId;
        }

        DiagSpan.Core.Transport.ProbeResult[]? results;
        bool timedOut;
        var recordCooldown = false;
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeout);

            var requestId = RequestJournal.NewId();
            results = await _deviceServer.CheckForMcpAsync(
                cleanSessionId,
                generation,
                requestId,
                [canonicalAlias],
                [method.ToUpperInvariant()],
                timeoutCts.Token).ConfigureAwait(false);
            timedOut = (results is null || results.Length == 0) && timeoutCts.IsCancellationRequested && !ct.IsCancellationRequested;
            recordCooldown = results is { Length: > 0 };
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            results = null;
            timedOut = true;
        }
        finally
        {
            _actionGuard.End(cleanSessionId, SessionActionKind.ConnectivityCheck, recordCooldown);
        }

        if (timedOut)
        {
            return new ConnectivityActionResult(new DiagnosticsServiceError(
                StatusCodes.Status504GatewayTimeout,
                "Connectivity check timed out.",
                "timeout"));
        }

        // Re-resolve any external directory identity OUTSIDE CentralMutationGate before acquiring post-I/O gate.
        if (refreshIdentityOutsideGateAsync is not null
            && !await refreshIdentityOutsideGateAsync(ct).ConfigureAwait(false))
        {
            return new ConnectivityActionResult(new DiagnosticsServiceError(
                StatusCodes.Status403Forbidden,
                "Access denied.",
                "denied"));
        }

        // Post-I/O recheck INSIDE CentralMutationGate before returning check result.
        using (await _mutationGate.AcquireAsync(ct).ConfigureAwait(false))
        {
            var postCheck = await ValidateActiveOwnerActionInternalAsync(
                cleanSessionId,
                generation,
                resolveActorAsync,
                ct).ConfigureAwait(false);
            if (postCheck.Error is not null)
            {
                return new ConnectivityActionResult(postCheck.Error);
            }

            // Guard against handing post-I/O data across a changed group even if admin reclaims during remote wait.
            if (!string.Equals(postCheck.GroupId, preGroupId, StringComparison.Ordinal))
            {
                return new ConnectivityActionResult(new DiagnosticsServiceError(
                    StatusCodes.Status409Conflict,
                    "Device group changed while connectivity check was in progress.",
                    "conflict"));
            }

            // Re-verify live client Connectivity permission AND alias presence after remote I/O (deny on withdrawal).
            var projectedAfter = SessionDiagnosticsProjector.ProjectSafeDetails(postCheck.Session!.LatestOverview?.Details);
            if (projectedAfter is null
                || !projectedAfter.Scopes.HasFlag(DiagnosticScopes.Connectivity)
                || !SessionDiagnosticsProjector.GetProbeAliases(projectedAfter)
                    .Any(a => string.Equals(a, canonicalAlias, StringComparison.OrdinalIgnoreCase)))
            {
                return new ConnectivityActionResult(new DiagnosticsServiceError(
                    StatusCodes.Status403Forbidden,
                    "Connectivity check is no longer authorized by the client.",
                    "denied"));
            }

            if (results is null || results.Length == 0)
            {
                return new ConnectivityActionResult(new DiagnosticsServiceError(
                    StatusCodes.Status502BadGateway,
                    "Connectivity check failed.",
                    "error"));
            }

            var probe = results.FirstOrDefault(r =>
                string.Equals(r.Target, canonicalAlias, StringComparison.OrdinalIgnoreCase)
                && string.Equals(r.Method, method, StringComparison.OrdinalIgnoreCase));
            if (probe is null)
            {
                return new ConnectivityActionResult(new DiagnosticsServiceError(
                    StatusCodes.Status502BadGateway,
                    "Connectivity check returned an unexpected response.",
                    "error"));
            }

            var resultDto = new ConnectivityCheckResultDto(
                Alias: canonicalAlias,
                Method: method,
                Success: probe.Success,
                LatencyMs: probe.LatencyMs is >= 0 ? probe.LatencyMs : null,
                ErrorCode: SessionDiagnosticsProjector.SanitizeErrorCode(probe.ErrorCode),
                CheckedAtUtc: probe.CheckedAtUtc.ToUniversalTime());
            return new ConnectivityActionResult(null, resultDto);
        }
    }

    public static bool IsValidConnectivityMethod(string? method) =>
        string.Equals(method, "dns", StringComparison.Ordinal)
        || string.Equals(method, "tcp", StringComparison.Ordinal)
        || string.Equals(method, "icmp", StringComparison.Ordinal);

    internal async Task<ScopedSessionReadResult> ValidateActiveOwnerActionInternalAsync(
        string sessionId,
        long expectedGeneration,
        Func<CancellationToken, Task<DiagnosticsActorContext?>> resolveActorAsync,
        CancellationToken ct)
    {
        var actor = await resolveActorAsync(ct).ConfigureAwait(false);
        if (actor is null
            || !actor.IsAuthorizedForAction
            || !actor.Scope.HasAnyScope
            || string.Equals(actor.User.Role, CentralRoles.Viewer, StringComparison.Ordinal))
        {
            return new ScopedSessionReadResult(new DiagnosticsServiceError(
                StatusCodes.Status403Forbidden,
                "Access denied.",
                "denied"));
        }

        var (error, session, groupId) = await ResolveLiveScopedSessionInternalAsync(
            sessionId,
            actor.Scope,
            ct).ConfigureAwait(false);
        if (error is not null)
        {
            return new ScopedSessionReadResult(error);
        }

        if (!CentralAccessAuthorizer.CanOperateOnTarget(actor.User, actor.Scope, groupId))
        {
            return new ScopedSessionReadResult(new DiagnosticsServiceError(
                StatusCodes.Status403Forbidden,
                "Access denied.",
                "denied"));
        }

        var ownerRecord = await _ownershipStore.GetOwnerAsync(sessionId, ct).ConfigureAwait(false);
        if (!SessionDiagnosticsProjector.IsStableOwner(ownerRecord, actor.User))
        {
            return new ScopedSessionReadResult(new DiagnosticsServiceError(
                StatusCodes.Status403Forbidden,
                "Only the current session claim owner may perform this action.",
                "denied"));
        }

        if (session!.ConnectionGeneration != expectedGeneration)
        {
            return new ScopedSessionReadResult(new DiagnosticsServiceError(
                StatusCodes.Status409Conflict,
                "Session connection generation is stale; reload diagnostics before retrying.",
                "conflict"));
        }

        return new ScopedSessionReadResult(null, session, groupId, ownerRecord);
    }

    private async Task<(DiagnosticsServiceError? Error, DeviceSessionSnapshot? Session, string? GroupId)>
        ResolveLiveScopedSessionInternalAsync(
            string sessionId,
            StaffAccessScope scope,
            CancellationToken ct)
    {
        var liveSession = _deviceServer.SessionManager?.GetSession(sessionId);
        if (!scope.HasAllDevicesScope)
        {
            if (liveSession is null || liveSession.State != SessionState.Connected)
            {
                return (new DiagnosticsServiceError(StatusCodes.Status403Forbidden, "Access denied.", "denied"), null, null);
            }

            var groupId = await _deviceGroupStore.GetDeviceGroupIdAsync(liveSession.ClientKeyId, ct).ConfigureAwait(false);
            if (!scope.AllowsGroup(groupId))
            {
                return (new DiagnosticsServiceError(StatusCodes.Status403Forbidden, "Access denied.", "denied"), null, null);
            }

            return (null, liveSession, groupId);
        }

        if (liveSession is null || liveSession.State != SessionState.Connected)
        {
            return (new DiagnosticsServiceError(StatusCodes.Status409Conflict, "Session is not active.", "conflict"), null, null);
        }

        var adminGroupId = await _deviceGroupStore.GetDeviceGroupIdAsync(liveSession.ClientKeyId, ct).ConfigureAwait(false);
        return (null, liveSession, adminGroupId);
    }
}
