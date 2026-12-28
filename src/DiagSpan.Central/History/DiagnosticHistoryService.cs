using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using DiagSpan.Central.Devices;
using DiagSpan.Central.Diagnostics;
using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;
using DiagSpan.Central.Security;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Storage;

namespace DiagSpan.Central.History;

public sealed record HistorySaveResult(
    DiagnosticsServiceError? Error,
    HistoryRowDto? Snapshot = null);

public sealed record HistoryListResult(
    DiagnosticsServiceError? Error,
    HistoryListResponse? Response = null);

public sealed record HistoryDetailResult(
    DiagnosticsServiceError? Error,
    HistoryDetailResponse? Response = null);

public sealed record McpHistoryRowDto(
    string Id,
    string SessionId,
    string DeviceId,
    string ComputerName,
    string? GroupId,
    long Generation,
    DateTimeOffset CapturedAtUtc,
    string Reason,
    bool HasDetails);

public sealed record McpHistoryListResponse(
    IReadOnlyList<McpHistoryRowDto> Items,
    int Offset,
    int Limit,
    int TotalCount,
    bool Truncated,
    int? NextOffset);

public sealed record McpHistoryDetailResponse(
    McpHistoryRowDto Snapshot,
    DiagnosticsOverviewDto Overview,
    DiagnosticsDetailsDto? Details);

public sealed record McpHistoryListResult(
    DiagnosticsServiceError? Error,
    McpHistoryListResponse? Response = null);

public sealed record McpHistoryDetailResult(
    DiagnosticsServiceError? Error,
    McpHistoryDetailResponse? Response = null);

public sealed class CentralAuditLogger
{
    private readonly IAuditStore _auditStore;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<CentralAuditLogger> _logger;

    public CentralAuditLogger(
        IAuditStore auditStore,
        TimeProvider timeProvider,
        ILogger<CentralAuditLogger> logger)
    {
        _auditStore = auditStore;
        _timeProvider = timeProvider;
        _logger = logger;
    }

    public async Task RecordAsync(
        string source,
        string actor,
        string action,
        string? target,
        string outcome)
    {
        try
        {
            await _auditStore.RecordAsync(
                _timeProvider.GetUtcNow(),
                source,
                actor,
                action,
                target,
                outcome,
                CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Never leak raw exception internals, secrets, or targets, but never fail silently.
            _logger.LogWarning(
                "Central audit write failed for source={Source} action={Action}.",
                AuditSources.IsValid(source) ? source : "unknown",
                AuditActions.IsAllowlisted(action) ? action : "unknown");
        }
    }
}

/// <summary>
/// Shared diagnostic history, retention cleanup, and scoped snapshot query service used by both
/// M5.1 Web endpoints and M5.2 MCP history tools (no loopback HTTP). Enforces trust, matching
/// approval epoch, current group == captured group, scope before paging, and expiry on read under
/// CentralMutationGate.
/// </summary>
public sealed class DiagnosticHistoryService
{
    public const int DefaultPageLimit = 25;
    public const int MaxPageLimit = 100;
    public const int CleanupBatchSize = 500;
    private const int MaxStoredDetailsBytes = 512 * 1024;

    private static readonly JsonSerializerOptions SnapshotSerializerOptions = CreateSerializerOptions();

    private readonly IHistoryStore _historyStore;
    private readonly IAuditStore _auditStore;
    private readonly IMcpStore _mcpStore;
    private readonly IDeviceServerAccessor _deviceServer;
    private readonly ITrustedDeviceStore _trustedDeviceStore;
    private readonly IDeviceGroupStore _deviceGroupStore;
    private readonly ISessionOwnershipStore _ownershipStore;
    private readonly ISessionWorkStore _workStore;
    private readonly CentralMutationGate _mutationGate;
    private readonly CentralAuditLogger _auditLogger;
    private readonly TimeProvider _timeProvider;

    public DiagnosticHistoryService(
        IHistoryStore historyStore,
        IAuditStore auditStore,
        IMcpStore mcpStore,
        IDeviceServerAccessor deviceServer,
        ITrustedDeviceStore trustedDeviceStore,
        IDeviceGroupStore deviceGroupStore,
        ISessionOwnershipStore ownershipStore,
        ISessionWorkStore workStore,
        CentralMutationGate mutationGate,
        CentralAuditLogger auditLogger,
        TimeProvider timeProvider)
    {
        _historyStore = historyStore;
        _auditStore = auditStore;
        _mcpStore = mcpStore;
        _deviceServer = deviceServer;
        _trustedDeviceStore = trustedDeviceStore;
        _deviceGroupStore = deviceGroupStore;
        _ownershipStore = ownershipStore;
        _workStore = workStore;
        _mutationGate = mutationGate;
        _auditLogger = auditLogger;
        _timeProvider = timeProvider;
    }

    public async Task<HistorySaveResult> SaveSessionSnapshotAsync(
        string sessionId,
        long expectedGeneration,
        AuthenticatedUser user,
        CentralAccessAuthorizer authorizer,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(sessionId) || expectedGeneration < 0)
        {
            return new HistorySaveResult(new DiagnosticsServiceError(
                StatusCodes.Status400BadRequest,
                "Valid sessionId and non-negative generation are required.",
                "invalid_request"));
        }

        using var mutationLock = await _mutationGate.AcquireAsync(ct).ConfigureAwait(false);

        var nowUtc = _timeProvider.GetUtcNow();
        var mcpUser = await _mcpStore.EnsureUserAsync(user.Provider, user.UserKey, user.Username, nowUtc, ct).ConfigureAwait(false);
        var grant = await _historyStore.GetUserGrantAsync(mcpUser.UserId, ct).ConfigureAwait(false);
        if (!grant.CanSave || string.Equals(user.Role, CentralRoles.Viewer, StringComparison.Ordinal))
        {
            await _auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.HistorySave, null, "denied").ConfigureAwait(false);
            return new HistorySaveResult(new DiagnosticsServiceError(
                StatusCodes.Status403Forbidden,
                "Diagnostic history saving is not granted for this user.",
                "denied"));
        }

        var settings = await _historyStore.GetSettingsAsync(ct).ConfigureAwait(false);
        if (string.Equals(settings.Mode, HistoryModes.Off, StringComparison.Ordinal))
        {
            await _auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.HistorySave, null, "denied").ConfigureAwait(false);
            return new HistorySaveResult(new DiagnosticsServiceError(
                StatusCodes.Status403Forbidden,
                "Diagnostic history saving is currently disabled.",
                "denied"));
        }

        var scope = await authorizer.ResolveScopeAsync(user, ct).ConfigureAwait(false);
        if (!scope.HasAnyScope)
        {
            await _auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.HistorySave, null, "denied").ConfigureAwait(false);
            return new HistorySaveResult(new DiagnosticsServiceError(
                StatusCodes.Status403Forbidden,
                "Access denied.",
                "denied"));
        }

        var liveSession = _deviceServer.SessionManager?.GetSession(sessionId.Trim());
        if (!scope.HasAllDevicesScope)
        {
            if (liveSession is null || liveSession.State != SessionState.Connected)
            {
                return new HistorySaveResult(new DiagnosticsServiceError(StatusCodes.Status403Forbidden, "Access denied.", "denied"));
            }

            var groupForNonAdmin = await _deviceGroupStore.GetDeviceGroupIdAsync(liveSession.ClientKeyId, ct).ConfigureAwait(false);
            if (!CentralAccessAuthorizer.CanOperateOnTarget(user, scope, groupForNonAdmin))
            {
                return new HistorySaveResult(new DiagnosticsServiceError(StatusCodes.Status403Forbidden, "Access denied.", "denied"));
            }
        }
        else if (liveSession is null || liveSession.State != SessionState.Connected)
        {
            return new HistorySaveResult(new DiagnosticsServiceError(StatusCodes.Status409Conflict, "Session is not active.", "conflict"));
        }

        var ownerRecord = await _ownershipStore.GetOwnerAsync(liveSession.SessionId, ct).ConfigureAwait(false);
        if (!SessionDiagnosticsProjector.IsStableOwner(ownerRecord, user))
        {
            await _auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.HistorySave, liveSession.SessionId, "denied").ConfigureAwait(false);
            return new HistorySaveResult(new DiagnosticsServiceError(
                StatusCodes.Status403Forbidden,
                "Only the current session claim owner may save a diagnostic snapshot.",
                "denied"));
        }

        if (liveSession.ConnectionGeneration != expectedGeneration)
        {
            return new HistorySaveResult(new DiagnosticsServiceError(
                StatusCodes.Status409Conflict,
                "Session connection generation is stale; reload diagnostics before saving.",
                "conflict"));
        }

        var trustedDevice = _trustedDeviceStore.GetByKeyId(liveSession.ClientKeyId);
        if (trustedDevice is null)
        {
            return new HistorySaveResult(new DiagnosticsServiceError(
                StatusCodes.Status409Conflict,
                "Device is no longer trusted.",
                "conflict"));
        }

        var overviewDto = SessionDiagnosticsProjector.ProjectOverview(liveSession.LatestOverview);
        if (overviewDto is null)
        {
            return new HistorySaveResult(new DiagnosticsServiceError(
                StatusCodes.Status409Conflict,
                "No cached diagnostic overview is available yet for this session.",
                "conflict"));
        }

        var currentGroupId = await _deviceGroupStore.GetDeviceGroupIdAsync(liveSession.ClientKeyId, ct).ConfigureAwait(false);
        if (!CentralAccessAuthorizer.CanOperateOnTarget(user, scope, currentGroupId))
        {
            return new HistorySaveResult(new DiagnosticsServiceError(StatusCodes.Status403Forbidden, "Access denied.", "denied"));
        }

        var projectedDetails = SessionDiagnosticsProjector.ProjectSafeDetails(liveSession.LatestOverview?.Details);
        var boundedDetails = BuildBoundedSnapshotDetails(projectedDetails);

        var overviewJson = JsonSerializer.Serialize(overviewDto, SnapshotSerializerOptions);
        string? detailsJson = boundedDetails is null
            ? null
            : JsonSerializer.Serialize(boundedDetails, SnapshotSerializerOptions);

        if (detailsJson is not null && Encoding.UTF8.GetByteCount(detailsJson) > MaxStoredDetailsBytes)
        {
            detailsJson = null;
        }

        var hasDetails = detailsJson is not null;
        var payloadBytes = Encoding.UTF8.GetByteCount(overviewJson)
            + (detailsJson is not null ? Encoding.UTF8.GetByteCount(detailsJson) : 0);

        // Capture immutable work snapshot atomically inside the same CentralMutationGate.
        var work = await _workStore.GetAsync(liveSession.SessionId, ct).ConfigureAwait(false);

        var overviewExpiresAt = nowUtc.AddDays(settings.OverviewDays);
        DateTimeOffset? detailsExpiresAt = hasDetails
            ? nowUtc.AddDays(Math.Min(settings.DetailsDays, settings.OverviewDays))
            : null;

        var snapshotId = $"snap-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}";
        var record = new DiagnosticSnapshotRecord(
            Id: snapshotId,
            SessionId: liveSession.SessionId,
            DeviceId: trustedDevice.ClientKeyId,
            DeviceApprovedAtUtc: trustedDevice.FirstApprovedAtUtc.ToUniversalTime(),
            ComputerName: liveSession.ComputerName,
            GroupId: currentGroupId,
            Generation: liveSession.ConnectionGeneration,
            CapturedAtUtc: nowUtc,
            Reason: HistorySnapshotReasons.ManualSave,
            Ticket: work.Ticket,
            Notes: work.Notes,
            WorkRevision: work.Revision,
            WorkUpdatedAtUtc: work.UpdatedAtUtc,
            WorkUpdatedBy: work.UpdatedBy,
            HasDetails: hasDetails,
            OverviewJson: overviewJson,
            DetailsJson: detailsJson,
            PayloadBytes: payloadBytes,
            OverviewExpiresAtUtc: overviewExpiresAt,
            DetailsExpiresAtUtc: detailsExpiresAt);

        var replaceDevice = string.Equals(settings.Mode, HistoryModes.Latest, StringComparison.Ordinal);
        var saved = await _historyStore.SaveSnapshotAsync(record, replaceDevice, ct).ConfigureAwait(false);
        await _auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.HistorySave, saved.Id, "ok").ConfigureAwait(false);

        return new HistorySaveResult(null, ToWebRow(saved, nowUtc));
    }

    public async Task<HistoryListResult> ListWebHistoryAsync(
        AuthenticatedUser user,
        CentralAccessAuthorizer authorizer,
        string? deviceId,
        string? sessionId,
        string? ticketContains,
        int offset,
        int limit,
        CancellationToken ct)
    {
        using var mutationLock = await _mutationGate.AcquireAsync(ct).ConfigureAwait(false);

        var nowUtc = _timeProvider.GetUtcNow();
        var mcpUser = await _mcpStore.EnsureUserAsync(user.Provider, user.UserKey, user.Username, nowUtc, ct).ConfigureAwait(false);
        var grant = await _historyStore.GetUserGrantAsync(mcpUser.UserId, ct).ConfigureAwait(false);
        if (!grant.CanView)
        {
            await _auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.HistoryList, null, "denied").ConfigureAwait(false);
            return new HistoryListResult(new DiagnosticsServiceError(
                StatusCodes.Status403Forbidden,
                "Web diagnostic history access is not granted for this user.",
                "denied"));
        }

        var scope = await authorizer.ResolveScopeAsync(user, ct).ConfigureAwait(false);
        if (!CentralAccessAuthorizer.CanViewScopedResources(user, scope))
        {
            await _auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.HistoryList, null, "denied").ConfigureAwait(false);
            return new HistoryListResult(new DiagnosticsServiceError(StatusCodes.Status403Forbidden, "Access denied.", "denied"));
        }

        var (rows, totalCount) = await _historyStore.QueryAuthorizedPageAsync(
            new HistoryPageQuery(
                NowUtc: nowUtc,
                Scope: scope,
                IncludeTicket: true,
                DeviceIdFilter: deviceId,
                SessionIdFilter: sessionId,
                TicketContainsFilter: ticketContains,
                Offset: offset,
                Limit: limit),
            ct).ConfigureAwait(false);

        var paged = rows.Select(r => ToWebRow(r, nowUtc)).ToList();
        int? nextOffset = offset + paged.Count < totalCount ? offset + paged.Count : null;

        await _auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.HistoryList, null, "ok").ConfigureAwait(false);
        return new HistoryListResult(null, new HistoryListResponse(paged, totalCount, offset, limit, nextOffset));
    }

    public async Task<HistoryDetailResult> GetWebSnapshotAsync(
        string snapshotId,
        AuthenticatedUser user,
        CentralAccessAuthorizer authorizer,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(snapshotId))
        {
            return new HistoryDetailResult(new DiagnosticsServiceError(StatusCodes.Status400BadRequest, "Valid snapshot ID is required.", "invalid_request"));
        }

        using var mutationLock = await _mutationGate.AcquireAsync(ct).ConfigureAwait(false);

        var nowUtc = _timeProvider.GetUtcNow();
        var mcpUser = await _mcpStore.EnsureUserAsync(user.Provider, user.UserKey, user.Username, nowUtc, ct).ConfigureAwait(false);
        var grant = await _historyStore.GetUserGrantAsync(mcpUser.UserId, ct).ConfigureAwait(false);
        if (!grant.CanView)
        {
            await _auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.HistoryView, null, "denied").ConfigureAwait(false);
            return new HistoryDetailResult(new DiagnosticsServiceError(
                StatusCodes.Status403Forbidden,
                "Web diagnostic history access is not granted for this user.",
                "denied"));
        }

        var scope = await authorizer.ResolveScopeAsync(user, ct).ConfigureAwait(false);
        if (!CentralAccessAuthorizer.CanViewScopedResources(user, scope))
        {
            await _auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.HistoryView, null, "denied").ConfigureAwait(false);
            return new HistoryDetailResult(new DiagnosticsServiceError(StatusCodes.Status403Forbidden, "Access denied.", "denied"));
        }

        var (error, record) = await LoadAuthorizedSingleSnapshotLockedAsync(snapshotId.Trim(), scope, nowUtc, ct).ConfigureAwait(false);
        if (error is not null || record is null)
        {
            await _auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.HistoryView, null, error?.OutcomeCode ?? "denied").ConfigureAwait(false);
            return new HistoryDetailResult(error ?? new DiagnosticsServiceError(StatusCodes.Status404NotFound, "Snapshot was not found.", "not_found"));
        }

        var overview = JsonSerializer.Deserialize<DiagnosticsOverviewDto>(record.OverviewJson, SnapshotSerializerOptions);
        if (overview is null)
        {
            return new HistoryDetailResult(new DiagnosticsServiceError(StatusCodes.Status500InternalServerError, "Snapshot overview could not be read.", "error"));
        }

        var detailsAllowed = IsDetailsUnexpired(record, nowUtc) && record.DetailsJson is not null;
        var details = detailsAllowed
            ? JsonSerializer.Deserialize<DiagnosticsDetailsDto>(record.DetailsJson!, SnapshotSerializerOptions)
            : null;
        var work = new SessionWorkDto(
            Ticket: record.Ticket,
            Notes: record.Notes,
            Revision: record.WorkRevision,
            UpdatedAtUtc: record.WorkUpdatedAtUtc,
            UpdatedBy: record.WorkUpdatedBy);

        await _auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.HistoryView, record.Id, "ok").ConfigureAwait(false);
        return new HistoryDetailResult(null, new HistoryDetailResponse(ToWebRow(record, nowUtc), overview, details, work));
    }

    public async Task<McpHistoryListResult> ListMcpHistoryUnderGateAsync(
        Func<CancellationToken, Task<DiagnosticsActorContext?>> resolveMcpActorUnderGateAsync,
        string? deviceId,
        string? sessionId,
        int offset,
        int limit,
        CancellationToken ct)
    {
        using var mutationLock = await _mutationGate.AcquireAsync(ct).ConfigureAwait(false);

        var actor = await resolveMcpActorUnderGateAsync(ct).ConfigureAwait(false);
        if (actor is null || !actor.IsAuthorizedForAction || !CentralAccessAuthorizer.CanViewScopedResources(actor.User, actor.Scope))
        {
            return new McpHistoryListResult(new DiagnosticsServiceError(StatusCodes.Status403Forbidden, "History access is not authorized.", "denied"));
        }

        var nowUtc = _timeProvider.GetUtcNow();
        // Authorized SQL-paged metadata-only listing; NEVER select ticket/notes/overview/details for MCP!
        var (rows, totalCount) = await _historyStore.QueryAuthorizedPageAsync(
            new HistoryPageQuery(
                NowUtc: nowUtc,
                Scope: actor.Scope,
                IncludeTicket: false,
                DeviceIdFilter: deviceId,
                SessionIdFilter: sessionId,
                TicketContainsFilter: null,
                Offset: offset,
                Limit: limit),
            ct).ConfigureAwait(false);

        var items = rows.Select(r => ToMcpRow(r, nowUtc)).ToArray();
        var truncated = offset + items.Length < totalCount;
        int? nextOffset = truncated ? offset + items.Length : null;

        return new McpHistoryListResult(null, new McpHistoryListResponse(items, offset, limit, totalCount, truncated, nextOffset));
    }

    public async Task<McpHistoryDetailResult> GetMcpSnapshotUnderGateAsync(
        string snapshotId,
        Func<CancellationToken, Task<DiagnosticsActorContext?>> resolveMcpActorUnderGateAsync,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(snapshotId))
        {
            return new McpHistoryDetailResult(new DiagnosticsServiceError(StatusCodes.Status400BadRequest, "A valid snapshot id is required.", "invalid_request"));
        }

        using var mutationLock = await _mutationGate.AcquireAsync(ct).ConfigureAwait(false);

        var actor = await resolveMcpActorUnderGateAsync(ct).ConfigureAwait(false);
        if (actor is null || !actor.IsAuthorizedForAction || !CentralAccessAuthorizer.CanViewScopedResources(actor.User, actor.Scope))
        {
            return new McpHistoryDetailResult(new DiagnosticsServiceError(StatusCodes.Status403Forbidden, "History access is not authorized.", "denied"));
        }

        var nowUtc = _timeProvider.GetUtcNow();
        var (error, record) = await LoadAuthorizedSingleSnapshotLockedAsync(snapshotId.Trim(), actor.Scope, nowUtc, ct).ConfigureAwait(false);
        if (error is not null || record is null)
        {
            return new McpHistoryDetailResult(error ?? new DiagnosticsServiceError(StatusCodes.Status404NotFound, "Snapshot was not found.", "not_found"));
        }

        var overview = JsonSerializer.Deserialize<DiagnosticsOverviewDto>(record.OverviewJson, SnapshotSerializerOptions);
        if (overview is null)
        {
            return new McpHistoryDetailResult(new DiagnosticsServiceError(StatusCodes.Status500InternalServerError, "Snapshot overview could not be read.", "error"));
        }

        var detailsAllowed = IsDetailsUnexpired(record, nowUtc) && record.DetailsJson is not null;
        var details = detailsAllowed
            ? JsonSerializer.Deserialize<DiagnosticsDetailsDto>(record.DetailsJson!, SnapshotSerializerOptions)
            : null;

        // MCP NEVER exposes operator work, ticket, or notes!
        return new McpHistoryDetailResult(null, new McpHistoryDetailResponse(ToMcpRow(record, nowUtc), overview, details));
    }

    public async Task<HistoryCleanupResultDto> RunCleanupAsync(string source, string actor, CancellationToken ct)
    {
        using var mutationLock = await _mutationGate.AcquireAsync(ct).ConfigureAwait(false);

        var nowUtc = _timeProvider.GetUtcNow();
        var settings = await _historyStore.GetSettingsAsync(ct).ConfigureAwait(false);

        var (snapshotsDeleted, detailsCleared) = await _historyStore.CleanupExpiredAsync(nowUtc, CleanupBatchSize, ct).ConfigureAwait(false);
        var auditsDeleted = await _auditStore.DeleteExpiredInBatchesAsync(
            webSystemCutoffUtc: nowUtc.AddDays(-settings.AuditDays),
            mcpCutoffUtc: nowUtc.AddDays(-settings.McpDays),
            batchSize: CleanupBatchSize,
            ct).ConfigureAwait(false);
        _ = await _mcpStore.DeleteCallsOlderThanAsync(nowUtc.AddDays(-settings.McpDays), ct, CleanupBatchSize).ConfigureAwait(false);

        // Protect ALL active AND offline-grace sessions from orphan work cleanup.
        var protectedSessionIds = new HashSet<string>(
            _deviceServer.SessionManager?.GetVisibleSessions().Select(static s => s.SessionId) ?? [],
            StringComparer.Ordinal);
        var workDeleted = await _workStore.DeleteOrphanedOlderThanAsync(
            nowUtc.AddDays(-settings.OverviewDays),
            protectedSessionIds,
            ct,
            CleanupBatchSize).ConfigureAwait(false);

        await _historyStore.SetLastCleanupAtUtcAsync(nowUtc, ct).ConfigureAwait(false);
        await _auditLogger.RecordAsync(source, actor, AuditActions.HistoryCleanup, null, "ok").ConfigureAwait(false);

        return new HistoryCleanupResultDto(snapshotsDeleted, detailsCleared, auditsDeleted, workDeleted);
    }

    private async Task<(DiagnosticsServiceError? Error, DiagnosticSnapshotRecord? Record)> LoadAuthorizedSingleSnapshotLockedAsync(
        string snapshotId,
        StaffAccessScope scope,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        var snap = await _historyStore.GetSnapshotByIdAsync(snapshotId, ct).ConfigureAwait(false);
        if (snap is null || snap.InvalidatedAtUtc is not null || nowUtc >= snap.OverviewExpiresAtUtc)
        {
            return (new DiagnosticsServiceError(StatusCodes.Status404NotFound, "Snapshot was not found.", "not_found"), null);
        }

        var trusted = _trustedDeviceStore.GetByKeyId(snap.DeviceId);
        if (trusted is null || trusted.FirstApprovedAtUtc.ToUniversalTime() != snap.DeviceApprovedAtUtc.ToUniversalTime())
        {
            return (new DiagnosticsServiceError(StatusCodes.Status404NotFound, "Snapshot was not found.", "not_found"), null);
        }

        var currentGroupId = await _deviceGroupStore.GetDeviceGroupIdAsync(snap.DeviceId, ct).ConfigureAwait(false);
        if (!string.Equals(currentGroupId, snap.GroupId, StringComparison.Ordinal))
        {
            return (new DiagnosticsServiceError(StatusCodes.Status404NotFound, "Snapshot was not found.", "not_found"), null);
        }

        if (!scope.AllowsGroup(snap.GroupId))
        {
            return (new DiagnosticsServiceError(StatusCodes.Status403Forbidden, "Access denied.", "denied"), null);
        }

        return (null, snap);
    }

    private static bool IsDetailsUnexpired(DiagnosticSnapshotRecord record, DateTimeOffset nowUtc) =>
        record.HasDetails
        && record.DetailsJson is not null
        && record.DetailsExpiresAtUtc is { } exp
        && nowUtc < exp;

    private static bool IsDetailsUnexpired(HistoryMetadataRow row, DateTimeOffset nowUtc) =>
        row.HasDetails
        && row.DetailsExpiresAtUtc is { } exp
        && nowUtc < exp;

    private static HistoryRowDto ToWebRow(DiagnosticSnapshotRecord record, DateTimeOffset nowUtc) =>
        new(
            Id: record.Id,
            SessionId: record.SessionId,
            DeviceId: record.DeviceId,
            ComputerName: record.ComputerName,
            GroupId: record.GroupId,
            Generation: record.Generation,
            CapturedAtUtc: record.CapturedAtUtc.ToUniversalTime(),
            Reason: record.Reason,
            Ticket: record.Ticket,
            HasDetails: IsDetailsUnexpired(record, nowUtc));

    private static HistoryRowDto ToWebRow(HistoryMetadataRow row, DateTimeOffset nowUtc) =>
        new(
            Id: row.Id,
            SessionId: row.SessionId,
            DeviceId: row.DeviceId,
            ComputerName: row.ComputerName,
            GroupId: row.GroupId,
            Generation: row.Generation,
            CapturedAtUtc: row.CapturedAtUtc.ToUniversalTime(),
            Reason: row.Reason,
            Ticket: row.Ticket ?? string.Empty,
            HasDetails: IsDetailsUnexpired(row, nowUtc));

    private static McpHistoryRowDto ToMcpRow(DiagnosticSnapshotRecord record, DateTimeOffset nowUtc) =>
        new(
            Id: record.Id,
            SessionId: record.SessionId,
            DeviceId: record.DeviceId,
            ComputerName: record.ComputerName,
            GroupId: record.GroupId,
            Generation: record.Generation,
            CapturedAtUtc: record.CapturedAtUtc.ToUniversalTime(),
            Reason: record.Reason,
            HasDetails: IsDetailsUnexpired(record, nowUtc));

    private static McpHistoryRowDto ToMcpRow(HistoryMetadataRow row, DateTimeOffset nowUtc) =>
        new(
            Id: row.Id,
            SessionId: row.SessionId,
            DeviceId: row.DeviceId,
            ComputerName: row.ComputerName,
            GroupId: row.GroupId,
            Generation: row.Generation,
            CapturedAtUtc: row.CapturedAtUtc.ToUniversalTime(),
            Reason: row.Reason,
            HasDetails: IsDetailsUnexpired(row, nowUtc));

    private static DiagnosticsDetailsDto? BuildBoundedSnapshotDetails(DiagnosticDetails? projected)
    {
        if (projected is null)
        {
            return null;
        }

        SystemDetails? boundedSys = null;
        if (projected.SystemInfo is { } sys)
        {
            var procs = (sys.Processes ?? [])
                .Take(100)
                .Select(static p => new ProcessDetail
                {
                    Pid = p.Pid,
                    Name = p.Name,
                    CpuPercent = p.CpuPercent,
                    WorkingSetBytes = p.WorkingSetBytes,
                    StartTime = p.StartTime?.ToUniversalTime(),
                    SanitizedArguments = null, // Never persist process arguments in history snapshots.
                })
                .ToArray();
            var svcs = (sys.Services ?? []).Take(100).ToArray();
            var disks = (sys.Disks ?? []).Take(32).ToArray();
            OsDetails? boundedOs = sys.Os is null
                ? null
                : sys.Os with { RecentHotfixes = sys.Os.RecentHotfixes?.Take(20).ToArray() };

            boundedSys = new SystemDetails
            {
                Processes = procs,
                Services = svcs,
                Cpu = sys.Cpu,
                Memory = sys.Memory,
                Disks = disks,
                Os = boundedOs,
                BugCheck = sys.BugCheck,
                Truncated = sys.Truncated
                    || (sys.Processes?.Length ?? 0) > 100
                    || (sys.Services?.Length ?? 0) > 100
                    || (sys.Disks?.Length ?? 0) > 32
                    || (sys.Os?.RecentHotfixes?.Length ?? 0) > 20,
            };
        }

        NetworkDetails? boundedNet = null;
        if (projected.Network is { } net)
        {
            boundedNet = new NetworkDetails
            {
                Adapters = (net.Adapters ?? []).Take(32).ToArray(),
                AdapterStatistics = (net.AdapterStatistics ?? []).Take(32).ToArray(),
                Routes = (net.Routes ?? []).Take(50).ToArray(),
                TcpConnections = (net.TcpConnections ?? []).Take(50).ToArray(),
                Listeners = (net.Listeners ?? []).Take(50).ToArray(),
                FirewallProfiles = (net.FirewallProfiles ?? []).Take(10).ToArray(),
                Wifi = net.Wifi,
                Truncated = net.Truncated
                    || (net.Adapters?.Length ?? 0) > 32
                    || (net.AdapterStatistics?.Length ?? 0) > 32
                    || (net.Routes?.Length ?? 0) > 50
                    || (net.TcpConnections?.Length ?? 0) > 50
                    || (net.Listeners?.Length ?? 0) > 50
                    || (net.FirewallProfiles?.Length ?? 0) > 10,
            };
        }

        DiagnosticEvent[]? boundedEvents = null;
        var eventsTruncated = projected.EventsTruncated;
        if (projected.Events is not null)
        {
            var safeEvents = projected.Events
                .Where(static e => !string.Equals(e.LogName, "Security", StringComparison.OrdinalIgnoreCase))
                .ToArray();
            boundedEvents = safeEvents
                .Take(50)
                .Select(static e => e with
                {
                    TimeCreated = e.TimeCreated.ToUniversalTime(),
                    Message = e.Message is not null && e.Message.Length > 300 ? e.Message[..300] : e.Message,
                })
                .ToArray();
            eventsTruncated = eventsTruncated || safeEvents.Length > 50;
        }

        return new DiagnosticsDetailsDto(
            DomainName: projected.DomainName,
            LastBootTime: projected.LastBootTime?.ToUniversalTime(),
            SystemInfo: boundedSys,
            Network: boundedNet,
            Events: boundedEvents,
            EventsTruncated: eventsTruncated);
    }

    private static JsonSerializerOptions CreateSerializerOptions()
    {
        var opts = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            DefaultIgnoreCondition = JsonIgnoreCondition.Never,
            WriteIndented = false,
            TypeInfoResolver = new DefaultJsonTypeInfoResolver(),
        };
        opts.Converters.Add(new SnapshotUtcIsoConverter());
        opts.MakeReadOnly();
        return opts;
    }

    private sealed class SnapshotUtcIsoConverter : JsonConverter<DateTimeOffset>
    {
        public override DateTimeOffset Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
            => DateTimeOffset.Parse(reader.GetString()!, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime();

        public override void Write(Utf8JsonWriter writer, DateTimeOffset value, JsonSerializerOptions options)
            => writer.WriteStringValue(value.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
    }
}

/// <summary>
/// Bounded automatic daily UTC retention cleanup background service using TimeProvider.
/// Runs at most once per UTC calendar day at or after Settings.CleanupHourUtc.
/// </summary>
public sealed class HistoryRetentionCleanupHostedService : BackgroundService
{
    private static readonly TimeSpan CheckInterval = TimeSpan.FromMinutes(15);

    private readonly DiagnosticHistoryService _historyService;
    private readonly IHistoryStore _historyStore;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<HistoryRetentionCleanupHostedService> _logger;

    public HistoryRetentionCleanupHostedService(
        DiagnosticHistoryService historyService,
        IHistoryStore historyStore,
        TimeProvider timeProvider,
        ILogger<HistoryRetentionCleanupHostedService> logger)
    {
        _historyService = historyService;
        _historyStore = historyStore;
        _timeProvider = timeProvider;
        _logger = logger;
    }

    public async Task<HistoryCleanupResultDto?> RunDueCleanupIfNeededAsync(CancellationToken ct)
    {
        var nowUtc = _timeProvider.GetUtcNow().ToUniversalTime();
        var settings = await _historyStore.GetSettingsAsync(ct).ConfigureAwait(false);
        if (nowUtc.Hour < settings.CleanupHourUtc)
        {
            return null;
        }

        var lastCleanup = await _historyStore.GetLastCleanupAtUtcAsync(ct).ConfigureAwait(false);
        if (lastCleanup.HasValue && lastCleanup.Value.UtcDateTime.Date >= nowUtc.UtcDateTime.Date)
        {
            return null;
        }

        return await _historyService.RunCleanupAsync(AuditSources.System, "system", ct).ConfigureAwait(false);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(CheckInterval, _timeProvider);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunDueCleanupIfNeededAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception)
            {
                _logger.LogWarning("Automatic history retention cleanup iteration failed.");
            }

            try
            {
                if (!await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
                {
                    break;
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }
}
