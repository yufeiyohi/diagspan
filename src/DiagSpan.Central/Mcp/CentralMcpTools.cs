using System.ComponentModel;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using DiagSpan.Central.Diagnostics;
using DiagSpan.Central.History;
using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;
using DiagSpan.Core.Overview;
using ModelContextProtocol.Server;

namespace DiagSpan.Central.Mcp;

public sealed class CentralMcpToolException : Exception
{
    public string SafeMessage { get; }

    public CentralMcpToolException(string safeMessage)
        : base(safeMessage)
    {
        SafeMessage = safeMessage;
    }
}

/// <summary>
/// Explicitly registered Central MCP toolset (exact 10 tools; no claim, write, admin, or history tools).
/// Enforces per-call Bearer scope, live role/group scoping, client diagnostic grants, session claim
/// ownership, and post-I/O token/identity re-validation. Returns minimal sanitized bounded subsets.
/// </summary>
[McpServerToolType]
public sealed class CentralMcpTools
{
    private const int MaxDevicesReturned = 200;
    private const int MaxSessionsReturned = 200;
    private const int MaxProcessesReturned = 100;
    private const int DefaultProcessesReturned = 50;
    private const int MaxServicesReturned = 100;
    private const int DefaultServicesReturned = 50;
    private const int MaxEventsReturned = 50;
    private const int DefaultEventsReturned = 25;
    private const int MaxEventMessageLength = 300;
    private const int MaxDisksReturned = 32;
    private const int MaxHotfixesReturned = 20;
    private const int MaxAdaptersReturned = 32;
    private const int MaxNetworkEntriesReturned = 50;
    private const int MaxFirewallProfilesReturned = 10;

    public static readonly JsonSerializerOptions SerializerOptions = CreateSerializerOptions();

    private readonly SessionDiagnosticsService _diagnosticsService;
    private readonly DiagnosticHistoryService _historyService;
    private readonly McpBearerAuthenticator _authenticator;
    private readonly IMcpStore _mcpStore;
    private readonly CentralAuditLogger _auditLogger;
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly TimeProvider _timeProvider;

    public CentralMcpTools(
        SessionDiagnosticsService diagnosticsService,
        DiagnosticHistoryService historyService,
        McpBearerAuthenticator authenticator,
        IMcpStore mcpStore,
        CentralAuditLogger auditLogger,
        IHttpContextAccessor httpContextAccessor,
        TimeProvider timeProvider)
    {
        _diagnosticsService = diagnosticsService;
        _historyService = historyService;
        _authenticator = authenticator;
        _mcpStore = mcpStore;
        _auditLogger = auditLogger;
        _httpContextAccessor = httpContextAccessor;
        _timeProvider = timeProvider;
    }

    [McpServerTool(
        Name = "list_devices",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false)]
    [Description("Lists approved managed devices within your authorized scope in stable deviceId order. Supports optional pagination with offset (>=0) and limit (1..200, default 200); pass nextOffset to fetch subsequent pages. Passive read only.")]
    public async Task<string> ListDevicesAsync(
        [Description("Zero-based starting index (>=0, default 0).")] int? offset = null,
        [Description("Maximum items per page (1..200, default 200).")] int? limit = null,
        CancellationToken ct = default)
    {
        const string toolName = "list_devices";
        var ctx = await RequireContextAsync(McpTokenScopes.Read, toolName).ConfigureAwait(false);
        var (pageOffset, pageLimit) = await ValidatePageArgsAsync(ctx, toolName, offset, limit, MaxDevicesReturned).ConfigureAwait(false);

        var result = await _diagnosticsService.GetScopedDevicesUnderGateAsync(
            async innerCt => await RevalidateActorUnderGateAsync(ctx.TokenId, ctx.User, McpTokenScopes.Read, innerCt).ConfigureAwait(false),
            ct).ConfigureAwait(false);
        if (result.Error is not null || result.Devices is null)
        {
            await RecordCallSafeAsync(ctx, toolName, result.Error?.OutcomeCode ?? "denied").ConfigureAwait(false);
            throw new CentralMcpToolException(result.Error?.Message ?? "Access denied.");
        }

        var totalCount = result.Devices.Count;
        var items = result.Devices
            .Skip(pageOffset)
            .Take(pageLimit)
            .Select(d => new McpDeviceItemDto(
                DeviceId: d.DeviceId,
                ComputerName: d.ComputerName,
                ClientVersion: d.ClientVersion,
                LastSeenAtUtc: d.LastSeenAtUtc,
                Online: d.Online,
                GroupId: d.GroupId,
                SessionId: d.SessionId))
            .ToArray();
        var truncated = pageOffset + items.Length < totalCount;
        int? nextOffset = truncated ? pageOffset + items.Length : null;

        await RecordCallSafeAsync(ctx, toolName, "ok").ConfigureAwait(false);
        return SerializePayload(new McpDeviceListDto(items, pageOffset, pageLimit, totalCount, truncated, nextOffset));
    }

    [McpServerTool(
        Name = "list_sessions",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false)]
    [Description("Lists active live sessions within your authorized scope in stable order, including sessionId and connection generation. Supports optional pagination with offset (>=0) and limit (1..200, default 200); pass nextOffset to fetch subsequent pages.")]
    public async Task<string> ListSessionsAsync(
        [Description("Zero-based starting index (>=0, default 0).")] int? offset = null,
        [Description("Maximum items per page (1..200, default 200).")] int? limit = null,
        CancellationToken ct = default)
    {
        const string toolName = "list_sessions";
        var ctx = await RequireContextAsync(McpTokenScopes.Read, toolName).ConfigureAwait(false);
        var (pageOffset, pageLimit) = await ValidatePageArgsAsync(ctx, toolName, offset, limit, MaxSessionsReturned).ConfigureAwait(false);

        var result = await _diagnosticsService.GetScopedSessionsUnderGateAsync(
            async innerCt => await RevalidateActorUnderGateAsync(ctx.TokenId, ctx.User, McpTokenScopes.Read, innerCt).ConfigureAwait(false),
            ct).ConfigureAwait(false);
        if (result.Error is not null || result.Sessions is null || result.User is null)
        {
            await RecordCallSafeAsync(ctx, toolName, result.Error?.OutcomeCode ?? "denied").ConfigureAwait(false);
            throw new CentralMcpToolException(result.Error?.Message ?? "Access denied.");
        }

        var totalCount = result.Sessions.Count;
        var items = result.Sessions
            .Skip(pageOffset)
            .Take(pageLimit)
            .Select(s =>
            {
                var projected = SessionDiagnosticsProjector.ProjectSafeDetails(s.Session.LatestOverview?.Details);
                var scopes = SessionDiagnosticsProjector.GetLowerCamelScopes(projected?.Scopes ?? DiagnosticScopes.None);
                var aliases = SessionDiagnosticsProjector.GetProbeAliases(projected);
                return new McpSessionItemDto(
                    SessionId: s.Session.SessionId,
                    ComputerName: s.Session.ComputerName,
                    ClientVersion: s.Session.ClientVersion,
                    ConnectedAtUtc: s.Session.ConnectedAtUtc.ToUniversalTime(),
                    GroupId: s.GroupId,
                    Owner: s.OwnerRecord?.OwnerUsername,
                    IsOwner: SessionDiagnosticsProjector.IsStableOwner(s.OwnerRecord, result.User),
                    Generation: s.Session.ConnectionGeneration,
                    Scopes: scopes,
                    ProbeAliases: aliases);
            })
            .ToArray();
        var truncated = pageOffset + items.Length < totalCount;
        int? nextOffset = truncated ? pageOffset + items.Length : null;

        await RecordCallSafeAsync(ctx, toolName, "ok").ConfigureAwait(false);
        return SerializePayload(new McpSessionListDto(items, pageOffset, pageLimit, totalCount, truncated, nextOffset));
    }

    [McpServerTool(
        Name = "get_device_overview",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false)]
    [Description("Returns the cached sanitized system overview for an authorized live session. Does not contact the device or include operator notes.")]
    public async Task<string> GetDeviceOverviewAsync(
        [Description("Active sessionId from list_sessions.")] string sessionId,
        CancellationToken ct = default)
    {
        const string toolName = "get_device_overview";
        var (ctx, read) = await ResolvePassiveSessionAsync(sessionId, toolName, ct).ConfigureAwait(false);

        var session = read.Session!;
        var projected = SessionDiagnosticsProjector.ProjectSafeDetails(session.LatestOverview?.Details);
        var scopes = SessionDiagnosticsProjector.GetLowerCamelScopes(projected?.Scopes ?? DiagnosticScopes.None);
        var aliases = SessionDiagnosticsProjector.GetProbeAliases(projected);
        var overview = SessionDiagnosticsProjector.ProjectOverview(session.LatestOverview);

        await RecordCallSafeAsync(ctx, toolName, "ok").ConfigureAwait(false);
        return SerializePayload(new McpDeviceOverviewDto(
            SessionId: session.SessionId,
            ComputerName: session.ComputerName,
            ClientVersion: session.ClientVersion,
            ConnectedAtUtc: session.ConnectedAtUtc.ToUniversalTime(),
            GroupId: read.GroupId,
            Owner: read.OwnerRecord?.OwnerUsername,
            IsOwner: SessionDiagnosticsProjector.IsStableOwner(read.OwnerRecord, ctx.User),
            Generation: session.ConnectionGeneration,
            Scopes: scopes,
            ProbeAliases: aliases,
            Overview: overview));
    }

    [McpServerTool(
        Name = "get_system_info",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false)]
    [Description("Returns cached sanitized CPU, memory, disk, OS, and bugcheck details for an authorized live session when systemInfo is granted by the client.")]
    public async Task<string> GetSystemInfoAsync(
        [Description("Active sessionId from list_sessions.")] string sessionId,
        CancellationToken ct = default)
    {
        const string toolName = "get_system_info";
        var (ctx, read) = await ResolvePassiveSessionAsync(sessionId, toolName, ct).ConfigureAwait(false);

        var session = read.Session!;
        var projected = SessionDiagnosticsProjector.ProjectSafeDetails(session.LatestOverview?.Details);
        if (projected is null || !projected.Scopes.HasFlag(DiagnosticScopes.SystemInfo) || projected.SystemInfo is null)
        {
            await RecordCallSafeAsync(ctx, toolName, "denied").ConfigureAwait(false);
            throw new CentralMcpToolException("System info is not authorized or unavailable for this session.");
        }

        var sys = projected.SystemInfo;
        var disks = (sys.Disks ?? []).Take(MaxDisksReturned).ToArray();
        var disksTruncated = (sys.Disks?.Length ?? 0) > MaxDisksReturned;

        OsDetails? boundedOs = sys.Os is null
            ? null
            : sys.Os with
            {
                RecentHotfixes = sys.Os.RecentHotfixes?.Take(MaxHotfixesReturned).ToArray(),
            };
        var hotfixesTruncated = (sys.Os?.RecentHotfixes?.Length ?? 0) > MaxHotfixesReturned;

        await RecordCallSafeAsync(ctx, toolName, "ok").ConfigureAwait(false);
        return SerializePayload(new McpSystemInfoDto(
            SessionId: session.SessionId,
            ComputerName: session.ComputerName,
            Generation: session.ConnectionGeneration,
            DomainName: projected.DomainName,
            LastBootTime: projected.LastBootTime?.ToUniversalTime(),
            Cpu: sys.Cpu,
            Memory: sys.Memory,
            Disks: disks,
            Os: boundedOs,
            BugCheck: sys.BugCheck,
            Truncated: sys.Truncated || disksTruncated || hotfixesTruncated));
    }

    [McpServerTool(
        Name = "get_network_info",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false)]
    [Description("Returns cached sanitized network adapter, route, listener, connection, firewall, and Wi-Fi details when network scope is granted by the client.")]
    public async Task<string> GetNetworkInfoAsync(
        [Description("Active sessionId from list_sessions.")] string sessionId,
        CancellationToken ct = default)
    {
        const string toolName = "get_network_info";
        var (ctx, read) = await ResolvePassiveSessionAsync(sessionId, toolName, ct).ConfigureAwait(false);

        var session = read.Session!;
        var projected = SessionDiagnosticsProjector.ProjectSafeDetails(session.LatestOverview?.Details);
        if (projected is null || !projected.Scopes.HasFlag(DiagnosticScopes.Network) || projected.Network is null)
        {
            await RecordCallSafeAsync(ctx, toolName, "denied").ConfigureAwait(false);
            throw new CentralMcpToolException("Network info is not authorized or unavailable for this session.");
        }

        var net = projected.Network;
        var adapters = (net.Adapters ?? []).Take(MaxAdaptersReturned).ToArray();
        var stats = (net.AdapterStatistics ?? []).Take(MaxAdaptersReturned).ToArray();
        var routes = (net.Routes ?? []).Take(MaxNetworkEntriesReturned).ToArray();
        var listeners = (net.Listeners ?? []).Take(MaxNetworkEntriesReturned).ToArray();
        var conns = (net.TcpConnections ?? []).Take(MaxNetworkEntriesReturned).ToArray();
        var fw = (net.FirewallProfiles ?? []).Take(MaxFirewallProfilesReturned).ToArray();
        var truncated = net.Truncated
            || (net.Adapters?.Length ?? 0) > MaxAdaptersReturned
            || (net.AdapterStatistics?.Length ?? 0) > MaxAdaptersReturned
            || (net.Routes?.Length ?? 0) > MaxNetworkEntriesReturned
            || (net.Listeners?.Length ?? 0) > MaxNetworkEntriesReturned
            || (net.TcpConnections?.Length ?? 0) > MaxNetworkEntriesReturned
            || (net.FirewallProfiles?.Length ?? 0) > MaxFirewallProfilesReturned;

        await RecordCallSafeAsync(ctx, toolName, "ok").ConfigureAwait(false);
        return SerializePayload(new McpNetworkInfoDto(
            SessionId: session.SessionId,
            ComputerName: session.ComputerName,
            Generation: session.ConnectionGeneration,
            Adapters: adapters,
            AdapterStatistics: stats,
            Routes: routes,
            Listeners: listeners,
            TcpConnections: conns,
            FirewallProfiles: fw,
            Wifi: net.Wifi,
            Truncated: truncated));
    }

    [McpServerTool(
        Name = "list_processes",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false)]
    [Description("Returns a bounded list of cached processes without command-line arguments when systemInfo is granted by the client.")]
    public async Task<string> ListProcessesAsync(
        [Description("Active sessionId from list_sessions.")] string sessionId,
        [Description("Maximum processes to return (1..100, default 50).")] int? limit = null,
        CancellationToken ct = default)
    {
        const string toolName = "list_processes";
        var (ctx, read) = await ResolvePassiveSessionAsync(sessionId, toolName, ct).ConfigureAwait(false);

        var session = read.Session!;
        var projected = SessionDiagnosticsProjector.ProjectSafeDetails(session.LatestOverview?.Details);
        if (projected is null || !projected.Scopes.HasFlag(DiagnosticScopes.SystemInfo) || projected.SystemInfo is null)
        {
            await RecordCallSafeAsync(ctx, toolName, "denied").ConfigureAwait(false);
            throw new CentralMcpToolException("Process list is not authorized or unavailable for this session.");
        }

        var take = Math.Clamp(limit ?? DefaultProcessesReturned, 1, MaxProcessesReturned);
        var source = projected.SystemInfo.Processes ?? [];
        var items = source
            .Take(take)
            .Select(p => new McpProcessItemDto(
                Pid: p.Pid,
                Name: p.Name,
                CpuPercent: p.CpuPercent,
                WorkingSetBytes: p.WorkingSetBytes,
                StartTime: p.StartTime?.ToUniversalTime()))
            .ToArray();

        await RecordCallSafeAsync(ctx, toolName, "ok").ConfigureAwait(false);
        return SerializePayload(new McpProcessListDto(
            SessionId: session.SessionId,
            ComputerName: session.ComputerName,
            Generation: session.ConnectionGeneration,
            Processes: items,
            TotalReturned: items.Length,
            Truncated: projected.SystemInfo.Truncated || source.Length > take));
    }

    [McpServerTool(
        Name = "list_services",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false)]
    [Description("Returns a bounded list of cached Windows services when systemInfo is granted by the client.")]
    public async Task<string> ListServicesAsync(
        [Description("Active sessionId from list_sessions.")] string sessionId,
        [Description("Maximum services to return (1..100, default 50).")] int? limit = null,
        CancellationToken ct = default)
    {
        const string toolName = "list_services";
        var (ctx, read) = await ResolvePassiveSessionAsync(sessionId, toolName, ct).ConfigureAwait(false);

        var session = read.Session!;
        var projected = SessionDiagnosticsProjector.ProjectSafeDetails(session.LatestOverview?.Details);
        if (projected is null || !projected.Scopes.HasFlag(DiagnosticScopes.SystemInfo) || projected.SystemInfo is null)
        {
            await RecordCallSafeAsync(ctx, toolName, "denied").ConfigureAwait(false);
            throw new CentralMcpToolException("Service list is not authorized or unavailable for this session.");
        }

        var take = Math.Clamp(limit ?? DefaultServicesReturned, 1, MaxServicesReturned);
        var source = projected.SystemInfo.Services ?? [];
        var items = source
            .Take(take)
            .Select(s => new McpServiceItemDto(
                Name: s.Name,
                DisplayName: s.DisplayName,
                Status: s.Status,
                StartType: s.StartType))
            .ToArray();

        await RecordCallSafeAsync(ctx, toolName, "ok").ConfigureAwait(false);
        return SerializePayload(new McpServiceListDto(
            SessionId: session.SessionId,
            ComputerName: session.ComputerName,
            Generation: session.ConnectionGeneration,
            Services: items,
            TotalReturned: items.Length,
            Truncated: projected.SystemInfo.Truncated || source.Length > take));
    }

    [McpServerTool(
        Name = "get_event_logs",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false)]
    [Description("Returns bounded sanitized non-Security event log entries when events scope is granted by the client. Security logs and raw XML are never returned.")]
    public async Task<string> GetEventLogsAsync(
        [Description("Active sessionId from list_sessions.")] string sessionId,
        [Description("Maximum events to return (1..50, default 25).")] int? limit = null,
        CancellationToken ct = default)
    {
        const string toolName = "get_event_logs";
        var (ctx, read) = await ResolvePassiveSessionAsync(sessionId, toolName, ct).ConfigureAwait(false);

        var session = read.Session!;
        var projected = SessionDiagnosticsProjector.ProjectSafeDetails(session.LatestOverview?.Details);
        if (projected is null || !projected.Scopes.HasFlag(DiagnosticScopes.Events))
        {
            await RecordCallSafeAsync(ctx, toolName, "denied").ConfigureAwait(false);
            throw new CentralMcpToolException("Event logs are not authorized or unavailable for this session.");
        }

        var take = Math.Clamp(limit ?? DefaultEventsReturned, 1, MaxEventsReturned);
        var safeSource = (projected.Events ?? [])
            .Where(e => !string.Equals(e.LogName, "Security", StringComparison.OrdinalIgnoreCase))
            .ToArray();

        var items = safeSource
            .Take(take)
            .Select(e => new McpEventItemDto(
                LogName: e.LogName,
                EventRecordId: e.EventRecordId,
                TimeCreatedUtc: e.TimeCreated.ToUniversalTime(),
                ProviderName: e.ProviderName,
                Level: e.Level,
                EventId: e.EventId,
                Message: TruncateMessage(e.Message, MaxEventMessageLength)))
            .ToArray();

        await RecordCallSafeAsync(ctx, toolName, "ok").ConfigureAwait(false);
        return SerializePayload(new McpEventListDto(
            SessionId: session.SessionId,
            ComputerName: session.ComputerName,
            Generation: session.ConnectionGeneration,
            Events: items,
            Truncated: projected.EventsTruncated || safeSource.Length > take));
    }

    [McpServerTool(
        Name = "refresh_diagnostics",
        ReadOnly = false,
        Destructive = false,
        Idempotent = false,
        OpenWorld = false)]
    [Description("Contacts the live client to request a fresh diagnostics snapshot for a claimed session you own. Requires token refresh scope, active claim ownership, matching generation, and client refresh grant.")]
    public async Task<string> RefreshDiagnosticsAsync(
        [Description("Active sessionId from list_sessions.")] string sessionId,
        [Description("Current session connection generation from list_sessions.")] long generation,
        CancellationToken ct = default)
    {
        const string toolName = "refresh_diagnostics";
        var ctx = await RequireContextAsync(McpTokenScopes.Refresh, toolName).ConfigureAwait(false);
        var currentLiveUser = ctx.User;

        var result = await _diagnosticsService.ExecuteRefreshAsync(
            sessionId,
            generation,
            resolveActorAsync: async innerCt =>
                await RevalidateActorUnderGateAsync(ctx.TokenId, currentLiveUser, McpTokenScopes.Refresh, innerCt).ConfigureAwait(false),
            ct,
            refreshIdentityOutsideGateAsync: async innerCt =>
            {
                var refreshedUser = await _authenticator.ResolveLiveIdentityOutsideGateAsync(ctx.TokenId, innerCt).ConfigureAwait(false);
                if (refreshedUser is null)
                {
                    return false;
                }

                currentLiveUser = refreshedUser;
                return true;
            },
            includeWork: false).ConfigureAwait(false);

        if (result.Error is not null)
        {
            await RecordCallSafeAsync(ctx, toolName, result.Error.OutcomeCode).ConfigureAwait(false);
            throw new CentralMcpToolException(result.Error.Message);
        }

        var session = result.Session!;
        var projected = SessionDiagnosticsProjector.ProjectSafeDetails(session.LatestOverview?.Details);
        var scopes = SessionDiagnosticsProjector.GetLowerCamelScopes(projected?.Scopes ?? DiagnosticScopes.None);
        var aliases = SessionDiagnosticsProjector.GetProbeAliases(projected);
        var overview = SessionDiagnosticsProjector.ProjectOverview(session.LatestOverview);

        await RecordCallSafeAsync(ctx, toolName, "ok").ConfigureAwait(false);
        return SerializePayload(new McpRefreshResultDto(
            SessionId: session.SessionId,
            ComputerName: session.ComputerName,
            Generation: session.ConnectionGeneration,
            Scopes: scopes,
            ProbeAliases: aliases,
            Overview: overview));
    }

    [McpServerTool(
        Name = "check_connectivity",
        ReadOnly = false,
        Destructive = false,
        Idempotent = false,
        OpenWorld = true)]
    [Description("Contacts the live client to run a client-configured alias connectivity check (dns, tcp, or icmp) for a claimed session you own. Arbitrary hosts or IPs are never permitted.")]
    public async Task<string> CheckConnectivityAsync(
        [Description("Active sessionId from list_sessions.")] string sessionId,
        [Description("Current session connection generation from list_sessions.")] long generation,
        [Description("One client-configured probe alias from list_sessions or get_device_overview.")] string alias,
        [Description("Probe method: lowercase dns, tcp, or icmp only.")] string method,
        CancellationToken ct = default)
    {
        const string toolName = "check_connectivity";
        var ctx = await RequireContextAsync(McpTokenScopes.Connectivity, toolName).ConfigureAwait(false);
        var currentLiveUser = ctx.User;

        var result = await _diagnosticsService.ExecuteConnectivityCheckAsync(
            sessionId,
            generation,
            alias,
            method,
            resolveActorAsync: async innerCt =>
                await RevalidateActorUnderGateAsync(ctx.TokenId, currentLiveUser, McpTokenScopes.Connectivity, innerCt).ConfigureAwait(false),
            ct,
            refreshIdentityOutsideGateAsync: async innerCt =>
            {
                var refreshedUser = await _authenticator.ResolveLiveIdentityOutsideGateAsync(ctx.TokenId, innerCt).ConfigureAwait(false);
                if (refreshedUser is null)
                {
                    return false;
                }

                currentLiveUser = refreshedUser;
                return true;
            }).ConfigureAwait(false);

        if (result.Error is not null || result.Result is null)
        {
            await RecordCallSafeAsync(ctx, toolName, result.Error?.OutcomeCode ?? "error").ConfigureAwait(false);
            throw new CentralMcpToolException(result.Error?.Message ?? "Connectivity check failed.");
        }

        await RecordCallSafeAsync(ctx, toolName, "ok").ConfigureAwait(false);
        return SerializePayload(result.Result);
    }

    [McpServerTool(
        Name = "list_diagnostic_history",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false)]
    [Description("Lists saved unexpired diagnostic history snapshots within your authorized scope. Requires MCP allowHistory and token history scope (independent of Web history grants). Supports optional exact deviceId/sessionId filters and pagination (offset >= 0, limit 1..100, default 25). Never returns operator notes or ticket text.")]
    public async Task<string> ListDiagnosticHistoryAsync(
        [Description("Optional exact deviceId (SPKI key) filter.")] string? deviceId = null,
        [Description("Optional exact sessionId filter.")] string? sessionId = null,
        [Description("Zero-based starting index (>=0, default 0).")] int? offset = null,
        [Description("Maximum items per page (1..100, default 25).")] int? limit = null,
        CancellationToken ct = default)
    {
        const string toolName = "list_diagnostic_history";
        var ctx = await RequireContextAsync(McpTokenScopes.History, toolName).ConfigureAwait(false);

        var pageOffset = offset ?? 0;
        var pageLimit = limit ?? DiagnosticHistoryService.DefaultPageLimit;
        if (pageOffset < 0)
        {
            await RecordCallSafeAsync(ctx, toolName, "invalid_request").ConfigureAwait(false);
            throw new CentralMcpToolException("offset must be a non-negative integer.");
        }

        if (pageLimit < 1 || pageLimit > DiagnosticHistoryService.MaxPageLimit)
        {
            await RecordCallSafeAsync(ctx, toolName, "invalid_request").ConfigureAwait(false);
            throw new CentralMcpToolException($"limit must be between 1 and {DiagnosticHistoryService.MaxPageLimit}.");
        }

        var result = await _historyService.ListMcpHistoryUnderGateAsync(
            async innerCt => await RevalidateActorUnderGateAsync(ctx.TokenId, ctx.User, McpTokenScopes.History, innerCt).ConfigureAwait(false),
            deviceId,
            sessionId,
            pageOffset,
            pageLimit,
            ct).ConfigureAwait(false);

        if (result.Error is not null || result.Response is null)
        {
            await RecordCallSafeAsync(ctx, toolName, result.Error?.OutcomeCode ?? "denied").ConfigureAwait(false);
            throw new CentralMcpToolException(result.Error?.Message ?? "History access is not authorized.");
        }

        await RecordCallSafeAsync(ctx, toolName, "ok").ConfigureAwait(false);
        return SerializePayload(result.Response);
    }

    [McpServerTool(
        Name = "get_diagnostic_snapshot",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false)]
    [Description("Returns an immutable saved diagnostic snapshot (sanitized overview and unexpired details only) by snapshot id. Requires MCP allowHistory and token history scope. Never returns operator work, ticket, notes, command lines, or Security logs.")]
    public async Task<string> GetDiagnosticSnapshotAsync(
        [Description("Snapshot id from list_diagnostic_history.")] string id,
        CancellationToken ct = default)
    {
        const string toolName = "get_diagnostic_snapshot";
        var ctx = await RequireContextAsync(McpTokenScopes.History, toolName).ConfigureAwait(false);

        var result = await _historyService.GetMcpSnapshotUnderGateAsync(
            id,
            async innerCt => await RevalidateActorUnderGateAsync(ctx.TokenId, ctx.User, McpTokenScopes.History, innerCt).ConfigureAwait(false),
            ct).ConfigureAwait(false);

        if (result.Error is not null || result.Response is null)
        {
            await RecordCallSafeAsync(ctx, toolName, result.Error?.OutcomeCode ?? "denied").ConfigureAwait(false);
            throw new CentralMcpToolException(result.Error?.Message ?? "Snapshot is not available.");
        }

        await RecordCallSafeAsync(ctx, toolName, "ok").ConfigureAwait(false);
        return SerializePayload(result.Response);
    }

    private async Task<McpRequestContext> RequireContextAsync(string requiredScope, string toolName)
    {
        var httpContext = _httpContextAccessor.HttpContext;
        if (httpContext is null
            || !httpContext.Items.TryGetValue(CentralMcpGateMiddleware.McpContextItemKey, out var raw)
            || raw is not McpRequestContext ctx)
        {
            throw new CentralMcpToolException("Authentication required.");
        }

        if (!ctx.EffectiveScopes.Contains(McpTokenScopes.Read)
            || !ctx.EffectiveScopes.Contains(requiredScope))
        {
            await RecordCallSafeAsync(ctx, toolName, "denied").ConfigureAwait(false);
            throw new CentralMcpToolException("This token does not grant the required scope for this tool.");
        }

        if ((string.Equals(requiredScope, McpTokenScopes.Refresh, StringComparison.Ordinal)
                || string.Equals(requiredScope, McpTokenScopes.Connectivity, StringComparison.Ordinal))
            && string.Equals(ctx.User.Role, CentralRoles.Viewer, StringComparison.Ordinal))
        {
            await RecordCallSafeAsync(ctx, toolName, "denied").ConfigureAwait(false);
            throw new CentralMcpToolException("Viewers are not permitted to run active diagnostic tools.");
        }

        return ctx;
    }

    private async Task<(int Offset, int Limit)> ValidatePageArgsAsync(
        McpRequestContext ctx,
        string toolName,
        int? offset,
        int? limit,
        int maxLimit)
    {
        var resolvedOffset = offset ?? 0;
        var resolvedLimit = limit ?? maxLimit;
        if (resolvedOffset < 0)
        {
            await RecordCallSafeAsync(ctx, toolName, "invalid_request").ConfigureAwait(false);
            throw new CentralMcpToolException("offset must be a non-negative integer.");
        }

        if (resolvedLimit < 1 || resolvedLimit > maxLimit)
        {
            await RecordCallSafeAsync(ctx, toolName, "invalid_request").ConfigureAwait(false);
            throw new CentralMcpToolException($"limit must be between 1 and {maxLimit}.");
        }

        return (resolvedOffset, resolvedLimit);
    }

    private async Task<DiagnosticsActorContext?> RevalidateActorUnderGateAsync(
        string tokenId,
        AuthenticatedUser liveUser,
        string requiredScope,
        CancellationToken ct)
    {
        var liveCtx = await _authenticator.RevalidatePolicyAndScopeUnderGateAsync(tokenId, liveUser, ct).ConfigureAwait(false);
        if (liveCtx is null)
        {
            return null;
        }

        var isActiveScope = string.Equals(requiredScope, McpTokenScopes.Refresh, StringComparison.Ordinal)
            || string.Equals(requiredScope, McpTokenScopes.Connectivity, StringComparison.Ordinal);
        var hasScope = liveCtx.EffectiveScopes.Contains(McpTokenScopes.Read)
            && liveCtx.EffectiveScopes.Contains(requiredScope)
            && (!isActiveScope || !string.Equals(liveCtx.User.Role, CentralRoles.Viewer, StringComparison.Ordinal));
        return new DiagnosticsActorContext(liveCtx.User, liveCtx.Scope, hasScope);
    }

    private async Task<(McpRequestContext Context, ScopedSessionReadResult Read)> ResolvePassiveSessionAsync(
        string sessionId,
        string toolName,
        CancellationToken ct)
    {
        var ctx = await RequireContextAsync(McpTokenScopes.Read, toolName).ConfigureAwait(false);
        var read = await _diagnosticsService.GetLiveScopedSessionAsync(
            sessionId,
            async innerCt => await RevalidateActorUnderGateAsync(ctx.TokenId, ctx.User, McpTokenScopes.Read, innerCt).ConfigureAwait(false),
            ct,
            includeWork: false).ConfigureAwait(false);

        if (read.Error is not null)
        {
            await RecordCallSafeAsync(ctx, toolName, read.Error.OutcomeCode).ConfigureAwait(false);
            throw new CentralMcpToolException(read.Error.Message);
        }

        return (ctx, read);
    }

    private async Task RecordCallSafeAsync(McpRequestContext ctx, string toolName, string outcome)
    {
        try
        {
            await _mcpStore.RecordCallAsync(
                _timeProvider.GetUtcNow(),
                ctx.User.Username,
                ctx.TokenId,
                toolName,
                outcome,
                CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // Never leak storage internals over JSON-RPC.
        }

        await _auditLogger.RecordAsync(
            AuditSources.Mcp,
            ctx.User.Username,
            AuditActions.ForMcpTool(toolName),
            ctx.TokenId,
            outcome).ConfigureAwait(false);
    }

    private static string? TruncateMessage(string? message, int maxLen)
    {
        if (string.IsNullOrEmpty(message))
        {
            return message;
        }

        return message.Length <= maxLen ? message : message[..maxLen];
    }

    private static string SerializePayload<T>(T value) =>
        JsonSerializer.Serialize(value, SerializerOptions);

    private static JsonSerializerOptions CreateSerializerOptions()
    {
        var opts = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            DefaultIgnoreCondition = JsonIgnoreCondition.Never,
            WriteIndented = false,
            TypeInfoResolver = new DefaultJsonTypeInfoResolver(),
        };
        opts.Converters.Add(new McpUtcIsoDateTimeOffsetConverter());
        opts.MakeReadOnly();
        return opts;
    }

    private sealed class McpUtcIsoDateTimeOffsetConverter : JsonConverter<DateTimeOffset>
    {
        public override DateTimeOffset Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
            => DateTimeOffset.Parse(reader.GetString()!, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);

        public override void Write(Utf8JsonWriter writer, DateTimeOffset value, JsonSerializerOptions options)
            => writer.WriteStringValue(value.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
    }

    // Minimal sanitized bounded MCP tool DTOs (NO notes/work, NO process command lines, NO Security logs, NO raw payloads)
    private sealed record McpDeviceItemDto(
        string DeviceId,
        string ComputerName,
        string ClientVersion,
        DateTimeOffset LastSeenAtUtc,
        bool Online,
        string? GroupId,
        string? SessionId);

    private sealed record McpDeviceListDto(
        IReadOnlyList<McpDeviceItemDto> Devices,
        int Offset,
        int Limit,
        int TotalCount,
        bool Truncated,
        int? NextOffset);

    private sealed record McpSessionItemDto(
        string SessionId,
        string ComputerName,
        string ClientVersion,
        DateTimeOffset ConnectedAtUtc,
        string? GroupId,
        string? Owner,
        bool IsOwner,
        long Generation,
        IReadOnlyList<string> Scopes,
        IReadOnlyList<string> ProbeAliases);

    private sealed record McpSessionListDto(
        IReadOnlyList<McpSessionItemDto> Sessions,
        int Offset,
        int Limit,
        int TotalCount,
        bool Truncated,
        int? NextOffset);

    private sealed record McpDeviceOverviewDto(
        string SessionId,
        string ComputerName,
        string ClientVersion,
        DateTimeOffset ConnectedAtUtc,
        string? GroupId,
        string? Owner,
        bool IsOwner,
        long Generation,
        IReadOnlyList<string> Scopes,
        IReadOnlyList<string> ProbeAliases,
        DiagnosticsOverviewDto? Overview);

    private sealed record McpSystemInfoDto(
        string SessionId,
        string ComputerName,
        long Generation,
        string? DomainName,
        DateTimeOffset? LastBootTime,
        CpuDetails? Cpu,
        MemoryDetails? Memory,
        IReadOnlyList<DiskDetail> Disks,
        OsDetails? Os,
        BugCheckDetails? BugCheck,
        bool Truncated);

    private sealed record McpNetworkInfoDto(
        string SessionId,
        string ComputerName,
        long Generation,
        IReadOnlyList<NetworkAdapterDetail> Adapters,
        IReadOnlyList<NetworkAdapterStatisticsDetail> AdapterStatistics,
        IReadOnlyList<NetworkRouteDetail> Routes,
        IReadOnlyList<TcpListenerDetail> Listeners,
        IReadOnlyList<TcpConnectionDetail> TcpConnections,
        IReadOnlyList<FirewallProfileDetail> FirewallProfiles,
        WifiDetails? Wifi,
        bool Truncated);

    private sealed record McpProcessItemDto(
        int? Pid,
        string? Name,
        double? CpuPercent,
        long? WorkingSetBytes,
        DateTimeOffset? StartTime);

    private sealed record McpProcessListDto(
        string SessionId,
        string ComputerName,
        long Generation,
        IReadOnlyList<McpProcessItemDto> Processes,
        int TotalReturned,
        bool Truncated);

    private sealed record McpServiceItemDto(
        string? Name,
        string? DisplayName,
        string? Status,
        string? StartType);

    private sealed record McpServiceListDto(
        string SessionId,
        string ComputerName,
        long Generation,
        IReadOnlyList<McpServiceItemDto> Services,
        int TotalReturned,
        bool Truncated);

    private sealed record McpEventItemDto(
        string LogName,
        long EventRecordId,
        DateTimeOffset TimeCreatedUtc,
        string ProviderName,
        string Level,
        int EventId,
        string? Message);

    private sealed record McpEventListDto(
        string SessionId,
        string ComputerName,
        long Generation,
        IReadOnlyList<McpEventItemDto> Events,
        bool Truncated);

    private sealed record McpRefreshResultDto(
        string SessionId,
        string ComputerName,
        long Generation,
        IReadOnlyList<string> Scopes,
        IReadOnlyList<string> ProbeAliases,
        DiagnosticsOverviewDto? Overview);
}
