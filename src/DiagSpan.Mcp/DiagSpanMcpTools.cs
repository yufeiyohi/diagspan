using System.ComponentModel;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Transport;
using Microsoft.AspNetCore.Http;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace DiagSpan.Mcp;

internal enum DiagSpanToolErrorKind
{
    DeviceNotAvailable = 1,
    ReadSnapshotsUnavailable = 2,
    InvalidToolRequest = 3,
    SnapshotExpired = 4,
    FieldUnavailable = 5,
    ProbeNotAuthorized = 6,
    RateLimited = 7,
    LogAccessDenied = 8,
}

internal static class McpToolErrorCodes
{
    public const string DeviceNotFound = "DEVICE_NOT_FOUND";
    public const string SnapshotExpired = "SNAPSHOT_EXPIRED";
    public const string FieldUnavailable = "FIELD_UNAVAILABLE";
    public const string ProbeNotAuthorized = "PROBE_NOT_AUTHORIZED";
    public const string RateLimited = "RATE_LIMITED";
    public const string LogAccessDenied = "LOG_ACCESS_DENIED";
    public const string InvalidRequest = "INVALID_REQUEST";
}

internal static class McpToolErrorMessages
{
    public const string DeviceNotAvailable =
        "Device not found or no longer available. Call list_devices to retrieve current opaque device IDs.";

    public const string ReadSnapshotsUnavailable =
        "Active device snapshots are temporarily unavailable. Retry shortly.";

    public const string InvalidToolRequest =
        "Tool request could not be completed. Verify the tool name and arguments, then call list_devices to refresh available device IDs.";

    public const string SnapshotExpired =
        "Cached device snapshot has expired. Call refresh_snapshot to request a fresh snapshot.";

    public const string FieldUnavailable =
        "Requested diagnostic data is not authorized or unavailable for this device.";

    public const string ProbeNotAuthorized =
        "Connectivity test is not authorized for the requested device, targets, or methods.";

    public const string RateLimited =
        "Request rate limit exceeded for this device operation. Retry shortly.";

    public const string LogAccessDenied =
        "Access to request audit logs or details is not authorized.";

    public static string FromKind(DiagSpanToolErrorKind kind) => kind switch
    {
        DiagSpanToolErrorKind.DeviceNotAvailable => DeviceNotAvailable,
        DiagSpanToolErrorKind.ReadSnapshotsUnavailable => ReadSnapshotsUnavailable,
        DiagSpanToolErrorKind.InvalidToolRequest => InvalidToolRequest,
        DiagSpanToolErrorKind.SnapshotExpired => SnapshotExpired,
        DiagSpanToolErrorKind.FieldUnavailable => FieldUnavailable,
        DiagSpanToolErrorKind.ProbeNotAuthorized => ProbeNotAuthorized,
        DiagSpanToolErrorKind.RateLimited => RateLimited,
        DiagSpanToolErrorKind.LogAccessDenied => LogAccessDenied,
        _ => InvalidToolRequest,
    };

    public static string CodeFromKind(DiagSpanToolErrorKind kind) => kind switch
    {
        DiagSpanToolErrorKind.DeviceNotAvailable => McpToolErrorCodes.DeviceNotFound,
        DiagSpanToolErrorKind.ReadSnapshotsUnavailable => McpToolErrorCodes.FieldUnavailable,
        DiagSpanToolErrorKind.InvalidToolRequest => McpToolErrorCodes.InvalidRequest,
        DiagSpanToolErrorKind.SnapshotExpired => McpToolErrorCodes.SnapshotExpired,
        DiagSpanToolErrorKind.FieldUnavailable => McpToolErrorCodes.FieldUnavailable,
        DiagSpanToolErrorKind.ProbeNotAuthorized => McpToolErrorCodes.ProbeNotAuthorized,
        DiagSpanToolErrorKind.RateLimited => McpToolErrorCodes.RateLimited,
        DiagSpanToolErrorKind.LogAccessDenied => McpToolErrorCodes.LogAccessDenied,
        _ => McpToolErrorCodes.InvalidRequest,
    };
}

internal static class DiagSpanToolErrorContext
{
    private static readonly AsyncLocal<Holder?> Current = new();

    public static void BeginScope() => Current.Value = new Holder();

    public static void Set(DiagSpanToolErrorKind kind)
    {
        var holder = Current.Value;
        if (holder is not null)
        {
            holder.Kind = kind;
        }
    }

    public static bool TryTake(out DiagSpanToolErrorKind kind)
    {
        var holder = Current.Value;
        if (holder?.Kind is DiagSpanToolErrorKind recorded)
        {
            holder.Kind = null;
            kind = recorded;
            return true;
        }

        kind = default;
        return false;
    }

    public static void EndScope() => Current.Value = null;

    private sealed class Holder
    {
        public DiagSpanToolErrorKind? Kind;
    }
}

[McpServerToolType]
internal sealed partial class DiagSpanMcpTools
{
    private const int MaxProbeTargets = 5;
    private const int MaxProbeMethods = 3;
    private const int MaxProbeCombinations = 10;
    private const int MaxConcurrentGlobalProbes = 4;
    private const int MaxProbesPerDevicePerWindow = 5;
    private const int MaxTrackedIssuedRequests = 2048;
    private static readonly TimeSpan ProbeRateLimitWindow = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan DefaultProbeTimeout = TimeSpan.FromSeconds(10);

    private readonly OpaqueDeviceSessionRegistry _registry;
    private readonly McpHostOptions _options;
    private readonly IMcpRequestJournal? _journal;
    private readonly TimeProvider _timeProvider;
    private readonly IHttpContextAccessor? _httpContextAccessor;
    private readonly string _auditSessionId;
    private readonly DateTimeOffset _runStartedAtUtc;
    private readonly McpCursorCodec _cursorCodec;
    private readonly McpRefreshCoordinator _refreshCoordinator;
    private readonly CancellationToken _hostShutdownToken;
    private readonly string _authIdentity;

    private readonly object _issuedSync = new();
    private readonly Dictionary<string, TrackedIssuedRequest> _issuedRequests = new(StringComparer.Ordinal);
    private readonly Queue<string> _issuedRequestOrder = new();

    private readonly object _probeSync = new();
    private readonly HashSet<string> _probeInFlightByDevice = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Queue<DateTimeOffset>> _probeRateByDevice = new(StringComparer.Ordinal);
    private int _activeGlobalProbes;

    public DiagSpanMcpTools(OpaqueDeviceSessionRegistry registry, TimeProvider? timeProvider = null)
        : this(
            registry,
            new McpHostOptions(),
            timeProvider ?? TimeProvider.System,
            httpContextAccessor: null,
            auditSessionId: $"aud_{RequestJournal.NewId()}",
            runStartedAtUtc: (timeProvider ?? TimeProvider.System).GetUtcNow(),
            cursorCodec: new McpCursorCodec(),
            refreshCoordinator: null,
            hostShutdownToken: CancellationToken.None)
    {
    }

    public DiagSpanMcpTools(
        OpaqueDeviceSessionRegistry registry,
        McpHostOptions options,
        TimeProvider timeProvider,
        IHttpContextAccessor? httpContextAccessor,
        string auditSessionId,
        DateTimeOffset runStartedAtUtc,
        McpCursorCodec cursorCodec,
        McpRefreshCoordinator? refreshCoordinator,
        CancellationToken hostShutdownToken)
    {
        _registry = registry ?? throw new ArgumentNullException(nameof(registry));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _journal = _options.AuditJournalOverride
            ?? (_options.Journal is not null ? new RequestJournalAdapter(_options.Journal) : null);
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        _httpContextAccessor = httpContextAccessor;
        _auditSessionId = auditSessionId ?? throw new ArgumentNullException(nameof(auditSessionId));
        _runStartedAtUtc = runStartedAtUtc;
        _cursorCodec = cursorCodec ?? throw new ArgumentNullException(nameof(cursorCodec));
        _hostShutdownToken = hostShutdownToken;
        _authIdentity = _options.PersistentTokenProvider is not null ? "bearer_persistent" : "bearer_ephemeral";
        _refreshCoordinator = refreshCoordinator ?? new McpRefreshCoordinator(
            _registry,
            _options.Refresh,
            _journal,
            _timeProvider,
            _auditSessionId,
            _authIdentity,
            TrackIssuedRequest);
    }

    public void TrackIssuedRequest(string requestId, string? deviceId)
        => TrackIssuedRequest(requestId, deviceId, method: "refresh_snapshot", expectsTlsRoundTrip: true);

    private void TrackIssuedRequest(string requestId, string? deviceId, string method, bool expectsTlsRoundTrip)
    {
        if (string.IsNullOrWhiteSpace(requestId))
        {
            return;
        }

        lock (_issuedSync)
        {
            if (_issuedRequests.ContainsKey(requestId))
            {
                return;
            }

            while (_issuedRequests.Count >= MaxTrackedIssuedRequests && _issuedRequestOrder.Count > 0)
            {
                var oldest = _issuedRequestOrder.Dequeue();
                _issuedRequests.Remove(oldest);
            }

            _issuedRequests[requestId] = new TrackedIssuedRequest(deviceId, method, expectsTlsRoundTrip);
            _issuedRequestOrder.Enqueue(requestId);
        }
    }

    [McpServerTool(
        Name = "list_devices",
        Title = "List Connected Devices",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false,
        UseStructuredContent = true)]
    [Description("List currently connected, unexpired DiagSpan devices with a cached read-only overview snapshot using opaque session-scoped device IDs. Does not trigger a remote refresh.")]
    public McpDeviceListResult ListDevices()
    {
        var startTs = _timeProvider.GetTimestamp();
        var requestId = RequestJournal.NewId();
        var peerIpv4 = GetPeerIpv4();
        var fields = _options.AllowedScopes.HasFlag(DiagnosticScopes.Identity)
            ? new[] { "deviceId", "clientVersion", "windowsMajorVersion", "osArchitecture", "collectedAtUtc", "lastSeenUtc", "hostname" }
            : new[] { "deviceId", "clientVersion", "windowsMajorVersion", "osArchitecture", "collectedAtUtc", "lastSeenUtc" };

        try
        {
            var eligible = _registry.ListEligibleDevices();
            var summaries = new List<McpDeviceSummary>(eligible.Count);

            foreach (var (deviceId, snapshot) in eligible)
            {
                summaries.Add(OverviewSanitizer.ToDeviceSummary(deviceId, snapshot, _options.AllowedScopes));
            }

            var result = new McpDeviceListResult(summaries);
            TrackIssuedRequest(requestId, null, "list_devices", expectsTlsRoundTrip: false);
            RecordInboundTrace(
                requestId,
                deviceId: null,
                peerIpv4,
                method: "list_devices",
                fields,
                parameters: null,
                cacheHit: true,
                returnedFieldCount: summaries.Count,
                inspectedCount: eligible.Count,
                truncated: false,
                bytes: EstimateBytes(result),
                startTs,
                result: "Success",
                errorCode: null);
            return result;
        }
        catch
        {
            TrackIssuedRequest(requestId, null, "list_devices", expectsTlsRoundTrip: false);
            RecordInboundTrace(
                requestId,
                deviceId: null,
                peerIpv4,
                method: "list_devices",
                fields,
                parameters: null,
                cacheHit: true,
                returnedFieldCount: 0,
                inspectedCount: null,
                truncated: false,
                bytes: null,
                startTs,
                result: "Failed",
                errorCode: McpToolErrorCodes.FieldUnavailable);
            throw FailTool(DiagSpanToolErrorKind.ReadSnapshotsUnavailable);
        }
    }

    [McpServerTool(
        Name = "get_overview",
        Title = "Get Device Overview",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false,
        UseStructuredContent = true)]
    [Description(
        "Get the strictly whitelisted, read-only cached overview snapshot for a currently connected opaque deviceId without triggering a remote client refresh. " +
        "Returns sanitized basic fields (clientVersion, windowsMajorVersion, windowsBuild, osArchitecture, uptimeSeconds, collectedAtUtc, snapshotAgeSeconds, and identity fields when authorized) and, when provided by the client, a sanitized diagnostics summary (collectedAtUtc, cpuUsage, physicalMemory, systemDrive, processes count and top-5 working-set sizes without process names, services state counts, networkInterfaces counts, and systemEvents/applicationEvents severity counts plus top-10 numeric event IDs without provider/source names or message text). " +
        "Always check collectedAtUtc for snapshot freshness and each field's availability status (unavailable fields have null value and must not be treated as zero). " +
        "Because overview event IDs omit provider/source names and message text, never determine root cause from an event ID alone; use get_events when authorized.")]
    public McpDeviceOverviewResult GetOverview(
        [Description("Opaque deviceId returned by list_devices for the current MCP host session.")] string deviceId)
    {
        var startTs = _timeProvider.GetTimestamp();
        var requestId = RequestJournal.NewId();
        var peerIpv4 = GetPeerIpv4();
        var fields = new[]
        {
            "clientVersion", "windowsMajorVersion", "windowsBuild", "osArchitecture",
            "uptimeSeconds", "collectedAtUtc", "snapshotAgeSeconds", "hostname", "domainName", "lastBootTime", "diagnostics",
        };

        var snapshot = ResolveActiveDeviceOrThrow(
            deviceId,
            requestId,
            peerIpv4,
            method: "get_overview",
            fields,
            parameters: null,
            cacheHit: true,
            startTs);

        var now = _timeProvider.GetUtcNow();
        EnsureSnapshotFreshOrThrow(
            deviceId,
            snapshot,
            now,
            requestId,
            peerIpv4,
            method: "get_overview",
            fields,
            parameters: null,
            cacheHit: true,
            startTs);

        try
        {
            var result = OverviewSanitizer.ToDeviceOverview(deviceId, snapshot, _options.AllowedScopes, now);
            if (result.ProbeAliases is not null) fields = [.. fields, "probeAliases"];
            TrackIssuedRequest(requestId, deviceId, "get_overview", expectsTlsRoundTrip: false);
            RecordInboundTrace(
                requestId,
                deviceId,
                peerIpv4,
                method: "get_overview",
                fields,
                parameters: null,
                cacheHit: true,
                returnedFieldCount: fields.Length,
                inspectedCount: 1,
                truncated: false,
                bytes: EstimateBytes(result),
                startTs,
                result: "Success",
                errorCode: null);
            return result;
        }
        catch
        {
            TrackIssuedRequest(requestId, deviceId, "get_overview", expectsTlsRoundTrip: false);
            RecordInboundTrace(
                requestId,
                deviceId,
                peerIpv4,
                method: "get_overview",
                fields,
                parameters: null,
                cacheHit: true,
                returnedFieldCount: 0,
                inspectedCount: null,
                truncated: false,
                bytes: null,
                startTs,
                result: "Failed",
                errorCode: McpToolErrorCodes.FieldUnavailable);
            throw FailTool(DiagSpanToolErrorKind.ReadSnapshotsUnavailable);
        }
    }

    [McpServerTool(
        Name = "get_network_diagnostics",
        Title = "Get Network Diagnostics",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false,
        UseStructuredContent = true)]
    [Description("Get read-only cached network diagnostics (adapters, firewall profiles, wifi, and optional statistics/routes/connections) for an authorized device. Does not send probes or trigger a remote refresh.")]
    public McpNetworkDiagnosticsResult GetNetworkDiagnostics(
        [Description("Opaque deviceId returned by list_devices for the current MCP host session.")] string deviceId,
        [Description("Include TCP connections and listeners (default false).")] bool includeConnections = false,
        [Description("Include routing table entries (default false).")] bool includeRoutes = false,
        [Description("Include network adapter statistics (default false).")] bool includeStatistics = false)
    {
        var startTs = _timeProvider.GetTimestamp();
        var requestId = RequestJournal.NewId();
        var peerIpv4 = GetPeerIpv4();

        var fieldList = new List<string> { "adapters", "firewallProfiles", "wifi" };
        if (includeStatistics) fieldList.Add("adapterStatistics");
        if (includeRoutes) fieldList.Add("routes");
        if (includeConnections)
        {
            fieldList.Add("tcpConnections");
            fieldList.Add("listeners");
        }

        var fields = fieldList.ToArray();
        var parameters = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["includeConnections"] = includeConnections ? "true" : "false",
            ["includeRoutes"] = includeRoutes ? "true" : "false",
            ["includeStatistics"] = includeStatistics ? "true" : "false",
        };

        var snapshot = ResolveActiveDeviceOrThrow(
            deviceId,
            requestId,
            peerIpv4,
            method: "get_network_diagnostics",
            fields,
            parameters,
            cacheHit: true,
            startTs);

        var now = _timeProvider.GetUtcNow();
        EnsureSnapshotFreshOrThrow(
            deviceId,
            snapshot,
            now,
            requestId,
            peerIpv4,
            method: "get_network_diagnostics",
            fields,
            parameters,
            cacheHit: true,
            startTs);

        var effectiveScopes = GetEffectiveScopes(snapshot);
        if (!effectiveScopes.HasFlag(DiagnosticScopes.Network))
        {
            RecordErrorAndThrow(
                requestId,
                deviceId,
                peerIpv4,
                method: "get_network_diagnostics",
                fields,
                parameters,
                cacheHit: true,
                startTs,
                result: "Denied",
                DiagSpanToolErrorKind.FieldUnavailable);
        }

        var projected = McpDetailPolicyBridge.Project(snapshot.LatestOverview?.Details, effectiveScopes);
        var dto = DetailsSanitizer.SanitizeNetworkDiagnostics(
            deviceId,
            snapshot.LatestOverview?.CollectedAtUtc,
            projected?.Network,
            includeConnections,
            includeRoutes,
            includeStatistics);

        var returnedCount = CountAvailableNetworkFields(dto);
        TrackIssuedRequest(requestId, deviceId, "get_network_diagnostics", expectsTlsRoundTrip: false);
        RecordInboundTrace(
            requestId,
            deviceId,
            peerIpv4,
            method: "get_network_diagnostics",
            fields,
            parameters,
            cacheHit: true,
            returnedFieldCount: returnedCount,
            inspectedCount: fields.Length,
            truncated: dto.Truncated,
            bytes: EstimateBytes(dto),
            startTs,
            result: "Success",
            errorCode: null);
        return dto;
    }

    [McpServerTool(
        Name = "get_system_diagnostics",
        Title = "Get System Diagnostics",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false,
        UseStructuredContent = true)]
    [Description("Get read-only cached system diagnostics (processes with optional masked launch arguments, services, CPU, memory, disks, OS, and bugcheck details) for an authorized device. Does not trigger a remote refresh.")]
    public McpSystemDiagnosticsResult GetSystemDiagnostics(
        [Description("Opaque deviceId returned by list_devices for the current MCP host session.")] string deviceId,
        [Description("Maximum number of processes to return (default 25, range 1-200).")] int maxProcesses = 25,
        [Description("Request masked launch arguments. Requires separate permission on both sides. Raw arguments are never exposed.")] bool includeCommandLine = false,
        [Description("Include recent hotfixes in OS details (default false).")] bool includeHotfixes = false)
    {
        var startTs = _timeProvider.GetTimestamp();
        var requestId = RequestJournal.NewId();
        var peerIpv4 = GetPeerIpv4();

        var fields = includeHotfixes
            ? new[] { "processes", "services", "cpu", "memory", "disks", "os", "recentHotfixes", "bugcheck" }
            : new[] { "processes", "services", "cpu", "memory", "disks", "os", "bugcheck" };

        var parameters = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["maxProcesses"] = Math.Clamp(maxProcesses, 0, 1000).ToString(CultureInfo.InvariantCulture),
            ["includeCommandLine"] = includeCommandLine ? "true" : "false",
            ["includeHotfixes"] = includeHotfixes ? "true" : "false",
        };

        var snapshot = ResolveActiveDeviceOrThrow(
            deviceId,
            requestId,
            peerIpv4,
            method: "get_system_diagnostics",
            fields,
            parameters,
            cacheHit: true,
            startTs);

        var now = _timeProvider.GetUtcNow();
        EnsureSnapshotFreshOrThrow(
            deviceId,
            snapshot,
            now,
            requestId,
            peerIpv4,
            method: "get_system_diagnostics",
            fields,
            parameters,
            cacheHit: true,
            startTs);

        var effectiveScopes = GetEffectiveScopes(snapshot);
        if (!effectiveScopes.HasFlag(DiagnosticScopes.SystemInfo))
        {
            RecordErrorAndThrow(
                requestId,
                deviceId,
                peerIpv4,
                method: "get_system_diagnostics",
                fields,
                parameters,
                cacheHit: true,
                startTs,
                result: "Denied",
                DiagSpanToolErrorKind.FieldUnavailable);
        }

        if (maxProcesses is < 1 or > 200)
        {
            RecordErrorAndThrow(
                requestId,
                deviceId,
                peerIpv4,
                method: "get_system_diagnostics",
                fields,
                parameters,
                cacheHit: true,
                startTs,
                result: "Denied",
                DiagSpanToolErrorKind.InvalidToolRequest);
        }

        if (includeCommandLine && !effectiveScopes.HasFlag(DiagnosticScopes.ProcessArguments))
        {
            RecordErrorAndThrow(
                requestId,
                deviceId,
                peerIpv4,
                method: "get_system_diagnostics",
                fields,
                parameters,
                cacheHit: true,
                startTs,
                result: "Denied",
                DiagSpanToolErrorKind.FieldUnavailable);
        }

        if (includeCommandLine) fields = [.. fields, "processArguments"];
        var projected = McpDetailPolicyBridge.Project(snapshot.LatestOverview?.Details, effectiveScopes);
        var dto = DetailsSanitizer.SanitizeSystemDiagnostics(
            deviceId,
            snapshot.LatestOverview?.CollectedAtUtc,
            projected?.SystemInfo,
            maxProcesses,
            includeHotfixes, includeCommandLine);

        var returnedCount = CountAvailableSystemFields(dto);
        TrackIssuedRequest(requestId, deviceId, "get_system_diagnostics", expectsTlsRoundTrip: false);
        RecordInboundTrace(
            requestId,
            deviceId,
            peerIpv4,
            method: "get_system_diagnostics",
            fields,
            parameters,
            cacheHit: true,
            returnedFieldCount: returnedCount,
            inspectedCount: fields.Length,
            truncated: dto.Truncated,
            bytes: EstimateBytes(dto),
            startTs,
            result: "Success",
            errorCode: null);
        return dto;
    }

    [McpServerTool(
        Name = "get_events",
        Title = "Get Device Events",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false,
        UseStructuredContent = true)]
    [Description("Filter and paginate cached redacted System/Application event log entries for an authorized device using a snapshot-pinned cursor. Security summaries require logName=Security and separate permission. Does not trigger a remote refresh.")]
    public McpEventsResult GetEvents(
        [Description("Opaque deviceId returned by list_devices for the current MCP host session.")] string deviceId,
        [Description("Optional event log name: System, Application or explicitly authorized Security.")] string? logName = null,
        [Description("Optional severity levels: Critical, Error, Warning, Information, Verbose.")] string[]? levels = null,
        [Description("Optional inclusive start timestamp in ISO8601 UTC.")] string? startTimeUtc = null,
        [Description("Optional inclusive end timestamp in ISO8601 UTC.")] string? endTimeUtc = null,
        [Description("Optional provider names to include (max 20).")] string[]? providerNames = null,
        [Description("Optional numeric event IDs to include (max 50).")] int[]? eventIds = null,
        [Description("Maximum results per page (default 50, range 1-200).")] int maxResults = 50,
        [Description("Optional opaque pagination cursor pinned to the current snapshot and filters.")] string? cursor = null)
    {
        var startTs = _timeProvider.GetTimestamp();
        var requestId = RequestJournal.NewId();
        var peerIpv4 = GetPeerIpv4();
        var fields = new[] { "events", "inspectedEventCount", "truncated", "nextCursor", "collectedAtUtc" };

        var snapshot = ResolveActiveDeviceOrThrow(
            deviceId,
            requestId,
            peerIpv4,
            method: "get_events",
            fields,
            parameters: null,
            cacheHit: true,
            startTs);

        var now = _timeProvider.GetUtcNow();
        EnsureSnapshotFreshOrThrow(
            deviceId,
            snapshot,
            now,
            requestId,
            peerIpv4,
            method: "get_events",
            fields,
            parameters: null,
            cacheHit: true,
            startTs);

        var effectiveScopes = GetEffectiveScopes(snapshot);
        if (!effectiveScopes.HasFlag(DiagnosticScopes.Events))
        {
            RecordErrorAndThrow(
                requestId,
                deviceId,
                peerIpv4,
                method: "get_events",
                fields,
                parameters: null,
                cacheHit: true,
                startTs,
                result: "Denied",
                DiagSpanToolErrorKind.FieldUnavailable);
        }

        // Strict filter validation
        if (maxResults is < 1 or > 200)
        {
            RecordErrorAndThrow(requestId, deviceId, peerIpv4, "get_events", fields, null, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
        }

        string? normalizedLogName = null;
        if (logName is not null)
        {
            if (DetailsSanitizer.IsSecurityEventLogName(logName) && !effectiveScopes.HasFlag(DiagnosticScopes.SecurityEvents))
            {
                RecordErrorAndThrow(requestId, deviceId, peerIpv4, "get_events", fields, new Dictionary<string, string> { ["logName"] = "Security" }, true, startTs, "Denied", DiagSpanToolErrorKind.FieldUnavailable);
            }

            normalizedLogName = DetailsSanitizer.IsSecurityEventLogName(logName) ? "Security" : DetailsSanitizer.NormalizeAllowedEventLogName(logName);
            if (normalizedLogName is null)
            {
                RecordErrorAndThrow(requestId, deviceId, peerIpv4, "get_events", fields, null, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
            }
        }

        HashSet<string>? levelSet = null;
        if (levels is not null)
        {
            if (levels.Length == 0 || levels.Length > 5)
            {
                RecordErrorAndThrow(requestId, deviceId, peerIpv4, "get_events", fields, null, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
            }

            levelSet = new HashSet<string>(StringComparer.Ordinal);
            foreach (var rawLevel in levels)
            {
                var norm = DetailsSanitizer.NormalizeEventLevel(rawLevel);
                if (norm is null)
                {
                    RecordErrorAndThrow(requestId, deviceId, peerIpv4, "get_events", fields, null, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
                }

                levelSet.Add(norm);
            }
        }

        DateTimeOffset? parsedEnd = null;
        if (!TryParseOptionalUtc(startTimeUtc, out var parsedStart)
            || !TryParseOptionalUtc(endTimeUtc, out parsedEnd)
            || (parsedStart.HasValue && parsedEnd.HasValue && parsedStart.Value > parsedEnd.Value))
        {
            RecordErrorAndThrow(requestId, deviceId, peerIpv4, "get_events", fields, null, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
        }

        HashSet<string>? providerSet = null;
        if (providerNames is not null)
        {
            if (providerNames.Length == 0 || providerNames.Length > 20)
            {
                RecordErrorAndThrow(requestId, deviceId, peerIpv4, "get_events", fields, null, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
            }

            providerSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var rawProv in providerNames)
            {
                if (string.IsNullOrWhiteSpace(rawProv) || rawProv.Length > 128 || ContainsControlChars(rawProv))
                {
                    RecordErrorAndThrow(requestId, deviceId, peerIpv4, "get_events", fields, null, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
                }

                providerSet.Add(rawProv.Trim());
            }
        }

        HashSet<int>? eventIdSet = null;
        if (eventIds is not null)
        {
            if (eventIds.Length == 0 || eventIds.Length > 50)
            {
                RecordErrorAndThrow(requestId, deviceId, peerIpv4, "get_events", fields, null, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
            }

            eventIdSet = new HashSet<int>();
            foreach (var eid in eventIds)
            {
                if (eid < 0)
                {
                    RecordErrorAndThrow(requestId, deviceId, peerIpv4, "get_events", fields, null, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
                }

                eventIdSet.Add(eid);
            }
        }

        var safeParams = BuildEventsAuditParameters(normalizedLogName, levelSet, parsedStart, parsedEnd, providerSet, eventIdSet, maxResults, cursor is not null);

        var projected = McpDetailPolicyBridge.Project(snapshot.LatestOverview?.Details, effectiveScopes);
        var securityOnly = normalizedLogName == "Security";
        if (securityOnly) fields = [.. fields, "securityEvents"];
        if (securityOnly && projected?.SecurityEvents is null)
        {
            RecordErrorAndThrow(requestId, deviceId, peerIpv4, "get_events", fields, safeParams, true, startTs, "Failed", DiagSpanToolErrorKind.FieldUnavailable);
        }
        var (allEvents, sourceTruncated) = securityOnly
            ? DetailsSanitizer.SanitizeAndSortEvents(projected?.SecurityEvents, projected?.SecurityEventsTruncated ?? false, securityOnly: true)
            : DetailsSanitizer.SanitizeAndSortEvents(projected?.Events, projected?.EventsTruncated ?? false);

        var filtered = new List<McpDiagnosticEvent>(allEvents.Count);
        foreach (var item in allEvents)
        {
            if (normalizedLogName is not null && !string.Equals(item.Event.LogName, normalizedLogName, StringComparison.Ordinal))
            {
                continue;
            }

            if (levelSet is not null && !levelSet.Contains(item.Event.Level))
            {
                continue;
            }

            if (parsedStart.HasValue && item.TimeCreatedUtc < parsedStart.Value)
            {
                continue;
            }

            if (parsedEnd.HasValue && item.TimeCreatedUtc > parsedEnd.Value)
            {
                continue;
            }

            if (providerSet is not null && !providerSet.Contains(item.Event.ProviderName))
            {
                continue;
            }

            if (eventIdSet is not null && !eventIdSet.Contains(item.Event.EventId))
            {
                continue;
            }

            filtered.Add(item.Event);
        }

        var snapshotFingerprint = BuildEventSnapshotFingerprint(
            deviceId,
            snapshot,
            allEvents.Count,
            normalizedLogName,
            levelSet,
            parsedStart,
            parsedEnd,
            providerSet,
            eventIdSet);

        var offset = 0;
        if (cursor is not null)
        {
            if (!_cursorCodec.TryDecode(cursor, snapshotFingerprint, filtered.Count, out offset))
            {
                RecordErrorAndThrow(requestId, deviceId, peerIpv4, "get_events", fields, safeParams, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
            }
        }

        var remaining = Math.Max(0, filtered.Count - offset);
        var take = Math.Min(maxResults, remaining);
        var page = take > 0 ? filtered.GetRange(offset, take) : new List<McpDiagnosticEvent>();
        var nextOffset = offset + take;
        var hasMore = nextOffset < filtered.Count;
        var nextCursor = hasMore ? _cursorCodec.Encode(nextOffset, snapshotFingerprint) : null;
        var truncated = hasMore || sourceTruncated;

        var result = new McpEventsResult(
            DeviceId: deviceId,
            CollectedAtUtc: OverviewSanitizer.SanitizeCollectedAtUtc(snapshot.LatestOverview?.CollectedAtUtc),
            Status: projected?.Events is not null ? "Available" : "Unavailable",
            Events: page,
            InspectedEventCount: allEvents.Count,
            Truncated: truncated,
            NextCursor: nextCursor);

        TrackIssuedRequest(requestId, deviceId, "get_events", expectsTlsRoundTrip: false);
        RecordInboundTrace(
            requestId,
            deviceId,
            peerIpv4,
            method: "get_events",
            fields,
            safeParams,
            cacheHit: true,
            returnedFieldCount: page.Count,
            inspectedCount: allEvents.Count,
            truncated,
            bytes: EstimateBytes(result),
            startTs,
            result: "Success",
            errorCode: null);
        return result;
    }

    [McpServerTool(
        Name = "refresh_snapshot",
        Title = "Refresh Device Snapshot",
        ReadOnly = true,
        Destructive = false,
        Idempotent = false,
        OpenWorld = false,
        UseStructuredContent = true)]
    [Description("Trigger a bounded asynchronous remote snapshot refresh for an active authorized device (including devices whose cached snapshot has expired). Rate-limited and audited.")]
    public McpRefreshStatusResult RefreshSnapshot(
        [Description("Opaque deviceId returned by list_devices for the current MCP host session.")] string deviceId)
    {
        var startTs = _timeProvider.GetTimestamp();
        var fallbackRequestId = RequestJournal.NewId();
        var peerIpv4 = GetPeerIpv4();
        var baseFields = new[] { "requestId", "state", "collectedAtUtc" };

        var snapshot = ResolveActiveDeviceOrThrow(
            deviceId,
            fallbackRequestId,
            peerIpv4,
            method: "refresh_snapshot",
            baseFields,
            parameters: null,
            cacheHit: false,
            startTs);

        var effectiveScopes = GetEffectiveScopes(snapshot);
        var scopeFields = McpRefreshCoordinator.GetRequestedScopeFields(effectiveScopes);
        var parameters = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["scopes"] = McpRefreshCoordinator.FormatScopes(effectiveScopes),
        };

        if (!effectiveScopes.HasFlag(DiagnosticScopes.Refresh) || _options.Refresh is null)
        {
            RecordErrorAndThrow(
                fallbackRequestId,
                deviceId,
                peerIpv4,
                method: "refresh_snapshot",
                scopeFields,
                parameters,
                cacheHit: false,
                startTs,
                result: "Denied",
                DiagSpanToolErrorKind.FieldUnavailable);
        }

        if (!_refreshCoordinator.TryStartRefresh(
            deviceId,
            snapshot,
            effectiveScopes,
            peerIpv4,
            out var refreshResult,
            out var errorKind) || refreshResult is null)
        {
            RecordErrorAndThrow(
                fallbackRequestId,
                deviceId,
                peerIpv4,
                method: "refresh_snapshot",
                scopeFields,
                parameters,
                cacheHit: false,
                startTs,
                result: "Denied",
                errorKind);
        }

        RecordInboundTrace(
            refreshResult.RequestId,
            deviceId,
            peerIpv4,
            method: "refresh_snapshot",
            scopeFields,
            parameters,
            cacheHit: false,
            returnedFieldCount: 3,
            inspectedCount: 1,
            truncated: false,
            bytes: EstimateBytes(refreshResult),
            startTs,
            result: "Success",
            errorCode: null);
        return refreshResult;
    }

    [McpServerTool(
        Name = "get_refresh_status",
        Title = "Get Refresh Status",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false,
        UseStructuredContent = true)]
    [Description("Check the status (Pending/Completed/Failed) of a snapshot refresh request bound to the active device and current MCP host run.")]
    public McpRefreshStatusResult GetRefreshStatus(
        [Description("Opaque deviceId returned by list_devices for the current MCP host session.")] string deviceId,
        [Description("Request ID returned by refresh_snapshot in the current MCP host run.")] string requestId)
    {
        var startTs = _timeProvider.GetTimestamp();
        var auditRequestId = RequestJournal.NewId();
        var peerIpv4 = GetPeerIpv4();
        var fields = new[] { "requestId", "state", "collectedAtUtc" };

        var snapshot = ResolveActiveDeviceOrThrow(
            deviceId,
            auditRequestId,
            peerIpv4,
            method: "get_refresh_status",
            fields,
            parameters: null,
            cacheHit: true,
            startTs);

        var effectiveScopes = GetEffectiveScopes(snapshot);
        if (!effectiveScopes.HasFlag(DiagnosticScopes.Refresh) || _options.Refresh is null)
        {
            RecordErrorAndThrow(
                auditRequestId,
                deviceId,
                peerIpv4,
                method: "get_refresh_status",
                fields,
                parameters: null,
                cacheHit: true,
                startTs,
                result: "Denied",
                DiagSpanToolErrorKind.FieldUnavailable);
        }

        McpRefreshStatusResult? statusResult = null;
        if (string.IsNullOrWhiteSpace(requestId)
            || requestId.Length > 64
            || !SafeIdRegex().IsMatch(requestId)
            || !_refreshCoordinator.TryGetStatus(deviceId, snapshot, requestId, out statusResult)
            || statusResult is null)
        {
            RecordErrorAndThrow(
                auditRequestId,
                deviceId,
                peerIpv4,
                method: "get_refresh_status",
                fields,
                parameters: null,
                cacheHit: true,
                startTs,
                result: "Denied",
                DiagSpanToolErrorKind.InvalidToolRequest);
        }

        var safeParams = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["targetRequestId"] = requestId,
        };

        TrackIssuedRequest(auditRequestId, deviceId, "get_refresh_status", expectsTlsRoundTrip: false);
        RecordInboundTrace(
            auditRequestId,
            deviceId,
            peerIpv4,
            method: "get_refresh_status",
            fields,
            safeParams,
            cacheHit: true,
            returnedFieldCount: 3,
            inspectedCount: 1,
            truncated: false,
            bytes: EstimateBytes(statusResult),
            startTs,
            result: "Success",
            errorCode: null);
        return statusResult;
    }

    [McpServerTool(
        Name = "run_connectivity_test",
        Title = "Run Connectivity Test",
        ReadOnly = true,
        Destructive = false,
        Idempotent = false,
        OpenWorld = true,
        UseStructuredContent = true)]
    [Description("Run a pre-authorized read-only connectivity check on the remote device against explicitly pre-approved endpoint aliases and methods (ICMP/DNS/TCP). Rejects arbitrary IPs, hostnames, CIDRs, or unlisted targets.")]
    public async Task<McpConnectivityTestResult> RunConnectivityTestAsync(
        [Description("Opaque deviceId returned by list_devices for the current MCP host session.")] string deviceId,
        [Description("Use one alias declared in get_overview.probeAliases for this device. Arbitrary addresses are rejected.")] string[] targets,
        [Description("Allowed probe methods: ICMP, DNS, TCP (max 3).")] string[] methods,
        CancellationToken cancellationToken = default)
    {
        var startTs = _timeProvider.GetTimestamp();
        var requestId = RequestJournal.NewId();
        var peerIpv4 = GetPeerIpv4();
        var fields = new[] { "connectivityResults", "requestId", "collectedAtUtc" };

        var snapshot = ResolveActiveDeviceOrThrow(
            deviceId,
            requestId,
            peerIpv4,
            method: "run_connectivity_test",
            fields,
            parameters: null,
            cacheHit: false,
            startTs);

        var now = _timeProvider.GetUtcNow();
        EnsureSnapshotFreshOrThrow(
            deviceId,
            snapshot,
            now,
            requestId,
            peerIpv4,
            method: "run_connectivity_test",
            fields,
            parameters: null,
            cacheHit: false,
            startTs);

        var effectiveScopes = GetEffectiveScopes(snapshot);
        if (!effectiveScopes.HasFlag(DiagnosticScopes.Connectivity) || _options.Check is null)
        {
            RecordErrorAndThrow(
                requestId,
                deviceId,
                peerIpv4,
                method: "run_connectivity_test",
                fields,
                parameters: null,
                cacheHit: false,
                startTs,
                result: "Denied",
                DiagSpanToolErrorKind.ProbeNotAuthorized);
        }

        var projected = McpDetailPolicyBridge.Project(snapshot.LatestOverview?.Details, effectiveScopes);
        var allowedAliases = new HashSet<string>(StringComparer.Ordinal);
        if (projected?.ProbeAliases is not null)
        {
            foreach (var alias in projected.ProbeAliases)
            {
                if (DetailsSanitizer.IsValidProbeAlias(alias))
                {
                    allowedAliases.Add(alias);
                }
            }
        }

        if (allowedAliases.Count == 0
            || targets is null
            || targets.Length == 0
            || targets.Length > MaxProbeTargets
            || methods is null
            || methods.Length == 0
            || methods.Length > MaxProbeMethods)
        {
            RecordErrorAndThrow(
                requestId,
                deviceId,
                peerIpv4,
                method: "run_connectivity_test",
                fields,
                parameters: null,
                cacheHit: false,
                startTs,
                result: "Denied",
                DiagSpanToolErrorKind.ProbeNotAuthorized);
        }

        var normalizedTargets = new List<string>(targets.Length);
        var targetSet = new HashSet<string>(StringComparer.Ordinal);
        foreach (var rawTarget in targets)
        {
            string? canonicalAlias = null;
            if (string.IsNullOrWhiteSpace(rawTarget)
                || !DetailsSanitizer.IsValidProbeAlias(rawTarget.Trim())
                || !allowedAliases.TryGetValue(rawTarget.Trim(), out canonicalAlias))
            {
                RecordErrorAndThrow(
                    requestId,
                    deviceId,
                    peerIpv4,
                    method: "run_connectivity_test",
                    fields,
                    parameters: null,
                    cacheHit: false,
                    startTs,
                    result: "Denied",
                    DiagSpanToolErrorKind.ProbeNotAuthorized);
            }

            if (targetSet.Add(canonicalAlias!))
            {
                normalizedTargets.Add(canonicalAlias!);
            }
        }

        var normalizedMethods = new List<string>(methods.Length);
        var methodSet = new HashSet<string>(StringComparer.Ordinal);
        foreach (var rawMethod in methods)
        {
            var canonicalMethod = DetailsSanitizer.NormalizeProbeMethod(rawMethod);
            if (canonicalMethod is null)
            {
                RecordErrorAndThrow(
                    requestId,
                    deviceId,
                    peerIpv4,
                    method: "run_connectivity_test",
                    fields,
                    parameters: null,
                    cacheHit: false,
                    startTs,
                    result: "Denied",
                    DiagSpanToolErrorKind.ProbeNotAuthorized);
            }

            if (methodSet.Add(canonicalMethod))
            {
                normalizedMethods.Add(canonicalMethod);
            }
        }

        if (normalizedTargets.Count * normalizedMethods.Count > MaxProbeCombinations)
        {
            RecordErrorAndThrow(
                requestId,
                deviceId,
                peerIpv4,
                method: "run_connectivity_test",
                fields,
                parameters: null,
                cacheHit: false,
                startTs,
                result: "Denied",
                DiagSpanToolErrorKind.ProbeNotAuthorized);
        }

        var safeParams = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["targets"] = string.Join(",", normalizedTargets),
            ["methods"] = string.Join(",", normalizedMethods),
        };

        if (!TryAcquireProbeSlot(deviceId, now))
        {
            RecordErrorAndThrow(
                requestId,
                deviceId,
                peerIpv4,
                method: "run_connectivity_test",
                fields,
                safeParams,
                cacheHit: false,
                startTs,
                result: "Denied",
                DiagSpanToolErrorKind.RateLimited);
        }

        TrackIssuedRequest(requestId, deviceId, "run_connectivity_test", expectsTlsRoundTrip: true);

        using var timeoutCts = new CancellationTokenSource(DefaultProbeTimeout, _timeProvider);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(
            _hostShutdownToken,
            cancellationToken,
            timeoutCts.Token);

        ProbeResult[]? rawResults = null;
        var hostToClientResult = "Failed";
        string? hostToClientError = McpToolErrorCodes.ProbeNotAuthorized;
        var probeStartTs = _timeProvider.GetTimestamp();

        try
        {
            rawResults = await _options.Check!(
                snapshot.SessionId,
                snapshot.ConnectionGeneration,
                requestId,
                normalizedTargets.ToArray(),
                normalizedMethods.ToArray(),
                linkedCts.Token).ConfigureAwait(false);

            if (rawResults is not null)
            {
                hostToClientResult = "Success";
                hostToClientError = null;
            }
        }
        catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested)
        {
            hostToClientResult = "Timeout";
            hostToClientError = "TIMEOUT";
        }
        catch
        {
            hostToClientResult = "Failed";
            hostToClientError = McpToolErrorCodes.ProbeNotAuthorized;
        }
        finally
        {
            ReleaseProbeSlot(deviceId);
            if (!HasRecordedHostToClientTrace(requestId, "run_connectivity_test"))
            {
                var h2cElapsed = (long)Math.Max(0, _timeProvider.GetElapsedTime(probeStartTs).TotalMilliseconds);
                TryRecordJournal(new RequestTrace
                {
                    RequestId = requestId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    SessionId = _auditSessionId,
                    DeviceId = deviceId,
                    PeerIpv4 = peerIpv4,
                    Method = "run_connectivity_test",
                    Fields = fields,
                    Parameters = safeParams,
                    CacheHit = false,
                    ReturnedFieldCount = rawResults?.Length ?? 0,
                    InspectedCount = normalizedTargets.Count * normalizedMethods.Count,
                    Truncated = false,
                    Bytes = null,
                    DurationMs = h2cElapsed,
                    Result = hostToClientResult,
                    ErrorCode = hostToClientError,
                    Initiator = "mcp_probe",
                    AuthIdentity = _authIdentity,
                });
            }
        }

        if (rawResults is null)
        {
            var errKind = hostToClientResult == "Timeout"
                ? DiagSpanToolErrorKind.FieldUnavailable
                : DiagSpanToolErrorKind.ProbeNotAuthorized;
            RecordInboundTrace(
                requestId,
                deviceId,
                peerIpv4,
                method: "run_connectivity_test",
                fields,
                safeParams,
                cacheHit: false,
                returnedFieldCount: 0,
                inspectedCount: normalizedTargets.Count * normalizedMethods.Count,
                truncated: false,
                bytes: null,
                startTs,
                result: hostToClientResult,
                errorCode: McpToolErrorMessages.CodeFromKind(errKind));
            throw FailTool(errKind);
        }

        var sanitizedResults = DetailsSanitizer.SanitizeProbeResults(
            rawResults,
            targetSet,
            methodSet,
            MaxProbeCombinations);

        var response = new McpConnectivityTestResult(
            DeviceId: deviceId,
            CollectedAtUtc: OverviewSanitizer.SanitizeCollectedAtUtc(_timeProvider.GetUtcNow()),
            Status: "Available",
            RequestId: requestId,
            ConnectivityResults: sanitizedResults);

        RecordInboundTrace(
            requestId,
            deviceId,
            peerIpv4,
            method: "run_connectivity_test",
            fields,
            safeParams,
            cacheHit: false,
            returnedFieldCount: sanitizedResults.Count,
            inspectedCount: normalizedTargets.Count * normalizedMethods.Count,
            truncated: rawResults.Length > sanitizedResults.Count,
            bytes: EstimateBytes(response),
            startTs,
            result: "Success",
            errorCode: null);

        return response;
    }

    [McpServerTool(
        Name = "get_request_logs",
        Title = "Get Request Logs",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false,
        UseStructuredContent = true)]
    [Description("Query redacted request audit logs strictly limited to the current MCP host run and currently authorized active devices. Disabled unless AllowAudit is enabled.")]
    public McpRequestLogsResult GetRequestLogs(
        [Description("Optional opaque deviceId filter (must be an active authorized device).")] string? deviceId = null,
        [Description("Optional anonymous audit sessionId filter.")] string? sessionId = null,
        [Description("Optional direction filter: mcp_inbound, host_to_client, or client_to_host.")] string? direction = null,
        [Description("Optional method filter.")] string? method = null,
        [Description("Optional result filter: Success, Failed, Timeout, or Denied.")] string? result = null,
        [Description("Optional peer IPv4/IP filter.")] string? peerIpv4 = null,
        [Description("Optional inclusive start timestamp in ISO8601 UTC.")] string? startTimeUtc = null,
        [Description("Optional inclusive end timestamp in ISO8601 UTC.")] string? endTimeUtc = null,
        [Description("Maximum results per page (default 100, range 1-500).")] int maxResults = 100,
        [Description("Optional pagination cursor pinned to the query snapshot.")] string? cursor = null)
    {
        var startTs = _timeProvider.GetTimestamp();
        var requestId = RequestJournal.NewId();
        var peer = GetPeerIpv4();
        var fields = new[] { "logs", "totalCount", "truncated", "nextCursor", "collectedAtUtc" };

        if (!_options.AllowAudit || _journal is null)
        {
            RecordErrorAndThrow(
                requestId,
                deviceId: null,
                peer,
                method: "get_request_logs",
                fields,
                parameters: null,
                cacheHit: true,
                startTs,
                result: "Denied",
                DiagSpanToolErrorKind.LogAccessDenied);
        }

        if (maxResults is < 1 or > 500)
        {
            RecordErrorAndThrow(requestId, null, peer, "get_request_logs", fields, null, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
        }

        var activeDevices = GetActiveDeviceMapOrThrow(requestId, peer, "get_request_logs", fields, startTs);

        string? validatedDeviceId = null;
        if (deviceId is not null)
        {
            if (!OpaqueDeviceSessionRegistry.IsValidOpaqueDeviceId(deviceId) || !activeDevices.ContainsKey(deviceId))
            {
                RecordErrorAndThrow(requestId, null, peer, "get_request_logs", fields, null, true, startTs, "Denied", DiagSpanToolErrorKind.DeviceNotAvailable);
            }

            validatedDeviceId = deviceId;
        }

        string? validatedDirection = null;
        if (direction is not null)
        {
            validatedDirection = NormalizeDirection(direction);
            if (validatedDirection is null)
            {
                RecordErrorAndThrow(requestId, validatedDeviceId, peer, "get_request_logs", fields, null, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
            }
        }

        string? validatedResult = null;
        if (result is not null)
        {
            validatedResult = NormalizeTraceResult(result);
            if (validatedResult is null)
            {
                RecordErrorAndThrow(requestId, validatedDeviceId, peer, "get_request_logs", fields, null, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
            }
        }

        string? validatedMethod = null;
        if (method is not null)
        {
            var m = method.Trim();
            if (m.Length == 0 || m.Length > 64 || !SafeMethodRegex().IsMatch(m))
            {
                RecordErrorAndThrow(requestId, validatedDeviceId, peer, "get_request_logs", fields, null, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
            }

            validatedMethod = m;
        }

        string? validatedSessionId = null;
        if (sessionId is not null)
        {
            var s = sessionId.Trim();
            if (s.Length == 0 || s.Length > 64 || !SafeIdRegex().IsMatch(s))
            {
                RecordErrorAndThrow(requestId, validatedDeviceId, peer, "get_request_logs", fields, null, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
            }

            validatedSessionId = s;
        }

        string? validatedPeer = null;
        if (peerIpv4 is not null)
        {
            if (!IPAddress.TryParse(peerIpv4.Trim(), out var parsedIp))
            {
                RecordErrorAndThrow(requestId, validatedDeviceId, peer, "get_request_logs", fields, null, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
            }

            validatedPeer = parsedIp.IsIPv4MappedToIPv6 ? parsedIp.MapToIPv4().ToString() : parsedIp.ToString();
        }

        DateTimeOffset? parsedEnd = null;
        if (!TryParseOptionalUtc(startTimeUtc, out var parsedStart)
            || !TryParseOptionalUtc(endTimeUtc, out parsedEnd)
            || (parsedStart.HasValue && parsedEnd.HasValue && parsedStart.Value > parsedEnd.Value))
        {
            RecordErrorAndThrow(requestId, validatedDeviceId, peer, "get_request_logs", fields, null, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
        }

        var safeParams = BuildAuditQueryParameters(validatedDeviceId, validatedDirection, validatedMethod, validatedResult, validatedPeer, parsedStart, parsedEnd, maxResults, cursor is not null);

        IReadOnlyList<RequestTrace> snapshotEntries = Array.Empty<RequestTrace>();
        try
        {
            snapshotEntries = _journal!.Snapshot();
        }
        catch
        {
            RecordErrorAndThrow(requestId, validatedDeviceId, peer, "get_request_logs", fields, safeParams, true, startTs, "Failed", DiagSpanToolErrorKind.FieldUnavailable);
            throw;
        }

        var matched = new List<McpRequestLogItem>();
        foreach (var entry in snapshotEntries)
        {
            if (!TryAuthorizeTraceForCurrentRun(entry, activeDevices, out var effectiveDeviceId, out var deviceSnapshot))
            {
                continue;
            }

            if (validatedDeviceId is not null && !string.Equals(effectiveDeviceId, validatedDeviceId, StringComparison.Ordinal))
            {
                continue;
            }

            if (validatedSessionId is not null && !string.Equals(_auditSessionId, validatedSessionId, StringComparison.Ordinal))
            {
                continue;
            }

            if (validatedDirection is not null && !string.Equals(entry.Direction, validatedDirection, StringComparison.Ordinal))
            {
                continue;
            }

            if (validatedMethod is not null && !string.Equals(entry.Method, validatedMethod, StringComparison.Ordinal))
            {
                continue;
            }

            if (validatedResult is not null && !string.Equals(entry.Result, validatedResult, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (validatedPeer is not null && !string.Equals(entry.PeerIpv4, validatedPeer, StringComparison.Ordinal))
            {
                continue;
            }

            var tsUtc = entry.TimestampUtc.ToUniversalTime();
            if (parsedStart.HasValue && tsUtc < parsedStart.Value)
            {
                continue;
            }

            if (parsedEnd.HasValue && tsUtc > parsedEnd.Value)
            {
                continue;
            }

            matched.Add(ToLogItem(entry, effectiveDeviceId, deviceSnapshot));
        }

        var windowStart = 0;
        var windowCount = matched.Count;
        var offset = 0;
        string anchorFingerprint;

        if (cursor is not null)
        {
            if (!_cursorCodec.TryDecodeAnchored(cursor, out offset, out var originalTotalCount, out var expectedAnchorFp)
                || matched.Count < originalTotalCount)
            {
                RecordErrorAndThrow(requestId, validatedDeviceId, peer, "get_request_logs", fields, safeParams, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
            }

            windowStart = matched.Count - originalTotalCount;
            windowCount = originalTotalCount;
            var actualAnchorFp = BuildLogAnchorFingerprint(
                validatedDeviceId,
                validatedSessionId,
                validatedDirection,
                validatedMethod,
                validatedResult,
                validatedPeer,
                parsedStart,
                parsedEnd,
                matched,
                windowStart,
                windowCount);

            if (!string.Equals(actualAnchorFp, expectedAnchorFp, StringComparison.Ordinal))
            {
                RecordErrorAndThrow(requestId, validatedDeviceId, peer, "get_request_logs", fields, safeParams, true, startTs, "Denied", DiagSpanToolErrorKind.InvalidToolRequest);
            }

            anchorFingerprint = expectedAnchorFp;
        }
        else
        {
            anchorFingerprint = BuildLogAnchorFingerprint(
                validatedDeviceId,
                validatedSessionId,
                validatedDirection,
                validatedMethod,
                validatedResult,
                validatedPeer,
                parsedStart,
                parsedEnd,
                matched,
                windowStart,
                windowCount);
        }

        var remaining = Math.Max(0, windowCount - offset);
        var take = Math.Min(maxResults, remaining);
        var page = take > 0 ? matched.GetRange(windowStart + offset, take) : new List<McpRequestLogItem>();
        var nextOffset = offset + take;
        var hasMore = nextOffset < windowCount;
        var nextCursor = hasMore ? _cursorCodec.EncodeAnchored(nextOffset, windowCount, anchorFingerprint) : null;

        var response = new McpRequestLogsResult(
            CollectedAtUtc: OverviewSanitizer.SanitizeCollectedAtUtc(_timeProvider.GetUtcNow()),
            Status: "Available",
            Logs: page,
            TotalCount: windowCount,
            Truncated: hasMore,
            NextCursor: nextCursor);

        TrackIssuedRequest(requestId, validatedDeviceId, "get_request_logs", expectsTlsRoundTrip: false);
        RecordInboundTrace(
            requestId,
            validatedDeviceId,
            peer,
            method: "get_request_logs",
            fields,
            safeParams,
            cacheHit: true,
            returnedFieldCount: page.Count,
            inspectedCount: snapshotEntries.Count,
            truncated: hasMore,
            bytes: EstimateBytes(response),
            startTs,
            result: "Success",
            errorCode: null);
        return response;
    }

    [McpServerTool(
        Name = "get_request_detail",
        Title = "Get Request Detail",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false,
        UseStructuredContent = true)]
    [Description("Get full redacted request payload and response summary for a single requestId from the current MCP host run and currently authorized devices. Requires AllowAuditDetail (L3).")]
    public McpRequestDetailResult GetRequestDetail(
        [Description("Request ID returned in get_request_logs or refresh_snapshot/run_connectivity_test.")] string requestId)
    {
        var startTs = _timeProvider.GetTimestamp();
        var auditRequestId = RequestJournal.NewId();
        var peer = GetPeerIpv4();
        var fields = new[] { "requestId", "requestPayload", "responseSummary", "correlatedEntries" };

        if (!_options.AllowAuditDetail || _journal is null)
        {
            RecordErrorAndThrow(
                auditRequestId,
                deviceId: null,
                peer,
                method: "get_request_detail",
                fields,
                parameters: null,
                cacheHit: true,
                startTs,
                result: "Denied",
                DiagSpanToolErrorKind.LogAccessDenied);
        }

        if (string.IsNullOrWhiteSpace(requestId) || requestId.Length > 64 || !SafeIdRegex().IsMatch(requestId))
        {
            RecordErrorAndThrow(
                auditRequestId,
                deviceId: null,
                peer,
                method: "get_request_detail",
                fields,
                parameters: null,
                cacheHit: true,
                startTs,
                result: "Denied",
                DiagSpanToolErrorKind.InvalidToolRequest);
        }

        var safeParams = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["targetRequestId"] = requestId,
        };

        var activeDevices = GetActiveDeviceMapOrThrow(auditRequestId, peer, "get_request_detail", fields, startTs);

        IReadOnlyList<RequestTrace> snapshotEntries = Array.Empty<RequestTrace>();
        try
        {
            snapshotEntries = _journal!.Snapshot();
        }
        catch
        {
            RecordErrorAndThrow(auditRequestId, null, peer, "get_request_detail", fields, safeParams, true, startTs, "Failed", DiagSpanToolErrorKind.FieldUnavailable);
            throw;
        }

        var matching = new List<(RequestTrace Trace, string? DeviceId, DeviceSessionSnapshot? Snapshot)>();
        foreach (var entry in snapshotEntries)
        {
            if (entry is null || !string.Equals(entry.RequestId, requestId, StringComparison.Ordinal))
            {
                continue;
            }

            if (!TryAuthorizeTraceForCurrentRun(entry, activeDevices, out var effDeviceId, out var devSnap))
            {
                continue;
            }

            matching.Add((entry, effDeviceId, devSnap));
        }

        if (matching.Count == 0)
        {
            RecordErrorAndThrow(
                auditRequestId,
                deviceId: null,
                peer,
                method: "get_request_detail",
                fields,
                safeParams,
                cacheHit: true,
                startTs,
                result: "Denied",
                DiagSpanToolErrorKind.LogAccessDenied);
        }

        // Prefer host_to_client entry if present so callers inspecting refresh/probe requestIds see outbound dispatch details,
        // while still exposing all correlated entries from this run.
        var primary = matching.FirstOrDefault(m => string.Equals(m.Trace.Direction, "host_to_client", StringComparison.Ordinal));
        if (primary.Trace is null)
        {
            primary = matching[0];
        }

        var correlated = matching
            .Select(m => ToLogItem(m.Trace, m.DeviceId, m.Snapshot))
            .ToList();

        var sanitizedParams = SanitizeAuditParametersForOutput(primary.Trace.Parameters);
        var primaryHostname = ResolveAuthorizedHostname(primary.Snapshot);

        var response = new McpRequestDetailResult(
            CollectedAtUtc: OverviewSanitizer.SanitizeCollectedAtUtc(_timeProvider.GetUtcNow()),
            Status: "Available",
            RequestId: primary.Trace.RequestId,
            TimestampUtc: OverviewSanitizer.SanitizeCollectedAtUtc(primary.Trace.TimestampUtc) ?? string.Empty,
            Direction: primary.Trace.Direction,
            SessionId: _auditSessionId,
            DeviceId: primary.DeviceId,
            Hostname: primaryHostname,
            PeerIpv4: primary.Trace.PeerIpv4,
            Method: primary.Trace.Method,
            RequestPayload: new McpRequestPayloadDetail(SanitizeAuditFields(primary.Trace.Fields), sanitizedParams),
            ResponseSummary: new McpResponseSummary(
                Status: primary.Trace.Result,
                CacheHit: primary.Trace.CacheHit,
                ReturnedFieldCount: primary.Trace.ReturnedFieldCount,
                InspectedCount: primary.Trace.InspectedCount,
                Truncated: primary.Trace.Truncated,
                Bytes: primary.Trace.Bytes,
                DurationMs: primary.Trace.DurationMs),
            Result: primary.Trace.Result,
            ErrorCode: primary.Trace.ErrorCode,
            Initiator: primary.Trace.Initiator,
            AuthIdentity: primary.Trace.AuthIdentity,
            CorrelatedEntries: correlated);

        TrackIssuedRequest(auditRequestId, primary.DeviceId, "get_request_detail", expectsTlsRoundTrip: false);
        RecordInboundTrace(
            auditRequestId,
            primary.DeviceId,
            peer,
            method: "get_request_detail",
            fields,
            safeParams,
            cacheHit: true,
            returnedFieldCount: correlated.Count,
            inspectedCount: snapshotEntries.Count,
            truncated: false,
            bytes: EstimateBytes(response),
            startTs,
            result: "Success",
            errorCode: null);
        return response;
    }

    private DeviceSessionSnapshot ResolveActiveDeviceOrThrow(
        string? deviceId,
        string requestId,
        string? peerIpv4,
        string method,
        string[] fields,
        Dictionary<string, string>? parameters,
        bool cacheHit,
        long startTs)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
        {
            RecordErrorAndThrow(requestId, null, peerIpv4, method, fields, parameters, cacheHit, startTs, "Denied", DiagSpanToolErrorKind.DeviceNotAvailable);
        }

        bool found = false;
        DeviceSessionSnapshot? snapshot = null;
        try
        {
            found = _registry.TryResolveEligibleSession(deviceId, out snapshot);
        }
        catch
        {
            RecordErrorAndThrow(requestId, null, peerIpv4, method, fields, parameters, cacheHit, startTs, "Failed", DiagSpanToolErrorKind.ReadSnapshotsUnavailable);
            throw;
        }

        if (!found || snapshot is null)
        {
            RecordErrorAndThrow(requestId, null, peerIpv4, method, fields, parameters, cacheHit, startTs, "Denied", DiagSpanToolErrorKind.DeviceNotAvailable);
        }

        return snapshot!;
    }

    private void EnsureSnapshotFreshOrThrow(
        string deviceId,
        DeviceSessionSnapshot snapshot,
        DateTimeOffset now,
        string requestId,
        string? peerIpv4,
        string method,
        string[] fields,
        Dictionary<string, string>? parameters,
        bool cacheHit,
        long startTs)
    {
        if (snapshot.LastReceivedAtUtc is not DateTimeOffset receivedAt
            || (now - receivedAt) >= _options.SnapshotLifetime)
        {
            RecordErrorAndThrow(
                requestId,
                deviceId,
                peerIpv4,
                method,
                fields,
                parameters,
                cacheHit,
                startTs,
                result: "Denied",
                DiagSpanToolErrorKind.SnapshotExpired);
        }
    }

    private DiagnosticScopes GetEffectiveScopes(DeviceSessionSnapshot snapshot)
        => (snapshot.LatestOverview?.Details?.Scopes ?? DiagnosticScopes.None) & _options.AllowedScopes;

    private Dictionary<string, DeviceSessionSnapshot> GetActiveDeviceMapOrThrow(
        string requestId,
        string? peerIpv4,
        string method,
        string[] fields,
        long startTs)
    {
        try
        {
            var eligible = _registry.ListEligibleDevices();
            var map = new Dictionary<string, DeviceSessionSnapshot>(eligible.Count, StringComparer.Ordinal);
            foreach (var (id, snap) in eligible)
            {
                map[id] = snap;
            }

            return map;
        }
        catch
        {
            RecordErrorAndThrow(requestId, null, peerIpv4, method, fields, null, true, startTs, "Failed", DiagSpanToolErrorKind.ReadSnapshotsUnavailable);
            throw;
        }
    }

    private bool TryAuthorizeTraceForCurrentRun(
        RequestTrace? entry,
        Dictionary<string, DeviceSessionSnapshot> activeDevices,
        out string? effectiveDeviceId,
        out DeviceSessionSnapshot? deviceSnapshot)
    {
        effectiveDeviceId = null;
        deviceSnapshot = null;

        if (entry is null || entry.TimestampUtc < _runStartedAtUtc)
        {
            return false;
        }

        var belongsToThisRun = string.Equals(entry.SessionId, _auditSessionId, StringComparison.Ordinal);
        TrackedIssuedRequest? tracked = null;
        var hasTrackedReq = false;

        if (!string.IsNullOrWhiteSpace(entry.RequestId))
        {
            lock (_issuedSync)
            {
                hasTrackedReq = _issuedRequests.TryGetValue(entry.RequestId, out tracked);
            }
        }

        if (belongsToThisRun)
        {
            if (hasTrackedReq && tracked?.DeviceId is not null)
            {
                if (!string.IsNullOrWhiteSpace(entry.DeviceId)
                    && !string.Equals(entry.DeviceId, tracked.DeviceId, StringComparison.Ordinal))
                {
                    return false;
                }

                effectiveDeviceId = tracked.DeviceId;
            }
            else
            {
                effectiveDeviceId = !string.IsNullOrWhiteSpace(entry.DeviceId)
                    ? entry.DeviceId
                    : null;
            }

            if (effectiveDeviceId is not null)
            {
                if (!OpaqueDeviceSessionRegistry.IsValidOpaqueDeviceId(effectiveDeviceId)
                    || !activeDevices.TryGetValue(effectiveDeviceId, out deviceSnapshot))
                {
                    return false;
                }
            }

            return true;
        }

        // Non-auditSessionId traces (e.g. TLS transport host_to_client / client_to_host):
        // strictly allow ONLY real round-trip traces tracked by this MCP host run, matching method & direction,
        // whose target device is still actively authorized, and map exclusively to the current MCP dev_ ID.
        if (!hasTrackedReq
            || tracked is null
            || !tracked.ExpectsTlsRoundTrip
            || string.IsNullOrWhiteSpace(tracked.DeviceId))
        {
            return false;
        }

        if (!string.Equals(entry.Direction, "host_to_client", StringComparison.Ordinal)
            && !string.Equals(entry.Direction, "client_to_host", StringComparison.Ordinal))
        {
            return false;
        }

        if (!string.Equals(entry.Method, tracked.Method, StringComparison.Ordinal))
        {
            return false;
        }

        if (!OpaqueDeviceSessionRegistry.IsValidOpaqueDeviceId(tracked.DeviceId)
            || !activeDevices.TryGetValue(tracked.DeviceId, out deviceSnapshot))
        {
            return false;
        }

        effectiveDeviceId = tracked.DeviceId;
        return true;
    }

    private McpRequestLogItem ToLogItem(
        RequestTrace entry,
        string? effectiveDeviceId,
        DeviceSessionSnapshot? deviceSnapshot)
    {
        return new McpRequestLogItem(
            RequestId: entry.RequestId,
            TimestampUtc: OverviewSanitizer.SanitizeCollectedAtUtc(entry.TimestampUtc) ?? string.Empty,
            Direction: entry.Direction,
            SessionId: _auditSessionId,
            DeviceId: effectiveDeviceId,
            Hostname: ResolveAuthorizedHostname(deviceSnapshot),
            PeerIpv4: entry.PeerIpv4,
            Method: entry.Method,
            RequestPayload: new McpRequestPayloadSummary(SanitizeAuditFields(entry.Fields)),
            ResponseSummary: new McpResponseSummary(
                Status: entry.Result,
                CacheHit: entry.CacheHit,
                ReturnedFieldCount: entry.ReturnedFieldCount,
                InspectedCount: entry.InspectedCount,
                Truncated: entry.Truncated,
                Bytes: entry.Bytes,
                DurationMs: entry.DurationMs),
            Result: entry.Result,
            ErrorCode: entry.ErrorCode,
            Initiator: entry.Initiator,
            AuthIdentity: entry.AuthIdentity);
    }

    private string? ResolveAuthorizedHostname(DeviceSessionSnapshot? snapshot)
    {
        if (snapshot is null)
        {
            return null;
        }

        var effectiveScopes = GetEffectiveScopes(snapshot);
        if (!effectiveScopes.HasFlag(DiagnosticScopes.Identity))
        {
            return null;
        }

        return snapshot.LatestOverview?.ComputerName is { IsAvailable: true } cn
            ? DetailsSanitizer.SanitizeHostname(cn.Value)
            : null;
    }

    private bool TryAcquireProbeSlot(string deviceId, DateTimeOffset now)
    {
        lock (_probeSync)
        {
            if (_probeInFlightByDevice.Contains(deviceId) || _activeGlobalProbes >= MaxConcurrentGlobalProbes)
            {
                return false;
            }

            if (!_probeRateByDevice.TryGetValue(deviceId, out var queue))
            {
                queue = new Queue<DateTimeOffset>();
                _probeRateByDevice[deviceId] = queue;
            }

            var cutoff = now - ProbeRateLimitWindow;
            while (queue.Count > 0 && queue.Peek() <= cutoff)
            {
                queue.Dequeue();
            }

            if (queue.Count >= MaxProbesPerDevicePerWindow)
            {
                return false;
            }

            queue.Enqueue(now);
            _probeInFlightByDevice.Add(deviceId);
            _activeGlobalProbes++;
            return true;
        }
    }

    private void ReleaseProbeSlot(string deviceId)
    {
        lock (_probeSync)
        {
            if (_probeInFlightByDevice.Remove(deviceId) && _activeGlobalProbes > 0)
            {
                _activeGlobalProbes--;
            }
        }
    }

    private string? GetPeerIpv4()
    {
        var ip = _httpContextAccessor?.HttpContext?.Connection.RemoteIpAddress;
        if (ip is null)
        {
            return null;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            return ip.MapToIPv4().ToString();
        }

        return ip.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6
            ? ip.ToString()
            : null;
    }

    [DoesNotReturn]
    private void RecordErrorAndThrow(
        string requestId,
        string? deviceId,
        string? peerIpv4,
        string method,
        string[] fields,
        Dictionary<string, string>? parameters,
        bool cacheHit,
        long startTs,
        string result,
        DiagSpanToolErrorKind errorKind)
    {
        TrackIssuedRequest(requestId, deviceId, method, expectsTlsRoundTrip: false);
        RecordInboundTrace(
            requestId,
            deviceId,
            peerIpv4,
            method,
            fields,
            parameters,
            cacheHit,
            returnedFieldCount: 0,
            inspectedCount: null,
            truncated: false,
            bytes: null,
            startTs,
            result,
            errorCode: McpToolErrorMessages.CodeFromKind(errorKind));
        throw FailTool(errorKind);
    }

    private void RecordInboundTrace(
        string requestId,
        string? deviceId,
        string? peerIpv4,
        string method,
        string[] fields,
        Dictionary<string, string>? parameters,
        bool cacheHit,
        int? returnedFieldCount,
        int? inspectedCount,
        bool truncated,
        long? bytes,
        long startTs,
        string result,
        string? errorCode)
    {
        var elapsedMs = (long)Math.Max(0, _timeProvider.GetElapsedTime(startTs).TotalMilliseconds);
        TryRecordJournal(new RequestTrace
        {
            RequestId = requestId,
            TimestampUtc = _timeProvider.GetUtcNow(),
            Direction = "mcp_inbound",
            SessionId = _auditSessionId,
            DeviceId = deviceId,
            PeerIpv4 = peerIpv4,
            Method = method,
            Fields = fields,
            Parameters = parameters,
            CacheHit = cacheHit,
            ReturnedFieldCount = returnedFieldCount,
            InspectedCount = inspectedCount,
            Truncated = truncated,
            Bytes = bytes,
            DurationMs = elapsedMs,
            Result = result,
            ErrorCode = errorCode,
            Initiator = "mcp_tool",
            AuthIdentity = _authIdentity,
        });
    }

    private void TryRecordJournal(RequestTrace trace)
    {
        if (_journal is null)
        {
            return;
        }

        try
        {
            _journal.Record(trace);
        }
        catch
        {
            // Logging failure must never break diagnostic tools.
        }
    }

    private static McpException FailTool(DiagSpanToolErrorKind kind)
    {
        DiagSpanToolErrorContext.Set(kind);
        return new McpException(string.Empty);
    }

    private static long EstimateBytes<T>(T value)
    {
        try
        {
            return JsonSerializer.SerializeToUtf8Bytes(value, McpJsonSerializerDefaults.Options).Length;
        }
        catch
        {
            return 0;
        }
    }

    private static int CountAvailableNetworkFields(McpNetworkDiagnosticsResult dto)
    {
        var count = 0;
        if (dto.Adapters.Status == "Available") count++;
        if (dto.AdapterStatistics?.Status == "Available") count++;
        if (dto.Routes?.Status == "Available") count++;
        if (dto.TcpConnections?.Status == "Available") count++;
        if (dto.Listeners?.Status == "Available") count++;
        if (dto.FirewallProfiles.Status == "Available") count++;
        if (dto.Wifi.Status == "Available") count++;
        return count;
    }

    private static int CountAvailableSystemFields(McpSystemDiagnosticsResult dto)
    {
        var count = 0;
        if (dto.Processes.Status == "Available") count++;
        if (dto.Services.Status == "Available") count++;
        if (dto.Cpu.Status == "Available") count++;
        if (dto.Memory.Status == "Available") count++;
        if (dto.Disks.Status == "Available") count++;
        if (dto.Os.Status == "Available") count++;
        if (dto.Bugcheck.Status == "Available") count++;
        return count;
    }

    private static bool TryParseOptionalUtc(string? text, out DateTimeOffset? result)
    {
        result = null;
        if (text is null)
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(text) || text.Length > 64)
        {
            return false;
        }

        if (!DateTimeOffset.TryParse(
            text.Trim(),
            CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind | DateTimeStyles.AssumeUniversal,
            out var parsed))
        {
            return false;
        }

        result = parsed.ToUniversalTime();
        return true;
    }

    private static string BuildEventSnapshotFingerprint(
        string deviceId,
        DeviceSessionSnapshot snapshot,
        int totalEvents,
        string? logName,
        HashSet<string>? levels,
        DateTimeOffset? startUtc,
        DateTimeOffset? endUtc,
        HashSet<string>? providers,
        HashSet<int>? eventIds)
    {
        var sb = new StringBuilder(256);
        sb.Append("evt|").Append(deviceId)
            .Append('|').Append(snapshot.SessionId)
            .Append('|').Append(snapshot.ConnectionGeneration)
            .Append('|').Append(snapshot.RefreshSequence)
            .Append('|').Append(snapshot.LastReceivedAtUtc?.UtcTicks ?? 0)
            .Append('|').Append(snapshot.LatestOverview?.CollectedAtUtc.UtcTicks ?? 0)
            .Append('|').Append(totalEvents)
            .Append('|').Append(logName ?? "*")
            .Append('|').Append(levels is null ? "*" : string.Join(",", levels.OrderBy(static x => x, StringComparer.Ordinal)))
            .Append('|').Append(startUtc?.UtcTicks.ToString(CultureInfo.InvariantCulture) ?? "*")
            .Append('|').Append(endUtc?.UtcTicks.ToString(CultureInfo.InvariantCulture) ?? "*")
            .Append('|').Append(providers is null ? "*" : string.Join(",", providers.OrderBy(static x => x, StringComparer.OrdinalIgnoreCase).Select(static x => x.ToLowerInvariant())))
            .Append('|').Append(eventIds is null ? "*" : string.Join(",", eventIds.OrderBy(static x => x)));
        return McpCursorCodec.ComputeFingerprintHex(sb.ToString());
    }

    private bool HasRecordedHostToClientTrace(string requestId, string method)
    {
        if (_journal is null)
        {
            return false;
        }

        try
        {
            var entries = _journal.Snapshot();
            foreach (var entry in entries)
            {
                if (entry is not null
                    && string.Equals(entry.RequestId, requestId, StringComparison.Ordinal)
                    && string.Equals(entry.Direction, "host_to_client", StringComparison.Ordinal)
                    && string.Equals(entry.Method, method, StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }
        catch
        {
            // Fall back to writing MCP tool trace if snapshot fails.
        }

        return false;
    }

    private string BuildLogAnchorFingerprint(
        string? deviceId,
        string? sessionId,
        string? direction,
        string? method,
        string? result,
        string? peerIpv4,
        DateTimeOffset? startUtc,
        DateTimeOffset? endUtc,
        List<McpRequestLogItem> matched,
        int windowStart,
        int windowCount)
    {
        var sb = new StringBuilder(512);
        sb.Append("logv2|").Append(_auditSessionId)
            .Append('|').Append(deviceId ?? "*")
            .Append('|').Append(sessionId ?? "*")
            .Append('|').Append(direction ?? "*")
            .Append('|').Append(method ?? "*")
            .Append('|').Append(result ?? "*")
            .Append('|').Append(peerIpv4 ?? "*")
            .Append('|').Append(startUtc?.UtcTicks.ToString(CultureInfo.InvariantCulture) ?? "*")
            .Append('|').Append(endUtc?.UtcTicks.ToString(CultureInfo.InvariantCulture) ?? "*")
            .Append('|').Append(windowCount);

        for (var i = 0; i < windowCount; i++)
        {
            var item = matched[windowStart + i];
            sb.Append('|').Append(item.RequestId)
                .Append(':').Append(item.Direction)
                .Append(':').Append(item.Method)
                .Append(':').Append(item.DeviceId ?? "*")
                .Append(':').Append(item.TimestampUtc);
        }

        return McpCursorCodec.ComputeFingerprintHex(sb.ToString());
    }

    private sealed record TrackedIssuedRequest(
        string? DeviceId,
        string Method,
        bool ExpectsTlsRoundTrip);

    private static Dictionary<string, string> BuildEventsAuditParameters(
        string? logName,
        HashSet<string>? levels,
        DateTimeOffset? startUtc,
        DateTimeOffset? endUtc,
        HashSet<string>? providers,
        HashSet<int>? eventIds,
        int maxResults,
        bool hasCursor)
    {
        var dict = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["maxResults"] = maxResults.ToString(CultureInfo.InvariantCulture),
        };
        if (logName is not null) dict["logName"] = logName;
        if (levels is not null) dict["levels"] = string.Join(",", levels.OrderBy(static x => x, StringComparer.Ordinal));
        if (startUtc.HasValue) dict["startTimeUtc"] = startUtc.Value.ToString("O", CultureInfo.InvariantCulture);
        if (endUtc.HasValue) dict["endTimeUtc"] = endUtc.Value.ToString("O", CultureInfo.InvariantCulture);
        if (providers is not null) dict["providerCount"] = providers.Count.ToString(CultureInfo.InvariantCulture);
        if (eventIds is not null) dict["eventIds"] = string.Join(",", eventIds.OrderBy(static x => x).Take(20));
        if (hasCursor) dict["hasCursor"] = "true";
        return dict;
    }

    private static Dictionary<string, string> BuildAuditQueryParameters(
        string? deviceId,
        string? direction,
        string? method,
        string? result,
        string? peerIpv4,
        DateTimeOffset? startUtc,
        DateTimeOffset? endUtc,
        int maxResults,
        bool hasCursor)
    {
        var dict = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["maxResults"] = maxResults.ToString(CultureInfo.InvariantCulture),
        };
        if (deviceId is not null) dict["deviceId"] = deviceId;
        if (direction is not null) dict["direction"] = direction;
        if (method is not null) dict["method"] = method;
        if (result is not null) dict["result"] = result;
        if (peerIpv4 is not null) dict["peerIpv4"] = peerIpv4;
        if (startUtc.HasValue) dict["startTimeUtc"] = startUtc.Value.ToString("O", CultureInfo.InvariantCulture);
        if (endUtc.HasValue) dict["endTimeUtc"] = endUtc.Value.ToString("O", CultureInfo.InvariantCulture);
        if (hasCursor) dict["hasCursor"] = "true";
        return dict;
    }

    private static IReadOnlyList<string> SanitizeAuditFields(string[]? fields)
    {
        if (fields is null || fields.Length == 0)
        {
            return Array.Empty<string>();
        }

        var list = new List<string>(Math.Min(fields.Length, 32));
        foreach (var f in fields)
        {
            if (list.Count >= 32) break;
            if (!string.IsNullOrWhiteSpace(f) && f.Length <= 64 && SafeMethodRegex().IsMatch(f))
            {
                list.Add(f);
            }
        }

        return list;
    }

    private static IReadOnlyDictionary<string, string>? SanitizeAuditParametersForOutput(
        Dictionary<string, string>? parameters)
    {
        if (parameters is null || parameters.Count == 0)
        {
            return null;
        }

        var dict = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (k, v) in parameters)
        {
            if (dict.Count >= 32) break;
            if (string.IsNullOrWhiteSpace(k) || k.Length > 64 || !SafeMethodRegex().IsMatch(k))
            {
                continue;
            }

            var safeVal = DetailsSanitizer.SanitizeRedactedText(v, 256, allowNewlines: false);
            if (safeVal is not null)
            {
                dict[k] = safeVal;
            }
        }

        return dict.Count > 0 ? dict : null;
    }

    private static string? NormalizeDirection(string direction)
    {
        return direction.Trim().ToLowerInvariant() switch
        {
            "mcp_inbound" => "mcp_inbound",
            "host_to_client" => "host_to_client",
            "client_to_host" => "client_to_host",
            _ => null,
        };
    }

    private static string? NormalizeTraceResult(string result)
    {
        return result.Trim().ToLowerInvariant() switch
        {
            "success" => "Success",
            "failed" => "Failed",
            "timeout" => "Timeout",
            "denied" => "Denied",
            _ => null,
        };
    }

    private static bool ContainsControlChars(string value)
    {
        foreach (var ch in value)
        {
            if (ch < 0x20 || ch == 0x7F)
            {
                return true;
            }
        }

        return false;
    }

    [GeneratedRegex(@"^[A-Za-z0-9_-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeIdRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_.-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeMethodRegex();
}
