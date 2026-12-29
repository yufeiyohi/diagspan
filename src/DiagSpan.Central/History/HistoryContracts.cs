using DiagSpan.Central.Diagnostics;

namespace DiagSpan.Central.History;

public static class HistoryModes
{
    public const string Off = "off";
    public const string Latest = "latest";
    public const string Timeline = "timeline";

    public static bool IsValid(string? value) =>
        string.Equals(value, Off, StringComparison.Ordinal)
        || string.Equals(value, Latest, StringComparison.Ordinal)
        || string.Equals(value, Timeline, StringComparison.Ordinal);
}

public static class HistorySnapshotReasons
{
    public const string ManualSave = "manual_save";
}

public sealed record HistorySettingsDto(
    string Mode,
    int OverviewDays,
    int DetailsDays,
    int AuditDays,
    int McpDays,
    int CleanupHourUtc)
{
    public const int DefaultOverviewDays = 90;
    public const int DefaultDetailsDays = 30;
    public const int DefaultAuditDays = 180;
    public const int DefaultMcpDays = 90;
    public const int DefaultCleanupHourUtc = 19;

    public const int MinRetentionDays = 1;
    public const int MaxRetentionDays = 3650;
    public const int MinCleanupHourUtc = 0;
    public const int MaxCleanupHourUtc = 23;

    public static readonly HistorySettingsDto Default = new(
        Mode: HistoryModes.Off,
        OverviewDays: DefaultOverviewDays,
        DetailsDays: DefaultDetailsDays,
        AuditDays: DefaultAuditDays,
        McpDays: DefaultMcpDays,
        CleanupHourUtc: DefaultCleanupHourUtc);

    public bool IsValid() =>
        HistoryModes.IsValid(Mode)
        && OverviewDays is >= MinRetentionDays and <= MaxRetentionDays
        && DetailsDays is >= MinRetentionDays and <= MaxRetentionDays
        && DetailsDays <= OverviewDays
        && AuditDays is >= MinRetentionDays and <= MaxRetentionDays
        && McpDays is >= MinRetentionDays and <= MaxRetentionDays
        && CleanupHourUtc is >= MinCleanupHourUtc and <= MaxCleanupHourUtc;
}

public sealed record HistoryUserGrantDto(
    string UserId,
    string Username,
    string Provider,
    bool CanView,
    bool CanSave);

public sealed record HistoryUsageDto(
    int SnapshotCount,
    long SnapshotBytes,
    int AuditCount,
    DateTimeOffset? LastCleanupAtUtc);

public sealed record AdminHistorySummaryResponse(
    HistorySettingsDto Settings,
    IReadOnlyList<HistoryUserGrantDto> Users,
    HistoryUsageDto Usage);

public sealed record HistoryRowDto(
    string Id,
    string SessionId,
    string DeviceId,
    string ComputerName,
    string? GroupId,
    long Generation,
    DateTimeOffset CapturedAtUtc,
    string Reason,
    string Ticket,
    bool HasDetails);

public sealed record HistoryListResponse(
    IReadOnlyList<HistoryRowDto> Items,
    int TotalCount,
    int Offset,
    int Limit,
    int? NextOffset);

public sealed record HistoryDetailResponse(
    HistoryRowDto Snapshot,
    DiagnosticsOverviewDto Overview,
    DiagnosticsDetailsDto? Details,
    SessionWorkDto Work);

public sealed record HistoryCleanupResultDto(
    int SnapshotsDeleted,
    int DetailsCleared,
    int AuditsDeleted,
    int WorkDeleted);

public static class AuditSources
{
    public const string Web = "web";
    public const string Mcp = "mcp";
    public const string System = "system";

    public static bool IsValid(string? value) =>
        string.Equals(value, Web, StringComparison.Ordinal)
        || string.Equals(value, Mcp, StringComparison.Ordinal)
        || string.Equals(value, System, StringComparison.Ordinal);
}

public static class AuditActions
{
    public const string AuthLogin = "auth.login";
    public const string AuthLogout = "auth.logout";

    public const string DeviceGroupCreate = "device_group.create";
    public const string DeviceGroupUpdate = "device_group.update";
    public const string DeviceGroupDelete = "device_group.delete";

    public const string ApprovalRoute = "approval.route";
    public const string ApprovalApprove = "approval.approve";
    public const string ApprovalReject = "approval.reject";

    public const string DeviceMove = "device.move";
    public const string DeviceRevoke = "device.revoke";

    public const string SessionClaim = "session.claim";
    public const string SessionRelease = "session.release";
    public const string SessionWorkSave = "session.work.save";

    public const string DiagnosticsView = "diagnostics.view";
    public const string DiagnosticsRefresh = "diagnostics.refresh";
    public const string DiagnosticsConnectivity = "diagnostics.connectivity";

    public const string HistoryList = "history.list";
    public const string HistoryView = "history.view";
    public const string HistorySave = "history.save";
    public const string HistorySettingsUpdate = "history.settings.update";
    public const string HistoryUserUpdate = "history.user.update";
    public const string HistoryCleanup = "history.cleanup";

    public const string McpSettingsUpdate = "mcp.settings.update";
    public const string McpUserUpdate = "mcp.user.update";
    public const string McpTokenCreate = "mcp.token.create";
    public const string McpTokenRevoke = "mcp.token.revoke";
    public const string McpAdminTokenRevoke = "mcp.admin.token.revoke";

    public const string SystemSettingsUpdate = "system_settings.update";
    public const string SystemSettingsReset = "system_settings.reset";

    public const string McpToolPrefix = "mcp.tool.";

    private static readonly HashSet<string> FixedAllowlist = new(StringComparer.Ordinal)
    {
        AuthLogin,
        AuthLogout,
        DeviceGroupCreate,
        DeviceGroupUpdate,
        DeviceGroupDelete,
        ApprovalRoute,
        ApprovalApprove,
        ApprovalReject,
        DeviceMove,
        DeviceRevoke,
        SessionClaim,
        SessionRelease,
        SessionWorkSave,
        DiagnosticsView,
        DiagnosticsRefresh,
        DiagnosticsConnectivity,
        HistoryList,
        HistoryView,
        HistorySave,
        HistorySettingsUpdate,
        HistoryUserUpdate,
        HistoryCleanup,
        McpSettingsUpdate,
        McpUserUpdate,
        McpTokenCreate,
        McpTokenRevoke,
        McpAdminTokenRevoke,
        SystemSettingsUpdate,
        SystemSettingsReset,
    };

    private static readonly HashSet<string> AllowedMcpToolNames = new(StringComparer.Ordinal)
    {
        "list_devices",
        "list_sessions",
        "get_device_overview",
        "get_system_info",
        "get_network_info",
        "list_processes",
        "list_services",
        "get_event_logs",
        "refresh_diagnostics",
        "check_connectivity",
        "list_diagnostic_history",
        "get_diagnostic_snapshot",
    };

    public static string ForMcpTool(string toolName) =>
        AllowedMcpToolNames.Contains(toolName) ? $"{McpToolPrefix}{toolName}" : "mcp.tool.unknown";

    public static bool IsAllowlisted(string? action)
    {
        if (string.IsNullOrWhiteSpace(action))
        {
            return false;
        }

        if (FixedAllowlist.Contains(action))
        {
            return true;
        }

        if (action.StartsWith(McpToolPrefix, StringComparison.Ordinal))
        {
            var tool = action[McpToolPrefix.Length..];
            return AllowedMcpToolNames.Contains(tool);
        }

        return false;
    }
}

public sealed record AuditRowDto(
    string Id,
    DateTimeOffset AtUtc,
    string Source,
    string Actor,
    string Action,
    string? Target,
    string Outcome);

public sealed record AuditListResponse(
    IReadOnlyList<AuditRowDto> Items,
    int TotalCount,
    int Offset,
    int Limit,
    int? NextOffset);
