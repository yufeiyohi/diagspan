using DiagSpan.Core.Overview;

namespace DiagSpan.Central.Diagnostics;

public sealed record SessionDiagnosticsDto(
    string SessionId,
    string ComputerName,
    string RemoteAddress,
    string ClientVersion,
    DateTimeOffset ConnectedAtUtc,
    string? GroupId,
    string? Owner,
    bool IsOwner,
    long Generation,
    bool CanEdit,
    bool CanRefresh,
    bool CanCheck,
    IReadOnlyList<string> Scopes,
    IReadOnlyList<string> ProbeAliases,
    DiagnosticsOverviewDto? Overview,
    DiagnosticsDetailsDto? Details,
    SessionWorkDto Work);

public sealed record DiagnosticsOverviewDto(
    string? WindowsVersion,
    string? WindowsBuild,
    string? OsArchitecture,
    long? UptimeSeconds,
    DateTimeOffset CollectedAtUtc,
    DiagnosticsSummaryDto Summary);

public sealed record DiagnosticsSummaryDto(
    double? CpuPercent,
    long? MemoryTotalBytes,
    long? MemoryAvailableBytes,
    long? SystemDriveTotalBytes,
    long? SystemDriveFreeBytes,
    int? ProcessCount,
    int? ServiceCount,
    int? RunningServiceCount,
    int? AdapterCount,
    int? UpAdapterCount,
    int? SystemErrorCount,
    int? ApplicationErrorCount);

public sealed record DiagnosticsDetailsDto(
    string? DomainName,
    DateTimeOffset? LastBootTime,
    SystemDetails? SystemInfo,
    NetworkDetails? Network,
    DiagnosticEvent[]? Events,
    bool EventsTruncated);

public sealed record SessionWorkDto(
    string Ticket,
    string Notes,
    int Revision,
    DateTimeOffset? UpdatedAtUtc,
    string? UpdatedBy)
{
    public static readonly SessionWorkDto Empty = new(string.Empty, string.Empty, 0, null, null);
}

public sealed record ConnectivityCheckResultDto(
    string Alias,
    string Method,
    bool Success,
    long? LatencyMs,
    string? ErrorCode,
    DateTimeOffset CheckedAtUtc);
