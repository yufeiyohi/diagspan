using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace DiagSpan.Mcp;

public sealed record McpSanitizedField<T>(
    T? Value,
    string Status);

public sealed record McpToolErrorPayload(
    string ErrorCode,
    string Message);

public sealed record McpCpuUsageSummary(
    double? UsagePercent,
    int? SampleDurationMs);

public sealed record McpPhysicalMemorySummary(
    long? TotalBytes,
    long? AvailableBytes);

public sealed record McpSystemDriveSummary(
    long? TotalBytes,
    long? AvailableBytes);

public sealed record McpRankedProcessMemoryEntry(
    int Rank,
    long WorkingSetBytes);

public sealed record McpProcessSummary(
    int? ProcessCount,
    IReadOnlyList<McpRankedProcessMemoryEntry> TopMemoryWorkingSets,
    bool Truncated);

public sealed record McpServiceSummary(
    int? TotalCount,
    int? RunningCount,
    int? StoppedCount,
    int? OtherStateCount);

public sealed record McpNetworkInterfaceSummary(
    int? TotalCount,
    int? OperationalUpCount);

public sealed record McpEventIdCount(
    int EventId,
    int Count);

public sealed record McpEventLogChannelSummary(
    int? LookbackHours,
    int? CriticalCount,
    int? ErrorCount,
    int? WarningCount,
    IReadOnlyList<McpEventIdCount> TopEventIds,
    int? InspectedEventCount,
    bool Truncated);

public sealed record McpDiagnosticsSummary(
    string? CollectedAtUtc,
    McpSanitizedField<McpCpuUsageSummary> CpuUsage,
    McpSanitizedField<McpPhysicalMemorySummary> PhysicalMemory,
    McpSanitizedField<McpSystemDriveSummary> SystemDrive,
    McpSanitizedField<McpProcessSummary> Processes,
    McpSanitizedField<McpServiceSummary> Services,
    McpSanitizedField<McpNetworkInterfaceSummary> NetworkInterfaces,
    McpSanitizedField<McpEventLogChannelSummary> SystemEvents,
    McpSanitizedField<McpEventLogChannelSummary> ApplicationEvents);

public sealed record McpDeviceSummary(
    string DeviceId,
    string? ClientVersion,
    string? WindowsMajorVersion,
    string? OsArchitecture,
    string? CollectedAtUtc,
    string? Hostname = null,
    string? LastSeenUtc = null);

public sealed record McpDeviceListResult(
    IReadOnlyList<McpDeviceSummary> Devices);

public sealed record McpDeviceOverviewResult(
    string DeviceId,
    McpSanitizedField<string> ClientVersion,
    McpSanitizedField<string> WindowsMajorVersion,
    McpSanitizedField<string> WindowsBuild,
    McpSanitizedField<string> OsArchitecture,
    McpSanitizedField<long?> UptimeSeconds,
    string? CollectedAtUtc,
    McpDiagnosticsSummary? Diagnostics,
    McpSanitizedField<string>? Hostname = null,
    McpSanitizedField<string>? DomainName = null,
    McpSanitizedField<string>? LastBootTime = null,
    long? SnapshotAgeSeconds = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string[]? ProbeAliases = null);

public sealed record McpNetworkAdapter(
    string? Name,
    int? InterfaceIndex,
    string? Status,
    double? LinkSpeedMbps,
    string? MacAddress,
    string? Ipv4Address,
    string? SubnetMask,
    string? DefaultGateway,
    IReadOnlyList<string>? DnsServers,
    bool? DhcpEnabled,
    int? Mtu);

public sealed record McpNetworkAdapterStatistics(
    int? InterfaceIndex,
    double? BytesReceivedPerSec,
    double? BytesSentPerSec,
    long? PacketsReceivedErrors,
    long? PacketsOutboundErrors,
    long? PacketsReceivedDiscards,
    long? PacketsOutboundDiscards);

public sealed record McpNetworkRoute(
    string? DestinationPrefix,
    string? NextHop,
    int? InterfaceIndex,
    int? RouteMetric);

public sealed record McpTcpConnection(
    string? LocalAddress,
    int? LocalPort,
    string? RemoteAddress,
    int? RemotePort,
    string? State,
    int? OwningPid);

public sealed record McpTcpListener(
    string? LocalAddress,
    int? LocalPort,
    int? OwningPid);

public sealed record McpFirewallProfile(
    string? Name,
    bool? Enabled,
    string? DefaultInboundAction);

public sealed record McpWifiDetails(
    string? Ssid,
    int? SignalQualityPercent,
    string? Band,
    int? Channel);

public sealed record McpNetworkDiagnosticsResult(
    string DeviceId,
    string? CollectedAtUtc,
    string Status,
    McpSanitizedField<IReadOnlyList<McpNetworkAdapter>> Adapters,
    McpSanitizedField<IReadOnlyList<McpNetworkAdapterStatistics>>? AdapterStatistics,
    McpSanitizedField<IReadOnlyList<McpNetworkRoute>>? Routes,
    McpSanitizedField<IReadOnlyList<McpTcpConnection>>? TcpConnections,
    McpSanitizedField<IReadOnlyList<McpTcpListener>>? Listeners,
    McpSanitizedField<IReadOnlyList<McpFirewallProfile>> FirewallProfiles,
    McpSanitizedField<McpWifiDetails> Wifi,
    bool Truncated);

public sealed record McpProcessDetail(
    int? Pid,
    string? Name,
    double? CpuPercent,
    long? WorkingSetBytes,
    string? StartTime,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] McpSanitizedField<string>? CommandLine = null);

public sealed record McpServiceDetail(
    string? Name,
    string? DisplayName,
    string? Status,
    string? StartType);

public sealed record McpCpuDetails(
    double? UsagePercent,
    int? LogicalProcessorCount,
    IReadOnlyList<double>? PerCoreUsagePercent);

public sealed record McpMemoryDetails(
    long? TotalBytes,
    long? AvailableBytes,
    long? CommittedBytes,
    double? PagesPerSec);

public sealed record McpDiskDetail(
    string? DriveLetter,
    long? TotalBytes,
    long? FreeBytes,
    double? ReadBytesPerSec,
    double? WriteBytesPerSec,
    double? AvgDiskSecPerTransfer);

public sealed record McpHotfixDetail(
    string? KbId,
    string? InstalledOn);

public sealed record McpOsDetails(
    string? InstallDate,
    string? LastBootTime,
    bool? PendingReboot,
    IReadOnlyList<McpHotfixDetail>? RecentHotfixes);

public sealed record McpBugCheckDetails(
    string? LastBugCheckCode,
    string? LastBugCheckTime,
    bool? DumpFilePresent);

public sealed record McpSystemDiagnosticsResult(
    string DeviceId,
    string? CollectedAtUtc,
    string Status,
    McpSanitizedField<IReadOnlyList<McpProcessDetail>> Processes,
    McpSanitizedField<IReadOnlyList<McpServiceDetail>> Services,
    McpSanitizedField<McpCpuDetails> Cpu,
    McpSanitizedField<McpMemoryDetails> Memory,
    McpSanitizedField<IReadOnlyList<McpDiskDetail>> Disks,
    McpSanitizedField<McpOsDetails> Os,
    McpSanitizedField<McpBugCheckDetails> Bugcheck,
    bool Truncated);

public sealed record McpDiagnosticEvent(
    string LogName,
    long EventRecordId,
    string TimeCreated,
    string ProviderName,
    string Level,
    int EventId,
    string? Message,
    string? TaskCategory);

public sealed record McpEventsResult(
    string DeviceId,
    string? CollectedAtUtc,
    string Status,
    IReadOnlyList<McpDiagnosticEvent> Events,
    int InspectedEventCount,
    bool Truncated,
    string? NextCursor);

public sealed record McpRefreshStatusResult(
    string DeviceId,
    string? CollectedAtUtc,
    string Status,
    string RequestId,
    string State);

public sealed record McpConnectivityProbeResult(
    string Target,
    string Method,
    bool Success,
    long? LatencyMs,
    string? ErrorCode,
    string? CheckedAtUtc);

public sealed record McpConnectivityTestResult(
    string DeviceId,
    string? CollectedAtUtc,
    string Status,
    string RequestId,
    IReadOnlyList<McpConnectivityProbeResult> ConnectivityResults);

public sealed record McpRequestPayloadSummary(
    IReadOnlyList<string> Fields);

public sealed record McpRequestPayloadDetail(
    IReadOnlyList<string> Fields,
    IReadOnlyDictionary<string, string>? Parameters);

public sealed record McpResponseSummary(
    string Status,
    bool CacheHit,
    int? ReturnedFieldCount,
    int? InspectedCount,
    bool Truncated,
    long? Bytes,
    long? DurationMs);

public sealed record McpRequestLogItem(
    string RequestId,
    string TimestampUtc,
    string Direction,
    string? SessionId,
    string? DeviceId,
    string? Hostname,
    string? PeerIpv4,
    string Method,
    McpRequestPayloadSummary RequestPayload,
    McpResponseSummary ResponseSummary,
    string Result,
    string? ErrorCode,
    string Initiator,
    string AuthIdentity);

public sealed record McpRequestLogsResult(
    string? CollectedAtUtc,
    string Status,
    IReadOnlyList<McpRequestLogItem> Logs,
    int TotalCount,
    bool Truncated,
    string? NextCursor);

public sealed record McpRequestDetailResult(
    string? CollectedAtUtc,
    string Status,
    string RequestId,
    string TimestampUtc,
    string Direction,
    string? SessionId,
    string? DeviceId,
    string? Hostname,
    string? PeerIpv4,
    string Method,
    McpRequestPayloadDetail RequestPayload,
    McpResponseSummary ResponseSummary,
    string Result,
    string? ErrorCode,
    string Initiator,
    string AuthIdentity,
    IReadOnlyList<McpRequestLogItem>? CorrelatedEntries = null);

internal static class McpJsonSerializerDefaults
{
    public static JsonSerializerOptions Options { get; } = CreateOptions();

    private static JsonSerializerOptions CreateOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            DefaultIgnoreCondition = JsonIgnoreCondition.Never,
            WriteIndented = false,
            TypeInfoResolver = new DefaultJsonTypeInfoResolver(),
        };
        options.MakeReadOnly();
        return options;
    }
}
