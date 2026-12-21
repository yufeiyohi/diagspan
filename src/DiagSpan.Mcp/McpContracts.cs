using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace DiagSpan.Mcp;

public sealed record McpSanitizedField<T>(
    T? Value,
    string Status);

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
    string? CollectedAtUtc);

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
    McpDiagnosticsSummary? Diagnostics);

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
