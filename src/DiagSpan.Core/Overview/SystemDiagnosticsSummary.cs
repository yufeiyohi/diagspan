namespace DiagSpan.Core.Overview;

public static class DiagnosticsLimits
{
    public const int MaxTopMemoryProcesses = 5;
    public const int MaxTopEventIdsPerChannel = 10;
    public const int MaxEventsInspectedPerChannel = 500;
    public const int EventLookbackHours = 24;
    public const int DefaultCpuSampleDurationMs = 250;
    public const int MaxDiagnosticsPayloadBytes = 16 * 1024;
    public const int DefaultMaxConcurrentCollections = 1;

    public static readonly TimeSpan DefaultOverallTimeout = TimeSpan.FromSeconds(5);
    public static readonly TimeSpan DefaultSectionTimeout = TimeSpan.FromSeconds(2);
}

public sealed record CpuUsageSummary(
    double UsagePercent,
    int SampleDurationMs);

public sealed record PhysicalMemorySummary(
    long TotalBytes,
    long AvailableBytes);

public sealed record SystemDriveSummary(
    long TotalBytes,
    long AvailableBytes);

public sealed record RankedProcessMemoryEntry(
    int Rank,
    long WorkingSetBytes);

public sealed record ProcessSummary(
    int ProcessCount,
    IReadOnlyList<RankedProcessMemoryEntry> TopMemoryWorkingSets,
    bool Truncated);

public sealed record ServiceSummary(
    int TotalCount,
    int RunningCount,
    int StoppedCount,
    int OtherStateCount);

public sealed record NetworkInterfaceSummary(
    int TotalCount,
    int OperationalUpCount);

public sealed record EventIdCount(
    int EventId,
    int Count);

public sealed record EventLogChannelSummary(
    int LookbackHours,
    int CriticalCount,
    int ErrorCount,
    int WarningCount,
    IReadOnlyList<EventIdCount> TopEventIds,
    int InspectedEventCount,
    bool Truncated);

public sealed record SystemDiagnosticsSummary
{
    public required DateTimeOffset CollectedAtUtc { get; init; }
    public required OverviewField<CpuUsageSummary?> CpuUsage { get; init; }
    public required OverviewField<PhysicalMemorySummary?> PhysicalMemory { get; init; }
    public required OverviewField<SystemDriveSummary?> SystemDrive { get; init; }
    public required OverviewField<ProcessSummary?> Processes { get; init; }
    public required OverviewField<ServiceSummary?> Services { get; init; }
    public required OverviewField<NetworkInterfaceSummary?> NetworkInterfaces { get; init; }
    public required OverviewField<EventLogChannelSummary?> SystemEvents { get; init; }
    public required OverviewField<EventLogChannelSummary?> ApplicationEvents { get; init; }
}

public sealed record DiagnosticsCollectionOptions
{
    public TimeSpan OverallTimeout { get; init; } = DiagnosticsLimits.DefaultOverallTimeout;
    public TimeSpan SectionTimeout { get; init; } = DiagnosticsLimits.DefaultSectionTimeout;
    public TimeSpan CpuSampleDuration { get; init; } = TimeSpan.FromMilliseconds(DiagnosticsLimits.DefaultCpuSampleDurationMs);
    public int MaxTopMemoryProcesses { get; init; } = DiagnosticsLimits.MaxTopMemoryProcesses;
    public int MaxEventsInspectedPerChannel { get; init; } = DiagnosticsLimits.MaxEventsInspectedPerChannel;
    public int MaxTopEventIdsPerChannel { get; init; } = DiagnosticsLimits.MaxTopEventIdsPerChannel;
    public int EventLookbackHours { get; init; } = DiagnosticsLimits.EventLookbackHours;
    public int MaxConcurrentCollections { get; init; } = DiagnosticsLimits.DefaultMaxConcurrentCollections;
    public int MaxPayloadBytes { get; init; } = DiagnosticsLimits.MaxDiagnosticsPayloadBytes;
}

public interface IDiagnosticsDataSource
{
    Task<OverviewField<CpuUsageSummary?>> ReadCpuUsageAsync(
        TimeSpan sampleDuration,
        CancellationToken cancellationToken);

    Task<OverviewField<PhysicalMemorySummary?>> ReadPhysicalMemoryAsync(
        CancellationToken cancellationToken);

    Task<OverviewField<SystemDriveSummary?>> ReadSystemDriveAsync(
        CancellationToken cancellationToken);

    Task<OverviewField<ProcessSummary?>> ReadProcessesAsync(
        int maxTopWorkingSets,
        CancellationToken cancellationToken);

    Task<OverviewField<ServiceSummary?>> ReadServicesAsync(
        CancellationToken cancellationToken);

    Task<OverviewField<NetworkInterfaceSummary?>> ReadNetworkInterfacesAsync(
        CancellationToken cancellationToken);

    Task<OverviewField<EventLogChannelSummary?>> ReadEventLogChannelAsync(
        string channelName,
        int lookbackHours,
        int maxEventsToInspect,
        int maxTopEventIds,
        CancellationToken cancellationToken);
}

public interface IDiagnosticsCollector
{
    Task<SystemDiagnosticsSummary> CollectAsync(CancellationToken cancellationToken);
}
