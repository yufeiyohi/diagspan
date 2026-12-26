namespace DiagSpan.Core.Overview;

[Flags]
public enum DiagnosticScopes
{
    None = 0,
    Identity = 1,
    Events = 2,
    Network = 4,
    SystemInfo = 8,
    Refresh = 16,
    Connectivity = 32,
    SecurityEvents = 64,
    ProcessArguments = 128,
}

public sealed record DiagnosticDetails
{
    public DiagnosticScopes Scopes { get; init; }
    public string? DomainName { get; init; }
    public DateTimeOffset? LastBootTime { get; init; }
    public DiagnosticEvent[]? Events { get; init; }
    public bool EventsTruncated { get; init; }
    public DiagnosticEvent[]? SecurityEvents { get; init; }
    public bool SecurityEventsTruncated { get; init; }
    public NetworkDetails? Network { get; init; }
    public SystemDetails? SystemInfo { get; init; }
    public string[]? ProbeAliases { get; init; }
}

public sealed record DiagnosticEvent(
    string LogName,
    long EventRecordId,
    DateTimeOffset TimeCreated,
    string ProviderName,
    string Level,
    int EventId,
    string? Message,
    string? TaskCategory = null);

public sealed record NetworkDetails
{
    public NetworkAdapterDetail[]? Adapters { get; init; }
    public NetworkAdapterStatisticsDetail[]? AdapterStatistics { get; init; }
    public NetworkRouteDetail[]? Routes { get; init; }
    public TcpConnectionDetail[]? TcpConnections { get; init; }
    public TcpListenerDetail[]? Listeners { get; init; }
    public FirewallProfileDetail[]? FirewallProfiles { get; init; }
    public WifiDetails? Wifi { get; init; }
    public bool Truncated { get; init; }
}

public sealed record NetworkAdapterDetail
{
    public string? Name { get; init; }
    public int? InterfaceIndex { get; init; }
    public string? Status { get; init; }
    public double? LinkSpeedMbps { get; init; }
    public string? MacAddress { get; init; }
    public string? Ipv4Address { get; init; }
    public string? SubnetMask { get; init; }
    public string? DefaultGateway { get; init; }
    public string[]? DnsServers { get; init; }
    public bool? DhcpEnabled { get; init; }
    public int? Mtu { get; init; }
}

public sealed record NetworkAdapterStatisticsDetail
{
    public int? InterfaceIndex { get; init; }
    public double? BytesReceivedPerSec { get; init; }
    public double? BytesSentPerSec { get; init; }
    public long? PacketsReceivedErrors { get; init; }
    public long? PacketsOutboundErrors { get; init; }
    public long? PacketsReceivedDiscards { get; init; }
    public long? PacketsOutboundDiscards { get; init; }
}

public sealed record NetworkRouteDetail
{
    public string? DestinationPrefix { get; init; }
    public string? NextHop { get; init; }
    public int? InterfaceIndex { get; init; }
    public int? RouteMetric { get; init; }
}

public sealed record TcpConnectionDetail
{
    public string? LocalAddress { get; init; }
    public int? LocalPort { get; init; }
    public string? RemoteAddress { get; init; }
    public int? RemotePort { get; init; }
    public string? State { get; init; }
    public int? OwningPid { get; init; }
}

public sealed record TcpListenerDetail
{
    public string? LocalAddress { get; init; }
    public int? LocalPort { get; init; }
    public int? OwningPid { get; init; }
}

public sealed record FirewallProfileDetail
{
    public string? Name { get; init; }
    public bool? Enabled { get; init; }
    public string? DefaultInboundAction { get; init; }
}

public sealed record WifiDetails
{
    public string? Ssid { get; init; }
    public int? SignalQualityPercent { get; init; }
    public string? Band { get; init; }
    public int? Channel { get; init; }
}

public sealed record SystemDetails
{
    public ProcessDetail[]? Processes { get; init; }
    public ServiceDetail[]? Services { get; init; }
    public CpuDetails? Cpu { get; init; }
    public MemoryDetails? Memory { get; init; }
    public DiskDetail[]? Disks { get; init; }
    public OsDetails? Os { get; init; }
    public BugCheckDetails? BugCheck { get; init; }
    public bool Truncated { get; init; }
}

public sealed record ProcessDetail
{
    public int? Pid { get; init; }
    public string? Name { get; init; }
    public double? CpuPercent { get; init; }
    public long? WorkingSetBytes { get; init; }
    public DateTimeOffset? StartTime { get; init; }
    public string? SanitizedArguments { get; init; }
}

public sealed record ServiceDetail
{
    public string? Name { get; init; }
    public string? DisplayName { get; init; }
    public string? Status { get; init; }
    public string? StartType { get; init; }
}

public sealed record CpuDetails
{
    public double? UsagePercent { get; init; }
    public int? LogicalProcessorCount { get; init; }
    public double[]? PerCoreUsagePercent { get; init; }
}

public sealed record MemoryDetails
{
    public long? TotalBytes { get; init; }
    public long? AvailableBytes { get; init; }
    public long? CommittedBytes { get; init; }
    public double? PagesPerSec { get; init; }
}

public sealed record DiskDetail
{
    public string? DriveLetter { get; init; }
    public long? TotalBytes { get; init; }
    public long? FreeBytes { get; init; }
    public double? ReadBytesPerSec { get; init; }
    public double? WriteBytesPerSec { get; init; }
    public double? AvgDiskSecPerTransfer { get; init; }
}

public sealed record OsDetails
{
    public DateTimeOffset? InstallDate { get; init; }
    public DateTimeOffset? LastBootTime { get; init; }
    public bool? PendingReboot { get; init; }
    public HotfixDetail[]? RecentHotfixes { get; init; }
}

public sealed record HotfixDetail
{
    public string? KbId { get; init; }
    public DateTimeOffset? InstalledOn { get; init; }
}

public sealed record BugCheckDetails
{
    public string? LastBugCheckCode { get; init; }
    public DateTimeOffset? LastBugCheckTime { get; init; }
    public bool? DumpFilePresent { get; init; }
}
