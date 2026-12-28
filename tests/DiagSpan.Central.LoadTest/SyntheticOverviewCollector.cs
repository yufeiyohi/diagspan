using DiagSpan.Core.Overview;

namespace DiagSpan.Central.LoadTest;

/// <summary>
/// Purely synthetic overview & diagnostic details collector for isolated capacity acceptance.
/// Never reads live host state or performs network probes.
/// </summary>
public sealed class SyntheticSystemOverviewCollector : ISystemOverviewCollector
{
    private const long TotalMemoryBytes = 16L * 1024 * 1024 * 1024;
    private const long TotalDiskBytes = 256L * 1024 * 1024 * 1024;

    private int _collectSequence;

    public SyntheticSystemOverviewCollector(int deviceIndex)
    {
        if (deviceIndex < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(deviceIndex), "Device index must be >= 1.");
        }

        DeviceIndex = deviceIndex;
        ComputerName = $"LOADTEST-{deviceIndex:D3}";
    }

    public int DeviceIndex { get; }
    public string ComputerName { get; }

    public Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var seq = Interlocked.Increment(ref _collectSequence);
        var nowUtc = DateTimeOffset.UtcNow;
        var uptime = TimeSpan.FromHours(12 + DeviceIndex) + TimeSpan.FromMinutes(seq);
        var bootUtc = nowUtc - uptime;
        var cpuUsage = Math.Round(10.0 + ((DeviceIndex * 3 + seq) % 45), 1);
        var availableMemBytes = TotalMemoryBytes - ((4L + (DeviceIndex % 6)) * 1024 * 1024 * 1024);
        var freeDiskBytes = TotalDiskBytes - ((64L + (DeviceIndex % 40)) * 1024 * 1024 * 1024);
        var ipLastOctet = 10 + (DeviceIndex % 200);
        var ipv4 = $"198.51.100.{ipLastOctet}";

        var summary = new SystemDiagnosticsSummary
        {
            CollectedAtUtc = nowUtc,
            CpuUsage = OverviewField<CpuUsageSummary?>.FromValue(new CpuUsageSummary(cpuUsage, 250)),
            PhysicalMemory = OverviewField<PhysicalMemorySummary?>.FromValue(
                new PhysicalMemorySummary(TotalMemoryBytes, availableMemBytes)),
            SystemDrive = OverviewField<SystemDriveSummary?>.FromValue(
                new SystemDriveSummary(TotalDiskBytes, freeDiskBytes)),
            Processes = OverviewField<ProcessSummary?>.FromValue(
                new ProcessSummary(
                    ProcessCount: 84 + (DeviceIndex % 15),
                    TopMemoryWorkingSets:
                    [
                        new RankedProcessMemoryEntry(1, 180L * 1024 * 1024),
                        new RankedProcessMemoryEntry(2, 95L * 1024 * 1024),
                    ],
                    Truncated: false)),
            Services = OverviewField<ServiceSummary?>.FromValue(
                new ServiceSummary(TotalCount: 140, RunningCount: 68, StoppedCount: 72, OtherStateCount: 0)),
            NetworkInterfaces = OverviewField<NetworkInterfaceSummary?>.FromValue(
                new NetworkInterfaceSummary(TotalCount: 1, OperationalUpCount: 1)),
            SystemEvents = OverviewField<EventLogChannelSummary?>.FromValue(
                new EventLogChannelSummary(
                    LookbackHours: 24,
                    CriticalCount: 0,
                    ErrorCount: DeviceIndex % 2,
                    WarningCount: 1,
                    TopEventIds: [new EventIdCount(7036, 1)],
                    InspectedEventCount: 2,
                    Truncated: false)),
            ApplicationEvents = OverviewField<EventLogChannelSummary?>.FromValue(
                new EventLogChannelSummary(
                    LookbackHours: 24,
                    CriticalCount: 0,
                    ErrorCount: 0,
                    WarningCount: 1,
                    TopEventIds: [new EventIdCount(1001, 1)],
                    InspectedEventCount: 1,
                    Truncated: false)),
        };

        var details = new DiagnosticDetails
        {
            Scopes = DiagnosticScopes.Identity
                | DiagnosticScopes.SystemInfo
                | DiagnosticScopes.Network
                | DiagnosticScopes.Events
                | DiagnosticScopes.Refresh,
            DomainName = "lab.example.test",
            LastBootTime = bootUtc,
            ProbeAliases = Array.Empty<string>(),
            SystemInfo = new SystemDetails
            {
                Cpu = new CpuDetails
                {
                    UsagePercent = cpuUsage,
                    LogicalProcessorCount = 4,
                    PerCoreUsagePercent = [cpuUsage, Math.Max(1.0, cpuUsage - 2.0), cpuUsage + 1.5, Math.Max(1.0, cpuUsage - 1.0)],
                },
                Memory = new MemoryDetails
                {
                    TotalBytes = TotalMemoryBytes,
                    AvailableBytes = availableMemBytes,
                    CommittedBytes = TotalMemoryBytes - availableMemBytes + (512L * 1024 * 1024),
                    PagesPerSec = 4.2,
                },
                Disks =
                [
                    new DiskDetail
                    {
                        DriveLetter = "C:",
                        TotalBytes = TotalDiskBytes,
                        FreeBytes = freeDiskBytes,
                        ReadBytesPerSec = 1024 * 128,
                        WriteBytesPerSec = 1024 * 64,
                        AvgDiskSecPerTransfer = 0.002,
                    },
                ],
                Processes =
                [
                    new ProcessDetail
                    {
                        Pid = 1000 + DeviceIndex,
                        Name = "diag-agent.exe",
                        CpuPercent = 1.4,
                        WorkingSetBytes = 95L * 1024 * 1024,
                        StartTime = bootUtc.AddMinutes(1),
                    },
                    new ProcessDetail
                    {
                        Pid = 2000 + DeviceIndex,
                        Name = "worker-svc.exe",
                        CpuPercent = 2.1,
                        WorkingSetBytes = 180L * 1024 * 1024,
                        StartTime = bootUtc.AddMinutes(2),
                    },
                ],
                Services =
                [
                    new ServiceDetail
                    {
                        Name = "Dnscache",
                        DisplayName = "DNS Client",
                        Status = "Running",
                        StartType = "Automatic",
                    },
                    new ServiceDetail
                    {
                        Name = "EventLog",
                        DisplayName = "Windows Event Log",
                        Status = "Running",
                        StartType = "Automatic",
                    },
                ],
                Os = new OsDetails
                {
                    InstallDate = new DateTimeOffset(2025, 1, 15, 0, 0, 0, TimeSpan.Zero),
                    LastBootTime = bootUtc,
                    PendingReboot = false,
                    RecentHotfixes =
                    [
                        new HotfixDetail { KbId = "KB5000001", InstalledOn = new DateTimeOffset(2026, 11, 1, 0, 0, 0, TimeSpan.Zero) },
                    ],
                },
                BugCheck = new BugCheckDetails
                {
                    DumpFilePresent = false,
                },
                Truncated = false,
            },
            Network = new NetworkDetails
            {
                Adapters =
                [
                    new NetworkAdapterDetail
                    {
                        Name = "Ethernet0",
                        InterfaceIndex = 1,
                        Status = "Up",
                        LinkSpeedMbps = 1000,
                        MacAddress = $"02-00-00-00-00-{DeviceIndex:X2}",
                        Ipv4Address = ipv4,
                        SubnetMask = "255.255.255.0",
                        DefaultGateway = "198.51.100.1",
                        DnsServers = ["198.51.100.2"],
                        DhcpEnabled = true,
                        Mtu = 1500,
                    },
                ],
                FirewallProfiles =
                [
                    new FirewallProfileDetail
                    {
                        Name = "Domain",
                        Enabled = true,
                        DefaultInboundAction = "Block",
                    },
                ],
                Truncated = false,
            },
            Events =
            [
                new DiagnosticEvent(
                    LogName: "System",
                    EventRecordId: (DeviceIndex * 100L) + 1,
                    TimeCreated: nowUtc.AddMinutes(-15),
                    ProviderName: "Service Control Manager",
                    Level: "Information",
                    EventId: 7036,
                    Message: $"Synthetic capacity test heartbeat for {ComputerName} (seq {seq})."),
                new DiagnosticEvent(
                    LogName: "Application",
                    EventRecordId: (DeviceIndex * 100L) + 2,
                    TimeCreated: nowUtc.AddMinutes(-5),
                    ProviderName: "SyntheticApp",
                    Level: "Warning",
                    EventId: 1001,
                    Message: $"Synthetic non-sensitive diagnostic notice for {ComputerName}."),
            ],
            EventsTruncated = false,
        };

        var overview = new SystemOverview
        {
            DeviceId = deviceId,
            ComputerName = OverviewField<string>.FromValue(ComputerName),
            WindowsVersion = OverviewField<string>.FromValue("Windows 11 Enterprise (Synthetic)"),
            WindowsBuild = OverviewField<string>.FromValue("26100.1"),
            OsArchitecture = OverviewField<string>.FromValue("x64"),
            Uptime = OverviewField<TimeSpan?>.FromValue(uptime),
            ClientVersion = LoadTestConfig.ClientVersion,
            CollectedAtUtc = nowUtc,
            Diagnostics = summary,
            Details = details,
        };

        return Task.FromResult(overview);
    }
}
