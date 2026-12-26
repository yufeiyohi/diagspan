using System.Diagnostics;
using DiagSpan.Core.Overview;

namespace DiagSpan.Client.Services;

/// <summary>
/// Windows 11 native user-mode read-only system details collector implementing the Shared.md contract.
/// Uses exclusively local Windows user-mode APIs and read-only registry keys; never spawns processes or scripts,
/// never elevates privileges, never reads command lines or user identities, and never reads crash dump contents.
/// </summary>
public static partial class WindowsSystemDetails
{
    private static readonly TimeSpan OverallTimeout = TimeSpan.FromMilliseconds(SystemDetailMetrics.DefaultOverallTimeoutMs);
    private static readonly TimeSpan SectionTimeout = TimeSpan.FromMilliseconds(SystemDetailMetrics.DefaultSectionTimeoutMs);
    private static readonly TimeSpan DefaultSampleDuration = TimeSpan.FromMilliseconds(SystemDetailMetrics.DefaultSampleDurationMs);

    public static async Task<SystemDetails?> CollectAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        using var overallCts = new CancellationTokenSource(OverallTimeout);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, overallCts.Token);
        var overallToken = linkedCts.Token;

        var startTimestamp = Stopwatch.GetTimestamp();
        var sampleDuration = SystemDetailMetrics.ClampSampleDuration(DefaultSampleDuration);

        // Shared two-point sampling window for CPU, per-core CPU, process CPU, memory paging, and disk IO.
        var sampled = await RunBoundedSectionAsync(
            startTimestamp,
            sectionCt => CollectSampledMetricsAsync(sampleDuration, sectionCt),
            overallToken,
            ct).ConfigureAwait(false);

        var services = await RunBoundedSectionAsync(
            startTimestamp,
            sectionCt => Task.Run(() => CollectServices(sectionCt), sectionCt),
            overallToken,
            ct).ConfigureAwait(false);

        var os = await RunBoundedSectionAsync(
            startTimestamp,
            sectionCt => Task.Run(() => CollectOsInfo(sectionCt), sectionCt),
            overallToken,
            ct).ConfigureAwait(false);

        var bugCheck = await RunBoundedSectionAsync(
            startTimestamp,
            sectionCt => Task.Run(() => CollectBugCheck(sectionCt), sectionCt),
            overallToken,
            ct).ConfigureAwait(false);

        ct.ThrowIfCancellationRequested();

        return BuildSystemDetails(sampled, services, os, bugCheck);
    }

    private static async Task<T?> RunBoundedSectionAsync<T>(
        long overallStartTimestamp,
        Func<CancellationToken, Task<T?>> action,
        CancellationToken overallToken,
        CancellationToken callerToken)
        where T : class
    {
        callerToken.ThrowIfCancellationRequested();

        var elapsed = Stopwatch.GetElapsedTime(overallStartTimestamp);
        var remaining = OverallTimeout - elapsed;
        if (remaining < TimeSpan.FromMilliseconds(20) || overallToken.IsCancellationRequested)
        {
            return null;
        }

        var budget = remaining < SectionTimeout ? remaining : SectionTimeout;
        using var sectionBudgetCts = new CancellationTokenSource(budget);
        using var sectionCts = CancellationTokenSource.CreateLinkedTokenSource(overallToken, sectionBudgetCts.Token);

        try
        {
            return await action(sectionCts.Token).WaitAsync(sectionCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (callerToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    private static SystemDetails? BuildSystemDetails(
        SampledMetricsResult? sampled,
        RawServiceCollection? services,
        RawOsInfo? os,
        RawBugCheckInfo? bugCheck)
    {
        ProcessDetail[]? processDtos = null;
        if (sampled?.Processes is { Items: not null } procData)
        {
            processDtos = new ProcessDetail[procData.Items.Length];
            for (var i = 0; i < procData.Items.Length; i++)
            {
                var p = procData.Items[i];
                processDtos[i] = new ProcessDetail
                {
                    Pid = p.Pid,
                    Name = p.Name,
                    CpuPercent = p.CpuPercent,
                    WorkingSetBytes = p.WorkingSetBytes,
                    StartTime = p.StartTime,
                };
            }
        }

        ServiceDetail[]? serviceDtos = null;
        if (services?.Items is not null)
        {
            serviceDtos = new ServiceDetail[services.Items.Length];
            for (var i = 0; i < services.Items.Length; i++)
            {
                var s = services.Items[i];
                serviceDtos[i] = new ServiceDetail
                {
                    Name = s.Name,
                    DisplayName = s.DisplayName,
                    Status = s.Status,
                    StartType = s.StartType,
                };
            }
        }

        DiskDetail[]? diskDtos = null;
        if (sampled?.Disks is { Items: not null } diskData)
        {
            diskDtos = new DiskDetail[diskData.Items.Length];
            for (var i = 0; i < diskData.Items.Length; i++)
            {
                var d = diskData.Items[i];
                diskDtos[i] = new DiskDetail
                {
                    DriveLetter = d.DriveLetter,
                    TotalBytes = d.TotalBytes,
                    FreeBytes = d.FreeBytes,
                    ReadBytesPerSec = d.ReadBytesPerSec,
                    WriteBytesPerSec = d.WriteBytesPerSec,
                    AvgDiskSecPerTransfer = d.AvgDiskSecPerTransfer,
                };
            }
        }

        HotfixDetail[]? hotfixDtos = null;
        if (os?.RecentHotfixes is not null)
        {
            hotfixDtos = new HotfixDetail[os.RecentHotfixes.Length];
            for (var i = 0; i < os.RecentHotfixes.Length; i++)
            {
                var hf = os.RecentHotfixes[i];
                hotfixDtos[i] = new HotfixDetail
                {
                    KbId = hf.KbId,
                    InstalledOn = hf.InstalledOn,
                };
            }
        }

        var cpu = sampled?.Cpu;
        var memory = sampled?.Memory;

        var hasAnySection = processDtos is not null
            || serviceDtos is not null
            || cpu is not null
            || memory is not null
            || diskDtos is not null
            || os is not null
            || bugCheck is not null;

        if (!hasAnySection)
        {
            return null;
        }

        var truncated = (sampled?.Processes?.Truncated ?? false)
            || (sampled?.Disks?.Truncated ?? false)
            || (services?.Truncated ?? false)
            || (os?.HotfixesTruncated ?? false);

        return new SystemDetails
        {
            Processes = processDtos,
            Services = serviceDtos,
            Cpu = cpu is null ? null : new()
            {
                UsagePercent = cpu.UsagePercent,
                LogicalProcessorCount = cpu.LogicalProcessorCount,
                PerCoreUsagePercent = cpu.PerCoreUsagePercent,
            },
            Memory = memory is null ? null : new()
            {
                TotalBytes = memory.TotalBytes,
                AvailableBytes = memory.AvailableBytes,
                CommittedBytes = memory.CommittedBytes,
                PagesPerSec = memory.PagesPerSec,
            },
            Disks = diskDtos,
            Os = os is null ? null : new()
            {
                InstallDate = os.InstallDate,
                LastBootTime = os.LastBootTime,
                PendingReboot = os.PendingReboot,
                RecentHotfixes = hotfixDtos,
            },
            BugCheck = bugCheck is null ? null : new()
            {
                LastBugCheckCode = bugCheck.LastBugCheckCode,
                LastBugCheckTime = bugCheck.LastBugCheckTime,
                DumpFilePresent = bugCheck.DumpFilePresent,
            },
            Truncated = truncated,
        };
    }

    private sealed record SampledMetricsResult(
        RawCpuInfo? Cpu,
        RawMemoryInfo? Memory,
        RawProcessCollection? Processes,
        RawDiskCollection? Disks);

    private sealed record RawCpuInfo(
        double? UsagePercent,
        int? LogicalProcessorCount,
        double[]? PerCoreUsagePercent);

    private sealed record RawMemoryInfo(
        long? TotalBytes,
        long? AvailableBytes,
        long? CommittedBytes,
        double? PagesPerSec);

    private readonly record struct RawProcessEntry(
        int Pid,
        string? Name,
        double? CpuPercent,
        long? WorkingSetBytes,
        DateTimeOffset? StartTime);

    private sealed record RawProcessCollection(
        RawProcessEntry[] Items,
        bool Truncated);

    private readonly record struct RawDiskEntry(
        string DriveLetter,
        long? TotalBytes,
        long? FreeBytes,
        double? ReadBytesPerSec,
        double? WriteBytesPerSec,
        double? AvgDiskSecPerTransfer);

    private sealed record RawDiskCollection(
        RawDiskEntry[] Items,
        bool Truncated);

    private readonly record struct RawServiceEntry(
        string Name,
        string? DisplayName,
        string? Status,
        string? StartType);

    private sealed record RawServiceCollection(
        RawServiceEntry[] Items,
        bool Truncated);

    private sealed record RawOsInfo(
        DateTimeOffset? InstallDate,
        DateTimeOffset? LastBootTime,
        bool? PendingReboot,
        (string KbId, DateTimeOffset? InstalledOn)[]? RecentHotfixes,
        bool HotfixesTruncated);

    private sealed record RawBugCheckInfo(
        string? LastBugCheckCode,
        DateTimeOffset? LastBugCheckTime,
        bool? DumpFilePresent);
}
