using System.Diagnostics;
using System.Runtime.InteropServices;
using DiagSpan.Core.Overview;

namespace DiagSpan.Client.Services;

public static partial class WindowsSystemDetails
{
    private const int MaxProcessBufferBytes = 16 * 1024 * 1024;
    private const int InitialProcessBufferBytes = 512 * 1024;
    private const int SystemProcessInfoMinEntryBytes = 152;
    private const int MaxDriveStringsBufferChars = 512;

    private static async Task<SampledMetricsResult?> CollectSampledMetricsAsync(
        TimeSpan sampleDuration,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        // Discover local fixed drives once before sampling so Sample 1 and Sample 2 match identical volumes.
        var (drives, drivesTruncated) = await Task.Run(() => EnumerateFixedDrives(ct), ct).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();

        using var pdhSampler = PdhMetricsSampler.TryCreate(drives);

        // Sample 1
        var sample1 = await Task.Run(() => CaptureSnapshot(drives, pdhSampler, ct), ct).ConfigureAwait(false);
        var t0 = Stopwatch.GetTimestamp();

        await Task.Delay(sampleDuration, ct).ConfigureAwait(false);

        // Sample 2
        var elapsed = Stopwatch.GetElapsedTime(t0);
        var sample2 = await Task.Run(() => CaptureSnapshot(drives, pdhSampler, ct), ct).ConfigureAwait(false);

        var cpu = BuildCpuInfo(sample1, sample2);
        var memory = BuildMemoryInfo(sample1, sample2, elapsed, pdhSampler);
        var processes = BuildProcessCollection(sample1.Processes, sample2.Processes, elapsed, cpu?.LogicalProcessorCount ?? SafeLogicalProcessorCount());
        var disks = BuildDiskCollection(drives, drivesTruncated, sample1.DiskIo, sample2.DiskIo, elapsed, pdhSampler, ct);

        if (cpu is null && memory is null && processes is null && disks is null)
        {
            return null;
        }

        return new SampledMetricsResult(cpu, memory, processes, disks);
    }

    private static NativeSampleSnapshot CaptureSnapshot(
        string[]? drives,
        PdhMetricsSampler? pdhSampler,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var systemTimes = TryReadSystemTimes();
        var perCore = TryReadPerCoreTimes();
        var processes = TryReadProcessSnapshots(ct);
        var pagingPages = TryReadSystemPagingCounter();

        Dictionary<string, DISK_PERFORMANCE>? diskIo = null;
        if (drives is { Length: > 0 })
        {
            diskIo = new Dictionary<string, DISK_PERFORMANCE>(drives.Length, StringComparer.OrdinalIgnoreCase);
            for (var i = 0; i < drives.Length; i++)
            {
                ct.ThrowIfCancellationRequested();
                if (TryReadDiskPerformance(drives[i], out var perf))
                {
                    diskIo[drives[i]] = perf;
                }
            }
        }

        pdhSampler?.TryCollect();

        return new NativeSampleSnapshot(systemTimes, perCore, processes, pagingPages, diskIo);
    }

    private static RawCpuInfo? BuildCpuInfo(NativeSampleSnapshot s1, NativeSampleSnapshot s2)
    {
        var logicalCount = SafeLogicalProcessorCount();
        double[]? perCore = null;
        if (s1.PerCore is not null && s2.PerCore is not null)
        {
            perCore = SystemDetailMetrics.ComputePerCoreCpuUsagePercent(s1.PerCore, s2.PerCore);
            if (logicalCount is null && perCore is not null)
            {
                logicalCount = perCore.Length;
            }
        }

        double? overall = null;
        if (s1.SystemTimes is { } st1 && s2.SystemTimes is { } st2)
        {
            overall = SystemDetailMetrics.ComputeCoreCpuUsagePercent(
                st1.Idle, st1.Kernel, st1.User,
                st2.Idle, st2.Kernel, st2.User);
        }

        if (overall is null && s1.PerCore is not null && s2.PerCore is not null)
        {
            overall = SystemDetailMetrics.ComputeOverallCpuUsageFromCores(s1.PerCore, s2.PerCore);
        }

        if (overall is null && logicalCount is null && perCore is null)
        {
            return null;
        }

        return new RawCpuInfo(overall, logicalCount, perCore);
    }

    private static RawMemoryInfo? BuildMemoryInfo(
        NativeSampleSnapshot s1,
        NativeSampleSnapshot s2,
        TimeSpan elapsed,
        PdhMetricsSampler? pdhSampler)
    {
        long? totalBytes = null;
        long? availableBytes = null;
        try
        {
            var memStatus = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
            if (GlobalMemoryStatusEx(ref memStatus)
                && memStatus.ullTotalPhys > 0
                && memStatus.ullTotalPhys <= long.MaxValue
                && memStatus.ullAvailPhys <= memStatus.ullTotalPhys)
            {
                totalBytes = (long)memStatus.ullTotalPhys;
                availableBytes = (long)memStatus.ullAvailPhys;
            }
        }
        catch
        {
        }

        long? committedBytes = null;
        try
        {
            var perfInfo = new PERFORMANCE_INFORMATION
            {
                cb = (uint)Marshal.SizeOf<PERFORMANCE_INFORMATION>(),
            };
            if (K32GetPerformanceInfo(ref perfInfo, perfInfo.cb))
            {
                committedBytes = SystemDetailMetrics.ComputeCommittedBytes(
                    perfInfo.CommitTotal.ToUInt64(),
                    perfInfo.PageSize.ToUInt64());
            }
        }
        catch
        {
        }

        double? pagesPerSec = pdhSampler?.TryReadPagesPerSec();
        if (pagesPerSec is null && s1.PagingPages.HasValue && s2.PagingPages.HasValue)
        {
            pagesPerSec = SystemDetailMetrics.ComputeRatePerSecondUInt32(
                s1.PagingPages.Value,
                s2.PagingPages.Value,
                elapsed);
        }

        if (totalBytes is null && availableBytes is null && committedBytes is null && pagesPerSec is null)
        {
            return null;
        }

        return new RawMemoryInfo(totalBytes, availableBytes, committedBytes, pagesPerSec);
    }

    private static RawProcessCollection? BuildProcessCollection(
        ProcessSampleBatch? first,
        ProcessSampleBatch? second,
        TimeSpan elapsed,
        int? logicalProcessorCount)
    {
        if (second is null || second.Samples.Count == 0)
        {
            return null;
        }

        var firstByPid = first is null
            ? null
            : new Dictionary<int, NativeProcessSample>(first.Samples.Count);
        if (first is not null && firstByPid is not null)
        {
            for (var i = 0; i < first.Samples.Count; i++)
            {
                var p = first.Samples[i];
                firstByPid[p.Pid] = p;
            }
        }

        var cpuCount = logicalProcessorCount ?? 0;
        var utcMax = DateTimeOffset.UtcNow + TimeSpan.FromMinutes(5);
        var entries = new List<RawProcessEntry>(second.Samples.Count);

        for (var i = 0; i < second.Samples.Count; i++)
        {
            var p2 = second.Samples[i];
            double? cpuPercent = null;
            if (cpuCount > 0
                && firstByPid is not null
                && firstByPid.TryGetValue(p2.Pid, out var p1))
            {
                cpuPercent = SystemDetailMetrics.ComputeProcessCpuPercent(
                    p1.CreateTime, p1.KernelTime, p1.UserTime,
                    p2.CreateTime, p2.KernelTime, p2.UserTime,
                    elapsed,
                    cpuCount);
            }

            var startTime = SystemDetailMetrics.TryFromWindowsFileTime(p2.CreateTime, maxUtc: utcMax);
            entries.Add(new RawProcessEntry(
                p2.Pid,
                p2.Name,
                cpuPercent,
                p2.WorkingSetBytes,
                startTime));
        }

        entries.Sort(static (a, b) =>
        {
            var cpuCmp = Nullable.Compare(b.CpuPercent, a.CpuPercent);
            if (cpuCmp != 0)
            {
                return cpuCmp;
            }

            var wsCmp = Nullable.Compare(b.WorkingSetBytes, a.WorkingSetBytes);
            if (wsCmp != 0)
            {
                return wsCmp;
            }

            return a.Pid.CompareTo(b.Pid);
        });

        var cap = Math.Min(entries.Count, SystemDetailMetrics.MaxProcessesReturned);
        var truncated = second.Truncated || entries.Count > cap;
        var result = new RawProcessEntry[cap];
        for (var i = 0; i < cap; i++)
        {
            result[i] = entries[i];
        }

        return new RawProcessCollection(result, truncated);
    }

    private static RawDiskCollection? BuildDiskCollection(
        string[]? drives,
        bool drivesTruncated,
        Dictionary<string, DISK_PERFORMANCE>? io1,
        Dictionary<string, DISK_PERFORMANCE>? io2,
        TimeSpan elapsed,
        PdhMetricsSampler? pdhSampler,
        CancellationToken ct)
    {
        if (drives is null)
        {
            return null;
        }

        var entries = new List<RawDiskEntry>(drives.Length);
        for (var i = 0; i < drives.Length; i++)
        {
            ct.ThrowIfCancellationRequested();

            var letter = drives[i];
            long? totalBytes = null;
            long? freeBytes = null;

            try
            {
                var rootPath = letter + @"\";
                if (GetDiskFreeSpaceExW(rootPath, out var freeAvailable, out var total, out _)
                    && total > 0
                    && total <= long.MaxValue
                    && freeAvailable <= total)
                {
                    totalBytes = (long)total;
                    freeBytes = (long)freeAvailable;
                }
            }
            catch
            {
            }

            double? readBps = null;
            double? writeBps = null;
            double? avgSecPerTransfer = null;

            if (io1 is not null
                && io2 is not null
                && io1.TryGetValue(letter, out var p1)
                && io2.TryGetValue(letter, out var p2))
            {
                (readBps, writeBps, avgSecPerTransfer) = SystemDetailMetrics.ComputeDiskIoMetrics(
                    p1.BytesRead, p1.BytesWritten, p1.ReadTime, p1.WriteTime, p1.ReadCount, p1.WriteCount,
                    p2.BytesRead, p2.BytesWritten, p2.ReadTime, p2.WriteTime, p2.ReadCount, p2.WriteCount,
                    elapsed);
            }

            if (readBps is null || writeBps is null || avgSecPerTransfer is null)
            {
                var pdhDisk = pdhSampler?.TryReadDiskMetrics(letter);
                readBps ??= pdhDisk?.ReadBytesPerSec;
                writeBps ??= pdhDisk?.WriteBytesPerSec;
                avgSecPerTransfer ??= pdhDisk?.AvgDiskSecPerTransfer;
            }

            entries.Add(new RawDiskEntry(
                letter,
                totalBytes,
                freeBytes,
                readBps,
                writeBps,
                avgSecPerTransfer));
        }

        return new RawDiskCollection(entries.ToArray(), drivesTruncated);
    }

    private static int? SafeLogicalProcessorCount()
    {
        try
        {
            var count = Environment.ProcessorCount;
            return count > 0 ? count : null;
        }
        catch
        {
            return null;
        }
    }

    private static (long Idle, long Kernel, long User)? TryReadSystemTimes()
    {
        try
        {
            if (!GetSystemTimes(out var idle, out var kernel, out var user))
            {
                return null;
            }

            var i = idle.ToInt64();
            var k = kernel.ToInt64();
            var u = user.ToInt64();
            if (i < 0 || k < 0 || u < 0)
            {
                return null;
            }

            return (i, k, u);
        }
        catch
        {
            return null;
        }
    }

    private static (long Idle, long Kernel, long User)[]? TryReadPerCoreTimes()
    {
        var coreEstimate = SafeLogicalProcessorCount() ?? 64;
        var cappedCores = Math.Clamp(coreEstimate, 1, SystemDetailMetrics.MaxLogicalProcessors);
        var structSize = Marshal.SizeOf<SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION>();
        var bufferSize = cappedCores * structSize;
        var buffer = IntPtr.Zero;

        try
        {
            buffer = Marshal.AllocHGlobal(bufferSize);
            var status = NtQuerySystemInformation(
                SystemProcessorPerformanceInformation,
                buffer,
                (uint)bufferSize,
                out var returnLength);

            if (status < 0 || returnLength == 0 || returnLength > (uint)bufferSize)
            {
                return null;
            }

            var count = (int)(returnLength / (uint)structSize);
            if (count <= 0)
            {
                return null;
            }

            var result = new (long Idle, long Kernel, long User)[count];
            for (var i = 0; i < count; i++)
            {
                var entry = Marshal.PtrToStructure<SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION>(
                    IntPtr.Add(buffer, i * structSize));
                result[i] = (entry.IdleTime, entry.KernelTime, entry.UserTime);
            }

            return result;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    private static ProcessSampleBatch? TryReadProcessSnapshots(CancellationToken ct)
    {
        // Only decode fixed x64 SYSTEM_PROCESS_INFORMATION offsets on 64-bit Windows processes.
        if (IntPtr.Size != 8)
        {
            return null;
        }

        var buffer = IntPtr.Zero;
        var allocatedSize = 0;
        var requestedSize = InitialProcessBufferBytes;

        try
        {
            uint returnLength = 0;
            var succeeded = false;

            for (var attempt = 0; attempt < 4; attempt++)
            {
                ct.ThrowIfCancellationRequested();

                if (requestedSize <= 0 || requestedSize > MaxProcessBufferBytes)
                {
                    return null;
                }

                ReallocateHGlobal(ref buffer, ref allocatedSize, requestedSize);

                var status = NtQuerySystemInformation(
                    SystemProcessInformation,
                    buffer,
                    (uint)allocatedSize,
                    out returnLength);

                if (status >= 0)
                {
                    succeeded = true;
                    break;
                }

                if (status == StatusInfoLengthMismatch)
                {
                    var nextSize = returnLength > (uint)allocatedSize
                        ? (long)returnLength + 65536
                        : (long)allocatedSize * 2;
                    if (nextSize > MaxProcessBufferBytes)
                    {
                        return null;
                    }

                    requestedSize = (int)nextSize;
                    continue;
                }

                return null;
            }

            if (!succeeded)
            {
                return null;
            }

            var validBytes = returnLength > 0 && returnLength <= (uint)allocatedSize
                ? (int)returnLength
                : allocatedSize;

            var list = new List<NativeProcessSample>(256);
            var truncated = false;
            var offset = 0;
            var scanned = 0;

            while (offset >= 0 && offset + SystemProcessInfoMinEntryBytes <= validBytes)
            {
                if ((scanned & 31) == 0)
                {
                    ct.ThrowIfCancellationRequested();
                }

                if (scanned >= SystemDetailMetrics.MaxProcessesScanned)
                {
                    truncated = true;
                    break;
                }

                scanned++;

                var entryPtr = IntPtr.Add(buffer, offset);
                var nextEntryOffset = (uint)Marshal.ReadInt32(entryPtr, 0);
                var createTime = Marshal.ReadInt64(entryPtr, 32);
                var userTime = Marshal.ReadInt64(entryPtr, 40);
                var kernelTime = Marshal.ReadInt64(entryPtr, 48);
                var imageNameLengthBytes = (ushort)Marshal.ReadInt16(entryPtr, 56);
                var imageNameBuffer = Marshal.ReadIntPtr(entryPtr, 64);
                var pidLong = Marshal.ReadInt64(entryPtr, 80);
                var workingSetUlong = unchecked((ulong)Marshal.ReadInt64(entryPtr, 144));

                // Skip System Idle Process (PID 0) and any invalid PIDs; never read command lines or user tokens.
                if (pidLong is > 0 and <= int.MaxValue)
                {
                    string? rawName = null;
                    if (imageNameBuffer != IntPtr.Zero
                        && imageNameLengthBytes > 0
                        && (imageNameLengthBytes & 1) == 0
                        && imageNameLengthBytes <= 512)
                    {
                        try
                        {
                            rawName = Marshal.PtrToStringUni(imageNameBuffer, imageNameLengthBytes / 2);
                        }
                        catch
                        {
                            rawName = null;
                        }
                    }

                    var name = SystemDetailMetrics.SanitizeProcessName(rawName);
                    long? workingSet = workingSetUlong <= long.MaxValue ? (long)workingSetUlong : null;

                    list.Add(new NativeProcessSample(
                        (int)pidLong,
                        name,
                        createTime,
                        kernelTime,
                        userTime,
                        workingSet));
                }

                if (nextEntryOffset == 0)
                {
                    break;
                }

                if (nextEntryOffset < SystemProcessInfoMinEntryBytes
                    || nextEntryOffset > (uint)(validBytes - offset))
                {
                    break;
                }

                offset += (int)nextEntryOffset;
            }

            return new ProcessSampleBatch(list, truncated);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    private static uint? TryReadSystemPagingCounter()
    {
        const int bufferSize = 512;
        var buffer = IntPtr.Zero;
        try
        {
            buffer = Marshal.AllocHGlobal(bufferSize);
            var status = NtQuerySystemInformation(
                SystemPerformanceInformation,
                buffer,
                bufferSize,
                out var returnLength);
            if (status < 0 || returnLength < 100)
            {
                return null;
            }

            // SYSTEM_PERFORMANCE_INFORMATION: offset 80 = PageReadCount, offset 96 = DirtyPagesWriteCount.
            var pageReads = unchecked((uint)Marshal.ReadInt32(buffer, 80));
            var dirtyWrites = unchecked((uint)Marshal.ReadInt32(buffer, 96));
            var sum = (ulong)pageReads + dirtyWrites;
            return sum <= uint.MaxValue ? (uint)sum : null;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    private static (string[]? Drives, bool Truncated) EnumerateFixedDrives(CancellationToken ct)
    {
        try
        {
            var chars = new char[MaxDriveStringsBufferChars];
            var len = GetLogicalDriveStringsW((uint)chars.Length, chars);
            if (len == 0 || len >= chars.Length)
            {
                return (null, false);
            }

            var drives = new List<string>(8);
            var truncated = false;
            var start = 0;

            for (var i = 0; i < len; i++)
            {
                if (chars[i] != '\0')
                {
                    continue;
                }

                ct.ThrowIfCancellationRequested();

                if (i > start)
                {
                    var root = new string(chars, start, i - start);
                    if (GetDriveTypeW(root) == DriveFixed)
                    {
                        var normalized = SystemDetailMetrics.NormalizeDriveLetter(root);
                        if (normalized is not null)
                        {
                            if (drives.Count >= SystemDetailMetrics.MaxDisksReturned)
                            {
                                truncated = true;
                                break;
                            }

                            drives.Add(normalized);
                        }
                    }
                }

                start = i + 1;
            }

            return drives.Count > 0 ? (drives.ToArray(), truncated) : (null, false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return (null, false);
        }
    }

    private static bool TryReadDiskPerformance(string driveLetter, out DISK_PERFORMANCE performance)
    {
        performance = default;
        var volumePath = @"\\.\" + driveLetter;
        var handle = CreateFileW(
            volumePath,
            0, // metadata-only read access
            FileShareRead | FileShareWrite | FileShareDelete,
            IntPtr.Zero,
            OpenExisting,
            0,
            IntPtr.Zero);

        if (handle == IntPtr.Zero || handle == InvalidHandleValue)
        {
            return false;
        }

        try
        {
            var size = (uint)Marshal.SizeOf<DISK_PERFORMANCE>();
            return DeviceIoControl(
                handle,
                IoctlDiskPerformance,
                IntPtr.Zero,
                0,
                out performance,
                size,
                out var bytesReturned,
                IntPtr.Zero) && bytesReturned >= 64;
        }
        catch
        {
            return false;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    private readonly record struct NativeProcessSample(
        int Pid,
        string? Name,
        long CreateTime,
        long KernelTime,
        long UserTime,
        long? WorkingSetBytes);

    private sealed record ProcessSampleBatch(
        List<NativeProcessSample> Samples,
        bool Truncated);

    private sealed record NativeSampleSnapshot(
        (long Idle, long Kernel, long User)? SystemTimes,
        (long Idle, long Kernel, long User)[]? PerCore,
        ProcessSampleBatch? Processes,
        uint? PagingPages,
        Dictionary<string, DISK_PERFORMANCE>? DiskIo);

    private sealed class PdhMetricsSampler : IDisposable
    {
        private IntPtr _query;
        private readonly IntPtr _pagesPerSecCounter;
        private readonly Dictionary<string, (IntPtr Read, IntPtr Write, IntPtr AvgSec)> _diskCounters;
        private int _collectCount;

        private PdhMetricsSampler(
            IntPtr query,
            IntPtr pagesPerSecCounter,
            Dictionary<string, (IntPtr Read, IntPtr Write, IntPtr AvgSec)> diskCounters)
        {
            _query = query;
            _pagesPerSecCounter = pagesPerSecCounter;
            _diskCounters = diskCounters;
        }

        public static PdhMetricsSampler? TryCreate(string[]? drives)
        {
            try
            {
                if (PdhOpenQueryW(null, IntPtr.Zero, out var query) != 0 || query == IntPtr.Zero)
                {
                    return null;
                }

                var pagesCounter = IntPtr.Zero;
                if (PdhAddEnglishCounterW(query, @"\Memory\Pages/sec", IntPtr.Zero, out var pc) == 0)
                {
                    pagesCounter = pc;
                }

                var diskCounters = new Dictionary<string, (IntPtr Read, IntPtr Write, IntPtr AvgSec)>(StringComparer.OrdinalIgnoreCase);
                if (drives is not null)
                {
                    for (var i = 0; i < drives.Length; i++)
                    {
                        var letter = drives[i];
                        var readHandle = IntPtr.Zero;
                        var writeHandle = IntPtr.Zero;
                        var avgHandle = IntPtr.Zero;

                        if (PdhAddEnglishCounterW(query, $@"\LogicalDisk({letter})\Disk Read Bytes/sec", IntPtr.Zero, out var r) == 0)
                        {
                            readHandle = r;
                        }

                        if (PdhAddEnglishCounterW(query, $@"\LogicalDisk({letter})\Disk Write Bytes/sec", IntPtr.Zero, out var w) == 0)
                        {
                            writeHandle = w;
                        }

                        if (PdhAddEnglishCounterW(query, $@"\LogicalDisk({letter})\Avg. Disk sec/Transfer", IntPtr.Zero, out var a) == 0)
                        {
                            avgHandle = a;
                        }

                        if (readHandle != IntPtr.Zero || writeHandle != IntPtr.Zero || avgHandle != IntPtr.Zero)
                        {
                            diskCounters[letter] = (readHandle, writeHandle, avgHandle);
                        }
                    }
                }

                if (pagesCounter == IntPtr.Zero && diskCounters.Count == 0)
                {
                    PdhCloseQuery(query);
                    return null;
                }

                return new PdhMetricsSampler(query, pagesCounter, diskCounters);
            }
            catch
            {
                return null;
            }
        }

        public void TryCollect()
        {
            if (_query == IntPtr.Zero)
            {
                return;
            }

            try
            {
                if (PdhCollectQueryData(_query) == 0)
                {
                    _collectCount++;
                }
            }
            catch
            {
            }
        }

        public double? TryReadPagesPerSec()
        {
            if (_collectCount < 2 || _pagesPerSecCounter == IntPtr.Zero)
            {
                return null;
            }

            return TryReadFormattedDouble(_pagesPerSecCounter, decimals: 2);
        }

        public (double? ReadBytesPerSec, double? WriteBytesPerSec, double? AvgDiskSecPerTransfer)? TryReadDiskMetrics(string driveLetter)
        {
            if (_collectCount < 2 || !_diskCounters.TryGetValue(driveLetter, out var handles))
            {
                return null;
            }

            var read = handles.Read != IntPtr.Zero ? TryReadFormattedDouble(handles.Read, decimals: 2) : null;
            var write = handles.Write != IntPtr.Zero ? TryReadFormattedDouble(handles.Write, decimals: 2) : null;
            var avg = handles.AvgSec != IntPtr.Zero ? TryReadFormattedDouble(handles.AvgSec, decimals: 6) : null;
            return (read, write, avg);
        }

        private static double? TryReadFormattedDouble(IntPtr counterHandle, int decimals)
        {
            try
            {
                var status = PdhGetFormattedCounterValue(
                    counterHandle,
                    PdhFmtDouble | PdhFmtNoCap100,
                    out _,
                    out var value);

                if (status != 0
                    || (value.CStatus != PdhCStatusValidData && value.CStatus != PdhCStatusNewData)
                    || !double.IsFinite(value.DoubleValue)
                    || value.DoubleValue < 0.0)
                {
                    return null;
                }

                return Math.Round(value.DoubleValue, decimals, MidpointRounding.AwayFromZero);
            }
            catch
            {
                return null;
            }
        }

        public void Dispose()
        {
            var q = Interlocked.Exchange(ref _query, IntPtr.Zero);
            if (q != IntPtr.Zero)
            {
                try
                {
                    PdhCloseQuery(q);
                }
                catch
                {
                }
            }
        }
    }
}
