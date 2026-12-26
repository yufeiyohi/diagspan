using System.Globalization;
using System.Text;

namespace DiagSpan.Core.Overview;

/// <summary>
/// Pure calculation, validation, sanitization, and matching helpers for Windows system detail metrics.
/// Contains no OS/IO side effects and no DTO definitions.
/// </summary>
public static class SystemDetailMetrics
{
    public const int DefaultSampleDurationMs = 250;
    public const int MinSampleDurationMs = 50;
    public const int MaxSampleDurationMs = 1000;
    public const int DefaultOverallTimeoutMs = 5000;
    public const int DefaultSectionTimeoutMs = 2000;

    public const int MaxProcessesScanned = 4096;
    public const int MaxProcessesReturned = 64;
    public const int MaxServicesScanned = 2048;
    public const int MaxServicesReturned = 512;
    public const int MaxLogicalProcessors = 256;
    public const int MaxDisksReturned = 32;
    public const int MaxRecentHotfixes = 10;
    public const int MaxCbsPackagesScanned = 4096;
    public const int MaxBugCheckEventsScanned = 32;

    public const int MaxNameLength = 128;
    public const int MaxDisplayNameLength = 256;
    public const int MaxInputTextLength = 512;
    public const int MaxLocalPathLength = 260;

    private const double TicksPerSecond = 10_000_000.0;
    private const int BugCheckEventId = 1001;
    private const string WerBugCheckProvider = "Microsoft-Windows-WER-SystemErrorReporting";
    private const string ClassicBugCheckProvider = "BugCheck";

    private static readonly long MaxValidFileTimeUtc = DateTime.SpecifyKind(DateTime.MaxValue, DateTimeKind.Utc).ToFileTimeUtc();
    private static readonly DateTimeOffset MinPlausibleOsTimestampUtc = new(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan MaxClockSkewAllowance = TimeSpan.FromMinutes(5);

    public static TimeSpan ClampSampleDuration(TimeSpan duration)
    {
        var min = TimeSpan.FromMilliseconds(MinSampleDurationMs);
        var max = TimeSpan.FromMilliseconds(MaxSampleDurationMs);
        if (duration < min)
        {
            return min;
        }

        return duration > max ? max : duration;
    }

    public static int ClampLimit(int requested, int min, int max)
    {
        if (min > max)
        {
            throw new ArgumentException("min cannot be greater than max.", nameof(min));
        }

        return Math.Clamp(requested, min, max);
    }

    /// <summary>
    /// Computes CPU utilization percent from two Windows 100ns counter samples where KernelTime includes IdleTime.
    /// Returns null on counter wrap/regression, negative inputs, zero total delta, or inconsistent idle > total.
    /// </summary>
    public static double? ComputeCoreCpuUsagePercent(
        long idle1,
        long kernel1,
        long user1,
        long idle2,
        long kernel2,
        long user2)
    {
        if (idle1 < 0 || kernel1 < 0 || user1 < 0
            || idle2 < 0 || kernel2 < 0 || user2 < 0)
        {
            return null;
        }

        if (idle2 < idle1 || kernel2 < kernel1 || user2 < user1)
        {
            return null;
        }

        var idleDelta = (ulong)(idle2 - idle1);
        var kernelDelta = (ulong)(kernel2 - kernel1);
        var userDelta = (ulong)(user2 - user1);

        var total = (UInt128)kernelDelta + userDelta;
        if (total == 0 || idleDelta > total)
        {
            return null;
        }

        var busy = total - idleDelta;
        var percent = (double)busy * 100.0 / (double)total;
        if (!double.IsFinite(percent))
        {
            return null;
        }

        return Math.Round(Math.Clamp(percent, 0.0, 100.0), 2, MidpointRounding.AwayFromZero);
    }

    /// <summary>
    /// Computes per-core CPU percentages. Returns null if inputs are empty, mismatched, or any inspected core is invalid.
    /// Never substitutes 0 for a failed/wrapped core sample.
    /// </summary>
    public static double[]? ComputePerCoreCpuUsagePercent(
        ReadOnlySpan<(long Idle, long Kernel, long User)> first,
        ReadOnlySpan<(long Idle, long Kernel, long User)> second,
        int maxCores = MaxLogicalProcessors)
    {
        if (first.IsEmpty || second.IsEmpty || first.Length != second.Length || maxCores < 1)
        {
            return null;
        }

        var count = Math.Min(first.Length, Math.Min(maxCores, MaxLogicalProcessors));
        var result = new double[count];
        for (var i = 0; i < count; i++)
        {
            var coreUsage = ComputeCoreCpuUsagePercent(
                first[i].Idle,
                first[i].Kernel,
                first[i].User,
                second[i].Idle,
                second[i].Kernel,
                second[i].User);

            if (coreUsage is null)
            {
                return null;
            }

            result[i] = coreUsage.Value;
        }

        return result;
    }

    /// <summary>
    /// Computes aggregate CPU utilization across all inspected cores.
    /// Returns null if inputs are empty, mismatched, or any inspected core sample is invalid.
    /// </summary>
    public static double? ComputeOverallCpuUsageFromCores(
        ReadOnlySpan<(long Idle, long Kernel, long User)> first,
        ReadOnlySpan<(long Idle, long Kernel, long User)> second,
        int maxCores = MaxLogicalProcessors)
    {
        if (first.IsEmpty || second.IsEmpty || first.Length != second.Length || maxCores < 1)
        {
            return null;
        }

        var count = Math.Min(first.Length, Math.Min(maxCores, MaxLogicalProcessors));
        UInt128 totalBusy = 0;
        UInt128 totalTime = 0;

        for (var i = 0; i < count; i++)
        {
            var a = first[i];
            var b = second[i];
            if (a.Idle < 0 || a.Kernel < 0 || a.User < 0
                || b.Idle < 0 || b.Kernel < 0 || b.User < 0
                || b.Idle < a.Idle || b.Kernel < a.Kernel || b.User < a.User)
            {
                return null;
            }

            var idleDelta = (UInt128)(ulong)(b.Idle - a.Idle);
            var coreTotal = (UInt128)(ulong)(b.Kernel - a.Kernel) + (ulong)(b.User - a.User);
            if (idleDelta > coreTotal)
            {
                return null;
            }

            totalBusy += coreTotal - idleDelta;
            totalTime += coreTotal;
        }

        if (totalTime == 0)
        {
            return null;
        }

        var percent = (double)totalBusy * 100.0 / (double)totalTime;
        if (!double.IsFinite(percent))
        {
            return null;
        }

        return Math.Round(Math.Clamp(percent, 0.0, 100.0), 2, MidpointRounding.AwayFromZero);
    }

    /// <summary>
    /// Computes normalized (0..100%) CPU percentage for a single process between two samples.
    /// Guards against PID reuse by requiring matching createTime values.
    /// </summary>
    public static double? ComputeProcessCpuPercent(
        long createTime1,
        long kernel1,
        long user1,
        long createTime2,
        long kernel2,
        long user2,
        TimeSpan elapsed,
        int logicalProcessorCount)
    {
        if (logicalProcessorCount <= 0 || elapsed <= TimeSpan.Zero)
        {
            return null;
        }

        if (createTime1 < 0 || createTime2 < 0 || createTime1 != createTime2)
        {
            return null;
        }

        if (kernel1 < 0 || user1 < 0 || kernel2 < 0 || user2 < 0
            || kernel2 < kernel1 || user2 < user1)
        {
            return null;
        }

        var procTicks = (UInt128)(ulong)(kernel2 - kernel1) + (ulong)(user2 - user1);
        var capacityTicks = elapsed.TotalSeconds * TicksPerSecond * logicalProcessorCount;
        if (!double.IsFinite(capacityTicks) || capacityTicks <= 0.0)
        {
            return null;
        }

        var percent = (double)procTicks * 100.0 / capacityTicks;
        if (!double.IsFinite(percent))
        {
            return null;
        }

        return Math.Round(Math.Clamp(percent, 0.0, 100.0), 2, MidpointRounding.AwayFromZero);
    }

    public static string? SanitizeProcessName(string? rawName)
    {
        if (string.IsNullOrWhiteSpace(rawName))
        {
            return null;
        }

        var span = rawName.AsSpan();
        var lastSlash = Math.Max(span.LastIndexOf('\\'), span.LastIndexOf('/'));
        if (lastSlash >= 0 && lastSlash + 1 < span.Length)
        {
            span = span[(lastSlash + 1)..];
        }

        return SanitizeText(span.ToString(), MaxNameLength);
    }

    public static string? SanitizeText(string? value, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(value) || maxLength <= 0)
        {
            return null;
        }

        var scanLimit = Math.Min(value.Length, Math.Max(maxLength * 2, MaxInputTextLength));
        var sb = new StringBuilder(Math.Min(value.Length, maxLength));
        for (var i = 0; i < scanLimit && sb.Length < maxLength; i++)
        {
            var c = value[i];
            if (char.IsControl(c))
            {
                if (c is '\t' or '\r' or '\n')
                {
                    if (sb.Length > 0 && sb[^1] != ' ')
                    {
                        sb.Append(' ');
                    }
                }

                continue;
            }

            sb.Append(c);
        }

        var trimmed = sb.ToString().Trim();
        if (trimmed.Length == 0)
        {
            return null;
        }

        return trimmed.Length <= maxLength ? trimmed : trimmed[..maxLength];
    }

    public static long? ComputeCommittedBytes(ulong commitPages, ulong pageSizeBytes)
    {
        if (pageSizeBytes == 0)
        {
            return null;
        }

        var total = (UInt128)commitPages * pageSizeBytes;
        if (total > (UInt128)long.MaxValue)
        {
            return null;
        }

        return (long)total;
    }

    public static double? ComputeRatePerSecond(long value1, long value2, TimeSpan elapsed)
    {
        if (elapsed <= TimeSpan.Zero || value1 < 0 || value2 < 0 || value2 < value1)
        {
            return null;
        }

        var seconds = elapsed.TotalSeconds;
        if (!double.IsFinite(seconds) || seconds <= 0.0)
        {
            return null;
        }

        var rate = (double)(ulong)(value2 - value1) / seconds;
        if (!double.IsFinite(rate) || rate < 0.0)
        {
            return null;
        }

        return Math.Round(rate, 2, MidpointRounding.AwayFromZero);
    }

    public static double? ComputeRatePerSecondUInt32(uint value1, uint value2, TimeSpan elapsed)
    {
        if (elapsed <= TimeSpan.Zero || value2 < value1)
        {
            return null;
        }

        var seconds = elapsed.TotalSeconds;
        if (!double.IsFinite(seconds) || seconds <= 0.0)
        {
            return null;
        }

        var rate = (double)(value2 - value1) / seconds;
        if (!double.IsFinite(rate) || rate < 0.0)
        {
            return null;
        }

        return Math.Round(rate, 2, MidpointRounding.AwayFromZero);
    }

    public static (double? ReadBytesPerSec, double? WriteBytesPerSec, double? AvgDiskSecPerTransfer) ComputeDiskIoMetrics(
        long bytesRead1,
        long bytesWritten1,
        long readTime1,
        long writeTime1,
        uint readCount1,
        uint writeCount1,
        long bytesRead2,
        long bytesWritten2,
        long readTime2,
        long writeTime2,
        uint readCount2,
        uint writeCount2,
        TimeSpan elapsed)
    {
        if (elapsed <= TimeSpan.Zero)
        {
            return (null, null, null);
        }

        var readRate = ComputeRatePerSecond(bytesRead1, bytesRead2, elapsed);
        var writeRate = ComputeRatePerSecond(bytesWritten1, bytesWritten2, elapsed);

        double? avgSecPerTransfer = null;
        if (readTime1 >= 0 && writeTime1 >= 0 && readTime2 >= readTime1 && writeTime2 >= writeTime1
            && readCount2 >= readCount1 && writeCount2 >= writeCount1)
        {
            var transfers = (ulong)(readCount2 - readCount1) + (ulong)(writeCount2 - writeCount1);
            var totalTimeTicks = (UInt128)(ulong)(readTime2 - readTime1) + (ulong)(writeTime2 - writeTime1);

            if (transfers == 0)
            {
                if (totalTimeTicks == 0)
                {
                    avgSecPerTransfer = 0.0;
                }
            }
            else
            {
                var avgSeconds = ((double)totalTimeTicks / TicksPerSecond) / transfers;
                if (double.IsFinite(avgSeconds) && avgSeconds >= 0.0)
                {
                    avgSecPerTransfer = Math.Round(avgSeconds, 6, MidpointRounding.AwayFromZero);
                }
            }
        }

        return (readRate, writeRate, avgSecPerTransfer);
    }

    public static string? NormalizeDriveLetter(string? rawDrive)
    {
        if (string.IsNullOrWhiteSpace(rawDrive))
        {
            return null;
        }

        var trimmed = rawDrive.Trim();
        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return null;
        }

        if (trimmed.Length == 1 && char.IsAsciiLetter(trimmed[0]))
        {
            return $"{char.ToUpperInvariant(trimmed[0])}:";
        }

        if (trimmed.Length == 2 && char.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':')
        {
            return $"{char.ToUpperInvariant(trimmed[0])}:";
        }

        if (trimmed.Length == 3
            && char.IsAsciiLetter(trimmed[0])
            && trimmed[1] == ':'
            && (trimmed[2] == '\\' || trimmed[2] == '/'))
        {
            return $"{char.ToUpperInvariant(trimmed[0])}:";
        }

        return null;
    }

    public static DateTimeOffset? TryFromWindowsFileTime(
        long fileTime,
        DateTimeOffset? minUtc = null,
        DateTimeOffset? maxUtc = null)
    {
        if (fileTime <= 0 || fileTime > MaxValidFileTimeUtc)
        {
            return null;
        }

        try
        {
            var dt = new DateTimeOffset(DateTime.FromFileTimeUtc(fileTime), TimeSpan.Zero);
            if (minUtc.HasValue && dt < minUtc.Value)
            {
                return null;
            }

            if (maxUtc.HasValue && dt > maxUtc.Value)
            {
                return null;
            }

            return dt;
        }
        catch
        {
            return null;
        }
    }

    public static DateTimeOffset? TryFromUnixSeconds(
        long unixSeconds,
        DateTimeOffset? minUtc = null,
        DateTimeOffset? maxUtc = null)
    {
        if (unixSeconds <= 0)
        {
            return null;
        }

        try
        {
            var dt = DateTimeOffset.FromUnixTimeSeconds(unixSeconds);
            if (minUtc.HasValue && dt < minUtc.Value)
            {
                return null;
            }

            if (maxUtc.HasValue && dt > maxUtc.Value)
            {
                return null;
            }

            return dt;
        }
        catch
        {
            return null;
        }
    }

    public static DateTimeOffset? ComputeLastBootTime(
        long? kernelBootFileTime,
        long? uptimeMs,
        DateTimeOffset utcNow)
    {
        var maxPlausible = utcNow + MaxClockSkewAllowance;

        if (kernelBootFileTime.HasValue)
        {
            var fromKernel = TryFromWindowsFileTime(
                kernelBootFileTime.Value,
                MinPlausibleOsTimestampUtc,
                maxPlausible);
            if (fromKernel.HasValue)
            {
                return fromKernel;
            }
        }

        if (uptimeMs.HasValue && uptimeMs.Value > 0)
        {
            try
            {
                var fromUptime = utcNow - TimeSpan.FromMilliseconds(uptimeMs.Value);
                if (fromUptime >= MinPlausibleOsTimestampUtc && fromUptime <= maxPlausible)
                {
                    return fromUptime;
                }
            }
            catch
            {
                return null;
            }
        }

        return null;
    }

    /// <summary>
    /// Strong three-valued OR over pending-reboot indicator probes:
    /// true if any indicator is true; false only if all indicators are false; otherwise null.
    /// </summary>
    public static bool? EvaluatePendingReboot(ReadOnlySpan<bool?> signals)
    {
        if (signals.IsEmpty)
        {
            return null;
        }

        var hasUnknown = false;
        for (var i = 0; i < signals.Length; i++)
        {
            if (signals[i] == true)
            {
                return true;
            }

            if (signals[i] is null)
            {
                hasUnknown = true;
            }
        }

        return hasUnknown ? null : false;
    }

    public static bool TryExtractKbId(string? text, out string? kbId)
    {
        kbId = null;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        var limit = Math.Min(text.Length, MaxInputTextLength);
        for (var i = 0; i + 2 < limit; i++)
        {
            if ((text[i] != 'K' && text[i] != 'k') || (text[i + 1] != 'B' && text[i + 1] != 'b'))
            {
                continue;
            }

            if (i > 0 && char.IsAsciiLetterOrDigit(text[i - 1]))
            {
                continue;
            }

            var digitStart = i + 2;
            var digitEnd = digitStart;
            while (digitEnd < limit && char.IsAsciiDigit(text[digitEnd]))
            {
                digitEnd++;
            }

            var digitCount = digitEnd - digitStart;
            if (digitCount is < 5 or > 9)
            {
                continue;
            }

            if (digitEnd < limit && char.IsAsciiLetterOrDigit(text[digitEnd]))
            {
                continue;
            }

            kbId = string.Concat("KB", text.AsSpan(digitStart, digitCount));
            return true;
        }

        return false;
    }

    public static DateTimeOffset? TryParseHotfixInstallDate(string? yyyymmdd)
    {
        if (string.IsNullOrWhiteSpace(yyyymmdd))
        {
            return null;
        }

        var trimmed = yyyymmdd.Trim();
        if (trimmed.Length != 8)
        {
            return null;
        }

        if (!DateTimeOffset.TryParseExact(
            trimmed,
            "yyyyMMdd",
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out var parsed))
        {
            return null;
        }

        return parsed >= MinPlausibleOsTimestampUtc ? parsed : null;
    }

    public static (string KbId, DateTimeOffset? InstalledOn)[] SelectRecentHotfixes(
        IEnumerable<(string? RawText, DateTimeOffset? InstalledOn)> candidates,
        int maxCount = MaxRecentHotfixes)
    {
        ArgumentNullException.ThrowIfNull(candidates);

        var cap = ClampLimit(maxCount, 1, MaxRecentHotfixes);
        var byKb = new Dictionary<string, DateTimeOffset?>(StringComparer.OrdinalIgnoreCase);

        foreach (var (rawText, installedOn) in candidates)
        {
            if (!TryExtractKbId(rawText, out var kbId) || kbId is null)
            {
                continue;
            }

            if (!byKb.TryGetValue(kbId, out var existing))
            {
                byKb[kbId] = installedOn;
            }
            else if (installedOn.HasValue && (!existing.HasValue || installedOn.Value > existing.Value))
            {
                byKb[kbId] = installedOn;
            }
        }

        return byKb
            .OrderByDescending(kvp => kvp.Value.HasValue)
            .ThenByDescending(kvp => kvp.Value ?? DateTimeOffset.MinValue)
            .ThenByDescending(kvp => kvp.Key, StringComparer.Ordinal)
            .Take(cap)
            .Select(kvp => (kvp.Key, kvp.Value))
            .ToArray();
    }

    /// <summary>
    /// Strictly matches Windows BugCheck System events: EventID 1001 AND BugCheck provider
    /// (Microsoft-Windows-WER-SystemErrorReporting or classic BugCheck).
    /// EventID 6008 (unexpected shutdown) is explicitly NOT a BugCheck.
    /// </summary>
    public static bool IsBugCheckEvent(int eventId, string? providerName)
    {
        if (eventId != BugCheckEventId || string.IsNullOrWhiteSpace(providerName))
        {
            return false;
        }

        var trimmed = providerName.Trim();
        return string.Equals(trimmed, WerBugCheckProvider, StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, ClassicBugCheckProvider, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Extracts and normalizes a non-zero 32-bit Windows BugCheck stop code (e.g., "0x0000003B")
    /// from untrusted event data text.
    /// </summary>
    public static bool TryExtractBugCheckCode(string? rawEventData, out string? normalizedCode)
    {
        normalizedCode = null;
        if (string.IsNullOrWhiteSpace(rawEventData))
        {
            return false;
        }

        var limit = Math.Min(rawEventData.Length, MaxInputTextLength);
        for (var i = 0; i + 2 < limit; i++)
        {
            if (rawEventData[i] != '0' || (rawEventData[i + 1] != 'x' && rawEventData[i + 1] != 'X'))
            {
                continue;
            }

            if (i > 0 && char.IsAsciiLetterOrDigit(rawEventData[i - 1]))
            {
                continue;
            }

            var hexStart = i + 2;
            var hexEnd = hexStart;
            while (hexEnd < limit && char.IsAsciiHexDigit(rawEventData[hexEnd]))
            {
                hexEnd++;
            }

            var hexLength = hexEnd - hexStart;
            if (hexLength is < 1 or > 8)
            {
                continue;
            }

            if (hexEnd < limit && char.IsAsciiLetterOrDigit(rawEventData[hexEnd]))
            {
                continue;
            }

            var hexSpan = rawEventData.AsSpan(hexStart, hexLength);
            if (uint.TryParse(hexSpan, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var stopCode)
                && stopCode != 0)
            {
                normalizedCode = $"0x{stopCode:X8}";
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Strong three-valued OR over dump existence checks:
    /// true if any check confirmed a dump file exists; false only if all checks confirmed absence; otherwise null.
    /// </summary>
    public static bool? EvaluateDumpPresence(ReadOnlySpan<bool?> probeResults)
        => EvaluatePendingReboot(probeResults);

    /// <summary>
    /// Resolves a configured Windows CrashControl dump path while rejecting UNC paths,
    /// directory traversal, unexpanded environment variables, and non-local paths.
    /// </summary>
    public static string? ResolveSafeDumpPath(string? configuredPath, string? windowsDirectory)
    {
        if (string.IsNullOrWhiteSpace(configuredPath))
        {
            return null;
        }

        var raw = configuredPath.Trim();
        if (raw.Length > MaxLocalPathLength)
        {
            return null;
        }

        for (var i = 0; i < raw.Length; i++)
        {
            if (char.IsControl(raw[i]))
            {
                return null;
            }
        }

        var resolved = raw;
        if (!string.IsNullOrWhiteSpace(windowsDirectory))
        {
            var winDir = windowsDirectory.Trim().TrimEnd('\\', '/');
            resolved = resolved
                .Replace("%SystemRoot%", winDir, StringComparison.OrdinalIgnoreCase)
                .Replace("%WINDIR%", winDir, StringComparison.OrdinalIgnoreCase);
        }

        if (resolved.Contains('%', StringComparison.Ordinal) || resolved.Length > MaxLocalPathLength)
        {
            return null;
        }

        resolved = resolved.Replace('/', '\\');

        // Must be a local drive-rooted path (e.g., C:\Windows\MEMORY.DMP), never UNC or device path.
        if (resolved.Length < 4
            || !char.IsAsciiLetter(resolved[0])
            || resolved[1] != ':'
            || resolved[2] != '\\')
        {
            return null;
        }

        var remainder = resolved[3..];
        if (remainder.Length == 0 || remainder.Contains(':', StringComparison.Ordinal))
        {
            return null;
        }

        var segments = remainder.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            return null;
        }

        foreach (var segment in segments)
        {
            if (segment is "." or "..")
            {
                return null;
            }

            for (var i = 0; i < segment.Length; i++)
            {
                var c = segment[i];
                if (c is '<' or '>' or '"' or '|' or '?' or '*' || char.IsControl(c))
                {
                    return null;
                }
            }
        }

        var normalized = $"{char.ToUpperInvariant(resolved[0])}:\\{string.Join('\\', segments)}";
        return normalized.Length <= MaxLocalPathLength ? normalized : null;
    }

    public static string? MapWin32ServiceState(uint state) =>
        state switch
        {
            1 => "Stopped",
            2 => "StartPending",
            3 => "StopPending",
            4 => "Running",
            5 => "ContinuePending",
            6 => "PausePending",
            7 => "Paused",
            _ => null,
        };

    public static string? MapWin32ServiceStartType(uint startType, bool delayedAutoStart = false) =>
        startType switch
        {
            0 => "Boot",
            1 => "System",
            2 => delayedAutoStart ? "AutomaticDelayedStart" : "Automatic",
            3 => "Manual",
            4 => "Disabled",
            _ => null,
        };
}
