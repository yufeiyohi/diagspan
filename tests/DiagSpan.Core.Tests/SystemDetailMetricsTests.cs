using DiagSpan.Core.Overview;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class SystemDetailMetricsTests
{
    [Theory]
    [InlineData(-100, 50)]
    [InlineData(0, 50)]
    [InlineData(49, 50)]
    [InlineData(50, 50)]
    [InlineData(250, 250)]
    [InlineData(1000, 1000)]
    [InlineData(5000, 1000)]
    public void ClampSampleDuration_EnforcesBounds(int inputMs, int expectedMs)
    {
        var actual = SystemDetailMetrics.ClampSampleDuration(TimeSpan.FromMilliseconds(inputMs));
        Assert.Equal(TimeSpan.FromMilliseconds(expectedMs), actual);
    }

    [Theory]
    [InlineData(-5, 1, 64, 1)]
    [InlineData(0, 1, 64, 1)]
    [InlineData(25, 1, 64, 25)]
    [InlineData(100, 1, 64, 64)]
    public void ClampLimit_EnforcesRange(int requested, int min, int max, int expected)
    {
        Assert.Equal(expected, SystemDetailMetrics.ClampLimit(requested, min, max));
    }

    [Fact]
    public void ComputeCoreCpuUsagePercent_ComputesValidPercentageWithWindowsKernelIncludesIdleSemantics()
    {
        // Windows KernelTime includes IdleTime:
        // idleDelta = 600, kernelDelta = 800, userDelta = 200 -> total = 1000, busy = 400 -> 40.0%
        var usage = SystemDetailMetrics.ComputeCoreCpuUsagePercent(
            idle1: 1_000, kernel1: 2_000, user1: 500,
            idle2: 1_600, kernel2: 2_800, user2: 700);

        Assert.Equal(40.0, usage);
    }

    [Fact]
    public void ComputeCoreCpuUsagePercent_HandlesZeroAndFullUtilization()
    {
        var idle = SystemDetailMetrics.ComputeCoreCpuUsagePercent(
            idle1: 100, kernel1: 100, user1: 0,
            idle2: 600, kernel2: 600, user2: 0);
        Assert.Equal(0.0, idle);

        var full = SystemDetailMetrics.ComputeCoreCpuUsagePercent(
            idle1: 100, kernel1: 200, user1: 50,
            idle2: 100, kernel2: 400, user2: 350);
        Assert.Equal(100.0, full);
    }

    [Theory]
    [InlineData(200, 300, 100, 150, 400, 200)] // idle regression
    [InlineData(100, 400, 100, 150, 300, 200)] // kernel regression
    [InlineData(100, 300, 200, 150, 400, 150)] // user regression
    [InlineData(100, 300, 100, 100, 300, 100)] // zero total delta
    [InlineData(100, 300, 100, 500, 400, 200)] // idleDelta (400) > total (200)
    [InlineData(-1, 300, 100, 100, 400, 200)]  // negative sample
    public void ComputeCoreCpuUsagePercent_ReturnsNullOnInvalidOrWrappedCounters(
        long idle1, long kernel1, long user1,
        long idle2, long kernel2, long user2)
    {
        var usage = SystemDetailMetrics.ComputeCoreCpuUsagePercent(
            idle1, kernel1, user1, idle2, kernel2, user2);

        Assert.Null(usage);
    }

    [Fact]
    public void ComputePerCoreCpuUsagePercent_ReturnsNullIfAnyCoreInvalid_NeverSubstitutesZero()
    {
        (long Idle, long Kernel, long User)[] s1 =
        [
            (100, 200, 50),
            (500, 600, 100),
        ];
        (long Idle, long Kernel, long User)[] s2 =
        [
            (150, 300, 100), // valid: total=150, idle=50 -> 66.67%
            (400, 700, 150), // invalid: idle regressed
        ];

        Assert.Null(SystemDetailMetrics.ComputePerCoreCpuUsagePercent(s1, s2));
        Assert.Null(SystemDetailMetrics.ComputeOverallCpuUsageFromCores(s1, s2));
    }

    [Fact]
    public void ComputePerCoreCpuUsagePercent_ReturnsNullOnEmptyOrMismatchedCoreCounts()
    {
        (long Idle, long Kernel, long User)[] empty = [];
        (long Idle, long Kernel, long User)[] one = [(100, 200, 50)];
        (long Idle, long Kernel, long User)[] two = [(150, 300, 100), (150, 300, 100)];

        Assert.Null(SystemDetailMetrics.ComputePerCoreCpuUsagePercent(empty, empty));
        Assert.Null(SystemDetailMetrics.ComputePerCoreCpuUsagePercent(one, two));
    }

    [Fact]
    public void ComputePerCoreCpuUsagePercent_ComputesAllCoresAndRespectsMaxCoresCap()
    {
        (long Idle, long Kernel, long User)[] s1 =
        [
            (100, 200, 0),
            (100, 200, 0),
            (100, 200, 0),
        ];
        (long Idle, long Kernel, long User)[] s2 =
        [
            (150, 300, 0), // 50%
            (125, 300, 0), // 75%
            (200, 300, 0), // 0%
        ];

        var perCore = SystemDetailMetrics.ComputePerCoreCpuUsagePercent(s1, s2, maxCores: 2);
        Assert.NotNull(perCore);
        Assert.Equal([50.0, 75.0], perCore);

        var overall = SystemDetailMetrics.ComputeOverallCpuUsageFromCores(s1, s2, maxCores: 3);
        Assert.Equal(41.67, overall);
    }

    [Fact]
    public void ComputeProcessCpuPercent_ComputesNormalizedMultiCoreUsage()
    {
        // 250ms CPU time (2_500_000 * 100ns) over 500ms elapsed across 2 logical cores = 25.0%
        var cpu = SystemDetailMetrics.ComputeProcessCpuPercent(
            createTime1: 133_500_000_000_000_000L, kernel1: 1_000_000, user1: 2_000_000,
            createTime2: 133_500_000_000_000_000L, kernel2: 2_000_000, user2: 3_500_000,
            elapsed: TimeSpan.FromMilliseconds(500),
            logicalProcessorCount: 2);

        Assert.Equal(25.0, cpu);
    }

    [Fact]
    public void ComputeProcessCpuPercent_ReturnsZeroForMatchedIdleProcess()
    {
        var cpu = SystemDetailMetrics.ComputeProcessCpuPercent(
            createTime1: 133_500_000_000_000_000L, kernel1: 1_000_000, user1: 2_000_000,
            createTime2: 133_500_000_000_000_000L, kernel2: 1_000_000, user2: 2_000_000,
            elapsed: TimeSpan.FromMilliseconds(250),
            logicalProcessorCount: 4);

        Assert.Equal(0.0, cpu);
    }

    [Fact]
    public void ComputeProcessCpuPercent_ReturnsNullOnPidReuse_DifferentCreateTime()
    {
        var cpu = SystemDetailMetrics.ComputeProcessCpuPercent(
            createTime1: 133_500_000_000_000_000L, kernel1: 1_000_000, user1: 2_000_000,
            createTime2: 133_500_000_000_000_001L, kernel2: 2_000_000, user2: 3_000_000,
            elapsed: TimeSpan.FromMilliseconds(250),
            logicalProcessorCount: 4);

        Assert.Null(cpu);
    }

    [Fact]
    public void ComputeProcessCpuPercent_ReturnsNullOnInvalidBoundsAndClampsJitterTo100()
    {
        const long createTime = 133_500_000_000_000_000L;

        // Zero elapsed
        Assert.Null(SystemDetailMetrics.ComputeProcessCpuPercent(
            createTime, 100, 100, createTime, 200, 200, TimeSpan.Zero, 4));
        // Zero processors
        Assert.Null(SystemDetailMetrics.ComputeProcessCpuPercent(
            createTime, 100, 100, createTime, 200, 200, TimeSpan.FromMilliseconds(250), 0));
        // Regression
        Assert.Null(SystemDetailMetrics.ComputeProcessCpuPercent(
            createTime, 300, 100, createTime, 200, 200, TimeSpan.FromMilliseconds(250), 4));

        // Slight overshoot clamps to 100
        var clamped = SystemDetailMetrics.ComputeProcessCpuPercent(
            createTime, 0, 0, createTime, 6_000_000, 0, TimeSpan.FromMilliseconds(250), 2);
        Assert.Equal(100.0, clamped);
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\svchost.exe", "svchost.exe")]
    [InlineData("/usr/bin/app\r\n", "app")]
    [InlineData("   ", null)]
    [InlineData(null, null)]
    public void SanitizeProcessName_StripsPathsAndControlChars(string? input, string? expected)
    {
        Assert.Equal(expected, SystemDetailMetrics.SanitizeProcessName(input));
    }

    [Fact]
    public void ComputeCommittedBytes_ValidatesPageSizeAndOverflow()
    {
        Assert.Equal(4096L * 1024L, SystemDetailMetrics.ComputeCommittedBytes(1024, 4096));
        Assert.Null(SystemDetailMetrics.ComputeCommittedBytes(1024, 0));
        Assert.Null(SystemDetailMetrics.ComputeCommittedBytes(ulong.MaxValue, 4096));
    }

    [Fact]
    public void ComputeRatePerSecond_HandlesValidZeroAndInvalidBounds()
    {
        Assert.Equal(200.0, SystemDetailMetrics.ComputeRatePerSecond(100, 150, TimeSpan.FromMilliseconds(250)));
        Assert.Equal(0.0, SystemDetailMetrics.ComputeRatePerSecond(100, 100, TimeSpan.FromMilliseconds(250)));
        Assert.Null(SystemDetailMetrics.ComputeRatePerSecond(150, 100, TimeSpan.FromMilliseconds(250)));
        Assert.Null(SystemDetailMetrics.ComputeRatePerSecond(-1, 100, TimeSpan.FromMilliseconds(250)));
        Assert.Null(SystemDetailMetrics.ComputeRatePerSecond(100, 200, TimeSpan.Zero));
        Assert.Equal(40.0, SystemDetailMetrics.ComputeRatePerSecondUInt32(10, 20, TimeSpan.FromMilliseconds(250)));
        Assert.Null(SystemDetailMetrics.ComputeRatePerSecondUInt32(20, 10, TimeSpan.FromMilliseconds(250)));
    }

    [Fact]
    public void ComputeDiskIoMetrics_ComputesRatesAndAvgSecPerTransfer()
    {
        // Over 0.5s: 5000 read bytes (10000 B/s), 10000 write bytes (20000 B/s),
        // 4 transfers taking 20ms total (200_000 * 100ns) -> 0.005 s/transfer
        var metrics = SystemDetailMetrics.ComputeDiskIoMetrics(
            bytesRead1: 1_000, bytesWritten1: 2_000, readTime1: 100_000, writeTime1: 50_000, readCount1: 10, writeCount1: 20,
            bytesRead2: 6_000, bytesWritten2: 12_000, readTime2: 200_000, writeTime2: 150_000, readCount2: 12, writeCount2: 22,
            elapsed: TimeSpan.FromMilliseconds(500));

        Assert.Equal(10_000.0, metrics.ReadBytesPerSec);
        Assert.Equal(20_000.0, metrics.WriteBytesPerSec);
        Assert.Equal(0.005, metrics.AvgDiskSecPerTransfer);
    }

    [Fact]
    public void ComputeDiskIoMetrics_HandlesZeroTransfersAndRejectsInconsistentOrWrappedSamples()
    {
        var idle = SystemDetailMetrics.ComputeDiskIoMetrics(
            1_000, 2_000, 100_000, 50_000, 10, 20,
            1_000, 2_000, 100_000, 50_000, 10, 20,
            TimeSpan.FromMilliseconds(500));
        Assert.Equal(0.0, idle.ReadBytesPerSec);
        Assert.Equal(0.0, idle.WriteBytesPerSec);
        Assert.Equal(0.0, idle.AvgDiskSecPerTransfer);

        // Positive transfer time with 0 transfer count is inconsistent -> null
        var inconsistent = SystemDetailMetrics.ComputeDiskIoMetrics(
            1_000, 2_000, 100_000, 50_000, 10, 20,
            1_000, 2_000, 200_000, 50_000, 10, 20,
            TimeSpan.FromMilliseconds(500));
        Assert.Null(inconsistent.AvgDiskSecPerTransfer);

        // Regressed read bytes -> null (not 0)
        var regressed = SystemDetailMetrics.ComputeDiskIoMetrics(
            5_000, 2_000, 100_000, 50_000, 10, 20,
            1_000, 2_000, 100_000, 50_000, 10, 20,
            TimeSpan.FromMilliseconds(500));
        Assert.Null(regressed.ReadBytesPerSec);
        Assert.Equal(0.0, regressed.WriteBytesPerSec);
    }

    [Theory]
    [InlineData(@"c:\", "C:")]
    [InlineData("D:", "D:")]
    [InlineData("e", "E:")]
    [InlineData(@"\\server\share", null)]
    [InlineData("1:", null)]
    [InlineData("CD:", null)]
    [InlineData("", null)]
    public void NormalizeDriveLetter_AllowsOnlyLocalDriveLetters(string input, string? expected)
    {
        Assert.Equal(expected, SystemDetailMetrics.NormalizeDriveLetter(input));
    }

    [Fact]
    public void ComputeLastBootTime_UsesKernelFileTimeOrFallsBackToUptimeWithinBounds()
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var expectedBoot = now - TimeSpan.FromHours(5);

        var fromKernel = SystemDetailMetrics.ComputeLastBootTime(
            expectedBoot.ToFileTime(),
            uptimeMs: 1_000,
            utcNow: now);
        Assert.Equal(expectedBoot, fromKernel);

        var fromUptime = SystemDetailMetrics.ComputeLastBootTime(
            kernelBootFileTime: 0,
            uptimeMs: (long)TimeSpan.FromHours(2).TotalMilliseconds,
            utcNow: now);
        Assert.Equal(now - TimeSpan.FromHours(2), fromUptime);

        Assert.Null(SystemDetailMetrics.ComputeLastBootTime(0, -1, now));
        Assert.Null(SystemDetailMetrics.ComputeLastBootTime((now + TimeSpan.FromHours(1)).ToFileTime(), null, now));
    }

    [Fact]
    public void EvaluatePendingReboot_UsesThreeValuedLogicNeverTreatingAccessFailureAsFalse()
    {
        Assert.True(SystemDetailMetrics.EvaluatePendingReboot([false, null, true]));
        Assert.False(SystemDetailMetrics.EvaluatePendingReboot([false, false, false]));
        Assert.Null(SystemDetailMetrics.EvaluatePendingReboot([false, null, false]));
        Assert.Null(SystemDetailMetrics.EvaluatePendingReboot([null, null]));
        Assert.Null(SystemDetailMetrics.EvaluatePendingReboot([]));
    }

    [Fact]
    public void SelectRecentHotfixes_ExtractsDeduplicatesSortsAndCapsAtTen()
    {
        var t1 = new DateTimeOffset(2026, 1, 10, 0, 0, 0, TimeSpan.Zero);
        var t2 = new DateTimeOffset(2026, 2, 10, 0, 0, 0, TimeSpan.Zero);
        var candidates = new List<(string? RawText, DateTimeOffset? InstalledOn)>
        {
            ("Package_for_KB5044284~31bf3856ad364e35~amd64~~26100.2033.1.14", t1),
            ("Package_1_for_kb5044284~31bf3856ad364e35~amd64~~26100.2033.1.14", t2), // duplicate newer date
            ("NotAKbPackage_KB123", t2), // too short
            ("Package_for_KB500000000000", t2), // too long
            ("Package_for_KB5010001~amd64", null), // valid KB without date -> sorted last
        };

        for (var i = 0; i < 12; i++)
        {
            candidates.Add(($"Package_for_KB50200{i:D2}~amd64", t1.AddDays(i)));
        }

        var selected = SystemDetailMetrics.SelectRecentHotfixes(candidates, maxCount: 10);

        Assert.Equal(10, selected.Length);
        Assert.Equal("KB5044284", selected[0].KbId);
        Assert.Equal(t2, selected[0].InstalledOn);
        Assert.Equal("KB5020011", selected[1].KbId);
        Assert.DoesNotContain(selected, x => x.KbId == "KB5010001");
    }

    [Theory]
    [InlineData(1001, "Microsoft-Windows-WER-SystemErrorReporting", true)]
    [InlineData(1001, "microsoft-windows-wer-systemerrorreporting", true)]
    [InlineData(1001, "  BugCheck  ", true)]
    [InlineData(1001, "Windows Error Reporting", false)]
    [InlineData(1001, "EventLog", false)]
    [InlineData(1001, "Microsoft-Windows-Kernel-Power", false)]
    [InlineData(1001, "", false)]
    [InlineData(1001, null, false)]
    [InlineData(6008, "EventLog", false)]
    [InlineData(6008, "Microsoft-Windows-WER-SystemErrorReporting", false)]
    [InlineData(6008, "BugCheck", false)]
    [InlineData(41, "Microsoft-Windows-Kernel-Power", false)]
    public void IsBugCheckEvent_RequiresEventId1001AndBugCheckProvider_Rejects6008(
        int eventId,
        string? providerName,
        bool expected)
    {
        Assert.Equal(expected, SystemDetailMetrics.IsBugCheckEvent(eventId, providerName));
    }

    [Theory]
    [InlineData("0x0000003b (0x00000000c0000005, 0xfffff80012345678, 0x0, 0x0)", true, "0x0000003B")]
    [InlineData("0xef", true, "0x000000EF")]
    [InlineData("The bugcheck was: 0x00000133 (0x1, 0x2, 0x3, 0x4).", true, "0x00000133")]
    [InlineData("0x00000000", false, null)]
    [InlineData("0x123456789", false, null)]
    [InlineData("prefix0x0000003b", false, null)]
    [InlineData("no hex code here", false, null)]
    [InlineData("", false, null)]
    [InlineData(null, false, null)]
    public void TryExtractBugCheckCode_ParsesAndNormalizesValidNonZeroStopCodes(
        string? raw,
        bool expectedOk,
        string? expectedCode)
    {
        var ok = SystemDetailMetrics.TryExtractBugCheckCode(raw, out var code);
        Assert.Equal(expectedOk, ok);
        Assert.Equal(expectedCode, code);
    }

    [Fact]
    public void EvaluateDumpPresence_UsesThreeValuedLogic()
    {
        Assert.True(SystemDetailMetrics.EvaluateDumpPresence([null, true]));
        Assert.False(SystemDetailMetrics.EvaluateDumpPresence([false, false]));
        Assert.Null(SystemDetailMetrics.EvaluateDumpPresence([false, null]));
        Assert.Null(SystemDetailMetrics.EvaluateDumpPresence([null]));
        Assert.Null(SystemDetailMetrics.EvaluateDumpPresence([]));
    }

    [Theory]
    [InlineData(@"%SystemRoot%\MEMORY.DMP", @"C:\Windows", @"C:\Windows\MEMORY.DMP")]
    [InlineData(@"%WINDIR%\Minidump", @"C:\Windows", @"C:\Windows\Minidump")]
    [InlineData(@"D:\CrashDumps\MEMORY.DMP", @"C:\Windows", @"D:\CrashDumps\MEMORY.DMP")]
    [InlineData(@"\\attacker\share\MEMORY.DMP", @"C:\Windows", null)]
    [InlineData(@"%SystemRoot%\..\secret.dmp", @"C:\Windows", null)]
    [InlineData(@"%TEMP%\MEMORY.DMP", @"C:\Windows", null)]
    [InlineData(@"Minidump", @"C:\Windows", null)]
    [InlineData("", @"C:\Windows", null)]
    public void ResolveSafeDumpPath_OnlyAllowsSafeLocalPaths(
        string configuredPath,
        string windowsDir,
        string? expected)
    {
        Assert.Equal(expected, SystemDetailMetrics.ResolveSafeDumpPath(configuredPath, windowsDir));
    }

    [Theory]
    [InlineData(1u, "Stopped")]
    [InlineData(4u, "Running")]
    [InlineData(7u, "Paused")]
    [InlineData(0u, null)]
    [InlineData(99u, null)]
    public void MapWin32ServiceState_MapsKnownValuesAndReturnsNullForUnknown(uint state, string? expected)
    {
        Assert.Equal(expected, SystemDetailMetrics.MapWin32ServiceState(state));
    }

    [Theory]
    [InlineData(0u, false, "Boot")]
    [InlineData(1u, false, "System")]
    [InlineData(2u, false, "Automatic")]
    [InlineData(2u, true, "AutomaticDelayedStart")]
    [InlineData(3u, false, "Manual")]
    [InlineData(4u, false, "Disabled")]
    [InlineData(99u, false, null)]
    public void MapWin32ServiceStartType_MapsKnownValuesAndReturnsNullForUnknown(
        uint startType,
        bool delayed,
        string? expected)
    {
        Assert.Equal(expected, SystemDetailMetrics.MapWin32ServiceStartType(startType, delayed));
    }

    [Fact]
    public void TryFromWindowsFileTime_AndUnixSeconds_RejectInvalidAndOutOfBoundsValues()
    {
        var min = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var valid = new DateTimeOffset(2025, 5, 1, 8, 30, 0, TimeSpan.Zero);

        Assert.Equal(valid, SystemDetailMetrics.TryFromWindowsFileTime(valid.ToFileTime(), min));
        Assert.Null(SystemDetailMetrics.TryFromWindowsFileTime(0, min));
        Assert.Null(SystemDetailMetrics.TryFromWindowsFileTime(-100, min));
        Assert.Null(SystemDetailMetrics.TryFromWindowsFileTime(long.MaxValue, min));

        Assert.Equal(valid, SystemDetailMetrics.TryFromUnixSeconds(valid.ToUnixTimeSeconds(), min));
        Assert.Null(SystemDetailMetrics.TryFromUnixSeconds(0, min));
        Assert.Null(SystemDetailMetrics.TryFromUnixSeconds(-1, min));
        Assert.Null(SystemDetailMetrics.TryFromUnixSeconds(new DateTimeOffset(1999, 12, 31, 0, 0, 0, TimeSpan.Zero).ToUnixTimeSeconds(), min));
    }

    [Fact]
    public void TryParseHotfixInstallDate_AndSanitizeText_EnforceBounds()
    {
        Assert.Equal(
            new DateTimeOffset(2026, 3, 15, 0, 0, 0, TimeSpan.Zero),
            SystemDetailMetrics.TryParseHotfixInstallDate("20260315"));
        Assert.Null(SystemDetailMetrics.TryParseHotfixInstallDate("19991231"));
        Assert.Null(SystemDetailMetrics.TryParseHotfixInstallDate("2026-03-15"));
        Assert.Null(SystemDetailMetrics.TryParseHotfixInstallDate(null));

        Assert.Equal("abc def", SystemDetailMetrics.SanitizeText("  abc\r\n\tdef\0  ", 32));
        Assert.Equal("12345", SystemDetailMetrics.SanitizeText("1234567890", 5));
        Assert.Null(SystemDetailMetrics.SanitizeText("\0\r\n", 10));

        // Oversized untrusted event string beyond MaxInputTextLength must not scan past cap.
        var padded = new string(' ', SystemDetailMetrics.MaxInputTextLength + 10) + "0x0000003B";
        Assert.False(SystemDetailMetrics.TryExtractBugCheckCode(padded, out _));
    }
}
