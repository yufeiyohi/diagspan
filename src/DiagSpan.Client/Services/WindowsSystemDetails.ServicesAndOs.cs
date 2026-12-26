using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using DiagSpan.Core.Overview;
using Microsoft.Win32;

namespace DiagSpan.Client.Services;

public static partial class WindowsSystemDetails
{
    private const int MaxServiceEnumBufferBytes = 4 * 1024 * 1024;
    private const int MaxServiceConfigBufferBytes = 16 * 1024;
    private const int InitialEventRenderBufferBytes = 512;
    private const int MaxEventRenderBufferBytes = 8192;
    private const uint BugCheckEventNextTimeoutMs = 500;
    private const int CbsPackageStateInstalled = 0x70;

    private const string CurrentVersionSubKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    private const string CbsBaseSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing";
    private const string CbsPackagesSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages";
    private const string WindowsUpdateRebootSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired";
    private const string SessionManagerSubKey = @"SYSTEM\CurrentControlSet\Control\Session Manager";
    private const string ActiveComputerNameSubKey = @"SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName";
    private const string PendingComputerNameSubKey = @"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName";
    private const string CrashControlSubKey = @"SYSTEM\CurrentControlSet\Control\CrashControl";

    // Strictly query Event ID 1001 from BugCheck providers only; Event ID 6008 is NOT a BugCheck.
    private const string BugCheckEventQuery =
        "*[System[(EventID=1001) and Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting' or @Name='BugCheck']]]";

    private static readonly string[] BugCheckRenderPaths =
    [
        "Event/System/EventID",
        "Event/System/Provider/@Name",
        "Event/System/TimeCreated/@SystemTime",
        "Event/EventData/Data[1]",
    ];

    private static RawServiceCollection? CollectServices(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var scm = OpenSCManagerW(null, null, ScManagerConnect | ScManagerEnumerateService);
        if (scm == IntPtr.Zero)
        {
            return null;
        }

        var enumBuffer = IntPtr.Zero;
        var configBuffer = IntPtr.Zero;
        try
        {
            uint bytesNeeded = 0;
            uint servicesReturned = 0;
            uint resumeHandle = 0;

            EnumServicesStatusExW(
                scm,
                ScEnumProcessInfo,
                ServiceWin32,
                ServiceStateAll,
                IntPtr.Zero,
                0,
                out bytesNeeded,
                out servicesReturned,
                ref resumeHandle,
                null);

            var initialError = Marshal.GetLastWin32Error();
            if (initialError != ErrorMoreData && initialError != 0)
            {
                return null;
            }

            if (bytesNeeded == 0 || bytesNeeded > MaxServiceEnumBufferBytes)
            {
                return null;
            }

            var allocatedSize = 0;
            var requestedSize = (int)bytesNeeded;
            var succeeded = false;

            for (var attempt = 0; attempt < 3; attempt++)
            {
                ct.ThrowIfCancellationRequested();

                if (requestedSize <= 0 || requestedSize > MaxServiceEnumBufferBytes)
                {
                    return null;
                }

                ReallocateHGlobal(ref enumBuffer, ref allocatedSize, requestedSize);
                resumeHandle = 0;

                if (EnumServicesStatusExW(
                    scm,
                    ScEnumProcessInfo,
                    ServiceWin32,
                    ServiceStateAll,
                    enumBuffer,
                    (uint)allocatedSize,
                    out bytesNeeded,
                    out servicesReturned,
                    ref resumeHandle,
                    null))
                {
                    succeeded = true;
                    break;
                }

                var err = Marshal.GetLastWin32Error();
                if (err == ErrorMoreData && bytesNeeded > 0)
                {
                    var nextSize = (long)allocatedSize + bytesNeeded;
                    if (nextSize > MaxServiceEnumBufferBytes)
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

            var structSize = Marshal.SizeOf<ENUM_SERVICE_STATUS_PROCESSW>();
            var scanCount = (int)Math.Min(servicesReturned, (uint)SystemDetailMetrics.MaxServicesScanned);
            var truncated = servicesReturned > (uint)scanCount;
            var rawEntries = new List<RawServiceEntry>(Math.Min(scanCount, SystemDetailMetrics.MaxServicesReturned));

            var configBufferSize = 0;
            ReallocateHGlobal(ref configBuffer, ref configBufferSize, 2048);

            for (var i = 0; i < scanCount; i++)
            {
                if ((i & 31) == 0)
                {
                    ct.ThrowIfCancellationRequested();
                }

                var entryPtr = IntPtr.Add(enumBuffer, i * structSize);
                var entry = Marshal.PtrToStructure<ENUM_SERVICE_STATUS_PROCESSW>(entryPtr);

                var rawName = entry.lpServiceName != IntPtr.Zero ? Marshal.PtrToStringUni(entry.lpServiceName) : null;
                var name = SystemDetailMetrics.SanitizeText(rawName, SystemDetailMetrics.MaxNameLength);
                if (name is null)
                {
                    continue;
                }

                var rawDisplay = entry.lpDisplayName != IntPtr.Zero ? Marshal.PtrToStringUni(entry.lpDisplayName) : null;
                var displayName = SystemDetailMetrics.SanitizeText(rawDisplay, SystemDetailMetrics.MaxDisplayNameLength);
                var status = SystemDetailMetrics.MapWin32ServiceState(entry.ServiceStatusProcess.dwCurrentState);
                var startType = TryReadServiceStartType(scm, rawName!, ref configBuffer, ref configBufferSize);

                rawEntries.Add(new RawServiceEntry(name, displayName, status, startType));
            }

            rawEntries.Sort(static (a, b) => StringComparer.OrdinalIgnoreCase.Compare(a.Name, b.Name));

            var cap = Math.Min(rawEntries.Count, SystemDetailMetrics.MaxServicesReturned);
            if (cap == 0)
            {
                return null;
            }

            if (rawEntries.Count > cap)
            {
                truncated = true;
            }

            var finalEntries = new RawServiceEntry[cap];
            for (var i = 0; i < cap; i++)
            {
                finalEntries[i] = rawEntries[i];
            }

            return new RawServiceCollection(finalEntries, truncated);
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
            if (configBuffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(configBuffer);
            }

            if (enumBuffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(enumBuffer);
            }

            CloseServiceHandle(scm);
        }
    }

    private static string? TryReadServiceStartType(
        IntPtr scm,
        string serviceName,
        ref IntPtr configBuffer,
        ref int configBufferSize)
    {
        var svc = OpenServiceW(scm, serviceName, ServiceQueryConfig);
        if (svc == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            if (!QueryServiceConfigW(svc, configBuffer, (uint)configBufferSize, out var bytesNeeded))
            {
                var err = Marshal.GetLastWin32Error();
                if (err != ErrorInsufficientBuffer || bytesNeeded == 0 || bytesNeeded > MaxServiceConfigBufferBytes)
                {
                    return null;
                }

                ReallocateHGlobal(ref configBuffer, ref configBufferSize, (int)bytesNeeded);

                if (!QueryServiceConfigW(svc, configBuffer, (uint)configBufferSize, out _))
                {
                    return null;
                }
            }

            // Read ONLY dwStartType; never read binary path or service account identity.
            var config = Marshal.PtrToStructure<QUERY_SERVICE_CONFIGW>(configBuffer);
            var delayed = false;
            if (config.dwStartType == ServiceAutoStart)
            {
                delayed = TryReadDelayedAutoStart(svc);
            }

            return SystemDetailMetrics.MapWin32ServiceStartType(config.dwStartType, delayed);
        }
        catch
        {
            return null;
        }
        finally
        {
            CloseServiceHandle(svc);
        }
    }

    private static bool TryReadDelayedAutoStart(IntPtr serviceHandle)
    {
        var size = Marshal.SizeOf<SERVICE_DELAYED_AUTO_START_INFO>();
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!QueryServiceConfig2W(
                serviceHandle,
                ServiceConfigDelayedAutoStartInfo,
                buffer,
                (uint)size,
                out _))
            {
                return false;
            }

            var info = Marshal.PtrToStructure<SERVICE_DELAYED_AUTO_START_INFO>(buffer);
            return info.fDelayedAutostart;
        }
        catch
        {
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static RawOsInfo? CollectOsInfo(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var utcNow = DateTimeOffset.UtcNow;
        var installDate = TryReadOsInstallDate(utcNow);
        ct.ThrowIfCancellationRequested();

        var lastBootTime = TryReadLastBootTime(utcNow);
        ct.ThrowIfCancellationRequested();

        var pendingReboot = TryReadPendingReboot();
        ct.ThrowIfCancellationRequested();

        var (hotfixes, hotfixesTruncated) = TryReadRecentHotfixes(ct);

        if (installDate is null && lastBootTime is null && pendingReboot is null && hotfixes is null)
        {
            return null;
        }

        return new RawOsInfo(installDate, lastBootTime, pendingReboot, hotfixes, hotfixesTruncated);
    }

    private static DateTimeOffset? TryReadOsInstallDate(DateTimeOffset utcNow)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(CurrentVersionSubKey, writable: false);
            if (key is null)
            {
                return null;
            }

            var minUtc = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
            var maxUtc = utcNow + TimeSpan.FromDays(1);

            if (key.GetValue("InstallTime") is long fileTime)
            {
                var parsed = SystemDetailMetrics.TryFromWindowsFileTime(fileTime, minUtc, maxUtc);
                if (parsed.HasValue)
                {
                    return parsed;
                }
            }

            var rawInstallDate = key.GetValue("InstallDate");
            long? unixSeconds = rawInstallDate switch
            {
                int i => unchecked((uint)i),
                long l => l,
                uint u => u,
                _ => null,
            };

            if (unixSeconds.HasValue)
            {
                return SystemDetailMetrics.TryFromUnixSeconds(unixSeconds.Value, minUtc, maxUtc);
            }

            return null;
        }
        catch
        {
            return null;
        }
    }

    private static DateTimeOffset? TryReadLastBootTime(DateTimeOffset utcNow)
    {
        long? kernelBootFileTime = null;
        var bufferSize = Marshal.SizeOf<SYSTEM_TIMEOFDAY_INFORMATION>();
        var buffer = IntPtr.Zero;
        try
        {
            buffer = Marshal.AllocHGlobal(bufferSize);
            var status = NtQuerySystemInformation(
                SystemTimeOfDayInformation,
                buffer,
                (uint)bufferSize,
                out var returnLength);
            if (status >= 0 && returnLength >= 8)
            {
                kernelBootFileTime = Marshal.ReadInt64(buffer, 0);
            }
        }
        catch
        {
            kernelBootFileTime = null;
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        long? uptimeMs = null;
        try
        {
            var ticks = Environment.TickCount64;
            if (ticks > 0)
            {
                uptimeMs = ticks;
            }
        }
        catch
        {
        }

        return SystemDetailMetrics.ComputeLastBootTime(kernelBootFileTime, uptimeMs, utcNow);
    }

    private static bool? TryReadPendingReboot()
    {
        Span<bool?> signals = stackalloc bool?[4];
        signals[0] = CheckCbsPendingReboot();
        signals[1] = CheckWindowsUpdateRebootRequired();
        signals[2] = CheckPendingFileRenameOperations();
        signals[3] = CheckPendingComputerRename();

        return SystemDetailMetrics.EvaluatePendingReboot(signals);
    }

    private static bool? CheckCbsPendingReboot()
    {
        try
        {
            using var cbsKey = Registry.LocalMachine.OpenSubKey(CbsBaseSubKey, writable: false);
            if (cbsKey is null)
            {
                return null;
            }

            using var rebootPending = cbsKey.OpenSubKey("RebootPending", writable: false);
            if (rebootPending is not null)
            {
                return true;
            }

            using var rebootInProgress = cbsKey.OpenSubKey("RebootInProgress", writable: false);
            if (rebootInProgress is not null)
            {
                return true;
            }

            using var packagesPending = cbsKey.OpenSubKey("PackagesPending", writable: false);
            if (packagesPending is not null)
            {
                return true;
            }

            return false;
        }
        catch
        {
            return null;
        }
    }

    private static bool? CheckWindowsUpdateRebootRequired()
    {
        try
        {
            using var auKey = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update",
                writable: false);
            if (auKey is null)
            {
                // Auto Update key itself may not exist before WU runs; distinguish missing key vs access denied.
                using var rebootKey = Registry.LocalMachine.OpenSubKey(WindowsUpdateRebootSubKey, writable: false);
                return rebootKey is not null;
            }

            using var required = auKey.OpenSubKey("RebootRequired", writable: false);
            return required is not null;
        }
        catch
        {
            return null;
        }
    }

    private static bool? CheckPendingFileRenameOperations()
    {
        try
        {
            using var smKey = Registry.LocalMachine.OpenSubKey(SessionManagerSubKey, writable: false);
            if (smKey is null)
            {
                return null;
            }

            if (smKey.GetValue("PendingFileRenameOperations") is string[] entries)
            {
                for (var i = 0; i < entries.Length; i++)
                {
                    if (!string.IsNullOrWhiteSpace(entries[i]))
                    {
                        return true;
                    }
                }
            }

            return false;
        }
        catch
        {
            return null;
        }
    }

    private static bool? CheckPendingComputerRename()
    {
        try
        {
            using var activeKey = Registry.LocalMachine.OpenSubKey(ActiveComputerNameSubKey, writable: false);
            using var pendingKey = Registry.LocalMachine.OpenSubKey(PendingComputerNameSubKey, writable: false);
            if (activeKey is null || pendingKey is null)
            {
                return null;
            }

            var activeName = activeKey.GetValue("ComputerName") as string;
            var pendingName = pendingKey.GetValue("ComputerName") as string;
            if (string.IsNullOrWhiteSpace(activeName) || string.IsNullOrWhiteSpace(pendingName))
            {
                return null;
            }

            return !string.Equals(activeName.Trim(), pendingName.Trim(), StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return null;
        }
    }

    private static ((string KbId, DateTimeOffset? InstalledOn)[]? Hotfixes, bool Truncated) TryReadRecentHotfixes(CancellationToken ct)
    {
        try
        {
            using var packagesKey = Registry.LocalMachine.OpenSubKey(CbsPackagesSubKey, writable: false);
            if (packagesKey is null)
            {
                return (null, false);
            }

            var subKeyNames = packagesKey.GetSubKeyNames();
            var scanLimit = Math.Min(subKeyNames.Length, SystemDetailMetrics.MaxCbsPackagesScanned);
            var scanTruncated = subKeyNames.Length > scanLimit;

            var minUtc = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
            var maxUtc = DateTimeOffset.UtcNow + TimeSpan.FromDays(1);
            var candidates = new List<(string? RawText, DateTimeOffset? InstalledOn)>(32);
            var kbSubkeysSeen = 0;
            var kbSubkeysFailed = 0;

            for (var i = 0; i < scanLimit; i++)
            {
                if ((i & 63) == 0)
                {
                    ct.ThrowIfCancellationRequested();
                }

                var subName = subKeyNames[i];
                if (!SystemDetailMetrics.TryExtractKbId(subName, out _))
                {
                    continue;
                }

                kbSubkeysSeen++;
                try
                {
                    using var pkgKey = packagesKey.OpenSubKey(subName, writable: false);
                    if (pkgKey is null)
                    {
                        kbSubkeysFailed++;
                        continue;
                    }

                    if (pkgKey.GetValue("CurrentState") is not int currentState
                        || currentState != CbsPackageStateInstalled)
                    {
                        continue;
                    }

                    DateTimeOffset? installedOn = null;
                    if (pkgKey.GetValue("InstallTimeHigh") is int high && pkgKey.GetValue("InstallTimeLow") is int low)
                    {
                        var fileTime = ((long)unchecked((uint)high) << 32) | unchecked((uint)low);
                        installedOn = SystemDetailMetrics.TryFromWindowsFileTime(fileTime, minUtc, maxUtc);
                    }
                    else if (pkgKey.GetValue("InstallTime") is long qwordFileTime)
                    {
                        installedOn = SystemDetailMetrics.TryFromWindowsFileTime(qwordFileTime, minUtc, maxUtc);
                    }

                    candidates.Add((subName, installedOn));
                }
                catch
                {
                    kbSubkeysFailed++;
                }
            }

            if (kbSubkeysSeen > 0 && kbSubkeysFailed == kbSubkeysSeen)
            {
                return (null, false);
            }

            var distinctCount = candidates
                .Select(c => SystemDetailMetrics.TryExtractKbId(c.RawText, out var id) ? id : null)
                .Where(id => id is not null)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count();

            var selected = SystemDetailMetrics.SelectRecentHotfixes(candidates, SystemDetailMetrics.MaxRecentHotfixes);
            var truncated = scanTruncated || distinctCount > selected.Length;
            return (selected, truncated);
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

    private static RawBugCheckInfo? CollectBugCheck(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var eventQuerySucceeded = TryReadLastBugCheckEvent(ct, out var bugCheckCode, out var bugCheckTime);
        ct.ThrowIfCancellationRequested();

        var dumpPresent = TryCheckCrashDumpPresence(ct);

        if (!eventQuerySucceeded && dumpPresent is null)
        {
            return null;
        }

        return new RawBugCheckInfo(bugCheckCode, bugCheckTime, dumpPresent);
    }

    private static bool TryReadLastBugCheckEvent(
        CancellationToken ct,
        out string? bugCheckCode,
        out DateTimeOffset? bugCheckTime)
    {
        bugCheckCode = null;
        bugCheckTime = null;

        var queryHandle = EvtQuery(
            IntPtr.Zero,
            "System",
            BugCheckEventQuery,
            EvtQueryChannelPath | EvtQueryReverseDirection);

        if (queryHandle == IntPtr.Zero)
        {
            return false;
        }

        var renderContext = IntPtr.Zero;
        var renderBuffer = IntPtr.Zero;
        try
        {
            renderContext = EvtCreateRenderContext(
                (uint)BugCheckRenderPaths.Length,
                BugCheckRenderPaths,
                EvtRenderContextValues);

            if (renderContext == IntPtr.Zero)
            {
                return false;
            }

            var renderBufferSize = 0;
            ReallocateHGlobal(ref renderBuffer, ref renderBufferSize, InitialEventRenderBufferBytes);

            var handles = new IntPtr[8];
            var inspected = 0;

            while (inspected < SystemDetailMetrics.MaxBugCheckEventsScanned)
            {
                ct.ThrowIfCancellationRequested();

                var batchSize = (uint)Math.Min(handles.Length, SystemDetailMetrics.MaxBugCheckEventsScanned - inspected);
                if (!EvtNext(queryHandle, batchSize, handles, BugCheckEventNextTimeoutMs, 0, out var returned))
                {
                    var err = Marshal.GetLastWin32Error();
                    if (err == ErrorNoMoreItems)
                    {
                        return true;
                    }

                    return false;
                }

                if (returned == 0)
                {
                    return true;
                }

                try
                {
                    for (var i = 0; i < returned; i++)
                    {
                        ct.ThrowIfCancellationRequested();
                        inspected++;

                        if (!TryRenderBugCheckEvent(
                            renderContext,
                            handles[i],
                            ref renderBuffer,
                            ref renderBufferSize,
                            out var eventId,
                            out var providerName,
                            out var timeCreated,
                            out var param1))
                        {
                            continue;
                        }

                        // Defense in depth: strictly verify EventID 1001 AND BugCheck provider (never 6008).
                        if (!SystemDetailMetrics.IsBugCheckEvent(eventId, providerName))
                        {
                            continue;
                        }

                        SystemDetailMetrics.TryExtractBugCheckCode(param1, out var code);
                        bugCheckCode = code;
                        bugCheckTime = timeCreated;
                        return true;
                    }
                }
                finally
                {
                    for (var i = 0; i < returned; i++)
                    {
                        if (handles[i] != IntPtr.Zero)
                        {
                            EvtClose(handles[i]);
                            handles[i] = IntPtr.Zero;
                        }
                    }
                }
            }

            return true;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (renderBuffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(renderBuffer);
            }

            if (renderContext != IntPtr.Zero)
            {
                EvtClose(renderContext);
            }

            EvtClose(queryHandle);
        }
    }

    private static bool TryRenderBugCheckEvent(
        IntPtr renderContext,
        IntPtr eventHandle,
        ref IntPtr buffer,
        ref int bufferSize,
        out int eventId,
        out string? providerName,
        out DateTimeOffset? timeCreated,
        out string? param1)
    {
        eventId = -1;
        providerName = null;
        timeCreated = null;
        param1 = null;

        if (!EvtRender(
            renderContext,
            eventHandle,
            EvtRenderEventValues,
            (uint)bufferSize,
            buffer,
            out var bufferUsed,
            out var propertyCount))
        {
            var err = Marshal.GetLastWin32Error();
            if (err != ErrorInsufficientBuffer || bufferUsed == 0 || bufferUsed > MaxEventRenderBufferBytes)
            {
                return false;
            }

            ReallocateHGlobal(ref buffer, ref bufferSize, (int)bufferUsed);

            if (!EvtRender(
                renderContext,
                eventHandle,
                EvtRenderEventValues,
                (uint)bufferSize,
                buffer,
                out _,
                out propertyCount))
            {
                return false;
            }
        }

        if (propertyCount < 4)
        {
            return false;
        }

        var variantSize = Marshal.SizeOf<EVT_VARIANT>();
        var idVar = Marshal.PtrToStructure<EVT_VARIANT>(buffer);
        var providerVar = Marshal.PtrToStructure<EVT_VARIANT>(IntPtr.Add(buffer, variantSize));
        var timeVar = Marshal.PtrToStructure<EVT_VARIANT>(IntPtr.Add(buffer, variantSize * 2));
        var dataVar = Marshal.PtrToStructure<EVT_VARIANT>(IntPtr.Add(buffer, variantSize * 3));

        if (!TryExtractEventInt(idVar, out eventId))
        {
            return false;
        }

        providerName = TryExtractEventString(providerVar);
        timeCreated = TryExtractEventTimestamp(timeVar);
        param1 = TryExtractEventStringOrHex(dataVar);
        return true;
    }

    /// <summary>
    /// Checks ONLY whether a crash dump file exists (MEMORY.DMP or any *.dmp in MinidumpDir).
    /// Never opens, reads, parses, or exposes dump file contents or paths.
    /// </summary>
    private static bool? TryCheckCrashDumpPresence(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        string? windowsDir;
        try
        {
            windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        }
        catch
        {
            windowsDir = null;
        }

        string? configuredDumpFile = null;
        string? configuredMinidumpDir = null;
        try
        {
            using var ccKey = Registry.LocalMachine.OpenSubKey(CrashControlSubKey, writable: false);
            if (ccKey is not null)
            {
                configuredDumpFile = ccKey.GetValue("DumpFile") as string;
                configuredMinidumpDir = ccKey.GetValue("MinidumpDir") as string;
            }
        }
        catch
        {
            // Continue with default Windows paths if CrashControl registry read failed;
            // filesystem checks below will still return null if permission denied.
        }

        var dumpFilePath = SystemDetailMetrics.ResolveSafeDumpPath(configuredDumpFile, windowsDir)
            ?? SystemDetailMetrics.ResolveSafeDumpPath(@"%SystemRoot%\MEMORY.DMP", windowsDir);
        var minidumpDirPath = SystemDetailMetrics.ResolveSafeDumpPath(configuredMinidumpDir, windowsDir)
            ?? SystemDetailMetrics.ResolveSafeDumpPath(@"%SystemRoot%\Minidump", windowsDir);

        Span<bool?> checks = stackalloc bool?[2];
        checks[0] = CheckSingleDumpFileExists(dumpFilePath);
        ct.ThrowIfCancellationRequested();
        checks[1] = CheckMinidumpDirectoryHasDmp(minidumpDirPath, ct);

        return SystemDetailMetrics.EvaluateDumpPresence(checks);
    }

    private static bool? CheckSingleDumpFileExists(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return null;
        }

        try
        {
            var attrs = GetFileAttributesW(filePath);
            if (attrs == InvalidFileAttributes)
            {
                var err = Marshal.GetLastWin32Error();
                if (err is ErrorFileNotFound or ErrorPathNotFound)
                {
                    return false;
                }

                // Access denied or other I/O error must return null, never false.
                return null;
            }

            return (attrs & FileAttributeDirectory) == 0;
        }
        catch
        {
            return null;
        }
    }

    private static bool? CheckMinidumpDirectoryHasDmp(string? dirPath, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(dirPath))
        {
            return null;
        }

        try
        {
            var attrs = GetFileAttributesW(dirPath);
            if (attrs == InvalidFileAttributes)
            {
                var err = Marshal.GetLastWin32Error();
                if (err is ErrorFileNotFound or ErrorPathNotFound)
                {
                    return false;
                }

                return null;
            }

            if ((attrs & FileAttributeDirectory) == 0)
            {
                return false;
            }

            // Bounded existence check: stop immediately on the very first *.dmp file found.
            using var enumerator = Directory.EnumerateFiles(dirPath, "*.dmp", SearchOption.TopDirectoryOnly).GetEnumerator();
            ct.ThrowIfCancellationRequested();
            return enumerator.MoveNext();
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (DirectoryNotFoundException)
        {
            return false;
        }
        catch
        {
            return null;
        }
    }

    private static bool TryExtractEventInt(EVT_VARIANT variant, out int value)
    {
        value = 0;
        var baseType = variant.Type & 0x7Fu;
        switch (baseType)
        {
            case 4:
                value = variant.ByteVal;
                return true;
            case 5:
                if (variant.Int16Val < 0) return false;
                value = variant.Int16Val;
                return true;
            case 6:
                value = variant.UInt16Val;
                return true;
            case 7:
                if (variant.Int32Val < 0) return false;
                value = variant.Int32Val;
                return true;
            case 8:
            case 20:
                if (variant.UInt32Val > int.MaxValue) return false;
                value = (int)variant.UInt32Val;
                return true;
            case 9:
                if (variant.Int64Val < 0 || variant.Int64Val > int.MaxValue) return false;
                value = (int)variant.Int64Val;
                return true;
            case 10:
            case 21:
                if (variant.UInt64Val > int.MaxValue) return false;
                value = (int)variant.UInt64Val;
                return true;
            default:
                return false;
        }
    }

    private static string? TryExtractEventString(EVT_VARIANT variant)
    {
        var baseType = variant.Type & 0x7Fu;
        if (baseType != 1 || variant.PtrVal == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            return Marshal.PtrToStringUni(variant.PtrVal);
        }
        catch
        {
            return null;
        }
    }

    private static string? TryExtractEventStringOrHex(EVT_VARIANT variant)
    {
        var baseType = variant.Type & 0x7Fu;
        return baseType switch
        {
            1 when variant.PtrVal != IntPtr.Zero => TryExtractEventString(variant),
            8 or 20 when variant.UInt32Val != 0 => $"0x{variant.UInt32Val:X8}",
            7 when variant.Int32Val != 0 => $"0x{unchecked((uint)variant.Int32Val):X8}",
            _ => null,
        };
    }

    private static DateTimeOffset? TryExtractEventTimestamp(EVT_VARIANT variant)
    {
        var baseType = variant.Type & 0x7Fu;
        if (baseType == 17)
        {
            return SystemDetailMetrics.TryFromWindowsFileTime(variant.Int64Val);
        }

        if (baseType == 1)
        {
            var str = TryExtractEventString(variant);
            if (!string.IsNullOrWhiteSpace(str)
                && DateTimeOffset.TryParse(
                    str,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out var parsed))
            {
                return parsed;
            }
        }

        return null;
    }
}
