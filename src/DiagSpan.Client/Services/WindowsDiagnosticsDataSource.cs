using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security;
using DiagSpan.Core.Overview;

namespace DiagSpan.Client.Services;

/// <summary>
/// Windows 11 native read-only diagnostics probe.
/// Uses solely unprivileged Win32 / .NET read-only APIs; never spawns processes/scripts,
/// never reads process names/command lines, never reads network addresses/SSID/MAC/connections,
/// and never reads event message text, provider/source names, or XML.
/// </summary>
public sealed class WindowsDiagnosticsDataSource : IDiagnosticsDataSource
{
    private const int MaxProcessesScanned = 4096;
    private const int MaxServiceEnumBufferBytes = 4 * 1024 * 1024;
    private const int EventNextBatchSize = 32;
    private const uint EventNextTimeoutMs = 500;
    private const int InitialEventRenderBufferBytes = 256;
    private const int MaxEventRenderBufferBytes = 4096;

    // Win32 error codes
    private const int ErrorFileNotFound = 2;
    private const int ErrorAccessDenied = 5;
    private const int ErrorInsufficientBuffer = 122;
    private const int ErrorMoreData = 234;
    private const int ErrorNoMoreItems = 259;
    private const int WaitTimeout = 258;
    private const int ErrorAccessDisabledByPolicy = 1260;
    private const int ErrorPrivilegeNotHeld = 1314;
    private const int ErrorTimeout = 1460;
    private const int ErrorEvtChannelNotFound = 15007;

    // SCManager constants (read-only)
    private const uint ScManagerConnect = 0x0001;
    private const uint ScManagerEnumerateService = 0x0004;
    private const uint ScEnumProcessInfo = 0;
    private const uint ServiceWin32 = 0x00000030;
    private const uint ServiceStateAll = 0x00000003;
    private const uint ServiceStopped = 0x00000001;
    private const uint ServiceRunning = 0x00000004;

    // Windows Event Log constants (value-only render context, no XML or message formatting)
    private const uint EvtQueryChannelPath = 0x1;
    private const uint EvtQueryReverseDirection = 0x200;
    private const uint EvtRenderContextValues = 0;
    private const uint EvtRenderEventValues = 0;

    private static readonly string[] EventValuePaths =
    [
        "Event/System/EventID",
        "Event/System/Level",
    ];

    public async Task<OverviewField<CpuUsageSummary?>> ReadCpuUsageAsync(
        TimeSpan sampleDuration,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var firstSample = await Task.Run(() =>
        {
            if (!GetSystemTimes(out var idle, out var kernel, out var user))
            {
                return (Ok: false, Error: Marshal.GetLastWin32Error(), Idle: 0UL, Kernel: 0UL, User: 0UL);
            }

            return (Ok: true, Error: 0, Idle: idle.ToUInt64(), Kernel: kernel.ToUInt64(), User: user.ToUInt64());
        }, cancellationToken).ConfigureAwait(false);

        if (!firstSample.Ok)
        {
            return MapWin32Error<CpuUsageSummary>("Cpu", firstSample.Error);
        }

        var t0 = Stopwatch.GetTimestamp();
        await Task.Delay(sampleDuration, cancellationToken).ConfigureAwait(false);

        var secondSample = await Task.Run(() =>
        {
            if (!GetSystemTimes(out var idle, out var kernel, out var user))
            {
                return (Ok: false, Error: Marshal.GetLastWin32Error(), Idle: 0UL, Kernel: 0UL, User: 0UL);
            }

            return (Ok: true, Error: 0, Idle: idle.ToUInt64(), Kernel: kernel.ToUInt64(), User: user.ToUInt64());
        }, cancellationToken).ConfigureAwait(false);

        if (!secondSample.Ok)
        {
            return MapWin32Error<CpuUsageSummary>("Cpu", secondSample.Error);
        }

        if (secondSample.Idle < firstSample.Idle
            || secondSample.Kernel < firstSample.Kernel
            || secondSample.User < firstSample.User)
        {
            return OverviewField<CpuUsageSummary?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                "Diagnostics.CpuCounterWrap");
        }

        var idleDelta = secondSample.Idle - firstSample.Idle;
        var kernelDelta = secondSample.Kernel - firstSample.Kernel;
        var userDelta = secondSample.User - firstSample.User;

        // On Windows, GetSystemTimes kernel time includes idle time.
        var total = kernelDelta + userDelta;
        if (total == 0 || idleDelta > total)
        {
            return OverviewField<CpuUsageSummary?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                "Diagnostics.CpuDeltaUnavailable");
        }

        var busy = total - idleDelta;
        var usagePercent = Math.Clamp((double)busy * 100.0 / total, 0.0, 100.0);
        var elapsedMs = Math.Max(1, (int)Math.Round(Stopwatch.GetElapsedTime(t0).TotalMilliseconds));

        return OverviewField<CpuUsageSummary?>.FromValue(new CpuUsageSummary(usagePercent, elapsedMs));
    }

    public Task<OverviewField<PhysicalMemorySummary?>> ReadPhysicalMemoryAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();

            var status = new MEMORYSTATUSEX
            {
                dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>(),
            };

            if (!GlobalMemoryStatusEx(ref status))
            {
                return MapWin32Error<PhysicalMemorySummary>("Memory", Marshal.GetLastWin32Error());
            }

            if (status.ullTotalPhys == 0
                || status.ullTotalPhys > long.MaxValue
                || status.ullAvailPhys > status.ullTotalPhys)
            {
                return OverviewField<PhysicalMemorySummary?>.Unavailable(
                    FieldAvailabilityStatus.Unavailable,
                    "Diagnostics.MemoryInvalid");
            }

            return OverviewField<PhysicalMemorySummary?>.FromValue(
                new PhysicalMemorySummary((long)status.ullTotalPhys, (long)status.ullAvailPhys));
        }, cancellationToken);
    }

    public Task<OverviewField<SystemDriveSummary?>> ReadSystemDriveAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();

            var systemRoot = Path.GetPathRoot(Environment.SystemDirectory);
            if (string.IsNullOrWhiteSpace(systemRoot))
            {
                return OverviewField<SystemDriveSummary?>.Unavailable(
                    FieldAvailabilityStatus.Unavailable,
                    "Diagnostics.SystemDriveRootUnavailable");
            }

            if (!GetDiskFreeSpaceExW(systemRoot, out var freeAvailable, out var totalBytes, out _))
            {
                return MapWin32Error<SystemDriveSummary>("SystemDrive", Marshal.GetLastWin32Error());
            }

            if (totalBytes == 0 || totalBytes > long.MaxValue || freeAvailable > totalBytes)
            {
                return OverviewField<SystemDriveSummary?>.Unavailable(
                    FieldAvailabilityStatus.Unavailable,
                    "Diagnostics.SystemDriveInvalid");
            }

            return OverviewField<SystemDriveSummary?>.FromValue(
                new SystemDriveSummary((long)totalBytes, (long)freeAvailable));
        }, cancellationToken);
    }

    public Task<OverviewField<ProcessSummary?>> ReadProcessesAsync(
        int maxTopWorkingSets,
        CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();

            var topLimit = Math.Clamp(maxTopWorkingSets, 1, DiagnosticsLimits.MaxTopMemoryProcesses);
            Process[]? processes = null;
            try
            {
                processes = Process.GetProcesses();
                var totalCount = processes.Length;
                var scanLimit = Math.Min(totalCount, MaxProcessesScanned);
                var aggregator = new ProcessWorkingSetAggregator(
                    totalCount,
                    topLimit,
                    scanLimitExceeded: totalCount > scanLimit);

                for (var i = 0; i < scanLimit; i++)
                {
                    if ((i & 31) == 0)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                    }

                    // Read ONLY working set memory size; never read ProcessName, Id, MainModule, or StartInfo.
                    try
                    {
                        aggregator.RecordWorkingSetReadSuccess(processes[i].WorkingSet64);
                    }
                    catch
                    {
                        aggregator.RecordWorkingSetReadFailure();
                    }
                }

                return aggregator.BuildResult();
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Win32Exception ex)
            {
                return MapWin32Error<ProcessSummary>("Processes", ex.NativeErrorCode);
            }
            catch (SecurityException)
            {
                return OverviewField<ProcessSummary?>.Unavailable(
                    FieldAvailabilityStatus.RestrictedByPolicy,
                    "Policy.ProcessesBlocked");
            }
            catch (UnauthorizedAccessException)
            {
                return OverviewField<ProcessSummary?>.Unavailable(
                    FieldAvailabilityStatus.InsufficientPermissions,
                    "Permission.ProcessesDenied");
            }
            catch
            {
                return OverviewField<ProcessSummary?>.Unavailable(
                    FieldAvailabilityStatus.UnknownError,
                    "Diagnostics.ProcessesError");
            }
            finally
            {
                if (processes is not null)
                {
                    foreach (var p in processes)
                    {
                        try
                        {
                            p.Dispose();
                        }
                        catch
                        {
                        }
                    }
                }
            }
        }, cancellationToken);
    }

    public Task<OverviewField<ServiceSummary?>> ReadServicesAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();

            var scm = OpenSCManagerW(null, null, ScManagerConnect | ScManagerEnumerateService);
            if (scm == IntPtr.Zero)
            {
                return MapWin32Error<ServiceSummary>("Services", Marshal.GetLastWin32Error());
            }

            var buffer = IntPtr.Zero;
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
                    return MapWin32Error<ServiceSummary>("Services", initialError);
                }

                if (bytesNeeded == 0 || bytesNeeded > MaxServiceEnumBufferBytes)
                {
                    return OverviewField<ServiceSummary?>.Unavailable(
                        FieldAvailabilityStatus.Unavailable,
                        "Diagnostics.ServicesBufferUnavailable");
                }

                var allocatedSize = 0;
                var requestedSize = (int)bytesNeeded;
                var succeeded = false;
                for (var attempt = 0; attempt < 3; attempt++)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    if (requestedSize <= 0 || requestedSize > MaxServiceEnumBufferBytes)
                    {
                        return OverviewField<ServiceSummary?>.Unavailable(
                            FieldAvailabilityStatus.Unavailable,
                            "Diagnostics.ServicesBufferLimitExceeded");
                    }

                    // Allocate new buffer before freeing the old one so allocation failure never double-frees.
                    ReallocateHGlobal(ref buffer, ref allocatedSize, requestedSize);
                    resumeHandle = 0;

                    if (EnumServicesStatusExW(
                        scm,
                        ScEnumProcessInfo,
                        ServiceWin32,
                        ServiceStateAll,
                        buffer,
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
                            return OverviewField<ServiceSummary?>.Unavailable(
                                FieldAvailabilityStatus.Unavailable,
                                "Diagnostics.ServicesBufferLimitExceeded");
                        }

                        requestedSize = (int)nextSize;
                        continue;
                    }

                    return MapWin32Error<ServiceSummary>("Services", err);
                }

                if (!succeeded)
                {
                    return OverviewField<ServiceSummary?>.Unavailable(
                        FieldAvailabilityStatus.Unavailable,
                        "Diagnostics.ServicesEnumFailed");
                }

                var structSize = Marshal.SizeOf<ENUM_SERVICE_STATUS_PROCESSW>();
                var running = 0;
                var stopped = 0;
                var other = 0;

                for (var i = 0; i < servicesReturned; i++)
                {
                    if ((i & 63) == 0)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                    }

                    var entryPtr = IntPtr.Add(buffer, i * structSize);
                    var entry = Marshal.PtrToStructure<ENUM_SERVICE_STATUS_PROCESSW>(entryPtr);

                    // Inspect ONLY numeric service state; never read service names or display names.
                    switch (entry.ServiceStatusProcess.dwCurrentState)
                    {
                        case ServiceRunning:
                            running++;
                            break;
                        case ServiceStopped:
                            stopped++;
                            break;
                        default:
                            other++;
                            break;
                    }
                }

                return OverviewField<ServiceSummary?>.FromValue(
                    new ServiceSummary(running + stopped + other, running, stopped, other));
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(buffer);
                    buffer = IntPtr.Zero;
                }

                CloseServiceHandle(scm);
            }
        }, cancellationToken);
    }

    public Task<OverviewField<NetworkInterfaceSummary?>> ReadNetworkInterfacesAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();

            try
            {
                var interfaces = NetworkInterface.GetAllNetworkInterfaces();
                var total = interfaces.Length;
                var up = 0;

                for (var i = 0; i < total; i++)
                {
                    if ((i & 15) == 0)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                    }

                    // Inspect ONLY operational status; never read IP, MAC, SSID, names, or connections.
                    if (interfaces[i].OperationalStatus == OperationalStatus.Up)
                    {
                        up++;
                    }
                }

                return OverviewField<NetworkInterfaceSummary?>.FromValue(
                    new NetworkInterfaceSummary(total, up));
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (NetworkInformationException ex)
            {
                return MapWin32Error<NetworkInterfaceSummary>("NetworkInterfaces", ex.ErrorCode);
            }
            catch (SecurityException)
            {
                return OverviewField<NetworkInterfaceSummary?>.Unavailable(
                    FieldAvailabilityStatus.RestrictedByPolicy,
                    "Policy.NetworkInterfacesBlocked");
            }
            catch (UnauthorizedAccessException)
            {
                return OverviewField<NetworkInterfaceSummary?>.Unavailable(
                    FieldAvailabilityStatus.InsufficientPermissions,
                    "Permission.NetworkInterfacesDenied");
            }
            catch
            {
                return OverviewField<NetworkInterfaceSummary?>.Unavailable(
                    FieldAvailabilityStatus.UnknownError,
                    "Diagnostics.NetworkInterfacesError");
            }
        }, cancellationToken);
    }

    public Task<OverviewField<EventLogChannelSummary?>> ReadEventLogChannelAsync(
        string channelName,
        int lookbackHours,
        int maxEventsToInspect,
        int maxTopEventIds,
        CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();

            // Strict whitelist: only System and Application channels are permitted.
            if (!string.Equals(channelName, "System", StringComparison.Ordinal)
                && !string.Equals(channelName, "Application", StringComparison.Ordinal))
            {
                return OverviewField<EventLogChannelSummary?>.Unavailable(
                    FieldAvailabilityStatus.RestrictedByPolicy,
                    "Policy.EventChannelNotAllowed");
            }

            var safeHours = Math.Clamp(lookbackHours, 1, DiagnosticsLimits.EventLookbackHours);
            var safeMaxEvents = Math.Clamp(maxEventsToInspect, 1, DiagnosticsLimits.MaxEventsInspectedPerChannel);
            var safeMaxTopIds = Math.Clamp(maxTopEventIds, 1, DiagnosticsLimits.MaxTopEventIdsPerChannel);
            var lookbackMs = (long)safeHours * 3_600_000L;
            var query = $"*[System[(Level=1 or Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) <= {lookbackMs}]]]";

            var queryHandle = EvtQuery(IntPtr.Zero, channelName, query, EvtQueryChannelPath | EvtQueryReverseDirection);
            if (queryHandle == IntPtr.Zero)
            {
                return MapWin32Error<EventLogChannelSummary>($"{channelName}Events", Marshal.GetLastWin32Error());
            }

            var renderContext = IntPtr.Zero;
            var renderBuffer = IntPtr.Zero;
            try
            {
                // Request ONLY EventID and Level values; never render XML, message text, or provider name.
                renderContext = EvtCreateRenderContext(
                    (uint)EventValuePaths.Length,
                    EventValuePaths,
                    EvtRenderContextValues);
                if (renderContext == IntPtr.Zero)
                {
                    return MapWin32Error<EventLogChannelSummary>($"{channelName}Events", Marshal.GetLastWin32Error());
                }

                var renderBufferSize = 0;
                ReallocateHGlobal(ref renderBuffer, ref renderBufferSize, InitialEventRenderBufferBytes);

                var eventHandles = new IntPtr[EventNextBatchSize];
                var aggregator = new EventLogChannelAggregator(
                    channelName,
                    safeHours,
                    safeMaxEvents,
                    safeMaxTopIds);

                while (!aggregator.IsStopped)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    // Fetch up to 1 extra event beyond safeMaxEvents so we know accurately if truncated.
                    var requestCount = (uint)Math.Min(EventNextBatchSize, aggregator.RemainingBudgetWithSentinel);

                    if (!EvtNext(queryHandle, requestCount, eventHandles, EventNextTimeoutMs, 0, out var returned))
                    {
                        var err = Marshal.GetLastWin32Error();
                        if (err == ErrorNoMoreItems)
                        {
                            break;
                        }

                        if (err is ErrorTimeout or WaitTimeout)
                        {
                            if (aggregator.InspectedCount > 0)
                            {
                                aggregator.MarkTruncated();
                                break;
                            }

                            return OverviewField<EventLogChannelSummary?>.Unavailable(
                                FieldAvailabilityStatus.TimedOut,
                                $"Diagnostics.{channelName}EventsTimedOut");
                        }

                        if (aggregator.InspectedCount > 0)
                        {
                            aggregator.MarkTruncated();
                            break;
                        }

                        return MapWin32Error<EventLogChannelSummary>($"{channelName}Events", err);
                    }

                    if (returned == 0)
                    {
                        break;
                    }

                    try
                    {
                        for (var i = 0; i < returned; i++)
                        {
                            cancellationToken.ThrowIfCancellationRequested();

                            if (aggregator.InspectedCount >= safeMaxEvents)
                            {
                                aggregator.MarkTruncated();
                                break;
                            }

                            var rendered = TryRenderEventIdAndLevel(
                                renderContext,
                                eventHandles[i],
                                ref renderBuffer,
                                ref renderBufferSize,
                                out var eventId,
                                out var level);

                            if (!aggregator.TryAddFetchedEvent(new RenderedEventRecord(rendered, eventId, level)))
                            {
                                break;
                            }
                        }
                    }
                    finally
                    {
                        for (var i = 0; i < returned; i++)
                        {
                            if (eventHandles[i] != IntPtr.Zero)
                            {
                                EvtClose(eventHandles[i]);
                                eventHandles[i] = IntPtr.Zero;
                            }
                        }
                    }
                }

                return aggregator.BuildResult();
            }
            finally
            {
                if (renderBuffer != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(renderBuffer);
                    renderBuffer = IntPtr.Zero;
                }

                if (renderContext != IntPtr.Zero)
                {
                    EvtClose(renderContext);
                }

                EvtClose(queryHandle);
            }
        }, cancellationToken);
    }

    private static bool TryRenderEventIdAndLevel(
        IntPtr renderContext,
        IntPtr eventHandle,
        ref IntPtr buffer,
        ref int bufferSize,
        out int eventId,
        out int level)
    {
        eventId = -1;
        level = 0;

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

            // Allocate replacement buffer BEFORE freeing previous buffer to guarantee no double-free on OOM.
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

        if (propertyCount < 2)
        {
            return false;
        }

        var idVariant = Marshal.PtrToStructure<EVT_VARIANT>(buffer);
        var levelVariant = Marshal.PtrToStructure<EVT_VARIANT>(IntPtr.Add(buffer, Marshal.SizeOf<EVT_VARIANT>()));

        if (!TryExtractNonNegativeInt(idVariant, out eventId) || !TryExtractNonNegativeInt(levelVariant, out level))
        {
            return false;
        }

        return true;
    }

    private static void ReallocateHGlobal(ref IntPtr buffer, ref int currentSize, int newSize)
    {
        var replacement = Marshal.AllocHGlobal(newSize);
        var previous = buffer;
        buffer = replacement;
        currentSize = newSize;
        if (previous != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(previous);
        }
    }

    private static bool TryExtractNonNegativeInt(EVT_VARIANT variant, out int value)
    {
        value = 0;
        var baseType = variant.Type & 0x7Fu;
        switch (baseType)
        {
            case 4: // EvtVarTypeByte
                value = variant.ByteVal;
                return true;
            case 5: // EvtVarTypeInt16
                if (variant.Int16Val < 0) return false;
                value = variant.Int16Val;
                return true;
            case 6: // EvtVarTypeUInt16
                value = variant.UInt16Val;
                return true;
            case 7: // EvtVarTypeInt32
                if (variant.Int32Val < 0) return false;
                value = variant.Int32Val;
                return true;
            case 8: // EvtVarTypeUInt32
            case 20: // EvtVarTypeHexInt32
                if (variant.UInt32Val > int.MaxValue) return false;
                value = (int)variant.UInt32Val;
                return true;
            case 9: // EvtVarTypeInt64
                if (variant.Int64Val < 0 || variant.Int64Val > int.MaxValue) return false;
                value = (int)variant.Int64Val;
                return true;
            case 10: // EvtVarTypeUInt64
            case 21: // EvtVarTypeHexInt64
                if (variant.UInt64Val > int.MaxValue) return false;
                value = (int)variant.UInt64Val;
                return true;
            default:
                return false;
        }
    }

    private static OverviewField<T?> MapWin32Error<T>(string sectionName, int errorCode)
        where T : class
    {
        return errorCode switch
        {
            ErrorAccessDenied or ErrorPrivilegeNotHeld => OverviewField<T?>.Unavailable(
                FieldAvailabilityStatus.InsufficientPermissions,
                $"Permission.{sectionName}Denied"),
            ErrorAccessDisabledByPolicy => OverviewField<T?>.Unavailable(
                FieldAvailabilityStatus.RestrictedByPolicy,
                $"Policy.{sectionName}Blocked"),
            ErrorTimeout or WaitTimeout => OverviewField<T?>.Unavailable(
                FieldAvailabilityStatus.TimedOut,
                $"Diagnostics.{sectionName}TimedOut"),
            ErrorFileNotFound or ErrorEvtChannelNotFound => OverviewField<T?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                $"Diagnostics.{sectionName}Unavailable"),
            _ => OverviewField<T?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                $"Diagnostics.{sectionName}Win32Error"),
        };
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME
    {
        public uint dwLowDateTime;
        public uint dwHighDateTime;

        public ulong ToUInt64() => ((ulong)dwHighDateTime << 32) | dwLowDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORYSTATUSEX
    {
        public uint dwLength;
        public uint dwMemoryLoad;
        public ulong ullTotalPhys;
        public ulong ullAvailPhys;
        public ulong ullTotalPageFile;
        public ulong ullAvailPageFile;
        public ulong ullTotalVirtual;
        public ulong ullAvailVirtual;
        public ulong ullAvailExtendedVirtual;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ENUM_SERVICE_STATUS_PROCESSW
    {
        public IntPtr lpServiceName;
        public IntPtr lpDisplayName;
        public SERVICE_STATUS_PROCESS ServiceStatusProcess;
    }

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private struct EVT_VARIANT
    {
        [FieldOffset(0)] public byte ByteVal;
        [FieldOffset(0)] public short Int16Val;
        [FieldOffset(0)] public ushort UInt16Val;
        [FieldOffset(0)] public int Int32Val;
        [FieldOffset(0)] public uint UInt32Val;
        [FieldOffset(0)] public long Int64Val;
        [FieldOffset(0)] public ulong UInt64Val;
        [FieldOffset(8)] public uint Count;
        [FieldOffset(12)] public uint Type;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSystemTimes(
        out FILETIME lpIdleTime,
        out FILETIME lpKernelTime,
        out FILETIME lpUserTime);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetDiskFreeSpaceExW(
        string lpDirectoryName,
        out ulong lpFreeBytesAvailableToCaller,
        out ulong lpTotalNumberOfBytes,
        out ulong lpTotalNumberOfFreeBytes);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(
        string? lpMachineName,
        string? lpDatabaseName,
        uint dwDesiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumServicesStatusExW(
        IntPtr hSCManager,
        uint infoLevel,
        uint dwServiceType,
        uint dwServiceState,
        IntPtr lpServices,
        uint cbBufSize,
        out uint pcbBytesNeeded,
        out uint lpServicesReturned,
        ref uint lpResumeHandle,
        string? pszGroupName);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr EvtQuery(
        IntPtr session,
        string path,
        string query,
        uint flags);

    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr EvtCreateRenderContext(
        uint valuePathsCount,
        [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.LPWStr)] string[] valuePaths,
        uint flags);

    [DllImport("wevtapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EvtNext(
        IntPtr resultSet,
        uint eventsSize,
        [Out] IntPtr[] events,
        uint timeout,
        uint flags,
        out uint returned);

    [DllImport("wevtapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EvtRender(
        IntPtr context,
        IntPtr fragment,
        uint flags,
        uint bufferSize,
        IntPtr buffer,
        out uint bufferUsed,
        out uint propertyCount);

    [DllImport("wevtapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EvtClose(IntPtr handle);
}
