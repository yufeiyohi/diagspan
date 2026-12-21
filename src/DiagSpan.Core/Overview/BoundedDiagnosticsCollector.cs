using System.Security;
using System.Text.Json;

namespace DiagSpan.Core.Overview;

public sealed class BoundedDiagnosticsCollector : IDiagnosticsCollector, IDisposable
{
    private readonly IDiagnosticsDataSource _dataSource;
    private readonly TimeProvider _timeProvider;
    private readonly SemaphoreSlim _concurrencyGate;

    private readonly TimeSpan _overallTimeout;
    private readonly TimeSpan _sectionTimeout;
    private readonly TimeSpan _cpuSampleDuration;
    private readonly int _maxTopMemoryProcesses;
    private readonly int _maxEventsInspectedPerChannel;
    private readonly int _maxTopEventIdsPerChannel;
    private readonly int _eventLookbackHours;
    private readonly int _maxPayloadBytes;
    private int _disposed;

    public BoundedDiagnosticsCollector(
        IDiagnosticsDataSource dataSource,
        DiagnosticsCollectionOptions? options = null,
        TimeProvider? timeProvider = null)
    {
        _dataSource = dataSource ?? throw new ArgumentNullException(nameof(dataSource));
        _timeProvider = timeProvider ?? TimeProvider.System;

        var opt = options ?? new DiagnosticsCollectionOptions();
        _overallTimeout = ClampDuration(opt.OverallTimeout, TimeSpan.FromMilliseconds(50), TimeSpan.FromSeconds(30));
        _sectionTimeout = ClampDuration(opt.SectionTimeout, TimeSpan.FromMilliseconds(20), _overallTimeout);
        _cpuSampleDuration = ClampDuration(opt.CpuSampleDuration, TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(1000));
        if (_cpuSampleDuration > _sectionTimeout)
        {
            _cpuSampleDuration = _sectionTimeout;
        }

        _maxTopMemoryProcesses = Math.Clamp(opt.MaxTopMemoryProcesses, 1, DiagnosticsLimits.MaxTopMemoryProcesses);
        _maxEventsInspectedPerChannel = Math.Clamp(opt.MaxEventsInspectedPerChannel, 1, DiagnosticsLimits.MaxEventsInspectedPerChannel);
        _maxTopEventIdsPerChannel = Math.Clamp(opt.MaxTopEventIdsPerChannel, 1, DiagnosticsLimits.MaxTopEventIdsPerChannel);
        _eventLookbackHours = Math.Clamp(opt.EventLookbackHours, 1, DiagnosticsLimits.EventLookbackHours);
        _maxPayloadBytes = Math.Clamp(opt.MaxPayloadBytes, 256, DiagnosticsLimits.MaxDiagnosticsPayloadBytes);

        var maxConcurrent = Math.Clamp(opt.MaxConcurrentCollections, 1, 4);
        _concurrencyGate = new SemaphoreSlim(maxConcurrent, maxConcurrent);
    }

    public async Task<SystemDiagnosticsSummary> CollectAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();

        var startTimestamp = _timeProvider.GetTimestamp();
        var budgetState = new BudgetState();

        using var overallWaitBudgetCts = new CancellationTokenSource(_overallTimeout, _timeProvider);
        using var overallWaitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, overallWaitBudgetCts.Token);

        var entered = false;
        try
        {
            await _concurrencyGate.WaitAsync(overallWaitCts.Token).ConfigureAwait(false);
            entered = true;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return CreateAllUnavailableSummary(
                _timeProvider.GetUtcNow(),
                FieldAvailabilityStatus.TimedOut,
                "Diagnostics.ConcurrencyTimeout");
        }

        try
        {
            cancellationToken.ThrowIfCancellationRequested();

            var cpu = await RunSectionAsync(
                "Cpu",
                startTimestamp,
                budgetState,
                ct => _dataSource.ReadCpuUsageAsync(_cpuSampleDuration, ct),
                SanitizeCpuUsage,
                cancellationToken).ConfigureAwait(false);

            var memory = await RunSectionAsync(
                "Memory",
                startTimestamp,
                budgetState,
                ct => _dataSource.ReadPhysicalMemoryAsync(ct),
                SanitizePhysicalMemory,
                cancellationToken).ConfigureAwait(false);

            var drive = await RunSectionAsync(
                "SystemDrive",
                startTimestamp,
                budgetState,
                ct => _dataSource.ReadSystemDriveAsync(ct),
                SanitizeSystemDrive,
                cancellationToken).ConfigureAwait(false);

            var processes = await RunSectionAsync(
                "Processes",
                startTimestamp,
                budgetState,
                ct => _dataSource.ReadProcessesAsync(_maxTopMemoryProcesses, ct),
                SanitizeProcesses,
                cancellationToken).ConfigureAwait(false);

            var services = await RunSectionAsync(
                "Services",
                startTimestamp,
                budgetState,
                ct => _dataSource.ReadServicesAsync(ct),
                SanitizeServices,
                cancellationToken).ConfigureAwait(false);

            var network = await RunSectionAsync(
                "NetworkInterfaces",
                startTimestamp,
                budgetState,
                ct => _dataSource.ReadNetworkInterfacesAsync(ct),
                SanitizeNetworkInterfaces,
                cancellationToken).ConfigureAwait(false);

            var systemEvents = await RunSectionAsync(
                "SystemEvents",
                startTimestamp,
                budgetState,
                ct => _dataSource.ReadEventLogChannelAsync(
                    "System",
                    _eventLookbackHours,
                    _maxEventsInspectedPerChannel,
                    _maxTopEventIdsPerChannel,
                    ct),
                SanitizeEventChannel,
                cancellationToken).ConfigureAwait(false);

            var applicationEvents = await RunSectionAsync(
                "ApplicationEvents",
                startTimestamp,
                budgetState,
                ct => _dataSource.ReadEventLogChannelAsync(
                    "Application",
                    _eventLookbackHours,
                    _maxEventsInspectedPerChannel,
                    _maxTopEventIdsPerChannel,
                    ct),
                SanitizeEventChannel,
                cancellationToken).ConfigureAwait(false);

            var summary = new SystemDiagnosticsSummary
            {
                CollectedAtUtc = _timeProvider.GetUtcNow(),
                CpuUsage = cpu,
                PhysicalMemory = memory,
                SystemDrive = drive,
                Processes = processes,
                Services = services,
                NetworkInterfaces = network,
                SystemEvents = systemEvents,
                ApplicationEvents = applicationEvents,
            };

            return EnforcePayloadSizeLimit(summary);
        }
        finally
        {
            if (entered)
            {
                _concurrencyGate.Release();
            }
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _concurrencyGate.Dispose();
        }
    }

    private async Task<OverviewField<T?>> RunSectionAsync<T>(
        string sectionName,
        long startTimestamp,
        BudgetState budgetState,
        Func<CancellationToken, Task<OverviewField<T?>>> probe,
        Func<T, OverviewField<T?>> sanitize,
        CancellationToken callerToken)
        where T : class
    {
        callerToken.ThrowIfCancellationRequested();

        var sectionStartTimestamp = _timeProvider.GetTimestamp();
        var remaining = _overallTimeout - _timeProvider.GetElapsedTime(startTimestamp, sectionStartTimestamp);
        if (budgetState.IsExhausted || remaining < TimeSpan.FromMilliseconds(1))
        {
            budgetState.MarkExhausted();
            return OverviewField<T?>.Unavailable(
                FieldAvailabilityStatus.TimedOut,
                $"Diagnostics.{sectionName}TimeBudgetExceeded");
        }

        var cappedByOverallBudget = remaining <= _sectionTimeout;
        var budget = cappedByOverallBudget ? remaining : _sectionTimeout;

        using var budgetCts = new CancellationTokenSource(budget, _timeProvider);
        using var sectionCts = CancellationTokenSource.CreateLinkedTokenSource(callerToken, budgetCts.Token);

        OverviewField<T?>? result;
        try
        {
            result = await probe(sectionCts.Token).WaitAsync(sectionCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (callerToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            if ((cappedByOverallBudget && budgetCts.IsCancellationRequested)
                || _timeProvider.GetElapsedTime(startTimestamp) >= _overallTimeout)
            {
                budgetState.MarkExhausted();
            }

            return OverviewField<T?>.Unavailable(
                FieldAvailabilityStatus.TimedOut,
                $"Diagnostics.{sectionName}TimedOut");
        }
        catch (TimeoutException)
        {
            callerToken.ThrowIfCancellationRequested();
            if ((cappedByOverallBudget && budgetCts.IsCancellationRequested)
                || _timeProvider.GetElapsedTime(startTimestamp) >= _overallTimeout)
            {
                budgetState.MarkExhausted();
            }

            return OverviewField<T?>.Unavailable(
                FieldAvailabilityStatus.TimedOut,
                $"Diagnostics.{sectionName}TimedOut");
        }
        catch (SecurityException)
        {
            callerToken.ThrowIfCancellationRequested();
            if (_timeProvider.GetElapsedTime(startTimestamp) >= _overallTimeout)
            {
                budgetState.MarkExhausted();
            }

            return OverviewField<T?>.Unavailable(
                FieldAvailabilityStatus.RestrictedByPolicy,
                $"Policy.{sectionName}Blocked");
        }
        catch (UnauthorizedAccessException)
        {
            callerToken.ThrowIfCancellationRequested();
            if (_timeProvider.GetElapsedTime(startTimestamp) >= _overallTimeout)
            {
                budgetState.MarkExhausted();
            }

            return OverviewField<T?>.Unavailable(
                FieldAvailabilityStatus.InsufficientPermissions,
                $"Permission.{sectionName}Denied");
        }
        catch
        {
            callerToken.ThrowIfCancellationRequested();
            if (_timeProvider.GetElapsedTime(startTimestamp) >= _overallTimeout)
            {
                budgetState.MarkExhausted();
            }

            return OverviewField<T?>.Unavailable(
                FieldAvailabilityStatus.UnknownError,
                $"Diagnostics.{sectionName}Error");
        }

        // Caller cancellation always takes priority over timeout or synchronous completion.
        callerToken.ThrowIfCancellationRequested();

        var sectionEndTimestamp = _timeProvider.GetTimestamp();
        var sectionElapsed = _timeProvider.GetElapsedTime(sectionStartTimestamp, sectionEndTimestamp);
        var totalElapsed = _timeProvider.GetElapsedTime(startTimestamp, sectionEndTimestamp);
        var overallExceeded = totalElapsed >= _overallTimeout;
        if (overallExceeded)
        {
            budgetState.MarkExhausted();
        }

        if (overallExceeded || budgetCts.IsCancellationRequested || sectionElapsed >= budget)
        {
            if (cappedByOverallBudget && budgetCts.IsCancellationRequested)
            {
                budgetState.MarkExhausted();
            }

            return OverviewField<T?>.Unavailable(
                FieldAvailabilityStatus.TimedOut,
                $"Diagnostics.{sectionName}TimedOut");
        }

        if (result is null)
        {
            return OverviewField<T?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                $"Diagnostics.{sectionName}Unavailable");
        }

        if (!result.IsAvailable)
        {
            var reason = string.IsNullOrWhiteSpace(result.SafeReasonCode)
                ? $"Diagnostics.{sectionName}Unavailable"
                : result.SafeReasonCode;
            return OverviewField<T?>.Unavailable(result.Status, reason);
        }

        if (result.Value is null)
        {
            return OverviewField<T?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                $"Diagnostics.{sectionName}Empty");
        }

        return sanitize(result.Value);
    }

    private sealed class BudgetState
    {
        public bool IsExhausted { get; private set; }

        public void MarkExhausted() => IsExhausted = true;
    }

    private OverviewField<CpuUsageSummary?> SanitizeCpuUsage(CpuUsageSummary raw)
    {
        if (double.IsNaN(raw.UsagePercent)
            || double.IsInfinity(raw.UsagePercent)
            || raw.SampleDurationMs <= 0)
        {
            return OverviewField<CpuUsageSummary?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                "Diagnostics.CpuInvalidSample");
        }

        var clamped = Math.Round(Math.Clamp(raw.UsagePercent, 0.0, 100.0), 2, MidpointRounding.AwayFromZero);
        return OverviewField<CpuUsageSummary?>.FromValue(new CpuUsageSummary(clamped, raw.SampleDurationMs));
    }

    private OverviewField<PhysicalMemorySummary?> SanitizePhysicalMemory(PhysicalMemorySummary raw)
    {
        if (raw.TotalBytes <= 0 || raw.AvailableBytes < 0 || raw.AvailableBytes > raw.TotalBytes)
        {
            return OverviewField<PhysicalMemorySummary?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                "Diagnostics.MemoryInvalid");
        }

        return OverviewField<PhysicalMemorySummary?>.FromValue(raw);
    }

    private OverviewField<SystemDriveSummary?> SanitizeSystemDrive(SystemDriveSummary raw)
    {
        if (raw.TotalBytes <= 0 || raw.AvailableBytes < 0 || raw.AvailableBytes > raw.TotalBytes)
        {
            return OverviewField<SystemDriveSummary?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                "Diagnostics.SystemDriveInvalid");
        }

        return OverviewField<SystemDriveSummary?>.FromValue(raw);
    }

    private OverviewField<ProcessSummary?> SanitizeProcesses(ProcessSummary raw)
    {
        if (raw.ProcessCount <= 0)
        {
            return OverviewField<ProcessSummary?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                "Diagnostics.ProcessesInvalid");
        }

        var sourceList = raw.TopMemoryWorkingSets ?? Array.Empty<RankedProcessMemoryEntry>();
        var sanitizedTop = sourceList
            .Where(e => e is not null && e.WorkingSetBytes >= 0)
            .OrderByDescending(e => e.WorkingSetBytes)
            .Take(_maxTopMemoryProcesses)
            .Select((e, idx) => new RankedProcessMemoryEntry(idx + 1, e.WorkingSetBytes))
            .ToArray();

        var truncated = raw.Truncated
            || raw.ProcessCount > sanitizedTop.Length
            || sourceList.Count > sanitizedTop.Length;

        return OverviewField<ProcessSummary?>.FromValue(
            new ProcessSummary(raw.ProcessCount, sanitizedTop, truncated));
    }

    private OverviewField<ServiceSummary?> SanitizeServices(ServiceSummary raw)
    {
        if (raw.TotalCount < 0
            || raw.RunningCount < 0
            || raw.StoppedCount < 0
            || raw.OtherStateCount < 0)
        {
            return OverviewField<ServiceSummary?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                "Diagnostics.ServicesInvalid");
        }

        var sum = raw.RunningCount + raw.StoppedCount + raw.OtherStateCount;
        var total = Math.Max(raw.TotalCount, sum);
        if (total <= 0)
        {
            return OverviewField<ServiceSummary?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                "Diagnostics.ServicesEmpty");
        }

        return OverviewField<ServiceSummary?>.FromValue(
            new ServiceSummary(total, raw.RunningCount, raw.StoppedCount, raw.OtherStateCount));
    }

    private OverviewField<NetworkInterfaceSummary?> SanitizeNetworkInterfaces(NetworkInterfaceSummary raw)
    {
        if (raw.TotalCount < 0
            || raw.OperationalUpCount < 0
            || raw.OperationalUpCount > raw.TotalCount)
        {
            return OverviewField<NetworkInterfaceSummary?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                "Diagnostics.NetworkInterfacesInvalid");
        }

        return OverviewField<NetworkInterfaceSummary?>.FromValue(raw);
    }

    private OverviewField<EventLogChannelSummary?> SanitizeEventChannel(EventLogChannelSummary raw)
    {
        if (raw.LookbackHours <= 0
            || raw.CriticalCount < 0
            || raw.ErrorCount < 0
            || raw.WarningCount < 0
            || raw.InspectedEventCount < 0)
        {
            return OverviewField<EventLogChannelSummary?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                "Diagnostics.EventLogInvalid");
        }

        var severityTotal = raw.CriticalCount + raw.ErrorCount + raw.WarningCount;
        if (severityTotal > raw.InspectedEventCount
            || (raw.InspectedEventCount > 0 && severityTotal == 0))
        {
            return OverviewField<EventLogChannelSummary?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                "Diagnostics.EventLogInconsistent");
        }

        var sourceList = raw.TopEventIds ?? Array.Empty<EventIdCount>();
        var grouped = sourceList
            .Where(e => e is not null && e.EventId >= 0 && e.Count > 0)
            .GroupBy(e => e.EventId)
            .Select(g => new EventIdCount(g.Key, g.Sum(x => x.Count)))
            .OrderByDescending(e => e.Count)
            .ThenBy(e => e.EventId)
            .ToArray();

        var capped = grouped.Take(_maxTopEventIdsPerChannel).ToArray();
        var truncated = raw.Truncated
            || grouped.Length > capped.Length
            || raw.InspectedEventCount >= _maxEventsInspectedPerChannel;

        return OverviewField<EventLogChannelSummary?>.FromValue(
            new EventLogChannelSummary(
                Math.Min(raw.LookbackHours, _eventLookbackHours),
                raw.CriticalCount,
                raw.ErrorCount,
                raw.WarningCount,
                capped,
                Math.Min(raw.InspectedEventCount, _maxEventsInspectedPerChannel),
                truncated));
    }

    private SystemDiagnosticsSummary EnforcePayloadSizeLimit(SystemDiagnosticsSummary summary)
    {
        if (MeasureUtf8Bytes(summary) <= _maxPayloadBytes)
        {
            return summary;
        }

        // Stage 1: trim variable-length lists while preserving counts and marking Truncated = true.
        var trimmed = summary with
        {
            SystemEvents = TrimEventTopIds(summary.SystemEvents),
            ApplicationEvents = TrimEventTopIds(summary.ApplicationEvents),
            Processes = TrimTopProcesses(summary.Processes),
        };

        if (MeasureUtf8Bytes(trimmed) <= _maxPayloadBytes)
        {
            return trimmed;
        }

        // Stage 2: progressively drop sections to compact Unavailable status if payload cap is extremely tight.
        const string sizeCapCode = "SizeCap";
        trimmed = trimmed with
        {
            ApplicationEvents = OverviewField<EventLogChannelSummary?>.Unavailable(FieldAvailabilityStatus.Unavailable, sizeCapCode),
        };
        if (MeasureUtf8Bytes(trimmed) <= _maxPayloadBytes)
        {
            return trimmed;
        }

        trimmed = trimmed with
        {
            SystemEvents = OverviewField<EventLogChannelSummary?>.Unavailable(FieldAvailabilityStatus.Unavailable, sizeCapCode),
        };
        if (MeasureUtf8Bytes(trimmed) <= _maxPayloadBytes)
        {
            return trimmed;
        }

        trimmed = trimmed with
        {
            Processes = OverviewField<ProcessSummary?>.Unavailable(FieldAvailabilityStatus.Unavailable, sizeCapCode),
            Services = OverviewField<ServiceSummary?>.Unavailable(FieldAvailabilityStatus.Unavailable, sizeCapCode),
            NetworkInterfaces = OverviewField<NetworkInterfaceSummary?>.Unavailable(FieldAvailabilityStatus.Unavailable, sizeCapCode),
        };
        if (MeasureUtf8Bytes(trimmed) <= _maxPayloadBytes)
        {
            return trimmed;
        }

        return CreateAllUnavailableSummary(
            trimmed.CollectedAtUtc,
            FieldAvailabilityStatus.Unavailable,
            sizeCapCode);
    }

    private static OverviewField<EventLogChannelSummary?> TrimEventTopIds(OverviewField<EventLogChannelSummary?> field)
    {
        if (!field.IsAvailable || field.Value is null || field.Value.TopEventIds.Count == 0)
        {
            return field;
        }

        return OverviewField<EventLogChannelSummary?>.FromValue(
            field.Value with
            {
                TopEventIds = Array.Empty<EventIdCount>(),
                Truncated = true,
            });
    }

    private static OverviewField<ProcessSummary?> TrimTopProcesses(OverviewField<ProcessSummary?> field)
    {
        if (!field.IsAvailable || field.Value is null || field.Value.TopMemoryWorkingSets.Count == 0)
        {
            return field;
        }

        return OverviewField<ProcessSummary?>.FromValue(
            field.Value with
            {
                TopMemoryWorkingSets = Array.Empty<RankedProcessMemoryEntry>(),
                Truncated = true,
            });
    }

    private static int MeasureUtf8Bytes(SystemDiagnosticsSummary summary)
        => JsonSerializer.SerializeToUtf8Bytes(summary).Length;

    private static SystemDiagnosticsSummary CreateAllUnavailableSummary(
        DateTimeOffset collectedAtUtc,
        FieldAvailabilityStatus status,
        string reasonCode)
        => new()
        {
            CollectedAtUtc = collectedAtUtc,
            CpuUsage = OverviewField<CpuUsageSummary?>.Unavailable(status, reasonCode),
            PhysicalMemory = OverviewField<PhysicalMemorySummary?>.Unavailable(status, reasonCode),
            SystemDrive = OverviewField<SystemDriveSummary?>.Unavailable(status, reasonCode),
            Processes = OverviewField<ProcessSummary?>.Unavailable(status, reasonCode),
            Services = OverviewField<ServiceSummary?>.Unavailable(status, reasonCode),
            NetworkInterfaces = OverviewField<NetworkInterfaceSummary?>.Unavailable(status, reasonCode),
            SystemEvents = OverviewField<EventLogChannelSummary?>.Unavailable(status, reasonCode),
            ApplicationEvents = OverviewField<EventLogChannelSummary?>.Unavailable(status, reasonCode),
        };

    private static TimeSpan ClampDuration(TimeSpan value, TimeSpan min, TimeSpan max)
    {
        if (value < min)
        {
            return min;
        }

        return value > max ? max : value;
    }
}

public sealed class AuthorizedSystemOverviewCollector : ISystemOverviewCollector
{
    private readonly ISystemOverviewCollector _baseCollector;
    private readonly IDiagnosticsCollector? _diagnosticsCollector;
    private readonly bool _includeDiagnostics;

    public AuthorizedSystemOverviewCollector(
        ISystemOverviewCollector baseCollector,
        IDiagnosticsCollector? diagnosticsCollector = null,
        bool includeDiagnostics = false)
    {
        _baseCollector = baseCollector ?? throw new ArgumentNullException(nameof(baseCollector));
        if (includeDiagnostics && diagnosticsCollector is null)
        {
            throw new ArgumentNullException(
                nameof(diagnosticsCollector),
                "A diagnostics collector is required when extended diagnostics are authorized.");
        }

        _diagnosticsCollector = diagnosticsCollector;
        _includeDiagnostics = includeDiagnostics;
    }

    public bool IncludesDiagnostics => _includeDiagnostics;

    public async Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var overview = await _baseCollector.CollectAsync(deviceId, cancellationToken).ConfigureAwait(false);
        if (!_includeDiagnostics)
        {
            return overview.Diagnostics is null
                ? overview
                : overview with { Diagnostics = null };
        }

        cancellationToken.ThrowIfCancellationRequested();
        var diagnostics = await _diagnosticsCollector!.CollectAsync(cancellationToken).ConfigureAwait(false);
        return overview with { Diagnostics = diagnostics };
    }
}
