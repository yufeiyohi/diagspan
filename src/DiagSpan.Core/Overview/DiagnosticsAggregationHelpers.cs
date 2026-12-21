namespace DiagSpan.Core.Overview;

public readonly record struct RenderedEventRecord(
    bool RenderSucceeded,
    int EventId,
    int Level);

/// <summary>
/// Pure cross-platform aggregation logic shared by native diagnostics probes and synthetic tests.
/// Guarantees every fetched event consumes the inspection cap, render/level failures never produce
/// fake-zero summaries, and working-set read failures mark process summaries incomplete.
/// </summary>
public sealed class EventLogChannelAggregator
{
    private readonly string _channelName;
    private readonly int _lookbackHours;
    private readonly int _maxEventsToInspect;
    private readonly int _maxTopEventIds;
    private readonly Dictionary<int, int> _idCounts = new();

    private int _criticalCount;
    private int _errorCount;
    private int _warningCount;
    private int _inspectedCount;
    private bool _truncated;
    private OverviewField<EventLogChannelSummary?>? _failure;

    public EventLogChannelAggregator(
        string channelName,
        int lookbackHours,
        int maxEventsToInspect,
        int maxTopEventIds)
    {
        _channelName = channelName ?? string.Empty;
        _lookbackHours = Math.Clamp(lookbackHours, 1, DiagnosticsLimits.EventLookbackHours);
        _maxEventsToInspect = Math.Clamp(maxEventsToInspect, 1, DiagnosticsLimits.MaxEventsInspectedPerChannel);
        _maxTopEventIds = Math.Clamp(maxTopEventIds, 1, DiagnosticsLimits.MaxTopEventIdsPerChannel);
    }

    public int InspectedCount => _inspectedCount;
    public int RemainingBudgetWithSentinel => (_maxEventsToInspect - _inspectedCount) + 1;
    public bool IsStopped => _truncated || _failure is not null;
    public OverviewField<EventLogChannelSummary?>? Failure => _failure;

    /// <summary>
    /// Processes a single fetched event handle/record. Every fetched event consumes the cap.
    /// Returns false when processing should stop immediately (cap exceeded or fatal render/level failure).
    /// </summary>
    public bool TryAddFetchedEvent(RenderedEventRecord record)
    {
        if (_failure is not null || _truncated)
        {
            return false;
        }

        if (_inspectedCount >= _maxEventsToInspect)
        {
            _truncated = true;
            return false;
        }

        // Every fetched event consumes the inspection limit before validation.
        _inspectedCount++;

        if (!record.RenderSucceeded)
        {
            _failure = OverviewField<EventLogChannelSummary?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                $"Diagnostics.{_channelName}EventsRenderFailed");
            return false;
        }

        if (record.EventId < 0)
        {
            _failure = OverviewField<EventLogChannelSummary?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                $"Diagnostics.{_channelName}EventsInvalidRecord");
            return false;
        }

        switch (record.Level)
        {
            case 1:
                _criticalCount++;
                break;
            case 2:
                _errorCount++;
                break;
            case 3:
                _warningCount++;
                break;
            default:
                _failure = OverviewField<EventLogChannelSummary?>.Unavailable(
                    FieldAvailabilityStatus.Unavailable,
                    $"Diagnostics.{_channelName}EventsInvalidLevel");
                return false;
        }

        _idCounts[record.EventId] = _idCounts.TryGetValue(record.EventId, out var c) ? c + 1 : 1;
        return true;
    }

    public void MarkTruncated()
    {
        _truncated = true;
    }

    public OverviewField<EventLogChannelSummary?> BuildResult()
    {
        if (_failure is not null)
        {
            return _failure;
        }

        var topIds = _idCounts
            .OrderByDescending(kv => kv.Value)
            .ThenBy(kv => kv.Key)
            .Take(_maxTopEventIds)
            .Select(kv => new EventIdCount(kv.Key, kv.Value))
            .ToArray();

        var truncated = _truncated || _idCounts.Count > topIds.Length;

        return OverviewField<EventLogChannelSummary?>.FromValue(
            new EventLogChannelSummary(
                _lookbackHours,
                _criticalCount,
                _errorCount,
                _warningCount,
                topIds,
                _inspectedCount,
                truncated));
    }
}

public sealed class ProcessWorkingSetAggregator
{
    private readonly int _totalProcessCount;
    private readonly int _topLimit;
    private readonly List<long> _topWorkingSets;
    private int _readableCount;
    private bool _incomplete;

    public ProcessWorkingSetAggregator(int totalProcessCount, int maxTopWorkingSets, bool scanLimitExceeded)
    {
        _totalProcessCount = totalProcessCount;
        _topLimit = Math.Clamp(maxTopWorkingSets, 1, DiagnosticsLimits.MaxTopMemoryProcesses);
        _topWorkingSets = new List<long>(_topLimit + 1);
        _incomplete = scanLimitExceeded;
    }

    public void RecordWorkingSetReadSuccess(long workingSetBytes)
    {
        if (workingSetBytes < 0)
        {
            _incomplete = true;
            return;
        }

        _readableCount++;

        if (_topWorkingSets.Count < _topLimit)
        {
            _topWorkingSets.Add(workingSetBytes);
            return;
        }

        var minIndex = 0;
        var minValue = _topWorkingSets[0];
        for (var j = 1; j < _topWorkingSets.Count; j++)
        {
            if (_topWorkingSets[j] < minValue)
            {
                minValue = _topWorkingSets[j];
                minIndex = j;
            }
        }

        if (workingSetBytes > minValue)
        {
            _topWorkingSets[minIndex] = workingSetBytes;
        }
    }

    public void RecordWorkingSetReadFailure()
    {
        _incomplete = true;
    }

    public OverviewField<ProcessSummary?> BuildResult()
    {
        if (_totalProcessCount <= 0)
        {
            return OverviewField<ProcessSummary?>.Unavailable(
                FieldAvailabilityStatus.Unavailable,
                "Diagnostics.ProcessesInvalid");
        }

        if (_readableCount == 0)
        {
            return OverviewField<ProcessSummary?>.Unavailable(
                FieldAvailabilityStatus.InsufficientPermissions,
                "Permission.ProcessesWorkingSetUnavailable");
        }

        _topWorkingSets.Sort((a, b) => b.CompareTo(a));
        var ranked = new RankedProcessMemoryEntry[_topWorkingSets.Count];
        for (var i = 0; i < _topWorkingSets.Count; i++)
        {
            ranked[i] = new RankedProcessMemoryEntry(i + 1, _topWorkingSets[i]);
        }

        var truncated = _incomplete || _totalProcessCount > ranked.Length;
        return OverviewField<ProcessSummary?>.FromValue(
            new ProcessSummary(_totalProcessCount, ranked, truncated));
    }
}
