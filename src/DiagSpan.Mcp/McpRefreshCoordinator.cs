using DiagSpan.Core.Audit;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Sessions;

namespace DiagSpan.Mcp;

internal sealed class McpRefreshCoordinator : IDisposable
{
    public const int MaxTrackedJobs = 256;
    public const int MaxConcurrentGlobalRefreshes = 4;
    public const int MaxRefreshesPerDevicePerWindow = 3;
    public static readonly TimeSpan DeviceRateLimitWindow = TimeSpan.FromMinutes(1);
    public static readonly TimeSpan DefaultRefreshTimeout = TimeSpan.FromSeconds(15);

    private readonly OpaqueDeviceSessionRegistry _registry;
    private readonly Func<string, long, string, CancellationToken, Task<bool>>? _refreshDelegate;
    private readonly IMcpRequestJournal? _journal;
    private readonly TimeProvider _timeProvider;
    private readonly string _auditSessionId;
    private readonly string _authIdentity;
    private readonly Action<string, string?> _trackIssuedRequest;
    private readonly CancellationTokenSource _shutdownCts = new();
    private readonly object _sync = new();

    private readonly Dictionary<string, RefreshJob> _jobs = new(StringComparer.Ordinal);
    private readonly Queue<string> _jobOrder = new();
    private readonly Dictionary<string, string> _pendingByDevice = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Queue<DateTimeOffset>> _rateLimitByDevice = new(StringComparer.Ordinal);

    private int _activePendingCount;
    private bool _disposed;

    public McpRefreshCoordinator(
        OpaqueDeviceSessionRegistry registry,
        Func<string, long, string, CancellationToken, Task<bool>>? refreshDelegate,
        IMcpRequestJournal? journal,
        TimeProvider timeProvider,
        string auditSessionId,
        string authIdentity,
        Action<string, string?> trackIssuedRequest)
    {
        _registry = registry ?? throw new ArgumentNullException(nameof(registry));
        _refreshDelegate = refreshDelegate;
        _journal = journal;
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        _auditSessionId = auditSessionId ?? throw new ArgumentNullException(nameof(auditSessionId));
        _authIdentity = authIdentity ?? throw new ArgumentNullException(nameof(authIdentity));
        _trackIssuedRequest = trackIssuedRequest ?? throw new ArgumentNullException(nameof(trackIssuedRequest));
    }

    public bool TryStartRefresh(
        string deviceId,
        DeviceSessionSnapshot snapshot,
        DiagnosticScopes effectiveScopes,
        string? peerIpv4,
        out McpRefreshStatusResult? result,
        out DiagSpanToolErrorKind errorKind)
    {
        result = null;
        errorKind = default;

        if (_refreshDelegate is null || !effectiveScopes.HasFlag(DiagnosticScopes.Refresh))
        {
            errorKind = DiagSpanToolErrorKind.FieldUnavailable;
            return false;
        }

        var now = _timeProvider.GetUtcNow();
        RefreshJob job;

        lock (_sync)
        {
            if (_disposed || _shutdownCts.IsCancellationRequested)
            {
                errorKind = DiagSpanToolErrorKind.FieldUnavailable;
                return false;
            }

            if (_pendingByDevice.ContainsKey(deviceId) || _activePendingCount >= MaxConcurrentGlobalRefreshes)
            {
                errorKind = DiagSpanToolErrorKind.RateLimited;
                return false;
            }

            if (!TryConsumeRateLimitLocked(deviceId, now))
            {
                errorKind = DiagSpanToolErrorKind.RateLimited;
                return false;
            }

            EvictOldestCompletedIfFullLocked();

            var requestId = RequestJournal.NewId();
            job = new RefreshJob(
                requestId,
                deviceId,
                snapshot.SessionId,
                snapshot.ConnectionGeneration,
                snapshot.LatestOverview?.CollectedAtUtc);

            _jobs[requestId] = job;
            _jobOrder.Enqueue(requestId);
            _pendingByDevice[deviceId] = requestId;
            _activePendingCount++;
        }

        _trackIssuedRequest(job.RequestId, deviceId);

        // Kick off bounded async refresh; synchronous delegates complete inline, async delegates yield immediately.
        _ = ExecuteRefreshAsync(job, effectiveScopes, peerIpv4);

        string currentState;
        DateTimeOffset? currentCollectedAt;
        lock (_sync)
        {
            currentState = job.State;
            currentCollectedAt = job.CollectedAtUtc;
        }

        result = new McpRefreshStatusResult(
            DeviceId: deviceId,
            CollectedAtUtc: OverviewSanitizer.SanitizeCollectedAtUtc(currentCollectedAt),
            Status: "Available",
            RequestId: job.RequestId,
            State: currentState);

        return true;
    }

    public bool TryGetStatus(
        string deviceId,
        DeviceSessionSnapshot snapshot,
        string requestId,
        out McpRefreshStatusResult? result)
    {
        result = null;
        if (string.IsNullOrWhiteSpace(requestId) || requestId.Length > 64)
        {
            return false;
        }

        lock (_sync)
        {
            if (_disposed || !_jobs.TryGetValue(requestId, out var job))
            {
                return false;
            }

            // Strictly bound to the exact device, session, and connection generation of this run.
            if (!string.Equals(job.DeviceId, deviceId, StringComparison.Ordinal)
                || !string.Equals(job.SessionId, snapshot.SessionId, StringComparison.Ordinal)
                || job.ConnectionGeneration != snapshot.ConnectionGeneration)
            {
                return false;
            }

            var collectedAt = job.State == "Completed"
                ? (snapshot.LatestOverview?.CollectedAtUtc ?? job.CollectedAtUtc)
                : (snapshot.LatestOverview?.CollectedAtUtc ?? job.CollectedAtUtc);

            result = new McpRefreshStatusResult(
                DeviceId: deviceId,
                CollectedAtUtc: OverviewSanitizer.SanitizeCollectedAtUtc(collectedAt),
                Status: "Available",
                RequestId: job.RequestId,
                State: job.State);
            return true;
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            foreach (var job in _jobs.Values)
            {
                if (job.State == "Pending")
                {
                    job.State = "Failed";
                }
            }

            _jobs.Clear();
            _jobOrder.Clear();
            _pendingByDevice.Clear();
            _rateLimitByDevice.Clear();
            _activePendingCount = 0;
        }

        try
        {
            _shutdownCts.Cancel();
        }
        catch
        {
            // Ignore cancellation callback failures on shutdown.
        }

        _shutdownCts.Dispose();
    }

    private async Task ExecuteRefreshAsync(
        RefreshJob job,
        DiagnosticScopes effectiveScopes,
        string? peerIpv4)
    {
        var startTs = _timeProvider.GetTimestamp();
        var fields = GetRequestedScopeFields(effectiveScopes);
        var finalState = "Failed";
        var traceResult = "Failed";
        string? errorCode = "REFRESH_FAILED";
        DateTimeOffset? finalCollectedAt = job.CollectedAtUtc;

        CancellationToken shutdownToken;
        try
        {
            shutdownToken = _shutdownCts.Token;
        }
        catch (ObjectDisposedException)
        {
            CompleteJob(job, "Failed", finalCollectedAt);
            return;
        }

        using var timeoutCts = new CancellationTokenSource(DefaultRefreshTimeout, _timeProvider);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken, timeoutCts.Token);

        try
        {
            var succeeded = await _refreshDelegate!(
                job.SessionId,
                job.ConnectionGeneration,
                job.RequestId,
                linkedCts.Token).ConfigureAwait(false);

            if (succeeded && !shutdownToken.IsCancellationRequested)
            {
                if (_registry.TryResolveEligibleSession(job.DeviceId, out var refreshed)
                    && refreshed is not null
                    && string.Equals(refreshed.SessionId, job.SessionId, StringComparison.Ordinal)
                    && refreshed.ConnectionGeneration == job.ConnectionGeneration)
                {
                    finalState = "Completed";
                    traceResult = "Success";
                    errorCode = null;
                    finalCollectedAt = refreshed.LatestOverview?.CollectedAtUtc ?? finalCollectedAt;
                }
                else
                {
                    finalState = "Failed";
                    traceResult = "Failed";
                    errorCode = "DEVICE_NOT_FOUND";
                }
            }
        }
        catch (OperationCanceledException) when (shutdownToken.IsCancellationRequested)
        {
            finalState = "Failed";
            traceResult = "Failed";
            errorCode = "CANCELLED";
        }
        catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested)
        {
            finalState = "Failed";
            traceResult = "Timeout";
            errorCode = "TIMEOUT";
        }
        catch
        {
            finalState = "Failed";
            traceResult = "Failed";
            errorCode = "REFRESH_FAILED";
        }
        finally
        {
            if (!HasRecordedHostToClientTrace(job.RequestId))
            {
                var elapsedMs = (long)Math.Max(0, _timeProvider.GetElapsedTime(startTs).TotalMilliseconds);
                TryRecordJournal(new RequestTrace
                {
                    RequestId = job.RequestId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    SessionId = _auditSessionId,
                    DeviceId = job.DeviceId,
                    PeerIpv4 = peerIpv4,
                    Method = "refresh_snapshot",
                    Fields = fields,
                    Parameters = new Dictionary<string, string>(StringComparer.Ordinal)
                    {
                        ["scopes"] = FormatScopes(effectiveScopes),
                    },
                    CacheHit = false,
                    ReturnedFieldCount = finalState == "Completed" ? fields.Length : 0,
                    InspectedCount = null,
                    Truncated = false,
                    Bytes = null,
                    DurationMs = elapsedMs,
                    Result = traceResult,
                    ErrorCode = errorCode,
                    Initiator = "mcp_refresh",
                    AuthIdentity = _authIdentity,
                });
            }

            CompleteJob(job, finalState, finalCollectedAt);
        }
    }

    private bool HasRecordedHostToClientTrace(string requestId)
    {
        if (_journal is null)
        {
            return false;
        }

        try
        {
            var entries = _journal.Snapshot();
            foreach (var entry in entries)
            {
                if (entry is not null
                    && string.Equals(entry.RequestId, requestId, StringComparison.Ordinal)
                    && string.Equals(entry.Direction, "host_to_client", StringComparison.Ordinal)
                    && string.Equals(entry.Method, "refresh_snapshot", StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }
        catch
        {
            // Fall back to writing coordinator trace if snapshot fails.
        }

        return false;
    }

    private void CompleteJob(RefreshJob job, string state, DateTimeOffset? collectedAtUtc)
    {
        lock (_sync)
        {
            job.State = state;
            job.CollectedAtUtc = collectedAtUtc;
            if (_pendingByDevice.TryGetValue(job.DeviceId, out var pendingReqId)
                && string.Equals(pendingReqId, job.RequestId, StringComparison.Ordinal))
            {
                _pendingByDevice.Remove(job.DeviceId);
            }

            if (_activePendingCount > 0)
            {
                _activePendingCount--;
            }
        }
    }

    private bool TryConsumeRateLimitLocked(string deviceId, DateTimeOffset now)
    {
        if (!_rateLimitByDevice.TryGetValue(deviceId, out var queue))
        {
            queue = new Queue<DateTimeOffset>();
            _rateLimitByDevice[deviceId] = queue;
        }

        var cutoff = now - DeviceRateLimitWindow;
        while (queue.Count > 0 && queue.Peek() <= cutoff)
        {
            queue.Dequeue();
        }

        if (queue.Count >= MaxRefreshesPerDevicePerWindow)
        {
            return false;
        }

        queue.Enqueue(now);
        return true;
    }

    private void EvictOldestCompletedIfFullLocked()
    {
        while (_jobs.Count >= MaxTrackedJobs && _jobOrder.Count > 0)
        {
            var oldest = _jobOrder.Dequeue();
            if (_jobs.TryGetValue(oldest, out var existing) && existing.State == "Pending")
            {
                _jobOrder.Enqueue(oldest);
                break;
            }

            _jobs.Remove(oldest);
        }
    }

    private void TryRecordJournal(RequestTrace trace)
    {
        if (_journal is null)
        {
            return;
        }

        try
        {
            _journal.Record(trace);
        }
        catch
        {
            // Logging failure must never affect diagnostic availability.
        }
    }

    internal static string[] GetRequestedScopeFields(DiagnosticScopes scopes)
    {
        var list = new List<string>(8) { "overview" };
        if (scopes.HasFlag(DiagnosticScopes.Identity))
        {
            list.Add("identity");
        }

        if (scopes.HasFlag(DiagnosticScopes.Events))
        {
            list.Add("events");
        }

        if (scopes.HasFlag(DiagnosticScopes.Network))
        {
            list.Add("networkDiagnostics");
        }

        if (scopes.HasFlag(DiagnosticScopes.SystemInfo))
        {
            list.Add("systemDiagnostics");
        }

        if (scopes.HasFlag(DiagnosticScopes.SecurityEvents)) list.Add("securityEvents");
        if (scopes.HasFlag(DiagnosticScopes.ProcessArguments)) list.Add("processArguments");
        if (scopes.HasFlag(DiagnosticScopes.Connectivity))
        {
            list.Add("probeAliases");
        }

        return list.ToArray();
    }

    internal static string FormatScopes(DiagnosticScopes scopes)
    {
        if (scopes == DiagnosticScopes.None)
        {
            return "None";
        }

        var parts = new List<string>(6);
        if (scopes.HasFlag(DiagnosticScopes.Identity)) parts.Add("Identity");
        if (scopes.HasFlag(DiagnosticScopes.Events)) parts.Add("Events");
        if (scopes.HasFlag(DiagnosticScopes.Network)) parts.Add("Network");
        if (scopes.HasFlag(DiagnosticScopes.SystemInfo)) parts.Add("SystemInfo");
        if (scopes.HasFlag(DiagnosticScopes.Refresh)) parts.Add("Refresh");
        if (scopes.HasFlag(DiagnosticScopes.Connectivity)) parts.Add("Connectivity");
        if (scopes.HasFlag(DiagnosticScopes.SecurityEvents)) parts.Add("SecurityEvents");
        if (scopes.HasFlag(DiagnosticScopes.ProcessArguments)) parts.Add("ProcessArguments");
        return string.Join(",", parts);
    }

    private sealed class RefreshJob
    {
        public RefreshJob(
            string requestId,
            string deviceId,
            string sessionId,
            long connectionGeneration,
            DateTimeOffset? collectedAtUtc)
        {
            RequestId = requestId;
            DeviceId = deviceId;
            SessionId = sessionId;
            ConnectionGeneration = connectionGeneration;
            CollectedAtUtc = collectedAtUtc;
            State = "Pending";
        }

        public string RequestId { get; }
        public string DeviceId { get; }
        public string SessionId { get; }
        public long ConnectionGeneration { get; }
        public string State { get; set; }
        public DateTimeOffset? CollectedAtUtc { get; set; }
    }
}
