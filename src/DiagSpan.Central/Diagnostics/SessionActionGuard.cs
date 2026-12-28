namespace DiagSpan.Central.Diagnostics;

public enum SessionActionKind
{
    Refresh = 0,
    ConnectivityCheck = 1,
}

/// <summary>
/// Bounded per-session single-flight and cooldown guard for active device diagnostic actions
/// (refresh and connectivity checks). Enforces a hard upper bound on tracked slots so memory
/// stays bounded even under concurrent load across many sessions.
/// </summary>
public sealed class SessionActionGuard
{
    public const int DefaultMaxTrackedEntries = 4_096;

    private readonly object _sync = new();
    private readonly Dictionary<(string SessionId, SessionActionKind Kind), ActionSlot> _slots = new();
    private readonly TimeProvider _timeProvider;
    private readonly int _maxTrackedEntries;

    public SessionActionGuard(TimeProvider timeProvider)
        : this(timeProvider, DefaultMaxTrackedEntries)
    {
    }

    public SessionActionGuard(TimeProvider timeProvider, int maxTrackedEntries)
    {
        _timeProvider = timeProvider;
        _maxTrackedEntries = Math.Max(1, maxTrackedEntries);
    }

    public bool TryBegin(string sessionId, SessionActionKind kind, TimeSpan cooldown)
    {
        var key = (sessionId.Trim(), kind);
        var nowUtc = _timeProvider.GetUtcNow();

        lock (_sync)
        {
            if (_slots.TryGetValue(key, out var slot))
            {
                if (slot.InFlight)
                {
                    return false;
                }

                if (cooldown > TimeSpan.Zero
                    && slot.LastCompletedUtc is DateTimeOffset lastDone
                    && nowUtc - lastDone < cooldown)
                {
                    return false;
                }

                slot.InFlight = true;
                return true;
            }

            PruneIfOversizedLocked(nowUtc, cooldown);
            if (_slots.Count >= _maxTrackedEntries)
            {
                // Hard cap reached with all entries active/cooling down: fail busy (429) rather than growing unbounded.
                return false;
            }

            _slots[key] = new ActionSlot { InFlight = true };
            return true;
        }
    }

    public void End(string sessionId, SessionActionKind kind, bool recordCooldown)
    {
        var key = (sessionId.Trim(), kind);
        var nowUtc = _timeProvider.GetUtcNow();

        lock (_sync)
        {
            if (!_slots.TryGetValue(key, out var slot))
            {
                return;
            }

            slot.InFlight = false;
            if (recordCooldown)
            {
                slot.LastCompletedUtc = nowUtc;
            }
            else if (slot.LastCompletedUtc is null)
            {
                _slots.Remove(key);
            }
        }
    }

    public void ClearForSessions(IEnumerable<string> sessionIds)
    {
        var ids = new HashSet<string>(
            sessionIds.Where(static s => !string.IsNullOrWhiteSpace(s)).Select(static s => s.Trim()),
            StringComparer.Ordinal);
        if (ids.Count == 0)
        {
            return;
        }

        lock (_sync)
        {
            var keys = _slots.Keys.Where(k => ids.Contains(k.SessionId)).ToList();
            foreach (var k in keys)
            {
                _slots.Remove(k);
            }
        }
    }

    private void PruneIfOversizedLocked(DateTimeOffset nowUtc, TimeSpan cooldown)
    {
        if (_slots.Count < _maxTrackedEntries)
        {
            return;
        }

        var expiryWindow = cooldown > TimeSpan.FromMinutes(1) ? cooldown : TimeSpan.FromMinutes(1);
        var staleKeys = _slots
            .Where(kv => !kv.Value.InFlight
                && (kv.Value.LastCompletedUtc is null || nowUtc - kv.Value.LastCompletedUtc.Value >= expiryWindow))
            .Select(static kv => kv.Key)
            .ToList();

        foreach (var k in staleKeys)
        {
            _slots.Remove(k);
        }
    }

    private sealed class ActionSlot
    {
        public bool InFlight { get; set; }
        public DateTimeOffset? LastCompletedUtc { get; set; }
    }
}
