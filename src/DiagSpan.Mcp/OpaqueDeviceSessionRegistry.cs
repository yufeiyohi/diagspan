using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using DiagSpan.Core.Sessions;

namespace DiagSpan.Mcp;

internal sealed partial class OpaqueDeviceSessionRegistry
{
    private const string DeviceIdPrefix = "dev_";
    private const int RandomIdBytes = 16;

    private readonly Func<IReadOnlyList<DeviceSessionSnapshot>> _sessionsProvider;
    private readonly TimeProvider _timeProvider;
    private readonly object _sync = new();

    // Active mappings valid for the current host run and exact connection generation only.
    private readonly Dictionary<string, ActiveSessionMapping> _sessionIdToMapping = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _deviceIdToSessionId = new(StringComparer.Ordinal);

    // Every opaque ID issued during this run so collisions or re-use are impossible.
    private readonly HashSet<string> _issuedDeviceIds = new(StringComparer.Ordinal);

    public OpaqueDeviceSessionRegistry(
        Func<IReadOnlyList<DeviceSessionSnapshot>> sessionsProvider,
        TimeProvider timeProvider)
    {
        _sessionsProvider = sessionsProvider ?? throw new ArgumentNullException(nameof(sessionsProvider));
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
    }

    public IReadOnlyList<(string DeviceId, DeviceSessionSnapshot Snapshot)> ListEligibleDevices()
    {
        var liveEligible = FetchLiveEligibleSessions();
        var results = new List<(string DeviceId, DeviceSessionSnapshot Snapshot)>(liveEligible.Count);

        lock (_sync)
        {
            ReconcileLocked(liveEligible);
            foreach (var (sessionId, snapshot) in liveEligible)
            {
                if (_sessionIdToMapping.TryGetValue(sessionId, out var mapping)
                    && mapping.ConnectionGeneration == snapshot.ConnectionGeneration)
                {
                    results.Add((mapping.DeviceId, snapshot));
                }
            }
        }

        // Order by opaque deviceId so internal session creation order or real IDs are never leaked.
        results.Sort(static (a, b) => string.CompareOrdinal(a.DeviceId, b.DeviceId));
        return results;
    }

    public bool TryResolveEligibleSession(string? deviceId, out DeviceSessionSnapshot? snapshot)
    {
        snapshot = null;
        if (!IsValidOpaqueDeviceId(deviceId))
        {
            return false;
        }

        var liveEligible = FetchLiveEligibleSessions();

        lock (_sync)
        {
            ReconcileLocked(liveEligible);
            if (!_deviceIdToSessionId.TryGetValue(deviceId!, out var sessionId))
            {
                return false;
            }

            if (!liveEligible.TryGetValue(sessionId, out var eligibleSnapshot))
            {
                return false;
            }

            if (!_sessionIdToMapping.TryGetValue(sessionId, out var mapping)
                || mapping.ConnectionGeneration != eligibleSnapshot.ConnectionGeneration
                || !string.Equals(mapping.DeviceId, deviceId, StringComparison.Ordinal))
            {
                return false;
            }

            snapshot = eligibleSnapshot;
            return true;
        }
    }

    public bool TryGetDeviceId(string sessionId, out string deviceId)
    {
        deviceId = string.Empty;
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return false;
        }

        var normalizedSessionId = sessionId.Trim();
        var liveEligible = FetchLiveEligibleSessionsSafe();

        lock (_sync)
        {
            ReconcileLocked(liveEligible);
            if (_sessionIdToMapping.TryGetValue(normalizedSessionId, out var existing))
            {
                deviceId = existing.DeviceId;
                return true;
            }

            return false;
        }
    }

    public bool TryGetSessionId(string deviceId, out string sessionId)
    {
        sessionId = string.Empty;
        if (!IsValidOpaqueDeviceId(deviceId))
        {
            return false;
        }

        var liveEligible = FetchLiveEligibleSessionsSafe();

        lock (_sync)
        {
            ReconcileLocked(liveEligible);
            if (_deviceIdToSessionId.TryGetValue(deviceId, out var existing))
            {
                sessionId = existing;
                return true;
            }

            return false;
        }
    }

    public IReadOnlyDictionary<string, string> GetActiveDeviceIdMap()
    {
        var liveEligible = FetchLiveEligibleSessionsSafe();

        lock (_sync)
        {
            ReconcileLocked(liveEligible);
            var map = new Dictionary<string, string>(_sessionIdToMapping.Count, StringComparer.Ordinal);
            foreach (var (sessionId, mapping) in _sessionIdToMapping)
            {
                map[sessionId] = mapping.DeviceId;
            }

            return map;
        }
    }

    public void Clear()
    {
        lock (_sync)
        {
            _sessionIdToMapping.Clear();
            _deviceIdToSessionId.Clear();
        }
    }

    private Dictionary<string, DeviceSessionSnapshot> FetchLiveEligibleSessions()
    {
        var now = _timeProvider.GetUtcNow();
        var raw = _sessionsProvider();
        var eligible = new Dictionary<string, DeviceSessionSnapshot>(StringComparer.Ordinal);

        if (raw is null)
        {
            return eligible;
        }

        foreach (var snapshot in raw)
        {
            if (IsEligible(snapshot, now))
            {
                // Deduplicate safely if a caller supplies duplicates; first valid entry wins.
                eligible.TryAdd(snapshot.SessionId, snapshot);
            }
        }

        return eligible;
    }

    private Dictionary<string, DeviceSessionSnapshot> FetchLiveEligibleSessionsSafe()
    {
        try
        {
            return FetchLiveEligibleSessions();
        }
        catch
        {
            return new Dictionary<string, DeviceSessionSnapshot>(StringComparer.Ordinal);
        }
    }

    private static bool IsEligible(DeviceSessionSnapshot? snapshot, DateTimeOffset now)
    {
        if (snapshot is null)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(snapshot.SessionId))
        {
            return false;
        }

        if (snapshot.State != SessionState.Connected)
        {
            return false;
        }

        if (snapshot.EndReason != SessionEndReason.None)
        {
            return false;
        }

        if (snapshot.OfflineSinceUtc is not null)
        {
            return false;
        }

        if (now >= snapshot.ExpiresAtUtc)
        {
            return false;
        }

        if (snapshot.LatestOverview is null)
        {
            return false;
        }

        return true;
    }

    private void ReconcileLocked(Dictionary<string, DeviceSessionSnapshot> liveEligible)
    {
        // Permanently revoke mappings for any session that disconnected, expired, was revoked,
        // lost its snapshot, or resumed under a new connection generation.
        List<string>? toRevoke = null;
        foreach (var (existingSessionId, mapping) in _sessionIdToMapping)
        {
            if (!liveEligible.TryGetValue(existingSessionId, out var liveSnapshot)
                || liveSnapshot.ConnectionGeneration != mapping.ConnectionGeneration)
            {
                toRevoke ??= new List<string>();
                toRevoke.Add(existingSessionId);
            }
        }

        if (toRevoke is not null)
        {
            foreach (var sessionId in toRevoke)
            {
                if (_sessionIdToMapping.Remove(sessionId, out var revokedMapping))
                {
                    _deviceIdToSessionId.Remove(revokedMapping.DeviceId);
                }
            }
        }

        // Assign a fresh random opaque deviceId to any newly eligible session or rotated generation.
        foreach (var (sessionId, snapshot) in liveEligible)
        {
            if (!_sessionIdToMapping.ContainsKey(sessionId))
            {
                var deviceId = GenerateUniqueDeviceIdLocked();
                _sessionIdToMapping[sessionId] = new ActiveSessionMapping(deviceId, snapshot.ConnectionGeneration);
                _deviceIdToSessionId[deviceId] = sessionId;
            }
        }
    }

    private string GenerateUniqueDeviceIdLocked()
    {
        Span<byte> randomBytes = stackalloc byte[RandomIdBytes];
        string candidate;
        do
        {
            RandomNumberGenerator.Fill(randomBytes);
            candidate = DeviceIdPrefix + Base64Url.EncodeToString(randomBytes);
        }
        while (!_issuedDeviceIds.Add(candidate));

        return candidate;
    }

    internal static bool IsValidOpaqueDeviceId(string? deviceId)
        => !string.IsNullOrWhiteSpace(deviceId)
           && deviceId.Length <= 32
           && OpaqueDeviceIdRegex().IsMatch(deviceId);

    [GeneratedRegex(@"\Adev_[A-Za-z0-9_-]{22}\z", RegexOptions.CultureInvariant)]
    private static partial Regex OpaqueDeviceIdRegex();

    private readonly record struct ActiveSessionMapping(string DeviceId, long ConnectionGeneration);
}
