using System.Collections.Concurrent;
using System.Security.Cryptography;
using DiagSpan.Central.Models;
using DiagSpan.Core.Storage;

namespace DiagSpan.Central.Persistence;

public sealed class InMemoryHealthProbe : ICentralHealthProbe
{
    public bool Healthy { get; set; } = true;
    public Task<bool> IsHealthyAsync(CancellationToken ct) => Task.FromResult(Healthy);
}

public sealed class NoOpSchemaInitializer : ICentralSchemaInitializer
{
    public Task InitializeAsync(CancellationToken ct) => Task.CompletedTask;
}

public sealed class InMemoryUserPreferenceStore : IUserPreferenceStore
{
    private readonly ConcurrentDictionary<(string Provider, string UserKey), string> _layouts = new();

    public Task<string?> GetLayoutAsync(string provider, string userKey, CancellationToken ct)
    {
        var key = (provider.Trim().ToLowerInvariant(), userKey.Trim().ToLowerInvariant());
        return Task.FromResult(_layouts.TryGetValue(key, out var layout) ? layout : null);
    }

    public Task SaveLayoutAsync(
        string provider,
        string userKey,
        string layout,
        DateTimeOffset updatedAtUtc,
        CancellationToken ct)
    {
        if (!CentralLayouts.IsValid(layout))
        {
            throw new ArgumentException("Invalid layout value.", nameof(layout));
        }

        var key = (provider.Trim().ToLowerInvariant(), userKey.Trim().ToLowerInvariant());
        _layouts[key] = layout;
        return Task.CompletedTask;
    }
}

public sealed class InMemoryTrustedDeviceStore : ITrustedDeviceStore
{
    private readonly object _sync = new();
    private readonly Dictionary<string, TrustedDeviceRecord> _devices = new(StringComparer.Ordinal);

    public TrustedDeviceRecord? GetByKeyId(string clientKeyId)
    {
        if (string.IsNullOrWhiteSpace(clientKeyId))
        {
            return null;
        }

        var norm = clientKeyId.Trim().ToLowerInvariant();
        lock (_sync)
        {
            return _devices.TryGetValue(norm, out var rec) ? rec : null;
        }
    }

    public IReadOnlyList<TrustedDeviceRecord> GetAll()
    {
        lock (_sync)
        {
            return _devices.Values
                .OrderByDescending(d => d.LastSeenAtUtc)
                .ThenBy(d => d.ClientKeyId, StringComparer.Ordinal)
                .ToList();
        }
    }

    public bool IsTrusted(string clientKeyId) => GetByKeyId(clientKeyId) is not null;

    public TrustedDeviceRecord UpsertApprovedDevice(
        string clientKeyId,
        string computerName,
        string lastIp,
        string clientVersion,
        DateTimeOffset approvedAtUtc)
    {
        var norm = clientKeyId.Trim().ToLowerInvariant();
        var safeName = string.IsNullOrWhiteSpace(computerName)
            ? norm[..Math.Min(12, norm.Length)]
            : computerName.Trim();
        var safeIp = string.IsNullOrWhiteSpace(lastIp) ? "unknown" : lastIp.Trim();
        var safeVersion = string.IsNullOrWhiteSpace(clientVersion) ? "0.0.0" : clientVersion.Trim();
        var utc = approvedAtUtc.ToUniversalTime();

        lock (_sync)
        {
            if (_devices.TryGetValue(norm, out var existing))
            {
                var updated = existing with
                {
                    ComputerName = safeName,
                    LastIp = safeIp,
                    ClientVersion = safeVersion,
                    LastSeenAtUtc = utc,
                };
                _devices[norm] = updated;
                return updated;
            }

            var created = new TrustedDeviceRecord(
                ClientKeyId: norm,
                ComputerName: safeName,
                LastIp: safeIp,
                ClientVersion: safeVersion,
                FirstApprovedAtUtc: utc,
                LastSeenAtUtc: utc,
                FriendlyName: null);
            _devices[norm] = created;
            return created;
        }
    }

    public bool UpdateDeviceMetadata(
        string clientKeyId,
        string? computerName,
        string? lastIp,
        string? clientVersion,
        DateTimeOffset lastSeenAtUtc)
    {
        if (string.IsNullOrWhiteSpace(clientKeyId))
        {
            return false;
        }

        var norm = clientKeyId.Trim().ToLowerInvariant();
        lock (_sync)
        {
            if (!_devices.TryGetValue(norm, out var existing))
            {
                return false;
            }

            _devices[norm] = existing with
            {
                ComputerName = string.IsNullOrWhiteSpace(computerName) ? existing.ComputerName : computerName.Trim(),
                LastIp = string.IsNullOrWhiteSpace(lastIp) ? existing.LastIp : lastIp.Trim(),
                ClientVersion = string.IsNullOrWhiteSpace(clientVersion) ? existing.ClientVersion : clientVersion.Trim(),
                LastSeenAtUtc = lastSeenAtUtc.ToUniversalTime(),
            };
            return true;
        }
    }

    public bool UpdateFriendlyName(string clientKeyId, string? friendlyName)
    {
        if (string.IsNullOrWhiteSpace(clientKeyId))
        {
            return false;
        }

        var norm = clientKeyId.Trim().ToLowerInvariant();
        var clean = string.IsNullOrWhiteSpace(friendlyName) ? null : friendlyName.Trim();
        lock (_sync)
        {
            if (!_devices.TryGetValue(norm, out var existing))
            {
                return false;
            }

            _devices[norm] = existing with { FriendlyName = clean };
            return true;
        }
    }

    public bool Delete(string clientKeyId)
    {
        if (string.IsNullOrWhiteSpace(clientKeyId))
        {
            return false;
        }

        lock (_sync)
        {
            return _devices.Remove(clientKeyId.Trim().ToLowerInvariant());
        }
    }

    public void Dispose()
    {
    }
}

public sealed class InMemorySessionOwnershipStore : ISessionOwnershipStore
{
    private readonly object _sync = new();
    private readonly Dictionary<string, SessionOwnershipRecord> _owners = new(StringComparer.Ordinal);

    public Task<SessionOwnershipRecord?> GetOwnerAsync(string sessionId, CancellationToken ct)
    {
        lock (_sync)
        {
            return Task.FromResult(_owners.TryGetValue(sessionId, out var rec) ? rec : null);
        }
    }

    public Task<IReadOnlyDictionary<string, SessionOwnershipRecord>> GetOwnersAsync(
        IEnumerable<string> sessionIds,
        CancellationToken ct)
    {
        var result = new Dictionary<string, SessionOwnershipRecord>(StringComparer.Ordinal);
        lock (_sync)
        {
            foreach (var id in sessionIds)
            {
                if (_owners.TryGetValue(id, out var rec))
                {
                    result[id] = rec;
                }
            }
        }

        return Task.FromResult<IReadOnlyDictionary<string, SessionOwnershipRecord>>(result);
    }

    public Task<ClaimSessionResult> TryClaimAsync(
        string sessionId,
        AuthenticatedUser user,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        var provider = user.Provider.Trim().ToLowerInvariant();
        var userKey = user.UserKey.Trim().ToLowerInvariant();
        var trimmed = sessionId.Trim();

        lock (_sync)
        {
            if (_owners.TryGetValue(trimmed, out var existing))
            {
                if (string.Equals(existing.OwnerProvider, provider, StringComparison.Ordinal)
                    && string.Equals(existing.OwnerUserKey, userKey, StringComparison.Ordinal))
                {
                    return Task.FromResult(ClaimSessionResult.AlreadyOwnedBySelf);
                }

                return Task.FromResult(ClaimSessionResult.OwnedByAnother);
            }

            _owners[trimmed] = new SessionOwnershipRecord(
                SessionId: trimmed,
                OwnerProvider: provider,
                OwnerUserKey: userKey,
                OwnerUsername: user.Username.Trim(),
                ClaimedAtUtc: nowUtc.ToUniversalTime());
            return Task.FromResult(ClaimSessionResult.Claimed);
        }
    }

    public Task<ReleaseSessionResult> TryReleaseAsync(
        string sessionId,
        AuthenticatedUser user,
        bool allowForceRelease,
        CancellationToken ct)
    {
        var provider = user.Provider.Trim().ToLowerInvariant();
        var userKey = user.UserKey.Trim().ToLowerInvariant();
        var trimmed = sessionId.Trim();

        lock (_sync)
        {
            if (!_owners.TryGetValue(trimmed, out var existing))
            {
                return Task.FromResult(ReleaseSessionResult.NotOwned);
            }

            if (allowForceRelease
                || (string.Equals(existing.OwnerProvider, provider, StringComparison.Ordinal)
                    && string.Equals(existing.OwnerUserKey, userKey, StringComparison.Ordinal)))
            {
                _owners.Remove(trimmed);
                return Task.FromResult(ReleaseSessionResult.Released);
            }

            return Task.FromResult(ReleaseSessionResult.ForbiddenNotOwner);
        }
    }

    public Task RemoveForSessionAsync(string sessionId, CancellationToken ct)
    {
        lock (_sync)
        {
            _owners.Remove(sessionId.Trim());
        }

        return Task.CompletedTask;
    }

    public Task RemoveForSessionsAsync(IEnumerable<string> sessionIds, CancellationToken ct)
    {
        lock (_sync)
        {
            foreach (var id in sessionIds)
            {
                if (!string.IsNullOrWhiteSpace(id))
                {
                    _owners.Remove(id.Trim());
                }
            }
        }

        return Task.CompletedTask;
    }
}

public sealed class InMemoryDeviceGroupStore : IDeviceGroupStore
{
    private readonly object _sync = new();
    private readonly Dictionary<string, StoredGroup> _groups = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _cidrToGroup = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _deviceToGroup = new(StringComparer.Ordinal);
    private readonly Dictionary<string, PendingApprovalRouteRecord> _pendingRoutes = new(StringComparer.Ordinal);
    private readonly InMemorySessionOwnershipStore? _ownershipStore;
    private readonly InMemorySessionWorkStore? _workStore;
    private readonly InMemoryHistoryStore? _historyStore;

    public InMemoryDeviceGroupStore(
        InMemorySessionOwnershipStore? ownershipStore = null,
        InMemorySessionWorkStore? workStore = null,
        InMemoryHistoryStore? historyStore = null)
    {
        _ownershipStore = ownershipStore;
        _workStore = workStore;
        _historyStore = historyStore;
    }

    private sealed class StoredGroup
    {
        public required string Id { get; init; }
        public required string Name { get; set; }
        public required string NormalizedName { get; set; }
        public required List<string> Cidrs { get; set; }
        public required List<(string Display, string Normalized)> AdDns { get; set; }
        public required DateTimeOffset CreatedAtUtc { get; init; }
        public required DateTimeOffset UpdatedAtUtc { get; set; }

        public DeviceGroupRecord ToRecord() =>
            new(
                Id: Id,
                Name: Name,
                Cidrs: Cidrs.OrderBy(static c => c, StringComparer.Ordinal).ToList(),
                AdGroupDns: AdDns.OrderBy(static d => d.Normalized, StringComparer.Ordinal).Select(static d => d.Display).ToList(),
                CreatedAtUtc: CreatedAtUtc,
                UpdatedAtUtc: UpdatedAtUtc);
    }

    public Task<IReadOnlyList<DeviceGroupRecord>> GetAllGroupsAsync(CancellationToken ct)
    {
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyList<DeviceGroupRecord>>(
                _groups.Values
                    .OrderBy(static g => g.NormalizedName, StringComparer.Ordinal)
                    .ThenBy(static g => g.Id, StringComparer.Ordinal)
                    .Select(static g => g.ToRecord())
                    .ToList());
        }
    }

    public Task<DeviceGroupRecord?> GetGroupByIdAsync(string groupId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(groupId))
        {
            return Task.FromResult<DeviceGroupRecord?>(null);
        }

        lock (_sync)
        {
            return Task.FromResult(_groups.TryGetValue(groupId.Trim(), out var g) ? g.ToRecord() : null);
        }
    }

    public Task<IReadOnlySet<string>> GetAllowedGroupIdsForAdDnsAsync(
        IEnumerable<string> adGroupDns,
        CancellationToken ct)
    {
        var lookup = new HashSet<string>(
            adGroupDns.Where(static d => !string.IsNullOrWhiteSpace(d)).Select(static d => d.Trim().ToLowerInvariant()),
            StringComparer.Ordinal);

        var result = new HashSet<string>(StringComparer.Ordinal);
        if (lookup.Count == 0)
        {
            return Task.FromResult<IReadOnlySet<string>>(result);
        }

        lock (_sync)
        {
            foreach (var g in _groups.Values)
            {
                if (g.AdDns.Any(d => lookup.Contains(d.Normalized)))
                {
                    result.Add(g.Id);
                }
            }
        }

        return Task.FromResult<IReadOnlySet<string>>(result);
    }

    public Task<DeviceGroupMutationResult> CreateGroupAsync(
        string name,
        string normalizedName,
        IReadOnlyList<string> canonicalCidrs,
        IReadOnlyList<(string Display, string Normalized)> canonicalAdDns,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        lock (_sync)
        {
            if (_groups.Values.Any(g => string.Equals(g.NormalizedName, normalizedName, StringComparison.Ordinal)))
            {
                return Task.FromResult(new DeviceGroupMutationResult(DeviceGroupMutationStatus.DuplicateName));
            }

            if (canonicalCidrs.Any(c => _cidrToGroup.ContainsKey(c)))
            {
                return Task.FromResult(new DeviceGroupMutationResult(DeviceGroupMutationStatus.DuplicateCidr));
            }

            var id = $"grp-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}";
            var utc = nowUtc.ToUniversalTime();
            var stored = new StoredGroup
            {
                Id = id,
                Name = name,
                NormalizedName = normalizedName,
                Cidrs = canonicalCidrs.ToList(),
                AdDns = canonicalAdDns.ToList(),
                CreatedAtUtc = utc,
                UpdatedAtUtc = utc,
            };

            _groups[id] = stored;
            foreach (var c in canonicalCidrs)
            {
                _cidrToGroup[c] = id;
            }

            return Task.FromResult(new DeviceGroupMutationResult(DeviceGroupMutationStatus.Succeeded, stored.ToRecord()));
        }
    }

    public Task<DeviceGroupMutationResult> UpdateGroupAsync(
        string groupId,
        string name,
        string normalizedName,
        IReadOnlyList<string> canonicalCidrs,
        IReadOnlyList<(string Display, string Normalized)> canonicalAdDns,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(groupId))
        {
            return Task.FromResult(new DeviceGroupMutationResult(DeviceGroupMutationStatus.NotFound));
        }

        var trimmedId = groupId.Trim();
        lock (_sync)
        {
            if (!_groups.TryGetValue(trimmedId, out var existing))
            {
                return Task.FromResult(new DeviceGroupMutationResult(DeviceGroupMutationStatus.NotFound));
            }

            if (_groups.Values.Any(g =>
                !string.Equals(g.Id, trimmedId, StringComparison.Ordinal)
                && string.Equals(g.NormalizedName, normalizedName, StringComparison.Ordinal)))
            {
                return Task.FromResult(new DeviceGroupMutationResult(DeviceGroupMutationStatus.DuplicateName));
            }

            if (canonicalCidrs.Any(c => _cidrToGroup.TryGetValue(c, out var owner) && !string.Equals(owner, trimmedId, StringComparison.Ordinal)))
            {
                return Task.FromResult(new DeviceGroupMutationResult(DeviceGroupMutationStatus.DuplicateCidr));
            }

            foreach (var oldCidr in existing.Cidrs)
            {
                _cidrToGroup.Remove(oldCidr);
            }

            existing.Name = name;
            existing.NormalizedName = normalizedName;
            existing.Cidrs = canonicalCidrs.ToList();
            existing.AdDns = canonicalAdDns.ToList();
            existing.UpdatedAtUtc = nowUtc.ToUniversalTime();

            foreach (var c in canonicalCidrs)
            {
                _cidrToGroup[c] = trimmedId;
            }

            return Task.FromResult(new DeviceGroupMutationResult(DeviceGroupMutationStatus.Succeeded, existing.ToRecord()));
        }
    }

    public Task<DeviceGroupMutationStatus> DeleteGroupAsync(
        string groupId,
        IReadOnlySet<string> activePendingRequestIds,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(groupId))
        {
            return Task.FromResult(DeviceGroupMutationStatus.NotFound);
        }

        var trimmedId = groupId.Trim();
        lock (_sync)
        {
            if (!_groups.TryGetValue(trimmedId, out var existing))
            {
                return Task.FromResult(DeviceGroupMutationStatus.NotFound);
            }

            // Prune stale pending routes for this group first.
            var staleKeys = _pendingRoutes.Values
                .Where(r => string.Equals(r.GroupId, trimmedId, StringComparison.Ordinal) && !activePendingRequestIds.Contains(r.RequestId))
                .Select(static r => r.RequestId)
                .ToList();
            foreach (var k in staleKeys)
            {
                _pendingRoutes.Remove(k);
            }

            if (_pendingRoutes.Values.Any(r => string.Equals(r.GroupId, trimmedId, StringComparison.Ordinal)))
            {
                return Task.FromResult(DeviceGroupMutationStatus.GroupNotEmpty);
            }

            if (_deviceToGroup.Values.Any(gid => string.Equals(gid, trimmedId, StringComparison.Ordinal)))
            {
                return Task.FromResult(DeviceGroupMutationStatus.GroupNotEmpty);
            }

            foreach (var c in existing.Cidrs)
            {
                _cidrToGroup.Remove(c);
            }

            _groups.Remove(trimmedId);
            return Task.FromResult(DeviceGroupMutationStatus.Succeeded);
        }
    }

    public IReadOnlyDictionary<string, string> GetDeviceMembershipsSnapshot()
    {
        lock (_sync)
        {
            return new Dictionary<string, string>(_deviceToGroup, StringComparer.Ordinal);
        }
    }

    public Task<IReadOnlyDictionary<string, string>> GetAllDeviceMembershipsAsync(CancellationToken ct)
    {
        return Task.FromResult(GetDeviceMembershipsSnapshot());
    }

    public Task<string?> GetDeviceGroupIdAsync(string deviceId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
        {
            return Task.FromResult<string?>(null);
        }

        lock (_sync)
        {
            return Task.FromResult(_deviceToGroup.TryGetValue(deviceId.Trim().ToLowerInvariant(), out var gid) ? gid : null);
        }
    }

    public Task<DeviceGroupMutationStatus> SetDeviceGroupAsync(
        string deviceId,
        string? groupId,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        var normDev = deviceId.Trim().ToLowerInvariant();
        lock (_sync)
        {
            if (groupId is null)
            {
                _deviceToGroup.Remove(normDev);
                return Task.FromResult(DeviceGroupMutationStatus.Succeeded);
            }

            var trimmedGroup = groupId.Trim();
            if (!_groups.ContainsKey(trimmedGroup))
            {
                return Task.FromResult(DeviceGroupMutationStatus.NotFound);
            }

            _deviceToGroup[normDev] = trimmedGroup;
            return Task.FromResult(DeviceGroupMutationStatus.Succeeded);
        }
    }

    public async Task<(DeviceGroupMutationStatus Status, bool Changed)> MoveDeviceGroupAtomicallyAsync(
        string deviceId,
        string? targetGroupId,
        IReadOnlyCollection<string> affectedSessionIds,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        var normDev = deviceId.Trim().ToLowerInvariant();
        var cleanTarget = targetGroupId?.Trim();

        bool changed;
        lock (_sync)
        {
            if (cleanTarget is not null && !_groups.ContainsKey(cleanTarget))
            {
                return (DeviceGroupMutationStatus.NotFound, false);
            }

            var previousGroupId = _deviceToGroup.TryGetValue(normDev, out var prev) ? prev : null;
            if (string.Equals(previousGroupId, cleanTarget, StringComparison.Ordinal))
            {
                return (DeviceGroupMutationStatus.Succeeded, false);
            }

            if (cleanTarget is null)
            {
                _deviceToGroup.Remove(normDev);
            }
            else
            {
                _deviceToGroup[normDev] = cleanTarget;
            }

            changed = true;
        }

        if (changed)
        {
            if (affectedSessionIds.Count > 0)
            {
                if (_ownershipStore is not null)
                {
                    await _ownershipStore.RemoveForSessionsAsync(affectedSessionIds, CancellationToken.None).ConfigureAwait(false);
                }

                if (_workStore is not null)
                {
                    await _workStore.RemoveForSessionsAsync(affectedSessionIds, CancellationToken.None).ConfigureAwait(false);
                }
            }

            if (_historyStore is not null)
            {
                await _historyStore.InvalidateForDeviceAsync(normDev, nowUtc, CancellationToken.None).ConfigureAwait(false);
            }
        }

        return (DeviceGroupMutationStatus.Succeeded, changed);
    }

    public Task RemoveDeviceMembershipAsync(string deviceId, CancellationToken ct)
    {
        if (!string.IsNullOrWhiteSpace(deviceId))
        {
            lock (_sync)
            {
                _deviceToGroup.Remove(deviceId.Trim().ToLowerInvariant());
            }
        }

        return Task.CompletedTask;
    }

    public Task<IReadOnlyDictionary<string, PendingApprovalRouteRecord>> GetAllPendingRoutesAsync(CancellationToken ct)
    {
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyDictionary<string, PendingApprovalRouteRecord>>(
                new Dictionary<string, PendingApprovalRouteRecord>(_pendingRoutes, StringComparer.Ordinal));
        }
    }

    public Task<PendingApprovalRouteRecord?> GetPendingRouteAsync(string requestId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(requestId))
        {
            return Task.FromResult<PendingApprovalRouteRecord?>(null);
        }

        lock (_sync)
        {
            return Task.FromResult(_pendingRoutes.TryGetValue(requestId.Trim(), out var r) ? r : null);
        }
    }

    public Task<DeviceGroupMutationStatus> SetPendingRouteAsync(
        string requestId,
        string deviceId,
        string? groupId,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        var trimmedReq = requestId.Trim();
        var normDev = deviceId.Trim().ToLowerInvariant();
        lock (_sync)
        {
            if (groupId is null)
            {
                _pendingRoutes.Remove(trimmedReq);
                return Task.FromResult(DeviceGroupMutationStatus.Succeeded);
            }

            var trimmedGroup = groupId.Trim();
            if (!_groups.ContainsKey(trimmedGroup))
            {
                return Task.FromResult(DeviceGroupMutationStatus.NotFound);
            }

            _pendingRoutes[trimmedReq] = new PendingApprovalRouteRecord(trimmedReq, normDev, trimmedGroup, nowUtc.ToUniversalTime());
            return Task.FromResult(DeviceGroupMutationStatus.Succeeded);
        }
    }

    public Task RemovePendingRouteAsync(string requestId, CancellationToken ct)
    {
        if (!string.IsNullOrWhiteSpace(requestId))
        {
            lock (_sync)
            {
                _pendingRoutes.Remove(requestId.Trim());
            }
        }

        return Task.CompletedTask;
    }

    public Task RemovePendingRoutesForDeviceAsync(string deviceId, CancellationToken ct)
    {
        if (!string.IsNullOrWhiteSpace(deviceId))
        {
            var normDev = deviceId.Trim().ToLowerInvariant();
            lock (_sync)
            {
                var toRemove = _pendingRoutes.Values
                    .Where(r => string.Equals(r.DeviceId, normDev, StringComparison.Ordinal))
                    .Select(static r => r.RequestId)
                    .ToList();
                foreach (var k in toRemove)
                {
                    _pendingRoutes.Remove(k);
                }
            }
        }

        return Task.CompletedTask;
    }

    public Task PruneObsoletePendingRoutesAsync(IReadOnlySet<string> activePendingRequestIds, CancellationToken ct)
    {
        lock (_sync)
        {
            var obsolete = _pendingRoutes.Keys
                .Where(k => !activePendingRequestIds.Contains(k))
                .ToList();
            foreach (var k in obsolete)
            {
                _pendingRoutes.Remove(k);
            }
        }

        return Task.CompletedTask;
    }
}
