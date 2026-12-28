using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;

namespace DiagSpan.Central.Security;

public sealed record StaffAccessScope(
    bool HasAllDevicesScope,
    IReadOnlySet<string> AllowedGroupIds)
{
    public static readonly StaffAccessScope Empty = new(false, new HashSet<string>(StringComparer.Ordinal));
    public static readonly StaffAccessScope AllDevices = new(true, new HashSet<string>(StringComparer.Ordinal));

    public bool HasAnyScope => HasAllDevicesScope || AllowedGroupIds.Count > 0;

    public bool AllowsGroup(string? groupId) =>
        HasAllDevicesScope || (groupId is not null && AllowedGroupIds.Contains(groupId));
}

public interface IStaffScopeResolver
{
    Task<StaffAccessScope> ResolveScopeAsync(AuthenticatedUser user, CancellationToken ct);
}

/// <summary>
/// Resolves effective device-group scope on every request from admin role or a bounded server-side
/// per-session snapshot of trusted LDAP direct memberOf DNs mapped against admin-defined device group
/// DN allowlists. Unscoped staff or missing/expired snapshots receive an empty scope and fail closed.
/// </summary>
public sealed class DefaultStaffScopeResolver : IStaffScopeResolver
{
    private readonly IDeviceGroupStore _deviceGroupStore;
    private readonly ILdapSessionScopeSnapshotStore _snapshotStore;

    public DefaultStaffScopeResolver(
        IDeviceGroupStore deviceGroupStore,
        ILdapSessionScopeSnapshotStore snapshotStore)
    {
        _deviceGroupStore = deviceGroupStore;
        _snapshotStore = snapshotStore;
    }

    public async Task<StaffAccessScope> ResolveScopeAsync(AuthenticatedUser user, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(user);
        ct.ThrowIfCancellationRequested();

        if (string.Equals(user.Role, CentralRoles.Admin, StringComparison.Ordinal))
        {
            return StaffAccessScope.AllDevices;
        }

        if (!CentralRoles.IsValid(user.Role))
        {
            return StaffAccessScope.Empty;
        }

        var directoryGroupDns = _snapshotStore.TryGetDirectoryGroupDns(
            user.ScopeSnapshotHandle,
            user.Provider,
            user.UserKey);
        if (directoryGroupDns is null || directoryGroupDns.Count == 0)
        {
            return StaffAccessScope.Empty;
        }

        var allowed = await _deviceGroupStore
            .GetAllowedGroupIdsForAdDnsAsync(directoryGroupDns, ct)
            .ConfigureAwait(false);
        return allowed.Count == 0
            ? StaffAccessScope.Empty
            : new StaffAccessScope(HasAllDevicesScope: false, AllowedGroupIds: allowed);
    }
}

public sealed class CentralAccessAuthorizer
{
    private readonly IStaffScopeResolver _scopeResolver;

    public CentralAccessAuthorizer(IStaffScopeResolver scopeResolver)
    {
        _scopeResolver = scopeResolver;
    }

    public Task<StaffAccessScope> ResolveScopeAsync(AuthenticatedUser user, CancellationToken ct)
        => _scopeResolver.ResolveScopeAsync(user, ct);

    public static bool CanManageGroupsAndDevices(AuthenticatedUser user) =>
        string.Equals(user.Role, CentralRoles.Admin, StringComparison.Ordinal);

    public static bool CanViewScopedResources(AuthenticatedUser user, StaffAccessScope scope) =>
        CentralRoles.IsValid(user.Role) && scope.HasAnyScope;

    public static bool CanOperateOnTarget(AuthenticatedUser user, StaffAccessScope scope, string? targetGroupId)
    {
        if (string.Equals(user.Role, CentralRoles.Viewer, StringComparison.Ordinal))
        {
            return false;
        }

        if (string.Equals(user.Role, CentralRoles.Admin, StringComparison.Ordinal))
        {
            return scope.HasAllDevicesScope;
        }

        if (user.Role is not (CentralRoles.Lead or CentralRoles.Engineer))
        {
            return false;
        }

        return targetGroupId is not null && scope.AllowedGroupIds.Contains(targetGroupId);
    }

    public async Task<bool> CanViewDashboardAsync(AuthenticatedUser user, CancellationToken ct)
    {
        var scope = await _scopeResolver.ResolveScopeAsync(user, ct).ConfigureAwait(false);
        return CanViewScopedResources(user, scope);
    }

    public static bool CanForceReleaseSession(AuthenticatedUser user) =>
        string.Equals(user.Role, CentralRoles.Admin, StringComparison.Ordinal);
}

public sealed class CentralMutationGate : IDisposable
{
    private readonly SemaphoreSlim _semaphore = new(1, 1);

    public async Task<IDisposable> AcquireAsync(CancellationToken ct)
    {
        await _semaphore.WaitAsync(ct).ConfigureAwait(false);
        return new Releaser(_semaphore);
    }

    public void Dispose() => _semaphore.Dispose();

    private sealed class Releaser(SemaphoreSlim semaphore) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                semaphore.Release();
            }
        }
    }
}
