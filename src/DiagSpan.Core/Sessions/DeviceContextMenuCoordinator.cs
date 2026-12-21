namespace DiagSpan.Core.Sessions;

public enum DeviceContextMenuOpenSource
{
    MouseRightClick = 0,
    Keyboard = 1,
}

public enum DeviceMenuActionKind
{
    Rename = 0,
    CopyRealName = 1,
    CopyIp = 2,
    RefreshOverview = 3,
    DisconnectSession = 4,
    DeleteRevoke = 5,
}

public sealed record DeviceContextMenuTarget(
    string ClientKeyId,
    string? CapturedOnlineSessionId);

public sealed record DeviceContextMenuOpenPlan(
    bool ShouldOpen,
    DeviceContextMenuTarget? Target,
    bool CanRename,
    bool CanCopyRealName,
    bool CanCopyIp,
    bool CanRefreshOverview,
    bool CanDisconnectSession,
    bool CanDeleteRevoke)
{
    public static DeviceContextMenuOpenPlan Suppress { get; } =
        new(false, null, false, false, false, false, false, false);
}

public sealed record DeviceContextMenuCloseResult(
    bool ShouldFlushDeferredRebind,
    long ClosedGeneration);

public sealed record DeviceMenuActionResolution(
    bool CanExecute,
    ManagedDeviceSnapshot? Device,
    string? ValidatedSessionId)
{
    public static DeviceMenuActionResolution Denied { get; } = new(false, null, null);
}

/// <summary>
/// Tracks device context-menu lifecycle, stable target identity/session capture,
/// and coalesced list-rebind deferral while the popup menu is open.
/// </summary>
public sealed class DeviceContextMenuCoordinator
{
    private long _generation;
    private bool _hasPreparedOpen;
    private bool _isMenuOpen;
    private bool _hasDeferredListRebind;
    private DeviceContextMenuTarget? _activeTarget;

    public bool IsMenuOpen => _isMenuOpen;
    public bool HasDeferredListRebind => _hasDeferredListRebind;
    public DeviceContextMenuTarget? ActiveTarget => _activeTarget;

    public DeviceContextMenuOpenPlan PrepareOpen(
        DeviceContextMenuOpenSource source,
        string? hitClientKeyId,
        string? selectedClientKeyId,
        IReadOnlyList<ManagedDeviceSnapshot> liveDevices,
        bool isServerRunning,
        bool isRefreshingOverview)
    {
        ArgumentNullException.ThrowIfNull(liveDevices);

        var candidateKeyId = source == DeviceContextMenuOpenSource.MouseRightClick
            ? hitClientKeyId
            : selectedClientKeyId;

        if (string.IsNullOrWhiteSpace(candidateKeyId))
        {
            _hasPreparedOpen = false;
            if (!_isMenuOpen)
            {
                _activeTarget = null;
            }

            return DeviceContextMenuOpenPlan.Suppress;
        }

        var device = FindDevice(liveDevices, candidateKeyId);
        if (device is null)
        {
            _hasPreparedOpen = false;
            if (!_isMenuOpen)
            {
                _activeTarget = null;
            }

            return DeviceContextMenuOpenPlan.Suppress;
        }

        var isOnline = isServerRunning
            && device.IsOnline
            && !string.IsNullOrWhiteSpace(device.ActiveSessionId);

        var target = new DeviceContextMenuTarget(
            device.ClientKeyId,
            isOnline ? device.ActiveSessionId : null);

        _generation++;
        _activeTarget = target;
        _hasPreparedOpen = true;

        return new DeviceContextMenuOpenPlan(
            ShouldOpen: true,
            Target: target,
            CanRename: true,
            CanCopyRealName: !string.IsNullOrWhiteSpace(device.ComputerName),
            CanCopyIp: !string.IsNullOrWhiteSpace(device.LastIp),
            CanRefreshOverview: isOnline && !isRefreshingOverview,
            CanDisconnectSession: isOnline,
            CanDeleteRevoke: true);
    }

    public bool TryMarkOpened()
    {
        if (!_hasPreparedOpen || _activeTarget is null)
        {
            return false;
        }

        _hasPreparedOpen = false;
        _isMenuOpen = true;
        return true;
    }

    public bool ShouldRebindListNow()
    {
        if (_isMenuOpen)
        {
            _hasDeferredListRebind = true;
            return false;
        }

        return true;
    }

    public DeviceContextMenuCloseResult OnMenuClosed()
    {
        _isMenuOpen = false;
        _hasPreparedOpen = false;

        var shouldFlush = _hasDeferredListRebind;
        _hasDeferredListRebind = false;

        return new DeviceContextMenuCloseResult(shouldFlush, _generation);
    }

    public void CompleteCloseCycle(long closedGeneration)
    {
        if (!_isMenuOpen && !_hasPreparedOpen && _generation == closedGeneration)
        {
            _activeTarget = null;
        }
    }

    public DeviceMenuActionResolution ResolveMenuAction(
        DeviceMenuActionKind action,
        IReadOnlyList<ManagedDeviceSnapshot> liveDevices,
        bool isServerRunning,
        bool isRefreshingOverview)
    {
        ArgumentNullException.ThrowIfNull(liveDevices);

        var target = _activeTarget;
        if (target is null)
        {
            return DeviceMenuActionResolution.Denied;
        }

        var device = FindDevice(liveDevices, target.ClientKeyId);
        if (device is null)
        {
            return DeviceMenuActionResolution.Denied;
        }

        if (action is DeviceMenuActionKind.RefreshOverview or DeviceMenuActionKind.DisconnectSession)
        {
            if (!isServerRunning
                || !device.IsOnline
                || string.IsNullOrWhiteSpace(target.CapturedOnlineSessionId)
                || !string.Equals(device.ActiveSessionId, target.CapturedOnlineSessionId, StringComparison.Ordinal))
            {
                return DeviceMenuActionResolution.Denied;
            }

            if (action == DeviceMenuActionKind.RefreshOverview && isRefreshingOverview)
            {
                return DeviceMenuActionResolution.Denied;
            }

            return new DeviceMenuActionResolution(true, device, device.ActiveSessionId);
        }

        if (action == DeviceMenuActionKind.CopyRealName && string.IsNullOrWhiteSpace(device.ComputerName))
        {
            return DeviceMenuActionResolution.Denied;
        }

        if (action == DeviceMenuActionKind.CopyIp && string.IsNullOrWhiteSpace(device.LastIp))
        {
            return DeviceMenuActionResolution.Denied;
        }

        return new DeviceMenuActionResolution(true, device, null);
    }

    private static ManagedDeviceSnapshot? FindDevice(
        IReadOnlyList<ManagedDeviceSnapshot> liveDevices,
        string clientKeyId)
    {
        foreach (var device in liveDevices)
        {
            if (string.Equals(device.ClientKeyId, clientKeyId, StringComparison.OrdinalIgnoreCase))
            {
                return device;
            }
        }

        return null;
    }
}
