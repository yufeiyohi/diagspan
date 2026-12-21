using DiagSpan.Core.Sessions;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class DeviceContextMenuCoordinatorTests
{
    private const string KeyA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string KeyB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    [Fact]
    public void RightClickOnBlankArea_SuppressesMenu_EvenWhenAnotherDeviceIsSelected()
    {
        var coordinator = new DeviceContextMenuCoordinator();
        var devices = new[] { CreateDevice(KeyA, "PC-A", SessionState.Connected, "sess-a1") };

        var plan = coordinator.PrepareOpen(
            DeviceContextMenuOpenSource.MouseRightClick,
            hitClientKeyId: null,
            selectedClientKeyId: KeyA,
            devices,
            isServerRunning: true,
            isRefreshingOverview: false);

        Assert.False(plan.ShouldOpen);
        Assert.Null(plan.Target);
        Assert.False(coordinator.TryMarkOpened());
        Assert.False(coordinator.IsMenuOpen);
    }

    [Fact]
    public void KeyboardInvocation_UsesSelectedDevice_AndSuppressesWhenSelectionEmpty()
    {
        var coordinator = new DeviceContextMenuCoordinator();
        var devices = new[] { CreateDevice(KeyA, "PC-A", SessionState.Connected, "sess-a1") };

        var emptyPlan = coordinator.PrepareOpen(
            DeviceContextMenuOpenSource.Keyboard,
            hitClientKeyId: null,
            selectedClientKeyId: null,
            devices,
            isServerRunning: true,
            isRefreshingOverview: false);
        Assert.False(emptyPlan.ShouldOpen);

        var validPlan = coordinator.PrepareOpen(
            DeviceContextMenuOpenSource.Keyboard,
            hitClientKeyId: null,
            selectedClientKeyId: KeyA,
            devices,
            isServerRunning: true,
            isRefreshingOverview: false);

        Assert.True(validPlan.ShouldOpen);
        Assert.Equal(KeyA, validPlan.Target?.ClientKeyId);
        Assert.Equal("sess-a1", validPlan.Target?.CapturedOnlineSessionId);
        Assert.True(validPlan.CanRename);
        Assert.True(validPlan.CanCopyRealName);
        Assert.True(validPlan.CanCopyIp);
        Assert.True(validPlan.CanRefreshOverview);
        Assert.True(validPlan.CanDisconnectSession);
        Assert.True(validPlan.CanDeleteRevoke);
    }

    [Fact]
    public void WhileMenuOpen_DefersDestructiveListRebind_AndCoalescesToSingleFlushOnClose()
    {
        var coordinator = new DeviceContextMenuCoordinator();
        var devices = new[] { CreateDevice(KeyA, "PC-A", SessionState.Connected, "sess-a1") };

        // Before menu opens, list rebind proceeds immediately.
        Assert.True(coordinator.ShouldRebindListNow());
        Assert.False(coordinator.HasDeferredListRebind);

        var plan = coordinator.PrepareOpen(
            DeviceContextMenuOpenSource.MouseRightClick,
            hitClientKeyId: KeyA,
            selectedClientKeyId: KeyA,
            devices,
            isServerRunning: true,
            isRefreshingOverview: false);
        Assert.True(plan.ShouldOpen);
        Assert.True(coordinator.TryMarkOpened());
        Assert.True(coordinator.IsMenuOpen);

        // Multiple session events arriving while menu is open must be deferred (coalesced).
        Assert.False(coordinator.ShouldRebindListNow());
        Assert.False(coordinator.ShouldRebindListNow());
        Assert.False(coordinator.ShouldRebindListNow());
        Assert.True(coordinator.HasDeferredListRebind);

        // Closing menu triggers exactly ONE deferred flush.
        var closeResult = coordinator.OnMenuClosed();
        Assert.False(coordinator.IsMenuOpen);
        Assert.False(coordinator.HasDeferredListRebind);
        Assert.True(closeResult.ShouldFlushDeferredRebind);

        // Subsequent close without new deferred events does not trigger extra flush.
        var secondClose = coordinator.OnMenuClosed();
        Assert.False(secondClose.ShouldFlushDeferredRebind);

        // Rebind works normally again after menu closes.
        Assert.True(coordinator.ShouldRebindListNow());
    }

    [Fact]
    public void MenuOpenWithoutDeferredEvents_DoesNotRequestExtraRebindOnClose()
    {
        var coordinator = new DeviceContextMenuCoordinator();
        var devices = new[] { CreateDevice(KeyA, "PC-A", SessionState.Disconnected, null) };

        var plan = coordinator.PrepareOpen(
            DeviceContextMenuOpenSource.MouseRightClick,
            hitClientKeyId: KeyA,
            selectedClientKeyId: KeyA,
            devices,
            isServerRunning: true,
            isRefreshingOverview: false);

        Assert.True(plan.ShouldOpen);
        Assert.False(plan.CanRefreshOverview);
        Assert.False(plan.CanDisconnectSession);
        Assert.True(plan.CanRename);
        Assert.True(coordinator.TryMarkOpened());

        var closeResult = coordinator.OnMenuClosed();
        Assert.False(closeResult.ShouldFlushDeferredRebind);
    }

    [Fact]
    public void ActionExecution_UsesRightClickedStableKey_AndValidatesLiveSessionAgainstReconnectOfflineOrDelete()
    {
        var coordinator = new DeviceContextMenuCoordinator();
        var initialDevices = new[]
        {
            CreateDevice(KeyA, "PC-A", SessionState.Connected, "sess-a1"),
            CreateDevice(KeyB, "PC-B", SessionState.Connected, "sess-b1"),
        };

        // User had KeyA selected, then right-clicked KeyB.
        var plan = coordinator.PrepareOpen(
            DeviceContextMenuOpenSource.MouseRightClick,
            hitClientKeyId: KeyB,
            selectedClientKeyId: KeyA,
            initialDevices,
            isServerRunning: true,
            isRefreshingOverview: false);
        Assert.True(plan.ShouldOpen);
        Assert.Equal(KeyB, plan.Target?.ClientKeyId);
        Assert.True(coordinator.TryMarkOpened());

        // WPF fires ContextMenu.Closed before MenuItem.Click; target must remain resolvable until CompleteCloseCycle.
        var closeResult = coordinator.OnMenuClosed();

        // 1. Valid live session matching captured sessionId succeeds on KeyB (not KeyA).
        var validDisconnect = coordinator.ResolveMenuAction(
            DeviceMenuActionKind.DisconnectSession,
            initialDevices,
            isServerRunning: true,
            isRefreshingOverview: false);
        Assert.True(validDisconnect.CanExecute);
        Assert.Equal(KeyB, validDisconnect.Device?.ClientKeyId);
        Assert.Equal("sess-b1", validDisconnect.ValidatedSessionId);

        // 2. If KeyB disconnected and reconnected with a NEW sessionId, online actions MUST be denied!
        var reconnectedDevices = new[]
        {
            CreateDevice(KeyA, "PC-A", SessionState.Connected, "sess-a1"),
            CreateDevice(KeyB, "PC-B", SessionState.Connected, "sess-b2-new"),
        };
        var staleDisconnect = coordinator.ResolveMenuAction(
            DeviceMenuActionKind.DisconnectSession,
            reconnectedDevices,
            isServerRunning: true,
            isRefreshingOverview: false);
        Assert.False(staleDisconnect.CanExecute);

        var staleRefresh = coordinator.ResolveMenuAction(
            DeviceMenuActionKind.RefreshOverview,
            reconnectedDevices,
            isServerRunning: true,
            isRefreshingOverview: false);
        Assert.False(staleRefresh.CanExecute);

        // Offline-capable actions (Rename/Copy/Delete) still target KeyB safely.
        var renameStillValid = coordinator.ResolveMenuAction(
            DeviceMenuActionKind.Rename,
            reconnectedDevices,
            isServerRunning: true,
            isRefreshingOverview: false);
        Assert.True(renameStillValid.CanExecute);
        Assert.Equal(KeyB, renameStillValid.Device?.ClientKeyId);

        // 3. If KeyB went offline, online actions are denied while Delete/Rename remain valid.
        var offlineDevices = new[]
        {
            CreateDevice(KeyA, "PC-A", SessionState.Connected, "sess-a1"),
            CreateDevice(KeyB, "PC-B", SessionState.Disconnected, null),
        };
        Assert.False(coordinator.ResolveMenuAction(
            DeviceMenuActionKind.RefreshOverview,
            offlineDevices,
            isServerRunning: true,
            isRefreshingOverview: false).CanExecute);
        Assert.True(coordinator.ResolveMenuAction(
            DeviceMenuActionKind.DeleteRevoke,
            offlineDevices,
            isServerRunning: true,
            isRefreshingOverview: false).CanExecute);

        // 4. If KeyB was already deleted while menu was open, ALL actions are denied.
        var deletedDevices = new[] { CreateDevice(KeyA, "PC-A", SessionState.Connected, "sess-a1") };
        Assert.False(coordinator.ResolveMenuAction(
            DeviceMenuActionKind.Rename,
            deletedDevices,
            isServerRunning: true,
            isRefreshingOverview: false).CanExecute);
        Assert.False(coordinator.ResolveMenuAction(
            DeviceMenuActionKind.DeleteRevoke,
            deletedDevices,
            isServerRunning: true,
            isRefreshingOverview: false).CanExecute);

        // 5. After CompleteCloseCycle, target is cleared.
        coordinator.CompleteCloseCycle(closeResult.ClosedGeneration);
        Assert.Null(coordinator.ActiveTarget);
    }

    [Fact]
    public void RapidReopenOnAnotherDevice_StaleCompleteCloseCycle_DoesNotClearNewMenuTarget()
    {
        var coordinator = new DeviceContextMenuCoordinator();
        var devices = new[]
        {
            CreateDevice(KeyA, "PC-A", SessionState.Connected, "sess-a1"),
            CreateDevice(KeyB, "PC-B", SessionState.Connected, "sess-b1"),
        };

        Assert.True(coordinator.PrepareOpen(DeviceContextMenuOpenSource.MouseRightClick, KeyA, KeyA, devices, true, false).ShouldOpen);
        Assert.True(coordinator.TryMarkOpened());
        var closeA = coordinator.OnMenuClosed();

        // User immediately right-clicks KeyB before KeyA's posted CompleteCloseCycle runs.
        Assert.True(coordinator.PrepareOpen(DeviceContextMenuOpenSource.MouseRightClick, KeyB, KeyA, devices, true, false).ShouldOpen);
        Assert.True(coordinator.TryMarkOpened());

        // Stale close cycle for KeyA must NOT wipe KeyB's active target or close state.
        coordinator.CompleteCloseCycle(closeA.ClosedGeneration);
        Assert.True(coordinator.IsMenuOpen);
        Assert.Equal(KeyB, coordinator.ActiveTarget?.ClientKeyId);

        var resolved = coordinator.ResolveMenuAction(DeviceMenuActionKind.DisconnectSession, devices, true, false);
        Assert.True(resolved.CanExecute);
        Assert.Equal(KeyB, resolved.Device?.ClientKeyId);
        Assert.Equal("sess-b1", resolved.ValidatedSessionId);
    }

    private static ManagedDeviceSnapshot CreateDevice(
        string keyId,
        string computerName,
        SessionState state,
        string? activeSessionId) =>
        new(
            ClientKeyId: keyId,
            ComputerName: computerName,
            FriendlyName: null,
            LastIp: "127.0.0.1",
            ClientVersion: "0.1.2",
            FirstApprovedAtUtc: new DateTimeOffset(2026, 12, 20, 10, 0, 0, TimeSpan.Zero),
            LastSeenAtUtc: new DateTimeOffset(2026, 12, 21, 10, 0, 0, TimeSpan.Zero),
            State: state,
            ActiveSessionId: activeSessionId,
            ConnectedAtUtc: state == SessionState.Connected ? new DateTimeOffset(2026, 12, 21, 10, 0, 0, TimeSpan.Zero) : null,
            LatestOverview: null,
            LastReceivedAtUtc: null);
}
