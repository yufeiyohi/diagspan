using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Configuration;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Storage;
using DiagSpan.Core.Transport;
using DiagSpan.Server.Services;

namespace DiagSpan.Server;

public partial class MainWindow : Window
{
    private readonly DeviceSelectionGuard _selectionGuard = new();
    private readonly DispatcherTimer _uiTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly ObservableCollection<PendingApprovalItem> _pendingItems = new();
    private readonly HashSet<string> _notifiedPendingRequestIds = new(StringComparer.Ordinal);

    private SqliteTrustedDeviceStore? _trustedDeviceStore;
    private ServerPreferences _preferences;
    private X509Certificate2? _serverIdentityCert;
    private DiagSpanTlsServer? _server;
    private bool _isInitializing = true;
    private bool _isUpdatingDeviceList;
    private bool _isRefreshingOverview;
    private bool _isShuttingDown;
    private bool _shutdownCompleted;
    private bool _rightClickHitValidItem;
    private string? _selectedClientKeyId;

    public MainWindow()
    {
        InitializeComponent();

        _preferences = ServerEnvironmentServices.LoadPreferences();
        ServerEnvironmentServices.ApplyLanguageAndTheme(Application.Current, _preferences.Language, _preferences.Theme);

        VersionTextBlock.Text = $"v{AppVersionReader.GetDisplayVersion(Assembly.GetExecutingAssembly())}";
        PendingApprovalsItemsControl.ItemsSource = _pendingItems;

        if (!InitializeTrustedDeviceStore())
        {
            Closing += OnWindowClosing;
            _isInitializing = false;
            Loaded += (_, _) =>
            {
                MessageBox.Show(
                    this,
                    GetStr("ErrorDatabaseInitFailed"),
                    GetStr("AppTitle"),
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
                _shutdownCompleted = true;
                Close();
            };
            return;
        }

        InitializeServerIdentity();
        PopulateOptionCombos();
        PopulateBindAddresses();
        PortTextBox.Text = _preferences.Port.ToString(CultureInfo.InvariantCulture);

        _uiTimer.Tick += OnUiTimerTick;
        _uiTimer.Start();

        Closing += OnWindowClosing;
        _isInitializing = false;
        UpdateServiceUiState();
        RefreshPendingApprovals();
        RefreshDeviceListAndDetails();
    }

    private bool InitializeTrustedDeviceStore()
    {
        try
        {
            _trustedDeviceStore = new SqliteTrustedDeviceStore(ServerEnvironmentServices.GetTrustedDevicesDatabasePath());
            return true;
        }
        catch
        {
            _trustedDeviceStore = null;
            SetLastError(GetStr("ErrorDatabaseInitFailed"));
            StartStopButton.IsEnabled = false;
            return false;
        }
    }

    private void InitializeServerIdentity()
    {
        try
        {
            _serverIdentityCert = ServerEnvironmentServices.LoadOrCreateServerIdentityCertificate();
            var fpHex = SpkiFingerprint.ComputeHex(_serverIdentityCert);
            ServerFingerprintTextBox.Text = SpkiFingerprint.FormatForDisplay(fpHex);
        }
        catch
        {
            _serverIdentityCert = null;
            ServerFingerprintTextBox.Text = string.Empty;
            SetLastError(GetStr("ErrorIdentityInitFailed"));
        }
    }

    private void PopulateOptionCombos()
    {
        LanguageComboBox.ItemsSource = new[]
        {
            new EnumChoice<AppLanguage>(AppLanguage.System, GetStr("OptionSystem")),
            new EnumChoice<AppLanguage>(AppLanguage.ZhCn, GetStr("OptionZhCn")),
            new EnumChoice<AppLanguage>(AppLanguage.EnUs, GetStr("OptionEnUs")),
        };
        LanguageComboBox.SelectedValuePath = nameof(EnumChoice<AppLanguage>.Value);
        LanguageComboBox.DisplayMemberPath = nameof(EnumChoice<AppLanguage>.Label);
        LanguageComboBox.SelectedValue = _preferences.Language;

        ThemeComboBox.ItemsSource = new[]
        {
            new EnumChoice<AppTheme>(AppTheme.System, GetStr("OptionSystem")),
            new EnumChoice<AppTheme>(AppTheme.Light, GetStr("OptionLight")),
            new EnumChoice<AppTheme>(AppTheme.Dark, GetStr("OptionDark")),
        };
        ThemeComboBox.SelectedValuePath = nameof(EnumChoice<AppTheme>.Value);
        ThemeComboBox.DisplayMemberPath = nameof(EnumChoice<AppTheme>.Label);
        ThemeComboBox.SelectedValue = _preferences.Theme;
    }

    private void PopulateBindAddresses()
    {
        var addresses = ServerEnvironmentServices.GetAvailableBindAddresses();
        BindAddressComboBox.ItemsSource = addresses;
        BindAddressComboBox.Text = !string.IsNullOrWhiteSpace(_preferences.BindAddress)
            ? _preferences.BindAddress
            : addresses.FirstOrDefault() ?? IPAddress.Loopback.ToString();
    }

    private void OnPreferenceSelectorChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_isInitializing)
        {
            return;
        }

        var selectedLang = LanguageComboBox.SelectedValue is AppLanguage lang ? lang : _preferences.Language;
        var selectedTheme = ThemeComboBox.SelectedValue is AppTheme theme ? theme : _preferences.Theme;

        _preferences = _preferences with
        {
            Language = selectedLang,
            Theme = selectedTheme,
        };

        ServerEnvironmentServices.ApplyLanguageAndTheme(Application.Current, selectedLang, selectedTheme);
        ServerEnvironmentServices.SavePreferences(_preferences);

        _isInitializing = true;
        PopulateOptionCombos();
        _isInitializing = false;

        UpdateServiceUiState();
        RefreshPendingApprovals();
        RefreshDeviceListAndDetails();
    }

    private void OnCopyServerFingerprintClick(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(ServerFingerprintTextBox.Text))
        {
            Clipboard.SetText(ServerFingerprintTextBox.Text);
            SetCurrentAction(GetStr("StatusActionCopied"));
        }
    }

    private async void OnStartStopClick(object sender, RoutedEventArgs e)
    {
        if (_trustedDeviceStore is null)
        {
            SetLastError(GetStr("ErrorDatabaseInitFailed"));
            return;
        }

        if (_server is not null && _server.IsRunning)
        {
            var hasActive = _server.SessionManager.GetVisibleSessions().Count > 0
                || _server.SessionManager.GetPendingApprovals().Count > 0;
            if (hasActive)
            {
                var confirm = MessageBox.Show(
                    this,
                    GetStr("ConfirmStopWithSessions"),
                    GetStr("ConfirmStopTitle"),
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning);
                if (confirm != MessageBoxResult.Yes)
                {
                    return;
                }
            }

            await StopServerAsync();
            return;
        }

        await StartServerAsync();
    }

    private async Task StartServerAsync()
    {
        SetLastError(string.Empty);

        if (_trustedDeviceStore is null)
        {
            SetLastError(GetStr("ErrorDatabaseInitFailed"));
            return;
        }

        if (_serverIdentityCert is null)
        {
            InitializeServerIdentity();
            if (_serverIdentityCert is null)
            {
                SetLastError(GetStr("ErrorIdentityInitFailed"));
                return;
            }
        }

        var rawAddress = BindAddressComboBox.Text?.Trim();
        if (string.IsNullOrWhiteSpace(rawAddress) || !IPAddress.TryParse(rawAddress, out var bindAddress))
        {
            SetLastError(GetStr("ErrorInvalidBindAddress"));
            return;
        }

        if (!PortValidator.TryParsePort(PortTextBox.Text, out var port))
        {
            SetLastError(GetStr("ErrorInvalidPort"));
            return;
        }

        StartStopButton.IsEnabled = false;
        try
        {
            var server = new DiagSpanTlsServer(new DiagSpanServerOptions
            {
                BindAddress = bindAddress,
                Port = port,
                ServerCertificate = _serverIdentityCert,
                TrustedDeviceStore = _trustedDeviceStore,
            });

            server.SessionsChanged += OnServerSessionsChanged;
            server.PendingApprovalsChanged += OnServerPendingApprovalsChanged;
            server.SafeErrorOccurred += OnServerSafeErrorOccurred;

            await server.StartAsync();

            _server = server;
            _preferences = _preferences with
            {
                BindAddress = bindAddress.ToString(),
                Port = port,
            };
            ServerEnvironmentServices.SavePreferences(_preferences);
            SetCurrentAction(GetStr("ServiceStatusRunning"));
        }
        catch (SocketException)
        {
            SetLastError(GetStr("ErrorStartFailedPortInUse"));
        }
        catch
        {
            SetLastError(GetStr("ErrorStartFailedGeneric"));
        }
        finally
        {
            StartStopButton.IsEnabled = _trustedDeviceStore is not null;
            UpdateServiceUiState();
            RefreshPendingApprovals();
            RefreshDeviceListAndDetails();
        }
    }

    private async Task StopServerAsync()
    {
        var server = _server;
        _server = null;

        StartStopButton.IsEnabled = false;
        try
        {
            if (server is not null)
            {
                server.SessionsChanged -= OnServerSessionsChanged;
                server.PendingApprovalsChanged -= OnServerPendingApprovalsChanged;
                server.SafeErrorOccurred -= OnServerSafeErrorOccurred;
                await server.StopAsync();
                await server.DisposeAsync();
            }
        }
        finally
        {
            _notifiedPendingRequestIds.Clear();
            _selectionGuard.Select(null);
            StartStopButton.IsEnabled = _trustedDeviceStore is not null;
            UpdateServiceUiState();
            RefreshPendingApprovals();
            RefreshDeviceListAndDetails();
            SetCurrentAction(GetStr("ServiceStatusStopped"));
        }
    }

    private async void OnApprovePendingClick(object sender, RoutedEventArgs e)
    {
        if (_server is null || sender is not Button { Tag: string requestId })
        {
            return;
        }

        SetLastError(string.Empty);
        try
        {
            var ok = await _server.ApprovePendingRequestAsync(requestId);
            if (!ok)
            {
                SetLastError(GetStr("ErrorApproveFailed"));
            }
        }
        catch
        {
            SetLastError(GetStr("ErrorDatabaseOperationFailed"));
        }

        RefreshPendingApprovals();
        RefreshDeviceListAndDetails();
    }

    private async void OnRejectPendingClick(object sender, RoutedEventArgs e)
    {
        if (_server is null || sender is not Button { Tag: string requestId })
        {
            return;
        }

        await _server.RejectPendingRequestAsync(requestId);
        RefreshPendingApprovals();
    }

    private void OnUiTimerTick(object? sender, EventArgs e)
    {
        if (_server is not null && _server.IsRunning)
        {
            RefreshPendingApprovals();
        }
    }

    private void OnServerSessionsChanged()
    {
        Dispatcher.BeginInvoke(RefreshDeviceListAndDetails);
    }

    private void OnServerPendingApprovalsChanged()
    {
        Dispatcher.BeginInvoke(RefreshPendingApprovals);
    }

    private void OnServerSafeErrorOccurred(SafeErrorCategory category, string safeMessage)
    {
        Dispatcher.BeginInvoke(() => SetLastError($"{category}: {safeMessage}"));
    }

    private void RefreshPendingApprovals()
    {
        IReadOnlyList<PendingApprovalSnapshot> pending;
        try
        {
            pending = _server is not null
                ? _server.SessionManager.GetPendingApprovals()
                : Array.Empty<PendingApprovalSnapshot>();
        }
        catch
        {
            pending = Array.Empty<PendingApprovalSnapshot>();
            SetLastError(GetStr("ErrorDatabaseOperationFailed"));
        }

        PendingCountTextBlock.Text = pending.Count.ToString(CultureInfo.InvariantCulture);
        PendingCountBadge.Background = GetBrush(pending.Count > 0 ? "StatusOfflineBrush" : "StatusNeutralBrush");
        PendingEmptyTextBlock.Visibility = pending.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        var now = DateTimeOffset.UtcNow;
        var activeIds = pending.Select(p => p.RequestId).ToHashSet(StringComparer.Ordinal);

        // Remove expired/resolved items without rebuilding remaining items (preserves button focus!)
        for (var i = _pendingItems.Count - 1; i >= 0; i--)
        {
            if (!activeIds.Contains(_pendingItems[i].RequestId))
            {
                _pendingItems.RemoveAt(i);
            }
        }

        _notifiedPendingRequestIds.RemoveWhere(id => !activeIds.Contains(id));

        var hasNewArrival = false;
        foreach (var p in pending)
        {
            var secs = Math.Max(0, (int)Math.Ceiling((p.ExpiresAtUtc - now).TotalSeconds));
            var remText = $"{secs}s";

            var existing = _pendingItems.FirstOrDefault(x => string.Equals(x.RequestId, p.RequestId, StringComparison.Ordinal));
            if (existing is not null)
            {
                existing.RemainingText = remText;
            }
            else
            {
                _pendingItems.Add(new PendingApprovalItem(
                    p.RequestId,
                    $"{p.RemoteAddress} · v{p.ClientVersion} · {SpkiFingerprint.ShortId(p.ClientKeyId)}",
                    SpkiFingerprint.FormatForDisplay(p.ClientKeyId),
                    remText));
            }

            if (_notifiedPendingRequestIds.Add(p.RequestId))
            {
                hasNewArrival = true;
            }
        }

        // Non-blocking taskbar flash notification, strictly once per new pending request.
        if (hasNewArrival)
        {
            FlashTaskbarNonBlocking();
        }
    }

    private void FlashTaskbarNonBlocking()
    {
        try
        {
            var hwnd = new WindowInteropHelper(this).Handle;
            if (hwnd == IntPtr.Zero)
            {
                return;
            }

            var info = new FLASHWINFO
            {
                cbSize = (uint)Marshal.SizeOf<FLASHWINFO>(),
                hwnd = hwnd,
                dwFlags = FLASHW_TRAY | FLASHW_TIMERNOFG,
                uCount = 3,
                dwTimeout = 0,
            };
            _ = FlashWindowEx(ref info);
        }
        catch
        {
        }
    }

    private void OnSearchTextChanged(object sender, TextChangedEventArgs e)
    {
        RefreshDeviceListAndDetails();
    }

    private void OnDeviceSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_isUpdatingDeviceList)
        {
            return;
        }

        if (DeviceListBox.SelectedItem is DeviceListItem item)
        {
            _selectedClientKeyId = item.ClientKeyId;
            _selectionGuard.Select(item.ActiveSessionId);
        }
        else
        {
            _selectedClientKeyId = null;
            _selectionGuard.Select(null);
        }

        RenderSelectedDeviceDetails();
    }

    private void OnDeviceListPreviewRightMouseDown(object sender, MouseButtonEventArgs e)
    {
        var hitItem = FindAncestor<ListBoxItem>(e.OriginalSource as DependencyObject);
        if (hitItem is not null)
        {
            hitItem.IsSelected = true;
            hitItem.Focus();
            _rightClickHitValidItem = true;
        }
        else
        {
            _rightClickHitValidItem = false;
            e.Handled = true;
        }
    }

    private void OnDeviceListDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (FindAncestor<ListBoxItem>(e.OriginalSource as DependencyObject) is not null
            && DeviceListBox.SelectedItem is DeviceListItem)
        {
            EditSelectedFriendlyName();
        }
    }

    private void OnDeviceListKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.F2 && DeviceListBox.SelectedItem is DeviceListItem)
        {
            e.Handled = true;
            EditSelectedFriendlyName();
        }
    }

    private void OnDeviceContextMenuOpened(object sender, RoutedEventArgs e)
    {
        if (!_rightClickHitValidItem && sender is ContextMenu menu)
        {
            menu.IsOpen = false;
            return;
        }

        var device = GetSelectedManagedDevice();
        if (device is null && sender is ContextMenu emptyMenu)
        {
            emptyMenu.IsOpen = false;
            return;
        }

        var isOnline = device?.IsOnline == true && _server is not null;

        MenuRenameItem.IsEnabled = device is not null;
        MenuCopyRealNameItem.IsEnabled = device is not null;
        MenuCopyIpItem.IsEnabled = device is not null;
        MenuRefreshItem.IsEnabled = isOnline && !_isRefreshingOverview;
        MenuDisconnectItem.IsEnabled = isOnline;
        MenuDeleteRevokeItem.IsEnabled = device is not null;
    }

    private void OnEditFriendlyNameClick(object sender, RoutedEventArgs e)
    {
        EditSelectedFriendlyName();
    }

    private void EditSelectedFriendlyName()
    {
        var device = GetSelectedManagedDevice();
        if (device is null || _trustedDeviceStore is null)
        {
            return;
        }

        var updated = ShowRenameDialog(device.FriendlyName ?? string.Empty);
        if (updated is null)
        {
            return;
        }

        try
        {
            var saved = _server is not null
                ? _server.SessionManager.UpdateFriendlyName(device.ClientKeyId, updated)
                : _trustedDeviceStore.UpdateFriendlyName(device.ClientKeyId, updated);

            if (saved)
            {
                SetLastError(string.Empty);
                SetCurrentAction(GetStr("StatusActionNoteSaved"));
                RefreshDeviceListAndDetails();
            }
            else
            {
                SetLastError(GetStr("ErrorDatabaseOperationFailed"));
            }
        }
        catch
        {
            SetLastError(GetStr("ErrorDatabaseOperationFailed"));
        }
    }

    private string? ShowRenameDialog(string currentFriendlyName)
    {
        var dialog = new Window
        {
            Owner = this,
            Icon = this.Icon,
            Title = GetStr("DialogRenameTitle"),
            Width = 420,
            Height = 190,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            ResizeMode = ResizeMode.NoResize,
            Background = GetBrush("AppBackgroundBrush"),
            Foreground = GetBrush("TextPrimaryBrush"),
        };

        var root = new StackPanel { Margin = new Thickness(16) };
        root.Children.Add(new TextBlock
        {
            Text = GetStr("DialogRenameHint"),
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 10),
        });

        var inputBox = new TextBox
        {
            Text = currentFriendlyName,
            Padding = new Thickness(6, 5, 6, 5),
            Margin = new Thickness(0, 0, 0, 14),
        };
        root.Children.Add(inputBox);

        var buttons = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
        };

        var okButton = new Button
        {
            Content = GetStr("DialogOk"),
            Width = 84,
            Padding = new Thickness(10, 4, 10, 4),
            Margin = new Thickness(0, 0, 8, 0),
            IsDefault = true,
        };
        okButton.Click += (_, _) => dialog.DialogResult = true;

        var cancelButton = new Button
        {
            Content = GetStr("DialogCancel"),
            Width = 84,
            Padding = new Thickness(10, 4, 10, 4),
            IsCancel = true,
        };

        buttons.Children.Add(okButton);
        buttons.Children.Add(cancelButton);
        root.Children.Add(buttons);
        dialog.Content = root;

        dialog.Loaded += (_, _) =>
        {
            inputBox.Focus();
            inputBox.SelectAll();
        };

        return dialog.ShowDialog() == true ? inputBox.Text : null;
    }

    private void OnCopyRealNameClick(object sender, RoutedEventArgs e)
    {
        var device = GetSelectedManagedDevice();
        if (device is not null && !string.IsNullOrWhiteSpace(device.ComputerName))
        {
            Clipboard.SetText(device.ComputerName);
            SetCurrentAction(GetStr("StatusActionCopied"));
        }
    }

    private void OnCopyIpClick(object sender, RoutedEventArgs e)
    {
        var device = GetSelectedManagedDevice();
        if (device is not null && !string.IsNullOrWhiteSpace(device.LastIp))
        {
            Clipboard.SetText(device.LastIp);
            SetCurrentAction(GetStr("StatusActionCopied"));
        }
    }

    private async void OnRefreshOverviewClick(object sender, RoutedEventArgs e)
    {
        var server = _server;
        var device = GetSelectedManagedDevice();
        if (server is null || device is null || !device.IsOnline || string.IsNullOrEmpty(device.ActiveSessionId) || _isRefreshingOverview)
        {
            return;
        }

        var sessionId = device.ActiveSessionId;
        var session = server.SessionManager.GetSession(sessionId);
        if (session is null || session.State != SessionState.Connected)
        {
            return;
        }

        _isRefreshingOverview = true;
        RefreshOverviewButton.IsEnabled = false;
        SetCurrentAction(GetStr("StatusActionRefreshing"));
        SetLastError(string.Empty);

        var expectedSeq = session.RefreshSequence + 1;
        _selectionGuard.RecordRefreshRequest(sessionId, expectedSeq);

        try
        {
            var succeeded = await server.RequestOverviewRefreshAsync(sessionId);
            if (!succeeded)
            {
                if (_selectionGuard.ShouldApplyResponse(sessionId, expectedSeq))
                {
                    SetLastError(GetStr("ErrorRefreshFailed"));
                }
            }
            else if (_selectionGuard.ShouldApplyResponse(sessionId, expectedSeq))
            {
                RenderSelectedDeviceDetails();
            }
        }
        finally
        {
            _isRefreshingOverview = false;
            SetCurrentAction(server.IsRunning ? GetStr("ServiceStatusRunning") : GetStr("ServiceStatusStopped"));
            RenderSelectedDeviceDetails();
        }
    }

    private async void OnDisconnectSessionClick(object sender, RoutedEventArgs e)
    {
        var server = _server;
        var device = GetSelectedManagedDevice();
        if (server is null || device is null || string.IsNullOrEmpty(device.ActiveSessionId))
        {
            return;
        }

        _selectionGuard.NotifyDisconnected(device.ActiveSessionId);
        await server.DisconnectSessionAsync(device.ActiveSessionId);
        SetCurrentAction(GetStr("StatusActionDisconnected"));
        RefreshDeviceListAndDetails();
    }

    private async void OnDeleteRevokeDeviceClick(object sender, RoutedEventArgs e)
    {
        var device = GetSelectedManagedDevice();
        if (device is null || _trustedDeviceStore is null)
        {
            return;
        }

        var friendlyDisplay = string.IsNullOrWhiteSpace(device.FriendlyName)
            ? GetStr("FieldNotSet")
            : device.FriendlyName;
        var detailsSummary =
            $"{GetStr("ConfirmDeleteFriendlyNameLabel")}: {friendlyDisplay}\n" +
            $"{GetStr("ConfirmDeleteRealNameLabel")}: {device.ComputerName}\n" +
            $"{GetStr("ConfirmDeleteShortIdLabel")}: {SpkiFingerprint.ShortId(device.ClientKeyId)}\n\n" +
            GetStr("ConfirmDeleteDeviceMessage");

        var confirm = MessageBox.Show(
            this,
            detailsSummary,
            GetStr("ConfirmDeleteTitle"),
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning,
            MessageBoxResult.No);

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        if (!string.IsNullOrEmpty(device.ActiveSessionId))
        {
            _selectionGuard.NotifyDisconnected(device.ActiveSessionId);
        }

        try
        {
            bool deleted;
            if (_server is not null)
            {
                var result = await _server.RevokeAndDeleteDeviceAsync(device.ClientKeyId);
                deleted = result.DeletedFromStore;
            }
            else
            {
                deleted = _trustedDeviceStore.Delete(device.ClientKeyId);
            }

            if (!deleted)
            {
                SetLastError(GetStr("ErrorDeleteDeviceFailed"));
                RefreshDeviceListAndDetails();
                return;
            }

            SetLastError(string.Empty);
            _selectedClientKeyId = null;
            _selectionGuard.Select(null);
            SetCurrentAction(GetStr("StatusActionRevoked"));
            RefreshDeviceListAndDetails();
        }
        catch
        {
            SetLastError(GetStr("ErrorDatabaseOperationFailed"));
        }
    }

    private IReadOnlyList<ManagedDeviceSnapshot> LoadAllManagedDevices()
    {
        if (_trustedDeviceStore is null)
        {
            return Array.Empty<ManagedDeviceSnapshot>();
        }

        try
        {
            if (_server is not null)
            {
                return _server.SessionManager.GetAllManagedDevices();
            }

            return _trustedDeviceStore.GetAll()
                .Select(d => new ManagedDeviceSnapshot(
                    d.ClientKeyId,
                    d.ComputerName,
                    d.FriendlyName,
                    d.LastIp,
                    d.ClientVersion,
                    d.FirstApprovedAtUtc,
                    d.LastSeenAtUtc,
                    SessionState.Disconnected,
                    null,
                    null,
                    null,
                    null))
                .ToList();
        }
        catch
        {
            SetLastError(GetStr("ErrorDatabaseOperationFailed"));
            return Array.Empty<ManagedDeviceSnapshot>();
        }
    }

    private ManagedDeviceSnapshot? GetSelectedManagedDevice()
    {
        if (string.IsNullOrEmpty(_selectedClientKeyId))
        {
            return null;
        }

        return LoadAllManagedDevices().FirstOrDefault(d =>
            string.Equals(d.ClientKeyId, _selectedClientKeyId, StringComparison.OrdinalIgnoreCase));
    }

    private void RefreshDeviceListAndDetails()
    {
        var allDevices = LoadAllManagedDevices();
        var onlineCount = allDevices.Count(d => d.State == SessionState.Connected);
        var offlineCount = allDevices.Count - onlineCount;
        OnlineCountTextBlock.Text = onlineCount.ToString(CultureInfo.InvariantCulture);
        OfflineCountTextBlock.Text = offlineCount.ToString(CultureInfo.InvariantCulture);

        var query = SearchTextBox.Text?.Trim();
        var filtered = string.IsNullOrEmpty(query)
            ? allDevices
            : allDevices.Where(d =>
                d.ComputerName.Contains(query, StringComparison.OrdinalIgnoreCase)
                || (!string.IsNullOrEmpty(d.FriendlyName) && d.FriendlyName.Contains(query, StringComparison.OrdinalIgnoreCase))
                || d.LastIp.Contains(query, StringComparison.OrdinalIgnoreCase)
                || d.ClientKeyId.Contains(query, StringComparison.OrdinalIgnoreCase))
                .ToList();

        var filteredOnlineCount = filtered.Count(d => d.State == SessionState.Connected);
        var filteredOfflineCount = filtered.Count - filteredOnlineCount;
        var onlineGroupLabel = $"{GetStr("GroupOnlineDevices")} ({filteredOnlineCount})";
        var offlineGroupLabel = $"{GetStr("GroupOfflineDevices")} ({filteredOfflineCount})";

        var onlineBrush = GetBrush("StatusOnlineBrush");
        var tempOfflineBrush = GetBrush("StatusOfflineBrush");
        var offlineBrush = GetBrush("StatusNeutralBrush");

        var items = filtered.Select(d =>
        {
            var isOnline = d.State == SessionState.Connected;
            var (statusText, statusBrush) = d.State switch
            {
                SessionState.Connected => (GetStr("StatusConnected"), onlineBrush),
                SessionState.TemporarilyOffline => (GetStr("StatusTemporarilyOffline"), tempOfflineBrush),
                _ => (GetStr("StatusOffline"), offlineBrush),
            };

            var subtitle = string.IsNullOrWhiteSpace(d.FriendlyName)
                ? $"{d.LastIp} · {SpkiFingerprint.ShortId(d.ClientKeyId)}"
                : $"{d.ComputerName} · {d.LastIp}";

            return new DeviceListItem(
                d.ClientKeyId,
                d.ActiveSessionId,
                d.DisplayName,
                subtitle,
                statusText,
                statusBrush,
                isOnline ? onlineGroupLabel : offlineGroupLabel);
        }).ToList();

        var preservedKeyId = _selectedClientKeyId;
        var viewSource = new CollectionViewSource { Source = items };
        viewSource.GroupDescriptions.Add(new PropertyGroupDescription(nameof(DeviceListItem.GroupHeader)));

        _isUpdatingDeviceList = true;
        try
        {
            DeviceListBox.ItemsSource = viewSource.View;
            EmptyListHintTextBlock.Visibility = items.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

            if (!string.IsNullOrEmpty(preservedKeyId))
            {
                var match = items.FirstOrDefault(i =>
                    string.Equals(i.ClientKeyId, preservedKeyId, StringComparison.OrdinalIgnoreCase));
                if (match is not null)
                {
                    DeviceListBox.SelectedItem = match;
                    _selectedClientKeyId = match.ClientKeyId;
                    _selectionGuard.Select(match.ActiveSessionId);
                }
                else if (allDevices.All(d => !string.Equals(d.ClientKeyId, preservedKeyId, StringComparison.OrdinalIgnoreCase)))
                {
                    _selectedClientKeyId = null;
                    _selectionGuard.Select(null);
                }
            }
        }
        finally
        {
            _isUpdatingDeviceList = false;
        }

        RenderSelectedDeviceDetails();
    }

    private void RenderSelectedDeviceDetails()
    {
        var device = GetSelectedManagedDevice();
        if (device is null)
        {
            OverviewScrollViewer.Visibility = Visibility.Collapsed;
            SelectDevicePromptTextBlock.Visibility = Visibility.Visible;
            RefreshOverviewButton.IsEnabled = false;
            DisconnectSessionButton.IsEnabled = false;
            DeleteRevokeButton.IsEnabled = false;
            EditFriendlyNameButton.IsEnabled = false;
            return;
        }

        SelectDevicePromptTextBlock.Visibility = Visibility.Collapsed;
        OverviewScrollViewer.Visibility = Visibility.Visible;

        var isOnline = device.IsOnline && _server is not null;
        OfflineNoticeBorder.Visibility = isOnline ? Visibility.Collapsed : Visibility.Visible;
        EditFriendlyNameButton.IsEnabled = true;
        RefreshOverviewButton.IsEnabled = isOnline && !_isRefreshingOverview;
        DisconnectSessionButton.IsEnabled = isOnline;
        DeleteRevokeButton.IsEnabled = true;

        var ov = device.LatestOverview;
        DetailFriendlyName.Text = string.IsNullOrWhiteSpace(device.FriendlyName)
            ? GetStr("FieldNotSet")
            : device.FriendlyName;
        DetailComputerName.Text = ov is not null ? FormatField(ov.ComputerName) : device.ComputerName;
        DetailClientKeyId.Text = SpkiFingerprint.FormatForDisplay(device.ClientKeyId);
        DetailRemoteAddress.Text = device.LastIp;
        DetailReadOnlyScope.Text = GetStr("ScopeBasicOverview");
        DetailWindowsVersion.Text = ov is not null ? FormatField(ov.WindowsVersion) : GetStr("FieldUnavailablePrefix");
        DetailWindowsBuild.Text = ov is not null ? FormatField(ov.WindowsBuild) : GetStr("FieldUnavailablePrefix");
        DetailOsArchitecture.Text = ov is not null ? FormatField(ov.OsArchitecture) : GetStr("FieldUnavailablePrefix");
        DetailUptime.Text = ov is not null ? FormatUptimeField(ov.Uptime) : GetStr("FieldUnavailablePrefix");
        DetailClientVersion.Text = ov?.ClientVersion ?? device.ClientVersion;
        DetailFirstApprovedAt.Text = device.FirstApprovedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
        DetailLastSeenAt.Text = device.LastSeenAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
        DetailCollectedAt.Text = ov is not null
            ? ov.CollectedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)
            : GetStr("FieldUnavailablePrefix");
        DetailReceivedAt.Text = device.LastReceivedAtUtc.HasValue
            ? device.LastReceivedAtUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)
            : GetStr("FieldUnavailablePrefix");
    }

    private string FormatField(OverviewField<string> field)
    {
        if (field.IsAvailable && !string.IsNullOrWhiteSpace(field.Value))
        {
            return field.Value;
        }

        return FormatUnavailable(field.Status, field.SafeReasonCode);
    }

    private string FormatUptimeField(OverviewField<TimeSpan?> field)
    {
        if (field.IsAvailable && field.Value is TimeSpan ts)
        {
            return $"{(int)ts.TotalDays}d {ts.Hours:00}h {ts.Minutes:00}m";
        }

        return FormatUnavailable(field.Status, field.SafeReasonCode);
    }

    private string FormatUnavailable(FieldAvailabilityStatus status, string? safeReasonCode)
    {
        var statusText = status switch
        {
            FieldAvailabilityStatus.RestrictedByPolicy => GetStr("ReasonRestrictedByPolicy"),
            FieldAvailabilityStatus.InsufficientPermissions => GetStr("ReasonInsufficientPermissions"),
            FieldAvailabilityStatus.TimedOut => GetStr("ReasonTimedOut"),
            FieldAvailabilityStatus.Unavailable => GetStr("ReasonUnavailable"),
            _ => GetStr("ReasonUnknownError"),
        };

        return string.IsNullOrWhiteSpace(safeReasonCode)
            ? $"{GetStr("FieldUnavailablePrefix")} ({statusText})"
            : $"{GetStr("FieldUnavailablePrefix")} ({statusText}: {safeReasonCode})";
    }

    private void UpdateServiceUiState()
    {
        var running = _server is not null && _server.IsRunning;

        StartStopButton.Content = running ? GetStr("ActionStopService") : GetStr("ActionStartService");
        ServiceStatusText.Text = running ? GetStr("ServiceStatusRunning") : GetStr("ServiceStatusStopped");
        ServiceStatusBadge.Background = GetBrush(running ? "StatusOnlineBrush" : "StatusNeutralBrush");

        BindAddressComboBox.IsEnabled = !running && _trustedDeviceStore is not null;
        PortTextBox.IsEnabled = !running && _trustedDeviceStore is not null;
    }

    private void SetCurrentAction(string text) => CurrentActionTextBlock.Text = text;
    private void SetLastError(string text) => LastErrorTextBlock.Text = text;

    private string GetStr(string key) => TryFindResource(key) as string ?? key;
    private Brush GetBrush(string key) => TryFindResource(key) as Brush ?? Brushes.Gray;

    private async void OnWindowClosing(object? sender, CancelEventArgs e)
    {
        if (_shutdownCompleted)
        {
            return;
        }

        e.Cancel = true;
        if (_isShuttingDown)
        {
            return;
        }

        _isShuttingDown = true;
        IsEnabled = false;
        _uiTimer.Stop();
        _uiTimer.Tick -= OnUiTimerTick;

        try
        {
            if (_server is not null)
            {
                await StopServerAsync();
            }
        }
        finally
        {
            _trustedDeviceStore?.Dispose();
            _trustedDeviceStore = null;
            _serverIdentityCert?.Dispose();
            _serverIdentityCert = null;
            _shutdownCompleted = true;
            _ = Dispatcher.BeginInvoke(new Action(Close));
        }
    }

    private static T? FindAncestor<T>(DependencyObject? current) where T : DependencyObject
    {
        while (current is not null)
        {
            if (current is T match)
            {
                return match;
            }

            current = VisualTreeHelper.GetParent(current);
        }

        return null;
    }

    private const uint FLASHW_TRAY = 0x00000002;
    private const uint FLASHW_TIMERNOFG = 0x0000000C;

    [StructLayout(LayoutKind.Sequential)]
    private struct FLASHWINFO
    {
        public uint cbSize;
        public IntPtr hwnd;
        public uint dwFlags;
        public uint uCount;
        public uint dwTimeout;
    }

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FlashWindowEx(ref FLASHWINFO pwfi);

    private sealed record EnumChoice<T>(T Value, string Label);

    private sealed class PendingApprovalItem : INotifyPropertyChanged
    {
        private string _remainingText;

        public PendingApprovalItem(string requestId, string headline, string fingerprintDisplay, string remainingText)
        {
            RequestId = requestId;
            Headline = headline;
            FingerprintDisplay = fingerprintDisplay;
            _remainingText = remainingText;
        }

        public event PropertyChangedEventHandler? PropertyChanged;

        public string RequestId { get; }
        public string Headline { get; }
        public string FingerprintDisplay { get; }

        public string RemainingText
        {
            get => _remainingText;
            set
            {
                if (!string.Equals(_remainingText, value, StringComparison.Ordinal))
                {
                    _remainingText = value;
                    PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(RemainingText)));
                }
            }
        }
    }

    private sealed record DeviceListItem(
        string ClientKeyId,
        string? ActiveSessionId,
        string DisplayName,
        string Subtitle,
        string StatusText,
        Brush StatusBrush,
        string GroupHeader);
}
