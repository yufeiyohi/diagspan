using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Auth;
using DiagSpan.Core.Configuration;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Transport;
using DiagSpan.Server.Services;

namespace DiagSpan.Server;

public partial class MainWindow : Window
{
    private readonly DeviceSelectionGuard _selectionGuard = new();
    private readonly DispatcherTimer _codeTimer = new() { Interval = TimeSpan.FromSeconds(1) };

    private ServerPreferences _preferences;
    private DiagSpanTlsServer? _server;
    private X509Certificate2? _activeServerCertificate;
    private IssuedPairingCode? _activePairingCode;
    private bool _isInitializing = true;
    private bool _isRefreshingOverview;
    private string? _lastSelectedSessionId;

    public MainWindow()
    {
        InitializeComponent();

        _preferences = ServerEnvironmentServices.LoadPreferences();
        ServerEnvironmentServices.ApplyLanguageAndTheme(Application.Current, _preferences.Language, _preferences.Theme);

        VersionTextBlock.Text = $"v{AppVersionReader.GetDisplayVersion(Assembly.GetExecutingAssembly())}";

        PopulateOptionCombos();
        PopulateBindAddresses();
        RefreshCertificates();
        ApplyPreferencesToInputs();

        _codeTimer.Tick += OnCodeTimerTick;
        _codeTimer.Start();

        Closing += OnWindowClosing;
        _isInitializing = false;
        UpdateServiceUiState();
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

    private void RefreshCertificates()
    {
        var certs = ServerEnvironmentServices.DiscoverServerCertificates();
        CertificateComboBox.ItemsSource = certs;

        if (!string.IsNullOrWhiteSpace(_preferences.CertificateThumbprint))
        {
            var matched = certs.FirstOrDefault(c =>
                string.Equals(c.Thumbprint, _preferences.CertificateThumbprint, StringComparison.OrdinalIgnoreCase));
            if (matched is not null)
            {
                CertificateComboBox.SelectedItem = matched;
                return;
            }
        }

        if (certs.Count > 0)
        {
            CertificateComboBox.SelectedIndex = 0;
        }
    }

    private void ApplyPreferencesToInputs()
    {
        PortTextBox.Text = _preferences.Port.ToString(CultureInfo.InvariantCulture);
        TtlMinutesTextBox.Text = _preferences.DefaultPairingCodeTtlMinutes.ToString(CultureInfo.InvariantCulture);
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
        RefreshDeviceListAndDetails();
    }

    private void OnRefreshCertificatesClick(object sender, RoutedEventArgs e)
    {
        RefreshCertificates();
        SetLastError(string.Empty);
    }

    private async void OnStartStopClick(object sender, RoutedEventArgs e)
    {
        if (_server is not null && _server.IsRunning)
        {
            var visibleCount = _server.SessionManager.GetVisibleSessions().Count;
            if (visibleCount > 0)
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

        if (CertificateComboBox.SelectedItem is not CertificateChoice certChoice)
        {
            SetLastError(GetStr("ErrorNoValidCertificate"));
            return;
        }

        var loadedCert = ServerEnvironmentServices.LoadCertificate(certChoice);
        if (loadedCert is null)
        {
            SetLastError(GetStr("ErrorNoValidCertificate"));
            return;
        }

        StartStopButton.IsEnabled = false;
        try
        {
            var server = new DiagSpanTlsServer(new DiagSpanServerOptions
            {
                BindAddress = bindAddress,
                Port = port,
                ServerCertificate = loadedCert,
            });

            server.SessionsChanged += OnServerSessionsChanged;
            server.SafeErrorOccurred += OnServerSafeErrorOccurred;

            await server.StartAsync();

            _server = server;
            _activeServerCertificate = loadedCert;
            _preferences = _preferences with
            {
                BindAddress = bindAddress.ToString(),
                Port = port,
                CertificateThumbprint = certChoice.Thumbprint,
            };
            ServerEnvironmentServices.SavePreferences(_preferences);
            SetCurrentAction(GetStr("ServiceStatusRunning"));
        }
        catch (SocketException)
        {
            loadedCert.Dispose();
            SetLastError(GetStr("ErrorStartFailedPortInUse"));
        }
        catch
        {
            loadedCert.Dispose();
            SetLastError(GetStr("ErrorStartFailedGeneric"));
        }
        finally
        {
            StartStopButton.IsEnabled = true;
            UpdateServiceUiState();
            RefreshDeviceListAndDetails();
        }
    }

    private async Task StopServerAsync()
    {
        var server = _server;
        _server = null;

        ClearDisplayedPairingCode();
        StartStopButton.IsEnabled = false;

        try
        {
            if (server is not null)
            {
                server.SessionsChanged -= OnServerSessionsChanged;
                server.SafeErrorOccurred -= OnServerSafeErrorOccurred;
                await server.StopAsync();
                await server.DisposeAsync();
            }
        }
        finally
        {
            _activeServerCertificate?.Dispose();
            _activeServerCertificate = null;
            _selectionGuard.Select(null);
            _lastSelectedSessionId = null;
            StartStopButton.IsEnabled = true;
            UpdateServiceUiState();
            RefreshDeviceListAndDetails();
            SetCurrentAction(GetStr("ServiceStatusStopped"));
        }
    }

    private void OnIssueCodeClick(object sender, RoutedEventArgs e)
    {
        if (_server is null || !_server.IsRunning)
        {
            return;
        }

        if (!int.TryParse(TtlMinutesTextBox.Text?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var minutes)
            || minutes < 1 || minutes > 60)
        {
            SetLastError(GetStr("ErrorInvalidTtl"));
            return;
        }

        SetLastError(string.Empty);

        if (_activePairingCode is not null)
        {
            _server.PairingCodeStore.Revoke(_activePairingCode.CodeId);
        }

        var issued = _server.PairingCodeStore.IssueCode(TimeSpan.FromMinutes(minutes));
        _activePairingCode = issued;
        _preferences = _preferences with { DefaultPairingCodeTtlMinutes = minutes };
        ServerEnvironmentServices.SavePreferences(_preferences);

        ActivePairingCodeTextBox.Text = issued.Code;
        RevokeCodeButton.IsEnabled = true;
        UpdatePairingCodeCountdown();
    }

    private void OnRevokeCodeClick(object sender, RoutedEventArgs e)
    {
        if (_server is not null && _activePairingCode is not null)
        {
            _server.PairingCodeStore.Revoke(_activePairingCode.CodeId);
        }

        ClearDisplayedPairingCode();
    }

    private void OnCodeTimerTick(object? sender, EventArgs e)
    {
        UpdatePairingCodeCountdown();
    }

    private void UpdatePairingCodeCountdown()
    {
        if (_server is null || _activePairingCode is null)
        {
            ActivePairingCodeTextBox.Text = GetStr("PairingCodeEmpty");
            CodeRemainingTextBlock.Text = "--:--";
            RevokeCodeButton.IsEnabled = false;
            return;
        }

        var status = _server.PairingCodeStore.GetStatus(_activePairingCode.CodeId);
        if (status != PairingCodeStatus.Active)
        {
            ClearDisplayedPairingCode();
            return;
        }

        var remaining = _activePairingCode.ExpiresAtUtc - DateTimeOffset.UtcNow;
        if (remaining <= TimeSpan.Zero)
        {
            ClearDisplayedPairingCode();
            return;
        }

        ActivePairingCodeTextBox.Text = _activePairingCode.Code;
        CodeRemainingTextBlock.Text = $"{(int)remaining.TotalMinutes:00}:{remaining.Seconds:00}";
        RevokeCodeButton.IsEnabled = true;
    }

    private void ClearDisplayedPairingCode()
    {
        _activePairingCode = null;
        ActivePairingCodeTextBox.Text = GetStr("PairingCodeEmpty");
        CodeRemainingTextBlock.Text = "--:--";
        RevokeCodeButton.IsEnabled = false;
    }

    private void OnServerSessionsChanged()
    {
        Dispatcher.BeginInvoke(() =>
        {
            UpdatePairingCodeCountdown();
            RefreshDeviceListAndDetails();
        });
    }

    private void OnServerSafeErrorOccurred(SafeErrorCategory category, string safeMessage)
    {
        Dispatcher.BeginInvoke(() =>
        {
            SetLastError(category == SafeErrorCategory.AuthenticationRejected
                ? GetStr("AuthFailedSafe")
                : $"{category}: {safeMessage}");
        });
    }

    private void OnSearchTextChanged(object sender, TextChangedEventArgs e)
    {
        RefreshDeviceListAndDetails();
    }

    private void OnDeviceSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DeviceListBox.SelectedItem is DeviceListItem item)
        {
            _lastSelectedSessionId = item.SessionId;
            _selectionGuard.Select(item.SessionId);
        }
        else
        {
            _lastSelectedSessionId = null;
            _selectionGuard.Select(null);
        }

        RenderSelectedDeviceDetails();
    }

    private async void OnRefreshOverviewClick(object sender, RoutedEventArgs e)
    {
        var server = _server;
        var sessionId = _lastSelectedSessionId;
        if (server is null || string.IsNullOrEmpty(sessionId) || _isRefreshingOverview)
        {
            return;
        }

        var snapshot = server.SessionManager.GetSession(sessionId);
        if (snapshot is null || snapshot.State != SessionState.Connected)
        {
            return;
        }

        _isRefreshingOverview = true;
        RefreshOverviewButton.IsEnabled = false;
        SetCurrentAction(GetStr("StatusActionRefreshing"));
        SetLastError(string.Empty);

        var expectedSeq = snapshot.RefreshSequence + 1;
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

    private async void OnEndSessionClick(object sender, RoutedEventArgs e)
    {
        var server = _server;
        var sessionId = _lastSelectedSessionId;
        if (server is null || string.IsNullOrEmpty(sessionId))
        {
            return;
        }

        _selectionGuard.NotifyDisconnected(sessionId);
        await server.RevokeSessionAsync(sessionId);
        _lastSelectedSessionId = null;
        _selectionGuard.Select(null);
        RefreshDeviceListAndDetails();
    }

    private void OnSaveNoteClick(object sender, RoutedEventArgs e)
    {
        var server = _server;
        var sessionId = _lastSelectedSessionId;
        if (server is null || string.IsNullOrEmpty(sessionId))
        {
            return;
        }

        var noteText = DetailLocalNoteTextBox.Text;
        if (server.SessionManager.SetLocalNote(sessionId, noteText))
        {
            SetCurrentAction(GetStr("StatusActionNoteSaved"));
            RefreshDeviceListAndDetails();
        }
    }

    private void RefreshDeviceListAndDetails()
    {
        if (_server is null)
        {
            OnlineCountTextBlock.Text = "0";
            DeviceListBox.ItemsSource = Array.Empty<DeviceListItem>();
            EmptyListHintTextBlock.Visibility = Visibility.Visible;
            RenderSelectedDeviceDetails();
            return;
        }

        var visible = _server.SessionManager.GetVisibleSessions();
        OnlineCountTextBlock.Text = _server.SessionManager.GetOnlineCount().ToString(CultureInfo.InvariantCulture);

        var query = SearchTextBox.Text?.Trim();
        var filtered = string.IsNullOrEmpty(query)
            ? visible
            : visible.Where(s =>
                s.ComputerName.Contains(query, StringComparison.OrdinalIgnoreCase)
                || s.DeviceId.Contains(query, StringComparison.OrdinalIgnoreCase)
                || s.RemoteAddress.Contains(query, StringComparison.OrdinalIgnoreCase)
                || (!string.IsNullOrEmpty(s.LocalNote) && s.LocalNote.Contains(query, StringComparison.OrdinalIgnoreCase)))
                .ToList();

        var onlineBrush = GetBrush("StatusOnlineBrush");
        var offlineBrush = GetBrush("StatusOfflineBrush");

        var items = filtered.Select(s =>
        {
            var isOnline = s.State == SessionState.Connected;
            var shortId = s.DeviceId.Length > 12 ? s.DeviceId[..12] : s.DeviceId;
            return new DeviceListItem(
                s.SessionId,
                s.ComputerName,
                $"{s.RemoteAddress} · {shortId}",
                isOnline ? GetStr("StatusConnected") : GetStr("StatusTemporarilyOffline"),
                isOnline ? onlineBrush : offlineBrush);
        }).ToList();

        DeviceListBox.ItemsSource = items;
        EmptyListHintTextBlock.Visibility = items.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        if (!string.IsNullOrEmpty(_lastSelectedSessionId))
        {
            var match = items.FirstOrDefault(i => string.Equals(i.SessionId, _lastSelectedSessionId, StringComparison.Ordinal));
            if (match is not null)
            {
                DeviceListBox.SelectedItem = match;
            }
            else
            {
                _selectionGuard.NotifyDisconnected(_lastSelectedSessionId);
                _lastSelectedSessionId = null;
                _selectionGuard.Select(null);
            }
        }

        RenderSelectedDeviceDetails();
    }

    private void RenderSelectedDeviceDetails()
    {
        if (_server is null || string.IsNullOrEmpty(_lastSelectedSessionId))
        {
            OverviewScrollViewer.Visibility = Visibility.Collapsed;
            SelectDevicePromptTextBlock.Visibility = Visibility.Visible;
            RefreshOverviewButton.IsEnabled = false;
            EndSessionButton.IsEnabled = false;
            return;
        }

        var snapshot = _server.SessionManager.GetSession(_lastSelectedSessionId);
        if (snapshot is null || snapshot.State == SessionState.Ended)
        {
            OverviewScrollViewer.Visibility = Visibility.Collapsed;
            SelectDevicePromptTextBlock.Visibility = Visibility.Visible;
            RefreshOverviewButton.IsEnabled = false;
            EndSessionButton.IsEnabled = false;
            return;
        }

        SelectDevicePromptTextBlock.Visibility = Visibility.Collapsed;
        OverviewScrollViewer.Visibility = Visibility.Visible;

        var isOnline = snapshot.State == SessionState.Connected;
        OfflineNoticeBorder.Visibility = isOnline ? Visibility.Collapsed : Visibility.Visible;
        RefreshOverviewButton.IsEnabled = isOnline && !_isRefreshingOverview;
        EndSessionButton.IsEnabled = true;

        var ov = snapshot.LatestOverview;
        DetailComputerName.Text = ov is not null ? FormatField(ov.ComputerName) : snapshot.ComputerName;
        DetailDeviceId.Text = snapshot.DeviceId;
        DetailSessionId.Text = snapshot.SessionId;
        DetailRemoteAddress.Text = snapshot.RemoteAddress;
        DetailReadOnlyScope.Text = GetStr("ScopeBasicOverview");
        DetailWindowsVersion.Text = ov is not null ? FormatField(ov.WindowsVersion) : GetStr("FieldUnavailablePrefix");
        DetailWindowsBuild.Text = ov is not null ? FormatField(ov.WindowsBuild) : GetStr("FieldUnavailablePrefix");
        DetailOsArchitecture.Text = ov is not null ? FormatField(ov.OsArchitecture) : GetStr("FieldUnavailablePrefix");
        DetailUptime.Text = ov is not null ? FormatUptimeField(ov.Uptime) : GetStr("FieldUnavailablePrefix");
        DetailClientVersion.Text = ov?.ClientVersion ?? GetStr("FieldUnavailablePrefix");
        DetailConnectedAt.Text = snapshot.ConnectedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
        DetailCollectedAt.Text = ov is not null
            ? ov.CollectedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)
            : GetStr("FieldUnavailablePrefix");
        DetailReceivedAt.Text = snapshot.LastReceivedAtUtc.HasValue
            ? snapshot.LastReceivedAtUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)
            : GetStr("FieldUnavailablePrefix");

        if (!DetailLocalNoteTextBox.IsKeyboardFocused)
        {
            DetailLocalNoteTextBox.Text = snapshot.LocalNote ?? string.Empty;
        }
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

        BindAddressComboBox.IsEnabled = !running;
        PortTextBox.IsEnabled = !running;
        CertificateComboBox.IsEnabled = !running;
        RefreshCertsButton.IsEnabled = !running;
        IssueCodeButton.IsEnabled = running;

        if (!running)
        {
            ClearDisplayedPairingCode();
        }
        else
        {
            UpdatePairingCodeCountdown();
        }
    }

    private void SetCurrentAction(string text) => CurrentActionTextBlock.Text = text;
    private void SetLastError(string text) => LastErrorTextBlock.Text = text;

    private string GetStr(string key)
        => TryFindResource(key) as string ?? key;

    private Brush GetBrush(string key)
        => TryFindResource(key) as Brush ?? Brushes.Gray;

    private async void OnWindowClosing(object? sender, CancelEventArgs e)
    {
        _codeTimer.Stop();
        _codeTimer.Tick -= OnCodeTimerTick;

        if (_server is not null)
        {
            await StopServerAsync();
        }
    }

    private sealed record EnumChoice<T>(T Value, string Label);

    private sealed record DeviceListItem(
        string SessionId,
        string ComputerName,
        string Subtitle,
        string StatusText,
        Brush StatusBrush);
}
