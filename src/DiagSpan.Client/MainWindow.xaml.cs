using System.ComponentModel;
using System.Drawing;
using System.Globalization;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using DiagSpan.Client.Services;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Configuration;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Transport;
using Forms = System.Windows.Forms;
using MediaBrush = System.Windows.Media.Brush;
using MediaBrushes = System.Windows.Media.Brushes;

namespace DiagSpan.Client;

public partial class MainWindow : Window
{
    private readonly WindowsSystemOverviewCollector _collector = new();
    private readonly string _deviceId = DeviceIdGenerator.GenerateRandomDeviceId();
    private readonly string _clientVersion = AppVersionReader.GetDisplayVersion(Assembly.GetExecutingAssembly());

    private ClientConnectionPreferences _preferences;
    private EndpointPreset? _preset;
    private DiagSpanTlsClient? _client;
    private CancellationTokenSource? _reconnectCts;
    private Forms.NotifyIcon? _trayIcon;
    private Forms.ToolStripMenuItem? _trayStatusItem;
    private Forms.ToolStripMenuItem? _trayRestoreItem;
    private Forms.ToolStripMenuItem? _trayDisconnectItem;
    private Forms.ToolStripMenuItem? _trayExitItem;

    private string? _connectedTargetDisplay;
    private bool _isInitializing = true;
    private bool _isSubmitting;
    private bool _forceExit;

    public MainWindow()
    {
        InitializeComponent();

        _preferences = ClientEnvironmentServices.LoadPreferences();
        _preset = ClientEnvironmentServices.LoadOptionalPreset();
        ClientEnvironmentServices.ApplyLanguageAndTheme(
            System.Windows.Application.Current,
            _preferences.Language,
            _preferences.Theme);

        VersionTextBlock.Text = $"v{_clientVersion}";

        PopulateOptionCombos();
        ApplyInitialEndpointAndPreferences();
        InitializeTrayIcon();

        Closing += OnWindowClosing;
        _isInitializing = false;
        UpdateUiForState(SessionState.Disconnected, "Status.Disconnected");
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

    private void ApplyInitialEndpointAndPreferences()
    {
        var resolved = EndpointResolver.Resolve(null, null, _preferences, _preset);
        if (resolved is not null)
        {
            ServerHostTextBox.Text = resolved.Host;
            ServerPortTextBox.Text = resolved.Port.ToString(CultureInfo.InvariantCulture);
        }

        CloseExitRadio.IsChecked = _preferences.CloseBehavior == CloseBehavior.ExitAndDisconnect;
        CloseTrayRadio.IsChecked = _preferences.CloseBehavior == CloseBehavior.MinimizeToTray;
    }

    private void InitializeTrayIcon()
    {
        var menu = new Forms.ContextMenuStrip();
        _trayStatusItem = new Forms.ToolStripMenuItem { Enabled = false };
        _trayRestoreItem = new Forms.ToolStripMenuItem();
        _trayDisconnectItem = new Forms.ToolStripMenuItem { Enabled = false };
        _trayExitItem = new Forms.ToolStripMenuItem();

        _trayRestoreItem.Click += (_, _) => Dispatcher.BeginInvoke(RestoreFromTray);
        _trayDisconnectItem.Click += (_, _) => Dispatcher.BeginInvoke(async () => await DisconnectAsync());
        _trayExitItem.Click += (_, _) => Dispatcher.BeginInvoke(async () => await ExitApplicationAsync());

        menu.Items.Add(_trayStatusItem);
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add(_trayRestoreItem);
        menu.Items.Add(_trayDisconnectItem);
        menu.Items.Add(_trayExitItem);

        _trayIcon = new Forms.NotifyIcon
        {
            Icon = SystemIcons.Information,
            Visible = false,
            ContextMenuStrip = menu,
        };
        _trayIcon.DoubleClick += (_, _) => Dispatcher.BeginInvoke(RestoreFromTray);

        RefreshTrayTexts();
    }

    private void RefreshTrayTexts()
    {
        if (_trayIcon is null || _trayStatusItem is null || _trayRestoreItem is null
            || _trayDisconnectItem is null || _trayExitItem is null)
        {
            return;
        }

        var stateText = StatusBadgeText.Text;
        _trayStatusItem.Text = stateText;
        _trayRestoreItem.Text = GetStr("TrayRestore");
        _trayDisconnectItem.Text = GetStr("TrayDisconnect");
        _trayExitItem.Text = GetStr("TrayExit");

        var tooltip = $"DiagSpan - {stateText}";
        _trayIcon.Text = tooltip.Length <= 63 ? tooltip : tooltip[..63];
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

        ClientEnvironmentServices.ApplyLanguageAndTheme(
            System.Windows.Application.Current,
            selectedLang,
            selectedTheme);
        ClientEnvironmentServices.SavePreferences(_preferences);

        _isInitializing = true;
        PopulateOptionCombos();
        _isInitializing = false;

        var currentState = _client?.State ?? SessionState.Disconnected;
        var currentTaskKey = _client?.CurrentTaskKey ?? "Status.Disconnected";
        UpdateUiForState(currentState, currentTaskKey);
    }

    private void OnCloseBehaviorChanged(object sender, RoutedEventArgs e)
    {
        if (_isInitializing)
        {
            return;
        }

        var behavior = CloseTrayRadio.IsChecked == true
            ? CloseBehavior.MinimizeToTray
            : CloseBehavior.ExitAndDisconnect;

        _preferences = _preferences with { CloseBehavior = behavior };
        ClientEnvironmentServices.SavePreferences(_preferences);
    }

    private async void OnConnectClick(object sender, RoutedEventArgs e)
    {
        if (_isSubmitting)
        {
            return;
        }

        ErrorTextBlock.Text = string.Empty;

        var rawHost = ServerHostTextBox.Text?.Trim();
        if (string.IsNullOrWhiteSpace(rawHost))
        {
            ErrorTextBlock.Text = GetStr("ErrorMissingHost");
            return;
        }

        if (!PortValidator.TryParsePort(ServerPortTextBox.Text, out var port))
        {
            ErrorTextBlock.Text = GetStr("ErrorInvalidPort");
            return;
        }

        var pairingCode = PairingCodeTextBox.Text?.Trim();
        if (string.IsNullOrWhiteSpace(pairingCode))
        {
            ErrorTextBlock.Text = GetStr("ErrorMissingCode");
            return;
        }

        // Clear pairing code input immediately after reading so it is never retained.
        PairingCodeTextBox.Text = string.Empty;
        _isSubmitting = true;
        ConnectButton.IsEnabled = false;
        ServerHostTextBox.IsEnabled = false;
        ServerPortTextBox.IsEnabled = false;
        PairingCodeTextBox.IsEnabled = false;

        try
        {
            await DisposeCurrentClientAsync();

            var resolved = EndpointResolver.Resolve(rawHost, port, _preferences, _preset);
            var targetHost = resolved?.Host ?? rawHost;
            var targetPort = resolved?.Port ?? port;

            var client = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = targetHost,
                    Port = targetPort,
                    DeviceId = _deviceId,
                    ClientVersion = _clientVersion,
                },
                _collector);

            client.StateChanged += OnClientStateChanged;
            _client = client;

            var result = await client.ConnectAndPairAsync(pairingCode);
            if (!result.Succeeded)
            {
                ErrorTextBlock.Text = MapSafeError(result.ErrorCategory);
                await DisposeCurrentClientAsync();
                UpdateUiForState(SessionState.Disconnected, "Status.Disconnected");
                return;
            }

            _connectedTargetDisplay = $"{targetHost}:{targetPort}";
            _preferences = _preferences with
            {
                LastHost = targetHost,
                LastPort = targetPort,
            };
            ClientEnvironmentServices.SavePreferences(_preferences);

            UpdateUiForState(client.State, client.CurrentTaskKey);
        }
        finally
        {
            _isSubmitting = false;
            var activeState = _client?.State ?? SessionState.Disconnected;
            if (activeState is SessionState.Disconnected or SessionState.Ended)
            {
                ConnectButton.IsEnabled = true;
                ServerHostTextBox.IsEnabled = true;
                ServerPortTextBox.IsEnabled = true;
                PairingCodeTextBox.IsEnabled = true;
            }
        }
    }

    private async void OnDisconnectClick(object sender, RoutedEventArgs e)
    {
        await DisconnectAsync();
    }

    private async Task DisconnectAsync()
    {
        CancelReconnectLoop();
        ErrorTextBlock.Text = string.Empty;
        _connectedTargetDisplay = null;
        await DisposeCurrentClientAsync();
        UpdateUiForState(SessionState.Disconnected, "Status.Disconnected");
    }

    private void OnClientStateChanged(SessionState state, string taskKey)
    {
        Dispatcher.BeginInvoke(() =>
        {
            UpdateUiForState(state, taskKey);

            if (state == SessionState.TemporarilyOffline)
            {
                StartReconnectLoop();
            }
            else if (state == SessionState.Ended)
            {
                CancelReconnectLoop();
                _connectedTargetDisplay = null;
                ErrorTextBlock.Text = GetStr("StatusSessionEndedNeedNewCode");
            }
        });
    }

    private void StartReconnectLoop()
    {
        CancelReconnectLoop();
        var client = _client;
        if (client is null || !client.CanAttemptResume)
        {
            return;
        }

        var cts = new CancellationTokenSource();
        _reconnectCts = cts;

        _ = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested && client.CanAttemptResume)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(3), cts.Token);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                if (cts.IsCancellationRequested || !client.CanAttemptResume)
                {
                    break;
                }

                var resume = await client.TryResumeAsync(cts.Token);
                if (resume.Succeeded)
                {
                    break;
                }

                if (client.State == SessionState.Ended || !client.CanAttemptResume)
                {
                    break;
                }
            }
        });
    }

    private void CancelReconnectLoop()
    {
        var cts = Interlocked.Exchange(ref _reconnectCts, null);
        if (cts is not null)
        {
            try
            {
                cts.Cancel();
            }
            catch
            {
            }

            cts.Dispose();
        }
    }

    private async Task DisposeCurrentClientAsync()
    {
        var client = _client;
        _client = null;
        if (client is not null)
        {
            client.StateChanged -= OnClientStateChanged;
            await client.DisposeAsync();
        }
    }

    private void UpdateUiForState(SessionState state, string taskKey)
    {
        var isIdle = state is SessionState.Disconnected or SessionState.Ended;
        var isOffline = state == SessionState.TemporarilyOffline;

        ConnectButton.IsEnabled = isIdle && !_isSubmitting;
        DisconnectButton.IsEnabled = !isIdle;
        DisconnectButton.Content = isOffline
            ? GetStr("ActionCancelReconnect")
            : GetStr("ActionDisconnect");

        ServerHostTextBox.IsEnabled = isIdle && !_isSubmitting;
        ServerPortTextBox.IsEnabled = isIdle && !_isSubmitting;
        PairingCodeTextBox.IsEnabled = isIdle && !_isSubmitting;

        StatusBadgeText.Text = state switch
        {
            SessionState.Connected => GetStr("StatusSharingOverview"),
            SessionState.TemporarilyOffline => GetStr("StatusTemporarilyOffline"),
            SessionState.Authenticating => GetStr("StatusVerifyingServer"),
            _ => GetStr("StatusDisconnected"),
        };

        StatusBadge.Background = state switch
        {
            SessionState.Connected => GetBrush("StatusOnlineBrush"),
            SessionState.TemporarilyOffline => GetBrush("StatusOfflineBrush"),
            _ => GetBrush("StatusNeutralBrush"),
        };

        CurrentTaskTextBlock.Text = taskKey switch
        {
            "Status.VerifyingServer" => GetStr("StatusVerifyingServer"),
            "Status.CollectingOverview" => GetStr("StatusCollectingOverview"),
            "Status.SharingOverview" => GetStr("StatusSharingOverview"),
            "Status.TemporarilyOffline" => GetStr("StatusTemporarilyOffline"),
            "Status.Reconnecting" => GetStr("StatusReconnecting"),
            _ => GetStr("StatusDisconnected"),
        };

        var showTarget = !isIdle && !string.IsNullOrWhiteSpace(_connectedTargetDisplay);
        ConnectedTargetLabel.Visibility = showTarget ? Visibility.Visible : Visibility.Collapsed;
        ConnectedTargetTextBlock.Visibility = showTarget ? Visibility.Visible : Visibility.Collapsed;
        ConnectedTargetTextBlock.Text = _connectedTargetDisplay ?? string.Empty;

        if (_trayDisconnectItem is not null)
        {
            _trayDisconnectItem.Enabled = !isIdle;
        }

        RefreshTrayTexts();
    }

    private string MapSafeError(SafeErrorCategory category) =>
        category switch
        {
            SafeErrorCategory.CertificateValidationFailed => GetStr("ErrorCertificateValidation"),
            SafeErrorCategory.TlsHandshakeFailed => GetStr("ErrorCertificateValidation"),
            SafeErrorCategory.AuthenticationRejected => GetStr("AuthFailedSafe"),
            SafeErrorCategory.Timeout => GetStr("ErrorTimeout"),
            SafeErrorCategory.Unavailable => GetStr("ErrorConnectUnavailable"),
            _ => GetStr("AuthFailedSafe"),
        };

    private void RestoreFromTray()
    {
        if (_trayIcon is not null)
        {
            _trayIcon.Visible = false;
        }

        Show();
        WindowState = WindowState.Normal;
        Activate();
    }

    private async Task ExitApplicationAsync()
    {
        _forceExit = true;
        await DisconnectAsync();
        DisposeTrayIcon();
        Close();
    }

    private async void OnWindowClosing(object? sender, CancelEventArgs e)
    {
        if (!_forceExit && _preferences.CloseBehavior == CloseBehavior.MinimizeToTray)
        {
            e.Cancel = true;
            Hide();
            if (_trayIcon is not null)
            {
                RefreshTrayTexts();
                _trayIcon.Visible = true;
            }

            return;
        }

        CancelReconnectLoop();
        await DisposeCurrentClientAsync();
        DisposeTrayIcon();
    }

    private void DisposeTrayIcon()
    {
        var icon = _trayIcon;
        _trayIcon = null;
        if (icon is not null)
        {
            icon.Visible = false;
            icon.Dispose();
        }
    }

    private string GetStr(string key)
        => TryFindResource(key) as string ?? key;

    private MediaBrush GetBrush(string key)
        => TryFindResource(key) as MediaBrush ?? MediaBrushes.Gray;

    private sealed record EnumChoice<T>(T Value, string Label);
}
