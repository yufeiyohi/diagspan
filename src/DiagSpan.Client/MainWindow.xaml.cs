using System.ComponentModel;
using System.Drawing;
using System.Globalization;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Windows;
using System.Windows.Controls;
using DiagSpan.Client.Services;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Configuration;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Transport;
using Forms = System.Windows.Forms;
using MediaBrush = System.Windows.Media.Brush;
using MediaBrushes = System.Windows.Media.Brushes;

namespace DiagSpan.Client;

public partial class MainWindow : Window
{
    private const string TrayIconResourceUri = "pack://application:,,,/Assets/DiagSpan.Client.ico";

    private readonly string _clientVersion = AppVersionReader.GetDisplayVersion(Assembly.GetExecutingAssembly());

    private ClientConnectionPreferences _preferences;
    private EndpointPreset? _preset;
    private X509Certificate2? _clientIdentityCert;
    private FileServerFingerprintPinStore? _pinStore;
    private WindowsSystemOverviewCollector? _activeCollector;
    private RequestJournal? _activeJournal;
    private DiagSpanTlsClient? _client;
    private bool _activeSessionIncludesDiagnostics;
    private bool _activeSessionAllowsRemoteMcp;
    private Action<SessionState, string>? _clientStateHandler;
    private CancellationTokenSource? _reconnectCts;
    private Forms.NotifyIcon? _trayIcon;
    private Icon? _ownedTrayIcon;
    private Forms.ToolStripMenuItem? _trayStatusItem;
    private Forms.ToolStripMenuItem? _trayRestoreItem;
    private Forms.ToolStripMenuItem? _trayDisconnectItem;
    private Forms.ToolStripMenuItem? _trayExitItem;

    private string? _connectedTargetDisplay;
    private bool _isInitializing = true;
    private bool _isSubmitting;
    private bool _cancelCurrentSubmitRequested;
    private bool _forceExit;
    private bool _isShuttingDown;
    private bool _shutdownCompleted;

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

        InitializeClientIdentityAndPinStore();
        PopulateOptionCombos();
        ApplyInitialEndpointAndPreferences();
        InitializeTrayIcon();

        Closing += OnWindowClosing;
        _isInitializing = false;
        UpdateUiForState(SessionState.Disconnected, "Status.Disconnected");
    }

    private void InitializeClientIdentityAndPinStore()
    {
        try
        {
            _clientIdentityCert = ClientEnvironmentServices.LoadOrCreateClientIdentityCertificate();
            var fpHex = SpkiFingerprint.ComputeHex(_clientIdentityCert);
            ClientFingerprintTextBox.Text = SpkiFingerprint.FormatForDisplay(fpHex);
        }
        catch
        {
            _clientIdentityCert = null;
            ClientFingerprintTextBox.Text = string.Empty;
            ErrorTextBlock.Text = GetStr("ErrorIdentityInitFailed");
        }

        try
        {
            _pinStore = new FileServerFingerprintPinStore(ClientEnvironmentServices.GetServerPinStoreFilePath());
        }
        catch
        {
            _pinStore = null;
            ErrorTextBlock.Text = GetStr("ErrorPinStoreCorrupted");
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

        var loadedIcon = TryLoadTrayIcon();
        try
        {
            _trayIcon = new Forms.NotifyIcon
            {
                Icon = loadedIcon ?? SystemIcons.Information,
                Visible = false,
                ContextMenuStrip = menu,
            };
            _ownedTrayIcon = loadedIcon;
        }
        catch
        {
            loadedIcon?.Dispose();
            throw;
        }
        _trayIcon.DoubleClick += (_, _) => Dispatcher.BeginInvoke(RestoreFromTray);

        RefreshTrayTexts();
    }

    private static Icon? TryLoadTrayIcon()
    {
        try
        {
            var resourceInfo = System.Windows.Application.GetResourceStream(
                new Uri(TrayIconResourceUri, UriKind.Absolute));
            if (resourceInfo?.Stream is null)
            {
                return null;
            }

            using var iconStream = resourceInfo.Stream;
            return new Icon(iconStream, Forms.SystemInformation.SmallIconSize);
        }
        catch
        {
            return null;
        }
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

    private void OnExtendedDiagnosticsCheckChanged(object sender, RoutedEventArgs e)
    {
        if (_isInitializing)
        {
            return;
        }

        SyncConsentCheckBoxState(IsConsentEditableNow());
    }

    private void OnRemoteMcpConsentCheckChanged(object sender, RoutedEventArgs e)
    {
        if (_isInitializing)
        {
            return;
        }

        if (EnableExtendedDiagnosticsCheckBox.IsChecked != true && AllowRemoteMcpCheckBox.IsChecked == true)
        {
            AllowRemoteMcpCheckBox.IsChecked = false;
        }
        SyncConsentCheckBoxState(IsConsentEditableNow());
    }

    private void OnDetailScopeCheckChanged(object sender, RoutedEventArgs e)
    {
        if (_isInitializing)
        {
            return;
        }

        SyncConsentCheckBoxState(IsConsentEditableNow());
    }

    private void OnConnectivityMethodCheckChanged(object sender, RoutedEventArgs e)
    {
        if (_isInitializing)
        {
            return;
        }

        SyncConsentCheckBoxState(IsConsentEditableNow());
    }

    private void OnResetServerPinClick(object sender, RoutedEventArgs e)
    {
        ErrorTextBlock.Text = string.Empty;

        if (_pinStore is null)
        {
            ErrorTextBlock.Text = GetStr("ErrorPinStoreCorrupted");
            return;
        }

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

        string? existingPin;
        try
        {
            existingPin = _pinStore.GetPinnedFingerprint(rawHost, port);
        }
        catch
        {
            ErrorTextBlock.Text = GetStr("ErrorPinStoreCorrupted");
            return;
        }

        if (existingPin is null)
        {
            CurrentTaskTextBlock.Text = GetStr("StatusPinNotFound");
            return;
        }

        var confirm = System.Windows.MessageBox.Show(
            this,
            $"{GetStr("ConfirmResetPinMessage")}\n\n{EndpointPinKey.Normalize(rawHost, port)}\n{SpkiFingerprint.FormatForDisplay(existingPin)}",
            GetStr("ConfirmResetPinTitle"),
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning,
            MessageBoxResult.No);

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            if (_pinStore.ResetPin(rawHost, port))
            {
                CurrentTaskTextBlock.Text = GetStr("StatusPinResetDone");
            }
        }
        catch
        {
            ErrorTextBlock.Text = GetStr("ErrorPinStoreCorrupted");
        }
    }

    private async void OnConnectClick(object sender, RoutedEventArgs e)
    {
        if (_isSubmitting)
        {
            return;
        }

        ErrorTextBlock.Text = string.Empty;

        if (_clientIdentityCert is null)
        {
            ErrorTextBlock.Text = GetStr("ErrorIdentityInitFailed");
            return;
        }

        if (_pinStore is null)
        {
            ErrorTextBlock.Text = GetStr("ErrorPinStoreCorrupted");
            return;
        }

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

        var includeExtendedDiagnostics = EnableExtendedDiagnosticsCheckBox.IsChecked == true;
        var allowRemoteMcp = includeExtendedDiagnostics && AllowRemoteMcpCheckBox.IsChecked == true;
        if (!includeExtendedDiagnostics && AllowRemoteMcpCheckBox.IsChecked == true)
        {
            AllowRemoteMcpCheckBox.IsChecked = false;
        }

        var authorizedDetailScopes = includeExtendedDiagnostics
            ? CaptureSelectedDetailScopes()
            : DiagnosticScopes.None;

        var allowLanHttp = allowRemoteMcp && AllowLanHttpCheckBox.IsChecked == true;
        EventRedactionRules rules;
        try
        {
            rules = EventRedactionRules.Parse(authorizedDetailScopes.HasFlag(DiagnosticScopes.Events) ? EventRulesTextBox.Text : null);
        }
        catch (ArgumentException)
        {
            ErrorTextBlock.Text = GetStr("EventRulesHint");
            return;
        }
        ApprovedServices? services = null;
        ApprovedEndpoint? approvedEndpoint = null;
        if (authorizedDetailScopes.HasFlag(DiagnosticScopes.Connectivity))
        {
            var endpointResult = ApprovedEndpoint.TryCreate(
                allowDns: ConnectivityAllowDnsCheckBox.IsChecked == true,
                rawDomainName: ConnectivityDomainTextBox.Text,
                allowTcp: ConnectivityAllowTcpCheckBox.IsChecked == true,
                allowIcmp: ConnectivityAllowIcmpCheckBox.IsChecked == true,
                rawPrivateIpv4: ConnectivityPrivateIpTextBox.Text,
                rawTcpPort: ConnectivityTcpPortTextBox.Text);

            if (!endpointResult.IsValid || endpointResult.Endpoint is null)
            {
                ErrorTextBlock.Text = MapApprovedEndpointError(endpointResult.Error);
                return;
            }

            approvedEndpoint = endpointResult.Endpoint;
            try { services = ApprovedServices.Parse(approvedEndpoint, AdditionalChecksTextBox.Text); }
            catch (ArgumentException)
            {
                ErrorTextBlock.Text = GetStr("AdditionalChecksHint");
                return;
            }
        }

        _isSubmitting = true;
        _cancelCurrentSubmitRequested = false;
        _activeSessionIncludesDiagnostics = includeExtendedDiagnostics;
        _activeSessionAllowsRemoteMcp = allowRemoteMcp;
        ConnectButton.IsEnabled = false;
        ServerHostTextBox.IsEnabled = false;
        ServerPortTextBox.IsEnabled = false;
        ResetServerPinButton.IsEnabled = false;
        SyncConsentCheckBoxState(canEditConsent: false);
        DisconnectButton.IsEnabled = true;
        DisconnectButton.Content = GetStr("ActionCancelRequest");

        try
        {
            await DisposeCurrentClientAsync();
            if (_cancelCurrentSubmitRequested)
            {
                await DisconnectAsync();
                ErrorTextBlock.Text = MapSafeError(SafeErrorCategory.ApprovalCancelled);
                return;
            }

            var resolved = EndpointResolver.Resolve(rawHost, port, _preferences, _preset);
            var targetHost = resolved?.Host ?? rawHost;
            var targetPort = resolved?.Port ?? port;

            var collector = new WindowsSystemOverviewCollector(
                includeExtendedDiagnostics,
                allowRemoteMcp,
                authorizedDetailScopes,
                approvedEndpoint, approvedServices: services, redaction: rules, allowLanHttp: allowLanHttp);
            _activeCollector = collector;

            // Only attach local RequestJournal to authorized diagnostic sessions; unauthorized basic sessions do not journal details.
            RequestJournal? journal = null;
            if (includeExtendedDiagnostics || authorizedDetailScopes != DiagnosticScopes.None)
            {
                try
                {
                    journal = new RequestJournal(ClientEnvironmentServices.GetRequestJournalDirectory());
                }
                catch
                {
                    journal = null;
                }
            }

            _activeJournal = journal;

            var client = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = targetHost,
                    Port = targetPort,
                    ClientCertificate = _clientIdentityCert,
                    ClientVersion = _clientVersion,
                    PinStore = _pinStore,
                    ConfirmServerFingerprint = ConfirmServerFingerprintOnUiThread,
                    Journal = journal,
                },
                collector);

            Action<SessionState, string> handler = (state, taskKey) => OnClientStateChanged(client, state, taskKey);
            client.StateChanged += handler;
            _client = client;
            _clientStateHandler = handler;

            var result = await client.ConnectAsync();
            if (_cancelCurrentSubmitRequested)
            {
                await DisconnectAsync();
                ErrorTextBlock.Text = MapSafeError(SafeErrorCategory.ApprovalCancelled);
                return;
            }

            if (!result.Succeeded)
            {
                ErrorTextBlock.Text = MapSafeError(result.ErrorCategory);
                await DisposeCurrentClientAsync();
                ResetExtendedDiagnosticsOption();
                UpdateUiForState(SessionState.Disconnected, "Status.Disconnected");
                return;
            }

            _connectedTargetDisplay = EndpointPinKey.Normalize(targetHost, targetPort);
            _preferences = _preferences with
            {
                LastHost = targetHost,
                LastPort = targetPort,
            };
            ClientEnvironmentServices.SavePreferences(_preferences);

            UpdateUiForState(client.State, client.CurrentTaskKey);
        }
        catch
        {
            await DisposeCurrentClientAsync();
            ErrorTextBlock.Text = GetStr("ErrorAuthGeneric");
        }
        finally
        {
            _isSubmitting = false;
            _cancelCurrentSubmitRequested = false;
            var activeState = _client?.State ?? SessionState.Disconnected;
            if (activeState is SessionState.Disconnected or SessionState.Ended)
            {
                ResetExtendedDiagnosticsOption();
            }

            UpdateUiForState(activeState, _client?.CurrentTaskKey ?? "Status.Disconnected");
        }
    }

    private bool ConfirmServerFingerprintOnUiThread(ServerFingerprintChallenge challenge)
    {
        return Dispatcher.Invoke(() =>
        {
            var message =
                $"{GetStr("ConfirmFingerprintPromptPrefix")}\n\n" +
                $"Target: {challenge.EndpointKey}\n" +
                $"SHA-256 (SPKI):\n{challenge.FormattedFingerprint}";

            var answer = System.Windows.MessageBox.Show(
                this,
                message,
                GetStr("ConfirmFingerprintTitle"),
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning,
                MessageBoxResult.No);

            return answer == MessageBoxResult.Yes;
        });
    }

    private async void OnDisconnectClick(object sender, RoutedEventArgs e)
    {
        if (_isSubmitting)
        {
            _cancelCurrentSubmitRequested = true;
            _client?.CancelPendingConnect();
            return;
        }

        await DisconnectAsync();
    }

    private async Task DisconnectAsync()
    {
        CancelReconnectLoop();
        ErrorTextBlock.Text = string.Empty;
        _connectedTargetDisplay = null;
        await DisposeCurrentClientAsync();
        ResetExtendedDiagnosticsOption();
        UpdateUiForState(SessionState.Disconnected, "Status.Disconnected");
    }

    private void OnClientStateChanged(DiagSpanTlsClient sourceClient, SessionState state, string taskKey)
    {
        Dispatcher.BeginInvoke(async () =>
        {
            // Ignore stale/late callbacks from any previous or disposed client instance.
            if (!ReferenceEquals(_client, sourceClient))
            {
                return;
            }

            if (state == SessionState.Ended)
            {
                CancelReconnectLoop();
                _connectedTargetDisplay = null;
                if (!_isSubmitting)
                {
                    try
                    {
                        await DisposeCurrentClientAsync();
                    }
                    catch
                    {
                    }
                }

                ResetExtendedDiagnosticsOption();
                ErrorTextBlock.Text = GetStr("StatusSessionEnded");
            }

            UpdateUiForState(state, taskKey);

            if (state == SessionState.TemporarilyOffline && !_cancelCurrentSubmitRequested)
            {
                StartReconnectLoop();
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
        var handler = _clientStateHandler;
        var collector = _activeCollector;
        var journal = _activeJournal;
        _client = null;
        _clientStateHandler = null;
        _activeCollector = null;
        _activeJournal = null;

        if (client is not null)
        {
            if (handler is not null)
            {
                client.StateChanged -= handler;
            }

            await client.DisposeAsync();
        }

        collector?.Dispose();

        if (journal is not null)
        {
            try
            {
                await journal.DisposeAsync();
            }
            catch
            {
            }
        }
    }

    private DiagnosticScopes CaptureSelectedDetailScopes()
    {
        var scopes = DiagnosticScopes.None;
        if (ScopeIdentityCheckBox.IsChecked == true) scopes |= DiagnosticScopes.Identity;
        if (ScopeEventsCheckBox.IsChecked == true) scopes |= DiagnosticScopes.Events;
        if (ScopeNetworkCheckBox.IsChecked == true) scopes |= DiagnosticScopes.Network;
        if (ScopeSystemInfoCheckBox.IsChecked == true) scopes |= DiagnosticScopes.SystemInfo;
        if (ScopeRefreshCheckBox.IsChecked == true) scopes |= DiagnosticScopes.Refresh;
        if (ScopeConnectivityCheckBox.IsChecked == true) scopes |= DiagnosticScopes.Connectivity;
        if (scopes.HasFlag(DiagnosticScopes.Events) && ScopeSecurityEventsCheckBox.IsChecked == true)
            scopes |= DiagnosticScopes.SecurityEvents;
        if (scopes.HasFlag(DiagnosticScopes.SystemInfo) && ScopeProcessArgumentsCheckBox.IsChecked == true)
            scopes |= DiagnosticScopes.ProcessArguments;
        return scopes;
    }

    private string MapApprovedEndpointError(ApprovedEndpointValidationError error) =>
        error switch
        {
            ApprovedEndpointValidationError.NoMethodEnabled => GetStr("ErrorConnectivityNoMethod"),
            ApprovedEndpointValidationError.InvalidDomainName => GetStr("ErrorConnectivityInvalidDomain"),
            ApprovedEndpointValidationError.InvalidPrivateIpv4 => GetStr("ErrorConnectivityInvalidPrivateIpv4"),
            ApprovedEndpointValidationError.InvalidTcpPort => GetStr("ErrorConnectivityInvalidTcpPort"),
            _ => GetStr("ErrorConnectivityNoMethod"),
        };

    private void ResetExtendedDiagnosticsOption()
    {
        _activeSessionIncludesDiagnostics = false;
        _activeSessionAllowsRemoteMcp = false;

        var wasInitializing = _isInitializing;
        _isInitializing = true;
        try
        {
            EnableExtendedDiagnosticsCheckBox.IsChecked = false;
            AllowRemoteMcpCheckBox.IsChecked = false;
            AllowLanHttpCheckBox.IsChecked = false;
            AllowLanHttpCheckBox.IsEnabled = false;
            ScopeSecurityEventsCheckBox.IsChecked = false;
            ScopeProcessArgumentsCheckBox.IsChecked = false;
            EventRulesTextBox.Clear();
            AdditionalChecksTextBox.Clear();
            AllowRemoteMcpCheckBox.IsEnabled = false;

            ScopeIdentityCheckBox.IsChecked = false;
            ScopeEventsCheckBox.IsChecked = false;
            ScopeNetworkCheckBox.IsChecked = false;
            ScopeSystemInfoCheckBox.IsChecked = false;
            ScopeRefreshCheckBox.IsChecked = false;
            ScopeConnectivityCheckBox.IsChecked = false;

            ConnectivityAllowDnsCheckBox.IsChecked = false;
            ConnectivityAllowTcpCheckBox.IsChecked = false;
            ConnectivityAllowIcmpCheckBox.IsChecked = false;
            ConnectivityDomainTextBox.Text = string.Empty;
            ConnectivityPrivateIpTextBox.Text = string.Empty;
            ConnectivityTcpPortTextBox.Text = string.Empty;
            ConnectivityConfigPanel.Visibility = Visibility.Collapsed;
        }
        finally
        {
            _isInitializing = wasInitializing;
        }

        SyncConsentCheckBoxState(IsConsentEditableNow());
    }

    private bool IsConsentEditableNow()
    {
        var state = _client?.State ?? SessionState.Disconnected;
        return (state is SessionState.Disconnected or SessionState.Ended) && !_isSubmitting;
    }

    private void SyncConsentCheckBoxState(bool canEditConsent)
    {
        var diagnosticsChecked = EnableExtendedDiagnosticsCheckBox.IsChecked == true;
        var wasInitializing = _isInitializing;
        _isInitializing = true;
        try
        {
            if (!diagnosticsChecked)
            {
                AllowRemoteMcpCheckBox.IsChecked = false;
                ScopeIdentityCheckBox.IsChecked = false;
                ScopeEventsCheckBox.IsChecked = false;
                ScopeNetworkCheckBox.IsChecked = false;
                ScopeSystemInfoCheckBox.IsChecked = false;
                ScopeRefreshCheckBox.IsChecked = false;
                ScopeConnectivityCheckBox.IsChecked = false;
            }

            var connectivityChecked = diagnosticsChecked && ScopeConnectivityCheckBox.IsChecked == true;
            if (!connectivityChecked)
            {
                ConnectivityAllowDnsCheckBox.IsChecked = false;
                ConnectivityAllowTcpCheckBox.IsChecked = false;
                ConnectivityAllowIcmpCheckBox.IsChecked = false;
                ConnectivityDomainTextBox.Text = string.Empty;
                ConnectivityPrivateIpTextBox.Text = string.Empty;
                ConnectivityTcpPortTextBox.Text = string.Empty;
            }

            EnableExtendedDiagnosticsCheckBox.IsEnabled = canEditConsent;
            AllowRemoteMcpCheckBox.IsEnabled = canEditConsent && diagnosticsChecked;

            var canEditDetails = canEditConsent && diagnosticsChecked;
            ScopeIdentityCheckBox.IsEnabled = canEditDetails;
            AllowLanHttpCheckBox.IsEnabled = canEditDetails && AllowRemoteMcpCheckBox.IsChecked == true;
            if (AllowRemoteMcpCheckBox.IsChecked != true) AllowLanHttpCheckBox.IsChecked = false;
            ScopeSecurityEventsCheckBox.IsEnabled = canEditDetails && ScopeEventsCheckBox.IsChecked == true;
            ScopeProcessArgumentsCheckBox.IsEnabled = canEditDetails && ScopeSystemInfoCheckBox.IsChecked == true;
            EventRulesPanel.Visibility = ScopeEventsCheckBox.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            EventRulesTextBox.IsEnabled = canEditDetails;
            if (ScopeEventsCheckBox.IsChecked != true)
            {
                ScopeSecurityEventsCheckBox.IsChecked = false;
                EventRulesTextBox.Clear();
            }
            if (ScopeSystemInfoCheckBox.IsChecked != true) ScopeProcessArgumentsCheckBox.IsChecked = false;
            ScopeEventsCheckBox.IsEnabled = canEditDetails;
            ScopeNetworkCheckBox.IsEnabled = canEditDetails;
            ScopeSystemInfoCheckBox.IsEnabled = canEditDetails;
            ScopeRefreshCheckBox.IsEnabled = canEditDetails;
            ScopeConnectivityCheckBox.IsEnabled = canEditDetails;

            ConnectivityConfigPanel.Visibility = connectivityChecked ? Visibility.Visible : Visibility.Collapsed;
            var canEditConnectivity = canEditDetails && connectivityChecked;
            AdditionalChecksTextBox.IsEnabled = canEditConnectivity;
            if (!connectivityChecked) AdditionalChecksTextBox.Clear();
            ConnectivityAllowDnsCheckBox.IsEnabled = canEditConnectivity;
            ConnectivityAllowTcpCheckBox.IsEnabled = canEditConnectivity;
            ConnectivityAllowIcmpCheckBox.IsEnabled = canEditConnectivity;

            var allowDns = connectivityChecked && ConnectivityAllowDnsCheckBox.IsChecked == true;
            var allowTcp = connectivityChecked && ConnectivityAllowTcpCheckBox.IsChecked == true;
            var allowIcmp = connectivityChecked && ConnectivityAllowIcmpCheckBox.IsChecked == true;
            ConnectivityDomainTextBox.IsEnabled = canEditConnectivity && allowDns;
            ConnectivityPrivateIpTextBox.IsEnabled = canEditConnectivity && (allowTcp || allowIcmp);
            ConnectivityTcpPortTextBox.IsEnabled = canEditConnectivity && allowTcp;
        }
        finally
        {
            _isInitializing = wasInitializing;
        }
    }

    private void UpdateUiForState(SessionState state, string taskKey)
    {
        var isIdle = state is SessionState.Disconnected or SessionState.Ended;
        var isPending = state is SessionState.Authenticating or SessionState.AwaitingApproval;
        var isOffline = state == SessionState.TemporarilyOffline;

        ConnectButton.IsEnabled = isIdle && !_isSubmitting;
        DisconnectButton.IsEnabled = !isIdle || _isSubmitting;
        DisconnectButton.Content = isPending || _isSubmitting
            ? GetStr("ActionCancelRequest")
            : isOffline
                ? GetStr("ActionCancelReconnect")
                : GetStr("ActionDisconnect");

        ServerHostTextBox.IsEnabled = isIdle && !_isSubmitting;
        ServerPortTextBox.IsEnabled = isIdle && !_isSubmitting;
        ResetServerPinButton.IsEnabled = isIdle && !_isSubmitting;
        SyncConsentCheckBoxState(isIdle && !_isSubmitting);

        StatusBadgeText.Text = state switch
        {
            SessionState.Connected => _activeSessionIncludesDiagnostics
                ? (_activeSessionAllowsRemoteMcp
                    ? GetStr("StatusSharingOverviewWithRemoteMcp")
                    : GetStr("StatusSharingOverviewWithDiagnostics"))
                : GetStr("StatusSharingOverview"),
            SessionState.AwaitingApproval => GetStr("StatusAwaitingApproval"),
            SessionState.TemporarilyOffline => GetStr("StatusTemporarilyOffline"),
            SessionState.Authenticating => GetStr("StatusVerifyingServer"),
            _ => GetStr("StatusDisconnected"),
        };

        StatusBadge.Background = state switch
        {
            SessionState.Connected => GetBrush("StatusOnlineBrush"),
            SessionState.AwaitingApproval => GetBrush("StatusOfflineBrush"),
            SessionState.TemporarilyOffline => GetBrush("StatusOfflineBrush"),
            _ => GetBrush("StatusNeutralBrush"),
        };

        CurrentTaskTextBlock.Text = taskKey switch
        {
            "Status.VerifyingServer" => GetStr("StatusVerifyingServer"),
            "Status.AwaitingApproval" => GetStr("StatusAwaitingApproval"),
            "Status.CollectingOverview" => _activeSessionIncludesDiagnostics
                ? (_activeSessionAllowsRemoteMcp
                    ? GetStr("StatusCollectingOverviewWithRemoteMcp")
                    : GetStr("StatusCollectingOverviewWithDiagnostics"))
                : GetStr("StatusCollectingOverview"),
            "Status.SharingOverview" => _activeSessionIncludesDiagnostics
                ? (_activeSessionAllowsRemoteMcp
                    ? GetStr("StatusSharingOverviewWithRemoteMcp")
                    : GetStr("StatusSharingOverviewWithDiagnostics"))
                : GetStr("StatusSharingOverview"),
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
            SafeErrorCategory.ServerFingerprintMismatch => GetStr("ErrorServerFingerprintMismatch"),
            SafeErrorCategory.CertificateValidationFailed => GetStr("ErrorCertificateValidation"),
            SafeErrorCategory.TlsHandshakeFailed => GetStr("ErrorCertificateValidation"),
            SafeErrorCategory.ApprovalRejected => GetStr("ErrorApprovalRejected"),
            SafeErrorCategory.ApprovalTimedOut => GetStr("ErrorApprovalTimedOut"),
            SafeErrorCategory.ApprovalCancelled => GetStr("ErrorApprovalCancelled"),
            SafeErrorCategory.RateLimited => GetStr("ErrorRateLimited"),
            SafeErrorCategory.DuplicateIdentityActive => GetStr("ErrorDuplicateIdentity"),
            SafeErrorCategory.ProtocolViolation => GetStr("ErrorProtocolMismatch"),
            SafeErrorCategory.Timeout => GetStr("ErrorTimeout"),
            SafeErrorCategory.Unavailable => GetStr("ErrorConnectUnavailable"),
            _ => GetStr("ErrorAuthGeneric"),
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
        if (_shutdownCompleted)
        {
            return;
        }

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

        e.Cancel = true;
        if (_isShuttingDown)
        {
            return;
        }

        _isShuttingDown = true;
        IsEnabled = false;
        try
        {
            CancelReconnectLoop();
            await DisposeCurrentClientAsync();
        }
        finally
        {
            DisposeTrayIcon();
            _clientIdentityCert?.Dispose();
            _clientIdentityCert = null;
            _shutdownCompleted = true;
            _ = Dispatcher.BeginInvoke(new Action(Close));
        }
    }

    private void DisposeTrayIcon()
    {
        var trayIcon = _trayIcon;
        _trayIcon = null;
        if (trayIcon is not null)
        {
            trayIcon.Visible = false;
            trayIcon.Icon = null;
            trayIcon.Dispose();
        }

        var ownedIcon = _ownedTrayIcon;
        _ownedTrayIcon = null;
        ownedIcon?.Dispose();
    }

    private string GetStr(string key) => TryFindResource(key) as string ?? key;

    private MediaBrush GetBrush(string key) => TryFindResource(key) as MediaBrush ?? MediaBrushes.Gray;

    private sealed record EnumChoice<T>(T Value, string Label);
}
