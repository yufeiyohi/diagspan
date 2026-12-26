using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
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
using DiagSpan.Mcp;
using DiagSpan.Server.Services;
using Microsoft.Win32;

namespace DiagSpan.Server;

public partial class MainWindow : Window
{
    private readonly DeviceSelectionGuard _selectionGuard = new();
    private readonly DeviceContextMenuCoordinator _contextMenuCoordinator = new();
    private readonly SemaphoreSlim _mcpLifecycleLock = new(1, 1);
    private readonly SemaphoreSlim _auditJournalLock = new(1, 1);
    private readonly McpTokenStore _mcpTokenStore = new(ServerEnvironmentServices.GetAppDataDirectory());
    private readonly DispatcherTimer _uiTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly ObservableCollection<PendingApprovalItem> _pendingItems = new();
    private readonly HashSet<string> _notifiedPendingRequestIds = new(StringComparer.Ordinal);

    private ServerStorageInstanceLock? _storageInstanceLock;
    private ServerStoragePaths? _storagePaths;
    private SqliteTrustedDeviceStore? _trustedDeviceStore;
    private ServerPreferences _preferences = new();
    private AuditJournalSettings _auditSettings = new();
    private RequestJournal? _requestJournal;
    private X509Certificate2? _serverIdentityCert;
    private DiagSpanTlsServer? _server;
    private ActiveMcpRun? _activeMcpRun;
    private CancellationTokenSource? _activeSelfTestCts;
    private McpSettingsWindow? _openMcpSettingsWindow;
    private RequestAuditWindow? _openAuditWindow;
    private McpSettingsWindow.McpDialogDraftState _mcpDraftState = new();
    private bool _isInitializing = true;
    private bool _isTransitioningService;
    private bool _isMigratingStorage;
    private bool _storageMigrationCompleted;
    private bool _isUpdatingDeviceList;
    private bool _isRefreshingOverview;
    private bool _isShuttingDown;
    private bool _shutdownCompleted;
    private string? _selectedClientKeyId;

    public MainWindow()
    {
        InitializeComponent();

        ServerEnvironmentServices.ApplyLanguageAndTheme(Application.Current, AppLanguage.System, AppTheme.System);
        VersionTextBlock.Text = $"v{AppVersionReader.GetDisplayVersion(Assembly.GetExecutingAssembly())}";
        PendingApprovalsItemsControl.ItemsSource = _pendingItems;

        var defaultAppDataDir = ServerEnvironmentServices.GetAppDataDirectory();
        if (!TryAcquireInstanceLock(defaultAppDataDir, out var startupErrorMessage)
            || !TryResolveStoragePaths(defaultAppDataDir, out startupErrorMessage)
            || !TryLoadPreferences(out startupErrorMessage))
        {
            AbortStartupWithError(startupErrorMessage);
            return;
        }

        ServerEnvironmentServices.ApplyLanguageAndTheme(Application.Current, _preferences.Language, _preferences.Theme);

        if (!InitializeTrustedDeviceStore(out startupErrorMessage))
        {
            AbortStartupWithError(startupErrorMessage);
            return;
        }

        InitializeServerIdentity();
        InitializeRequestJournal();
        _mcpDraftState.UsePersistentToken = SafeHasSavedMcpPersistentToken();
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

    private void AbortStartupWithError(string message)
    {
        SetLastError(message);
        StartStopButton.IsEnabled = false;
        StorageSettingsButton.IsEnabled = false;
        McpSettingsButton.IsEnabled = false;
        RequestAuditButton.IsEnabled = false;
        Closing += OnWindowClosing;
        _isInitializing = false;
        Loaded += (_, _) =>
        {
            MessageBox.Show(
                this,
                message,
                GetStr("AppTitle"),
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            _storageInstanceLock?.Dispose();
            _storageInstanceLock = null;
            _shutdownCompleted = true;
            Close();
        };
    }

    private bool TryAcquireInstanceLock(string defaultAppDataDir, out string errorMessage)
    {
        try
        {
            _storageInstanceLock = ServerStorageInstanceLock.TryAcquire(defaultAppDataDir);
            if (_storageInstanceLock is null)
            {
                errorMessage = GetStr("ErrorStorageInstanceLocked");
                return false;
            }

            errorMessage = string.Empty;
            return true;
        }
        catch
        {
            errorMessage = GetStr("ErrorStorageMarkerCorrupted");
            return false;
        }
    }

    private bool TryResolveStoragePaths(string defaultAppDataDir, out string errorMessage)
    {
        try
        {
            _storagePaths = ServerStorageManager.ResolvePaths(defaultAppDataDir);
            errorMessage = string.Empty;
            return true;
        }
        catch (ServerStorageException ex)
        {
            _storagePaths = null;
            errorMessage = MapStorageErrorMessage(ex.ErrorCode, isStartup: true);
            return false;
        }
        catch
        {
            _storagePaths = null;
            errorMessage = GetStr("ErrorStorageMarkerCorrupted");
            return false;
        }
    }

    private bool TryLoadPreferences(out string errorMessage)
    {
        try
        {
            _preferences = ServerStorageManager.LoadPreferences(_storagePaths!);
            errorMessage = string.Empty;
            return true;
        }
        catch (ServerStorageException ex)
        {
            errorMessage = MapStorageErrorMessage(ex.ErrorCode, isStartup: true);
            return false;
        }
        catch
        {
            errorMessage = GetStr("ErrorStorageCustomPrefsCorrupted");
            return false;
        }
    }

    private void TrySavePreferences()
    {
        if (_storagePaths is null || _isMigratingStorage || _storageMigrationCompleted)
        {
            return;
        }

        try
        {
            ServerStorageManager.SavePreferences(_storagePaths, _preferences);
        }
        catch
        {
            SetLastError(GetStr("ErrorPreferencesSaveFailed"));
        }
    }

    private bool InitializeTrustedDeviceStore(out string errorMessage)
    {
        try
        {
            _trustedDeviceStore = ServerStorageManager.OpenTrustedDeviceStore(_storagePaths!);
            errorMessage = string.Empty;
            return true;
        }
        catch (ServerStorageException ex)
        {
            _trustedDeviceStore = null;
            errorMessage = MapStorageErrorMessage(ex.ErrorCode, isStartup: true);
            return false;
        }
        catch
        {
            _trustedDeviceStore = null;
            errorMessage = GetStr("ErrorDatabaseInitFailed");
            return false;
        }
    }

    private void InitializeServerIdentity()
    {
        InitializeServerIdentityCore();
    }

    private void InitializeServerIdentityCore()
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

    private void InitializeRequestJournal()
    {
        _auditSettings = AuditJournalSettingsStore.Load();
        try
        {
            var effectiveDir = ServerEnvironmentServices.EnsureRestrictedAuditDirectory(_auditSettings.ResolveEffectiveDirectory());
            _requestJournal = new RequestJournal(effectiveDir, _auditSettings.RetentionDays, _auditSettings.MaxBytes);
        }
        catch
        {
            try
            {
                var fallbackDir = ServerEnvironmentServices.EnsureRestrictedAuditDirectory(null);
                _auditSettings = _auditSettings with { CustomDirectory = null };
                _requestJournal = new RequestJournal(fallbackDir, _auditSettings.RetentionDays, _auditSettings.MaxBytes);
            }
            catch
            {
                _requestJournal = new RequestJournal(null, _auditSettings.RetentionDays, _auditSettings.MaxBytes);
            }

            SetLastError(GetStr("ErrorAuditInitFallback"));
        }
    }

    private bool CanModifyAuditConfig()
        => (_server is null || !_server.IsRunning)
            && !IsMcpRunning()
            && !_isTransitioningService
            && !_isShuttingDown
            && !_isMigratingStorage
            && !_storageMigrationCompleted;

    private async Task<(bool Succeeded, string? SafeErrorMessage)> ApplyAuditJournalSettingsAsync(AuditJournalSettings newSettings)
    {
        await _auditJournalLock.WaitAsync();
        try
        {
            if (!CanModifyAuditConfig())
            {
                return (false, GetStr("AuditConfigRequiresStopHint"));
            }

            RequestJournal newJournal;
            try
            {
                newJournal = await Task.Run(() =>
                {
                    var effectiveDir = ServerEnvironmentServices.EnsureRestrictedAuditDirectory(newSettings.ResolveEffectiveDirectory());
                    AuditJournalSettingsStore.Save(newSettings);
                    return new RequestJournal(effectiveDir, newSettings.RetentionDays, newSettings.MaxBytes);
                });
            }
            catch (UnauthorizedAccessException)
            {
                return (false, GetStr("ErrorStorageNetworkPath"));
            }
            catch (IOException)
            {
                return (false, GetStr("ErrorStorageReparsePoint"));
            }
            catch
            {
                return (false, GetStr("ErrorAuditConfigSaveFailed"));
            }

            var previous = Interlocked.Exchange(ref _requestJournal, newJournal);
            _auditSettings = newSettings;

            if (previous is not null)
            {
                try
                {
                    await previous.DisposeAsync();
                }
                catch
                {
                }
            }

            return (true, null);
        }
        finally
        {
            _auditJournalLock.Release();
        }
    }

    private async Task DisposeRequestJournalAsync()
    {
        await _auditJournalLock.WaitAsync();
        try
        {
            var journal = Interlocked.Exchange(ref _requestJournal, null);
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
        finally
        {
            _auditJournalLock.Release();
        }
    }

    private void OnRequestAuditClick(object sender, RoutedEventArgs e)
    {
        if (_isShuttingDown || _isMigratingStorage || _storageMigrationCompleted)
        {
            return;
        }

        if (_openAuditWindow is not null)
        {
            if (_openAuditWindow.WindowState == WindowState.Minimized)
            {
                _openAuditWindow.WindowState = WindowState.Normal;
            }

            _openAuditWindow.Activate();
            return;
        }

        var auditWindow = new RequestAuditWindow(
            owner: this,
            getJournal: () => Volatile.Read(ref _requestJournal),
            getSettings: () => _auditSettings,
            canModifyConfig: CanModifyAuditConfig,
            applySettingsAsync: ApplyAuditJournalSettingsAsync);

        auditWindow.Closed += (_, _) =>
        {
            if (ReferenceEquals(_openAuditWindow, auditWindow))
            {
                _openAuditWindow = null;
            }
        };

        _openAuditWindow = auditWindow;
        auditWindow.Show();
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
        if (_isInitializing || _isMigratingStorage || _storageMigrationCompleted)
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
        TrySavePreferences();

        _isInitializing = true;
        PopulateOptionCombos();
        _isInitializing = false;

        UpdateServiceUiState();
        RefreshPendingApprovals();
        RefreshDeviceListAndDetails();
        _openAuditWindow?.NotifyPreferencesChanged();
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
        if (_isMigratingStorage || _storageMigrationCompleted)
        {
            return;
        }

        if (_trustedDeviceStore is null)
        {
            SetLastError(GetStr("ErrorDatabaseInitFailed"));
            return;
        }

        if (_server is not null && _server.IsRunning)
        {
            var hasActive = _server.SessionManager.GetVisibleSessions().Count > 0
                || _server.SessionManager.GetPendingApprovals().Count > 0
                || IsMcpRunning();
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

        _isTransitioningService = true;
        UpdateServiceUiState();
        try
        {
            var server = new DiagSpanTlsServer(new DiagSpanServerOptions
            {
                BindAddress = bindAddress,
                Port = port,
                ServerCertificate = _serverIdentityCert,
                TrustedDeviceStore = _trustedDeviceStore,
                Journal = Volatile.Read(ref _requestJournal),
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
            SetCurrentAction(GetStr("ServiceStatusRunning"));
            TrySavePreferences();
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
            _isTransitioningService = false;
            UpdateServiceUiState();
            RefreshPendingApprovals();
            RefreshDeviceListAndDetails();
        }
    }

    private async Task StopServerAsync()
    {
        _isTransitioningService = true;
        UpdateServiceUiState();

        // Always stop the local MCP host and revoke session grants before stopping the diagnostic server.
        await StopMcpAsync();

        var server = _server;
        _server = null;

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
            _isTransitioningService = false;
            UpdateServiceUiState();
            RefreshPendingApprovals();
            RefreshDeviceListAndDetails();
            SetCurrentAction(GetStr("ServiceStatusStopped"));
        }
    }

    private void OnMcpSettingsClick(object sender, RoutedEventArgs e)
    {
        if (_server is null
            || !_server.IsRunning
            || _isTransitioningService
            || _isShuttingDown
            || _isMigratingStorage
            || _storageMigrationCompleted)
        {
            return;
        }

        var dialog = new McpSettingsWindow(
            owner: this,
            initialDraft: _mcpDraftState,
            getVisibleSessions: GetVisibleSessionsForMcp,
            getDeviceListenerPort: GetActiveDeviceListenerPort,
            getRunSnapshot: GetMcpRunUiSnapshot,
            getRequestLogSnapshot: GetMcpRequestLogSnapshot,
            hasSavedPersistentToken: SafeHasSavedMcpPersistentToken,
            startMcpAsync: StartMcpFromDialogAsync,
            stopMcpAsync: StopMcpAsync,
            runSelfTestAsync: RunMcpSelfTestAsync,
            resetPersistentToken: TryResetMcpPersistentToken,
            forgetPersistentToken: TryForgetMcpPersistentToken);

        _openMcpSettingsWindow = dialog;
        try
        {
            _ = dialog.ShowDialog();
            _mcpDraftState = dialog.CaptureDraftState();
        }
        finally
        {
            _openMcpSettingsWindow = null;
            UpdateServiceUiState();
        }
    }

    private IReadOnlyList<DeviceSessionSnapshot> GetVisibleSessionsForMcp()
    {
        var server = _server;
        if (server is null || !server.IsRunning)
        {
            return Array.Empty<DeviceSessionSnapshot>();
        }

        return server.SessionManager.GetVisibleSessions();
    }

    private int? GetActiveDeviceListenerPort()
    {
        var server = _server;
        if (server is null || !server.IsRunning)
        {
            return null;
        }

        return server.BoundEndPoint?.Port ?? server.Options.Port;
    }

    private bool SafeHasSavedMcpPersistentToken()
    {
        try
        {
            return _mcpTokenStore.Exists;
        }
        catch
        {
            return false;
        }
    }

    private bool TryResetMcpPersistentToken()
    {
        if (IsMcpRunning())
        {
            return false;
        }

        try
        {
            _mcpTokenStore.Reset();
            return true;
        }
        catch
        {
            return false;
        }
    }

    private bool TryForgetMcpPersistentToken()
    {
        if (IsMcpRunning())
        {
            return false;
        }

        try
        {
            _mcpTokenStore.Forget();
            _mcpDraftState.UsePersistentToken = false;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private bool IsMcpRunning()
    {
        var run = Volatile.Read(ref _activeMcpRun);
        return run is not null && run.Host.IsRunning;
    }

    private IReadOnlyList<McpRequestEntry> GetMcpRequestLogSnapshot()
    {
        var run = Volatile.Read(ref _activeMcpRun);
        if (run is null)
        {
            return Array.Empty<McpRequestEntry>();
        }

        try
        {
            return run.RequestLog.Snapshot();
        }
        catch
        {
            return Array.Empty<McpRequestEntry>();
        }
    }

    private McpSettingsWindow.McpRunUiSnapshot GetMcpRunUiSnapshot()
    {
        var run = Volatile.Read(ref _activeMcpRun);
        if (run is null)
        {
            return McpSettingsWindow.McpRunUiSnapshot.Stopped;
        }

        try
        {
            if (!run.Host.IsRunning)
            {
                return McpSettingsWindow.McpRunUiSnapshot.Stopped;
            }

            return new McpSettingsWindow.McpRunUiSnapshot(
                isRunning: true,
                mode: run.Mode,
                listenAddressText: run.ListenAddressText,
                allowedRemoteAddressText: run.AllowedRemoteAddressText,
                certThumbprint: run.CertThumbprint,
                usedPersistentToken: run.UsedPersistentToken,
                port: run.Host.Port > 0 ? run.Host.Port : null,
                endpointUrl: run.Host.Endpoint,
                accessToken: run.Host.Token,
                grantedSessionIds: run.Grant.GrantedSessionIds,
                deviceIdBySessionId: run.Host.GetActiveDeviceIdMap(),
                requestLogSnapshot: run.RequestLog.Snapshot(),
                allowedScopes: run.AllowedScopes,
                allowAudit: run.AllowAudit,
                allowAuditDetail: run.AllowAuditDetail);
        }
        catch
        {
            return McpSettingsWindow.McpRunUiSnapshot.Stopped;
        }
    }

    private async Task<McpSettingsWindow.McpDialogStartOutcome> StartMcpFromDialogAsync(
        McpSettingsWindow.McpDialogStartRequest startRequest)
    {
        await _mcpLifecycleLock.WaitAsync();
        X509Certificate2? acquiredCert = null;
        try
        {
            var activeServer = _server;
            if (activeServer is null || !activeServer.IsRunning || _isTransitioningService || _isShuttingDown)
            {
                return new McpSettingsWindow.McpDialogStartOutcome(false, GetStr("ErrorMcpServerNotRunning"));
            }

            if (IsMcpRunning())
            {
                return new McpSettingsWindow.McpDialogStartOutcome(true, null);
            }

            var activeDevicePort = activeServer.BoundEndPoint?.Port ?? activeServer.Options.Port;
            if (!McpSessionGrant.TryValidatePort(
                startRequest.Port.ToString(CultureInfo.InvariantCulture),
                activeDevicePort,
                out var validatedPort,
                out var portError))
            {
                var portMsg = portError == McpPortValidationError.ConflictsWithDeviceListenerPort
                    ? GetStr("ErrorMcpPortConflict")
                    : GetStr("ErrorMcpInvalidPort");
                return new McpSettingsWindow.McpDialogStartOutcome(false, portMsg);
            }

            IPAddress listenAddress;
            string? allowedPeerIpv4Text = null;
            string? certThumbprint = null;
            var useLanHttp = startRequest.Mode == McpListenMode.LanRemoteHttp;
            var isRemoteMode = useLanHttp || startRequest.Mode == McpListenMode.LanRemoteHttps;

            switch (startRequest.Mode)
            {
                case McpListenMode.LoopbackIPv4:
                    listenAddress = IPAddress.Loopback;
                    break;
                case McpListenMode.LoopbackIPv6:
                    listenAddress = IPAddress.IPv6Loopback;
                    break;
                case McpListenMode.LanRemoteHttp:
                case McpListenMode.LanRemoteHttps:
                    if (!McpNetworkAndCertServices.TryParseStrictRfc1918IPv4(startRequest.LanListenIpText, out var parsedLanIp)
                        || !McpNetworkAndCertServices.IsAssignedLocalRfc1918IPv4(parsedLanIp))
                    {
                        return new McpSettingsWindow.McpDialogStartOutcome(false, GetStr("ErrorMcpLanIpRequired"));
                    }

                    var normalizedAllowlist = startRequest.AllowedRemoteIpText?.Trim();
                    if (McpNetworkAndCertServices.TryParseStrictRfc1918IPv4(normalizedAllowlist, out var parsedSingleClientIp)
                        && parsedSingleClientIp!.Equals(parsedLanIp!))
                    {
                        return new McpSettingsWindow.McpDialogStartOutcome(false, GetStr("ErrorMcpAllowedClientEqualsListenIp"));
                    }

                    if (!PeerAllowlist.IsValid(normalizedAllowlist, parsedLanIp!))
                    {
                        return new McpSettingsWindow.McpDialogStartOutcome(false, GetStr("ErrorMcpAllowedClientIpInvalid"));
                    }

                    if (!useLanHttp && (!McpNetworkAndCertServices.TryAcquireValidHttpsCertificate(startRequest.CertThumbprint, parsedLanIp, out acquiredCert)
                        || acquiredCert is null))
                    {
                        return new McpSettingsWindow.McpDialogStartOutcome(false, GetStr("ErrorMcpCertInvalid"));
                    }

                    listenAddress = parsedLanIp!;
                    allowedPeerIpv4Text = normalizedAllowlist;
                    certThumbprint = acquiredCert?.Thumbprint;
                    break;
                default:
                    return new McpSettingsWindow.McpDialogStartOutcome(false, GetStr("ErrorMcpStartFailed"));
            }

            // Load/create DPAPI persistent token before host start so DPAPI read/write failures report
            // a clear token-store error instead of a generic start failure.
            string? persistentToken = null;
            if (startRequest.UsePersistentToken)
            {
                try
                {
                    persistentToken = _mcpTokenStore.GetOrCreate();
                    if (string.IsNullOrWhiteSpace(persistentToken))
                    {
                        return new McpSettingsWindow.McpDialogStartOutcome(false, GetStr("ErrorMcpTokenStoreFailed"));
                    }
                }
                catch
                {
                    return new McpSettingsWindow.McpDialogStartOutcome(false, GetStr("ErrorMcpTokenStoreFailed"));
                }
            }

            // Create a fresh, independent grant per MCP run. Cross-machine mode strictly requires RemoteMcpConsent.
            var sessionManager = activeServer.SessionManager;
            var runGrant = new McpSessionGrant(requireRemoteConsent: isRemoteMode, requireHttpConsent: useLanHttp);
            var activation = runGrant.Activate(startRequest.SelectedSessionIds, sessionManager.GetVisibleSessions());
            if (!activation.Succeeded)
            {
                var activationMsg = activation.Error switch
                {
                    McpGrantActivationError.NoSessionsSelected => GetStr("ErrorMcpNoSessionsSelected"),
                    McpGrantActivationError.NoEligibleOnlineSessions => GetStr("ErrorMcpNoEligibleSessions"),
                    _ => GetStr("ErrorMcpStartFailed"),
                };
                return new McpSettingsWindow.McpDialogStartOutcome(false, activationMsg);
            }

            var requestLog = new McpRequestLog();
            Func<string>? persistentTokenProvider = persistentToken is not null
                ? () => persistentToken
                : null;

            var journal = Volatile.Read(ref _requestJournal);
            var hostOptions = new McpHostOptions
            {
                Port = validatedPort,
                ListenAddress = listenAddress,
                AllowedRemoteAddress = null,
                AllowedPeerIpv4 = isRemoteMode ? allowedPeerIpv4Text : null,
                AllowLanHttp = useLanHttp,
                ServerCertificate = acquiredCert,
                PersistentTokenProvider = persistentTokenProvider,
                RequestLog = requestLog,
                ServerVersion = AppVersionReader.GetDisplayVersion(Assembly.GetExecutingAssembly()),
                AllowedScopes = startRequest.AllowedScopes,
                AllowAudit = startRequest.AllowAudit,
                AllowAuditDetail = startRequest.AllowAuditDetail,
                Journal = journal,
                Refresh = (sessionId, generation, requestId, ct) =>
                {
                    if (!ReferenceEquals(_server, activeServer) || !activeServer.IsRunning)
                    {
                        return Task.FromResult(false);
                    }

                    var authorized = runGrant.TryGetAuthorizedSession(sessionId, sessionManager);
                    if (authorized is null || authorized.ConnectionGeneration != generation)
                    {
                        return Task.FromResult(false);
                    }

                    return activeServer.RefreshForMcpAsync(sessionId, generation, requestId, ct);
                },
                Check = (sessionId, generation, requestId, targets, methods, ct) =>
                {
                    if (!ReferenceEquals(_server, activeServer) || !activeServer.IsRunning)
                    {
                        return Task.FromResult<ProbeResult[]?>(null);
                    }

                    var authorized = runGrant.TryGetAuthorizedSession(sessionId, sessionManager);
                    if (authorized is null || authorized.ConnectionGeneration != generation)
                    {
                        return Task.FromResult<ProbeResult[]?>(null);
                    }

                    return activeServer.CheckForMcpAsync(sessionId, generation, requestId, targets, methods, ct);
                },
            };

            var host = new McpHost(
                sessionsProvider: () => runGrant.GetAuthorizedSessions(sessionManager),
                options: hostOptions);

            try
            {
                await host.StartAsync();
            }
            catch (Exception ex)
            {
                runGrant.RevokeAll();
                try
                {
                    await host.DisposeAsync();
                }
                catch
                {
                }

                return new McpSettingsWindow.McpDialogStartOutcome(
                    false,
                    IsMcpPortBindingException(ex) ? GetStr("ErrorMcpPortInUse") : GetStr("ErrorMcpStartFailed"));
            }

            // Guard against diagnostic server stopping or app shutting down while MCP startup was in flight.
            if (!ReferenceEquals(_server, activeServer)
                || !activeServer.IsRunning
                || _isShuttingDown
                || !host.IsRunning
                || string.IsNullOrWhiteSpace(host.Endpoint)
                || string.IsNullOrWhiteSpace(host.Token))
            {
                runGrant.RevokeAll();
                try
                {
                    await host.StopAsync();
                    await host.DisposeAsync();
                }
                catch
                {
                }

                var msg = (!ReferenceEquals(_server, activeServer) || !activeServer.IsRunning || _isShuttingDown)
                    ? GetStr("ErrorMcpServerNotRunning")
                    : GetStr("ErrorMcpStartFailed");
                return new McpSettingsWindow.McpDialogStartOutcome(false, msg);
            }

            // Materialize initial anonymous MCP deviceId mappings immediately for the settings dialog.
            _ = host.GetActiveDeviceIdMap();

            // Transfer certificate ownership to ActiveMcpRun so finally does not dispose it.
            var runCert = acquiredCert;
            acquiredCert = null;

            var activeRun = new ActiveMcpRun(
                grant: runGrant,
                host: host,
                requestLog: requestLog,
                serverCertificate: runCert,
                mode: startRequest.Mode,
                listenAddressText: listenAddress.ToString(),
                allowedRemoteAddressText: allowedPeerIpv4Text,
                certThumbprint: certThumbprint,
                usedPersistentToken: startRequest.UsePersistentToken,
                allowedScopes: startRequest.AllowedScopes,
                allowAudit: startRequest.AllowAudit,
                allowAuditDetail: startRequest.AllowAuditDetail);

            Volatile.Write(ref _activeMcpRun, activeRun);
            _mcpDraftState.Port = host.Port > 0 ? host.Port : validatedPort;
            _mcpDraftState.Mode = startRequest.Mode;
            _mcpDraftState.UsePersistentToken = startRequest.UsePersistentToken;
            if (isRemoteMode)
            {
                _mcpDraftState.SelectedLanListenIp = listenAddress.ToString();
                _mcpDraftState.AllowedRemoteIpText = allowedPeerIpv4Text ?? string.Empty;
                _mcpDraftState.SelectedCertThumbprint = certThumbprint;
            }

            SetCurrentAction(GetStr("StatusMcpStarted"));
            return new McpSettingsWindow.McpDialogStartOutcome(true, null);
        }
        finally
        {
            acquiredCert?.Dispose();
            _mcpLifecycleLock.Release();
            UpdateServiceUiState();
        }
    }

    private async Task<McpSelfTestResult?> RunMcpSelfTestAsync(CancellationToken dialogCancellationToken)
    {
        using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var runCts = CancellationTokenSource.CreateLinkedTokenSource(dialogCancellationToken, timeoutCts.Token);

        var previous = Interlocked.Exchange(ref _activeSelfTestCts, runCts);
        if (previous is not null)
        {
            try
            {
                previous.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }

        var lockAcquired = false;
        try
        {
            // Execute strictly under the MCP lifecycle lock using the active host's own endpoint and token
            // (never user-supplied URLs) so stop/dispose cannot race with the self-test.
            await _mcpLifecycleLock.WaitAsync(runCts.Token);
            lockAcquired = true;

            var run = Volatile.Read(ref _activeMcpRun);
            if (run is null
                || !run.Host.IsRunning
                || string.IsNullOrWhiteSpace(run.Host.Endpoint)
                || string.IsNullOrWhiteSpace(run.Host.Token))
            {
                return null;
            }

            return await McpSelfTest.RunAsync(run.Host.Endpoint!, run.Host.Token!, runCts.Token, run.Mode == McpListenMode.LanRemoteHttp);
        }
        finally
        {
            Interlocked.CompareExchange(ref _activeSelfTestCts, null, runCts);
            if (lockAcquired)
            {
                _mcpLifecycleLock.Release();
            }
        }
    }

    private void CancelActiveSelfTest()
    {
        var cts = Volatile.Read(ref _activeSelfTestCts);
        if (cts is not null)
        {
            try
            {
                cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    private async Task StopMcpAsync()
    {
        CancelActiveSelfTest();
        await _mcpLifecycleLock.WaitAsync();
        try
        {
            var run = Interlocked.Exchange(ref _activeMcpRun, null);
            if (run is null)
            {
                return;
            }

            // Revoke the session grant first so concurrent MCP requests immediately see an empty set.
            run.Grant.RevokeAll();
            try
            {
                await run.Host.StopAsync();
            }
            catch
            {
                // Stopping MCP must never break diagnostic server shutdown or leak raw exceptions.
            }
            finally
            {
                try
                {
                    await run.Host.DisposeAsync();
                }
                catch
                {
                }

                run.ServerCertificate?.Dispose();
                run.Grant.RevokeAll();
            }

            if (!_isShuttingDown && !_isTransitioningService)
            {
                SetCurrentAction(GetStr("StatusMcpStoppedAction"));
            }
        }
        finally
        {
            _mcpLifecycleLock.Release();
            UpdateServiceUiState();
        }
    }

    private static bool IsMcpPortBindingException(Exception ex)
    {
        for (var current = ex; current is not null; current = current.InnerException)
        {
            if (current is SocketException { SocketErrorCode: SocketError.AddressAlreadyInUse or SocketError.AccessDenied })
            {
                return true;
            }

            if (string.Equals(current.GetType().Name, "AddressInUseException", StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private void OnStorageSettingsClick(object sender, RoutedEventArgs e)
    {
        if ((_server is not null && _server.IsRunning)
            || _isTransitioningService
            || _isShuttingDown
            || _isMigratingStorage
            || _storageMigrationCompleted
            || _trustedDeviceStore is null
            || _storagePaths is null
            || _storageInstanceLock is null)
        {
            return;
        }

        SetLastError(string.Empty);
        _isMigratingStorage = true;
        UpdateServiceUiState();
        var shouldCloseApp = false;
        try
        {
            shouldCloseApp = ShowStorageSettingsDialog(_storagePaths, _trustedDeviceStore, _storageInstanceLock);
        }
        finally
        {
            _isMigratingStorage = false;
            if (!shouldCloseApp)
            {
                UpdateServiceUiState();
            }
        }

        if (shouldCloseApp)
        {
            Close();
        }
    }

    private bool ShowStorageSettingsDialog(
        ServerStoragePaths currentPaths,
        SqliteTrustedDeviceStore activeStore,
        ServerStorageInstanceLock activeLock)
    {
        var dialog = new Window
        {
            Owner = this,
            Icon = this.Icon,
            Title = GetStr("DialogStorageTitle"),
            Width = 620,
            SizeToContent = SizeToContent.Height,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            ResizeMode = ResizeMode.NoResize,
            Background = GetBrush("AppBackgroundBrush"),
            Foreground = GetBrush("TextPrimaryBrush"),
        };

        var root = new StackPanel { Margin = new Thickness(16) };
        root.Children.Add(new TextBlock
        {
            Text = GetStr("DialogStorageHint"),
            Foreground = GetBrush("TextSecondaryBrush"),
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 14),
        });

        var (prefsTextBox, prefsBrowseButton) = CreateStorageDirectorySection(
            root,
            GetStr("LabelStoragePrefsDir"),
            currentPaths.PreferencesDirectory,
            ServerStoragePaths.PreferencesFileName,
            dialog);

        var (dbTextBox, dbBrowseButton) = CreateStorageDirectorySection(
            root,
            GetStr("LabelStorageDbDir"),
            currentPaths.DatabaseDirectory,
            ServerStoragePaths.DatabaseFileName,
            dialog);

        var statusText = new TextBlock
        {
            Foreground = GetBrush("TextSecondaryBrush"),
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 2, 0, 10),
            Visibility = Visibility.Collapsed,
        };
        root.Children.Add(statusText);

        var errorText = new TextBlock
        {
            Foreground = GetBrush("StatusErrorBrush"),
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 2, 0, 12),
            Visibility = Visibility.Collapsed,
        };
        root.Children.Add(errorText);

        var buttons = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
        };

        var migratedAndClose = false;
        var isBusy = false;

        dialog.Closing += (_, args) =>
        {
            if (isBusy)
            {
                args.Cancel = true;
            }
        };

        var applyButton = new Button
        {
            Content = GetStr("ActionStorageApplyAndClose"),
            MinWidth = 110,
            Padding = new Thickness(12, 5, 12, 5),
            Margin = new Thickness(0, 0, 8, 0),
            IsDefault = true,
        };
        var cancelButton = new Button
        {
            Content = GetStr("DialogCancel"),
            MinWidth = 84,
            Padding = new Thickness(10, 5, 10, 5),
            IsCancel = true,
        };

        void SetDialogBusy(bool busy)
        {
            isBusy = busy;
            applyButton.IsEnabled = !busy;
            cancelButton.IsEnabled = !busy;
            prefsTextBox.IsEnabled = !busy;
            dbTextBox.IsEnabled = !busy;
            prefsBrowseButton.IsEnabled = !busy;
            dbBrowseButton.IsEnabled = !busy;
            statusText.Text = busy ? GetStr("StatusStorageMigrating") : string.Empty;
            statusText.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        }

        applyButton.Click += async (_, _) =>
        {
            if (isBusy || _storageMigrationCompleted)
            {
                return;
            }

            errorText.Visibility = Visibility.Collapsed;
            errorText.Text = string.Empty;

            var targetPrefsDir = prefsTextBox.Text?.Trim() ?? string.Empty;
            var targetDbDir = dbTextBox.Text?.Trim() ?? string.Empty;

            var prefsUnchanged = TryPathsEqual(targetPrefsDir, currentPaths.PreferencesDirectory);
            var dbUnchanged = TryPathsEqual(targetDbDir, currentPaths.DatabaseDirectory);
            if (prefsUnchanged && dbUnchanged)
            {
                MessageBox.Show(
                    dialog,
                    GetStr("StorageNoChangesMessage"),
                    GetStr("DialogStorageTitle"),
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
                dialog.DialogResult = false;
                return;
            }

            var targetPrefsPreview = BuildActualFilePathPreview(targetPrefsDir, ServerStoragePaths.PreferencesFileName);
            var targetDbPreview = BuildActualFilePathPreview(targetDbDir, ServerStoragePaths.DatabaseFileName);
            var confirmMessage = string.Format(
                CultureInfo.CurrentCulture,
                GetStr("ConfirmStorageMessage"),
                targetPrefsPreview,
                targetDbPreview);

            var confirm = MessageBox.Show(
                dialog,
                confirmMessage,
                GetStr("ConfirmStorageTitle"),
                MessageBoxButton.YesNo,
                MessageBoxImage.Question,
                MessageBoxResult.No);

            if (confirm != MessageBoxResult.Yes)
            {
                return;
            }

            var capturedPrefs = _preferences with { };
            SetDialogBusy(true);
            ServerStorageMigrationResult result;
            try
            {
                result = await Task.Run(() => ServerStorageManager.MigrateStorage(
                    currentPaths,
                    targetPrefsDir,
                    targetDbDir,
                    activeStore,
                    capturedPrefs,
                    activeLock));
            }
            catch
            {
                result = new ServerStorageMigrationResult(
                    Succeeded: false,
                    Changed: false,
                    Paths: null,
                    ErrorCode: ServerStorageErrorCode.MigrationFailed,
                    Message: string.Empty);
            }

            if (!result.Succeeded)
            {
                SetDialogBusy(false);
                var localizedError = MapStorageErrorMessage(result.ErrorCode, isStartup: false);
                errorText.Text = localizedError;
                errorText.Visibility = Visibility.Visible;
                SetLastError(localizedError);
                return;
            }

            if (!result.Changed)
            {
                SetDialogBusy(false);
                dialog.DialogResult = false;
                return;
            }

            // Lock out any further writes to the old store/preferences immediately after migration succeeds.
            _storageMigrationCompleted = true;
            _trustedDeviceStore?.Dispose();
            _trustedDeviceStore = null;

            isBusy = false;
            statusText.Visibility = Visibility.Collapsed;

            MessageBox.Show(
                dialog,
                GetStr("StorageMigrationSuccessMessage"),
                GetStr("DialogStorageTitle"),
                MessageBoxButton.OK,
                MessageBoxImage.Information);

            migratedAndClose = true;
            dialog.DialogResult = true;
        };

        buttons.Children.Add(applyButton);
        buttons.Children.Add(cancelButton);
        root.Children.Add(buttons);
        dialog.Content = root;

        _ = dialog.ShowDialog();
        return migratedAndClose;
    }

    private (TextBox InputBox, Button BrowseButton) CreateStorageDirectorySection(
        Panel container,
        string labelText,
        string trustedInitialDirectory,
        string fixedFileName,
        Window ownerDialog)
    {
        var card = new Border
        {
            Background = GetBrush("CardBackgroundBrush"),
            BorderBrush = GetBrush("BorderSubtleBrush"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(10),
            Margin = new Thickness(0, 0, 0, 10),
        };

        var panel = new StackPanel();
        panel.Children.Add(new TextBlock
        {
            Text = labelText,
            FontWeight = FontWeights.SemiBold,
            Margin = new Thickness(0, 0, 0, 6),
        });

        var inputRow = new DockPanel { Margin = new Thickness(0, 0, 0, 6) };
        var browseButton = new Button
        {
            Content = GetStr("ActionBrowseFolder"),
            Padding = new Thickness(10, 4, 10, 4),
            Margin = new Thickness(8, 0, 0, 0),
        };
        DockPanel.SetDock(browseButton, Dock.Right);

        var dirTextBox = new TextBox
        {
            Text = trustedInitialDirectory,
            Padding = new Thickness(6, 4, 6, 4),
            Background = GetBrush("SubtleSurfaceBrush"),
            Foreground = GetBrush("TextPrimaryBrush"),
            BorderBrush = GetBrush("BorderSubtleBrush"),
            VerticalContentAlignment = VerticalAlignment.Center,
        };

        inputRow.Children.Add(browseButton);
        inputRow.Children.Add(dirTextBox);
        panel.Children.Add(inputRow);

        panel.Children.Add(new TextBlock
        {
            Text = GetStr("LabelActualFilePath"),
            Foreground = GetBrush("TextSecondaryBrush"),
            FontSize = 11.5,
            Margin = new Thickness(0, 0, 0, 2),
        });

        var previewBox = new TextBox
        {
            Text = BuildActualFilePathPreview(trustedInitialDirectory, fixedFileName),
            IsReadOnly = true,
            BorderThickness = new Thickness(0),
            Background = Brushes.Transparent,
            Foreground = GetBrush("TextSecondaryBrush"),
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap,
            MaxHeight = 44,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Padding = new Thickness(0),
        };
        panel.Children.Add(previewBox);

        dirTextBox.TextChanged += (_, _) =>
        {
            previewBox.Text = BuildActualFilePathPreview(dirTextBox.Text, fixedFileName);
        };

        browseButton.Click += (_, _) =>
        {
            var folderDialog = new OpenFolderDialog
            {
                Title = labelText,
                Multiselect = false,
            };

            // Use only the already-validated local initial directory; never probe unvalidated user input.
            if (!string.IsNullOrWhiteSpace(trustedInitialDirectory) && Directory.Exists(trustedInitialDirectory))
            {
                folderDialog.InitialDirectory = trustedInitialDirectory;
            }

            if (folderDialog.ShowDialog(ownerDialog) == true && !string.IsNullOrWhiteSpace(folderDialog.FolderName))
            {
                dirTextBox.Text = folderDialog.FolderName;
            }
        };

        card.Child = panel;
        container.Children.Add(card);
        return (dirTextBox, browseButton);
    }

    private static string BuildActualFilePathPreview(string? directoryText, string fixedFileName)
    {
        var trimmed = directoryText?.Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            return fixedFileName;
        }

        try
        {
            return Path.Combine(trimmed, fixedFileName);
        }
        catch
        {
            return $"{trimmed}{Path.DirectorySeparatorChar}{fixedFileName}";
        }
    }

    private static bool TryPathsEqual(string left, string right)
    {
        try
        {
            var trimmed = left?.Trim();
            return !string.IsNullOrWhiteSpace(trimmed)
                && Path.IsPathFullyQualified(trimmed)
                && ServerStorageManager.PathsEqual(trimmed, right);
        }
        catch
        {
            return false;
        }
    }

    private string MapStorageErrorMessage(ServerStorageErrorCode errorCode, bool isStartup) =>
        errorCode switch
        {
            ServerStorageErrorCode.InstanceLockConflict => GetStr("ErrorStorageInstanceLocked"),
            ServerStorageErrorCode.MarkerCorrupted => GetStr("ErrorStorageMarkerCorrupted"),
            ServerStorageErrorCode.MarkerMissing => GetStr("ErrorStorageMarkerMissing"),
            ServerStorageErrorCode.CustomDatabaseMissing => GetStr("ErrorStorageCustomDbMissing"),
            ServerStorageErrorCode.CustomDatabaseCorrupted => GetStr("ErrorStorageCustomDbCorrupted"),
            ServerStorageErrorCode.CustomPreferencesMissing => GetStr("ErrorStorageCustomPrefsMissing"),
            ServerStorageErrorCode.CustomPreferencesCorrupted => GetStr("ErrorStorageCustomPrefsCorrupted"),
            ServerStorageErrorCode.NetworkPathNotAllowed => isStartup
                ? GetStr("ErrorStorageMarkerCorrupted")
                : GetStr("ErrorStorageNetworkPath"),
            ServerStorageErrorCode.ReparsePointNotAllowed => isStartup
                ? GetStr("ErrorStorageMarkerCorrupted")
                : GetStr("ErrorStorageReparsePoint"),
            ServerStorageErrorCode.InvalidPath => isStartup
                ? GetStr("ErrorStorageMarkerCorrupted")
                : GetStr("ErrorStorageInvalidPath"),
            ServerStorageErrorCode.DirectoryNotWritable => GetStr("ErrorStorageNotWritable"),
            ServerStorageErrorCode.TargetAlreadyExists => GetStr("ErrorStorageTargetExists"),
            _ => isStartup
                ? GetStr("ErrorDatabaseInitFailed")
                : GetStr("ErrorStorageMigrationFailed"),
        };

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
        Dispatcher.BeginInvoke(() =>
        {
            RefreshDeviceListAndDetails();
            _openMcpSettingsWindow?.NotifyServerSessionsChanged();
        });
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
            if (!hitItem.IsSelected)
            {
                hitItem.IsSelected = true;
            }

            if (!hitItem.IsKeyboardFocusWithin)
            {
                hitItem.Focus();
            }
        }
    }

    private void OnDeviceListContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        var isKeyboard = e.CursorLeft < 0 && e.CursorTop < 0;
        string? hitClientKeyId = null;

        if (!isKeyboard)
        {
            var hitItem = FindAncestor<ListBoxItem>(e.OriginalSource as DependencyObject);
            if (hitItem?.DataContext is DeviceListItem hitDevice)
            {
                hitClientKeyId = hitDevice.ClientKeyId;
                if (!hitItem.IsSelected)
                {
                    hitItem.IsSelected = true;
                }
            }
        }

        var selectedKeyId = (DeviceListBox.SelectedItem as DeviceListItem)?.ClientKeyId ?? _selectedClientKeyId;
        var plan = _contextMenuCoordinator.PrepareOpen(
            isKeyboard ? DeviceContextMenuOpenSource.Keyboard : DeviceContextMenuOpenSource.MouseRightClick,
            hitClientKeyId,
            selectedKeyId,
            LoadAllManagedDevices(),
            isServerRunning: _server is not null,
            isRefreshingOverview: _isRefreshingOverview);

        if (!plan.ShouldOpen)
        {
            e.Handled = true;
            return;
        }

        ApplyDeviceContextMenuState(plan);
    }

    private void OnDeviceListDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (FindAncestor<ListBoxItem>(e.OriginalSource as DependencyObject) is { DataContext: DeviceListItem item })
        {
            var target = LoadAllManagedDevices().FirstOrDefault(d =>
                string.Equals(d.ClientKeyId, item.ClientKeyId, StringComparison.OrdinalIgnoreCase));
            EditDeviceFriendlyName(target);
        }
    }

    private void OnDeviceListKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.F2 && DeviceListBox.SelectedItem is DeviceListItem)
        {
            e.Handled = true;
            EditDeviceFriendlyName(GetSelectedManagedDevice());
        }
    }

    private void OnDeviceContextMenuOpened(object sender, RoutedEventArgs e)
    {
        if (!_contextMenuCoordinator.TryMarkOpened())
        {
            if (sender is ContextMenu menu)
            {
                menu.IsOpen = false;
            }

            return;
        }

        var targetKeyId = _contextMenuCoordinator.ActiveTarget?.ClientKeyId;
        if (string.IsNullOrEmpty(targetKeyId))
        {
            if (sender is ContextMenu menu)
            {
                menu.IsOpen = false;
            }

            return;
        }

        var liveDevices = LoadAllManagedDevices();
        var canRename = _contextMenuCoordinator.ResolveMenuAction(DeviceMenuActionKind.Rename, liveDevices, _server is not null, _isRefreshingOverview).CanExecute;
        var canCopyName = _contextMenuCoordinator.ResolveMenuAction(DeviceMenuActionKind.CopyRealName, liveDevices, _server is not null, _isRefreshingOverview).CanExecute;
        var canCopyIp = _contextMenuCoordinator.ResolveMenuAction(DeviceMenuActionKind.CopyIp, liveDevices, _server is not null, _isRefreshingOverview).CanExecute;
        var canRefresh = _contextMenuCoordinator.ResolveMenuAction(DeviceMenuActionKind.RefreshOverview, liveDevices, _server is not null, _isRefreshingOverview).CanExecute;
        var canDisconnect = _contextMenuCoordinator.ResolveMenuAction(DeviceMenuActionKind.DisconnectSession, liveDevices, _server is not null, _isRefreshingOverview).CanExecute;
        var canDelete = _contextMenuCoordinator.ResolveMenuAction(DeviceMenuActionKind.DeleteRevoke, liveDevices, _server is not null, _isRefreshingOverview).CanExecute;

        if (!canRename && !canDelete && sender is ContextMenu staleMenu)
        {
            staleMenu.IsOpen = false;
            return;
        }

        MenuRenameItem.IsEnabled = canRename;
        MenuCopyRealNameItem.IsEnabled = canCopyName;
        MenuCopyIpItem.IsEnabled = canCopyIp;
        MenuRefreshItem.IsEnabled = canRefresh;
        MenuDisconnectItem.IsEnabled = canDisconnect;
        MenuDeleteRevokeItem.IsEnabled = canDelete;
    }

    private void OnDeviceContextMenuClosed(object sender, RoutedEventArgs e)
    {
        var closeResult = _contextMenuCoordinator.OnMenuClosed();
        // Schedule at Background priority so WPF's queued MenuItem.Click (Normal/Input) runs first
        // with the captured target intact before post-close cleanup and the single deferred rebind.
        _ = Dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
        {
            _contextMenuCoordinator.CompleteCloseCycle(closeResult.ClosedGeneration);
            if (closeResult.ShouldFlushDeferredRebind && !_contextMenuCoordinator.IsMenuOpen)
            {
                RefreshDeviceListAndDetails();
            }
        });
    }

    private void ApplyDeviceContextMenuState(DeviceContextMenuOpenPlan plan)
    {
        MenuRenameItem.IsEnabled = plan.CanRename;
        MenuCopyRealNameItem.IsEnabled = plan.CanCopyRealName;
        MenuCopyIpItem.IsEnabled = plan.CanCopyIp;
        MenuRefreshItem.IsEnabled = plan.CanRefreshOverview;
        MenuDisconnectItem.IsEnabled = plan.CanDisconnectSession;
        MenuDeleteRevokeItem.IsEnabled = plan.CanDeleteRevoke;
    }

    private ManagedDeviceSnapshot? ResolveActionDevice(object sender, DeviceMenuActionKind action, out string? validatedSessionId)
    {
        validatedSessionId = null;
        if (sender is MenuItem)
        {
            var resolution = _contextMenuCoordinator.ResolveMenuAction(
                action,
                LoadAllManagedDevices(),
                isServerRunning: _server is not null,
                isRefreshingOverview: _isRefreshingOverview);
            if (!resolution.CanExecute)
            {
                return null;
            }

            validatedSessionId = resolution.ValidatedSessionId;
            return resolution.Device;
        }

        var selected = GetSelectedManagedDevice();
        validatedSessionId = selected?.ActiveSessionId;
        return selected;
    }

    private void OnEditFriendlyNameClick(object sender, RoutedEventArgs e)
    {
        var device = ResolveActionDevice(sender, DeviceMenuActionKind.Rename, out _);
        EditDeviceFriendlyName(device);
    }

    private void EditDeviceFriendlyName(ManagedDeviceSnapshot? device)
    {
        if (_isMigratingStorage || _storageMigrationCompleted)
        {
            return;
        }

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
        var device = ResolveActionDevice(sender, DeviceMenuActionKind.CopyRealName, out _);
        if (device is not null && !string.IsNullOrWhiteSpace(device.ComputerName))
        {
            Clipboard.SetText(device.ComputerName);
            SetCurrentAction(GetStr("StatusActionCopied"));
        }
    }

    private void OnCopyIpClick(object sender, RoutedEventArgs e)
    {
        var device = ResolveActionDevice(sender, DeviceMenuActionKind.CopyIp, out _);
        if (device is not null && !string.IsNullOrWhiteSpace(device.LastIp))
        {
            Clipboard.SetText(device.LastIp);
            SetCurrentAction(GetStr("StatusActionCopied"));
        }
    }

    private async void OnRefreshOverviewClick(object sender, RoutedEventArgs e)
    {
        var server = _server;
        var device = ResolveActionDevice(sender, DeviceMenuActionKind.RefreshOverview, out var sessionId);
        if (server is null || device is null || !device.IsOnline || string.IsNullOrEmpty(sessionId) || _isRefreshingOverview)
        {
            return;
        }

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
        var device = ResolveActionDevice(sender, DeviceMenuActionKind.DisconnectSession, out var sessionId);
        if (server is null || device is null || !device.IsOnline || string.IsNullOrEmpty(sessionId))
        {
            return;
        }

        var session = server.SessionManager.GetSession(sessionId);
        if (session is null || session.State != SessionState.Connected)
        {
            return;
        }

        _selectionGuard.NotifyDisconnected(sessionId);
        await server.DisconnectSessionAsync(sessionId);
        SetCurrentAction(GetStr("StatusActionDisconnected"));
        RefreshDeviceListAndDetails();
    }

    private async void OnDeleteRevokeDeviceClick(object sender, RoutedEventArgs e)
    {
        if (_isMigratingStorage || _storageMigrationCompleted)
        {
            return;
        }

        var device = ResolveActionDevice(sender, DeviceMenuActionKind.DeleteRevoke, out _);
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
            if (string.Equals(_selectedClientKeyId, device.ClientKeyId, StringComparison.OrdinalIgnoreCase))
            {
                _selectedClientKeyId = null;
                _selectionGuard.Select(null);
            }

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

        // Defer destructive ItemsSource rebind while the device context menu is open so WPF does not
        // destroy the active ListBoxItem container and dismiss the popup; flushed once on menu close.
        if (!_contextMenuCoordinator.ShouldRebindListNow())
        {
            RenderSelectedDeviceDetails();
            return;
        }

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
        var diag = ov?.Diagnostics;
        DetailFriendlyName.Text = string.IsNullOrWhiteSpace(device.FriendlyName)
            ? GetStr("FieldNotSet")
            : device.FriendlyName;
        DetailComputerName.Text = ov is not null ? FormatField(ov.ComputerName) : device.ComputerName;
        DetailClientKeyId.Text = SpkiFingerprint.FormatForDisplay(device.ClientKeyId);
        DetailRemoteAddress.Text = device.LastIp;
        DetailReadOnlyScope.Text = FormatDeviceScopeSummary(ov);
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

        DetailDiagCpu.Text = FormatDiagCpuSummary(ov);
        DetailDiagMemory.Text = FormatDiagMemorySummary(ov);
        DetailDiagSystemDrive.Text = FormatDiagSystemDriveSummary(ov);
        DetailDiagSystemEvents.Text = FormatDiagEventSummary(ov, diag?.SystemEvents);
        DetailDiagApplicationEvents.Text = FormatDiagEventSummary(ov, diag?.ApplicationEvents);
    }

    private string FormatDeviceScopeSummary(SystemOverview? overview)
    {
        if (overview?.Diagnostics is null)
        {
            return GetStr("ScopeBasicOverview");
        }

        var baseText = GetStr("ScopeBasicAndExtendedDiagnostics");
        var scopes = overview.Details?.Scopes ?? DiagnosticScopes.None;
        if (scopes == DiagnosticScopes.None)
        {
            return baseText;
        }

        var tags = new List<string>(8);
        if ((scopes & DiagnosticScopes.Identity) != 0)
        {
            tags.Add(GetStr("ScopeTagIdentity"));
        }

        if ((scopes & DiagnosticScopes.Events) != 0)
        {
            tags.Add(GetStr("ScopeTagEvents"));
        }

        if ((scopes & DiagnosticScopes.Network) != 0)
        {
            tags.Add(GetStr("ScopeTagNetwork"));
        }

        if ((scopes & DiagnosticScopes.SystemInfo) != 0)
        {
            tags.Add(GetStr("ScopeTagSystemInfo"));
        }

        if (scopes.HasFlag(DiagnosticScopes.SecurityEvents)) tags.Add(GetStr("ScopeTagSecurityEvents"));
        if (scopes.HasFlag(DiagnosticScopes.ProcessArguments)) tags.Add(GetStr("ScopeTagProcessArguments"));
        if ((scopes & DiagnosticScopes.Refresh) != 0)
        {
            tags.Add(GetStr("ScopeTagRefresh"));
        }

        if ((scopes & DiagnosticScopes.Connectivity) != 0)
        {
            tags.Add(GetStr("ScopeTagConnectivity"));
        }

        return tags.Count > 0 ? $"{baseText} [{string.Join(" · ", tags)}]" : baseText;
    }

    private string FormatDiagCpuSummary(SystemOverview? overview)
    {
        if (overview is null)
        {
            return GetStr("FieldUnavailablePrefix");
        }

        var diag = overview.Diagnostics;
        if (diag is null)
        {
            return GetStr("FieldDiagnosticsNotIncluded");
        }

        var field = diag.CpuUsage;
        if (field is null)
        {
            return GetStr("FieldUnavailablePrefix");
        }

        if (!field.IsAvailable)
        {
            return FormatDiagnosticsUnavailable(field.Status);
        }

        if (field.Value is not { } cpu
            || double.IsNaN(cpu.UsagePercent)
            || double.IsInfinity(cpu.UsagePercent)
            || cpu.UsagePercent < 0)
        {
            return GetStr("FieldUnavailablePrefix");
        }

        return cpu.SampleDurationMs > 0
            ? string.Create(CultureInfo.CurrentCulture, $"{cpu.UsagePercent:F1}% ({cpu.SampleDurationMs} ms)")
            : string.Create(CultureInfo.CurrentCulture, $"{cpu.UsagePercent:F1}%");
    }

    private string FormatDiagMemorySummary(SystemOverview? overview)
    {
        if (overview is null)
        {
            return GetStr("FieldUnavailablePrefix");
        }

        var diag = overview.Diagnostics;
        if (diag is null)
        {
            return GetStr("FieldDiagnosticsNotIncluded");
        }

        var field = diag.PhysicalMemory;
        if (field is null)
        {
            return GetStr("FieldUnavailablePrefix");
        }

        if (!field.IsAvailable)
        {
            return FormatDiagnosticsUnavailable(field.Status);
        }

        return field.Value is { TotalBytes: > 0, AvailableBytes: >= 0 } mem && mem.AvailableBytes <= mem.TotalBytes
            ? FormatCapacityAvailableTotal(mem.AvailableBytes, mem.TotalBytes)
            : GetStr("FieldUnavailablePrefix");
    }

    private string FormatDiagSystemDriveSummary(SystemOverview? overview)
    {
        if (overview is null)
        {
            return GetStr("FieldUnavailablePrefix");
        }

        var diag = overview.Diagnostics;
        if (diag is null)
        {
            return GetStr("FieldDiagnosticsNotIncluded");
        }

        var field = diag.SystemDrive;
        if (field is null)
        {
            return GetStr("FieldUnavailablePrefix");
        }

        if (!field.IsAvailable)
        {
            return FormatDiagnosticsUnavailable(field.Status);
        }

        return field.Value is { TotalBytes: > 0, AvailableBytes: >= 0 } drive && drive.AvailableBytes <= drive.TotalBytes
            ? FormatCapacityAvailableTotal(drive.AvailableBytes, drive.TotalBytes)
            : GetStr("FieldUnavailablePrefix");
    }

    private string FormatDiagEventSummary(SystemOverview? overview, OverviewField<EventLogChannelSummary?>? field)
    {
        if (overview is null)
        {
            return GetStr("FieldUnavailablePrefix");
        }

        if (overview.Diagnostics is null)
        {
            return GetStr("FieldDiagnosticsNotIncluded");
        }

        if (field is null)
        {
            return GetStr("FieldUnavailablePrefix");
        }

        if (!field.IsAvailable)
        {
            return FormatDiagnosticsUnavailable(field.Status);
        }

        if (field.Value is not { LookbackHours: > 0, CriticalCount: >= 0, ErrorCount: >= 0, WarningCount: >= 0 } events)
        {
            return GetStr("FieldUnavailablePrefix");
        }

        var summary = string.Format(
            CultureInfo.CurrentCulture,
            GetStr("DiagEventsSummaryFormat"),
            events.LookbackHours,
            events.CriticalCount,
            events.ErrorCount,
            events.WarningCount);

        return events.Truncated
            ? summary + GetStr("DiagEventsTruncatedSuffix")
            : summary;
    }

    private string FormatCapacityAvailableTotal(long availableBytes, long totalBytes) =>
        string.Format(
            CultureInfo.CurrentCulture,
            GetStr("DiagCapacityAvailableTotalFormat"),
            FormatByteSize(availableBytes),
            FormatByteSize(totalBytes));

    private static string FormatByteSize(long bytes)
    {
        const double KB = 1024d;
        const double MB = KB * 1024d;
        const double GB = MB * 1024d;
        const double TB = GB * 1024d;

        if (bytes >= TB)
        {
            return string.Create(CultureInfo.CurrentCulture, $"{bytes / TB:F2} TB");
        }

        if (bytes >= GB)
        {
            return string.Create(CultureInfo.CurrentCulture, $"{bytes / GB:F1} GB");
        }

        if (bytes >= MB)
        {
            return string.Create(CultureInfo.CurrentCulture, $"{bytes / MB:F1} MB");
        }

        if (bytes >= KB)
        {
            return string.Create(CultureInfo.CurrentCulture, $"{bytes / KB:F0} KB");
        }

        return string.Create(CultureInfo.CurrentCulture, $"{bytes} B");
    }

    private string FormatDiagnosticsUnavailable(FieldAvailabilityStatus status)
    {
        var statusText = status switch
        {
            FieldAvailabilityStatus.RestrictedByPolicy => GetStr("ReasonRestrictedByPolicy"),
            FieldAvailabilityStatus.InsufficientPermissions => GetStr("ReasonInsufficientPermissions"),
            FieldAvailabilityStatus.TimedOut => GetStr("ReasonTimedOut"),
            FieldAvailabilityStatus.Unavailable => GetStr("ReasonUnavailable"),
            _ => GetStr("ReasonUnknownError"),
        };

        // Never surface raw reason codes or exception details for extended diagnostics fields.
        return $"{GetStr("FieldUnavailablePrefix")} ({statusText})";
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
        var canModifyStorage = !running
            && !_isTransitioningService
            && !_isShuttingDown
            && !_isMigratingStorage
            && !_storageMigrationCompleted
            && _trustedDeviceStore is not null
            && _storagePaths is not null;

        StartStopButton.Content = running ? GetStr("ActionStopService") : GetStr("ActionStartService");
        StartStopButton.IsEnabled = !_isTransitioningService
            && !_isShuttingDown
            && !_isMigratingStorage
            && !_storageMigrationCompleted
            && _trustedDeviceStore is not null;
        ServiceStatusText.Text = running ? GetStr("ServiceStatusRunning") : GetStr("ServiceStatusStopped");
        ServiceStatusBadge.Background = GetBrush(running ? "StatusOnlineBrush" : "StatusNeutralBrush");

        BindAddressComboBox.IsEnabled = canModifyStorage;
        PortTextBox.IsEnabled = canModifyStorage;
        StorageSettingsButton.IsEnabled = canModifyStorage;

        var canOpenMcp = running
            && !_isTransitioningService
            && !_isShuttingDown
            && !_isMigratingStorage
            && !_storageMigrationCompleted;
        McpSettingsButton.IsEnabled = canOpenMcp;
        RequestAuditButton.IsEnabled = !_isShuttingDown
            && !_isMigratingStorage
            && !_storageMigrationCompleted
            && _trustedDeviceStore is not null;

        var mcpRunning = IsMcpRunning();
        McpStatusText.Text = mcpRunning ? GetStr("McpStatusRunning") : GetStr("McpStatusStopped");
        McpStatusBadge.Background = GetBrush(mcpRunning ? "StatusOnlineBrush" : "StatusNeutralBrush");
        _openAuditWindow?.NotifyServerStateChanged();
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
        if (_isShuttingDown || _isMigratingStorage)
        {
            return;
        }

        _isShuttingDown = true;
        UpdateServiceUiState();
        IsEnabled = false;
        _uiTimer.Stop();
        _uiTimer.Tick -= OnUiTimerTick;

        try
        {
            var auditWindow = _openAuditWindow;
            _openAuditWindow = null;
            if (auditWindow is not null)
            {
                try
                {
                    auditWindow.Close();
                }
                catch
                {
                }
            }

            await StopMcpAsync();
            if (_server is not null)
            {
                await StopServerAsync();
            }

            await DisposeRequestJournalAsync();
        }
        finally
        {
            _trustedDeviceStore?.Dispose();
            _trustedDeviceStore = null;
            _serverIdentityCert?.Dispose();
            _serverIdentityCert = null;
            _storageInstanceLock?.Dispose();
            _storageInstanceLock = null;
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

            current = current is Visual or System.Windows.Media.Media3D.Visual3D
                ? VisualTreeHelper.GetParent(current)
                : LogicalTreeHelper.GetParent(current);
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

    private sealed class ActiveMcpRun
    {
        public ActiveMcpRun(
            McpSessionGrant grant,
            McpHost host,
            McpRequestLog requestLog,
            X509Certificate2? serverCertificate,
            McpListenMode mode,
            string listenAddressText,
            string? allowedRemoteAddressText,
            string? certThumbprint,
            bool usedPersistentToken,
            DiagnosticScopes allowedScopes,
            bool allowAudit,
            bool allowAuditDetail)
        {
            Grant = grant;
            Host = host;
            RequestLog = requestLog;
            ServerCertificate = serverCertificate;
            Mode = mode;
            ListenAddressText = listenAddressText;
            AllowedRemoteAddressText = allowedRemoteAddressText;
            CertThumbprint = certThumbprint;
            UsedPersistentToken = usedPersistentToken;
            AllowedScopes = allowedScopes;
            AllowAudit = allowAudit;
            AllowAuditDetail = allowAuditDetail;
        }

        public McpSessionGrant Grant { get; }
        public McpHost Host { get; }
        public McpRequestLog RequestLog { get; }
        public X509Certificate2? ServerCertificate { get; }
        public McpListenMode Mode { get; }
        public string ListenAddressText { get; }
        public string? AllowedRemoteAddressText { get; }
        public string? CertThumbprint { get; }
        public bool UsedPersistentToken { get; }
        public DiagnosticScopes AllowedScopes { get; }
        public bool AllowAudit { get; }
        public bool AllowAuditDetail { get; }

        public override string ToString() => nameof(ActiveMcpRun);
    }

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
