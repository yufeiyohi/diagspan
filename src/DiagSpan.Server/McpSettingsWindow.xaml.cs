using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Mcp;
using DiagSpan.Server.Services;

namespace DiagSpan.Server;

public sealed partial class McpSettingsWindow : Window
{
    private const string MaskedTokenPlaceholder = "••••••••••••••••••••••••••••••••";

    private readonly Func<IReadOnlyList<DeviceSessionSnapshot>> _getVisibleSessions;
    private readonly Func<int?> _getDeviceListenerPort;
    private readonly Func<McpRunUiSnapshot> _getRunSnapshot;
    private readonly Func<IReadOnlyList<McpRequestEntry>> _getRequestLogSnapshot;
    private readonly Func<bool> _hasSavedPersistentToken;
    private readonly Func<McpDialogStartRequest, Task<McpDialogStartOutcome>> _startMcpAsync;
    private readonly Func<Task> _stopMcpAsync;
    private readonly Func<CancellationToken, Task<McpSelfTestResult?>> _runSelfTestAsync;
    private readonly Func<bool> _resetPersistentToken;
    private readonly Func<bool> _forgetPersistentToken;

    private readonly ObservableCollection<McpSessionChoiceItem> _sessionItems = new();
    private readonly ObservableCollection<McpRequestLogItem> _requestLogItems = new();
    private readonly DispatcherTimer _logRefreshTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly CancellationTokenSource _dialogCts = new();

    private bool _isInitializing = true;
    private bool _isBusy;
    private bool _isSelfTesting;
    private bool _isClosed;
    private bool _isTokenRevealed;
    private int _lastLogCount = -1;
    private DateTimeOffset? _lastLogFirstTimestamp;
    private DateTimeOffset? _lastLogLastTimestamp;
    private int _lastLogLastStatus;
    private string? _lastLogLastOp;
    private string? _lastLogLastReason;
    private bool _lastLogLastIsSelfTest;
    private McpDialogDraftState _draftState;

    internal McpSettingsWindow(
        Window owner,
        McpDialogDraftState initialDraft,
        Func<IReadOnlyList<DeviceSessionSnapshot>> getVisibleSessions,
        Func<int?> getDeviceListenerPort,
        Func<McpRunUiSnapshot> getRunSnapshot,
        Func<IReadOnlyList<McpRequestEntry>> getRequestLogSnapshot,
        Func<bool> hasSavedPersistentToken,
        Func<McpDialogStartRequest, Task<McpDialogStartOutcome>> startMcpAsync,
        Func<Task> stopMcpAsync,
        Func<CancellationToken, Task<McpSelfTestResult?>> runSelfTestAsync,
        Func<bool> resetPersistentToken,
        Func<bool> forgetPersistentToken)
    {
        InitializeComponent();

        if (owner is not null)
        {
            Owner = owner;
            Icon = owner.Icon;
        }

        _draftState = initialDraft ?? new McpDialogDraftState();
        _getVisibleSessions = getVisibleSessions ?? throw new ArgumentNullException(nameof(getVisibleSessions));
        _getDeviceListenerPort = getDeviceListenerPort ?? throw new ArgumentNullException(nameof(getDeviceListenerPort));
        _getRunSnapshot = getRunSnapshot ?? throw new ArgumentNullException(nameof(getRunSnapshot));
        _getRequestLogSnapshot = getRequestLogSnapshot ?? throw new ArgumentNullException(nameof(getRequestLogSnapshot));
        _hasSavedPersistentToken = hasSavedPersistentToken ?? throw new ArgumentNullException(nameof(hasSavedPersistentToken));
        _startMcpAsync = startMcpAsync ?? throw new ArgumentNullException(nameof(startMcpAsync));
        _stopMcpAsync = stopMcpAsync ?? throw new ArgumentNullException(nameof(stopMcpAsync));
        _runSelfTestAsync = runSelfTestAsync ?? throw new ArgumentNullException(nameof(runSelfTestAsync));
        _resetPersistentToken = resetPersistentToken ?? throw new ArgumentNullException(nameof(resetPersistentToken));
        _forgetPersistentToken = forgetPersistentToken ?? throw new ArgumentNullException(nameof(forgetPersistentToken));

        SessionsItemsControl.ItemsSource = _sessionItems;
        RequestLogItemsControl.ItemsSource = _requestLogItems;

        var run = _getRunSnapshot();
        var effectiveMode = run.IsRunning ? run.Mode : _draftState.Mode;
        ApplyListenModeRadio(effectiveMode);

        var displayPort = run.IsRunning && run.Port is int activePort
            ? activePort
            : _draftState.Port;
        McpPortTextBox.Text = displayPort.ToString(CultureInfo.InvariantCulture);

        AllowedClientIpTextBox.Text = run.IsRunning && !string.IsNullOrWhiteSpace(run.AllowedRemoteAddressText)
            ? run.AllowedRemoteAddressText
            : _draftState.AllowedRemoteIpText;

        PersistentTokenCheckBox.IsChecked = run.IsRunning
            ? run.UsedPersistentToken
            : _draftState.UsePersistentToken;

        if (run.IsRunning)
        {
            ApplyPermissionSelections(run.AllowedScopes, run.AllowAudit, run.AllowAuditDetail);
        }
        else
        {
            ClearPermissionSelections();
        }

        // Never access CurrentUser\My certificate store or private keys in default loopback mode.
        if (IsLan(effectiveMode))
        {
            PopulateLanListenIps(run.IsRunning ? run.ListenAddressText : _draftState.SelectedLanListenIp);
            if (GetSelectedListenMode() == McpListenMode.LanRemoteHttps)
                PopulateMatchingCertificates(run.IsRunning ? run.CertThumbprint : _draftState.SelectedCertThumbprint);
        }

        Loaded += OnDialogLoaded;
        Closing += OnDialogClosing;
        Closed += OnDialogClosed;

        _isInitializing = false;
        RefreshFromServerState(preserveUncheckedDefault: true);
        RefreshRequestLog(run.RequestLogSnapshot, force: true);
    }

    internal McpDialogDraftState CaptureDraftState()
    {
        var port = int.TryParse(McpPortTextBox.Text?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var parsed)
            && parsed is >= 1 and <= 65535
            ? parsed
            : _draftState.Port;

        return new McpDialogDraftState
        {
            Port = port,
            Mode = GetSelectedListenMode(),
            SelectedLanListenIp = LanListenIpComboBox.SelectedItem as string ?? _draftState.SelectedLanListenIp,
            AllowedRemoteIpText = AllowedClientIpTextBox.Text?.Trim() ?? string.Empty,
            SelectedCertThumbprint = HttpsCertComboBox.SelectedValue as string ?? _draftState.SelectedCertThumbprint,
            UsePersistentToken = PersistentTokenCheckBox.IsChecked == true,
        };
    }

    /// <summary>
    /// Refreshes the selectable/active session list and anonymous MCP deviceId mapping when server sessions change.
    /// </summary>
    internal void NotifyServerSessionsChanged()
    {
        if (_isClosed || !IsLoaded)
        {
            return;
        }

        RefreshFromServerState(preserveUncheckedDefault: false);
    }

    private void OnDialogLoaded(object sender, RoutedEventArgs e)
    {
        _logRefreshTimer.Tick += OnLogRefreshTimerTick;
        _logRefreshTimer.Start();
    }

    private void OnLogRefreshTimerTick(object? sender, EventArgs e)
    {
        if (_isClosed || _isInitializing)
        {
            return;
        }

        // Poll only the lightweight in-memory request log ring buffer without querying device snapshots.
        IReadOnlyList<McpRequestEntry> entries;
        try
        {
            entries = _getRequestLogSnapshot();
        }
        catch
        {
            return;
        }

        RefreshRequestLog(entries, force: false);
    }

    private static bool IsLan(McpListenMode mode)
        => mode is McpListenMode.LanRemoteHttps or McpListenMode.LanRemoteHttp;

    private McpListenMode GetSelectedListenMode()
    {
        if (ModeLanHttpRadio.IsChecked == true) return McpListenMode.LanRemoteHttp;
        if (ModeLanRemoteRadio.IsChecked == true)
        {
            return McpListenMode.LanRemoteHttps;
        }

        if (ModeLoopbackIPv6Radio.IsChecked == true)
        {
            return McpListenMode.LoopbackIPv6;
        }

        return McpListenMode.LoopbackIPv4;
    }

    private void ApplyListenModeRadio(McpListenMode mode)
    {
        ModeLoopbackIPv4Radio.IsChecked = mode == McpListenMode.LoopbackIPv4;
        ModeLoopbackIPv6Radio.IsChecked = mode == McpListenMode.LoopbackIPv6;
        ModeLanHttpRadio.IsChecked = mode == McpListenMode.LanRemoteHttp;
        ModeLanRemoteRadio.IsChecked = mode == McpListenMode.LanRemoteHttps;
    }

    private void PopulateLanListenIps(string? preferredIp)
    {
        var assigned = McpNetworkAndCertServices.GetAssignedRfc1918IPv4Addresses()
            .Select(ip => ip.ToString())
            .ToList();

        if (!string.IsNullOrWhiteSpace(preferredIp)
            && _getRunSnapshot().IsRunning
            && !assigned.Contains(preferredIp, StringComparer.Ordinal))
        {
            assigned.Insert(0, preferredIp);
        }

        LanListenIpComboBox.ItemsSource = assigned;
        if (assigned.Count > 0)
        {
            var match = !string.IsNullOrWhiteSpace(preferredIp)
                ? assigned.FirstOrDefault(ip => string.Equals(ip, preferredIp, StringComparison.Ordinal))
                : null;
            LanListenIpComboBox.SelectedItem = match ?? assigned[0];
        }
        else
        {
            LanListenIpComboBox.SelectedItem = null;
        }

        NoLanIpHintTextBlock.Visibility = assigned.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void PopulateMatchingCertificates(string? preferredThumbprint)
    {
        IPAddress? listenIp = null;
        if (LanListenIpComboBox.SelectedItem is string ipText)
        {
            McpNetworkAndCertServices.TryParseStrictRfc1918IPv4(ipText, out listenIp);
        }

        var certs = McpNetworkAndCertServices.FindMatchingHttpsCertificates(listenIp);
        HttpsCertComboBox.ItemsSource = certs;

        if (certs.Count > 0)
        {
            var match = !string.IsNullOrWhiteSpace(preferredThumbprint)
                ? certs.FirstOrDefault(c => string.Equals(c.Thumbprint, preferredThumbprint, StringComparison.OrdinalIgnoreCase))
                : null;
            HttpsCertComboBox.SelectedValue = (match ?? certs[0]).Thumbprint;
        }
        else
        {
            HttpsCertComboBox.SelectedIndex = -1;
        }

        NoMatchingCertHintTextBlock.Visibility = listenIp is not null && certs.Count == 0
            ? Visibility.Visible
            : Visibility.Collapsed;
    }

    private void RefreshFromServerState(bool preserveUncheckedDefault)
    {
        var run = _getRunSnapshot();
        var isRunning = run.IsRunning;
        var effectiveMode = isRunning ? run.Mode : GetSelectedListenMode();
        var requireRemoteConsent = IsLan(effectiveMode);

        var previouslyChecked = new HashSet<string>(StringComparer.Ordinal);
        if (!preserveUncheckedDefault && !isRunning)
        {
            foreach (var item in _sessionItems)
            {
                if (item.IsSelected)
                {
                    previouslyChecked.Add(item.SessionId);
                }
            }
        }

        IReadOnlyList<DeviceSessionSnapshot> allVisibleSessions;
        try
        {
            allVisibleSessions = _getVisibleSessions();
        }
        catch
        {
            allVisibleSessions = Array.Empty<DeviceSessionSnapshot>();
        }

        var localTag = $"({GetStr("LabelMcpLocalNameTag")})";
        _sessionItems.Clear();

        if (isRunning)
        {
            var visibleById = new Dictionary<string, DeviceSessionSnapshot>(StringComparer.Ordinal);
            foreach (var session in allVisibleSessions)
            {
                if (session is not null && !string.IsNullOrWhiteSpace(session.SessionId))
                {
                    visibleById[session.SessionId] = session;
                }
            }

            foreach (var sessionId in run.GrantedSessionIds.OrderBy(id => id, StringComparer.Ordinal))
            {
                var hasOpaqueId = run.DeviceIdBySessionId.TryGetValue(sessionId, out var opaqueId)
                    && !string.IsNullOrWhiteSpace(opaqueId);

                if (visibleById.TryGetValue(sessionId, out var live))
                {
                    _sessionItems.Add(new McpSessionChoiceItem(
                        sessionId: live.SessionId,
                        displayName: live.DisplayName,
                        localOnlyTag: localTag,
                        identifierSubtitle: BuildSessionSubtitle(live),
                        authorizedScopesSummary: BuildSessionAuthorizedScopesSummary(live),
                        opaqueDeviceId: hasOpaqueId ? opaqueId : null,
                        statusNote: hasOpaqueId ? string.Empty : GetStr("McpSessionOfflineNow"),
                        isSelected: true,
                        isSelectionEditable: false));
                }
                else
                {
                    _sessionItems.Add(new McpSessionChoiceItem(
                        sessionId: sessionId,
                        displayName: McpSessionGrant.FormatShortSessionId(sessionId),
                        localOnlyTag: string.Empty,
                        identifierSubtitle: sessionId,
                        authorizedScopesSummary: GetStr("McpSessionScopesUnavailable"),
                        opaqueDeviceId: null,
                        statusNote: GetStr("McpSessionOfflineNow"),
                        isSelected: true,
                        isSelectionEditable: false));
                }
            }
        }
        else
        {
            // Filter strictly by Diagnostics opt-in and (in LAN remote mode) explicit RemoteMcpConsent.
            var selectableSessions = McpSessionGrant.GetSelectableOnlineSessions(
                allVisibleSessions,
                DateTimeOffset.UtcNow,
                requireRemoteConsent, requireHttpConsent: effectiveMode == McpListenMode.LanRemoteHttp);

            foreach (var live in selectableSessions)
            {
                _sessionItems.Add(new McpSessionChoiceItem(
                    sessionId: live.SessionId,
                    displayName: live.DisplayName,
                    localOnlyTag: localTag,
                    identifierSubtitle: BuildSessionSubtitle(live),
                    authorizedScopesSummary: BuildSessionAuthorizedScopesSummary(live),
                    opaqueDeviceId: null,
                    statusNote: string.Empty,
                    isSelected: previouslyChecked.Contains(live.SessionId),
                    isSelectionEditable: !_isBusy));
            }
        }

        SessionsEmptyTextBlock.Text = requireRemoteConsent
            ? GetStr("McpSessionsEmptyHintRemote")
            : GetStr("McpSessionsEmptyHint");
        SessionsEmptyTextBlock.Visibility = _sessionItems.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        UpdateUiState(run);
    }

    private void UpdateUiState(McpRunUiSnapshot? snapshot = null)
    {
        var run = snapshot ?? _getRunSnapshot();
        var isRunning = run.IsRunning;
        var mode = isRunning ? run.Mode : GetSelectedListenMode();
        var isRemoteMode = IsLan(mode);
        var http = mode == McpListenMode.LanRemoteHttp;
        var canEditConfig = !isRunning && !_isBusy;
        ModeLanHttpRadio.IsEnabled = canEditConfig;
        LanCertificatePanel.Visibility = LanHttpsWarning.Visibility = http ? Visibility.Collapsed : Visibility.Visible;
        LanHttpWarning.Visibility = http ? Visibility.Visible : Visibility.Collapsed;
        if (http) PersistentTokenCheckBox.IsChecked = false;

        McpDialogStatusText.Text = isRunning ? GetStr("McpStatusRunning") : GetStr("McpStatusStopped");
        McpDialogStatusBadge.Background = GetBrush(isRunning ? "StatusOnlineBrush" : "StatusNeutralBrush");

        ModeLoopbackIPv4Radio.IsEnabled = canEditConfig;
        ModeLoopbackIPv6Radio.IsEnabled = canEditConfig;
        ModeLanRemoteRadio.IsEnabled = canEditConfig;

        LoopbackLocalhostHintTextBlock.Visibility = isRemoteMode ? Visibility.Collapsed : Visibility.Visible;
        LanRemoteSettingsPanel.Visibility = isRemoteMode ? Visibility.Visible : Visibility.Collapsed;

        LanListenIpComboBox.IsEnabled = canEditConfig;
        RefreshLanIpButton.IsEnabled = canEditConfig;
        AllowedClientIpTextBox.IsEnabled = canEditConfig;
        HttpsCertComboBox.IsEnabled = canEditConfig;
        RefreshCertButton.IsEnabled = canEditConfig;
        if (isRunning)
        {
            NoLanIpHintTextBlock.Visibility = Visibility.Collapsed;
            NoMatchingCertHintTextBlock.Visibility = Visibility.Collapsed;
        }

        McpPortTextBox.IsEnabled = canEditConfig;

        SessionsHintTextBlock.Text = isRunning
            ? GetStr("McpSessionsHintLocked")
            : (isRemoteMode ? GetStr("McpSessionsHintStoppedRemote") : GetStr("McpSessionsHintStopped"));

        foreach (var item in _sessionItems)
        {
            item.IsSelectionEditable = canEditConfig;
        }

        if (isRunning)
        {
            ApplyPermissionSelections(run.AllowedScopes, run.AllowAudit, run.AllowAuditDetail);
        }

        ScopeIdentityCheckBox.IsEnabled = canEditConfig;
        ScopeEventsCheckBox.IsEnabled = canEditConfig;
        ScopeNetworkCheckBox.IsEnabled = canEditConfig;
        ScopeSystemInfoCheckBox.IsEnabled = canEditConfig;
        ScopeSecurityEventsCheckBox.IsEnabled = canEditConfig && ScopeEventsCheckBox.IsChecked == true;
        ScopeProcessArgumentsCheckBox.IsEnabled = canEditConfig && ScopeSystemInfoCheckBox.IsChecked == true;
        if (ScopeEventsCheckBox.IsChecked != true) ScopeSecurityEventsCheckBox.IsChecked = false;
        if (ScopeSystemInfoCheckBox.IsChecked != true) ScopeProcessArgumentsCheckBox.IsChecked = false;
        ScopeRefreshCheckBox.IsEnabled = canEditConfig;
        ScopeConnectivityCheckBox.IsEnabled = canEditConfig;
        AllowAuditCheckBox.IsEnabled = canEditConfig;
        AllowAuditDetailCheckBox.IsEnabled = canEditConfig;

        var devicePort = _getDeviceListenerPort();
        var devicePortText = devicePort.HasValue
            ? devicePort.Value.ToString(CultureInfo.InvariantCulture)
            : "-";
        PortSeparationHintTextBlock.Text = string.Format(
            CultureInfo.CurrentCulture,
            GetStr("McpPortSeparationHint"),
            devicePortText);

        UpdateEndpointAndConfigButtons(run, mode);
        UpdateTokenControls(run);

        RunSelfTestButton.IsEnabled = isRunning && !_isBusy && !_isSelfTesting;
        if (!isRunning && !_isSelfTesting)
        {
            SelfTestResultTextBlock.Text = GetStr("McpSelfTestNotRun");
            SelfTestResultTextBlock.Foreground = GetBrush("TextSecondaryBrush");
        }

        var hasCheckedSession = _sessionItems.Any(item => item.IsSelected);
        StartMcpButton.IsEnabled = !isRunning && !_isBusy && hasCheckedSession;
        StopMcpButton.IsEnabled = isRunning && !_isBusy;
        CloseDialogButton.IsEnabled = !_isBusy;
    }

    private void UpdateEndpointAndConfigButtons(McpRunUiSnapshot run, McpListenMode mode)
    {
        string endpointText;
        if (run.IsRunning && !string.IsNullOrWhiteSpace(run.EndpointUrl))
        {
            endpointText = run.EndpointUrl;
        }
        else if (McpSessionGrant.TryValidatePort(McpPortTextBox.Text, _getDeviceListenerPort(), out var parsedPort, out _))
        {
            IPAddress? listenIp = mode switch
            {
                McpListenMode.LoopbackIPv4 => IPAddress.Loopback,
                McpListenMode.LoopbackIPv6 => IPAddress.IPv6Loopback,
                McpListenMode.LanRemoteHttps or McpListenMode.LanRemoteHttp when LanListenIpComboBox.SelectedItem is string ipText
                    && McpNetworkAndCertServices.TryParseStrictRfc1918IPv4(ipText, out var parsedLanIp) => parsedLanIp,
                _ => null,
            };
            endpointText = McpNetworkAndCertServices.BuildEndpointPreview(mode, listenIp, parsedPort);
        }
        else
        {
            endpointText = string.Empty;
        }

        EndpointUrlTextBox.Text = endpointText;
        var hasValidEndpoint = !string.IsNullOrWhiteSpace(endpointText) && !_isBusy;
        CopyEndpointButton.IsEnabled = hasValidEndpoint;
        CopyWorkBuddyConfigButton.IsEnabled = hasValidEndpoint;
        CopyGenericConfigButton.IsEnabled = hasValidEndpoint;
    }

    private void UpdateTokenControls(McpRunUiSnapshot run)
    {
        var isRunning = run.IsRunning;
        var savedTokenExists = SafeHasSavedPersistentToken();
        var usePersistent = PersistentTokenCheckBox.IsChecked == true;

        PersistentTokenCheckBox.IsEnabled = !isRunning && !_isBusy && GetSelectedListenMode() != McpListenMode.LanRemoteHttp;
        ResetPersistentTokenButton.IsEnabled = !isRunning && !_isBusy && savedTokenExists;
        ForgetPersistentTokenButton.IsEnabled = !isRunning && !_isBusy && savedTokenExists;

        var hasActiveToken = isRunning && !string.IsNullOrWhiteSpace(run.AccessToken);
        if (!hasActiveToken)
        {
            _isTokenRevealed = false;
            TokenDisplayTextBox.Text = savedTokenExists
                ? (usePersistent ? GetStr("McpTokenPersistentReady") : GetStr("McpTokenTempOverrideNote"))
                : GetStr("McpTokenNotGenerated");
            ToggleTokenVisibilityButton.Content = GetStr("ActionShowTokenTemporarily");
            ToggleTokenVisibilityButton.IsEnabled = false;
            CopyTokenButton.IsEnabled = false;
            return;
        }

        TokenDisplayTextBox.Text = _isTokenRevealed
            ? run.AccessToken!
            : MaskedTokenPlaceholder;
        ToggleTokenVisibilityButton.Content = _isTokenRevealed
            ? GetStr("ActionHideToken")
            : GetStr("ActionShowTokenTemporarily");
        ToggleTokenVisibilityButton.IsEnabled = !_isBusy;
        CopyTokenButton.IsEnabled = !_isBusy;
    }

    private void RefreshRequestLog(IReadOnlyList<McpRequestEntry> entries, bool force)
    {
        var count = entries.Count;
        DateTimeOffset? firstTime = count > 0 ? entries[0].Time : null;
        var lastEntry = count > 0 ? entries[count - 1] : null;
        DateTimeOffset? lastTime = lastEntry?.Time;
        var lastStatus = lastEntry?.StatusCode ?? 0;
        var lastOp = lastEntry?.Operation;
        var lastReason = lastEntry?.Reason;
        var lastIsSelfTest = lastEntry?.IsSelfTest ?? false;

        if (!force
            && count == _lastLogCount
            && firstTime == _lastLogFirstTimestamp
            && lastTime == _lastLogLastTimestamp
            && lastStatus == _lastLogLastStatus
            && string.Equals(lastOp, _lastLogLastOp, StringComparison.Ordinal)
            && string.Equals(lastReason, _lastLogLastReason, StringComparison.Ordinal)
            && lastIsSelfTest == _lastLogLastIsSelfTest)
        {
            return;
        }

        _lastLogCount = count;
        _lastLogFirstTimestamp = firstTime;
        _lastLogLastTimestamp = lastTime;
        _lastLogLastStatus = lastStatus;
        _lastLogLastOp = lastOp;
        _lastLogLastReason = lastReason;
        _lastLogLastIsSelfTest = lastIsSelfTest;

        var selfTestSourceTag = GetStr("McpLogSourceSelfTest");
        var clientSourceTag = GetStr("McpLogSourceClient");
        var accentBrush = GetBrush("AccentBrush");
        var secondaryBrush = GetBrush("TextSecondaryBrush");

        _requestLogItems.Clear();
        for (var i = entries.Count - 1; i >= 0; i--)
        {
            var entry = entries[i];
            var isExpectedSelfTestMissingToken = entry.IsSelfTest
                && entry.StatusCode == 401
                && string.Equals(entry.Reason, McpRequestReasons.MissingToken, StringComparison.Ordinal);
            var isToolError = string.Equals(entry.Reason, McpRequestReasons.ToolError, StringComparison.Ordinal);

            Brush statusBrush;
            if (isToolError)
            {
                statusBrush = GetBrush("StatusErrorBrush");
            }
            else if (entry.StatusCode is >= 200 and < 300)
            {
                statusBrush = GetBrush("StatusOnlineBrush");
            }
            else if (isExpectedSelfTestMissingToken)
            {
                statusBrush = GetBrush("StatusNeutralBrush");
            }
            else if (entry.StatusCode is 405 or 406)
            {
                statusBrush = GetBrush("StatusOfflineBrush");
            }
            else
            {
                statusBrush = GetBrush("StatusErrorBrush");
            }

            _requestLogItems.Add(new McpRequestLogItem(
                timeText: entry.Time.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture),
                sourceTag: entry.IsSelfTest ? selfTestSourceTag : clientSourceTag,
                sourceBrush: entry.IsSelfTest ? accentBrush : secondaryBrush,
                operation: entry.Operation ?? string.Empty,
                statusCodeText: entry.StatusCode.ToString(CultureInfo.InvariantCulture),
                statusBrush: statusBrush,
                friendlyReason: FormatFriendlyLogReason(entry.StatusCode, entry.Reason, entry.IsSelfTest)));
        }

        RequestLogEmptyTextBlock.Visibility = _requestLogItems.Count == 0
            ? Visibility.Visible
            : Visibility.Collapsed;
    }

    private string FormatFriendlyLogReason(int statusCode, string? reason, bool isSelfTest)
    {
        var safeReason = string.IsNullOrWhiteSpace(reason) ? "-" : reason.Trim();
        if (string.Equals(safeReason, McpRequestReasons.ToolError, StringComparison.Ordinal))
        {
            return $"{GetStr("McpLogReasonToolErrorHint")} [{safeReason}]";
        }

        if (statusCode == 401)
        {
            if (isSelfTest && string.Equals(safeReason, McpRequestReasons.MissingToken, StringComparison.Ordinal))
            {
                return $"{GetStr("McpLogReasonSelfTest401Hint")} [{safeReason}]";
            }

            if (string.Equals(safeReason, McpRequestReasons.MissingToken, StringComparison.Ordinal))
            {
                return $"{GetStr("McpLogReason401MissingHint")} [{safeReason}]";
            }

            return $"{GetStr("McpLogReason401Hint")} [{safeReason}]";
        }

        return statusCode switch
        {
            405 => $"{GetStr("McpLogReason405Hint")} [{safeReason}]",
            406 => $"{GetStr("McpLogReason406Hint")} [{safeReason}]",
            403 => $"{GetStr("McpLogReason403Hint")} [{safeReason}]",
            429 => $"{GetStr("McpLogReason429Hint")} [{safeReason}]",
            _ => safeReason,
        };
    }

    private bool SafeHasSavedPersistentToken()
    {
        try
        {
            return _hasSavedPersistentToken();
        }
        catch
        {
            return false;
        }
    }

    private void OnListenModeRadioClick(object sender, RoutedEventArgs e)
    {
        if (_isInitializing || !IsInitialized || _isBusy || _isClosed)
        {
            return;
        }

        ClearInlineError();
        if (IsLan(GetSelectedListenMode()))
        {
            PopulateLanListenIps(LanListenIpComboBox.SelectedItem as string ?? _draftState.SelectedLanListenIp);
            if (GetSelectedListenMode() == McpListenMode.LanRemoteHttps)
                PopulateMatchingCertificates(HttpsCertComboBox.SelectedValue as string ?? _draftState.SelectedCertThumbprint);
        }

        // Switching listen mode always clears selected sessions and tiered permission toggles.
        ClearPermissionSelections();
        RefreshFromServerState(preserveUncheckedDefault: true);
    }

    private void OnPermissionCheckBoxClick(object sender, RoutedEventArgs e)
    {
        if (!_isInitializing && IsInitialized && !_isBusy && !_isClosed)
        {
            ClearInlineError();
            UpdateUiState();
        }
    }

    private DiagnosticScopes GetSelectedDiagnosticScopes()
    {
        var scopes = DiagnosticScopes.None;
        if (ScopeIdentityCheckBox.IsChecked == true)
        {
            scopes |= DiagnosticScopes.Identity;
        }

        if (ScopeEventsCheckBox.IsChecked == true)
        {
            scopes |= DiagnosticScopes.Events;
        }

        if (ScopeNetworkCheckBox.IsChecked == true)
        {
            scopes |= DiagnosticScopes.Network;
        }

        if (ScopeSystemInfoCheckBox.IsChecked == true)
        {
            scopes |= DiagnosticScopes.SystemInfo;
        }

        if (ScopeRefreshCheckBox.IsChecked == true)
        {
            scopes |= DiagnosticScopes.Refresh;
        }

        if (ScopeConnectivityCheckBox.IsChecked == true)
        {
            scopes |= DiagnosticScopes.Connectivity;
        }

        if (scopes.HasFlag(DiagnosticScopes.Events) && ScopeSecurityEventsCheckBox.IsChecked == true)
            scopes |= DiagnosticScopes.SecurityEvents;
        if (scopes.HasFlag(DiagnosticScopes.SystemInfo) && ScopeProcessArgumentsCheckBox.IsChecked == true)
            scopes |= DiagnosticScopes.ProcessArguments;
        return scopes;
    }

    private void ApplyPermissionSelections(DiagnosticScopes scopes, bool allowAudit, bool allowAuditDetail)
    {
        ScopeIdentityCheckBox.IsChecked = (scopes & DiagnosticScopes.Identity) != 0;
        ScopeEventsCheckBox.IsChecked = (scopes & DiagnosticScopes.Events) != 0;
        ScopeNetworkCheckBox.IsChecked = (scopes & DiagnosticScopes.Network) != 0;
        ScopeSystemInfoCheckBox.IsChecked = (scopes & DiagnosticScopes.SystemInfo) != 0;
        ScopeSecurityEventsCheckBox.IsChecked = scopes.HasFlag(DiagnosticScopes.SecurityEvents);
        ScopeProcessArgumentsCheckBox.IsChecked = scopes.HasFlag(DiagnosticScopes.ProcessArguments);
        ScopeRefreshCheckBox.IsChecked = (scopes & DiagnosticScopes.Refresh) != 0;
        ScopeConnectivityCheckBox.IsChecked = (scopes & DiagnosticScopes.Connectivity) != 0;
        AllowAuditCheckBox.IsChecked = allowAudit;
        AllowAuditDetailCheckBox.IsChecked = allowAuditDetail;
    }

    private void ClearPermissionSelections()
    {
        ApplyPermissionSelections(DiagnosticScopes.None, allowAudit: false, allowAuditDetail: false);
    }

    private void OnRefreshLanOptionsClick(object sender, RoutedEventArgs e)
    {
        if (_isInitializing || !IsInitialized || _isBusy || _isClosed || !IsLan(GetSelectedListenMode()))
        {
            return;
        }

        ClearInlineError();
        PopulateLanListenIps(LanListenIpComboBox.SelectedItem as string);
        if (GetSelectedListenMode() == McpListenMode.LanRemoteHttps)
            PopulateMatchingCertificates(HttpsCertComboBox.SelectedValue as string);
        UpdateUiState();
    }

    private void OnLanListenIpSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_isInitializing || !IsInitialized || _isBusy || _isClosed || !IsLan(GetSelectedListenMode()))
        {
            return;
        }

        ClearInlineError();
        if (GetSelectedListenMode() == McpListenMode.LanRemoteHttps)
            PopulateMatchingCertificates(HttpsCertComboBox.SelectedValue as string);
        UpdateUiState();
    }

    private void OnRefreshCertOptionsClick(object sender, RoutedEventArgs e)
    {
        if (_isInitializing || !IsInitialized || _isBusy || _isClosed || GetSelectedListenMode() != McpListenMode.LanRemoteHttps)
        {
            return;
        }

        ClearInlineError();
        if (GetSelectedListenMode() == McpListenMode.LanRemoteHttps)
            PopulateMatchingCertificates(HttpsCertComboBox.SelectedValue as string);
        UpdateUiState();
    }

    private void OnHttpsCertSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_isInitializing && IsInitialized && !_isBusy && !_isClosed)
        {
            ClearInlineError();
            UpdateUiState();
        }
    }

    private void OnLanSettingsInputChanged(object sender, TextChangedEventArgs e)
    {
        if (!_isInitializing && IsInitialized && !_isBusy && !_isClosed)
        {
            ClearInlineError();
            UpdateUiState();
        }
    }

    private void OnSessionCheckBoxClick(object sender, RoutedEventArgs e)
    {
        if (!_isInitializing && IsInitialized && !_isBusy && !_isClosed)
        {
            ClearInlineError();
            UpdateUiState();
        }
    }

    private void OnMcpPortTextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_isInitializing && IsInitialized && !_isBusy && !_isClosed)
        {
            ClearInlineError();
            UpdateUiState();
        }
    }

    private void OnPersistentTokenCheckBoxClick(object sender, RoutedEventArgs e)
    {
        if (!_isInitializing && IsInitialized && !_isBusy && !_isClosed)
        {
            ClearInlineError();
            UpdateUiState();
        }
    }

    private void OnCopyOpaqueDeviceIdClick(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string opaqueId } && !string.IsNullOrWhiteSpace(opaqueId))
        {
            TryCopyToClipboard(opaqueId, GetStr("StatusActionCopied"));
        }
    }

    private void OnCopyEndpointClick(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(EndpointUrlTextBox.Text))
        {
            TryCopyToClipboard(EndpointUrlTextBox.Text, GetStr("StatusActionCopied"));
        }
    }

    private void OnCopyWorkBuddyConfigClick(object sender, RoutedEventArgs e)
    {
        CopyClientConfigTemplate(workBuddy: true);
    }

    private void OnCopyGenericConfigClick(object sender, RoutedEventArgs e)
    {
        CopyClientConfigTemplate(workBuddy: false);
    }

    private void CopyClientConfigTemplate(bool workBuddy)
    {
        var endpoint = EndpointUrlTextBox.Text?.Trim();
        if (string.IsNullOrWhiteSpace(endpoint))
        {
            return;
        }

        try
        {
            // Generates template with <TOKEN> placeholder only; never embeds real token.
            var template = McpClientConfig.Build(endpoint, workBuddy, GetSelectedListenMode() == McpListenMode.LanRemoteHttp);
            TryCopyToClipboard(template, GetStr("StatusMcpConfigCopied"));
        }
        catch
        {
            ShowInlineError(GetStr("ErrorMcpClipboardFailed"));
        }
    }

    private void OnResetPersistentTokenClick(object sender, RoutedEventArgs e)
    {
        if (_isBusy || _getRunSnapshot().IsRunning || !SafeHasSavedPersistentToken())
        {
            return;
        }

        var confirm = MessageBox.Show(
            this,
            GetStr("ConfirmResetTokenMessage"),
            GetStr("ConfirmResetTokenTitle"),
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning,
            MessageBoxResult.No);

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        if (_resetPersistentToken())
        {
            ClearInlineError();
            ShowInlineStatus(GetStr("StatusMcpTokenReset"));
        }
        else
        {
            ShowInlineError(GetStr("ErrorMcpTokenStoreFailed"));
        }

        UpdateUiState();
    }

    private void OnForgetPersistentTokenClick(object sender, RoutedEventArgs e)
    {
        if (_isBusy || _getRunSnapshot().IsRunning || !SafeHasSavedPersistentToken())
        {
            return;
        }

        var confirm = MessageBox.Show(
            this,
            GetStr("ConfirmForgetTokenMessage"),
            GetStr("ConfirmForgetTokenTitle"),
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning,
            MessageBoxResult.No);

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        if (_forgetPersistentToken())
        {
            PersistentTokenCheckBox.IsChecked = false;
            ClearInlineError();
            ShowInlineStatus(GetStr("StatusMcpTokenForgotten"));
        }
        else
        {
            ShowInlineError(GetStr("ErrorMcpTokenStoreFailed"));
        }

        UpdateUiState();
    }

    private async void OnStartMcpClick(object sender, RoutedEventArgs e)
    {
        if (_isBusy)
        {
            return;
        }

        ClearInlineError();

        var selectedIds = _sessionItems
            .Where(item => item.IsSelected)
            .Select(item => item.SessionId)
            .ToList();

        if (selectedIds.Count == 0)
        {
            ShowInlineError(GetStr("ErrorMcpNoSessionsSelected"));
            return;
        }

        if (!McpSessionGrant.TryValidatePort(McpPortTextBox.Text, _getDeviceListenerPort(), out var port, out var portError))
        {
            ShowInlineError(portError == McpPortValidationError.ConflictsWithDeviceListenerPort
                ? GetStr("ErrorMcpPortConflict")
                : GetStr("ErrorMcpInvalidPort"));
            return;
        }

        var mode = GetSelectedListenMode();
        string? lanListenIpText = null;
        string? allowedClientIpText = null;
        string? certThumbprint = null;

        if (IsLan(mode))
        {
            lanListenIpText = LanListenIpComboBox.SelectedItem as string;
            if (!McpNetworkAndCertServices.TryParseStrictRfc1918IPv4(lanListenIpText, out var parsedLanIp)
                || !McpNetworkAndCertServices.IsAssignedLocalRfc1918IPv4(parsedLanIp))
            {
                ShowInlineError(GetStr("ErrorMcpLanIpRequired"));
                return;
            }

            allowedClientIpText = AllowedClientIpTextBox.Text?.Trim();
            if (McpNetworkAndCertServices.TryParseStrictRfc1918IPv4(allowedClientIpText, out var singleClientIp)
                && singleClientIp!.Equals(parsedLanIp!))
            {
                ShowInlineError(GetStr("ErrorMcpAllowedClientEqualsListenIp"));
                return;
            }

            if (!PeerAllowlist.IsValid(allowedClientIpText, parsedLanIp!))
            {
                ShowInlineError(GetStr("ErrorMcpAllowedClientIpInvalid"));
                return;
            }

            if (mode == McpListenMode.LanRemoteHttps)
            {
                certThumbprint = HttpsCertComboBox.SelectedValue as string;
                if (string.IsNullOrWhiteSpace(certThumbprint))
                {
                    ShowInlineError(GetStr("ErrorMcpCertInvalid"));
                    return;
                }
            }
        }

        var usePersistentToken = PersistentTokenCheckBox.IsChecked == true;
        var allowedScopes = GetSelectedDiagnosticScopes();
        var allowAudit = AllowAuditCheckBox.IsChecked == true;
        var allowAuditDetail = AllowAuditDetailCheckBox.IsChecked == true;
        _draftState = CaptureDraftState();
        _isBusy = true;
        _isTokenRevealed = false;
        ShowInlineStatus(GetStr("StatusMcpStarting"));
        UpdateUiState();

        var request = new McpDialogStartRequest(
            Port: port,
            Mode: mode,
            LanListenIpText: lanListenIpText,
            AllowedRemoteIpText: allowedClientIpText,
            CertThumbprint: certThumbprint,
            UsePersistentToken: usePersistentToken,
            SelectedSessionIds: selectedIds,
            AllowedScopes: allowedScopes,
            AllowAudit: allowAudit,
            AllowAuditDetail: allowAuditDetail);

        McpDialogStartOutcome outcome;
        try
        {
            outcome = await _startMcpAsync(request);
        }
        catch
        {
            outcome = new McpDialogStartOutcome(false, GetStr("ErrorMcpStartFailed"));
        }
        finally
        {
            _isBusy = false;
        }

        if (_isClosed)
        {
            return;
        }

        if (outcome.Succeeded)
        {
            ClearInlineError();
            ShowInlineStatus(GetStr("StatusMcpStarted"));
            RefreshFromServerState(preserveUncheckedDefault: false);
            RefreshRequestLog(_getRequestLogSnapshot(), force: true);
        }
        else
        {
            ClearInlineStatus();
            ShowInlineError(string.IsNullOrWhiteSpace(outcome.SafeErrorMessage)
                ? GetStr("ErrorMcpStartFailed")
                : outcome.SafeErrorMessage);
            RefreshFromServerState(preserveUncheckedDefault: false);
        }
    }

    private async void OnStopMcpClick(object sender, RoutedEventArgs e)
    {
        if (_isBusy)
        {
            return;
        }

        ClearInlineError();
        _isBusy = true;
        _isTokenRevealed = false;
        TokenDisplayTextBox.Text = string.Empty;
        ShowInlineStatus(GetStr("StatusMcpStopping"));
        UpdateUiState();

        try
        {
            await _stopMcpAsync();
        }
        catch
        {
            // Stopping MCP must remain resilient and never leak raw exceptions to UI.
        }
        finally
        {
            _isBusy = false;
        }

        if (_isClosed)
        {
            return;
        }

        ClearPermissionSelections();
        ShowInlineStatus(GetStr("StatusMcpStoppedAction"));
        RefreshFromServerState(preserveUncheckedDefault: true);
        RefreshRequestLog(_getRequestLogSnapshot(), force: true);
    }

    private async void OnRunSelfTestClick(object sender, RoutedEventArgs e)
    {
        if (_isBusy || _isSelfTesting || !_getRunSnapshot().IsRunning)
        {
            return;
        }

        ClearInlineError();
        _isSelfTesting = true;
        SelfTestResultTextBlock.Text = GetStr("StatusMcpSelfTestRunning");
        SelfTestResultTextBlock.Foreground = GetBrush("TextSecondaryBrush");
        UpdateUiState();

        McpSelfTestResult? result = null;
        var failed = false;
        try
        {
            result = await _runSelfTestAsync(_dialogCts.Token);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch
        {
            failed = true;
        }
        finally
        {
            _isSelfTesting = false;
            if (!_isClosed)
            {
                UpdateUiState();
            }
        }

        if (_isClosed)
        {
            return;
        }

        if (failed || result is null)
        {
            SelfTestResultTextBlock.Text = GetStr("ErrorMcpSelfTestFailed");
            SelfTestResultTextBlock.Foreground = GetBrush("StatusErrorBrush");
        }
        else if (result.Success)
        {
            SelfTestResultTextBlock.Text = string.Format(
                CultureInfo.CurrentCulture,
                GetStr("McpSelfTestPassedFormat"),
                result.Stage,
                result.StatusCode,
                result.Reason);
            SelfTestResultTextBlock.Foreground = GetBrush("StatusOnlineBrush");
        }
        else
        {
            SelfTestResultTextBlock.Text = string.Format(
                CultureInfo.CurrentCulture,
                GetStr("McpSelfTestFailedFormat"),
                result.Stage,
                result.StatusCode,
                result.Reason);
            SelfTestResultTextBlock.Foreground = GetBrush("StatusErrorBrush");
        }

        RefreshRequestLog(_getRequestLogSnapshot(), force: true);
    }

    private void OnToggleTokenVisibilityClick(object sender, RoutedEventArgs e)
    {
        if (_isBusy)
        {
            return;
        }

        var run = _getRunSnapshot();
        if (!run.IsRunning || string.IsNullOrWhiteSpace(run.AccessToken))
        {
            _isTokenRevealed = false;
            UpdateTokenControls(run);
            return;
        }

        _isTokenRevealed = !_isTokenRevealed;
        UpdateTokenControls(run);
    }

    private void OnCopyTokenClick(object sender, RoutedEventArgs e)
    {
        var run = _getRunSnapshot();
        if (!run.IsRunning || string.IsNullOrWhiteSpace(run.AccessToken))
        {
            return;
        }

        TryCopyToClipboard(run.AccessToken, GetStr("StatusActionCopied"));
    }

    private void OnCloseClick(object sender, RoutedEventArgs e)
    {
        if (!_isBusy)
        {
            Close();
        }
    }

    private void OnDialogClosing(object? sender, CancelEventArgs e)
    {
        if (_isBusy)
        {
            e.Cancel = true;
            return;
        }

        _isClosed = true;
        StopAndDetachTimer();
        CancelDialogOperations();
        ClearTokenScreenState();
    }

    private void OnDialogClosed(object? sender, EventArgs e)
    {
        _isClosed = true;
        StopAndDetachTimer();
        CancelDialogOperations();
        ClearTokenScreenState();
        _dialogCts.Dispose();
    }

    private void StopAndDetachTimer()
    {
        _logRefreshTimer.Stop();
        _logRefreshTimer.Tick -= OnLogRefreshTimerTick;
    }

    private void CancelDialogOperations()
    {
        try
        {
            if (!_dialogCts.IsCancellationRequested)
            {
                _dialogCts.Cancel();
            }
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private void ClearTokenScreenState()
    {
        _isTokenRevealed = false;
        TokenDisplayTextBox.Text = string.Empty;
    }

    private void TryCopyToClipboard(string value, string successStatus)
    {
        try
        {
            Clipboard.SetText(value);
            ClearInlineError();
            ShowInlineStatus(successStatus);
        }
        catch
        {
            ShowInlineError(GetStr("ErrorMcpClipboardFailed"));
        }
    }

    private void ShowInlineStatus(string message)
    {
        DialogStatusTextBlock.Text = message;
        DialogStatusTextBlock.Visibility = string.IsNullOrWhiteSpace(message)
            ? Visibility.Collapsed
            : Visibility.Visible;
    }

    private void ClearInlineStatus()
    {
        DialogStatusTextBlock.Text = string.Empty;
        DialogStatusTextBlock.Visibility = Visibility.Collapsed;
    }

    private void ShowInlineError(string message)
    {
        DialogErrorTextBlock.Text = message;
        DialogErrorTextBlock.Visibility = string.IsNullOrWhiteSpace(message)
            ? Visibility.Collapsed
            : Visibility.Visible;
    }

    private void ClearInlineError()
    {
        DialogErrorTextBlock.Text = string.Empty;
        DialogErrorTextBlock.Visibility = Visibility.Collapsed;
    }

    private string BuildSessionAuthorizedScopesSummary(DeviceSessionSnapshot session)
    {
        var details = session.LatestOverview?.Details;
        var scopes = details?.Scopes ?? DiagnosticScopes.None;
        if (scopes == DiagnosticScopes.None)
        {
            return GetStr("McpSessionScopesBasicOnly");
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
            var aliasCount = details?.ProbeAliases?.Length ?? 0;
            tags.Add(aliasCount > 0
                ? string.Format(CultureInfo.CurrentCulture, GetStr("ScopeTagConnectivityWithAliasesFormat"), aliasCount)
                : GetStr("ScopeTagConnectivity"));
        }

        return string.Format(
            CultureInfo.CurrentCulture,
            GetStr("McpSessionScopesFormat"),
            string.Join(" · ", tags));
    }

    private static string BuildSessionSubtitle(DeviceSessionSnapshot session)
    {
        var shortDeviceId = SpkiFingerprint.ShortId(session.ClientKeyId);
        var shortSessionId = McpSessionGrant.FormatShortSessionId(session.SessionId);
        return string.IsNullOrWhiteSpace(session.FriendlyName)
            ? $"{shortDeviceId} · {shortSessionId}"
            : $"{session.ComputerName} · {shortDeviceId} · {shortSessionId}";
    }

    private string GetStr(string key) => TryFindResource(key) as string ?? key;
    private Brush GetBrush(string key) => TryFindResource(key) as Brush ?? Brushes.Gray;

    internal sealed class McpDialogDraftState
    {
        public int Port { get; set; } = McpSessionGrant.DefaultPort;
        public McpListenMode Mode { get; set; } = McpListenMode.LoopbackIPv4;
        public string? SelectedLanListenIp { get; set; }
        public string AllowedRemoteIpText { get; set; } = string.Empty;
        public string? SelectedCertThumbprint { get; set; }
        public bool UsePersistentToken { get; set; }
    }

    internal sealed record McpDialogStartRequest(
        int Port,
        McpListenMode Mode,
        string? LanListenIpText,
        string? AllowedRemoteIpText,
        string? CertThumbprint,
        bool UsePersistentToken,
        IReadOnlyList<string> SelectedSessionIds,
        DiagnosticScopes AllowedScopes,
        bool AllowAudit,
        bool AllowAuditDetail);

    internal sealed record McpDialogStartOutcome(bool Succeeded, string? SafeErrorMessage);

    internal sealed class McpRunUiSnapshot
    {
        public static readonly McpRunUiSnapshot Stopped = new(
            isRunning: false,
            mode: McpListenMode.LoopbackIPv4,
            listenAddressText: null,
            allowedRemoteAddressText: null,
            certThumbprint: null,
            usedPersistentToken: false,
            port: null,
            endpointUrl: null,
            accessToken: null,
            grantedSessionIds: Array.Empty<string>(),
            deviceIdBySessionId: new Dictionary<string, string>(StringComparer.Ordinal),
            requestLogSnapshot: Array.Empty<McpRequestEntry>(),
            allowedScopes: DiagnosticScopes.None,
            allowAudit: false,
            allowAuditDetail: false);

        public McpRunUiSnapshot(
            bool isRunning,
            McpListenMode mode,
            string? listenAddressText,
            string? allowedRemoteAddressText,
            string? certThumbprint,
            bool usedPersistentToken,
            int? port,
            string? endpointUrl,
            string? accessToken,
            IReadOnlyCollection<string> grantedSessionIds,
            IReadOnlyDictionary<string, string> deviceIdBySessionId,
            IReadOnlyList<McpRequestEntry> requestLogSnapshot,
            DiagnosticScopes allowedScopes = DiagnosticScopes.None,
            bool allowAudit = false,
            bool allowAuditDetail = false)
        {
            IsRunning = isRunning;
            Mode = mode;
            ListenAddressText = listenAddressText;
            AllowedRemoteAddressText = allowedRemoteAddressText;
            CertThumbprint = certThumbprint;
            UsedPersistentToken = usedPersistentToken;
            Port = port;
            EndpointUrl = endpointUrl;
            AccessToken = accessToken;
            GrantedSessionIds = grantedSessionIds;
            DeviceIdBySessionId = deviceIdBySessionId;
            RequestLogSnapshot = requestLogSnapshot;
            AllowedScopes = allowedScopes;
            AllowAudit = allowAudit;
            AllowAuditDetail = allowAuditDetail;
        }

        public bool IsRunning { get; }
        public McpListenMode Mode { get; }
        public string? ListenAddressText { get; }
        public string? AllowedRemoteAddressText { get; }
        public string? CertThumbprint { get; }
        public bool UsedPersistentToken { get; }
        public int? Port { get; }
        public string? EndpointUrl { get; }
        public string? AccessToken { get; }
        public IReadOnlyCollection<string> GrantedSessionIds { get; }
        public IReadOnlyDictionary<string, string> DeviceIdBySessionId { get; }
        public IReadOnlyList<McpRequestEntry> RequestLogSnapshot { get; }
        public DiagnosticScopes AllowedScopes { get; }
        public bool AllowAudit { get; }
        public bool AllowAuditDetail { get; }

        // Never expose AccessToken through ToString().
        public override string ToString() => nameof(McpRunUiSnapshot);
    }

    private sealed class McpRequestLogItem
    {
        public McpRequestLogItem(
            string timeText,
            string sourceTag,
            Brush sourceBrush,
            string operation,
            string statusCodeText,
            Brush statusBrush,
            string friendlyReason)
        {
            TimeText = timeText;
            SourceTag = sourceTag;
            SourceBrush = sourceBrush;
            Operation = operation;
            StatusCodeText = statusCodeText;
            StatusBrush = statusBrush;
            FriendlyReason = friendlyReason;
        }

        public string TimeText { get; }
        public string SourceTag { get; }
        public Brush SourceBrush { get; }
        public string Operation { get; }
        public string StatusCodeText { get; }
        public Brush StatusBrush { get; }
        public string FriendlyReason { get; }
    }

    private sealed class McpSessionChoiceItem : INotifyPropertyChanged
    {
        private bool _isSelected;
        private bool _isSelectionEditable;

        public McpSessionChoiceItem(
            string sessionId,
            string displayName,
            string localOnlyTag,
            string identifierSubtitle,
            string authorizedScopesSummary,
            string? opaqueDeviceId,
            string statusNote,
            bool isSelected,
            bool isSelectionEditable)
        {
            SessionId = sessionId;
            DisplayName = displayName;
            LocalOnlyTag = localOnlyTag;
            IdentifierSubtitle = identifierSubtitle;
            AuthorizedScopesSummary = authorizedScopesSummary;
            OpaqueDeviceId = opaqueDeviceId ?? string.Empty;
            StatusNote = statusNote;
            _isSelected = isSelected;
            _isSelectionEditable = isSelectionEditable;
        }

        public event PropertyChangedEventHandler? PropertyChanged;

        public string SessionId { get; }
        public string DisplayName { get; }
        public string LocalOnlyTag { get; }
        public string IdentifierSubtitle { get; }
        public string AuthorizedScopesSummary { get; }
        public string OpaqueDeviceId { get; }
        public string StatusNote { get; }

        public Visibility DeviceIdVisibility => string.IsNullOrWhiteSpace(OpaqueDeviceId)
            ? Visibility.Collapsed
            : Visibility.Visible;

        public Visibility StatusNoteVisibility => string.IsNullOrWhiteSpace(StatusNote)
            ? Visibility.Collapsed
            : Visibility.Visible;

        public bool IsSelected
        {
            get => _isSelected;
            set
            {
                if (_isSelected != value)
                {
                    _isSelected = value;
                    PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsSelected)));
                }
            }
        }

        public bool IsSelectionEditable
        {
            get => _isSelectionEditable;
            set
            {
                if (_isSelectionEditable != value)
                {
                    _isSelectionEditable = value;
                    PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsSelectionEditable)));
                }
            }
        }
    }
}
