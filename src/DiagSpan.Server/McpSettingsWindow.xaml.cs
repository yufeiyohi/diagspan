using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;

namespace DiagSpan.Server;

public sealed partial class McpSettingsWindow : Window
{
    private const string MaskedTokenPlaceholder = "••••••••••••••••••••••••••••••••";

    private readonly Func<IReadOnlyList<DeviceSessionSnapshot>> _getVisibleSessions;
    private readonly Func<int?> _getDeviceListenerPort;
    private readonly Func<McpRunUiSnapshot> _getRunSnapshot;
    private readonly Func<int, IReadOnlyList<string>, Task<McpDialogStartOutcome>> _startMcpAsync;
    private readonly Func<Task> _stopMcpAsync;
    private readonly ObservableCollection<McpSessionChoiceItem> _sessionItems = new();

    private bool _isInitializing = true;
    private bool _isBusy;
    private bool _isTokenRevealed;
    private int _lastConfiguredPort;

    internal McpSettingsWindow(
        Window owner,
        int initialPort,
        Func<IReadOnlyList<DeviceSessionSnapshot>> getVisibleSessions,
        Func<int?> getDeviceListenerPort,
        Func<McpRunUiSnapshot> getRunSnapshot,
        Func<int, IReadOnlyList<string>, Task<McpDialogStartOutcome>> startMcpAsync,
        Func<Task> stopMcpAsync)
    {
        InitializeComponent();

        Owner = owner;
        Icon = owner.Icon;
        _lastConfiguredPort = initialPort;
        _getVisibleSessions = getVisibleSessions ?? throw new ArgumentNullException(nameof(getVisibleSessions));
        _getDeviceListenerPort = getDeviceListenerPort ?? throw new ArgumentNullException(nameof(getDeviceListenerPort));
        _getRunSnapshot = getRunSnapshot ?? throw new ArgumentNullException(nameof(getRunSnapshot));
        _startMcpAsync = startMcpAsync ?? throw new ArgumentNullException(nameof(startMcpAsync));
        _stopMcpAsync = stopMcpAsync ?? throw new ArgumentNullException(nameof(stopMcpAsync));

        SessionsItemsControl.ItemsSource = _sessionItems;

        var snapshot = _getRunSnapshot();
        var displayPort = snapshot.IsRunning && snapshot.Port is int activePort
            ? activePort
            : _lastConfiguredPort;
        McpPortTextBox.Text = displayPort.ToString(CultureInfo.InvariantCulture);

        Closing += OnDialogClosing;
        Closed += OnDialogClosed;

        _isInitializing = false;
        RefreshFromServerState(preserveUncheckedDefault: true);
    }

    internal int SelectedPort => _lastConfiguredPort;

    /// <summary>
    /// Refreshes the selectable/active session list and anonymous MCP deviceId mapping when server sessions change.
    /// </summary>
    internal void NotifyServerSessionsChanged()
    {
        if (!IsLoaded)
        {
            return;
        }

        RefreshFromServerState(preserveUncheckedDefault: false);
    }

    private void RefreshFromServerState(bool preserveUncheckedDefault)
    {
        var run = _getRunSnapshot();
        var isRunning = run.IsRunning;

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

            // While MCP is running, display the frozen granted sessions alongside their anonymous MCP deviceId.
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
                        opaqueDeviceId: null,
                        statusNote: GetStr("McpSessionOfflineNow"),
                        isSelected: true,
                        isSelectionEditable: false));
                }
            }
        }
        else
        {
            // Only live, unexpired sessions whose clients opted into Extended Diagnostics (Diagnostics != null) are selectable.
            var selectableSessions = McpSessionGrant.GetSelectableOnlineSessions(allVisibleSessions, DateTimeOffset.UtcNow);
            foreach (var live in selectableSessions)
            {
                _sessionItems.Add(new McpSessionChoiceItem(
                    sessionId: live.SessionId,
                    displayName: live.DisplayName,
                    localOnlyTag: localTag,
                    identifierSubtitle: BuildSessionSubtitle(live),
                    opaqueDeviceId: null,
                    statusNote: string.Empty,
                    isSelected: previouslyChecked.Contains(live.SessionId),
                    isSelectionEditable: !_isBusy));
            }
        }

        SessionsEmptyTextBlock.Visibility = _sessionItems.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        UpdateUiState(run);
    }

    private void UpdateUiState(McpRunUiSnapshot? snapshot = null)
    {
        var run = snapshot ?? _getRunSnapshot();
        var isRunning = run.IsRunning;

        McpDialogStatusText.Text = isRunning ? GetStr("McpStatusRunning") : GetStr("McpStatusStopped");
        McpDialogStatusBadge.Background = GetBrush(isRunning ? "StatusOnlineBrush" : "StatusNeutralBrush");
        SessionsHintTextBlock.Text = isRunning
            ? GetStr("McpSessionsHintLocked")
            : GetStr("McpSessionsHintStopped");

        foreach (var item in _sessionItems)
        {
            item.IsSelectionEditable = !isRunning && !_isBusy;
        }

        McpPortTextBox.IsEnabled = !isRunning && !_isBusy;

        var devicePort = _getDeviceListenerPort();
        var devicePortText = devicePort.HasValue
            ? devicePort.Value.ToString(CultureInfo.InvariantCulture)
            : "-";
        PortSeparationHintTextBlock.Text = string.Format(
            CultureInfo.CurrentCulture,
            GetStr("McpPortSeparationHint"),
            devicePortText);

        UpdateEndpointPreview(run);
        UpdateTokenDisplay(run);

        var hasCheckedSession = _sessionItems.Any(item => item.IsSelected);
        StartMcpButton.IsEnabled = !isRunning && !_isBusy && hasCheckedSession;
        StopMcpButton.IsEnabled = isRunning && !_isBusy;
        CloseDialogButton.IsEnabled = !_isBusy;
    }

    private void UpdateEndpointPreview(McpRunUiSnapshot run)
    {
        if (run.IsRunning && !string.IsNullOrWhiteSpace(run.EndpointUrl))
        {
            EndpointUrlTextBox.Text = run.EndpointUrl;
            CopyEndpointButton.IsEnabled = !_isBusy;
            return;
        }

        if (McpSessionGrant.TryValidatePort(McpPortTextBox.Text, _getDeviceListenerPort(), out var parsedPort, out _))
        {
            EndpointUrlTextBox.Text = McpSessionGrant.BuildLocalEndpointUrl(parsedPort);
            CopyEndpointButton.IsEnabled = !_isBusy;
        }
        else
        {
            EndpointUrlTextBox.Text = string.Empty;
            CopyEndpointButton.IsEnabled = false;
        }
    }

    private void UpdateTokenDisplay(McpRunUiSnapshot run)
    {
        var hasActiveToken = run.IsRunning && !string.IsNullOrWhiteSpace(run.AccessToken);
        if (!hasActiveToken)
        {
            _isTokenRevealed = false;
            TokenDisplayTextBox.Text = GetStr("McpTokenNotGenerated");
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

    private void OnSessionCheckBoxClick(object sender, RoutedEventArgs e)
    {
        if (!_isInitializing && !_isBusy)
        {
            ClearInlineError();
            UpdateUiState();
        }
    }

    private void OnMcpPortTextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_isInitializing && !_isBusy)
        {
            ClearInlineError();
            UpdateUiState();
        }
    }

    private void OnCopyOpaqueDeviceIdClick(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string opaqueId } && !string.IsNullOrWhiteSpace(opaqueId))
        {
            TryCopyToClipboard(opaqueId);
        }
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

        _lastConfiguredPort = port;
        _isBusy = true;
        _isTokenRevealed = false;
        ShowInlineStatus(GetStr("StatusMcpStarting"));
        UpdateUiState();

        McpDialogStartOutcome outcome;
        try
        {
            outcome = await _startMcpAsync(port, selectedIds);
        }
        catch
        {
            outcome = new McpDialogStartOutcome(false, GetStr("ErrorMcpStartFailed"));
        }
        finally
        {
            _isBusy = false;
        }

        if (outcome.Succeeded)
        {
            ClearInlineError();
            ShowInlineStatus(GetStr("StatusMcpStarted"));
            RefreshFromServerState(preserveUncheckedDefault: false);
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
            // Host stop must remain resilient and never leak raw exceptions to UI.
        }
        finally
        {
            _isBusy = false;
        }

        ShowInlineStatus(GetStr("StatusMcpStoppedAction"));
        // Reset checkboxes to unchecked default after stopping so nothing is silently re-authorized next time.
        RefreshFromServerState(preserveUncheckedDefault: true);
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
            UpdateTokenDisplay(run);
            return;
        }

        _isTokenRevealed = !_isTokenRevealed;
        UpdateTokenDisplay(run);
    }

    private void OnCopyEndpointClick(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(EndpointUrlTextBox.Text))
        {
            return;
        }

        TryCopyToClipboard(EndpointUrlTextBox.Text);
    }

    private void OnCopyTokenClick(object sender, RoutedEventArgs e)
    {
        var run = _getRunSnapshot();
        if (!run.IsRunning || string.IsNullOrWhiteSpace(run.AccessToken))
        {
            return;
        }

        TryCopyToClipboard(run.AccessToken);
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

        ClearTokenScreenState();
    }

    private void OnDialogClosed(object? sender, EventArgs e)
    {
        ClearTokenScreenState();
    }

    private void ClearTokenScreenState()
    {
        _isTokenRevealed = false;
        TokenDisplayTextBox.Text = string.Empty;
    }

    private void TryCopyToClipboard(string value)
    {
        try
        {
            Clipboard.SetText(value);
            ClearInlineError();
            ShowInlineStatus(GetStr("StatusActionCopied"));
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

    internal sealed record McpDialogStartOutcome(bool Succeeded, string? SafeErrorMessage);

    internal sealed record McpRunUiSnapshot(
        bool IsRunning,
        int? Port,
        string? EndpointUrl,
        string? AccessToken,
        IReadOnlyCollection<string> GrantedSessionIds,
        IReadOnlyDictionary<string, string> DeviceIdBySessionId)
    {
        public static readonly McpRunUiSnapshot Stopped = new(
            IsRunning: false,
            Port: null,
            EndpointUrl: null,
            AccessToken: null,
            GrantedSessionIds: Array.Empty<string>(),
            DeviceIdBySessionId: new Dictionary<string, string>(StringComparer.Ordinal));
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
            string? opaqueDeviceId,
            string statusNote,
            bool isSelected,
            bool isSelectionEditable)
        {
            SessionId = sessionId;
            DisplayName = displayName;
            LocalOnlyTag = localOnlyTag;
            IdentifierSubtitle = identifierSubtitle;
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
