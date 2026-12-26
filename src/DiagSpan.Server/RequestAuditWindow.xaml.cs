using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using DiagSpan.Core.Audit;
using DiagSpan.Server.Services;
using Microsoft.Win32;

namespace DiagSpan.Server;

public sealed partial class RequestAuditWindow : Window
{
    private const string FilterAllValue = "";

    private readonly Func<RequestJournal?> _getJournal;
    private readonly Func<AuditJournalSettings> _getSettings;
    private readonly Func<bool> _canModifyConfig;
    private readonly Func<AuditJournalSettings, Task<(bool Succeeded, string? SafeErrorMessage)>> _applySettingsAsync;

    private readonly ObservableCollection<AuditTraceListItem> _filteredItems = new();
    private IReadOnlyList<RequestTrace> _allEntries = Array.Empty<RequestTrace>();
    private long _droppedCount;
    private bool _isInitializing = true;
    private bool _isRefreshing;
    private bool _isApplyingConfig;
    private bool _isClosed;

    internal RequestAuditWindow(
        Window owner,
        Func<RequestJournal?> getJournal,
        Func<AuditJournalSettings> getSettings,
        Func<bool> canModifyConfig,
        Func<AuditJournalSettings, Task<(bool Succeeded, string? SafeErrorMessage)>> applySettingsAsync)
    {
        InitializeComponent();

        if (owner is not null)
        {
            Owner = owner;
            Icon = owner.Icon;
        }

        _getJournal = getJournal ?? throw new ArgumentNullException(nameof(getJournal));
        _getSettings = getSettings ?? throw new ArgumentNullException(nameof(getSettings));
        _canModifyConfig = canModifyConfig ?? throw new ArgumentNullException(nameof(canModifyConfig));
        _applySettingsAsync = applySettingsAsync ?? throw new ArgumentNullException(nameof(applySettingsAsync));

        AuditEntriesListBox.ItemsSource = _filteredItems;

        PopulateFilterCombos(preserveSelection: false);
        LoadConfigInputs(_getSettings());
        UpdateConfigControlsState();

        Loaded += OnWindowLoaded;
        Closed += (_, _) => _isClosed = true;

        _isInitializing = false;
        AuditDetailTextBox.Text = GetStr("AuditSelectEntryPrompt");
    }

    internal void NotifyPreferencesChanged()
    {
        if (_isClosed)
        {
            return;
        }

        _isInitializing = true;
        PopulateFilterCombos(preserveSelection: true);
        _isInitializing = false;

        ApplyFiltersAndRender();
        UpdateConfigControlsState();
    }

    internal void NotifyServerStateChanged()
    {
        if (_isClosed)
        {
            return;
        }

        UpdateConfigControlsState();
    }

    private async void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        await RefreshAuditEntriesAsync();
    }

    private void PopulateFilterCombos(bool preserveSelection)
    {
        var prevTime = preserveSelection ? AuditTimeRangeComboBox.SelectedValue as string : FilterAllValue;
        var prevDirection = preserveSelection ? AuditDirectionComboBox.SelectedValue as string : FilterAllValue;
        var prevResult = preserveSelection ? AuditResultComboBox.SelectedValue as string : FilterAllValue;

        AuditTimeRangeComboBox.ItemsSource = new[]
        {
            new FilterChoice(FilterAllValue, GetStr("AuditFilterAll")),
            new FilterChoice("15m", GetStr("AuditTimeLast15m")),
            new FilterChoice("1h", GetStr("AuditTimeLast1h")),
            new FilterChoice("24h", GetStr("AuditTimeLast24h")),
            new FilterChoice("7d", GetStr("AuditTimeLast7d")),
        };
        AuditTimeRangeComboBox.SelectedValuePath = nameof(FilterChoice.Value);
        AuditTimeRangeComboBox.DisplayMemberPath = nameof(FilterChoice.Label);
        AuditTimeRangeComboBox.SelectedValue = prevTime ?? FilterAllValue;

        AuditDirectionComboBox.ItemsSource = new[]
        {
            new FilterChoice(FilterAllValue, GetStr("AuditFilterAll")),
            new FilterChoice("host_to_client", GetStr("AuditDirectionHostToClient")),
            new FilterChoice("client_to_host", GetStr("AuditDirectionClientToHost")),
            new FilterChoice("mcp_inbound", GetStr("AuditDirectionMcpInbound")),
        };
        AuditDirectionComboBox.SelectedValuePath = nameof(FilterChoice.Value);
        AuditDirectionComboBox.DisplayMemberPath = nameof(FilterChoice.Label);
        AuditDirectionComboBox.SelectedValue = prevDirection ?? FilterAllValue;

        AuditResultComboBox.ItemsSource = new[]
        {
            new FilterChoice(FilterAllValue, GetStr("AuditFilterAll")),
            new FilterChoice("Success", GetStr("AuditResultSuccess")),
            new FilterChoice("Failed", GetStr("AuditResultFailed")),
            new FilterChoice("Timeout", GetStr("AuditResultTimeout")),
            new FilterChoice("Denied", GetStr("AuditResultDenied")),
        };
        AuditResultComboBox.SelectedValuePath = nameof(FilterChoice.Value);
        AuditResultComboBox.DisplayMemberPath = nameof(FilterChoice.Label);
        AuditResultComboBox.SelectedValue = prevResult ?? FilterAllValue;
    }

    private void LoadConfigInputs(AuditJournalSettings settings)
    {
        AuditDirectoryTextBox.Text = settings.ResolveEffectiveDirectory();
        AuditRetentionDaysTextBox.Text = settings.RetentionDays.ToString(CultureInfo.InvariantCulture);
        AuditMaxSizeMbTextBox.Text = settings.MaxSizeMb.ToString(CultureInfo.InvariantCulture);
    }

    private void UpdateConfigControlsState()
    {
        var canModify = _canModifyConfig() && !_isApplyingConfig;
        AuditDirectoryTextBox.IsEnabled = canModify;
        BrowseAuditDirectoryButton.IsEnabled = canModify;
        ResetAuditDirectoryButton.IsEnabled = canModify;
        AuditRetentionDaysTextBox.IsEnabled = canModify;
        AuditMaxSizeMbTextBox.IsEnabled = canModify;
        ApplyAuditConfigButton.IsEnabled = canModify;
        AuditConfigRunningHintTextBlock.Visibility = _canModifyConfig()
            ? Visibility.Collapsed
            : Visibility.Visible;
        RefreshAuditButton.IsEnabled = !_isRefreshing && !_isApplyingConfig;
    }

    private async void OnRefreshAuditClick(object sender, RoutedEventArgs e)
    {
        await RefreshAuditEntriesAsync();
    }

    private async Task RefreshAuditEntriesAsync()
    {
        if (_isRefreshing || _isClosed)
        {
            return;
        }

        _isRefreshing = true;
        UpdateConfigControlsState();
        ClearError();
        try
        {
            var (entries, dropped) = await Task.Run(() =>
            {
                var journal = _getJournal();
                if (journal is null)
                {
                    return ((IReadOnlyList<RequestTrace>)Array.Empty<RequestTrace>(), 0L);
                }

                return (journal.Snapshot(), journal.DroppedCount);
            });

            if (_isClosed)
            {
                return;
            }

            _allEntries = entries;
            _droppedCount = dropped;
            ApplyFiltersAndRender();
            ShowStatus(GetStr("StatusAuditRefreshed"));
        }
        catch
        {
            if (!_isClosed)
            {
                ShowError(GetStr("ErrorAuditLoadFailed"));
            }
        }
        finally
        {
            _isRefreshing = false;
            if (!_isClosed)
            {
                UpdateConfigControlsState();
            }
        }
    }

    private void OnAuditFilterChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_isInitializing && !_isClosed)
        {
            ApplyFiltersAndRender();
        }
    }

    private void OnAuditFilterTextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_isInitializing && !_isClosed)
        {
            ApplyFiltersAndRender();
        }
    }

    private void OnClearFiltersClick(object sender, RoutedEventArgs e)
    {
        _isInitializing = true;
        AuditTimeRangeComboBox.SelectedValue = FilterAllValue;
        AuditDirectionComboBox.SelectedValue = FilterAllValue;
        AuditResultComboBox.SelectedValue = FilterAllValue;
        AuditMethodTextBox.Text = string.Empty;
        AuditDeviceTextBox.Text = string.Empty;
        AuditStartTimeTextBox.Text = string.Empty;
        AuditEndTimeTextBox.Text = string.Empty;
        _isInitializing = false;

        ClearError();
        ApplyFiltersAndRender();
    }

    private void ApplyFiltersAndRender()
    {
        var selectedRequestId = (AuditEntriesListBox.SelectedItem as AuditTraceListItem)?.Trace.RequestId;

        var timePreset = AuditTimeRangeComboBox.SelectedValue as string ?? FilterAllValue;
        var directionFilter = AuditDirectionComboBox.SelectedValue as string ?? FilterAllValue;
        var resultFilter = AuditResultComboBox.SelectedValue as string ?? FilterAllValue;
        var methodFilter = AuditMethodTextBox.Text?.Trim() ?? string.Empty;
        var deviceFilter = AuditDeviceTextBox.Text?.Trim() ?? string.Empty;
        var rawStart = AuditStartTimeTextBox.Text?.Trim() ?? string.Empty;
        var rawEnd = AuditEndTimeTextBox.Text?.Trim() ?? string.Empty;

        DateTimeOffset? minTimeUtc = timePreset switch
        {
            "15m" => DateTimeOffset.UtcNow.AddMinutes(-15),
            "1h" => DateTimeOffset.UtcNow.AddHours(-1),
            "24h" => DateTimeOffset.UtcNow.AddHours(-24),
            "7d" => DateTimeOffset.UtcNow.AddDays(-7),
            _ => null,
        };

        DateTimeOffset? customStartUtc = null;
        if (!string.IsNullOrEmpty(rawStart))
        {
            if (TryParseUserDateTime(rawStart, out var parsedStart))
            {
                customStartUtc = parsedStart.ToUniversalTime();
            }
            else
            {
                ShowError(GetStr("ErrorAuditInvalidTimeFilter"));
                return;
            }
        }

        DateTimeOffset? customEndUtc = null;
        if (!string.IsNullOrEmpty(rawEnd))
        {
            if (TryParseUserDateTime(rawEnd, out var parsedEnd))
            {
                customEndUtc = parsedEnd.ToUniversalTime();
            }
            else
            {
                ShowError(GetStr("ErrorAuditInvalidTimeFilter"));
                return;
            }
        }

        ClearError();

        if (customStartUtc.HasValue && (!minTimeUtc.HasValue || customStartUtc.Value > minTimeUtc.Value))
        {
            minTimeUtc = customStartUtc;
        }

        _filteredItems.Clear();
        AuditTraceListItem? preservedSelection = null;

        foreach (var entry in _allEntries)
        {
            if (minTimeUtc.HasValue && entry.TimestampUtc < minTimeUtc.Value)
            {
                continue;
            }

            if (customEndUtc.HasValue && entry.TimestampUtc > customEndUtc.Value)
            {
                continue;
            }

            if (!string.IsNullOrEmpty(directionFilter)
                && !string.Equals(entry.Direction, directionFilter, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!string.IsNullOrEmpty(resultFilter)
                && !string.Equals(entry.Result, resultFilter, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!string.IsNullOrEmpty(methodFilter)
                && (string.IsNullOrEmpty(entry.Method)
                    || !entry.Method.Contains(methodFilter, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            if (!string.IsNullOrEmpty(deviceFilter) && !MatchesDeviceFilter(entry, deviceFilter))
            {
                continue;
            }

            var item = new AuditTraceListItem(
                Trace: entry,
                TimeDisplay: entry.TimestampUtc.ToLocalTime().ToString("MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
                DirectionDisplay: entry.Direction ?? string.Empty,
                MethodDisplay: entry.Method ?? string.Empty,
                ResultDisplay: FormatResultLabel(entry.Result),
                ResultBrush: ResolveResultBrush(entry.Result),
                SummaryLine: BuildSummaryLine(entry));

            _filteredItems.Add(item);
            if (!string.IsNullOrEmpty(selectedRequestId)
                && string.Equals(entry.RequestId, selectedRequestId, StringComparison.Ordinal))
            {
                preservedSelection = item;
            }
        }

        AuditSummaryCountTextBlock.Text = string.Format(
            CultureInfo.CurrentCulture,
            GetStr("AuditSummaryCountFormat"),
            _filteredItems.Count,
            _allEntries.Count);

        AuditDroppedCountTextBlock.Text = string.Format(
            CultureInfo.CurrentCulture,
            GetStr("AuditDroppedCountFormat"),
            _droppedCount);
        AuditDroppedCountTextBlock.Foreground = GetBrush(_droppedCount > 0 ? "StatusErrorBrush" : "TextSecondaryBrush");

        AuditEmptyHintTextBlock.Visibility = _filteredItems.Count == 0
            ? Visibility.Visible
            : Visibility.Collapsed;

        if (preservedSelection is not null)
        {
            AuditEntriesListBox.SelectedItem = preservedSelection;
        }
        else if (_filteredItems.Count == 0)
        {
            AuditEntriesListBox.SelectedItem = null;
            AuditDetailTextBox.Text = GetStr("AuditSelectEntryPrompt");
            CopyAuditDetailButton.IsEnabled = false;
        }
        else if (AuditEntriesListBox.SelectedItem is null)
        {
            AuditDetailTextBox.Text = GetStr("AuditSelectEntryPrompt");
            CopyAuditDetailButton.IsEnabled = false;
        }
    }

    private void OnAuditEntrySelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (AuditEntriesListBox.SelectedItem is AuditTraceListItem selected)
        {
            AuditDetailTextBox.Text = FormatTraceDetail(selected.Trace);
            CopyAuditDetailButton.IsEnabled = true;
        }
        else
        {
            AuditDetailTextBox.Text = GetStr("AuditSelectEntryPrompt");
            CopyAuditDetailButton.IsEnabled = false;
        }
    }

    private void OnCopyAuditDetailClick(object sender, RoutedEventArgs e)
    {
        var text = AuditDetailTextBox.Text;
        if (string.IsNullOrWhiteSpace(text) || AuditEntriesListBox.SelectedItem is null)
        {
            return;
        }

        try
        {
            Clipboard.SetText(text);
            ClearError();
            ShowStatus(GetStr("StatusActionCopied"));
        }
        catch
        {
            ShowError(GetStr("ErrorMcpClipboardFailed"));
        }
    }

    private void OnBrowseAuditDirectoryClick(object sender, RoutedEventArgs e)
    {
        if (!_canModifyConfig() || _isApplyingConfig)
        {
            return;
        }

        var dialog = new OpenFolderDialog
        {
            Title = GetStr("LabelAuditDirectory"),
            Multiselect = false,
        };

        var trustedCurrent = _getSettings().ResolveEffectiveDirectory();
        if (!string.IsNullOrWhiteSpace(trustedCurrent) && Directory.Exists(trustedCurrent))
        {
            dialog.InitialDirectory = trustedCurrent;
        }

        if (dialog.ShowDialog(this) == true && !string.IsNullOrWhiteSpace(dialog.FolderName))
        {
            AuditDirectoryTextBox.Text = dialog.FolderName;
        }
    }

    private void OnResetAuditDirectoryClick(object sender, RoutedEventArgs e)
    {
        if (!_canModifyConfig() || _isApplyingConfig)
        {
            return;
        }

        AuditDirectoryTextBox.Text = ServerEnvironmentServices.GetDefaultAuditDirectory();
    }

    private async void OnApplyAuditConfigClick(object sender, RoutedEventArgs e)
    {
        if (!_canModifyConfig() || _isApplyingConfig)
        {
            return;
        }

        ClearError();
        if (!AuditJournalSettingsStore.TryValidateInput(
            AuditDirectoryTextBox.Text,
            AuditRetentionDaysTextBox.Text,
            AuditMaxSizeMbTextBox.Text,
            out var validated,
            out var validationError)
            || validated is null)
        {
            ShowError(MapValidationError(validationError));
            return;
        }

        _isApplyingConfig = true;
        UpdateConfigControlsState();
        ShowStatus(GetStr("StatusAuditConfigApplying"));
        try
        {
            var (succeeded, safeError) = await _applySettingsAsync(validated);
            if (_isClosed)
            {
                return;
            }

            if (!succeeded)
            {
                ShowError(string.IsNullOrWhiteSpace(safeError) ? GetStr("ErrorAuditConfigSaveFailed") : safeError);
                return;
            }

            LoadConfigInputs(_getSettings());
            ShowStatus(GetStr("StatusAuditConfigSaved"));
        }
        catch
        {
            if (!_isClosed)
            {
                ShowError(GetStr("ErrorAuditConfigSaveFailed"));
            }
        }
        finally
        {
            _isApplyingConfig = false;
            if (!_isClosed)
            {
                UpdateConfigControlsState();
            }
        }

        await RefreshAuditEntriesAsync();
    }

    private void OnCloseAuditWindowClick(object sender, RoutedEventArgs e)
    {
        Close();
    }

    private string BuildSummaryLine(RequestTrace entry)
    {
        var parts = new List<string>(5);
        if (!string.IsNullOrWhiteSpace(entry.DeviceId))
        {
            parts.Add(entry.DeviceId);
        }

        if (!string.IsNullOrWhiteSpace(entry.PeerIpv4))
        {
            parts.Add(entry.PeerIpv4);
        }

        if (entry.Fields is { Length: > 0 })
        {
            parts.Add(string.Format(CultureInfo.CurrentCulture, GetStr("AuditFieldsCountFormat"), entry.Fields.Length));
        }

        if (entry.DurationMs is long ms)
        {
            parts.Add($"{ms} ms");
        }

        if (!string.IsNullOrWhiteSpace(entry.ErrorCode))
        {
            parts.Add(entry.ErrorCode);
        }

        return parts.Count > 0 ? string.Join(" · ", parts) : "-";
    }

    private string FormatTraceDetail(RequestTrace entry)
    {
        var sb = new StringBuilder(512);
        AppendLine(sb, GetStr("AuditDetailRequestId"), entry.RequestId);
        AppendLine(
            sb,
            GetStr("AuditDetailTimestamp"),
            $"{entry.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss zzz} (UTC: {entry.TimestampUtc:O})");
        AppendLine(sb, GetStr("AuditDetailDirection"), entry.Direction);
        AppendLine(sb, GetStr("AuditDetailMethod"), entry.Method);
        AppendLine(sb, GetStr("AuditDetailResult"), FormatResultLabel(entry.Result));
        AppendLine(sb, GetStr("AuditDetailErrorCode"), string.IsNullOrWhiteSpace(entry.ErrorCode) ? "-" : entry.ErrorCode);
        AppendLine(sb, GetStr("AuditDetailSessionId"), string.IsNullOrWhiteSpace(entry.SessionId) ? "-" : entry.SessionId);
        AppendLine(sb, GetStr("AuditDetailDeviceId"), string.IsNullOrWhiteSpace(entry.DeviceId) ? "-" : entry.DeviceId);
        AppendLine(sb, GetStr("AuditDetailPeerIpv4"), string.IsNullOrWhiteSpace(entry.PeerIpv4) ? "-" : entry.PeerIpv4);
        AppendLine(sb, GetStr("AuditDetailInitiator"), string.IsNullOrWhiteSpace(entry.Initiator) ? "-" : entry.Initiator);
        AppendLine(sb, GetStr("AuditDetailAuthIdentity"), string.IsNullOrWhiteSpace(entry.AuthIdentity) ? "-" : entry.AuthIdentity);
        AppendLine(sb, GetStr("AuditDetailCacheHit"), entry.CacheHit ? GetStr("AuditValueYes") : GetStr("AuditValueNo"));

        var fieldsText = entry.Fields is { Length: > 0 }
            ? string.Join(", ", entry.Fields)
            : GetStr("AuditValueNone");
        AppendLine(sb, GetStr("AuditDetailFields"), fieldsText);

        if (entry.Parameters is { Count: > 0 })
        {
            sb.Append(GetStr("AuditDetailParameters")).AppendLine(":");
            foreach (var kv in entry.Parameters.OrderBy(k => k.Key, StringComparer.Ordinal))
            {
                sb.Append("  ").Append(kv.Key).Append(" = ").AppendLine(kv.Value);
            }
        }
        else
        {
            AppendLine(sb, GetStr("AuditDetailParameters"), GetStr("AuditValueNone"));
        }

        AppendLine(
            sb,
            GetStr("AuditDetailResponseSummary"),
            string.Format(
                CultureInfo.CurrentCulture,
                "returnedFields={0}, inspected={1}, truncated={2}, bytes={3}, durationMs={4}",
                entry.ReturnedFieldCount?.ToString(CultureInfo.InvariantCulture) ?? "-",
                entry.InspectedCount?.ToString(CultureInfo.InvariantCulture) ?? "-",
                entry.Truncated ? "true" : "false",
                entry.Bytes?.ToString(CultureInfo.InvariantCulture) ?? "-",
                entry.DurationMs?.ToString(CultureInfo.InvariantCulture) ?? "-"));

        return sb.ToString().TrimEnd();
    }

    private static void AppendLine(StringBuilder sb, string label, string? value)
    {
        sb.Append(label).Append(": ").AppendLine(string.IsNullOrEmpty(value) ? "-" : value);
    }

    private static bool MatchesDeviceFilter(RequestTrace entry, string query)
        => (!string.IsNullOrEmpty(entry.DeviceId) && entry.DeviceId.Contains(query, StringComparison.OrdinalIgnoreCase))
            || (!string.IsNullOrEmpty(entry.SessionId) && entry.SessionId.Contains(query, StringComparison.OrdinalIgnoreCase))
            || (!string.IsNullOrEmpty(entry.PeerIpv4) && entry.PeerIpv4.Contains(query, StringComparison.OrdinalIgnoreCase));

    private static bool TryParseUserDateTime(string raw, out DateTimeOffset result)
        => DateTimeOffset.TryParse(raw, CultureInfo.CurrentCulture, DateTimeStyles.AssumeLocal, out result)
            || DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out result);

    private string FormatResultLabel(string? result)
    {
        if (string.IsNullOrWhiteSpace(result))
        {
            return "-";
        }

        if (string.Equals(result, "Success", StringComparison.OrdinalIgnoreCase))
        {
            return GetStr("AuditResultSuccess");
        }

        if (string.Equals(result, "Failed", StringComparison.OrdinalIgnoreCase))
        {
            return GetStr("AuditResultFailed");
        }

        if (string.Equals(result, "Timeout", StringComparison.OrdinalIgnoreCase))
        {
            return GetStr("AuditResultTimeout");
        }

        if (string.Equals(result, "Denied", StringComparison.OrdinalIgnoreCase))
        {
            return GetStr("AuditResultDenied");
        }

        return result;
    }

    private Brush ResolveResultBrush(string? result)
    {
        if (string.Equals(result, "Success", StringComparison.OrdinalIgnoreCase))
        {
            return GetBrush("StatusOnlineBrush");
        }

        if (string.Equals(result, "Timeout", StringComparison.OrdinalIgnoreCase)
            || string.Equals(result, "Denied", StringComparison.OrdinalIgnoreCase))
        {
            return GetBrush("StatusOfflineBrush");
        }

        if (string.Equals(result, "Failed", StringComparison.OrdinalIgnoreCase))
        {
            return GetBrush("StatusErrorBrush");
        }

        return GetBrush("TextSecondaryBrush");
    }

    private string MapValidationError(AuditConfigValidationError error) => error switch
    {
        AuditConfigValidationError.NetworkPathNotAllowed => GetStr("ErrorStorageNetworkPath"),
        AuditConfigValidationError.ReparsePointNotAllowed => GetStr("ErrorStorageReparsePoint"),
        AuditConfigValidationError.InvalidDirectory => GetStr("ErrorStorageInvalidPath"),
        AuditConfigValidationError.InvalidRetentionDays => GetStr("ErrorAuditInvalidRetentionDays"),
        AuditConfigValidationError.InvalidMaxSizeMb => GetStr("ErrorAuditInvalidMaxSizeMb"),
        _ => GetStr("ErrorAuditConfigSaveFailed"),
    };

    private void ShowStatus(string message)
    {
        AuditStatusTextBlock.Text = message;
        AuditStatusTextBlock.Visibility = string.IsNullOrWhiteSpace(message)
            ? Visibility.Collapsed
            : Visibility.Visible;
    }

    private void ShowError(string message)
    {
        AuditErrorTextBlock.Text = message;
        AuditErrorTextBlock.Visibility = string.IsNullOrWhiteSpace(message)
            ? Visibility.Collapsed
            : Visibility.Visible;
    }

    private void ClearError()
    {
        AuditErrorTextBlock.Text = string.Empty;
        AuditErrorTextBlock.Visibility = Visibility.Collapsed;
    }

    private string GetStr(string key) => TryFindResource(key) as string ?? key;
    private Brush GetBrush(string key) => TryFindResource(key) as Brush ?? Brushes.Gray;

    private sealed record FilterChoice(string Value, string Label);

    private sealed record AuditTraceListItem(
        RequestTrace Trace,
        string TimeDisplay,
        string DirectionDisplay,
        string MethodDisplay,
        string ResultDisplay,
        Brush ResultBrush,
        string SummaryLine);
}
