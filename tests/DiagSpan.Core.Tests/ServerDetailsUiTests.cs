using System.Text.RegularExpressions;
using System.Xml.Linq;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed partial class ServerDetailsUiTests
{
    private static readonly XNamespace WpfNs = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace XamlNs = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (Directory.Exists(Path.Combine(dir.FullName, "src", "DiagSpan.Server")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate repository root containing src/DiagSpan.Server.");
    }

    private static string ServerFile(params string[] relativeParts)
        => Path.Combine([FindRepoRoot(), "src", "DiagSpan.Server", .. relativeParts]);

    private static Dictionary<string, string> LoadResourceDictionaryKeys(string path)
    {
        var doc = XDocument.Load(path);
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var element in doc.Root!.Elements())
        {
            var key = element.Attribute(XamlNs + "Key")?.Value;
            Assert.False(string.IsNullOrWhiteSpace(key), $"Missing x:Key in {Path.GetFileName(path)}");
            Assert.True(map.TryAdd(key!, element.Value), $"Duplicate x:Key '{key}' in {Path.GetFileName(path)}");
        }

        return map;
    }

    private static HashSet<string> ExtractDynamicResourceKeys(XDocument doc)
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var attr in doc.Descendants().Attributes())
        {
            foreach (Match match in DynamicResourceRegex().Matches(attr.Value))
            {
                keys.Add(match.Groups[1].Value);
            }
        }

        return keys;
    }

    private static HashSet<string> ExtractNamedElements(XDocument doc)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var el in doc.Descendants())
        {
            var name = el.Attribute(XamlNs + "Name")?.Value;
            if (!string.IsNullOrWhiteSpace(name))
            {
                names.Add(name);
            }
        }

        return names;
    }

    private static XElement? FindByName(XDocument doc, string xName)
        => doc.Descendants().FirstOrDefault(e =>
            string.Equals(e.Attribute(XamlNs + "Name")?.Value, xName, StringComparison.Ordinal));

    [GeneratedRegex(@"\{DynamicResource\s+([A-Za-z0-9_]+)\}", RegexOptions.CultureInvariant)]
    private static partial Regex DynamicResourceRegex();

    [GeneratedRegex(@"GetStr\(\s*""([A-Za-z0-9_]+)""\s*\)", RegexOptions.CultureInvariant)]
    private static partial Regex GetStrRegex();

    [GeneratedRegex(@"GetBrush\(\s*""([A-Za-z0-9_]+)""\s*\)", RegexOptions.CultureInvariant)]
    private static partial Regex GetBrushRegex();

    [Fact]
    public void ServerCsproj_UsesSharedStableReleaseVersion()
    {
        var csprojDoc = XDocument.Load(ServerFile("DiagSpan.Server.csproj"));
        Assert.Null(csprojDoc.Descendants("Version").FirstOrDefault());
        Assert.Null(csprojDoc.Descendants("InformationalVersion").FirstOrDefault());

        var propsDoc = XDocument.Load(Path.Combine(FindRepoRoot(), "Directory.Build.props"));
        var version = propsDoc.Descendants("Version").FirstOrDefault()?.Value?.Trim();
        var infoVersion = propsDoc.Descendants("InformationalVersion").FirstOrDefault()?.Value?.Trim();

        Assert.Equal("0.2.0", version);
        Assert.Equal(version, infoVersion);
        Assert.Equal("0.2.0.0", propsDoc.Descendants("FileVersion").Single().Value);
        Assert.Equal("0.2.0.0", propsDoc.Descendants("AssemblyVersion").Single().Value);
    }

    [Fact]
    public void McpSettingsWindow_Xaml_DefinesTieredPermissionSwitchesUncheckedByDefault_AndPerSessionCapabilities()
    {
        var doc = XDocument.Load(ServerFile("McpSettingsWindow.xaml"));
        var expectedCheckBoxes = new[]
        {
            "ScopeIdentityCheckBox",
            "ScopeEventsCheckBox",
            "ScopeSecurityEventsCheckBox",
            "ScopeProcessArgumentsCheckBox",
            "ScopeNetworkCheckBox",
            "ScopeSystemInfoCheckBox",
            "ScopeRefreshCheckBox",
            "ScopeConnectivityCheckBox",
            "AllowAuditCheckBox",
            "AllowAuditDetailCheckBox",
        };

        foreach (var name in expectedCheckBoxes)
        {
            var cb = FindByName(doc, name);
            Assert.NotNull(cb);
            Assert.Equal(WpfNs + "CheckBox", cb!.Name);

            var isCheckedAttr = cb.Attribute("IsChecked")?.Value;
            Assert.False(
                string.Equals(isCheckedAttr, "True", StringComparison.OrdinalIgnoreCase),
                $"{name} must default to unchecked in XAML.");
        }

        // Session template must show per-session authorizable scopes while preserving existing bindings.
        var sessionsItems = FindByName(doc, "SessionsItemsControl");
        Assert.NotNull(sessionsItems);
        var templateXml = sessionsItems!.ToString();
        Assert.Contains("AuthorizedScopesSummary", templateXml, StringComparison.Ordinal);
        Assert.Contains("DisplayName", templateXml, StringComparison.Ordinal);
        Assert.Contains("OpaqueDeviceId", templateXml, StringComparison.Ordinal);

        // Preserve existing listen mode & HTTPS cert controls.
        Assert.NotNull(FindByName(doc, "ModeLoopbackIPv4Radio"));
        Assert.NotNull(FindByName(doc, "ModeLoopbackIPv6Radio"));
        Assert.NotNull(FindByName(doc, "ModeLanRemoteRadio"));
        Assert.NotNull(FindByName(doc, "LanListenIpComboBox"));
        Assert.NotNull(FindByName(doc, "AllowedClientIpTextBox"));
        Assert.NotNull(FindByName(doc, "HttpsCertComboBox"));
        Assert.NotNull(FindByName(doc, "ModeLanHttpRadio"));
        Assert.NotNull(FindByName(doc, "LanHttpWarning"));
    }

    [Fact]
    public void McpSettingsWindow_CodeBehind_SupportsTieredScopes_StopClear_PeerAllowlist_AndConsentGate()
    {
        var code = File.ReadAllText(ServerFile("McpSettingsWindow.xaml.cs"));

        // Tiered scopes from Shared.md DiagnosticScopes + AllowAudit / AllowAuditDetail.
        Assert.Contains("DiagnosticScopes.None", code, StringComparison.Ordinal);
        Assert.Contains("DiagnosticScopes.Identity", code, StringComparison.Ordinal);
        Assert.Contains("DiagnosticScopes.Events", code, StringComparison.Ordinal);
        Assert.Contains("DiagnosticScopes.Network", code, StringComparison.Ordinal);
        Assert.Contains("DiagnosticScopes.SystemInfo", code, StringComparison.Ordinal);
        Assert.Contains("DiagnosticScopes.Refresh", code, StringComparison.Ordinal);
        Assert.Contains("DiagnosticScopes.Connectivity", code, StringComparison.Ordinal);
        Assert.Contains("AllowAudit", code, StringComparison.Ordinal);
        Assert.Contains("AllowAuditDetail", code, StringComparison.Ordinal);

        // Clear tiered permission toggles on stop / reset.
        Assert.Contains("ClearPermissionSelections", code, StringComparison.Ordinal);

        // Per-session capabilities from SystemOverview.Details.
        Assert.Contains("Details", code, StringComparison.Ordinal);
        Assert.Contains("ProbeAliases", code, StringComparison.Ordinal);

        // Edge peer allowlist (comma list + narrow CIDR) while keeping HTTPS cert and remote consent gate.
        Assert.Contains("PeerAllowlist.IsValid", code, StringComparison.Ordinal);
        Assert.Contains("FindMatchingHttpsCertificates", code, StringComparison.Ordinal);
        Assert.Contains("McpSessionGrant.GetSelectableOnlineSessions", code, StringComparison.Ordinal);
        Assert.Contains("requireRemoteConsent", code, StringComparison.Ordinal);
    }

    [Fact]
    public void MainWindow_Xaml_AddsRequestAuditButton_AndPreservesStorageAndContextMenu()
    {
        var doc = XDocument.Load(ServerFile("MainWindow.xaml"));

        var auditButton = FindByName(doc, "RequestAuditButton");
        Assert.NotNull(auditButton);
        Assert.Equal(WpfNs + "Button", auditButton!.Name);
        Assert.Equal("OnRequestAuditClick", auditButton.Attribute("Click")?.Value);

        // Existing buttons and right-click context menu must remain intact.
        Assert.NotNull(FindByName(doc, "StorageSettingsButton"));
        Assert.NotNull(FindByName(doc, "McpSettingsButton"));
        var deviceList = FindByName(doc, "DeviceListBox");
        Assert.NotNull(deviceList);
        Assert.Equal("OnDeviceListPreviewRightMouseDown", deviceList!.Attribute("PreviewMouseRightButtonDown")?.Value);
        Assert.Equal("OnDeviceListContextMenuOpening", deviceList.Attribute("ContextMenuOpening")?.Value);

        Assert.NotNull(FindByName(doc, "DeviceContextMenu"));
        Assert.NotNull(FindByName(doc, "MenuRenameItem"));
        Assert.NotNull(FindByName(doc, "MenuCopyRealNameItem"));
        Assert.NotNull(FindByName(doc, "MenuCopyIpItem"));
        Assert.NotNull(FindByName(doc, "MenuRefreshItem"));
        Assert.NotNull(FindByName(doc, "MenuDisconnectItem"));
        Assert.NotNull(FindByName(doc, "MenuDeleteRevokeItem"));
    }

    [Fact]
    public void MainWindow_CodeBehind_WiresSharedJournal_Refresh_Check_Allowlist_AndDisposal()
    {
        var code = File.ReadAllText(ServerFile("MainWindow.xaml.cs"));

        // Shared RequestJournal passed to both DiagSpanServerOptions and McpHostOptions.
        Assert.Contains("RequestJournal", code, StringComparison.Ordinal);
        Assert.Contains("Journal =", code, StringComparison.Ordinal);

        // Wire Refresh & Check delegates to DiagSpanTlsServer methods per Shared.md, guarded by active grant.
        Assert.Contains("Refresh =", code, StringComparison.Ordinal);
        Assert.Contains("RefreshForMcpAsync", code, StringComparison.Ordinal);
        Assert.Contains("Check =", code, StringComparison.Ordinal);
        Assert.Contains("CheckForMcpAsync", code, StringComparison.Ordinal);
        Assert.Contains("runGrant.TryGetAuthorizedSession", code, StringComparison.Ordinal);

        // Tiered MCP options wired to McpHostOptions.
        Assert.Contains("AllowedScopes =", code, StringComparison.Ordinal);
        Assert.Contains("AllowAudit =", code, StringComparison.Ordinal);
        Assert.Contains("AllowAuditDetail =", code, StringComparison.Ordinal);

        // Edge AllowedPeerIpv4 mutually exclusive with AllowedRemoteAddress, keeping HTTPS cert check.
        Assert.Contains("AllowedPeerIpv4 =", code, StringComparison.Ordinal);
        Assert.Contains("AllowedRemoteAddress = null", code, StringComparison.Ordinal);
        Assert.Contains("PeerAllowlist.IsValid", code, StringComparison.Ordinal);
        Assert.Contains("TryAcquireValidHttpsCertificate", code, StringComparison.Ordinal);

        // Opens RequestAuditWindow and disposes journal cleanly on shutdown.
        Assert.Contains("new RequestAuditWindow", code, StringComparison.Ordinal);
        Assert.Contains("DisposeAsync", code, StringComparison.Ordinal);

        // Must never expose offline/stored devices to McpHost or block WPF thread.
        Assert.Contains("runGrant.GetAuthorizedSessions(sessionManager)", code, StringComparison.Ordinal);
        Assert.DoesNotContain(".GetAwaiter().GetResult()", code, StringComparison.Ordinal);
    }

    [Fact]
    public void RequestAuditWindow_Xaml_IsBilingualThemeAware_WithFilters_DetailCopy_DroppedStats_AndConfig()
    {
        var xamlPath = ServerFile("RequestAuditWindow.xaml");
        Assert.True(File.Exists(xamlPath), "RequestAuditWindow.xaml must exist.");

        var doc = XDocument.Load(xamlPath);
        var root = doc.Root!;
        Assert.Equal("{DynamicResource AppBackgroundBrush}", root.Attribute("Background")?.Value);
        Assert.Equal("{DynamicResource TextPrimaryBrush}", root.Attribute("Foreground")?.Value);
        Assert.Equal("{DynamicResource DialogAuditTitle}", root.Attribute("Title")?.Value);

        // Filter controls: time, direction, result, method, device.
        Assert.NotNull(FindByName(doc, "AuditTimeRangeComboBox"));
        Assert.NotNull(FindByName(doc, "AuditStartTimeTextBox"));
        Assert.NotNull(FindByName(doc, "AuditEndTimeTextBox"));
        Assert.NotNull(FindByName(doc, "AuditDirectionComboBox"));
        Assert.NotNull(FindByName(doc, "AuditResultComboBox"));
        Assert.NotNull(FindByName(doc, "AuditMethodTextBox"));
        Assert.NotNull(FindByName(doc, "AuditDeviceTextBox"));
        Assert.NotNull(FindByName(doc, "RefreshAuditButton"));
        Assert.NotNull(FindByName(doc, "ClearAuditFiltersButton"));

        // Summary list, dropped count, selectable detail textbox, and copy button.
        Assert.NotNull(FindByName(doc, "AuditSummaryCountTextBlock"));
        Assert.NotNull(FindByName(doc, "AuditDroppedCountTextBlock"));
        Assert.NotNull(FindByName(doc, "AuditEntriesListBox"));

        var detailBox = FindByName(doc, "AuditDetailTextBox");
        Assert.NotNull(detailBox);
        Assert.Equal(WpfNs + "TextBox", detailBox!.Name);
        Assert.Equal("True", detailBox.Attribute("IsReadOnly")?.Value);
        Assert.NotNull(FindByName(doc, "CopyAuditDetailButton"));

        // Retention & directory configuration controls.
        Assert.NotNull(FindByName(doc, "AuditDirectoryTextBox"));
        Assert.NotNull(FindByName(doc, "BrowseAuditDirectoryButton"));
        Assert.NotNull(FindByName(doc, "ResetAuditDirectoryButton"));
        Assert.NotNull(FindByName(doc, "AuditRetentionDaysTextBox"));
        Assert.NotNull(FindByName(doc, "AuditMaxSizeMbTextBox"));
        Assert.NotNull(FindByName(doc, "ApplyAuditConfigButton"));
    }

    [Fact]
    public void RequestAuditWindow_CodeBehind_ImplementsNonBlockingRefresh_Filtering_DetailFormatting_AndConfig()
    {
        var csPath = ServerFile("RequestAuditWindow.xaml.cs");
        Assert.True(File.Exists(csPath), "RequestAuditWindow.xaml.cs must exist.");

        var code = File.ReadAllText(csPath);
        Assert.Contains("RequestTrace", code, StringComparison.Ordinal);
        Assert.Contains("DroppedCount", code, StringComparison.Ordinal);
        Assert.Contains("host_to_client", code, StringComparison.Ordinal);
        Assert.Contains("client_to_host", code, StringComparison.Ordinal);
        Assert.Contains("mcp_inbound", code, StringComparison.Ordinal);
        Assert.Contains("Task.Run", code, StringComparison.Ordinal);
        Assert.Contains("Clipboard.SetText", code, StringComparison.Ordinal);
        Assert.Contains("RequestId", code, StringComparison.Ordinal);
        Assert.Contains("Parameters", code, StringComparison.Ordinal);
        Assert.Contains("AuthIdentity", code, StringComparison.Ordinal);
        Assert.DoesNotContain(".GetAwaiter().GetResult()", code, StringComparison.Ordinal);
    }

    [Fact]
    public void AuditDirectoryAndSettingsServices_UseRestrictedSubdirectoryUnderLocalAppData()
    {
        var envCode = File.ReadAllText(ServerFile("Services", "ServerEnvironmentServices.cs"));
        Assert.Contains("GetDefaultAuditDirectory", envCode, StringComparison.Ordinal);
        Assert.Contains("EnsureRestrictedAuditDirectory", envCode, StringComparison.Ordinal);
        Assert.Contains("SetAccessRuleProtection", envCode, StringComparison.Ordinal);
        Assert.Contains("ReparsePoint", envCode, StringComparison.Ordinal);

        var settingsPath = ServerFile("Services", "AuditJournalSettings.cs");
        Assert.True(File.Exists(settingsPath), "Services/AuditJournalSettings.cs must exist.");
        var settingsCode = File.ReadAllText(settingsPath);
        Assert.Contains("RetentionDays", settingsCode, StringComparison.Ordinal);
        Assert.Contains("MaxBytes", settingsCode, StringComparison.Ordinal);
        Assert.Contains("104857600", settingsCode.Replace("_", string.Empty, StringComparison.Ordinal), StringComparison.Ordinal);
    }

    [Fact]
    public void Resources_HaveStrictBilingualAndThemeParity_AndAllXamlAndCodeKeysResolve()
    {
        var zhStrings = LoadResourceDictionaryKeys(ServerFile("Resources", "Strings.zh-CN.xaml"));
        var enStrings = LoadResourceDictionaryKeys(ServerFile("Resources", "Strings.en-US.xaml"));
        var lightTheme = LoadResourceDictionaryKeys(ServerFile("Resources", "Theme.Light.xaml"));
        var darkTheme = LoadResourceDictionaryKeys(ServerFile("Resources", "Theme.Dark.xaml"));

        var missingInEn = zhStrings.Keys.Except(enStrings.Keys, StringComparer.Ordinal).ToList();
        var missingInZh = enStrings.Keys.Except(zhStrings.Keys, StringComparer.Ordinal).ToList();
        Assert.Empty(missingInEn);
        Assert.Empty(missingInZh);

        var missingInDark = lightTheme.Keys.Except(darkTheme.Keys, StringComparer.Ordinal).ToList();
        var missingInLight = darkTheme.Keys.Except(lightTheme.Keys, StringComparer.Ordinal).ToList();
        Assert.Empty(missingInDark);
        Assert.Empty(missingInLight);

        // Updated beta.3 wording for peer allowlist (no longer single-IP-only).
        Assert.Contains("CIDR", zhStrings["LabelMcpAllowedClientIp"], StringComparison.OrdinalIgnoreCase);
        Assert.Contains("CIDR", enStrings["LabelMcpAllowedClientIp"], StringComparison.OrdinalIgnoreCase);
        Assert.Contains("CIDR", zhStrings["McpLanRemoteWarning"], StringComparison.OrdinalIgnoreCase);
        Assert.Contains("CIDR", enStrings["McpLanRemoteWarning"], StringComparison.OrdinalIgnoreCase);

        var allValidResourceKeys = new HashSet<string>(zhStrings.Keys, StringComparer.Ordinal);
        allValidResourceKeys.UnionWith(lightTheme.Keys);

        var xamlFiles = new[]
        {
            ServerFile("MainWindow.xaml"),
            ServerFile("McpSettingsWindow.xaml"),
            ServerFile("RequestAuditWindow.xaml"),
        };

        foreach (var xamlFile in xamlFiles)
        {
            Assert.True(File.Exists(xamlFile), $"Expected XAML file missing: {Path.GetFileName(xamlFile)}");
            var doc = XDocument.Load(xamlFile);
            var referencedKeys = ExtractDynamicResourceKeys(doc);
            var unresolved = referencedKeys.Except(allValidResourceKeys, StringComparer.Ordinal).ToList();
            Assert.True(
                unresolved.Count == 0,
                $"Unresolved DynamicResource keys in {Path.GetFileName(xamlFile)}: {string.Join(", ", unresolved)}");

            // Every XAML event handler attribute must exist in matching code-behind.
            var csPath = xamlFile + ".cs";
            var csCode = File.ReadAllText(csPath);
            var handlerAttributes = new[]
            {
                "Click",
                "SelectionChanged",
                "TextChanged",
                "Opened",
                "Closed",
                "PreviewMouseRightButtonDown",
                "ContextMenuOpening",
                "MouseDoubleClick",
                "KeyDown",
            };

            foreach (var el in doc.Descendants())
            {
                foreach (var handlerAttr in handlerAttributes)
                {
                    var handlerName = el.Attribute(handlerAttr)?.Value;
                    if (!string.IsNullOrWhiteSpace(handlerName))
                    {
                        Assert.Contains(
                            $" {handlerName}(",
                            csCode,
                            StringComparison.Ordinal);
                    }
                }
            }
        }

        // Verify all GetStr("...") and GetBrush("...") calls across server code-behind files resolve cleanly.
        var csFiles = new[]
        {
            ServerFile("MainWindow.xaml.cs"),
            ServerFile("McpSettingsWindow.xaml.cs"),
            ServerFile("RequestAuditWindow.xaml.cs"),
        };

        foreach (var csFile in csFiles)
        {
            var code = File.ReadAllText(csFile);
            foreach (Match m in GetStrRegex().Matches(code))
            {
                var key = m.Groups[1].Value;
                Assert.True(
                    zhStrings.ContainsKey(key),
                    $"GetStr(\"{key}\") in {Path.GetFileName(csFile)} not found in Strings.zh-CN.xaml");
            }

            foreach (Match m in GetBrushRegex().Matches(code))
            {
                var key = m.Groups[1].Value;
                Assert.True(
                    lightTheme.ContainsKey(key),
                    $"GetBrush(\"{key}\") in {Path.GetFileName(csFile)} not found in Theme.Light.xaml");
            }
        }
    }
}
