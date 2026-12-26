using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Transport;

namespace DiagSpan.Mcp;

internal static class McpDetailPolicyBridge
{
    public static DiagnosticDetails? Project(DiagnosticDetails? details, DiagnosticScopes allowed)
        => DetailPolicy.Project(details, allowed);

    public static string? Redact(string? text)
        => DetailPolicy.Redact(text);
}

internal static partial class DetailsSanitizer
{
    private const string StatusAvailable = "Available";
    private const string StatusUnavailable = "Unavailable";

    private const int MaxAdapters = 64;
    private const int MaxDnsServersPerAdapter = 16;
    private const int MaxRoutes = 128;
    private const int MaxConnections = 256;
    private const int MaxListeners = 256;
    private const int MaxFirewallProfiles = 16;
    private const int MaxServices = 512;
    private const int MaxDisks = 64;
    private const int MaxHotfixes = 10;
    private const int MaxPerCoreEntries = 256;
    private const int MaxEventMessageBytes = 2048;
    private const int MaxEventScanCount = 2000;

    public static McpNetworkDiagnosticsResult SanitizeNetworkDiagnostics(
        string deviceId,
        DateTimeOffset? collectedAtUtc,
        NetworkDetails? net,
        bool includeConnections,
        bool includeRoutes,
        bool includeStatistics)
    {
        var truncated = net?.Truncated ?? false;

        var adapters = SanitizeAdapters(net?.Adapters, ref truncated);
        var stats = includeStatistics ? SanitizeAdapterStatistics(net?.AdapterStatistics, ref truncated) : null;
        var routes = includeRoutes ? SanitizeRoutes(net?.Routes, ref truncated) : null;
        var connections = includeConnections ? SanitizeTcpConnections(net?.TcpConnections, ref truncated) : null;
        var listeners = includeConnections ? SanitizeTcpListeners(net?.Listeners, ref truncated) : null;
        var firewalls = SanitizeFirewallProfiles(net?.FirewallProfiles, ref truncated);
        var wifi = SanitizeWifi(net?.Wifi);

        var anyAvailable = net is not null
            && (adapters.Status == StatusAvailable
                || firewalls.Status == StatusAvailable
                || wifi.Status == StatusAvailable
                || stats?.Status == StatusAvailable
                || routes?.Status == StatusAvailable
                || connections?.Status == StatusAvailable
                || listeners?.Status == StatusAvailable);

        return new McpNetworkDiagnosticsResult(
            DeviceId: deviceId,
            CollectedAtUtc: OverviewSanitizer.SanitizeCollectedAtUtc(collectedAtUtc),
            Status: anyAvailable ? StatusAvailable : StatusUnavailable,
            Adapters: adapters,
            AdapterStatistics: stats,
            Routes: routes,
            TcpConnections: connections,
            Listeners: listeners,
            FirewallProfiles: firewalls,
            Wifi: wifi,
            Truncated: truncated);
    }

    public static McpSystemDiagnosticsResult SanitizeSystemDiagnostics(
        string deviceId,
        DateTimeOffset? collectedAtUtc,
        SystemDetails? sys,
        int maxProcesses,
        bool includeHotfixes, bool includeCommandLine = false)
    {
        var truncated = sys?.Truncated ?? false;

        var processes = SanitizeProcesses(sys?.Processes, maxProcesses, includeCommandLine, ref truncated);
        var services = SanitizeServices(sys?.Services, ref truncated);
        var cpu = SanitizeCpu(sys?.Cpu, ref truncated);
        var memory = SanitizeMemory(sys?.Memory);
        var disks = SanitizeDisks(sys?.Disks, ref truncated);
        var os = SanitizeOs(sys?.Os, includeHotfixes, ref truncated);
        var bugcheck = SanitizeBugCheck(sys?.BugCheck);

        var anyAvailable = sys is not null
            && (processes.Status == StatusAvailable
                || services.Status == StatusAvailable
                || cpu.Status == StatusAvailable
                || memory.Status == StatusAvailable
                || disks.Status == StatusAvailable
                || os.Status == StatusAvailable
                || bugcheck.Status == StatusAvailable);

        return new McpSystemDiagnosticsResult(
            DeviceId: deviceId,
            CollectedAtUtc: OverviewSanitizer.SanitizeCollectedAtUtc(collectedAtUtc),
            Status: anyAvailable ? StatusAvailable : StatusUnavailable,
            Processes: processes,
            Services: services,
            Cpu: cpu,
            Memory: memory,
            Disks: disks,
            Os: os,
            Bugcheck: bugcheck,
            Truncated: truncated);
    }

    public static (List<NormalizedEvent> Events, bool SourceTruncated) SanitizeAndSortEvents(
        DiagnosticEvent[]? rawEvents,
        bool sourceTruncated, bool securityOnly = false)
    {
        var list = new List<NormalizedEvent>();
        var truncated = sourceTruncated;

        if (rawEvents is null)
        {
            return (list, truncated);
        }

        var scanned = 0;
        foreach (var raw in rawEvents)
        {
            if (scanned >= MaxEventScanCount)
            {
                truncated = true;
                break;
            }

            scanned++;
            if (raw is null || raw.EventId < 0)
            {
                continue;
            }

            var normalizedLog = securityOnly ? (IsSecurityEventLogName(raw.LogName) ? "Security" : null)
                : NormalizeAllowedEventLogName(raw.LogName);
            if (normalizedLog is null)
            {
                // Do not mix separately authorized Security data into ordinary queries.
                continue;
            }

            var timeIso = OverviewSanitizer.SanitizeCollectedAtUtc(raw.TimeCreated);
            if (timeIso is null)
            {
                continue;
            }

            var normalizedLevel = NormalizeEventLevel(raw.Level);
            if (normalizedLevel is null)
            {
                continue;
            }

            var provider = SanitizeRedactedText(raw.ProviderName, maxChars: 256, allowNewlines: false);
            if (string.IsNullOrWhiteSpace(provider))
            {
                continue;
            }

            var message = SanitizeEventMessage(raw.Message);
            var taskCategory = SanitizeRedactedText(raw.TaskCategory, maxChars: 128, allowNewlines: false);

            var dto = new McpDiagnosticEvent(
                LogName: normalizedLog,
                EventRecordId: raw.EventRecordId,
                TimeCreated: timeIso,
                ProviderName: provider,
                Level: normalizedLevel,
                EventId: raw.EventId,
                Message: message,
                TaskCategory: taskCategory);

            list.Add(new NormalizedEvent(dto, raw.TimeCreated.ToUniversalTime()));
        }

        list.Sort(static (a, b) =>
        {
            var cmp = b.TimeCreatedUtc.CompareTo(a.TimeCreatedUtc);
            if (cmp != 0) return cmp;
            cmp = b.Event.EventRecordId.CompareTo(a.Event.EventRecordId);
            if (cmp != 0) return cmp;
            cmp = string.CompareOrdinal(a.Event.LogName, b.Event.LogName);
            if (cmp != 0) return cmp;
            return a.Event.EventId.CompareTo(b.Event.EventId);
        });

        return (list, truncated);
    }

    public static IReadOnlyList<McpConnectivityProbeResult> SanitizeProbeResults(
        ProbeResult[] rawResults,
        HashSet<string> allowedTargets,
        HashSet<string> allowedMethods,
        int maxCount)
    {
        var results = new List<McpConnectivityProbeResult>(Math.Min(rawResults.Length, maxCount));
        foreach (var raw in rawResults)
        {
            if (results.Count >= maxCount)
            {
                break;
            }

            if (raw is null)
            {
                continue;
            }

            if (!allowedTargets.TryGetValue(raw.Target ?? string.Empty, out var canonicalTarget))
            {
                continue;
            }

            var canonicalMethod = NormalizeProbeMethod(raw.Method);
            if (canonicalMethod is null || !allowedMethods.Contains(canonicalMethod))
            {
                continue;
            }

            long? latency = raw.LatencyMs is >= 0 and <= 600_000 ? raw.LatencyMs : null;
            var errorCode = SanitizeSafeCode(raw.ErrorCode, 64);
            var checkedAt = OverviewSanitizer.SanitizeCollectedAtUtc(raw.CheckedAtUtc);

            results.Add(new McpConnectivityProbeResult(
                Target: canonicalTarget,
                Method: canonicalMethod,
                Success: raw.Success,
                LatencyMs: latency,
                ErrorCode: errorCode,
                CheckedAtUtc: checkedAt));
        }

        return results;
    }

    public static string? NormalizeAllowedEventLogName(string? logName)
    {
        if (string.IsNullOrWhiteSpace(logName))
        {
            return null;
        }

        var trimmed = logName.Trim();
        if (string.Equals(trimmed, "System", StringComparison.OrdinalIgnoreCase))
        {
            return "System";
        }

        if (string.Equals(trimmed, "Application", StringComparison.OrdinalIgnoreCase))
        {
            return "Application";
        }

        return null;
    }

    public static bool IsSecurityEventLogName(string? logName)
        => !string.IsNullOrWhiteSpace(logName)
            && string.Equals(logName.Trim(), "Security", StringComparison.OrdinalIgnoreCase);

    public static string? NormalizeEventLevel(string? level)
    {
        if (string.IsNullOrWhiteSpace(level))
        {
            return null;
        }

        return level.Trim().ToUpperInvariant() switch
        {
            "CRITICAL" => "Critical",
            "ERROR" => "Error",
            "WARNING" => "Warning",
            "INFORMATION" or "INFO" => "Information",
            "VERBOSE" => "Verbose",
            _ => null,
        };
    }

    public static string? NormalizeProbeMethod(string? method)
    {
        if (string.IsNullOrWhiteSpace(method))
        {
            return null;
        }

        return method.Trim().ToUpperInvariant() switch
        {
            "ICMP" => "ICMP",
            "DNS" => "DNS",
            "TCP" => "TCP",
            _ => null,
        };
    }

    public static bool IsValidProbeAlias(string? alias)
    {
        if (string.IsNullOrWhiteSpace(alias) || alias.Length > 64)
        {
            return false;
        }

        if (!ProbeAliasRegex().IsMatch(alias))
        {
            return false;
        }

        // Explicitly reject raw IPv4/IPv6 literals even if dotted-quad matches alias characters.
        if (IPAddress.TryParse(alias, out _))
        {
            return false;
        }

        // Reject common localhost / domain-like arbitrary host hints if someone misconfigured.
        return !string.Equals(alias, "localhost", StringComparison.OrdinalIgnoreCase);
    }

    public static string? SanitizeHostname(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var trimmed = raw.Trim();
        if (trimmed.Length > 64 || ContainsControlCharacters(trimmed))
        {
            return null;
        }

        if (!HostnameRegex().IsMatch(trimmed))
        {
            return null;
        }

        return trimmed;
    }

    public static string? SanitizeRedactedText(string? raw, int maxChars, bool allowNewlines)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var redacted = DetailPolicy.Redact(raw);
        if (string.IsNullOrWhiteSpace(redacted))
        {
            return null;
        }

        var sb = new StringBuilder(Math.Min(redacted.Length, maxChars));
        foreach (var ch in redacted.Trim())
        {
            if (sb.Length >= maxChars)
            {
                break;
            }

            if (ch == '\r' || ch == '\n')
            {
                sb.Append(allowNewlines ? ' ' : ' ');
            }
            else if (ch == '\t')
            {
                sb.Append(' ');
            }
            else if (ch >= 0x20 && ch != 0x7F)
            {
                sb.Append(ch);
            }
        }

        var normalized = sb.ToString().Trim();
        return normalized.Length == 0 ? null : normalized;
    }

    public static string? SanitizeEventMessage(string? raw)
    {
        if (raw is null)
        {
            return null;
        }

        var redacted = DetailPolicy.Redact(raw);
        if (string.IsNullOrWhiteSpace(redacted))
        {
            return null;
        }

        var sb = new StringBuilder(Math.Min(redacted.Length, MaxEventMessageBytes));
        var utf8Bytes = 0;
        foreach (var ch in redacted.Trim())
        {
            char safeCh;
            if (ch == '\r' || ch == '\n' || ch == '\t')
            {
                safeCh = ' ';
            }
            else if (ch >= 0x20 && ch != 0x7F)
            {
                safeCh = ch;
            }
            else
            {
                continue;
            }

            var charBytes = safeCh < 0x80 ? 1 : (safeCh < 0x800 ? 2 : 3);
            if (utf8Bytes + charBytes > MaxEventMessageBytes)
            {
                break;
            }

            sb.Append(safeCh);
            utf8Bytes += charBytes;
        }

        var normalized = sb.ToString().Trim();
        return normalized.Length == 0 ? null : normalized;
    }

    public static string? SanitizeSafeCode(string? raw, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var trimmed = raw.Trim();
        if (trimmed.Length > maxLen || !SafeCodeRegex().IsMatch(trimmed))
        {
            return null;
        }

        return trimmed;
    }

    private static McpSanitizedField<IReadOnlyList<McpNetworkAdapter>> SanitizeAdapters(
        NetworkAdapterDetail[]? rawList,
        ref bool truncated)
    {
        if (rawList is null)
        {
            return new McpSanitizedField<IReadOnlyList<McpNetworkAdapter>>(null, StatusUnavailable);
        }

        var list = new List<McpNetworkAdapter>(Math.Min(rawList.Length, MaxAdapters));
        foreach (var raw in rawList)
        {
            if (raw is null) continue;
            if (list.Count >= MaxAdapters)
            {
                truncated = true;
                break;
            }

            List<string>? dnsList = null;
            if (raw.DnsServers is not null)
            {
                dnsList = new List<string>(Math.Min(raw.DnsServers.Length, MaxDnsServersPerAdapter));
                foreach (var dns in raw.DnsServers)
                {
                    if (dnsList.Count >= MaxDnsServersPerAdapter)
                    {
                        truncated = true;
                        break;
                    }

                    var safeDns = DetailPolicy.SanitizeIpAddress(dns, ipv4Only: false);
                    if (safeDns is not null)
                    {
                        dnsList.Add(safeDns);
                    }
                }
            }

            list.Add(new McpNetworkAdapter(
                Name: SanitizeRedactedText(raw.Name, 128, allowNewlines: false),
                InterfaceIndex: raw.InterfaceIndex is >= 0 ? raw.InterfaceIndex : null,
                Status: SanitizeRedactedText(raw.Status, 32, allowNewlines: false),
                LinkSpeedMbps: SanitizeNonNegativeDouble(raw.LinkSpeedMbps),
                MacAddress: DetailPolicy.SanitizeMacAddress(raw.MacAddress),
                Ipv4Address: DetailPolicy.SanitizeIpAddress(raw.Ipv4Address, ipv4Only: true),
                SubnetMask: DetailPolicy.SanitizeIpAddress(raw.SubnetMask, ipv4Only: true),
                DefaultGateway: DetailPolicy.SanitizeIpAddress(raw.DefaultGateway, ipv4Only: false),
                DnsServers: dnsList,
                DhcpEnabled: raw.DhcpEnabled,
                Mtu: raw.Mtu is > 0 and <= 65535 ? raw.Mtu : null));
        }

        return new McpSanitizedField<IReadOnlyList<McpNetworkAdapter>>(list, StatusAvailable);
    }

    private static McpSanitizedField<IReadOnlyList<McpNetworkAdapterStatistics>> SanitizeAdapterStatistics(
        NetworkAdapterStatisticsDetail[]? rawList,
        ref bool truncated)
    {
        if (rawList is null)
        {
            return new McpSanitizedField<IReadOnlyList<McpNetworkAdapterStatistics>>(null, StatusUnavailable);
        }

        var list = new List<McpNetworkAdapterStatistics>(Math.Min(rawList.Length, MaxAdapters));
        foreach (var raw in rawList)
        {
            if (raw is null) continue;
            if (list.Count >= MaxAdapters)
            {
                truncated = true;
                break;
            }

            list.Add(new McpNetworkAdapterStatistics(
                InterfaceIndex: raw.InterfaceIndex is >= 0 ? raw.InterfaceIndex : null,
                BytesReceivedPerSec: SanitizeNonNegativeDouble(raw.BytesReceivedPerSec),
                BytesSentPerSec: SanitizeNonNegativeDouble(raw.BytesSentPerSec),
                PacketsReceivedErrors: raw.PacketsReceivedErrors is >= 0 ? raw.PacketsReceivedErrors : null,
                PacketsOutboundErrors: raw.PacketsOutboundErrors is >= 0 ? raw.PacketsOutboundErrors : null,
                PacketsReceivedDiscards: raw.PacketsReceivedDiscards is >= 0 ? raw.PacketsReceivedDiscards : null,
                PacketsOutboundDiscards: raw.PacketsOutboundDiscards is >= 0 ? raw.PacketsOutboundDiscards : null));
        }

        return new McpSanitizedField<IReadOnlyList<McpNetworkAdapterStatistics>>(list, StatusAvailable);
    }

    private static McpSanitizedField<IReadOnlyList<McpNetworkRoute>> SanitizeRoutes(
        NetworkRouteDetail[]? rawList,
        ref bool truncated)
    {
        if (rawList is null)
        {
            return new McpSanitizedField<IReadOnlyList<McpNetworkRoute>>(null, StatusUnavailable);
        }

        var list = new List<McpNetworkRoute>(Math.Min(rawList.Length, MaxRoutes));
        foreach (var raw in rawList)
        {
            if (raw is null) continue;
            if (list.Count >= MaxRoutes)
            {
                truncated = true;
                break;
            }

            list.Add(new McpNetworkRoute(
                DestinationPrefix: DetailPolicy.SanitizeCidrPrefix(raw.DestinationPrefix),
                NextHop: DetailPolicy.SanitizeIpAddress(raw.NextHop, ipv4Only: false),
                InterfaceIndex: raw.InterfaceIndex is >= 0 ? raw.InterfaceIndex : null,
                RouteMetric: raw.RouteMetric is >= 0 ? raw.RouteMetric : null));
        }

        return new McpSanitizedField<IReadOnlyList<McpNetworkRoute>>(list, StatusAvailable);
    }

    private static McpSanitizedField<IReadOnlyList<McpTcpConnection>> SanitizeTcpConnections(
        TcpConnectionDetail[]? rawList,
        ref bool truncated)
    {
        if (rawList is null)
        {
            return new McpSanitizedField<IReadOnlyList<McpTcpConnection>>(null, StatusUnavailable);
        }

        var list = new List<McpTcpConnection>(Math.Min(rawList.Length, MaxConnections));
        foreach (var raw in rawList)
        {
            if (raw is null) continue;
            if (list.Count >= MaxConnections)
            {
                truncated = true;
                break;
            }

            list.Add(new McpTcpConnection(
                LocalAddress: DetailPolicy.SanitizeIpAddress(raw.LocalAddress, ipv4Only: false),
                LocalPort: raw.LocalPort is >= 0 and <= 65535 ? raw.LocalPort : null,
                RemoteAddress: DetailPolicy.SanitizeIpAddress(raw.RemoteAddress, ipv4Only: false),
                RemotePort: raw.RemotePort is >= 0 and <= 65535 ? raw.RemotePort : null,
                State: SanitizeRedactedText(raw.State, 32, allowNewlines: false),
                OwningPid: raw.OwningPid is >= 0 ? raw.OwningPid : null));
        }

        return new McpSanitizedField<IReadOnlyList<McpTcpConnection>>(list, StatusAvailable);
    }

    private static McpSanitizedField<IReadOnlyList<McpTcpListener>> SanitizeTcpListeners(
        TcpListenerDetail[]? rawList,
        ref bool truncated)
    {
        if (rawList is null)
        {
            return new McpSanitizedField<IReadOnlyList<McpTcpListener>>(null, StatusUnavailable);
        }

        var list = new List<McpTcpListener>(Math.Min(rawList.Length, MaxListeners));
        foreach (var raw in rawList)
        {
            if (raw is null) continue;
            if (list.Count >= MaxListeners)
            {
                truncated = true;
                break;
            }

            list.Add(new McpTcpListener(
                LocalAddress: DetailPolicy.SanitizeIpAddress(raw.LocalAddress, ipv4Only: false),
                LocalPort: raw.LocalPort is >= 0 and <= 65535 ? raw.LocalPort : null,
                OwningPid: raw.OwningPid is >= 0 ? raw.OwningPid : null));
        }

        return new McpSanitizedField<IReadOnlyList<McpTcpListener>>(list, StatusAvailable);
    }

    private static McpSanitizedField<IReadOnlyList<McpFirewallProfile>> SanitizeFirewallProfiles(
        FirewallProfileDetail[]? rawList,
        ref bool truncated)
    {
        if (rawList is null)
        {
            return new McpSanitizedField<IReadOnlyList<McpFirewallProfile>>(null, StatusUnavailable);
        }

        var list = new List<McpFirewallProfile>(Math.Min(rawList.Length, MaxFirewallProfiles));
        foreach (var raw in rawList)
        {
            if (raw is null) continue;
            if (list.Count >= MaxFirewallProfiles)
            {
                truncated = true;
                break;
            }

            list.Add(new McpFirewallProfile(
                Name: SanitizeRedactedText(raw.Name, 32, allowNewlines: false),
                Enabled: raw.Enabled,
                DefaultInboundAction: SanitizeRedactedText(raw.DefaultInboundAction, 32, allowNewlines: false)));
        }

        return new McpSanitizedField<IReadOnlyList<McpFirewallProfile>>(list, StatusAvailable);
    }

    private static McpSanitizedField<McpWifiDetails> SanitizeWifi(WifiDetails? raw)
    {
        if (raw is null)
        {
            return new McpSanitizedField<McpWifiDetails>(null, StatusUnavailable);
        }

        var ssid = SanitizeRedactedText(raw.Ssid, 64, allowNewlines: false);
        int? signal = raw.SignalQualityPercent is >= 0 and <= 100 ? raw.SignalQualityPercent : null;
        var band = SanitizeRedactedText(raw.Band, 32, allowNewlines: false);
        int? channel = raw.Channel is >= 1 and <= 200 ? raw.Channel : null;

        if (ssid is null && signal is null && band is null && channel is null)
        {
            return new McpSanitizedField<McpWifiDetails>(null, StatusUnavailable);
        }

        return new McpSanitizedField<McpWifiDetails>(new McpWifiDetails(ssid, signal, band, channel), StatusAvailable);
    }

    private static McpSanitizedField<IReadOnlyList<McpProcessDetail>> SanitizeProcesses(
        ProcessDetail[]? rawList,
        int maxProcesses,
        bool includeCommandLine,
        ref bool truncated)
    {
        if (rawList is null)
        {
            return new McpSanitizedField<IReadOnlyList<McpProcessDetail>>(null, StatusUnavailable);
        }

        var list = new List<McpProcessDetail>(Math.Min(rawList.Length, maxProcesses));
        foreach (var raw in rawList)
        {
            if (raw is null) continue;
            if (list.Count >= maxProcesses)
            {
                truncated = true;
                break;
            }

            var args = includeCommandLine ? SensitiveDiagnostics.ArgumentSummary(raw.SanitizedArguments) : null;
            list.Add(new McpProcessDetail(
                Pid: raw.Pid is >= 0 ? raw.Pid : null,
                Name: SanitizeRedactedText(raw.Name, 128, allowNewlines: false),
                CpuPercent: SanitizePercentDouble(raw.CpuPercent),
                WorkingSetBytes: raw.WorkingSetBytes is >= 0 ? raw.WorkingSetBytes : null,
                StartTime: OverviewSanitizer.SanitizeCollectedAtUtc(raw.StartTime),
                CommandLine: !includeCommandLine ? null : new McpSanitizedField<string>(
                    args is null ? null : $"{raw.Name} {args}".Trim(), args is null ? StatusUnavailable : StatusAvailable)));
        }

        return new McpSanitizedField<IReadOnlyList<McpProcessDetail>>(list, StatusAvailable);
    }

    private static McpSanitizedField<IReadOnlyList<McpServiceDetail>> SanitizeServices(
        ServiceDetail[]? rawList,
        ref bool truncated)
    {
        if (rawList is null)
        {
            return new McpSanitizedField<IReadOnlyList<McpServiceDetail>>(null, StatusUnavailable);
        }

        var list = new List<McpServiceDetail>(Math.Min(rawList.Length, MaxServices));
        foreach (var raw in rawList)
        {
            if (raw is null) continue;
            if (list.Count >= MaxServices)
            {
                truncated = true;
                break;
            }

            list.Add(new McpServiceDetail(
                Name: SanitizeRedactedText(raw.Name, 128, allowNewlines: false),
                DisplayName: SanitizeRedactedText(raw.DisplayName, 256, allowNewlines: false),
                Status: SanitizeRedactedText(raw.Status, 32, allowNewlines: false),
                StartType: SanitizeRedactedText(raw.StartType, 32, allowNewlines: false)));
        }

        return new McpSanitizedField<IReadOnlyList<McpServiceDetail>>(list, StatusAvailable);
    }

    private static McpSanitizedField<McpCpuDetails> SanitizeCpu(CpuDetails? raw, ref bool truncated)
    {
        if (raw is null)
        {
            return new McpSanitizedField<McpCpuDetails>(null, StatusUnavailable);
        }

        var usage = SanitizePercentDouble(raw.UsagePercent);
        int? cores = raw.LogicalProcessorCount is > 0 and <= 1024 ? raw.LogicalProcessorCount : null;
        List<double>? perCore = null;
        if (raw.PerCoreUsagePercent is not null)
        {
            perCore = new List<double>(Math.Min(raw.PerCoreUsagePercent.Length, MaxPerCoreEntries));
            foreach (var v in raw.PerCoreUsagePercent)
            {
                if (perCore.Count >= MaxPerCoreEntries)
                {
                    truncated = true;
                    break;
                }

                var safeV = SanitizePercentDouble(v);
                if (safeV.HasValue)
                {
                    perCore.Add(safeV.Value);
                }
            }
        }

        if (usage is null && cores is null && (perCore is null || perCore.Count == 0))
        {
            return new McpSanitizedField<McpCpuDetails>(null, StatusUnavailable);
        }

        return new McpSanitizedField<McpCpuDetails>(new McpCpuDetails(usage, cores, perCore), StatusAvailable);
    }

    private static McpSanitizedField<McpMemoryDetails> SanitizeMemory(MemoryDetails? raw)
    {
        if (raw is null)
        {
            return new McpSanitizedField<McpMemoryDetails>(null, StatusUnavailable);
        }

        long? total = raw.TotalBytes is > 0 ? raw.TotalBytes : null;
        long? avail = raw.AvailableBytes is >= 0 && (total is null || raw.AvailableBytes <= total) ? raw.AvailableBytes : null;
        long? committed = raw.CommittedBytes is >= 0 ? raw.CommittedBytes : null;
        var pages = SanitizeNonNegativeDouble(raw.PagesPerSec);

        if (total is null && avail is null && committed is null && pages is null)
        {
            return new McpSanitizedField<McpMemoryDetails>(null, StatusUnavailable);
        }

        return new McpSanitizedField<McpMemoryDetails>(new McpMemoryDetails(total, avail, committed, pages), StatusAvailable);
    }

    private static McpSanitizedField<IReadOnlyList<McpDiskDetail>> SanitizeDisks(
        DiskDetail[]? rawList,
        ref bool truncated)
    {
        if (rawList is null)
        {
            return new McpSanitizedField<IReadOnlyList<McpDiskDetail>>(null, StatusUnavailable);
        }

        var list = new List<McpDiskDetail>(Math.Min(rawList.Length, MaxDisks));
        foreach (var raw in rawList)
        {
            if (raw is null) continue;
            if (list.Count >= MaxDisks)
            {
                truncated = true;
                break;
            }

            long? total = raw.TotalBytes is > 0 ? raw.TotalBytes : null;
            long? free = raw.FreeBytes is >= 0 && (total is null || raw.FreeBytes <= total) ? raw.FreeBytes : null;

            list.Add(new McpDiskDetail(
                DriveLetter: SanitizeRedactedText(raw.DriveLetter, 16, allowNewlines: false),
                TotalBytes: total,
                FreeBytes: free,
                ReadBytesPerSec: SanitizeNonNegativeDouble(raw.ReadBytesPerSec),
                WriteBytesPerSec: SanitizeNonNegativeDouble(raw.WriteBytesPerSec),
                AvgDiskSecPerTransfer: SanitizeNonNegativeDouble(raw.AvgDiskSecPerTransfer)));
        }

        return new McpSanitizedField<IReadOnlyList<McpDiskDetail>>(list, StatusAvailable);
    }

    private static McpSanitizedField<McpOsDetails> SanitizeOs(
        OsDetails? raw,
        bool includeHotfixes,
        ref bool truncated)
    {
        if (raw is null)
        {
            return new McpSanitizedField<McpOsDetails>(null, StatusUnavailable);
        }

        var installDate = OverviewSanitizer.SanitizeCollectedAtUtc(raw.InstallDate);
        var lastBoot = OverviewSanitizer.SanitizeCollectedAtUtc(raw.LastBootTime);

        List<McpHotfixDetail>? hotfixes = null;
        if (includeHotfixes && raw.RecentHotfixes is not null)
        {
            hotfixes = new List<McpHotfixDetail>(Math.Min(raw.RecentHotfixes.Length, MaxHotfixes));
            foreach (var hf in raw.RecentHotfixes)
            {
                if (hf is null) continue;
                if (hotfixes.Count >= MaxHotfixes)
                {
                    truncated = true;
                    break;
                }

                hotfixes.Add(new McpHotfixDetail(
                    KbId: SanitizeSafeCode(hf.KbId, 32),
                    InstalledOn: OverviewSanitizer.SanitizeCollectedAtUtc(hf.InstalledOn)));
            }
        }

        if (installDate is null && lastBoot is null && raw.PendingReboot is null && hotfixes is null)
        {
            return new McpSanitizedField<McpOsDetails>(null, StatusUnavailable);
        }

        return new McpSanitizedField<McpOsDetails>(
            new McpOsDetails(installDate, lastBoot, raw.PendingReboot, hotfixes),
            StatusAvailable);
    }

    private static McpSanitizedField<McpBugCheckDetails> SanitizeBugCheck(BugCheckDetails? raw)
    {
        if (raw is null)
        {
            return new McpSanitizedField<McpBugCheckDetails>(null, StatusUnavailable);
        }

        var code = SanitizeSafeCode(raw.LastBugCheckCode, 32);
        var time = OverviewSanitizer.SanitizeCollectedAtUtc(raw.LastBugCheckTime);
        if (code is null && time is null && raw.DumpFilePresent is null)
        {
            return new McpSanitizedField<McpBugCheckDetails>(null, StatusUnavailable);
        }

        return new McpSanitizedField<McpBugCheckDetails>(
            new McpBugCheckDetails(code, time, raw.DumpFilePresent),
            StatusAvailable);
    }

    private static double? SanitizeNonNegativeDouble(double? value)
        => value is double d && double.IsFinite(d) && d >= 0.0
            ? (d == 0.0 ? 0.0 : d)
            : null;

    private static double? SanitizePercentDouble(double? value)
        => value is double d && double.IsFinite(d) && d is >= 0.0 and <= 100.0
            ? (d == 0.0 ? 0.0 : d)
            : null;

    private static bool ContainsControlCharacters(string value)
    {
        foreach (var ch in value)
        {
            if (ch < 0x20 || ch == 0x7F)
            {
                return true;
            }
        }

        return false;
    }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex HostnameRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex ProbeAliasRegex();

    [GeneratedRegex(@"^[A-Za-z0-9._:-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeCodeRegex();

    internal sealed record NormalizedEvent(McpDiagnosticEvent Event, DateTimeOffset TimeCreatedUtc);
}
