using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace DiagSpan.Core.Overview;

public static class DetailLimits
{
    public const int MaxMessageUtf8Bytes = 2048;
    public const int MaxEvents = 200;
    public const int MaxAdapters = 32;
    public const int MaxAdapterStatistics = 32;
    public const int MaxDnsServersPerAdapter = 16;
    public const int MaxRoutes = 128;
    public const int MaxTcpConnections = 200;
    public const int MaxListeners = 128;
    public const int MaxFirewallProfiles = 8;
    public const int MaxProcesses = 100;
    public const int MaxServices = 200;
    public const int MaxPerCoreCpuEntries = 256;
    public const int MaxDisks = 32;
    public const int MaxRecentHotfixes = 10;
    public const int MaxProbeAliases = 16;
    public const int MaxProbeAliasLength = 64;
    public const int MaxShortTextLength = 128;
    public const int MaxDisplayTextLength = 256;
    public const int MaxDomainNameLength = 255;
}

public static class DetailPolicy
{
    private const DiagnosticScopes AllKnownScopes =
        DiagnosticScopes.Identity |
        DiagnosticScopes.Events |
        DiagnosticScopes.Network |
        DiagnosticScopes.SystemInfo |
        DiagnosticScopes.Refresh |
        DiagnosticScopes.Connectivity |
        DiagnosticScopes.SecurityEvents |
        DiagnosticScopes.ProcessArguments;

    private const int MaxPreRedactChars = 64 * 1024;
    private const string TruncationSuffix = "...";
    private const int TruncationSuffixUtf8Bytes = 3;

    private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(5);
    private static readonly DateTimeOffset MinValidTimestamp = new(1970, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset MaxValidTimestamp = new(2100, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static readonly HashSet<string> BuiltInSystemAccounts = new(StringComparer.OrdinalIgnoreCase)
    {
        "SYSTEM",
        "LOCAL SERVICE",
        "NETWORK SERVICE",
        "NT AUTHORITY\\SYSTEM",
        "NT AUTHORITY\\LOCAL SERVICE",
        "NT AUTHORITY\\NETWORK SERVICE",
    };

    private static readonly HashSet<string> NonUserDomainPrefixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "BUILTIN",
        "Windows",
        "System32",
        "SysWOW64",
        "ProgramData",
        "Users",
    };

    private static readonly Regex AnsiEscapeRegex = new(
        @"\x1B\[[0-9;?]*[ -/]*[@-~]",
        RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex PemPrivateKeyRegex = new(
        @"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
        RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex JwtRegex = new(
        @"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b",
        RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex UrlCredentialRegex = new(
        @"\b(https?|ftp|ftps|smb|ldap|ldaps|rdp|ssh|tcp|ws|wss)://([^:@/\s]+):([^@/\s]+)@",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex AuthSchemeTokenRegex = new(
        @"\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex KnownApiKeyRegex = new(
        @"\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[0-9A-Za-z-]{10,})\b",
        RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex KeyValueSecretRegex = new(
        @"(\b(?:password|passwd|pwd|secret|client[_-]?secret|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|token|private[_-]?key|shared[_-]?key|account[_-]?key|sas|sig|authorization|x-api-key|credential|credentials)\b\s*[:=]\s*)(?:""([^""\r\n]*)""|'([^'\r\n]*)'|([^\s;,&""'\r\n)]+))",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex UncPathRegex = new(
        @"\\\\[A-Za-z0-9._-]+\\[A-Za-z0-9.$_-]+(?:\\[^\s\\""'<>|;,)\r\n]*)*",
        RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex WindowsUserProfilePathRegex = new(
        @"([A-Za-z]:\\(?:Users|Documents and Settings)\\)([^\\/:*?""<>|\r\n\s]+)",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex PosixHomePathRegex = new(
        @"(?<![A-Za-z0-9._-])(/(?:home|Users)/)([^/\s""'<>|;,)\r\n]+)",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex EmailOrUpnRegex = new(
        @"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex LabeledUsernameRegex = new(
        @"((?:\b(?:user\s*name|username|user\s*id|userid|account\s*name|logon\s*account|subjectusername|targetusername|caller\s*user\s*name|user)|用户名)\s*[:=]\s*)(?:""([^""\r\n]*)""|'([^'\r\n]*)'|(NT\s+(?:AUTHORITY|SERVICE)\\[^\s;,&""'\r\n()]+|LOCAL\s+SERVICE|NETWORK\s+SERVICE|[^\s;,&""'\r\n()]+))",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex DomainUsernameRegex = new(
        @"(?<![:\\/A-Za-z0-9_.-])([A-Za-z0-9_-]{2,24})\\([A-Za-z0-9._-]{1,64})(?![\\])",
        RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex Ipv4Regex = new(
        @"(?<![.\dA-Za-z])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![.\d])",
        RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex Ipv6CandidateRegex = new(
        @"(?<![A-Za-z0-9:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%[A-Za-z0-9._-]+)?(?![A-Za-z0-9:])",
        RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex DomainNameRegex = new(
        @"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,253}[A-Za-z0-9])?$",
        RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex ProbeAliasRegex = new(
        @"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$",
        RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex MacAddressRegex = new(
        @"^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$|^[0-9A-Fa-f]{12}$",
        RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex DriveLetterRegex = new(
        @"^([A-Za-z])(?::\\?)?$",
        RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex KbIdRegex = new(
        @"^KB\d{4,10}$",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex BugCheckCodeRegex = new(
        @"^(?:0x)?([0-9A-Fa-f]{1,8})$",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
        RegexTimeout);

    public static DiagnosticDetails? Project(DiagnosticDetails? details, DiagnosticScopes allowed)
    {
        if (details is null)
        {
            return null;
        }

        var effectiveScopes = (details.Scopes & AllKnownScopes) & (allowed & AllKnownScopes);
        if (!effectiveScopes.HasFlag(DiagnosticScopes.Events)) effectiveScopes &= ~DiagnosticScopes.SecurityEvents;
        if (!effectiveScopes.HasFlag(DiagnosticScopes.SystemInfo)) effectiveScopes &= ~DiagnosticScopes.ProcessArguments;
        if (effectiveScopes == DiagnosticScopes.None)
        {
            return null;
        }

        string? domainName = null;
        DateTimeOffset? lastBootTime = null;
        if (effectiveScopes.HasFlag(DiagnosticScopes.Identity))
        {
            domainName = SanitizeDomainName(details.DomainName);
            lastBootTime = SanitizeTimestamp(details.LastBootTime);
        }

        DiagnosticEvent[]? events = null;
        var eventsTruncated = false;
        if (effectiveScopes.HasFlag(DiagnosticScopes.Events) && details.Events is not null)
        {
            (events, eventsTruncated) = ProjectEvents(details.Events, details.EventsTruncated);
        }

        DiagnosticEvent[]? security = null;
        var securityTruncated = false;
        if (effectiveScopes.HasFlag(DiagnosticScopes.SecurityEvents) && details.SecurityEvents is { } audit)
        {
            (security, securityTruncated) = ProjectEvents(audit, details.SecurityEventsTruncated, securityOnly: true);
        }

        NetworkDetails? network = null;
        if (effectiveScopes.HasFlag(DiagnosticScopes.Network) && details.Network is not null)
        {
            network = ProjectNetwork(details.Network);
        }

        SystemDetails? systemInfo = null;
        if (effectiveScopes.HasFlag(DiagnosticScopes.SystemInfo) && details.SystemInfo is not null)
        {
            systemInfo = ProjectSystem(details.SystemInfo, effectiveScopes.HasFlag(DiagnosticScopes.ProcessArguments));
        }

        string[]? probeAliases = null;
        if (effectiveScopes.HasFlag(DiagnosticScopes.Connectivity) && details.ProbeAliases is not null)
        {
            probeAliases = ProjectProbeAliases(details.ProbeAliases);
        }

        return new DiagnosticDetails
        {
            Scopes = effectiveScopes,
            DomainName = domainName,
            LastBootTime = lastBootTime,
            Events = events,
            EventsTruncated = eventsTruncated,
            SecurityEvents = security,
            SecurityEventsTruncated = securityTruncated,
            Network = network,
            SystemInfo = systemInfo,
            ProbeAliases = probeAliases,
        };
    }

    public static SystemOverview ProjectOverview(SystemOverview overview, DiagnosticScopes allowed)
    {
        ArgumentNullException.ThrowIfNull(overview);

        var projectedDetails = Project(overview.Details, allowed);
        var effectiveScopes = projectedDetails?.Scopes ?? DiagnosticScopes.None;

        OverviewField<string> computerName;
        if (!effectiveScopes.HasFlag(DiagnosticScopes.Identity))
        {
            computerName = OverviewField<string>.Unavailable(
                FieldAvailabilityStatus.RestrictedByPolicy,
                "identity_scope_required");
        }
        else if (overview.ComputerName.IsAvailable)
        {
            var sanitizedName = SanitizeShortText(overview.ComputerName.Value, DetailLimits.MaxShortTextLength);
            computerName = sanitizedName is not null
                ? OverviewField<string>.FromValue(sanitizedName)
                : OverviewField<string>.Unavailable(FieldAvailabilityStatus.Unavailable, "invalid_computer_name");
        }
        else
        {
            computerName = overview.ComputerName;
        }

        return overview with
        {
            ComputerName = computerName,
            Details = projectedDetails,
        };
    }

    public static string? Redact(string? text)
    {
        if (text is null)
        {
            return null;
        }

        if (text.Length == 0)
        {
            return string.Empty;
        }

        var working = text;
        var preTruncated = false;
        if (working.Length > MaxPreRedactChars)
        {
            working = SliceByCharLimitOnRuneBoundary(working, MaxPreRedactChars);
            preTruncated = true;
        }

        working = AnsiEscapeRegex.Replace(working, string.Empty);
        working = StripControlCharacters(working, preserveNewlinesAndTabs: true);

        working = PemPrivateKeyRegex.Replace(working, "[REDACTED_KEY]");
        working = JwtRegex.Replace(working, "[REDACTED_TOKEN]");
        working = UrlCredentialRegex.Replace(working, "$1://[REDACTED_USER]:[REDACTED_SECRET]@");
        working = AuthSchemeTokenRegex.Replace(working, "$1 [REDACTED_SECRET]");
        working = KnownApiKeyRegex.Replace(working, "[REDACTED_SECRET]");
        working = KeyValueSecretRegex.Replace(working, static m =>
        {
            var prefix = m.Groups[1].Value;
            if (m.Groups[2].Success)
            {
                return $"{prefix}\"[REDACTED_SECRET]\"";
            }

            if (m.Groups[3].Success)
            {
                return $"{prefix}'[REDACTED_SECRET]'";
            }

            return $"{prefix}[REDACTED_SECRET]";
        });

        working = UncPathRegex.Replace(working, "[REDACTED_UNC]");
        working = WindowsUserProfilePathRegex.Replace(working, "$1[REDACTED_USER]");
        working = PosixHomePathRegex.Replace(working, "$1[REDACTED_USER]");
        working = EmailOrUpnRegex.Replace(working, "[REDACTED_USER]");

        working = LabeledUsernameRegex.Replace(working, static m =>
        {
            var prefix = m.Groups[1].Value;
            var rawVal = m.Groups[2].Success ? m.Groups[2].Value
                : m.Groups[3].Success ? m.Groups[3].Value
                : m.Groups[4].Value;

            if (BuiltInSystemAccounts.Contains(rawVal.Trim()))
            {
                return m.Value;
            }

            if (m.Groups[2].Success)
            {
                return $"{prefix}\"[REDACTED_USER]\"";
            }

            if (m.Groups[3].Success)
            {
                return $"{prefix}'[REDACTED_USER]'";
            }

            return $"{prefix}[REDACTED_USER]";
        });

        var currentText = working;
        working = DomainUsernameRegex.Replace(currentText, m =>
        {
            var domain = m.Groups[1].Value;
            if (NonUserDomainPrefixes.Contains(domain))
            {
                return m.Value;
            }

            if ((domain.Equals("AUTHORITY", StringComparison.OrdinalIgnoreCase) ||
                 domain.Equals("SERVICE", StringComparison.OrdinalIgnoreCase)) &&
                m.Index >= 3 &&
                currentText.AsSpan(m.Index - 3, 3).Equals("NT ", StringComparison.OrdinalIgnoreCase))
            {
                return m.Value;
            }

            return "[REDACTED_USER]";
        });

        working = Ipv4Regex.Replace(working, "[REDACTED_IP]");
        working = Ipv6CandidateRegex.Replace(working, static m =>
        {
            var candidate = m.Value;
            var hasDoubleColon = candidate.Contains("::", StringComparison.Ordinal);
            if (!hasDoubleColon)
            {
                var colonCount = 0;
                foreach (var ch in candidate)
                {
                    if (ch == ':')
                    {
                        colonCount++;
                    }
                }

                if (colonCount < 3)
                {
                    return candidate;
                }
            }

            var zoneIndex = candidate.IndexOf('%');
            var parseTarget = zoneIndex >= 0 ? candidate[..zoneIndex] : candidate;
            return IPAddress.TryParse(parseTarget, out var ip) && ip.AddressFamily == AddressFamily.InterNetworkV6
                ? "[REDACTED_IP]"
                : candidate;
        });

        return TruncateUtf8(working, DetailLimits.MaxMessageUtf8Bytes, forceSuffix: preTruncated);
    }

    private static (DiagnosticEvent[]? Events, bool Truncated) ProjectEvents(
        DiagnosticEvent[] source,
        bool sourceTruncated, bool securityOnly = false)
    {
        if (source.Length == 0)
        {
            return (Array.Empty<DiagnosticEvent>(), sourceTruncated);
        }

        var result = new List<DiagnosticEvent>(Math.Min(source.Length, DetailLimits.MaxEvents));
        var truncated = sourceTruncated;

        foreach (var ev in source)
        {
            if (ev is null)
            {
                continue;
            }

            var sanitized = SanitizeEvent(ev, securityOnly);
            if (sanitized is null)
            {
                continue;
            }

            if (result.Count >= DetailLimits.MaxEvents)
            {
                truncated = true;
                break;
            }

            result.Add(sanitized);
        }

        if (result.Count == 0)
        {
            return (null, false);
        }

        return (result.ToArray(), truncated);
    }

    private static DiagnosticEvent? SanitizeEvent(DiagnosticEvent ev, bool securityOnly)
    {
        var logName = securityOnly
            ? (string.Equals(ev.LogName, "Security", StringComparison.OrdinalIgnoreCase) ? "Security" : null)
            : NormalizeAllowedLogName(ev.LogName);
        if (logName is null)
        {
            return null;
        }

        if (ev.EventRecordId < 0 || ev.EventId < 0)
        {
            return null;
        }

        var timeCreated = SanitizeTimestamp(ev.TimeCreated);
        if (timeCreated is null)
        {
            return null;
        }

        var providerName = SanitizeShortText(ev.ProviderName, DetailLimits.MaxShortTextLength);
        if (providerName is null)
        {
            return null;
        }

        var level = NormalizeEventLevel(ev.Level);
        if (level is null)
        {
            return null;
        }

        var message = securityOnly ? SensitiveDiagnostics.SecuritySummary(ev.EventId) : Redact(ev.Message);
        var taskCategory = securityOnly ? null : SanitizeShortText(ev.TaskCategory, DetailLimits.MaxDisplayTextLength);

        return new DiagnosticEvent(
            logName,
            ev.EventRecordId,
            timeCreated.Value,
            providerName,
            level,
            ev.EventId,
            message,
            taskCategory);
    }

    private static NetworkDetails? ProjectNetwork(NetworkDetails source)
    {
        var truncated = source.Truncated;

        var adapters = ProjectCollection(
            source.Adapters,
            DetailLimits.MaxAdapters,
            item => SanitizeAdapter(item, ref truncated),
            ref truncated);

        var stats = ProjectCollection(
            source.AdapterStatistics,
            DetailLimits.MaxAdapterStatistics,
            SanitizeAdapterStatistics,
            ref truncated);

        var routes = ProjectCollection(
            source.Routes,
            DetailLimits.MaxRoutes,
            SanitizeRoute,
            ref truncated);

        var tcpConnections = ProjectCollection(
            source.TcpConnections,
            DetailLimits.MaxTcpConnections,
            SanitizeTcpConnection,
            ref truncated);

        var listeners = ProjectCollection(
            source.Listeners,
            DetailLimits.MaxListeners,
            SanitizeTcpListener,
            ref truncated);

        var firewallProfiles = ProjectCollection(
            source.FirewallProfiles,
            DetailLimits.MaxFirewallProfiles,
            SanitizeFirewallProfile,
            ref truncated);

        var wifi = source.Wifi is not null ? SanitizeWifi(source.Wifi) : null;

        if (adapters is null &&
            stats is null &&
            routes is null &&
            tcpConnections is null &&
            listeners is null &&
            firewallProfiles is null &&
            wifi is null &&
            !truncated)
        {
            return null;
        }

        return new NetworkDetails
        {
            Adapters = adapters,
            AdapterStatistics = stats,
            Routes = routes,
            TcpConnections = tcpConnections,
            Listeners = listeners,
            FirewallProfiles = firewallProfiles,
            Wifi = wifi,
            Truncated = truncated,
        };
    }

    private static NetworkAdapterDetail? SanitizeAdapter(NetworkAdapterDetail item, ref bool truncated)
    {
        var name = SanitizeShortText(item.Name, DetailLimits.MaxDisplayTextLength);
        var interfaceIndex = SanitizeNonNegativeInt(item.InterfaceIndex);
        var status = SanitizeShortText(item.Status, DetailLimits.MaxShortTextLength);
        var linkSpeed = SanitizeNonNegativeDouble(item.LinkSpeedMbps);
        var mac = SanitizeMacAddress(item.MacAddress);
        var ipv4 = SanitizeIpAddress(item.Ipv4Address, ipv4Only: true);
        var subnetMask = SanitizeIpAddress(item.SubnetMask, ipv4Only: true);
        var gateway = SanitizeIpAddress(item.DefaultGateway, ipv4Only: false);
        var dnsServers = ProjectCollection(
            item.DnsServers,
            DetailLimits.MaxDnsServersPerAdapter,
            static ip => SanitizeIpAddress(ip, ipv4Only: false),
            ref truncated);
        var dhcpEnabled = item.DhcpEnabled;
        var mtu = item.Mtu is >= 68 and <= 65535 ? item.Mtu : null;

        if (name is null &&
            interfaceIndex is null &&
            status is null &&
            linkSpeed is null &&
            mac is null &&
            ipv4 is null &&
            subnetMask is null &&
            gateway is null &&
            dnsServers is null &&
            dhcpEnabled is null &&
            mtu is null)
        {
            return null;
        }

        return new NetworkAdapterDetail
        {
            Name = name,
            InterfaceIndex = interfaceIndex,
            Status = status,
            LinkSpeedMbps = linkSpeed,
            MacAddress = mac,
            Ipv4Address = ipv4,
            SubnetMask = subnetMask,
            DefaultGateway = gateway,
            DnsServers = dnsServers,
            DhcpEnabled = dhcpEnabled,
            Mtu = mtu,
        };
    }

    private static NetworkAdapterStatisticsDetail? SanitizeAdapterStatistics(NetworkAdapterStatisticsDetail item)
    {
        var interfaceIndex = SanitizeNonNegativeInt(item.InterfaceIndex);
        var rxBps = SanitizeNonNegativeDouble(item.BytesReceivedPerSec);
        var txBps = SanitizeNonNegativeDouble(item.BytesSentPerSec);
        var rxErr = SanitizeNonNegativeLong(item.PacketsReceivedErrors);
        var txErr = SanitizeNonNegativeLong(item.PacketsOutboundErrors);
        var rxDisc = SanitizeNonNegativeLong(item.PacketsReceivedDiscards);
        var txDisc = SanitizeNonNegativeLong(item.PacketsOutboundDiscards);

        if (interfaceIndex is null &&
            rxBps is null &&
            txBps is null &&
            rxErr is null &&
            txErr is null &&
            rxDisc is null &&
            txDisc is null)
        {
            return null;
        }

        return new NetworkAdapterStatisticsDetail
        {
            InterfaceIndex = interfaceIndex,
            BytesReceivedPerSec = rxBps,
            BytesSentPerSec = txBps,
            PacketsReceivedErrors = rxErr,
            PacketsOutboundErrors = txErr,
            PacketsReceivedDiscards = rxDisc,
            PacketsOutboundDiscards = txDisc,
        };
    }

    private static NetworkRouteDetail? SanitizeRoute(NetworkRouteDetail item)
    {
        var prefix = SanitizeCidrPrefix(item.DestinationPrefix);
        var nextHop = SanitizeIpAddress(item.NextHop, ipv4Only: false);
        var interfaceIndex = SanitizeNonNegativeInt(item.InterfaceIndex);
        var metric = SanitizeNonNegativeInt(item.RouteMetric);

        if (prefix is null && nextHop is null && interfaceIndex is null && metric is null)
        {
            return null;
        }

        return new NetworkRouteDetail
        {
            DestinationPrefix = prefix,
            NextHop = nextHop,
            InterfaceIndex = interfaceIndex,
            RouteMetric = metric,
        };
    }

    private static TcpConnectionDetail? SanitizeTcpConnection(TcpConnectionDetail item)
    {
        var localAddress = SanitizeIpAddress(item.LocalAddress, ipv4Only: false);
        var localPort = SanitizePort(item.LocalPort);
        var remoteAddress = SanitizeIpAddress(item.RemoteAddress, ipv4Only: false);
        var remotePort = SanitizePort(item.RemotePort);
        var state = SanitizeShortText(item.State, DetailLimits.MaxShortTextLength);
        var owningPid = SanitizeNonNegativeInt(item.OwningPid);

        if (localAddress is null &&
            localPort is null &&
            remoteAddress is null &&
            remotePort is null &&
            state is null &&
            owningPid is null)
        {
            return null;
        }

        return new TcpConnectionDetail
        {
            LocalAddress = localAddress,
            LocalPort = localPort,
            RemoteAddress = remoteAddress,
            RemotePort = remotePort,
            State = state,
            OwningPid = owningPid,
        };
    }

    private static TcpListenerDetail? SanitizeTcpListener(TcpListenerDetail item)
    {
        var localAddress = SanitizeIpAddress(item.LocalAddress, ipv4Only: false);
        var localPort = SanitizePort(item.LocalPort);
        var owningPid = SanitizeNonNegativeInt(item.OwningPid);

        if (localAddress is null && localPort is null && owningPid is null)
        {
            return null;
        }

        return new TcpListenerDetail
        {
            LocalAddress = localAddress,
            LocalPort = localPort,
            OwningPid = owningPid,
        };
    }

    private static FirewallProfileDetail? SanitizeFirewallProfile(FirewallProfileDetail item)
    {
        var name = SanitizeShortText(item.Name, DetailLimits.MaxShortTextLength);
        var enabled = item.Enabled;
        var defaultInboundAction = SanitizeShortText(item.DefaultInboundAction, DetailLimits.MaxShortTextLength);

        if (name is null && enabled is null && defaultInboundAction is null)
        {
            return null;
        }

        return new FirewallProfileDetail
        {
            Name = name,
            Enabled = enabled,
            DefaultInboundAction = defaultInboundAction,
        };
    }

    private static WifiDetails? SanitizeWifi(WifiDetails item)
    {
        var ssid = SanitizeShortText(item.Ssid, DetailLimits.MaxShortTextLength);
        var signalQuality = item.SignalQualityPercent is >= 0 and <= 100 ? item.SignalQualityPercent : null;
        var band = SanitizeShortText(item.Band, DetailLimits.MaxShortTextLength);
        var channel = item.Channel is >= 1 and <= 233 ? item.Channel : null;

        if (ssid is null && signalQuality is null && band is null && channel is null)
        {
            return null;
        }

        return new WifiDetails
        {
            Ssid = ssid,
            SignalQualityPercent = signalQuality,
            Band = band,
            Channel = channel,
        };
    }

    private static SystemDetails? ProjectSystem(SystemDetails source, bool includeArguments)
    {
        var truncated = source.Truncated;

        var processes = ProjectCollection(
            source.Processes,
            DetailLimits.MaxProcesses,
            item => SanitizeProcess(item, includeArguments),
            ref truncated);

        var services = ProjectCollection(
            source.Services,
            DetailLimits.MaxServices,
            SanitizeService,
            ref truncated);

        var cpu = source.Cpu is not null ? SanitizeCpu(source.Cpu, ref truncated) : null;
        var memory = source.Memory is not null ? SanitizeMemory(source.Memory) : null;

        var disks = ProjectCollection(
            source.Disks,
            DetailLimits.MaxDisks,
            SanitizeDisk,
            ref truncated);

        var os = source.Os is not null ? SanitizeOs(source.Os, ref truncated) : null;
        var bugCheck = source.BugCheck is not null ? SanitizeBugCheck(source.BugCheck) : null;

        if (processes is null &&
            services is null &&
            cpu is null &&
            memory is null &&
            disks is null &&
            os is null &&
            bugCheck is null &&
            !truncated)
        {
            return null;
        }

        return new SystemDetails
        {
            Processes = processes,
            Services = services,
            Cpu = cpu,
            Memory = memory,
            Disks = disks,
            Os = os,
            BugCheck = bugCheck,
            Truncated = truncated,
        };
    }

    private static ProcessDetail? SanitizeProcess(ProcessDetail item, bool includeArguments)
    {
        var pid = SanitizeNonNegativeInt(item.Pid);
        var name = SanitizeShortText(item.Name, DetailLimits.MaxShortTextLength);
        var cpuPercent = item.CpuPercent is double c && double.IsFinite(c) && c >= 0 && c <= 10000 ? c : (double?)null;
        var workingSet = SanitizeNonNegativeLong(item.WorkingSetBytes);
        var startTime = SanitizeTimestamp(item.StartTime);

        if (pid is null && name is null && cpuPercent is null && workingSet is null && startTime is null)
        {
            return null;
        }

        return new ProcessDetail
        {
            Pid = pid,
            Name = name,
            CpuPercent = cpuPercent,
            WorkingSetBytes = workingSet,
            StartTime = startTime,
            SanitizedArguments = includeArguments ? SensitiveDiagnostics.ArgumentSummary(item.SanitizedArguments) : null,
        };
    }

    private static ServiceDetail? SanitizeService(ServiceDetail item)
    {
        var name = SanitizeShortText(item.Name, DetailLimits.MaxShortTextLength);
        var displayName = SanitizeShortText(item.DisplayName, DetailLimits.MaxDisplayTextLength);
        var status = SanitizeShortText(item.Status, DetailLimits.MaxShortTextLength);
        var startType = SanitizeShortText(item.StartType, DetailLimits.MaxShortTextLength);

        if (name is null && displayName is null && status is null && startType is null)
        {
            return null;
        }

        return new ServiceDetail
        {
            Name = name,
            DisplayName = displayName,
            Status = status,
            StartType = startType,
        };
    }

    private static CpuDetails? SanitizeCpu(CpuDetails item, ref bool truncated)
    {
        var usage = SanitizePercentage(item.UsagePercent);
        var logicalProcessors = item.LogicalProcessorCount is >= 1 and <= 4096 ? item.LogicalProcessorCount : null;

        double[]? perCore = null;
        if (item.PerCoreUsagePercent is not null)
        {
            if (item.PerCoreUsagePercent.Length == 0)
            {
                perCore = Array.Empty<double>();
            }
            else
            {
                var valid = new List<double>(Math.Min(item.PerCoreUsagePercent.Length, DetailLimits.MaxPerCoreCpuEntries));
                foreach (var value in item.PerCoreUsagePercent)
                {
                    if (!double.IsFinite(value) || value < 0 || value > 100)
                    {
                        continue;
                    }

                    if (valid.Count >= DetailLimits.MaxPerCoreCpuEntries)
                    {
                        truncated = true;
                        break;
                    }

                    valid.Add(value);
                }

                perCore = valid.Count > 0 ? valid.ToArray() : null;
            }
        }

        if (usage is null && logicalProcessors is null && perCore is null)
        {
            return null;
        }

        return new CpuDetails
        {
            UsagePercent = usage,
            LogicalProcessorCount = logicalProcessors,
            PerCoreUsagePercent = perCore,
        };
    }

    private static MemoryDetails? SanitizeMemory(MemoryDetails item)
    {
        var total = SanitizePositiveLong(item.TotalBytes);
        var available = SanitizeNonNegativeLong(item.AvailableBytes);
        var committed = SanitizeNonNegativeLong(item.CommittedBytes);
        var pagesPerSec = SanitizeNonNegativeDouble(item.PagesPerSec);

        if (total is null && available is null && committed is null && pagesPerSec is null)
        {
            return null;
        }

        return new MemoryDetails
        {
            TotalBytes = total,
            AvailableBytes = available,
            CommittedBytes = committed,
            PagesPerSec = pagesPerSec,
        };
    }

    private static DiskDetail? SanitizeDisk(DiskDetail item)
    {
        var driveLetter = SanitizeDriveLetter(item.DriveLetter);
        var total = SanitizePositiveLong(item.TotalBytes);
        var free = SanitizeNonNegativeLong(item.FreeBytes);
        var readBps = SanitizeNonNegativeDouble(item.ReadBytesPerSec);
        var writeBps = SanitizeNonNegativeDouble(item.WriteBytesPerSec);
        var avgSec = SanitizeNonNegativeDouble(item.AvgDiskSecPerTransfer);

        if (driveLetter is null &&
            total is null &&
            free is null &&
            readBps is null &&
            writeBps is null &&
            avgSec is null)
        {
            return null;
        }

        return new DiskDetail
        {
            DriveLetter = driveLetter,
            TotalBytes = total,
            FreeBytes = free,
            ReadBytesPerSec = readBps,
            WriteBytesPerSec = writeBps,
            AvgDiskSecPerTransfer = avgSec,
        };
    }

    private static OsDetails? SanitizeOs(OsDetails item, ref bool truncated)
    {
        var installDate = SanitizeTimestamp(item.InstallDate);
        var lastBootTime = SanitizeTimestamp(item.LastBootTime);
        var pendingReboot = item.PendingReboot;
        var recentHotfixes = ProjectCollection(
            item.RecentHotfixes,
            DetailLimits.MaxRecentHotfixes,
            SanitizeHotfix,
            ref truncated);

        if (installDate is null && lastBootTime is null && pendingReboot is null && recentHotfixes is null)
        {
            return null;
        }

        return new OsDetails
        {
            InstallDate = installDate,
            LastBootTime = lastBootTime,
            PendingReboot = pendingReboot,
            RecentHotfixes = recentHotfixes,
        };
    }

    private static HotfixDetail? SanitizeHotfix(HotfixDetail item)
    {
        if (string.IsNullOrWhiteSpace(item.KbId))
        {
            return null;
        }

        var trimmed = item.KbId.Trim();
        if (!KbIdRegex.IsMatch(trimmed))
        {
            return null;
        }

        return new HotfixDetail
        {
            KbId = trimmed.ToUpperInvariant(),
            InstalledOn = SanitizeTimestamp(item.InstalledOn),
        };
    }

    private static BugCheckDetails? SanitizeBugCheck(BugCheckDetails item)
    {
        string? code = null;
        if (!string.IsNullOrWhiteSpace(item.LastBugCheckCode))
        {
            var match = BugCheckCodeRegex.Match(item.LastBugCheckCode.Trim());
            if (match.Success)
            {
                code = "0x" + match.Groups[1].Value.ToUpperInvariant();
            }
        }

        var time = SanitizeTimestamp(item.LastBugCheckTime);
        var dumpFilePresent = item.DumpFilePresent;

        if (code is null && time is null && dumpFilePresent is null)
        {
            return null;
        }

        return new BugCheckDetails
        {
            LastBugCheckCode = code,
            LastBugCheckTime = time,
            DumpFilePresent = dumpFilePresent,
        };
    }

    private static string[]? ProjectProbeAliases(string[] source)
    {
        if (source.Length == 0)
        {
            return null;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var valid = new List<string>(Math.Min(source.Length, DetailLimits.MaxProbeAliases));

        foreach (var raw in source)
        {
            if (string.IsNullOrEmpty(raw) || raw.Length > DetailLimits.MaxProbeAliasLength)
            {
                continue;
            }

            if (!ProbeAliasRegex.IsMatch(raw))
            {
                continue;
            }

            if (raw.Contains("..", StringComparison.Ordinal))
            {
                continue;
            }

            if (IPAddress.TryParse(raw, out _))
            {
                continue;
            }

            if (!seen.Add(raw))
            {
                continue;
            }

            if (valid.Count >= DetailLimits.MaxProbeAliases)
            {
                break;
            }

            valid.Add(raw);
        }

        return valid.Count > 0 ? valid.ToArray() : null;
    }

    private static T[]? ProjectCollection<T>(
        T[]? source,
        int maxCount,
        Func<T, T?> sanitizer,
        ref bool truncated)
        where T : class
    {
        if (source is null)
        {
            return null;
        }

        if (source.Length == 0)
        {
            return Array.Empty<T>();
        }

        var list = new List<T>(Math.Min(source.Length, maxCount));
        foreach (var item in source)
        {
            if (item is null)
            {
                continue;
            }

            var sanitized = sanitizer(item);
            if (sanitized is null)
            {
                continue;
            }

            if (list.Count >= maxCount)
            {
                truncated = true;
                break;
            }

            list.Add(sanitized);
        }

        return list.Count > 0 ? list.ToArray() : null;
    }

    private static string? NormalizeAllowedLogName(string? logName)
    {
        if (string.IsNullOrWhiteSpace(logName))
        {
            return null;
        }

        var trimmed = logName.Trim();
        if (trimmed.Equals("System", StringComparison.OrdinalIgnoreCase))
        {
            return "System";
        }

        if (trimmed.Equals("Application", StringComparison.OrdinalIgnoreCase))
        {
            return "Application";
        }

        return null;
    }

    private static string? NormalizeEventLevel(string? level)
    {
        if (string.IsNullOrWhiteSpace(level))
        {
            return null;
        }

        var trimmed = level.Trim();
        if (trimmed.Equals("Critical", StringComparison.OrdinalIgnoreCase))
        {
            return "Critical";
        }

        if (trimmed.Equals("Error", StringComparison.OrdinalIgnoreCase))
        {
            return "Error";
        }

        if (trimmed.Equals("Warning", StringComparison.OrdinalIgnoreCase))
        {
            return "Warning";
        }

        if (trimmed.Equals("Information", StringComparison.OrdinalIgnoreCase))
        {
            return "Information";
        }

        if (trimmed.Equals("Verbose", StringComparison.OrdinalIgnoreCase))
        {
            return "Verbose";
        }

        return null;
    }

    private static string? SanitizeDomainName(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var cleaned = StripControlCharacters(value, preserveNewlinesAndTabs: false).Trim();
        if (cleaned.Length == 0 || cleaned.Length > DetailLimits.MaxDomainNameLength)
        {
            return null;
        }

        return DomainNameRegex.IsMatch(cleaned) ? cleaned : null;
    }

    private static string? SanitizeShortText(string? value, int maxChars)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var cleaned = AnsiEscapeRegex.Replace(value, string.Empty);
        cleaned = StripControlCharacters(cleaned, preserveNewlinesAndTabs: false).Trim();
        if (cleaned.Length == 0)
        {
            return null;
        }

        cleaned = Redact(cleaned);
        if (string.IsNullOrWhiteSpace(cleaned))
        {
            return null;
        }

        if (cleaned.Length > maxChars)
        {
            cleaned = SliceByCharLimitOnRuneBoundary(cleaned, maxChars);
        }

        return cleaned.Length > 0 ? cleaned : null;
    }

    public static string? SanitizeIpAddress(string? value, bool ipv4Only = false)
    {
        if (string.IsNullOrWhiteSpace(value) || ContainsControlCharacters(value))
        {
            return null;
        }

        var trimmed = value.Trim();
        if (trimmed.Length > 64 || trimmed.Contains('[') || trimmed.Contains(']'))
        {
            return null;
        }

        // Only allow numeric IPv6 scope IDs if present, and strip the zone suffix on output to prevent injection.
        var parseTarget = trimmed;
        var percentIndex = trimmed.IndexOf('%');
        if (percentIndex >= 0)
        {
            if (ipv4Only || percentIndex == 0 || percentIndex != trimmed.LastIndexOf('%'))
            {
                return null;
            }

            var zonePart = trimmed[(percentIndex + 1)..];
            if (!uint.TryParse(zonePart, NumberStyles.None, CultureInfo.InvariantCulture, out _))
            {
                return null;
            }

            parseTarget = trimmed[..percentIndex];
        }

        if (parseTarget.Length > 45 || !IPAddress.TryParse(parseTarget, out var ip))
        {
            return null;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            // Enforce strict canonical 4-octet dotted-quad IPv4 (reject shorthand, integer, octal, or leading zeros).
            if (percentIndex >= 0 || !string.Equals(ip.ToString(), parseTarget, StringComparison.Ordinal))
            {
                return null;
            }

            return ip.ToString();
        }

        if (ipv4Only || ip.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return null;
        }

        return new IPAddress(ip.GetAddressBytes()).ToString();
    }

    public static string? SanitizeCidrPrefix(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || ContainsControlCharacters(value))
        {
            return null;
        }

        var trimmed = value.Trim();
        if (trimmed.Length > 49 || trimmed.Contains('%') || trimmed.Contains('[') || trimmed.Contains(']'))
        {
            return null;
        }

        var slashIndex = trimmed.IndexOf('/');
        if (slashIndex <= 0 || slashIndex != trimmed.LastIndexOf('/') || slashIndex == trimmed.Length - 1)
        {
            return null;
        }

        var ipPart = trimmed[..slashIndex];
        var prefixPart = trimmed[(slashIndex + 1)..];
        if (ipPart.Length == 0
            || prefixPart.Length == 0
            || char.IsWhiteSpace(ipPart[^1])
            || char.IsWhiteSpace(prefixPart[0]))
        {
            return null;
        }

        if (!IPAddress.TryParse(ipPart, out var ip))
        {
            return null;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            if (!string.Equals(ip.ToString(), ipPart, StringComparison.Ordinal))
            {
                return null;
            }
        }
        else if (ip.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return null;
        }

        if (!int.TryParse(prefixPart, NumberStyles.None, CultureInfo.InvariantCulture, out var prefixLength))
        {
            return null;
        }

        var maxPrefix = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (prefixLength < 0 || prefixLength > maxPrefix)
        {
            return null;
        }

        if (!string.Equals(prefixLength.ToString(CultureInfo.InvariantCulture), prefixPart, StringComparison.Ordinal))
        {
            return null;
        }

        var canonicalIp = ip.AddressFamily == AddressFamily.InterNetworkV6
            ? new IPAddress(ip.GetAddressBytes()).ToString()
            : ip.ToString();
        return $"{canonicalIp}/{prefixLength}";
    }

    public static string? SanitizeMacAddress(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || ContainsControlCharacters(value))
        {
            return null;
        }

        var trimmed = value.Trim();
        if (!MacAddressRegex.IsMatch(trimmed))
        {
            return null;
        }

        var hexOnly = trimmed.Replace(":", string.Empty, StringComparison.Ordinal)
                             .Replace("-", string.Empty, StringComparison.Ordinal)
                             .ToUpperInvariant();
        if (hexOnly.Length != 12)
        {
            return null;
        }

        return string.Create(17, hexOnly, static (span, hex) =>
        {
            var dest = 0;
            for (var i = 0; i < 12; i += 2)
            {
                if (i > 0)
                {
                    span[dest++] = '-';
                }

                span[dest++] = hex[i];
                span[dest++] = hex[i + 1];
            }
        });
    }

    private static string? SanitizeDriveLetter(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var match = DriveLetterRegex.Match(value.Trim());
        if (!match.Success)
        {
            return null;
        }

        return $"{char.ToUpperInvariant(match.Groups[1].Value[0])}:";
    }

    private static DateTimeOffset? SanitizeTimestamp(DateTimeOffset? value)
    {
        if (value is null)
        {
            return null;
        }

        var utc = value.Value.ToUniversalTime();
        if (utc < MinValidTimestamp || utc > MaxValidTimestamp)
        {
            return null;
        }

        return utc;
    }

    private static int? SanitizePort(int? value)
        => value is >= 0 and <= 65535 ? value : null;

    private static int? SanitizeNonNegativeInt(int? value)
        => value is >= 0 ? value : null;

    private static long? SanitizeNonNegativeLong(long? value)
        => value is >= 0 ? value : null;

    private static long? SanitizePositiveLong(long? value)
        => value is > 0 ? value : null;

    private static double? SanitizeNonNegativeDouble(double? value)
        => value is double d && double.IsFinite(d) && d >= 0 ? d : null;

    private static double? SanitizePercentage(double? value)
        => value is double d && double.IsFinite(d) && d >= 0 && d <= 100 ? d : null;

    private static string StripControlCharacters(string input, bool preserveNewlinesAndTabs)
    {
        var sb = new StringBuilder(input.Length);
        for (var i = 0; i < input.Length; i++)
        {
            var ch = input[i];
            if (ch == '\r')
            {
                if (preserveNewlinesAndTabs)
                {
                    sb.Append('\n');
                }

                if (i + 1 < input.Length && input[i + 1] == '\n')
                {
                    i++;
                }

                continue;
            }

            if (ch == '\n' || ch == '\t')
            {
                if (preserveNewlinesAndTabs)
                {
                    sb.Append(ch);
                }

                continue;
            }

            if (char.IsHighSurrogate(ch))
            {
                if (i + 1 < input.Length && char.IsLowSurrogate(input[i + 1]))
                {
                    sb.Append(ch);
                    sb.Append(input[i + 1]);
                    i++;
                }

                continue;
            }

            if (char.IsLowSurrogate(ch))
            {
                continue;
            }

            if (char.IsControl(ch) || IsBidiControl(ch))
            {
                continue;
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }

    private static bool ContainsControlCharacters(string value)
    {
        foreach (var ch in value)
        {
            if (char.IsControl(ch) || IsBidiControl(ch))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsBidiControl(char ch)
        => ch is '\u061C' or '\u200E' or '\u200F'
            || (ch >= '\u202A' && ch <= '\u202E')
            || (ch >= '\u2066' && ch <= '\u2069');

    private static string SliceByCharLimitOnRuneBoundary(string text, int maxChars)
    {
        if (text.Length <= maxChars)
        {
            return text;
        }

        var charCount = 0;
        foreach (var rune in text.EnumerateRunes())
        {
            if (charCount + rune.Utf16SequenceLength > maxChars)
            {
                break;
            }

            charCount += rune.Utf16SequenceLength;
        }

        return text[..charCount];
    }

    private static string TruncateUtf8(string text, int maxUtf8Bytes, bool forceSuffix)
    {
        var byteCount = Encoding.UTF8.GetByteCount(text);
        if (!forceSuffix && byteCount <= maxUtf8Bytes)
        {
            return text;
        }

        var budget = Math.Max(0, maxUtf8Bytes - TruncationSuffixUtf8Bytes);
        var usedBytes = 0;
        var usedChars = 0;

        foreach (var rune in text.EnumerateRunes())
        {
            if (usedBytes + rune.Utf8SequenceLength > budget)
            {
                break;
            }

            usedBytes += rune.Utf8SequenceLength;
            usedChars += rune.Utf16SequenceLength;
        }

        return string.Concat(text.AsSpan(0, usedChars), TruncationSuffix);
    }
}
