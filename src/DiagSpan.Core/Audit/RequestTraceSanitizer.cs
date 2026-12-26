using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace DiagSpan.Core.Audit;

internal static partial class RequestTraceSanitizer
{
    private const int MaxFields = 64;
    private const int MaxFieldLength = 96;
    private const int MaxParameters = 32;
    private const int MaxParameterKeyLength = 40;
    private const int MaxParameterValueLength = 256;

    private static readonly HashSet<string> AllowedDirections = new(StringComparer.OrdinalIgnoreCase)
    {
        "host_to_client",
        "client_to_host",
        "mcp_inbound",
        "lifecycle",
    };

    private static readonly Dictionary<string, string> AllowedResults = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Success"] = "Success",
        ["Failed"] = "Failed",
        ["Timeout"] = "Timeout",
        ["Denied"] = "Denied",
    };

    private static readonly HashSet<string> AllowedInitiators = new(StringComparer.OrdinalIgnoreCase)
    {
        "mcp",
        "mcp_call",
        "mcp_inbound",
        "mcp_tool",
        "mcp_refresh",
        "mcp_probe",
        "mcp_host",
        "manual_refresh",
        "scheduled",
        "system",
        "self_test",
        "client",
        "server",
        "operator",
        "probe",
        "lifecycle",
        "unknown",
    };

    private static readonly HashSet<string> AllowedAuthIdentities = new(StringComparer.OrdinalIgnoreCase)
    {
        "mtls",
        "mtls_client",
        "mtls_device",
        "bearer",
        "bearer_temp",
        "bearer_ephemeral",
        "bearer_persistent",
        "bearer_dpapi",
        "bearer_session",
        "loopback",
        "lan_https",
        "peer_ip",
        "self_test",
        "system",
        "anonymous",
        "unauthenticated",
        "denied",
        "none",
        "unknown",
        "redacted",
    };

    private static readonly HashSet<string> AllowedScopes = new(StringComparer.OrdinalIgnoreCase)
    {
        "none",
        "overview",
        "identity",
        "network",
        "system",
        "systemInfo",
        "securityEvents",
        "processArguments",
        "events",
        "refresh",
        "connectivity",
        "audit",
    };

    private static readonly Dictionary<string, string> AllowedLogNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["System"] = "System",
        ["Application"] = "Application",
    };

    private static readonly Dictionary<string, string> AllowedEventLevels = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Critical"] = "Critical",
        ["Error"] = "Error",
        ["Warning"] = "Warning",
        ["Information"] = "Information",
        ["Verbose"] = "Verbose",
    };

    private static readonly Dictionary<string, string> AllowedProbeMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ICMP"] = "ICMP",
        ["DNS"] = "DNS",
        ["TCP"] = "TCP",
    };

    private static readonly string[] ForbiddenKeywords =
    [
        "token",
        "cert",
        "password",
        "passwd",
        "secret",
        "privatekey",
        "private_key",
        "commandline",
        "command_line",
        "cmdline",
        "bearer",
        "cookie",
        "credential",
        "authorization",
        "pktmon",
    ];

    // Strict whitelist of allowed field path segments from DiagSpan overview, network, system, events, probe, and audit schemas.
    // Explicitly allows "message" as a requested field name while excluding secret/forbidden fields (token/cert/password/commandLine/security).
    private static readonly HashSet<string> AllowedFieldSegments = new(StringComparer.OrdinalIgnoreCase)
    {
        // Identity & overview
        "identity",
        "deviceId",
        "hostname",
        "domainName",
        "clientVersion",
        "windowsMajorVersion",
        "windowsBuild",
        "osArchitecture",
        "uptimeSeconds",
        "lastBootTime",
        "collectedAtUtc",
        "lastSeenUtc",
        "snapshotAgeSeconds",
        "status",
        "overview",

        // Diagnostics overview
        "diagnostics",
        "cpuUsage",
        "usagePercent",
        "sampleDurationMs",
        "physicalMemory",
        "totalBytes",
        "availableBytes",
        "systemDrive",
        "processes",
        "processCount",
        "topMemoryWorkingSets",
        "rank",
        "workingSetBytes",
        "services",
        "totalCount",
        "runningCount",
        "stoppedCount",
        "otherStateCount",
        "networkInterfaces",
        "operationalUpCount",
        "systemEvents",
        "applicationEvents",
        "lookbackHours",
        "criticalCount",
        "errorCount",
        "warningCount",
        "topEventIds",
        "eventId",
        "count",
        "inspectedEventCount",
        "truncated",

        // Network diagnostics
        "networkDiagnostics",
        "network",
        "adapters",
        "name",
        "interfaceIndex",
        "linkSpeedMbps",
        "macAddress",
        "ipv4Address",
        "subnetMask",
        "defaultGateway",
        "dnsServers",
        "dhcpEnabled",
        "mtu",
        "adapterStatistics",
        "statistics",
        "bytesReceivedPerSec",
        "bytesSentPerSec",
        "packetsReceivedErrors",
        "packetsOutboundErrors",
        "packetsReceivedDiscards",
        "packetsOutboundDiscards",
        "routes",
        "destinationPrefix",
        "nextHop",
        "routeMetric",
        "tcpConnections",
        "connections",
        "localAddress",
        "localPort",
        "remoteAddress",
        "remotePort",
        "state",
        "owningPid",
        "listeners",
        "firewallProfiles",
        "enabled",
        "defaultInboundAction",
        "wifi",
        "ssid",
        "signalQualityPercent",
        "band",
        "channel",

        // System diagnostics (commandLine intentionally omitted)
        "systemDiagnostics",
        "systemInfo",
        "system",
        "pid",
        "cpuPercent",
        "startTime",
        "displayName",
        "startType",
        "cpu",
        "logicalProcessorCount",
        "perCoreUsagePercent",
        "memory",
        "committedBytes",
        "pagesPerSec",
        "disks",
        "driveLetter",
        "freeBytes",
        "readBytesPerSec",
        "writeBytesPerSec",
        "avgDiskSecPerTransfer",
        "os",
        "installDate",
        "pendingReboot",
        "recentHotfixes",
        "hotfixes",
        "kbId",
        "bugcheck",
        "lastBugCheckCode",
        "lastBugCheckTime",
        "dumpFilePresent",

        "securityEvents",
        "processArguments",
        // Events (message explicitly permitted as a field name)
        "events",
        "logName",
        "eventRecordId",
        "timeCreated",
        "providerName",
        "level",
        "message",
        "taskCategory",
        "nextCursor",

        // Connectivity probe
        "connectivityResults",
        "connectivity",
        "probe",
        "probeAliases",
        "endpointAlias",
        "target",
        "method",
        "success",
        "latencyMs",
        "errorCode",
        "checkedAtUtc",

        // Refresh & audit summary
        "requestId",
        "refresh",
        "logs",
        "requestPayload",
        "responseSummary",
        "correlatedEntries",
        "returnedFieldCount",
        "inspectedCount",
        "bytes",
        "durationMs",
        "direction",
        "result",
        "initiator",
        "authIdentity",
        "peerIpv4",
        "sessionId",
        "timestampUtc",
    };

    private static readonly Dictionary<string, (string CanonicalKey, Func<string, string?> Validator)> AllowedParameters =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["deviceId"] = ("deviceId", SanitizeDeviceId),
            ["sessionId"] = ("sessionId", SanitizeSessionId),
            ["requestId"] = ("requestId", TrySanitizeExistingRequestId),
            ["targetRequestId"] = ("targetRequestId", TrySanitizeExistingRequestId),
            ["refresh"] = ("refresh", SanitizeBool),
            ["hasCursor"] = ("hasCursor", SanitizeBool),
            ["includeConnections"] = ("includeConnections", SanitizeBool),
            ["includeRoutes"] = ("includeRoutes", SanitizeBool),
            ["includeStatistics"] = ("includeStatistics", SanitizeBool),
            ["includeHotfixes"] = ("includeHotfixes", SanitizeBool),
            ["includeWifi"] = ("includeWifi", SanitizeBool),
            ["includeFirewall"] = ("includeFirewall", SanitizeBool),
            ["includeDisks"] = ("includeDisks", SanitizeBool),
            ["includeBugcheck"] = ("includeBugcheck", SanitizeBool),
            ["includeProcesses"] = ("includeProcesses", SanitizeBool),
            ["includeServices"] = ("includeServices", SanitizeBool),
            ["includeAdapters"] = ("includeAdapters", SanitizeBool),
            ["includeEvents"] = ("includeEvents", SanitizeBool),
            ["maxProcesses"] = ("maxProcesses", v => SanitizeBoundedInt(v, 0, 500)),
            ["maxResults"] = ("maxResults", v => SanitizeBoundedInt(v, 1, 1000)),
            ["limit"] = ("limit", v => SanitizeBoundedInt(v, 1, 1000)),
            ["offset"] = ("offset", v => SanitizeBoundedInt(v, 0, 100000)),
            ["lookbackHours"] = ("lookbackHours", v => SanitizeBoundedInt(v, 1, 720)),
            ["logName"] = ("logName", SanitizeLogName),
            ["level"] = ("level", v => SanitizeEnumList(v, AllowedEventLevels, 1)),
            ["levels"] = ("levels", v => SanitizeEnumList(v, AllowedEventLevels, 5)),
            ["startTimeUtc"] = ("startTimeUtc", SanitizeIsoTimestampUtc),
            ["endTimeUtc"] = ("endTimeUtc", SanitizeIsoTimestampUtc),
            ["providerName"] = ("providerName", v => SanitizeProviderList(v, 1)),
            ["providerNames"] = ("providerNames", v => SanitizeProviderList(v, 10)),
            ["providerCount"] = ("providerCount", v => SanitizeBoundedInt(v, 0, 50)),
            ["eventId"] = ("eventId", v => SanitizeEventIdList(v, 1)),
            ["eventIds"] = ("eventIds", v => SanitizeEventIdList(v, 20)),
            ["cursor"] = ("cursor", SanitizeCursor),
            ["direction"] = ("direction", TrySanitizeDirection),
            ["method"] = ("method", TrySanitizeMethod),
            ["result"] = ("result", TrySanitizeResult),
            ["peerIpv4"] = ("peerIpv4", SanitizePeerIpv4),
            ["endpointAlias"] = ("endpointAlias", SanitizeEndpointAlias),
            ["alias"] = ("alias", SanitizeEndpointAlias),
            ["targets"] = ("targets", v => SanitizeEndpointAliasList(v, 5)),
            ["probeMethod"] = ("probeMethod", v => SanitizeEnumList(v, AllowedProbeMethods, 1)),
            ["methods"] = ("methods", v => SanitizeEnumList(v, AllowedProbeMethods, 3)),
            ["fields"] = ("fields", SanitizeFieldsParameter),
            ["scope"] = ("scope", SanitizeScope),
            ["scopes"] = ("scopes", SanitizeScopeList),
            ["category"] = ("category", SanitizeScope),
        };

    public static RequestTrace Sanitize(RequestTrace entry)
    {
        var requestId = TrySanitizeExistingRequestId(entry.RequestId) ?? RequestJournal.NewId();
        var timestampUtc = entry.TimestampUtc == default
            ? DateTimeOffset.UtcNow
            : entry.TimestampUtc.ToUniversalTime();

        return new RequestTrace
        {
            RequestId = requestId,
            TimestampUtc = timestampUtc,
            Direction = TrySanitizeDirection(entry.Direction) ?? "unknown",
            SessionId = SanitizeSessionId(entry.SessionId),
            DeviceId = SanitizeDeviceId(entry.DeviceId),
            PeerIpv4 = SanitizePeerIpv4(entry.PeerIpv4),
            Method = TrySanitizeMethod(entry.Method) ?? "unknown",
            Fields = SanitizeFields(entry.Fields),
            Parameters = SanitizeParameters(entry.Parameters),
            CacheHit = entry.CacheHit,
            ReturnedFieldCount = entry.ReturnedFieldCount is >= 0 ? entry.ReturnedFieldCount : null,
            InspectedCount = entry.InspectedCount is >= 0 ? entry.InspectedCount : null,
            Truncated = entry.Truncated,
            Bytes = entry.Bytes is >= 0 ? entry.Bytes : null,
            DurationMs = entry.DurationMs is >= 0 ? entry.DurationMs : null,
            Result = TrySanitizeResult(entry.Result) ?? "Unknown",
            ErrorCode = SanitizeErrorCode(entry.ErrorCode),
            Initiator = SanitizeInitiator(entry.Initiator),
            AuthIdentity = SanitizeAuthIdentity(entry.AuthIdentity),
        };
    }

    public static RequestTrace CloneForSnapshot(RequestTrace sanitized)
    {
        return sanitized with
        {
            Fields = sanitized.Fields.Length == 0 ? [] : (string[])sanitized.Fields.Clone(),
            Parameters = sanitized.Parameters is null
                ? null
                : new Dictionary<string, string>(sanitized.Parameters, StringComparer.Ordinal),
        };
    }

    private static string? TrySanitizeExistingRequestId(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length != 32 || ContainsControlOrWhitespace(value))
        {
            return null;
        }

        return Guid.TryParseExact(value, "N", out var guid)
            ? guid.ToString("N")
            : null;
    }

    private static string? TrySanitizeDirection(string? value)
    {
        if (string.IsNullOrEmpty(value) || ContainsControlOrWhitespace(value))
        {
            return null;
        }

        return AllowedDirections.Contains(value)
            ? value.ToLowerInvariant()
            : null;
    }

    private static string? SanitizeSessionId(string? value)
    {
        if (string.IsNullOrEmpty(value) || ContainsControlOrWhitespace(value))
        {
            return null;
        }

        if (!AuditSessionIdRegex().IsMatch(value) || ContainsForbiddenKeyword(value))
        {
            return null;
        }

        return value;
    }

    private static string? SanitizeDeviceId(string? value)
    {
        if (string.IsNullOrEmpty(value) || ContainsControlOrWhitespace(value))
        {
            return null;
        }

        if (!AnonymousDeviceIdRegex().IsMatch(value) || ContainsForbiddenKeyword(value))
        {
            return null;
        }

        return value;
    }

    private static string? SanitizePeerIpv4(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 32 || ContainsControlOrWhitespace(value))
        {
            return null;
        }

        if (!IPAddress.TryParse(value, out var ip))
        {
            return null;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork && string.Equals(ip.ToString(), value, StringComparison.Ordinal))
        {
            return value;
        }

        if (ip.IsIPv4MappedToIPv6 && value.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase))
        {
            var mapped = ip.MapToIPv4().ToString();
            if (string.Equals(value, "::ffff:" + mapped, StringComparison.OrdinalIgnoreCase))
            {
                return mapped;
            }
        }

        return null;
    }

    private static string? TrySanitizeMethod(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 64 || ContainsControlOrWhitespace(value))
        {
            return null;
        }

        if (value.Contains("..", StringComparison.Ordinal) ||
            !MethodRegex().IsMatch(value) ||
            ContainsForbiddenKeyword(value))
        {
            return null;
        }

        return value;
    }

    private static string[] SanitizeFields(string[]? fields)
    {
        if (fields is null || fields.Length == 0)
        {
            return [];
        }

        var result = new List<string>(Math.Min(fields.Length, MaxFields));
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var raw in fields)
        {
            if (result.Count >= MaxFields)
            {
                break;
            }

            if (IsAllowedFieldName(raw) && seen.Add(raw))
            {
                result.Add(raw);
            }
        }

        return result.Count == 0 ? [] : [.. result];
    }

    private static bool IsAllowedFieldName(string? field)
    {
        if (string.IsNullOrEmpty(field) || field.Length > MaxFieldLength || ContainsControlOrWhitespace(field))
        {
            return false;
        }

        var segments = field.Split('.');
        if (segments.Length is < 1 or > 3)
        {
            return false;
        }

        foreach (var segment in segments)
        {
            if (segment.Length == 0 || !AllowedFieldSegments.Contains(segment))
            {
                return false;
            }
        }

        return true;
    }

    private static Dictionary<string, string>? SanitizeParameters(Dictionary<string, string>? parameters)
    {
        if (parameters is null || parameters.Count == 0)
        {
            return null;
        }

        var sanitized = new Dictionary<string, string>(StringComparer.Ordinal);

        foreach (var (rawKey, rawValue) in parameters)
        {
            if (sanitized.Count >= MaxParameters)
            {
                break;
            }

            if (string.IsNullOrEmpty(rawKey) ||
                rawKey.Length > MaxParameterKeyLength ||
                ContainsControlOrWhitespace(rawKey) ||
                string.IsNullOrEmpty(rawValue) ||
                rawValue.Length > MaxParameterValueLength ||
                ContainsControlChars(rawValue))
            {
                continue;
            }

            if (!AllowedParameters.TryGetValue(rawKey, out var rule))
            {
                continue;
            }

            var cleanValue = rule.Validator(rawValue);
            if (cleanValue is not null)
            {
                sanitized[rule.CanonicalKey] = cleanValue;
            }
        }

        return sanitized.Count == 0 ? null : sanitized;
    }

    private static string? TrySanitizeResult(string? value)
    {
        if (string.IsNullOrEmpty(value) || ContainsControlOrWhitespace(value))
        {
            return null;
        }

        return AllowedResults.TryGetValue(value, out var canonical) ? canonical : null;
    }

    private static string? SanitizeErrorCode(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 48 || ContainsControlOrWhitespace(value))
        {
            return null;
        }

        if (!ErrorCodeRegex().IsMatch(value))
        {
            return null;
        }

        // Reject raw 32-char hex strings that look like opaque IDs or hashes rather than error codes.
        if (value.Length == 32 && Guid.TryParseExact(value, "N", out _))
        {
            return null;
        }

        return value;
    }

    private static string SanitizeInitiator(string? value)
    {
        if (string.IsNullOrEmpty(value) || ContainsControlOrWhitespace(value))
        {
            return "unknown";
        }

        return AllowedInitiators.Contains(value)
            ? value.ToLowerInvariant()
            : "unknown";
    }

    private static string SanitizeAuthIdentity(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return "unknown";
        }

        if (ContainsControlOrWhitespace(value))
        {
            return "redacted";
        }

        if (AllowedAuthIdentities.Contains(value))
        {
            return value.ToLowerInvariant();
        }

        if (value.StartsWith("mtls:", StringComparison.OrdinalIgnoreCase))
        {
            var dev = SanitizeDeviceId(value[5..]);
            return dev is not null ? $"mtls:{dev}" : "redacted";
        }

        if (value.StartsWith("peer:", StringComparison.OrdinalIgnoreCase))
        {
            var ip = SanitizePeerIpv4(value[5..]);
            return ip is not null ? $"peer:{ip}" : "redacted";
        }

        if (value.StartsWith("audit:", StringComparison.OrdinalIgnoreCase))
        {
            var sid = SanitizeSessionId(value[6..]);
            return sid is not null ? $"audit:{sid}" : "redacted";
        }

        return "redacted";
    }

    private static string? SanitizeBool(string value)
    {
        if (string.Equals(value, "true", StringComparison.OrdinalIgnoreCase))
        {
            return "true";
        }

        if (string.Equals(value, "false", StringComparison.OrdinalIgnoreCase))
        {
            return "false";
        }

        return null;
    }

    private static string? SanitizeBoundedInt(string value, int min, int max)
    {
        if (ContainsControlOrWhitespace(value) || !DigitsOnlyRegex().IsMatch(value))
        {
            return null;
        }

        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) ||
            parsed < min ||
            parsed > max)
        {
            return null;
        }

        return parsed.ToString(CultureInfo.InvariantCulture);
    }

    private static string? SanitizeLogName(string value)
    {
        if (ContainsControlOrWhitespace(value))
        {
            return null;
        }

        return AllowedLogNames.TryGetValue(value, out var canonical) ? canonical : null;
    }

    private static string? SanitizeIsoTimestampUtc(string value)
    {
        if (ContainsControlOrWhitespace(value) || !IsoTimestampRegex().IsMatch(value))
        {
            return null;
        }

        if (!DateTimeOffset.TryParse(
                value,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out var dto))
        {
            return null;
        }

        return dto.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.FFFFFFFZ", CultureInfo.InvariantCulture);
    }

    private static string? SanitizeEnumList(string value, Dictionary<string, string> allowed, int maxItems)
    {
        if (ContainsControlOrWhitespace(value))
        {
            return null;
        }

        var parts = value.Split(',');
        if (parts.Length == 0 || parts.Length > maxItems)
        {
            return null;
        }

        var normalized = new List<string>(parts.Length);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var part in parts)
        {
            if (!allowed.TryGetValue(part, out var canonical))
            {
                return null;
            }

            if (seen.Add(canonical))
            {
                normalized.Add(canonical);
            }
        }

        return string.Join(',', normalized);
    }

    private static string? SanitizeProviderList(string value, int maxItems)
    {
        if (ContainsControlOrWhitespace(value))
        {
            return null;
        }

        var parts = value.Split(',');
        if (parts.Length == 0 || parts.Length > maxItems)
        {
            return null;
        }

        var normalized = new List<string>(parts.Length);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var part in parts)
        {
            if (part.Length is 0 or > 64 ||
                part.Contains("..", StringComparison.Ordinal) ||
                !ProviderNameRegex().IsMatch(part) ||
                ContainsForbiddenKeyword(part))
            {
                return null;
            }

            if (seen.Add(part))
            {
                normalized.Add(part);
            }
        }

        return string.Join(',', normalized);
    }

    private static string? SanitizeEventIdList(string value, int maxItems)
    {
        if (ContainsControlOrWhitespace(value))
        {
            return null;
        }

        var parts = value.Split(',');
        if (parts.Length == 0 || parts.Length > maxItems)
        {
            return null;
        }

        var normalized = new List<string>(parts.Length);
        var seen = new HashSet<int>();

        foreach (var part in parts)
        {
            if (!DigitsOnlyRegex().IsMatch(part) ||
                !int.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out var id) ||
                id is < 0 or > 65535)
            {
                return null;
            }

            if (seen.Add(id))
            {
                normalized.Add(id.ToString(CultureInfo.InvariantCulture));
            }
        }

        return string.Join(',', normalized);
    }

    private static string? SanitizeCursor(string value)
    {
        if (ContainsControlOrWhitespace(value) ||
            !CursorRegex().IsMatch(value) ||
            ContainsForbiddenKeyword(value))
        {
            return null;
        }

        return value;
    }

    private static string? SanitizeEndpointAlias(string value)
    {
        if (ContainsControlOrWhitespace(value) ||
            !EndpointAliasRegex().IsMatch(value) ||
            ContainsForbiddenKeyword(value))
        {
            return null;
        }

        return value;
    }

    private static string? SanitizeEndpointAliasList(string value, int maxItems)
    {
        if (ContainsControlOrWhitespace(value))
        {
            return null;
        }

        var parts = value.Split(',');
        if (parts.Length == 0 || parts.Length > maxItems)
        {
            return null;
        }

        var normalized = new List<string>(parts.Length);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var part in parts)
        {
            var clean = SanitizeEndpointAlias(part);
            if (clean is null)
            {
                return null;
            }

            if (seen.Add(clean))
            {
                normalized.Add(clean);
            }
        }

        return normalized.Count == 0 ? null : string.Join(',', normalized);
    }

    private static string? SanitizeScope(string value)
    {
        if (ContainsControlOrWhitespace(value))
        {
            return null;
        }

        return AllowedScopes.TryGetValue(value, out var canonical) ? canonical : null;
    }

    private static string? SanitizeScopeList(string value)
    {
        if (ContainsControlOrWhitespace(value))
        {
            return null;
        }

        var parts = value.Split(',');
        if (parts.Length == 0 || parts.Length > 6)
        {
            return null;
        }

        var normalized = new List<string>(parts.Length);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in parts)
        {
            if (!AllowedScopes.TryGetValue(part, out var canonical))
            {
                return null;
            }

            if (seen.Add(canonical))
            {
                normalized.Add(canonical);
            }
        }

        return normalized.Count == 0 ? null : string.Join(',', normalized);
    }

    private static string? SanitizeFieldsParameter(string value)
    {
        if (ContainsControlOrWhitespace(value))
        {
            return null;
        }

        var parts = value.Split(',');
        var valid = new List<string>(Math.Min(parts.Length, MaxFields));
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var part in parts)
        {
            if (valid.Count >= MaxFields)
            {
                break;
            }

            if (IsAllowedFieldName(part) && seen.Add(part))
            {
                valid.Add(part);
            }
        }

        return valid.Count == 0 ? null : string.Join(',', valid);
    }

    private static bool ContainsControlChars(string value)
    {
        foreach (var ch in value)
        {
            if (char.IsControl(ch))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ContainsControlOrWhitespace(string value)
    {
        foreach (var ch in value)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ContainsForbiddenKeyword(string value)
    {
        foreach (var keyword in ForbiddenKeywords)
        {
            if (value.Contains(keyword, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    [GeneratedRegex(@"\A(?:aud|audit)_[A-Za-z0-9]{8,32}\z", RegexOptions.CultureInvariant)]
    private static partial Regex AuditSessionIdRegex();

    [GeneratedRegex(@"\Adev_(?:[A-Za-z0-9_-]{22}|[A-Za-z0-9]{6,32})\z", RegexOptions.CultureInvariant)]
    private static partial Regex AnonymousDeviceIdRegex();

    [GeneratedRegex(@"\A[A-Za-z][A-Za-z0-9_./-]{0,63}\z", RegexOptions.CultureInvariant)]
    private static partial Regex MethodRegex();

    [GeneratedRegex(@"\A[A-Za-z][A-Za-z0-9_]{1,47}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ErrorCodeRegex();

    [GeneratedRegex(@"\A\d{1,6}\z", RegexOptions.CultureInvariant)]
    private static partial Regex DigitsOnlyRegex();

    [GeneratedRegex(@"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})\z", RegexOptions.CultureInvariant)]
    private static partial Regex IsoTimestampRegex();

    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ProviderNameRegex();

    [GeneratedRegex(@"\A[A-Za-z0-9_-]{1,48}\z", RegexOptions.CultureInvariant)]
    private static partial Regex CursorRegex();

    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9_-]{0,31}\z", RegexOptions.CultureInvariant)]
    private static partial Regex EndpointAliasRegex();
}
