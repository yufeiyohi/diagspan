using System.Globalization;
using System.Text.RegularExpressions;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Sessions;

namespace DiagSpan.Mcp;

internal static partial class OverviewSanitizer
{
    private const string StatusAvailable = "Available";
    private const string StatusRestrictedByPolicy = "RestrictedByPolicy";
    private const string StatusInsufficientPermissions = "InsufficientPermissions";
    private const string StatusUnavailable = "Unavailable";
    private const string StatusTimedOut = "TimedOut";
    private const string StatusUnknownError = "UnknownError";

    private const int MaxCpuSampleDurationMs = 60_000;
    private const int MaxEventLookbackHours = 24 * 365;
    private const int MaxCollectionScanCount = 256;

    private static readonly DateTimeOffset MinAllowedTimestampUtc = new(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset MaxAllowedTimestampUtc = new(2100, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan MaxAllowedUptime = TimeSpan.FromDays(36500);

    public static McpDeviceSummary ToDeviceSummary(
        string deviceId,
        DeviceSessionSnapshot snapshot,
        DiagnosticScopes allowedScopes = DiagnosticScopes.None)
    {
        var overview = snapshot.LatestOverview;
        var clientVersion = SanitizeVersion(overview?.ClientVersion ?? snapshot.ClientVersion);
        var windowsMajor = SanitizeWindowsMajorVersion(overview?.WindowsVersion);
        var architecture = SanitizeArchitecture(overview?.OsArchitecture);
        var collectedAt = SanitizeCollectedAtUtc(overview?.CollectedAtUtc);
        var lastSeen = SanitizeCollectedAtUtc(snapshot.LastSeenAtUtc);

        var effectiveScopes = (overview?.Details?.Scopes ?? DiagnosticScopes.None) & allowedScopes;
        string? hostname = null;
        if (effectiveScopes.HasFlag(DiagnosticScopes.Identity)
            && overview?.ComputerName is { IsAvailable: true } computerNameField)
        {
            hostname = DetailsSanitizer.SanitizeHostname(computerNameField.Value);
        }

        return new McpDeviceSummary(
            DeviceId: deviceId,
            ClientVersion: clientVersion.Value,
            WindowsMajorVersion: windowsMajor.Value,
            OsArchitecture: architecture.Value,
            CollectedAtUtc: collectedAt,
            Hostname: hostname,
            LastSeenUtc: lastSeen);
    }

    public static McpDeviceOverviewResult ToDeviceOverview(
        string deviceId,
        DeviceSessionSnapshot snapshot,
        DiagnosticScopes allowedScopes = DiagnosticScopes.None,
        DateTimeOffset? utcNow = null)
    {
        var overview = snapshot.LatestOverview;
        var effectiveScopes = (overview?.Details?.Scopes ?? DiagnosticScopes.None) & allowedScopes;
        var projected = McpDetailPolicyBridge.Project(overview?.Details, effectiveScopes);

        McpSanitizedField<string> hostname;
        McpSanitizedField<string> domainName;
        McpSanitizedField<string> lastBootTime;

        if (!effectiveScopes.HasFlag(DiagnosticScopes.Identity))
        {
            hostname = new McpSanitizedField<string>(null, StatusRestrictedByPolicy);
            domainName = new McpSanitizedField<string>(null, StatusRestrictedByPolicy);
            lastBootTime = new McpSanitizedField<string>(null, StatusRestrictedByPolicy);
        }
        else
        {
            hostname = SanitizeHostnameField(overview?.ComputerName);
            var safeDomain = DetailsSanitizer.SanitizeRedactedText(projected?.DomainName, 128, allowNewlines: false);
            domainName = safeDomain is not null
                ? new McpSanitizedField<string>(safeDomain, StatusAvailable)
                : new McpSanitizedField<string>(null, StatusUnavailable);
            var safeBoot = SanitizeCollectedAtUtc(projected?.LastBootTime);
            lastBootTime = safeBoot is not null
                ? new McpSanitizedField<string>(safeBoot, StatusAvailable)
                : new McpSanitizedField<string>(null, StatusUnavailable);
        }

        long? snapshotAgeSeconds = null;
        if (utcNow is DateTimeOffset now && snapshot.LastReceivedAtUtc is DateTimeOffset receivedAt)
        {
            snapshotAgeSeconds = Math.Max(0L, (long)Math.Floor((now - receivedAt).TotalSeconds));
        }

        return new McpDeviceOverviewResult(
            DeviceId: deviceId,
            ClientVersion: SanitizeVersion(overview?.ClientVersion ?? snapshot.ClientVersion),
            WindowsMajorVersion: SanitizeWindowsMajorVersion(overview?.WindowsVersion),
            WindowsBuild: SanitizeWindowsBuild(overview?.WindowsBuild),
            OsArchitecture: SanitizeArchitecture(overview?.OsArchitecture),
            UptimeSeconds: SanitizeUptimeSeconds(overview?.Uptime),
            CollectedAtUtc: SanitizeCollectedAtUtc(overview?.CollectedAtUtc),
            Diagnostics: SanitizeDiagnostics(overview?.Diagnostics),
            Hostname: hostname,
            DomainName: domainName,
            LastBootTime: lastBootTime,
            SnapshotAgeSeconds: snapshotAgeSeconds,
            ProbeAliases: projected?.ProbeAliases);
    }

    internal static McpSanitizedField<string> SanitizeHostnameField(OverviewField<string>? field)
    {
        if (field is null)
        {
            return new McpSanitizedField<string>(null, StatusUnavailable);
        }

        if (!field.IsAvailable)
        {
            return new McpSanitizedField<string>(null, MapUnavailableStatus(field.Status));
        }

        var safe = DetailsSanitizer.SanitizeHostname(field.Value);
        return safe is not null
            ? new McpSanitizedField<string>(safe, StatusAvailable)
            : new McpSanitizedField<string>(null, StatusUnavailable);
    }

    internal static McpDiagnosticsSummary? SanitizeDiagnostics(SystemDiagnosticsSummary? diagnostics)
    {
        if (diagnostics is null)
        {
            return null;
        }

        return new McpDiagnosticsSummary(
            CollectedAtUtc: SanitizeCollectedAtUtc(diagnostics.CollectedAtUtc),
            CpuUsage: SanitizeCpuUsage(diagnostics.CpuUsage),
            PhysicalMemory: SanitizePhysicalMemory(diagnostics.PhysicalMemory),
            SystemDrive: SanitizeSystemDrive(diagnostics.SystemDrive),
            Processes: SanitizeProcesses(diagnostics.Processes),
            Services: SanitizeServices(diagnostics.Services),
            NetworkInterfaces: SanitizeNetworkInterfaces(diagnostics.NetworkInterfaces),
            SystemEvents: SanitizeEventLogChannel(diagnostics.SystemEvents),
            ApplicationEvents: SanitizeEventLogChannel(diagnostics.ApplicationEvents));
    }

    internal static McpSanitizedField<McpCpuUsageSummary> SanitizeCpuUsage(OverviewField<CpuUsageSummary?>? field)
    {
        if (field is null)
        {
            return new McpSanitizedField<McpCpuUsageSummary>(null, StatusUnavailable);
        }

        if (!field.IsAvailable)
        {
            return new McpSanitizedField<McpCpuUsageSummary>(null, MapUnavailableStatus(field.Status));
        }

        if (field.Value is not CpuUsageSummary raw)
        {
            return new McpSanitizedField<McpCpuUsageSummary>(null, StatusUnavailable);
        }

        double? usagePercent = double.IsFinite(raw.UsagePercent) && raw.UsagePercent is >= 0.0 and <= 100.0
            ? (raw.UsagePercent == 0.0 ? 0.0 : raw.UsagePercent)
            : null;
        int? sampleDurationMs = raw.SampleDurationMs is > 0 and <= MaxCpuSampleDurationMs
            ? raw.SampleDurationMs
            : null;

        if (usagePercent is null && sampleDurationMs is null)
        {
            return new McpSanitizedField<McpCpuUsageSummary>(null, StatusUnavailable);
        }

        return new McpSanitizedField<McpCpuUsageSummary>(
            new McpCpuUsageSummary(usagePercent, sampleDurationMs),
            StatusAvailable);
    }

    internal static McpSanitizedField<McpPhysicalMemorySummary> SanitizePhysicalMemory(OverviewField<PhysicalMemorySummary?>? field)
    {
        if (field is null)
        {
            return new McpSanitizedField<McpPhysicalMemorySummary>(null, StatusUnavailable);
        }

        if (!field.IsAvailable)
        {
            return new McpSanitizedField<McpPhysicalMemorySummary>(null, MapUnavailableStatus(field.Status));
        }

        if (field.Value is not PhysicalMemorySummary raw)
        {
            return new McpSanitizedField<McpPhysicalMemorySummary>(null, StatusUnavailable);
        }

        long? totalBytes = raw.TotalBytes > 0 ? raw.TotalBytes : null;
        long? availableBytes = raw.AvailableBytes >= 0 && (totalBytes is null || raw.AvailableBytes <= totalBytes.Value)
            ? raw.AvailableBytes
            : null;

        if (totalBytes is null && availableBytes is null)
        {
            return new McpSanitizedField<McpPhysicalMemorySummary>(null, StatusUnavailable);
        }

        return new McpSanitizedField<McpPhysicalMemorySummary>(
            new McpPhysicalMemorySummary(totalBytes, availableBytes),
            StatusAvailable);
    }

    internal static McpSanitizedField<McpSystemDriveSummary> SanitizeSystemDrive(OverviewField<SystemDriveSummary?>? field)
    {
        if (field is null)
        {
            return new McpSanitizedField<McpSystemDriveSummary>(null, StatusUnavailable);
        }

        if (!field.IsAvailable)
        {
            return new McpSanitizedField<McpSystemDriveSummary>(null, MapUnavailableStatus(field.Status));
        }

        if (field.Value is not SystemDriveSummary raw)
        {
            return new McpSanitizedField<McpSystemDriveSummary>(null, StatusUnavailable);
        }

        long? totalBytes = raw.TotalBytes > 0 ? raw.TotalBytes : null;
        long? availableBytes = raw.AvailableBytes >= 0 && (totalBytes is null || raw.AvailableBytes <= totalBytes.Value)
            ? raw.AvailableBytes
            : null;

        if (totalBytes is null && availableBytes is null)
        {
            return new McpSanitizedField<McpSystemDriveSummary>(null, StatusUnavailable);
        }

        return new McpSanitizedField<McpSystemDriveSummary>(
            new McpSystemDriveSummary(totalBytes, availableBytes),
            StatusAvailable);
    }

    internal static McpSanitizedField<McpProcessSummary> SanitizeProcesses(OverviewField<ProcessSummary?>? field)
    {
        if (field is null)
        {
            return new McpSanitizedField<McpProcessSummary>(null, StatusUnavailable);
        }

        if (!field.IsAvailable)
        {
            return new McpSanitizedField<McpProcessSummary>(null, MapUnavailableStatus(field.Status));
        }

        if (field.Value is not ProcessSummary raw)
        {
            return new McpSanitizedField<McpProcessSummary>(null, StatusUnavailable);
        }

        int? processCount = raw.ProcessCount >= 0 ? raw.ProcessCount : null;
        var topEntries = new List<McpRankedProcessMemoryEntry>(DiagnosticsLimits.MaxTopMemoryProcesses);
        var wasTruncated = raw.Truncated;

        if (raw.TopMemoryWorkingSets is not null)
        {
            var scanned = 0;
            foreach (var entry in raw.TopMemoryWorkingSets)
            {
                if (scanned >= MaxCollectionScanCount)
                {
                    wasTruncated = true;
                    break;
                }

                scanned++;
                if (entry is null || entry.Rank <= 0 || entry.WorkingSetBytes < 0)
                {
                    continue;
                }

                if (topEntries.Count >= DiagnosticsLimits.MaxTopMemoryProcesses)
                {
                    wasTruncated = true;
                    break;
                }

                topEntries.Add(new McpRankedProcessMemoryEntry(entry.Rank, entry.WorkingSetBytes));
            }
        }

        if (processCount is null && topEntries.Count == 0)
        {
            return new McpSanitizedField<McpProcessSummary>(null, StatusUnavailable);
        }

        return new McpSanitizedField<McpProcessSummary>(
            new McpProcessSummary(processCount, topEntries, wasTruncated),
            StatusAvailable);
    }

    internal static McpSanitizedField<McpServiceSummary> SanitizeServices(OverviewField<ServiceSummary?>? field)
    {
        if (field is null)
        {
            return new McpSanitizedField<McpServiceSummary>(null, StatusUnavailable);
        }

        if (!field.IsAvailable)
        {
            return new McpSanitizedField<McpServiceSummary>(null, MapUnavailableStatus(field.Status));
        }

        if (field.Value is not ServiceSummary raw)
        {
            return new McpSanitizedField<McpServiceSummary>(null, StatusUnavailable);
        }

        int? totalCount = raw.TotalCount >= 0 ? raw.TotalCount : null;
        int? runningCount = raw.RunningCount >= 0 && (totalCount is null || raw.RunningCount <= totalCount.Value)
            ? raw.RunningCount
            : null;
        int? stoppedCount = raw.StoppedCount >= 0 && (totalCount is null || raw.StoppedCount <= totalCount.Value)
            ? raw.StoppedCount
            : null;
        int? otherStateCount = raw.OtherStateCount >= 0 && (totalCount is null || raw.OtherStateCount <= totalCount.Value)
            ? raw.OtherStateCount
            : null;

        if (totalCount is null && runningCount is null && stoppedCount is null && otherStateCount is null)
        {
            return new McpSanitizedField<McpServiceSummary>(null, StatusUnavailable);
        }

        return new McpSanitizedField<McpServiceSummary>(
            new McpServiceSummary(totalCount, runningCount, stoppedCount, otherStateCount),
            StatusAvailable);
    }

    internal static McpSanitizedField<McpNetworkInterfaceSummary> SanitizeNetworkInterfaces(OverviewField<NetworkInterfaceSummary?>? field)
    {
        if (field is null)
        {
            return new McpSanitizedField<McpNetworkInterfaceSummary>(null, StatusUnavailable);
        }

        if (!field.IsAvailable)
        {
            return new McpSanitizedField<McpNetworkInterfaceSummary>(null, MapUnavailableStatus(field.Status));
        }

        if (field.Value is not NetworkInterfaceSummary raw)
        {
            return new McpSanitizedField<McpNetworkInterfaceSummary>(null, StatusUnavailable);
        }

        int? totalCount = raw.TotalCount >= 0 ? raw.TotalCount : null;
        int? operationalUpCount = raw.OperationalUpCount >= 0 && (totalCount is null || raw.OperationalUpCount <= totalCount.Value)
            ? raw.OperationalUpCount
            : null;

        if (totalCount is null && operationalUpCount is null)
        {
            return new McpSanitizedField<McpNetworkInterfaceSummary>(null, StatusUnavailable);
        }

        return new McpSanitizedField<McpNetworkInterfaceSummary>(
            new McpNetworkInterfaceSummary(totalCount, operationalUpCount),
            StatusAvailable);
    }

    internal static McpSanitizedField<McpEventLogChannelSummary> SanitizeEventLogChannel(OverviewField<EventLogChannelSummary?>? field)
    {
        if (field is null)
        {
            return new McpSanitizedField<McpEventLogChannelSummary>(null, StatusUnavailable);
        }

        if (!field.IsAvailable)
        {
            return new McpSanitizedField<McpEventLogChannelSummary>(null, MapUnavailableStatus(field.Status));
        }

        if (field.Value is not EventLogChannelSummary raw)
        {
            return new McpSanitizedField<McpEventLogChannelSummary>(null, StatusUnavailable);
        }

        int? lookbackHours = raw.LookbackHours is > 0 and <= MaxEventLookbackHours ? raw.LookbackHours : null;
        int? criticalCount = raw.CriticalCount >= 0 ? raw.CriticalCount : null;
        int? errorCount = raw.ErrorCount >= 0 ? raw.ErrorCount : null;
        int? warningCount = raw.WarningCount >= 0 ? raw.WarningCount : null;
        int? inspectedEventCount = raw.InspectedEventCount >= 0 ? raw.InspectedEventCount : null;

        var topEventIds = new List<McpEventIdCount>(DiagnosticsLimits.MaxTopEventIdsPerChannel);
        var wasTruncated = raw.Truncated;

        if (raw.TopEventIds is not null)
        {
            var scanned = 0;
            foreach (var entry in raw.TopEventIds)
            {
                if (scanned >= MaxCollectionScanCount)
                {
                    wasTruncated = true;
                    break;
                }

                scanned++;
                if (entry is null || entry.EventId < 0 || entry.Count <= 0)
                {
                    continue;
                }

                if (topEventIds.Count >= DiagnosticsLimits.MaxTopEventIdsPerChannel)
                {
                    wasTruncated = true;
                    break;
                }

                topEventIds.Add(new McpEventIdCount(entry.EventId, entry.Count));
            }
        }

        if (lookbackHours is null
            && criticalCount is null
            && errorCount is null
            && warningCount is null
            && inspectedEventCount is null
            && topEventIds.Count == 0)
        {
            return new McpSanitizedField<McpEventLogChannelSummary>(null, StatusUnavailable);
        }

        return new McpSanitizedField<McpEventLogChannelSummary>(
            new McpEventLogChannelSummary(
                lookbackHours,
                criticalCount,
                errorCount,
                warningCount,
                topEventIds,
                inspectedEventCount,
                wasTruncated),
            StatusAvailable);
    }

    internal static McpSanitizedField<string> SanitizeVersion(string? rawVersion)
    {
        if (string.IsNullOrWhiteSpace(rawVersion))
        {
            return new McpSanitizedField<string>(null, StatusUnavailable);
        }

        var trimmed = rawVersion.Trim();
        if (trimmed.Length > 32 || ContainsControlCharacters(trimmed))
        {
            return new McpSanitizedField<string>(null, StatusUnavailable);
        }

        var match = VersionRegex().Match(trimmed);
        if (!match.Success)
        {
            return new McpSanitizedField<string>(null, StatusUnavailable);
        }

        if (!int.TryParse(match.Groups["maj"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var major)
            || !int.TryParse(match.Groups["min"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var minor)
            || !int.TryParse(match.Groups["pat"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var patch))
        {
            return new McpSanitizedField<string>(null, StatusUnavailable);
        }

        string normalized;
        if (match.Groups["rev"].Success)
        {
            if (!int.TryParse(match.Groups["rev"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var rev))
            {
                return new McpSanitizedField<string>(null, StatusUnavailable);
            }

            normalized = FormattableString.Invariant($"{major}.{minor}.{patch}.{rev}");
        }
        else
        {
            normalized = FormattableString.Invariant($"{major}.{minor}.{patch}");
        }

        if (match.Groups["pre"].Success)
        {
            var pre = match.Groups["pre"].Value;
            normalized = $"{normalized}-{pre}";
        }

        return new McpSanitizedField<string>(normalized, StatusAvailable);
    }

    internal static McpSanitizedField<string> SanitizeWindowsMajorVersion(OverviewField<string>? field)
    {
        if (field is null)
        {
            return new McpSanitizedField<string>(null, StatusUnavailable);
        }

        if (!field.IsAvailable)
        {
            return new McpSanitizedField<string>(null, MapUnavailableStatus(field.Status));
        }

        var raw = field.Value;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return new McpSanitizedField<string>(null, StatusUnavailable);
        }

        var trimmed = raw.Trim();
        if (trimmed.Length > 128 || ContainsControlCharacters(trimmed))
        {
            return new McpSanitizedField<string>(null, StatusUnavailable);
        }

        // Strict closed allowlist: always returns a compile-time constant literal, never raw client text.
        if (Windows11Regex().IsMatch(trimmed))
        {
            return new McpSanitizedField<string>("Windows 11", StatusAvailable);
        }

        if (Windows10Regex().IsMatch(trimmed))
        {
            return new McpSanitizedField<string>("Windows 10", StatusAvailable);
        }

        if (WindowsServer2025Regex().IsMatch(trimmed))
        {
            return new McpSanitizedField<string>("Windows Server 2025", StatusAvailable);
        }

        if (WindowsServer2022Regex().IsMatch(trimmed))
        {
            return new McpSanitizedField<string>("Windows Server 2022", StatusAvailable);
        }

        if (WindowsServer2019Regex().IsMatch(trimmed))
        {
            return new McpSanitizedField<string>("Windows Server 2019", StatusAvailable);
        }

        if (WindowsServer2016Regex().IsMatch(trimmed))
        {
            return new McpSanitizedField<string>("Windows Server 2016", StatusAvailable);
        }

        return new McpSanitizedField<string>(null, StatusUnavailable);
    }

    internal static McpSanitizedField<string> SanitizeWindowsBuild(OverviewField<string>? field)
    {
        if (field is null)
        {
            return new McpSanitizedField<string>(null, StatusUnavailable);
        }

        if (!field.IsAvailable)
        {
            return new McpSanitizedField<string>(null, MapUnavailableStatus(field.Status));
        }

        var raw = field.Value;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return new McpSanitizedField<string>(null, StatusUnavailable);
        }

        var trimmed = raw.Trim();
        if (trimmed.Length > 15 || ContainsControlCharacters(trimmed))
        {
            return new McpSanitizedField<string>(null, StatusUnavailable);
        }

        var match = BuildRegex().Match(trimmed);
        if (!match.Success)
        {
            return new McpSanitizedField<string>(null, StatusUnavailable);
        }

        if (!int.TryParse(match.Groups["build"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var build)
            || build is < 1000 or > 999999)
        {
            return new McpSanitizedField<string>(null, StatusUnavailable);
        }

        if (match.Groups["ubr"].Success)
        {
            if (!int.TryParse(match.Groups["ubr"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var ubr)
                || ubr is < 0 or > 999999)
            {
                return new McpSanitizedField<string>(null, StatusUnavailable);
            }

            return new McpSanitizedField<string>(FormattableString.Invariant($"{build}.{ubr}"), StatusAvailable);
        }

        return new McpSanitizedField<string>(FormattableString.Invariant($"{build}"), StatusAvailable);
    }

    internal static McpSanitizedField<string> SanitizeArchitecture(OverviewField<string>? field)
    {
        if (field is null)
        {
            return new McpSanitizedField<string>(null, StatusUnavailable);
        }

        if (!field.IsAvailable)
        {
            return new McpSanitizedField<string>(null, MapUnavailableStatus(field.Status));
        }

        var raw = field.Value;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return new McpSanitizedField<string>(null, StatusUnavailable);
        }

        var trimmed = raw.Trim();
        if (trimmed.Length > 16 || ContainsControlCharacters(trimmed))
        {
            return new McpSanitizedField<string>(null, StatusUnavailable);
        }

        // Strict closed allowlist returning compile-time constant literals.
        return trimmed.ToUpperInvariant() switch
        {
            "X64" or "AMD64" => new McpSanitizedField<string>("X64", StatusAvailable),
            "ARM64" => new McpSanitizedField<string>("Arm64", StatusAvailable),
            "X86" => new McpSanitizedField<string>("X86", StatusAvailable),
            "ARM" => new McpSanitizedField<string>("Arm", StatusAvailable),
            _ => new McpSanitizedField<string>(null, StatusUnavailable),
        };
    }

    internal static McpSanitizedField<long?> SanitizeUptimeSeconds(OverviewField<TimeSpan?>? field)
    {
        if (field is null)
        {
            return new McpSanitizedField<long?>(null, StatusUnavailable);
        }

        if (!field.IsAvailable)
        {
            return new McpSanitizedField<long?>(null, MapUnavailableStatus(field.Status));
        }

        if (field.Value is not TimeSpan uptime)
        {
            return new McpSanitizedField<long?>(null, StatusUnavailable);
        }

        if (uptime < TimeSpan.Zero || uptime > MaxAllowedUptime)
        {
            return new McpSanitizedField<long?>(null, StatusUnavailable);
        }

        var seconds = (long)Math.Floor(uptime.TotalSeconds);
        return new McpSanitizedField<long?>(seconds, StatusAvailable);
    }

    internal static string? SanitizeCollectedAtUtc(DateTimeOffset? rawTimestamp)
    {
        if (rawTimestamp is not DateTimeOffset ts)
        {
            return null;
        }

        var utc = ts.ToUniversalTime();
        if (utc < MinAllowedTimestampUtc || utc > MaxAllowedTimestampUtc)
        {
            return null;
        }

        return utc.ToString("O", CultureInfo.InvariantCulture);
    }

    private static string MapUnavailableStatus(FieldAvailabilityStatus status) => status switch
    {
        FieldAvailabilityStatus.RestrictedByPolicy => StatusRestrictedByPolicy,
        FieldAvailabilityStatus.InsufficientPermissions => StatusInsufficientPermissions,
        FieldAvailabilityStatus.Unavailable => StatusUnavailable,
        FieldAvailabilityStatus.TimedOut => StatusTimedOut,
        FieldAvailabilityStatus.UnknownError => StatusUnknownError,
        _ => StatusUnavailable,
    };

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

    [GeneratedRegex(@"^(?<maj>[0-9]{1,4})\.(?<min>[0-9]{1,4})\.(?<pat>[0-9]{1,4})(?:\.(?<rev>[0-9]{1,4}))?(?:-(?<pre>[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*))?$", RegexOptions.CultureInvariant)]
    private static partial Regex VersionRegex();

    [GeneratedRegex(@"^Windows\s+11(?:\b|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Windows11Regex();

    [GeneratedRegex(@"^Windows\s+10(?:\b|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Windows10Regex();

    [GeneratedRegex(@"^Windows\s+Server\s+2025(?:\b|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WindowsServer2025Regex();

    [GeneratedRegex(@"^Windows\s+Server\s+2022(?:\b|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WindowsServer2022Regex();

    [GeneratedRegex(@"^Windows\s+Server\s+2019(?:\b|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WindowsServer2019Regex();

    [GeneratedRegex(@"^Windows\s+Server\s+2016(?:\b|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WindowsServer2016Regex();

    [GeneratedRegex(@"^(?<build>[0-9]{4,6})(?:\.(?<ubr>[0-9]{1,6}))?$", RegexOptions.CultureInvariant)]
    private static partial Regex BuildRegex();
}
