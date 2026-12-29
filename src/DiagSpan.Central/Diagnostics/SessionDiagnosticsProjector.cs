using System.Text;
using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Sessions;

namespace DiagSpan.Central.Diagnostics;

public static class SessionDiagnosticsProjector
{
    /// <summary>
    /// Safe Central scopes allowlist: explicitly excludes SecurityEvents and ProcessArguments always.
    /// </summary>
    public const DiagnosticScopes SafeCentralScopes =
        DiagnosticScopes.Identity
        | DiagnosticScopes.SystemInfo
        | DiagnosticScopes.Network
        | DiagnosticScopes.Events
        | DiagnosticScopes.Refresh
        | DiagnosticScopes.Connectivity;

    public static bool IsStableOwner(SessionOwnershipRecord? ownerRecord, AuthenticatedUser user)
    {
        if (ownerRecord is null)
        {
            return false;
        }

        var normProvider = user.Provider.Trim().ToLowerInvariant();
        var normUserKey = user.UserKey.Trim().ToLowerInvariant();
        return string.Equals(ownerRecord.OwnerProvider, normProvider, StringComparison.Ordinal)
            && string.Equals(ownerRecord.OwnerUserKey, normUserKey, StringComparison.Ordinal);
    }

    public static DiagnosticDetails? ProjectSafeDetails(DiagnosticDetails? rawDetails)
        => DetailPolicy.Project(rawDetails, SafeCentralScopes);

    public static IReadOnlyList<string> GetLowerCamelScopes(DiagnosticScopes scopes)
    {
        var safe = scopes & SafeCentralScopes;
        if (safe == DiagnosticScopes.None)
        {
            return [];
        }

        var result = new List<string>(6);
        if (safe.HasFlag(DiagnosticScopes.Identity)) result.Add("identity");
        if (safe.HasFlag(DiagnosticScopes.SystemInfo)) result.Add("systemInfo");
        if (safe.HasFlag(DiagnosticScopes.Network)) result.Add("network");
        if (safe.HasFlag(DiagnosticScopes.Events)) result.Add("events");
        if (safe.HasFlag(DiagnosticScopes.Refresh)) result.Add("refresh");
        if (safe.HasFlag(DiagnosticScopes.Connectivity)) result.Add("connectivity");
        return result;
    }

    public static IReadOnlyList<string> GetProbeAliases(DiagnosticDetails? projectedDetails)
    {
        if (projectedDetails is null
            || !projectedDetails.Scopes.HasFlag(DiagnosticScopes.Connectivity)
            || projectedDetails.ProbeAliases is null
            || projectedDetails.ProbeAliases.Length == 0)
        {
            return [];
        }

        return projectedDetails.ProbeAliases;
    }

    public static SessionDiagnosticsDto BuildDto(
        DeviceSessionSnapshot session,
        string? groupId,
        SessionOwnershipRecord? ownerRecord,
        AuthenticatedUser currentUser,
        SessionWorkDto work)
    {
        var isOwner = IsStableOwner(ownerRecord, currentUser);
        var canEdit = isOwner && !string.Equals(currentUser.Role, CentralRoles.Viewer, StringComparison.Ordinal);

        var projectedDetails = ProjectSafeDetails(session.LatestOverview?.Details);
        var effectiveScopes = projectedDetails?.Scopes ?? DiagnosticScopes.None;
        var scopes = GetLowerCamelScopes(effectiveScopes);
        var probeAliases = GetProbeAliases(projectedDetails);

        var canRefresh = canEdit && effectiveScopes.HasFlag(DiagnosticScopes.Refresh);
        var canCheck = canEdit && effectiveScopes.HasFlag(DiagnosticScopes.Connectivity) && probeAliases.Count > 0;

        var overviewDto = ProjectOverview(session.LatestOverview);
        var detailsDto = ProjectDetailsDto(projectedDetails);

        return new SessionDiagnosticsDto(
            SessionId: session.SessionId,
            ComputerName: session.ComputerName,
            RemoteAddress: session.RemoteAddress,
            ClientVersion: session.ClientVersion,
            ConnectedAtUtc: session.ConnectedAtUtc.ToUniversalTime(),
            GroupId: groupId,
            Owner: ownerRecord?.OwnerUsername,
            IsOwner: isOwner,
            Generation: session.ConnectionGeneration,
            CanEdit: canEdit,
            CanRefresh: canRefresh,
            CanCheck: canCheck,
            Scopes: scopes,
            ProbeAliases: probeAliases,
            Overview: overviewDto,
            Details: detailsDto,
            Work: work);
    }

    public static DiagnosticsOverviewDto? ProjectOverview(SystemOverview? overview)
    {
        if (overview is null)
        {
            return null;
        }

        var windowsVersion = overview.WindowsVersion.IsAvailable
            ? SanitizeShortText(overview.WindowsVersion.Value, 128)
            : null;
        var windowsBuild = overview.WindowsBuild.IsAvailable
            ? SanitizeShortText(overview.WindowsBuild.Value, 64)
            : null;
        var osArch = overview.OsArchitecture.IsAvailable
            ? SanitizeShortText(overview.OsArchitecture.Value, 64)
            : null;
        long? uptimeSeconds = overview.Uptime.IsAvailable
            && overview.Uptime.Value is TimeSpan ts
            && ts >= TimeSpan.Zero
                ? (long)ts.TotalSeconds
                : null;

        var diag = overview.Diagnostics;
        var summary = new DiagnosticsSummaryDto(
            CpuPercent: diag?.CpuUsage.IsAvailable == true && diag.CpuUsage.Value is { } cpu
                ? SanitizePercent(cpu.UsagePercent)
                : null,
            MemoryTotalBytes: diag?.PhysicalMemory.IsAvailable == true && diag.PhysicalMemory.Value is { } memTotal
                ? SanitizeNonNegative(memTotal.TotalBytes)
                : null,
            MemoryAvailableBytes: diag?.PhysicalMemory.IsAvailable == true && diag.PhysicalMemory.Value is { } memAvail
                ? SanitizeNonNegative(memAvail.AvailableBytes)
                : null,
            SystemDriveTotalBytes: diag?.SystemDrive.IsAvailable == true && diag.SystemDrive.Value is { } drvTotal
                ? SanitizeNonNegative(drvTotal.TotalBytes)
                : null,
            SystemDriveFreeBytes: diag?.SystemDrive.IsAvailable == true && diag.SystemDrive.Value is { } drvFree
                ? SanitizeNonNegative(drvFree.AvailableBytes)
                : null,
            ProcessCount: diag?.Processes.IsAvailable == true && diag.Processes.Value is { } procs
                ? SanitizeNonNegativeInt(procs.ProcessCount)
                : null,
            ServiceCount: diag?.Services.IsAvailable == true && diag.Services.Value is { } svcs
                ? SanitizeNonNegativeInt(svcs.TotalCount)
                : null,
            RunningServiceCount: diag?.Services.IsAvailable == true && diag.Services.Value is { } rsvcs
                ? SanitizeNonNegativeInt(rsvcs.RunningCount)
                : null,
            AdapterCount: diag?.NetworkInterfaces.IsAvailable == true && diag.NetworkInterfaces.Value is { } nics
                ? SanitizeNonNegativeInt(nics.TotalCount)
                : null,
            UpAdapterCount: diag?.NetworkInterfaces.IsAvailable == true && diag.NetworkInterfaces.Value is { } upNics
                ? SanitizeNonNegativeInt(upNics.OperationalUpCount)
                : null,
            SystemErrorCount: diag?.SystemEvents.IsAvailable == true && diag.SystemEvents.Value is { } sysEv
                ? SanitizeNonNegativeInt(sysEv.ErrorCount)
                : null,
            ApplicationErrorCount: diag?.ApplicationEvents.IsAvailable == true && diag.ApplicationEvents.Value is { } appEv
                ? SanitizeNonNegativeInt(appEv.ErrorCount)
                : null);

        return new DiagnosticsOverviewDto(
            WindowsVersion: windowsVersion,
            WindowsBuild: windowsBuild,
            OsArchitecture: osArch,
            UptimeSeconds: uptimeSeconds,
            CollectedAtUtc: overview.CollectedAtUtc.ToUniversalTime(),
            Summary: summary);
    }

    public static DiagnosticsDetailsDto? ProjectDetailsDto(DiagnosticDetails? projectedDetails)
    {
        if (projectedDetails is null)
        {
            return null;
        }

        // SecurityEvents and ProcessArguments are permanently excluded by SafeCentralScopes and omitted from DTO.
        return new DiagnosticsDetailsDto(
            DomainName: projectedDetails.DomainName,
            LastBootTime: projectedDetails.LastBootTime?.ToUniversalTime(),
            SystemInfo: projectedDetails.SystemInfo,
            Network: projectedDetails.Network,
            Events: projectedDetails.Events,
            EventsTruncated: projectedDetails.EventsTruncated);
    }

    public static string? SanitizeErrorCode(string? rawCode)
    {
        if (string.IsNullOrWhiteSpace(rawCode))
        {
            return null;
        }

        var trimmed = rawCode.Trim();
        var sb = new StringBuilder(Math.Min(trimmed.Length, 64));
        foreach (var ch in trimmed)
        {
            if (sb.Length >= 64)
            {
                break;
            }

            if (char.IsLetterOrDigit(ch) || ch is '_' or '-' or '.')
            {
                sb.Append(ch);
            }
        }

        return sb.Length > 0 ? sb.ToString() : null;
    }

    private static string? SanitizeShortText(string? raw, int maxLen)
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

        var sb = new StringBuilder(Math.Min(redacted.Length, maxLen));
        foreach (var ch in redacted.Trim())
        {
            if (sb.Length >= maxLen)
            {
                break;
            }

            if (!char.IsControl(ch))
            {
                sb.Append(ch);
            }
        }

        return sb.Length > 0 ? sb.ToString() : null;
    }

    private static double? SanitizePercent(double value)
        => double.IsFinite(value) && value >= 0 && value <= 100 ? value : null;

    private static long? SanitizeNonNegative(long value)
        => value >= 0 ? value : null;

    private static int? SanitizeNonNegativeInt(int value)
        => value >= 0 ? value : null;
}
