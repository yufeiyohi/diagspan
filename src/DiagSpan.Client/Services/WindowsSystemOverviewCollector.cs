using System.Globalization;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Security;
using DiagSpan.Core.Transport;
using Microsoft.Win32;

namespace DiagSpan.Client.Services;

/// <summary>
/// Windows 11 read-only basic overview collector with optional per-session read-only diagnostics,
/// scoped detail collection (<see cref="DiagnosticScopes"/>), and local-only approved endpoint
/// health checks (<see cref="IEndpointChecks"/>). Uses solely allowed .NET / Windows APIs and never
/// invokes CMD, PowerShell, or batch scripts.
/// </summary>
public sealed class WindowsSystemOverviewCollector : ISystemOverviewCollector, IEndpointChecks, IDisposable
{
    private const string CurrentVersionSubKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    private static readonly TimeSpan OverallDetailsBudget = TimeSpan.FromSeconds(8);
    private static readonly TimeSpan IdentitySectionTimeout = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan DetailSectionTimeout = TimeSpan.FromSeconds(4);

    private readonly BoundedDiagnosticsCollector? _diagnosticsCollector;
    private readonly AuthorizedSystemOverviewCollector _authorizedCollector;
    private readonly bool _allowRemoteMcpConsent;
    private readonly DiagnosticScopes _authorizedDetailScopes;
    private readonly ApprovedServices? _approvedServices;
    private readonly EventRedactionRules _redaction;
    private readonly bool _allowLanHttp;
    private readonly ApprovedEndpointChecker? _endpointChecker;
    private readonly SemaphoreSlim _detailGate = new(1, 1);
    private int _disposed;

    public WindowsSystemOverviewCollector()
        : this(
            includeExtendedDiagnostics: false,
            allowRemoteMcpConsent: false,
            authorizedDetailScopes: DiagnosticScopes.None,
            approvedEndpoint: null,
            diagnosticsOptions: null)
    {
    }

    public WindowsSystemOverviewCollector(
        bool includeExtendedDiagnostics,
        DiagnosticsCollectionOptions? diagnosticsOptions = null)
        : this(
            includeExtendedDiagnostics,
            allowRemoteMcpConsent: false,
            authorizedDetailScopes: DiagnosticScopes.None,
            approvedEndpoint: null,
            diagnosticsOptions: diagnosticsOptions)
    {
    }

    public WindowsSystemOverviewCollector(
        bool includeExtendedDiagnostics,
        bool allowRemoteMcpConsent,
        DiagnosticsCollectionOptions? diagnosticsOptions = null)
        : this(
            includeExtendedDiagnostics,
            allowRemoteMcpConsent,
            authorizedDetailScopes: DiagnosticScopes.None,
            approvedEndpoint: null,
            diagnosticsOptions: diagnosticsOptions)
    {
    }

    public WindowsSystemOverviewCollector(
        bool includeExtendedDiagnostics,
        bool allowRemoteMcpConsent,
        DiagnosticScopes authorizedDetailScopes,
        ApprovedEndpoint? approvedEndpoint = null,
        DiagnosticsCollectionOptions? diagnosticsOptions = null,
        ApprovedServices? approvedServices = null,
        EventRedactionRules? redaction = null,
        bool allowLanHttp = false)
    {
        _redaction = redaction ?? EventRedactionRules.Default;
        _allowLanHttp = allowLanHttp;
        _allowRemoteMcpConsent = includeExtendedDiagnostics && allowRemoteMcpConsent;

        if (includeExtendedDiagnostics)
        {
            var effectiveScopes = authorizedDetailScopes;
            if (effectiveScopes.HasFlag(DiagnosticScopes.Connectivity) && approvedEndpoint is not null)
            {
                _approvedServices = approvedServices ?? ApprovedServices.Parse(approvedEndpoint, null);
                _endpointChecker = new ApprovedEndpointChecker(approvedEndpoint, services: _approvedServices);
            }
            else
            {
                effectiveScopes &= ~DiagnosticScopes.Connectivity;
                _approvedServices = null;
                _endpointChecker = null;
            }

            _authorizedDetailScopes = effectiveScopes;
            _diagnosticsCollector = new BoundedDiagnosticsCollector(
                new WindowsDiagnosticsDataSource(),
                diagnosticsOptions);
            _authorizedCollector = new AuthorizedSystemOverviewCollector(
                new BasicWindowsOverviewCollector(),
                _diagnosticsCollector,
                includeDiagnostics: true);
        }
        else
        {
            // Never expand permissions when extended diagnostics is disabled.
            _authorizedDetailScopes = DiagnosticScopes.None;
            _approvedServices = null;
            _endpointChecker = null;
            _authorizedCollector = new AuthorizedSystemOverviewCollector(
                new BasicWindowsOverviewCollector(),
                diagnosticsCollector: null,
                includeDiagnostics: false);
        }
    }

    public bool IncludesExtendedDiagnostics => _authorizedCollector.IncludesDiagnostics;

    public bool AllowsRemoteMcpConsent => _allowRemoteMcpConsent;

    public DiagnosticScopes AuthorizedDetailScopes => _authorizedDetailScopes;

    public async Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();

        var overview = await _authorizedCollector.CollectAsync(deviceId, cancellationToken).ConfigureAwait(false);
        var effectiveRemoteConsent = _allowRemoteMcpConsent && overview.Diagnostics is not null;

        DiagnosticDetails? projectedDetails = null;
        if (overview.Diagnostics is not null && _authorizedDetailScopes != DiagnosticScopes.None)
        {
            projectedDetails = await CollectAuthorizedDetailsAsync(cancellationToken).ConfigureAwait(false);
        }

        return overview with
        {
            RemoteMcpConsent = effectiveRemoteConsent,
            LanHttpConsent = effectiveRemoteConsent && _allowLanHttp,
            Details = projectedDetails,
        };
    }

    public Task<ProbeResult[]> CheckAsync(
        string[] targets,
        string[] methods,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();

        if (_endpointChecker is null || !_authorizedDetailScopes.HasFlag(DiagnosticScopes.Connectivity))
        {
            return Task.FromResult(new[]
            {
                new ProbeResult(
                    ApprovedEndpoint.ServiceAlias,
                    "none",
                    false,
                    null,
                    "ConnectivityNotAuthorized",
                    DateTimeOffset.UtcNow),
            });
        }

        return _endpointChecker.CheckAsync(targets, methods, cancellationToken);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _diagnosticsCollector?.Dispose();
            _endpointChecker?.Dispose();
            _detailGate.Dispose();
        }
    }

    private async Task<DiagnosticDetails?> CollectAuthorizedDetailsAsync(CancellationToken cancellationToken)
    {
        using var overallCts = new CancellationTokenSource(OverallDetailsBudget);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, overallCts.Token);

        var entered = false;
        try
        {
            await _detailGate.WaitAsync(linkedCts.Token).ConfigureAwait(false);
            entered = true;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }

        try
        {
            cancellationToken.ThrowIfCancellationRequested();

            string? domainName = null;
            DateTimeOffset? lastBootTime = null;
            DiagnosticEvent[]? events = null;
            DiagnosticEvent[]? security = null;
            var securityTruncated = false;
            var eventsTruncated = false;
            NetworkDetails? networkDetails = null;
            SystemDetails? systemDetails = null;

            if (_authorizedDetailScopes.HasFlag(DiagnosticScopes.Identity))
            {
                (domainName, lastBootTime) = await RunBoundedSectionAsync(
                    ct => CollectIdentityAsync(ct),
                    IdentitySectionTimeout,
                    (DomainName: (string?)null, LastBootTime: (DateTimeOffset?)null),
                    linkedCts.Token,
                    cancellationToken).ConfigureAwait(false);
            }

            if (_authorizedDetailScopes.HasFlag(DiagnosticScopes.Events))
            {
                (events, eventsTruncated) = await RunBoundedSectionAsync(
                    ct => WindowsEventDetails.CollectAsync(ct, _redaction),
                    DetailSectionTimeout,
                    (Events: (DiagnosticEvent[]?)null, Truncated: false),
                    linkedCts.Token,
                    cancellationToken).ConfigureAwait(false);
            }

            if (_authorizedDetailScopes.HasFlag(DiagnosticScopes.Events | DiagnosticScopes.SecurityEvents))
            {
                (security, securityTruncated) = await RunBoundedSectionAsync(
                    ct => WindowsEventDetails.CollectAsync(ct, _redaction, securityOnly: true),
                    DetailSectionTimeout, (Events: (DiagnosticEvent[]?)null, Truncated: false),
                    linkedCts.Token, cancellationToken).ConfigureAwait(false);
            }

            if (_authorizedDetailScopes.HasFlag(DiagnosticScopes.Network))
            {
                networkDetails = await RunBoundedSectionAsync(
                    ct => WindowsNetworkDetails.CollectAsync(ct),
                    DetailSectionTimeout,
                    fallbackValue: (NetworkDetails?)null,
                    linkedCts.Token,
                    cancellationToken).ConfigureAwait(false);
            }

            if (_authorizedDetailScopes.HasFlag(DiagnosticScopes.SystemInfo))
            {
                systemDetails = await RunBoundedSectionAsync(
                    ct => WindowsSystemDetails.CollectAsync(ct),
                    DetailSectionTimeout,
                    fallbackValue: (SystemDetails?)null,
                    linkedCts.Token,
                    cancellationToken).ConfigureAwait(false);
            }

            if (systemDetails?.Processes is { Length: > 0 } processes
                && _authorizedDetailScopes.HasFlag(DiagnosticScopes.ProcessArguments))
            {
                var enriched = await RunBoundedSectionAsync(
                    ct => WindowsLaunchSummary.CollectAsync(processes, ct), TimeSpan.FromSeconds(2),
                    processes, linkedCts.Token, cancellationToken).ConfigureAwait(false);
                systemDetails = systemDetails with { Processes = enriched };
            }

            var probeAliases = _authorizedDetailScopes.HasFlag(DiagnosticScopes.Connectivity) && _approvedServices is not null
                ? _approvedServices.Aliases
                : null;

            var rawDetails = new DiagnosticDetails
            {
                Scopes = _authorizedDetailScopes,
                DomainName = domainName,
                LastBootTime = lastBootTime,
                Events = events,
                EventsTruncated = eventsTruncated,
                SecurityEvents = security,
                SecurityEventsTruncated = securityTruncated,
                Network = networkDetails,
                SystemInfo = systemDetails,
                ProbeAliases = probeAliases,
            };

            return DetailPolicy.Project(rawDetails, _authorizedDetailScopes);
        }
        finally
        {
            if (entered)
            {
                _detailGate.Release();
            }
        }
    }

    private static async Task<T> RunBoundedSectionAsync<T>(
        Func<CancellationToken, Task<T>> collector,
        TimeSpan sectionTimeout,
        T fallbackValue,
        CancellationToken overallToken,
        CancellationToken callerToken)
    {
        callerToken.ThrowIfCancellationRequested();
        if (overallToken.IsCancellationRequested)
        {
            return fallbackValue;
        }

        using var sectionTimeoutCts = new CancellationTokenSource(sectionTimeout);
        using var sectionCts = CancellationTokenSource.CreateLinkedTokenSource(overallToken, sectionTimeoutCts.Token);

        try
        {
            return await collector(sectionCts.Token).WaitAsync(sectionCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (callerToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return fallbackValue;
        }
    }

    private static Task<(string? DomainName, DateTimeOffset? LastBootTime)> CollectIdentityAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();

            string? dnsDomain = null;
            try
            {
                var rawDomain = IPGlobalProperties.GetIPGlobalProperties().DomainName;
                dnsDomain = string.IsNullOrWhiteSpace(rawDomain) ? null : rawDomain.Trim();
            }
            catch
            {
                dnsDomain = null;
            }

            DateTimeOffset? bootUtc = null;
            try
            {
                var uptimeMs = Environment.TickCount64;
                if (uptimeMs > 0)
                {
                    var utcNow = DateTimeOffset.UtcNow;
                    bootUtc = new DateTimeOffset(utcNow.UtcDateTime.AddMilliseconds(-uptimeMs), TimeSpan.Zero);
                }
            }
            catch
            {
                bootUtc = null;
            }

            return (dnsDomain, bootUtc);
        }, cancellationToken);
    }

    private sealed class BasicWindowsOverviewCollector : ISystemOverviewCollector
    {
        public Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken)
        {
            return Task.Run(() =>
            {
                cancellationToken.ThrowIfCancellationRequested();

                var computerName = CollectComputerName();
                cancellationToken.ThrowIfCancellationRequested();

                var (windowsVersion, windowsBuild) = CollectWindowsVersionAndBuild();
                cancellationToken.ThrowIfCancellationRequested();

                var architecture = CollectOsArchitecture();
                cancellationToken.ThrowIfCancellationRequested();

                var uptime = CollectUptime();
                cancellationToken.ThrowIfCancellationRequested();

                var clientVersion = AppVersionReader.GetDisplayVersion(Assembly.GetExecutingAssembly());

                return new SystemOverview
                {
                    DeviceId = deviceId,
                    ComputerName = computerName,
                    WindowsVersion = windowsVersion,
                    WindowsBuild = windowsBuild,
                    OsArchitecture = architecture,
                    Uptime = uptime,
                    ClientVersion = clientVersion,
                    CollectedAtUtc = DateTimeOffset.UtcNow,
                    Diagnostics = null,
                };
            }, cancellationToken);
        }
    }

    private static OverviewField<string> CollectComputerName()
    {
        try
        {
            var name = Environment.MachineName;
            return string.IsNullOrWhiteSpace(name)
                ? OverviewField<string>.Unavailable(FieldAvailabilityStatus.Unavailable, "System.MachineNameEmpty")
                : OverviewField<string>.FromValue(name);
        }
        catch (SecurityException)
        {
            return OverviewField<string>.Unavailable(FieldAvailabilityStatus.RestrictedByPolicy, "Policy.MachineNameBlocked");
        }
        catch (UnauthorizedAccessException)
        {
            return OverviewField<string>.Unavailable(FieldAvailabilityStatus.InsufficientPermissions, "Permission.MachineNameDenied");
        }
        catch
        {
            return OverviewField<string>.Unavailable(FieldAvailabilityStatus.UnknownError, "System.MachineNameError");
        }
    }

    private static (OverviewField<string> Version, OverviewField<string> Build) CollectWindowsVersionAndBuild()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(CurrentVersionSubKey, writable: false);
            if (key is null)
            {
                return (
                    OverviewField<string>.Unavailable(FieldAvailabilityStatus.Unavailable, "Registry.CurrentVersionMissing"),
                    OverviewField<string>.Unavailable(FieldAvailabilityStatus.Unavailable, "Registry.CurrentVersionMissing"));
            }

            var productName = key.GetValue("ProductName") as string;
            var displayVersion = key.GetValue("DisplayVersion") as string;
            var currentBuild = key.GetValue("CurrentBuildNumber") as string
                ?? key.GetValue("CurrentBuild") as string;
            var ubrObj = key.GetValue("UBR");

            var buildNumberInt = 0;
            var hasBuildInt = int.TryParse(currentBuild, NumberStyles.Integer, CultureInfo.InvariantCulture, out buildNumberInt);

            // Windows 11 builds (>= 22000) still report "Windows 10 ..." in legacy ProductName registry string.
            if (!string.IsNullOrWhiteSpace(productName) && hasBuildInt && buildNumberInt >= 22000)
            {
                productName = productName.Replace("Windows 10", "Windows 11", StringComparison.OrdinalIgnoreCase);
            }

            OverviewField<string> versionField;
            if (!string.IsNullOrWhiteSpace(productName))
            {
                var combinedVersion = string.IsNullOrWhiteSpace(displayVersion)
                    ? productName.Trim()
                    : $"{productName.Trim()} ({displayVersion.Trim()})";
                versionField = OverviewField<string>.FromValue(combinedVersion);
            }
            else
            {
                versionField = OverviewField<string>.Unavailable(
                    FieldAvailabilityStatus.Unavailable,
                    "Registry.ProductNameMissing");
            }

            OverviewField<string> buildField;
            if (!string.IsNullOrWhiteSpace(currentBuild))
            {
                var buildText = ubrObj is int ubr
                    ? $"{currentBuild.Trim()}.{ubr}"
                    : currentBuild.Trim();
                buildField = OverviewField<string>.FromValue(buildText);
            }
            else
            {
                buildField = OverviewField<string>.Unavailable(
                    FieldAvailabilityStatus.Unavailable,
                    "Registry.BuildNumberMissing");
            }

            return (versionField, buildField);
        }
        catch (SecurityException)
        {
            return (
                OverviewField<string>.Unavailable(FieldAvailabilityStatus.RestrictedByPolicy, "Policy.RegistryReadBlocked"),
                OverviewField<string>.Unavailable(FieldAvailabilityStatus.RestrictedByPolicy, "Policy.RegistryReadBlocked"));
        }
        catch (UnauthorizedAccessException)
        {
            return (
                OverviewField<string>.Unavailable(FieldAvailabilityStatus.InsufficientPermissions, "Permission.RegistryReadDenied"),
                OverviewField<string>.Unavailable(FieldAvailabilityStatus.InsufficientPermissions, "Permission.RegistryReadDenied"));
        }
        catch (TimeoutException)
        {
            return (
                OverviewField<string>.Unavailable(FieldAvailabilityStatus.TimedOut, "System.VersionQueryTimedOut"),
                OverviewField<string>.Unavailable(FieldAvailabilityStatus.TimedOut, "System.VersionQueryTimedOut"));
        }
        catch
        {
            return (
                OverviewField<string>.Unavailable(FieldAvailabilityStatus.UnknownError, "System.VersionQueryFailed"),
                OverviewField<string>.Unavailable(FieldAvailabilityStatus.UnknownError, "System.VersionQueryFailed"));
        }
    }

    private static OverviewField<string> CollectOsArchitecture()
    {
        try
        {
            return OverviewField<string>.FromValue(RuntimeInformation.OSArchitecture.ToString());
        }
        catch
        {
            return OverviewField<string>.Unavailable(FieldAvailabilityStatus.UnknownError, "System.ArchitectureError");
        }
    }

    private static OverviewField<TimeSpan?> CollectUptime()
    {
        try
        {
            var ticksMs = Environment.TickCount64;
            if (ticksMs < 0)
            {
                return OverviewField<TimeSpan?>.Unavailable(FieldAvailabilityStatus.Unavailable, "System.UptimeUnavailable");
            }

            return OverviewField<TimeSpan?>.FromValue(TimeSpan.FromMilliseconds(ticksMs));
        }
        catch (SecurityException)
        {
            return OverviewField<TimeSpan?>.Unavailable(FieldAvailabilityStatus.RestrictedByPolicy, "Policy.UptimeBlocked");
        }
        catch
        {
            return OverviewField<TimeSpan?>.Unavailable(FieldAvailabilityStatus.UnknownError, "System.UptimeError");
        }
    }
}
