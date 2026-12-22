using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Security;
using Microsoft.Win32;

namespace DiagSpan.Client.Services;

/// <summary>
/// Windows 11 read-only basic overview collector with optional per-session read-only diagnostics.
/// Uses solely allowed .NET / Windows APIs and never invokes CMD, PowerShell, or batch scripts.
/// Extended diagnostics are disabled by default and only collected when explicitly authorized.
/// </summary>
public sealed class WindowsSystemOverviewCollector : ISystemOverviewCollector, IDisposable
{
    private const string CurrentVersionSubKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    private readonly BoundedDiagnosticsCollector? _diagnosticsCollector;
    private readonly AuthorizedSystemOverviewCollector _authorizedCollector;
    private readonly bool _allowRemoteMcpConsent;

    public WindowsSystemOverviewCollector()
        : this(includeExtendedDiagnostics: false, allowRemoteMcpConsent: false, diagnosticsOptions: null)
    {
    }

    public WindowsSystemOverviewCollector(
        bool includeExtendedDiagnostics,
        DiagnosticsCollectionOptions? diagnosticsOptions = null)
        : this(includeExtendedDiagnostics, allowRemoteMcpConsent: false, diagnosticsOptions: diagnosticsOptions)
    {
    }

    public WindowsSystemOverviewCollector(
        bool includeExtendedDiagnostics,
        bool allowRemoteMcpConsent,
        DiagnosticsCollectionOptions? diagnosticsOptions = null)
    {
        _allowRemoteMcpConsent = includeExtendedDiagnostics && allowRemoteMcpConsent;
        var baseCollector = new BasicWindowsOverviewCollector();
        if (includeExtendedDiagnostics)
        {
            _diagnosticsCollector = new BoundedDiagnosticsCollector(
                new WindowsDiagnosticsDataSource(),
                diagnosticsOptions);
            _authorizedCollector = new AuthorizedSystemOverviewCollector(
                baseCollector,
                _diagnosticsCollector,
                includeDiagnostics: true);
        }
        else
        {
            _authorizedCollector = new AuthorizedSystemOverviewCollector(
                baseCollector,
                diagnosticsCollector: null,
                includeDiagnostics: false);
        }
    }

    public bool IncludesExtendedDiagnostics => _authorizedCollector.IncludesDiagnostics;

    public bool AllowsRemoteMcpConsent => _allowRemoteMcpConsent;

    public async Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken)
    {
        var overview = await _authorizedCollector.CollectAsync(deviceId, cancellationToken).ConfigureAwait(false);
        var effectiveRemoteConsent = _allowRemoteMcpConsent && overview.Diagnostics is not null;
        return overview.RemoteMcpConsent == effectiveRemoteConsent
            ? overview
            : overview with { RemoteMcpConsent = effectiveRemoteConsent };
    }

    public void Dispose()
    {
        _diagnosticsCollector?.Dispose();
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
