using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using DiagSpan.Central.Configuration;
using DiagSpan.Central.Devices;
using DiagSpan.Central.History;
using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;
using DiagSpan.Central.Security;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;

namespace DiagSpan.Central.SystemSettings;

public static partial class LdapUrlValidator
{
    private const string LdapsPrefix = "ldaps://";

    [GeneratedRegex("^[A-Za-z][A-Za-z0-9-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex AttributeNameRegex();

    public static bool IsValidAttributeName(string? value) =>
        !string.IsNullOrWhiteSpace(value) && AttributeNameRegex().IsMatch(value);

    public static bool TryValidateStrictLdapsUrl(
        string? rawUrl,
        out string host,
        out int port,
        out string canonicalUrl,
        out string safeReason)
    {
        host = string.Empty;
        port = 0;
        canonicalUrl = string.Empty;

        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            safeReason = "LDAP server URL is required.";
            return false;
        }

        var trimmed = rawUrl.Trim();
        if (trimmed.Length > SystemSettingsLimits.MaxUrlLength
            || trimmed.Any(static ch => char.IsControl(ch) || char.IsWhiteSpace(ch)))
        {
            safeReason = "LDAP server URL is invalid.";
            return false;
        }

        if (!trimmed.StartsWith(LdapsPrefix, StringComparison.OrdinalIgnoreCase))
        {
            safeReason = "Only LDAPS (ldaps://) is permitted.";
            return false;
        }

        if (trimmed.Contains('@') || trimmed.Contains('?') || trimmed.Contains('#') || trimmed.Contains('\\'))
        {
            safeReason = "LDAP server URL must not include userinfo, query, fragment, or backslash.";
            return false;
        }

        var authority = trimmed[LdapsPrefix.Length..];
        if (authority.Length == 0 || authority.Contains('/'))
        {
            safeReason = "LDAP server URL must not include a path.";
            return false;
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri)
            || !string.Equals(uri.Scheme, "ldaps", StringComparison.OrdinalIgnoreCase)
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Query)
            || !string.IsNullOrEmpty(uri.Fragment)
            || !string.Equals(uri.AbsolutePath, "/", StringComparison.Ordinal)
            || string.IsNullOrWhiteSpace(uri.Host)
            || uri.HostNameType == UriHostNameType.Unknown)
        {
            safeReason = "LDAP server URL is invalid.";
            return false;
        }

        var resolvedPort = uri.IsDefaultPort ? 636 : uri.Port;
        if (resolvedPort <= 0 || resolvedPort > 65535)
        {
            safeReason = "LDAP port is out of range.";
            return false;
        }

        host = uri.Host;
        port = resolvedPort;
        canonicalUrl = $"ldaps://{uri.Host.ToLowerInvariant()}:{resolvedPort}";
        safeReason = string.Empty;
        return true;
    }

    public static bool AreSameDestinationUrl(string? left, string? right)
    {
        var l = left?.Trim() ?? string.Empty;
        var r = right?.Trim() ?? string.Empty;
        if (l.Length == 0 && r.Length == 0)
        {
            return true;
        }

        if (TryValidateStrictLdapsUrl(l, out _, out _, out var canonLeft, out _)
            && TryValidateStrictLdapsUrl(r, out _, out _, out var canonRight, out _))
        {
            return string.Equals(canonLeft, canonRight, StringComparison.Ordinal);
        }

        return string.Equals(l, r, StringComparison.OrdinalIgnoreCase);
    }
}

public sealed class SystemSettingsOverlayState
{
    private readonly object _sync = new();

    private CentralOptions? _startupBaseline;
    private int _revision;
    private RuntimeSettingsDto? _runtimeOverride;
    private DeviceSettingsDto? _deviceOverride;
    private StoredLdapSettingsRecord? _ldapOverride;
    private string _ldapBindPasswordMode = LdapBindPasswordModes.InheritEnv;
    private string? _ldapBindPasswordProtected;
    private string? _ldapEffectiveBindPassword;
    private bool _ldapPasswordDecryptFailed;
    private DeviceSettingsDto? _bootDeviceSettings;

    public void ApplyPostConfigure(CentralOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        lock (_sync)
        {
            _startupBaseline ??= CloneCentralOptions(options);

            if (_runtimeOverride is not null)
            {
                options.SessionTimeoutMinutes = _runtimeOverride.SessionTimeoutMinutes;
                options.RateLimit.LoginPermitLimit = _runtimeOverride.LoginPermitLimit;
                options.RateLimit.LoginWindowSeconds = _runtimeOverride.LoginWindowSeconds;
                options.Diagnostics.ActionTimeoutSeconds = _runtimeOverride.ActionTimeoutSeconds;
                options.Diagnostics.ActionCooldownMs = _runtimeOverride.ActionCooldownMs;
            }

            if (_deviceOverride is not null)
            {
                options.DeviceServer.Enabled = _deviceOverride.Enabled;
                options.DeviceServer.ApprovalTimeoutSeconds = _deviceOverride.ApprovalTimeoutSeconds;
                options.DeviceServer.SessionLifetimeMinutes = _deviceOverride.SessionLifetimeMinutes;
                options.DeviceServer.DisconnectGraceSeconds = _deviceOverride.DisconnectGraceSeconds;
            }

            if (_ldapOverride is not null)
            {
                options.Ldap.Enabled = _ldapPasswordDecryptFailed ? false : _ldapOverride.Enabled;
                options.Ldap.ServerUrl = _ldapOverride.ServerUrl;
                options.Ldap.SearchBaseDn = _ldapOverride.SearchBaseDn;
                options.Ldap.BindDn = _ldapOverride.BindDn;
                options.Ldap.UserPrincipalDomain = _ldapOverride.UserPrincipalDomain;
                options.Ldap.UserFilterAttribute = _ldapOverride.UserFilterAttribute;
                options.Ldap.TimeoutSeconds = _ldapOverride.TimeoutSeconds;
                options.Ldap.BindPassword = _ldapPasswordDecryptFailed
                    ? string.Empty
                    : (_ldapEffectiveBindPassword ?? string.Empty);
                options.Ldap.GroupRoles = new LdapGroupRoleMap
                {
                    AdminGroups = [.. _ldapOverride.AdminGroups],
                    LeadGroups = [.. _ldapOverride.LeadGroups],
                    EngineerGroups = [.. _ldapOverride.EngineerGroups],
                    ViewerGroups = [.. _ldapOverride.ViewerGroups],
                };
            }
            else if (_ldapPasswordDecryptFailed)
            {
                options.Ldap.Enabled = false;
                options.Ldap.BindPassword = string.Empty;
            }
        }
    }

    public CentralOptions GetStartupBaselineSnapshot(IOptionsMonitor<CentralOptions> monitor)
    {
        lock (_sync)
        {
            if (_startupBaseline is not null)
            {
                return CloneCentralOptions(_startupBaseline);
            }
        }

        // Materialize options once so PostConfigure captures the startup baseline.
        _ = monitor.CurrentValue;

        lock (_sync)
        {
            return _startupBaseline is not null
                ? CloneCentralOptions(_startupBaseline)
                : new CentralOptions();
        }
    }

    public void ApplyLoadedState(
        int revision,
        RuntimeSettingsDto? runtimeOverride,
        DeviceSettingsDto? deviceOverride,
        StoredLdapSettingsRecord? ldapOverride,
        string ldapBindPasswordMode,
        string? ldapBindPasswordProtected,
        string? ldapEffectiveBindPassword,
        bool ldapPasswordDecryptFailed)
    {
        lock (_sync)
        {
            _revision = revision;
            _runtimeOverride = runtimeOverride;
            _deviceOverride = deviceOverride;
            _ldapOverride = ldapOverride;
            _ldapBindPasswordMode = ldapBindPasswordMode;
            _ldapBindPasswordProtected = ldapBindPasswordProtected;
            _ldapEffectiveBindPassword = ldapEffectiveBindPassword;
            _ldapPasswordDecryptFailed = ldapPasswordDecryptFailed;
        }
    }

    public void SetBootDeviceSettings(DeviceSettingsDto device)
    {
        lock (_sync)
        {
            _bootDeviceSettings = device;
        }
    }

    public OverlaySnapshot GetSnapshot()
    {
        lock (_sync)
        {
            return new OverlaySnapshot(
                Revision: _revision,
                RuntimeOverride: _runtimeOverride,
                DeviceOverride: _deviceOverride,
                LdapOverride: _ldapOverride,
                LdapBindPasswordMode: _ldapBindPasswordMode,
                LdapBindPasswordProtected: _ldapBindPasswordProtected,
                LdapEffectiveBindPassword: _ldapEffectiveBindPassword,
                LdapPasswordDecryptFailed: _ldapPasswordDecryptFailed,
                BootDeviceSettings: _bootDeviceSettings);
        }
    }

    private static CentralOptions CloneCentralOptions(CentralOptions source) =>
        new()
        {
            SessionTimeoutMinutes = source.SessionTimeoutMinutes,
            Storage = new StorageOptions
            {
                ConnectionString = source.Storage.ConnectionString,
                InitializeSchemaOnStartup = source.Storage.InitializeSchemaOnStartup,
                UseInMemoryForTesting = source.Storage.UseInMemoryForTesting,
                DataProtectionKeysPath = source.Storage.DataProtectionKeysPath,
            },
            LocalAdmin = new LocalAdminOptions
            {
                Username = source.LocalAdmin.Username,
                PasswordHash = source.LocalAdmin.PasswordHash,
            },
            Ldap = new LdapOptions
            {
                Enabled = source.Ldap.Enabled,
                ServerUrl = source.Ldap.ServerUrl,
                SearchBaseDn = source.Ldap.SearchBaseDn,
                BindDn = source.Ldap.BindDn,
                BindPassword = source.Ldap.BindPassword,
                UserPrincipalDomain = source.Ldap.UserPrincipalDomain,
                UserFilterAttribute = source.Ldap.UserFilterAttribute,
                TrustedCaCertificatePath = source.Ldap.TrustedCaCertificatePath,
                TimeoutSeconds = source.Ldap.TimeoutSeconds,
                GroupRoles = new LdapGroupRoleMap
                {
                    AdminGroups = [.. (source.Ldap.GroupRoles?.AdminGroups ?? [])],
                    LeadGroups = [.. (source.Ldap.GroupRoles?.LeadGroups ?? [])],
                    EngineerGroups = [.. (source.Ldap.GroupRoles?.EngineerGroups ?? [])],
                    ViewerGroups = [.. (source.Ldap.GroupRoles?.ViewerGroups ?? [])],
                },
            },
            RateLimit = new RateLimitOptions
            {
                LoginPermitLimit = source.RateLimit.LoginPermitLimit,
                LoginWindowSeconds = source.RateLimit.LoginWindowSeconds,
            },
            DeviceServer = new DeviceServerOptions
            {
                Enabled = source.DeviceServer.Enabled,
                BindAddress = source.DeviceServer.BindAddress,
                Port = source.DeviceServer.Port,
                CertificatePath = source.DeviceServer.CertificatePath,
                CertificateKeyPath = source.DeviceServer.CertificateKeyPath,
                CertificatePassword = source.DeviceServer.CertificatePassword,
                ApprovalTimeoutSeconds = source.DeviceServer.ApprovalTimeoutSeconds,
                SessionLifetimeMinutes = source.DeviceServer.SessionLifetimeMinutes,
                DisconnectGraceSeconds = source.DeviceServer.DisconnectGraceSeconds,
            },
            Diagnostics = new DiagnosticsOptions
            {
                ActionTimeoutSeconds = source.Diagnostics.ActionTimeoutSeconds,
                ActionCooldownMs = source.Diagnostics.ActionCooldownMs,
            },
            Proxy = new ProxyOptions
            {
                TrustForwardedHeaders = source.Proxy.TrustForwardedHeaders,
                KnownProxies = [.. source.Proxy.KnownProxies],
                KnownNetworks = [.. source.Proxy.KnownNetworks],
            },
        };

    public sealed record OverlaySnapshot(
        int Revision,
        RuntimeSettingsDto? RuntimeOverride,
        DeviceSettingsDto? DeviceOverride,
        StoredLdapSettingsRecord? LdapOverride,
        string LdapBindPasswordMode,
        string? LdapBindPasswordProtected,
        string? LdapEffectiveBindPassword,
        bool LdapPasswordDecryptFailed,
        DeviceSettingsDto? BootDeviceSettings);
}

public sealed class SystemSettingsPostConfigureOptions : IPostConfigureOptions<CentralOptions>
{
    private readonly SystemSettingsOverlayState _overlayState;

    public SystemSettingsPostConfigureOptions(SystemSettingsOverlayState overlayState)
    {
        _overlayState = overlayState;
    }

    public void PostConfigure(string? name, CentralOptions options)
    {
        if (string.IsNullOrEmpty(name) || string.Equals(name, Options.DefaultName, StringComparison.Ordinal))
        {
            _overlayState.ApplyPostConfigure(options);
        }
    }
}

public sealed record SystemSettingsMutationResult(
    int StatusCode,
    string? ErrorMessage = null,
    SystemSettingsResponse? Response = null);

public sealed class SystemSettingsService
{
    public const string LdapBindPasswordProtectorPurpose = "DiagSpan.Central.SystemSettings.LdapBindPassword.v1";

    private static readonly JsonSerializerOptions StorageJsonOptions = new(JsonSerializerDefaults.Web)
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false,
    };

    private readonly ISystemSettingsStore _store;
    private readonly SystemSettingsOverlayState _overlayState;
    private readonly IOptionsMonitor<CentralOptions> _optionsMonitor;
    private readonly IOptionsMonitorCache<CentralOptions> _optionsMonitorCache;
    private readonly IDeviceServerAccessor _deviceServer;
    private readonly CentralMutationGate _mutationGate;
    private readonly CentralAuditLogger _auditLogger;
    private readonly IDataProtector _ldapPasswordProtector;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<SystemSettingsService> _logger;

    public SystemSettingsService(
        ISystemSettingsStore store,
        SystemSettingsOverlayState overlayState,
        IOptionsMonitor<CentralOptions> optionsMonitor,
        IOptionsMonitorCache<CentralOptions> optionsMonitorCache,
        IDeviceServerAccessor deviceServer,
        CentralMutationGate mutationGate,
        CentralAuditLogger auditLogger,
        IDataProtectionProvider dataProtectionProvider,
        TimeProvider timeProvider,
        ILogger<SystemSettingsService> logger)
    {
        _store = store;
        _overlayState = overlayState;
        _optionsMonitor = optionsMonitor;
        _optionsMonitorCache = optionsMonitorCache;
        _deviceServer = deviceServer;
        _mutationGate = mutationGate;
        _auditLogger = auditLogger;
        _ldapPasswordProtector = dataProtectionProvider.CreateProtector(LdapBindPasswordProtectorPurpose);
        _timeProvider = timeProvider;
        _logger = logger;
    }

    public static bool CanEditLdap(AuthenticatedUser user) =>
        string.Equals(user.Provider, CentralAuthProviders.Local, StringComparison.Ordinal)
        && string.Equals(user.Role, CentralRoles.Admin, StringComparison.Ordinal);

    public async Task LoadFromStoreOnStartupAsync(CancellationToken ct)
    {
        var baseline = _overlayState.GetStartupBaselineSnapshot(_optionsMonitor);
        var persisted = await _store.GetAsync(ct).ConfigureAwait(false);

        if (persisted is not null)
        {
            ApplyRecordToOverlay(persisted, baseline);
            InvalidateOptionsCache();
        }

        var effective = _optionsMonitor.CurrentValue;
        _overlayState.SetBootDeviceSettings(BuildDeviceDto(effective.DeviceServer));
    }

    public SystemSettingsResponse GetResponse(AuthenticatedUser user)
    {
        var snap = _overlayState.GetSnapshot();
        var effective = _optionsMonitor.CurrentValue;

        var runtime = BuildRuntimeDto(effective);
        var device = BuildDeviceDto(effective.DeviceServer);
        var ldap = BuildLdapDto(effective.Ldap, snap.LdapPasswordDecryptFailed);
        var bootDevice = snap.BootDeviceSettings ?? device;
        var restartRequired = device != bootDevice;

        return new SystemSettingsResponse(
            Revision: snap.Revision,
            CanEditLdap: CanEditLdap(user),
            DeviceRunning: _deviceServer.IsRunning,
            DeviceRestartRequired: restartRequired,
            Runtime: runtime,
            Device: device,
            Ldap: ldap);
    }

    public async Task<SystemSettingsMutationResult> UpdateAsync(
        AuthenticatedUser user,
        UpdateSystemSettingsInput input,
        CancellationToken ct)
    {
        var canEditLdap = CanEditLdap(user);
        if ((input.Reset || input.Ldap is not null) && !canEditLdap)
        {
            var deniedAction = input.Reset ? AuditActions.SystemSettingsReset : AuditActions.SystemSettingsUpdate;
            var deniedTarget = input.Reset ? "reset" : "ldap";
            await _auditLogger.RecordAsync(AuditSources.Web, user.Username, deniedAction, deniedTarget, "denied").ConfigureAwait(false);
            return new SystemSettingsMutationResult(StatusCodes.Status403Forbidden, "Only the local emergency administrator may modify LDAP settings or reset system settings.");
        }

        using var mutationLock = await _mutationGate.AcquireAsync(ct).ConfigureAwait(false);

        var baseline = _overlayState.GetStartupBaselineSnapshot(_optionsMonitor);
        var persisted = await _store.GetAsync(ct).ConfigureAwait(false);
        var currentRevision = persisted?.Revision ?? 0;

        if (input.Revision != currentRevision)
        {
            var conflictAction = input.Reset ? AuditActions.SystemSettingsReset : AuditActions.SystemSettingsUpdate;
            await _auditLogger.RecordAsync(AuditSources.Web, user.Username, conflictAction, null, "conflict").ConfigureAwait(false);
            return new SystemSettingsMutationResult(StatusCodes.Status409Conflict, "System settings revision conflict. Reload and try again.");
        }

        if (input.Reset)
        {
            var resetWrite = new PersistedSystemSettingsWrite(
                RuntimeJson: null,
                DeviceJson: null,
                LdapJson: null,
                LdapBindPasswordMode: LdapBindPasswordModes.InheritEnv,
                LdapBindPasswordProtected: null,
                UpdatedAtUtc: _timeProvider.GetUtcNow(),
                UpdatedBy: user.Username);

            var resetSave = await _store.TrySaveAsync(input.Revision, resetWrite, ct).ConfigureAwait(false);
            if (!resetSave.Succeeded)
            {
                await _auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.SystemSettingsReset, null, "conflict").ConfigureAwait(false);
                return new SystemSettingsMutationResult(StatusCodes.Status409Conflict, "System settings revision conflict. Reload and try again.");
            }

            _overlayState.ApplyLoadedState(
                revision: resetSave.NewRevision,
                runtimeOverride: null,
                deviceOverride: null,
                ldapOverride: null,
                ldapBindPasswordMode: LdapBindPasswordModes.InheritEnv,
                ldapBindPasswordProtected: null,
                ldapEffectiveBindPassword: null,
                ldapPasswordDecryptFailed: false);
            InvalidateOptionsCache();

            await _auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.SystemSettingsReset, "all", "ok").ConfigureAwait(false);
            return new SystemSettingsMutationResult(StatusCodes.Status200OK, Response: GetResponse(user));
        }

        // Preserve unchanged sections from current persisted record.
        var nextRuntimeJson = persisted?.RuntimeJson;
        var nextDeviceJson = persisted?.DeviceJson;
        var nextLdapJson = persisted?.LdapJson;
        var nextPasswordMode = persisted?.LdapBindPasswordMode ?? LdapBindPasswordModes.InheritEnv;
        var nextPasswordProtected = persisted?.LdapBindPasswordProtected;

        RuntimeSettingsDto? nextRuntimeOverride = DeserializeOptional<RuntimeSettingsDto>(nextRuntimeJson);
        DeviceSettingsDto? nextDeviceOverride = DeserializeOptional<DeviceSettingsDto>(nextDeviceJson);
        StoredLdapSettingsRecord? nextLdapOverride = DeserializeOptional<StoredLdapSettingsRecord>(nextLdapJson);

        var (currentEffectivePassword, currentPasswordDecryptFailed) = ResolveStoredPassword(
            persisted,
            nextLdapOverride,
            baseline,
            logOnDecryptFailure: false);
        var nextEffectivePassword = currentEffectivePassword;
        var nextDecryptFailed = currentPasswordDecryptFailed;

        var changedSections = new List<string>(3);

        if (input.Runtime is not null)
        {
            if (!TryValidateRuntime(input.Runtime, out var runtimeErr))
            {
                return new SystemSettingsMutationResult(StatusCodes.Status400BadRequest, runtimeErr);
            }

            nextRuntimeOverride = input.Runtime;
            nextRuntimeJson = JsonSerializer.Serialize(nextRuntimeOverride, StorageJsonOptions);
            changedSections.Add("runtime");
        }

        if (input.Device is not null)
        {
            if (!TryValidateDevice(input.Device, baseline.DeviceServer, out var deviceErr))
            {
                return new SystemSettingsMutationResult(StatusCodes.Status400BadRequest, deviceErr);
            }

            nextDeviceOverride = input.Device;
            nextDeviceJson = JsonSerializer.Serialize(nextDeviceOverride, StorageJsonOptions);
            changedSections.Add("device");
        }

        if (input.Ldap is not null)
        {
            var currentEffectiveLdap = BuildCurrentEffectiveLdapSnapshot(baseline.Ldap, nextLdapOverride);
            var currentHasAnyPassword = !string.IsNullOrEmpty(currentEffectivePassword)
                || currentPasswordDecryptFailed
                || (string.Equals(nextPasswordMode, LdapBindPasswordModes.Protected, StringComparison.Ordinal)
                    && !string.IsNullOrWhiteSpace(nextPasswordProtected));

            if (!TryValidateAndPrepareLdap(
                input.Ldap,
                currentEffectiveLdap,
                baseline.Ldap,
                nextPasswordMode,
                nextPasswordProtected,
                currentEffectivePassword,
                currentPasswordDecryptFailed,
                currentHasAnyPassword,
                out var normalizedLdap,
                out var resolvedMode,
                out var resolvedProtected,
                out var resolvedEffectivePassword,
                out var ldapErr))
            {
                return new SystemSettingsMutationResult(StatusCodes.Status400BadRequest, ldapErr);
            }

            nextLdapOverride = normalizedLdap;
            nextLdapJson = JsonSerializer.Serialize(nextLdapOverride, StorageJsonOptions);
            nextPasswordMode = resolvedMode;
            nextPasswordProtected = resolvedProtected;
            nextEffectivePassword = resolvedEffectivePassword;
            nextDecryptFailed = false;
            changedSections.Add("ldap");
        }

        if (changedSections.Count == 0)
        {
            return new SystemSettingsMutationResult(StatusCodes.Status400BadRequest, "At least one settings section must be provided.");
        }

        var write = new PersistedSystemSettingsWrite(
            RuntimeJson: nextRuntimeJson,
            DeviceJson: nextDeviceJson,
            LdapJson: nextLdapJson,
            LdapBindPasswordMode: nextPasswordMode,
            LdapBindPasswordProtected: nextPasswordProtected,
            UpdatedAtUtc: _timeProvider.GetUtcNow(),
            UpdatedBy: user.Username);

        // Persist with CAS FIRST; never mutate in-memory overlay before persistence succeeds.
        var save = await _store.TrySaveAsync(input.Revision, write, ct).ConfigureAwait(false);
        if (!save.Succeeded)
        {
            await _auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.SystemSettingsUpdate, null, "conflict").ConfigureAwait(false);
            return new SystemSettingsMutationResult(StatusCodes.Status409Conflict, "System settings revision conflict. Reload and try again.");
        }

        _overlayState.ApplyLoadedState(
            revision: save.NewRevision,
            runtimeOverride: nextRuntimeOverride,
            deviceOverride: nextDeviceOverride,
            ldapOverride: nextLdapOverride,
            ldapBindPasswordMode: nextPasswordMode,
            ldapBindPasswordProtected: nextPasswordProtected,
            ldapEffectiveBindPassword: nextEffectivePassword,
            ldapPasswordDecryptFailed: nextDecryptFailed);
        InvalidateOptionsCache();

        var targetTag = string.Join('_', changedSections);
        await _auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.SystemSettingsUpdate, targetTag, "ok").ConfigureAwait(false);

        return new SystemSettingsMutationResult(StatusCodes.Status200OK, Response: GetResponse(user));
    }

    private void ApplyRecordToOverlay(PersistedSystemSettingsRecord record, CentralOptions baseline)
    {
        var runtimeOverride = DeserializeOptional<RuntimeSettingsDto>(record.RuntimeJson);
        var deviceOverride = DeserializeOptional<DeviceSettingsDto>(record.DeviceJson);
        var ldapOverride = DeserializeOptional<StoredLdapSettingsRecord>(record.LdapJson);

        var (effectivePassword, decryptFailed) = ResolveStoredPassword(
            record,
            ldapOverride,
            baseline,
            logOnDecryptFailure: true);

        _overlayState.ApplyLoadedState(
            revision: record.Revision,
            runtimeOverride: runtimeOverride,
            deviceOverride: deviceOverride,
            ldapOverride: ldapOverride,
            ldapBindPasswordMode: record.LdapBindPasswordMode,
            ldapBindPasswordProtected: record.LdapBindPasswordProtected,
            ldapEffectiveBindPassword: effectivePassword,
            ldapPasswordDecryptFailed: decryptFailed);
    }

    private (string EffectivePassword, bool DecryptFailed) ResolveStoredPassword(
        PersistedSystemSettingsRecord? record,
        StoredLdapSettingsRecord? ldapOverride,
        CentralOptions baseline,
        bool logOnDecryptFailure)
    {
        if (record is null)
        {
            return (baseline.Ldap.BindPassword ?? string.Empty, false);
        }

        if (string.Equals(record.LdapBindPasswordMode, LdapBindPasswordModes.Cleared, StringComparison.Ordinal))
        {
            return (string.Empty, false);
        }

        if (string.Equals(record.LdapBindPasswordMode, LdapBindPasswordModes.Protected, StringComparison.Ordinal))
        {
            if (string.IsNullOrWhiteSpace(record.LdapBindPasswordProtected))
            {
                if (logOnDecryptFailure)
                {
                    _logger.LogWarning("Persisted LDAP bind password ciphertext is missing; LDAP authentication fails closed until replaced or reset.");
                }

                return (string.Empty, true);
            }

            try
            {
                var unprotected = _ldapPasswordProtector.Unprotect(record.LdapBindPasswordProtected);
                return (unprotected, false);
            }
            catch (Exception)
            {
                // Fail closed without crashing startup or leaking key/ciphertext details; never fall back to env password.
                if (logOnDecryptFailure)
                {
                    _logger.LogWarning("Failed to decrypt persisted LDAP bind password with current DataProtection keys; LDAP authentication fails closed until credentials are replaced, cleared, or reset.");
                }

                return (string.Empty, true);
            }
        }

        if (string.Equals(record.LdapBindPasswordMode, LdapBindPasswordModes.InheritEnv, StringComparison.Ordinal))
        {
            if (ldapOverride is null)
            {
                return (baseline.Ldap.BindPassword ?? string.Empty, false);
            }

            // Never forward startup environment password to a changed LDAP serverUrl or bindDn.
            var sameServer = LdapUrlValidator.AreSameDestinationUrl(ldapOverride.ServerUrl, baseline.Ldap.ServerUrl);
            var sameBindDn = string.Equals(
                ldapOverride.BindDn.Trim(),
                (baseline.Ldap.BindDn ?? string.Empty).Trim(),
                StringComparison.Ordinal);

            if (sameServer && sameBindDn && !string.IsNullOrEmpty(baseline.Ldap.BindPassword))
            {
                return (baseline.Ldap.BindPassword, false);
            }

            return (string.Empty, false);
        }

        // Unknown password mode -> fail closed.
        return (string.Empty, true);
    }

    private void InvalidateOptionsCache()
    {
        _optionsMonitorCache.TryRemove(Options.DefaultName);
    }

    private static bool TryValidateRuntime(RuntimeSettingsDto dto, out string error)
    {
        if (dto.SessionTimeoutMinutes is < SystemSettingsLimits.MinSessionTimeoutMinutes or > SystemSettingsLimits.MaxSessionTimeoutMinutes)
        {
            error = $"sessionTimeoutMinutes must be between {SystemSettingsLimits.MinSessionTimeoutMinutes} and {SystemSettingsLimits.MaxSessionTimeoutMinutes}.";
            return false;
        }

        if (dto.LoginPermitLimit is < SystemSettingsLimits.MinLoginPermitLimit or > SystemSettingsLimits.MaxLoginPermitLimit)
        {
            error = $"loginPermitLimit must be between {SystemSettingsLimits.MinLoginPermitLimit} and {SystemSettingsLimits.MaxLoginPermitLimit}.";
            return false;
        }

        if (dto.LoginWindowSeconds is < SystemSettingsLimits.MinLoginWindowSeconds or > SystemSettingsLimits.MaxLoginWindowSeconds)
        {
            error = $"loginWindowSeconds must be between {SystemSettingsLimits.MinLoginWindowSeconds} and {SystemSettingsLimits.MaxLoginWindowSeconds}.";
            return false;
        }

        if (dto.ActionTimeoutSeconds is < SystemSettingsLimits.MinActionTimeoutSeconds or > SystemSettingsLimits.MaxActionTimeoutSeconds)
        {
            error = $"actionTimeoutSeconds must be between {SystemSettingsLimits.MinActionTimeoutSeconds} and {SystemSettingsLimits.MaxActionTimeoutSeconds}.";
            return false;
        }

        if (dto.ActionCooldownMs is < SystemSettingsLimits.MinActionCooldownMs or > SystemSettingsLimits.MaxActionCooldownMs)
        {
            error = $"actionCooldownMs must be between {SystemSettingsLimits.MinActionCooldownMs} and {SystemSettingsLimits.MaxActionCooldownMs}.";
            return false;
        }

        error = string.Empty;
        return true;
    }

    private bool TryValidateDevice(DeviceSettingsDto dto, DeviceServerOptions deploymentBaseline, out string error)
    {
        if (dto.ApprovalTimeoutSeconds is < SystemSettingsLimits.MinApprovalTimeoutSeconds or > SystemSettingsLimits.MaxApprovalTimeoutSeconds)
        {
            error = $"approvalTimeoutSeconds must be between {SystemSettingsLimits.MinApprovalTimeoutSeconds} and {SystemSettingsLimits.MaxApprovalTimeoutSeconds}.";
            return false;
        }

        if (dto.SessionLifetimeMinutes is < SystemSettingsLimits.MinDeviceSessionLifetimeMinutes or > SystemSettingsLimits.MaxDeviceSessionLifetimeMinutes)
        {
            error = $"sessionLifetimeMinutes must be between {SystemSettingsLimits.MinDeviceSessionLifetimeMinutes} and {SystemSettingsLimits.MaxDeviceSessionLifetimeMinutes}.";
            return false;
        }

        if (dto.DisconnectGraceSeconds is < SystemSettingsLimits.MinDisconnectGraceSeconds or > SystemSettingsLimits.MaxDisconnectGraceSeconds)
        {
            error = $"disconnectGraceSeconds must be between {SystemSettingsLimits.MinDisconnectGraceSeconds} and {SystemSettingsLimits.MaxDisconnectGraceSeconds}.";
            return false;
        }

        if (dto.Enabled)
        {
            if (!IPAddress.TryParse(deploymentBaseline.BindAddress, out _)
                || deploymentBaseline.Port < 0
                || deploymentBaseline.Port > 65535)
            {
                error = "Device server cannot be enabled because deployment bind address or port is invalid.";
                return false;
            }

            try
            {
                using var cert = DeviceServerCertificateLoader.LoadAndValidate(deploymentBaseline, _timeProvider);
            }
            catch (Exception)
            {
                // Never leak file system paths or raw certificate loader exceptions.
                error = "Device server cannot be enabled because a valid deployment mTLS certificate is not provisioned.";
                return false;
            }
        }

        error = string.Empty;
        return true;
    }

    private bool TryValidateAndPrepareLdap(
        UpdateLdapSettingsInput input,
        StoredLdapSettingsRecord currentLdap,
        LdapOptions deploymentBaseline,
        string currentPasswordMode,
        string? currentPasswordProtected,
        string currentEffectivePassword,
        bool currentPasswordDecryptFailed,
        bool currentHasAnyPassword,
        out StoredLdapSettingsRecord? normalized,
        out string resolvedMode,
        out string? resolvedProtected,
        out string resolvedEffectivePassword,
        out string error)
    {
        normalized = null;
        resolvedMode = LdapBindPasswordModes.Cleared;
        resolvedProtected = null;
        resolvedEffectivePassword = string.Empty;

        if (input.TimeoutSeconds is < SystemSettingsLimits.MinLdapTimeoutSeconds or > SystemSettingsLimits.MaxLdapTimeoutSeconds)
        {
            error = $"LDAP timeoutSeconds must be between {SystemSettingsLimits.MinLdapTimeoutSeconds} and {SystemSettingsLimits.MaxLdapTimeoutSeconds}.";
            return false;
        }

        if (ContainsControlChars(input.ServerUrl)
            || ContainsControlChars(input.SearchBaseDn)
            || ContainsControlChars(input.BindDn)
            || ContainsControlChars(input.UserPrincipalDomain)
            || ContainsControlChars(input.UserFilterAttribute))
        {
            error = "LDAP string fields must not contain control characters.";
            return false;
        }

        var serverUrl = input.ServerUrl.Trim();
        var searchBaseDn = input.SearchBaseDn.Trim();
        var bindDn = input.BindDn.Trim();
        var upnDomain = input.UserPrincipalDomain.Trim();
        var userFilterAttr = input.UserFilterAttribute.Trim();

        if (serverUrl.Length > SystemSettingsLimits.MaxUrlLength
            || searchBaseDn.Length > SystemSettingsLimits.MaxDnLength
            || bindDn.Length > SystemSettingsLimits.MaxDnLength
            || upnDomain.Length > SystemSettingsLimits.MaxDomainLength
            || userFilterAttr.Length > SystemSettingsLimits.MaxAttributeLength)
        {
            error = "One or more LDAP fields exceed maximum allowed length.";
            return false;
        }

        if (serverUrl.Length > 0 && !LdapUrlValidator.TryValidateStrictLdapsUrl(serverUrl, out _, out _, out _, out var urlErr))
        {
            error = urlErr;
            return false;
        }

        if (userFilterAttr.Length > 0 && !LdapUrlValidator.IsValidAttributeName(userFilterAttr))
        {
            error = "LDAP userFilterAttribute is invalid.";
            return false;
        }

        if (upnDomain.Length > 0
            && (upnDomain.Any(char.IsWhiteSpace) || upnDomain.Contains('@') || upnDomain.Contains('\\') || upnDomain.Contains('/')))
        {
            error = "LDAP userPrincipalDomain is invalid.";
            return false;
        }

        if (!TryNormalizeGroups(input.AdminGroups, out var adminGroups, out var gErr)
            || !TryNormalizeGroups(input.LeadGroups, out var leadGroups, out gErr)
            || !TryNormalizeGroups(input.EngineerGroups, out var engineerGroups, out gErr)
            || !TryNormalizeGroups(input.ViewerGroups, out var viewerGroups, out gErr))
        {
            error = gErr;
            return false;
        }

        var hasNewPassword = !string.IsNullOrWhiteSpace(input.BindPassword);
        if (hasNewPassword && input.ClearBindPassword)
        {
            error = "Cannot provide both bindPassword and clearBindPassword: true.";
            return false;
        }

        if (hasNewPassword)
        {
            if (input.BindPassword!.Length > SystemSettingsLimits.MaxPasswordLength
                || input.BindPassword.Any(char.IsControl))
            {
                error = "LDAP bindPassword is invalid or exceeds maximum length.";
                return false;
            }

            if (bindDn.Length == 0)
            {
                error = "LDAP bindPassword requires a non-empty bindDn.";
                return false;
            }
        }

        // Security invariant: if a bind password is set, changing serverUrl or bindDn requires
        // either a replacement bindPassword or explicit clearBindPassword: true — even if disabled.
        var destinationChanged = !LdapUrlValidator.AreSameDestinationUrl(currentLdap.ServerUrl, serverUrl)
            || !string.Equals(currentLdap.BindDn.Trim(), bindDn, StringComparison.Ordinal);

        if (currentHasAnyPassword && destinationChanged && !hasNewPassword && !input.ClearBindPassword)
        {
            error = "Changing LDAP serverUrl or bindDn while a bind password is set requires a new bindPassword or clearBindPassword: true.";
            return false;
        }

        if (currentPasswordDecryptFailed && !hasNewPassword && !input.ClearBindPassword)
        {
            error = "Persisted LDAP bind password cannot be decrypted; provide a new bindPassword or clearBindPassword: true.";
            return false;
        }

        if (input.ClearBindPassword)
        {
            resolvedMode = LdapBindPasswordModes.Cleared;
            resolvedProtected = null;
            resolvedEffectivePassword = string.Empty;
        }
        else if (hasNewPassword)
        {
            try
            {
                resolvedProtected = _ldapPasswordProtector.Protect(input.BindPassword!);
                resolvedMode = LdapBindPasswordModes.Protected;
                resolvedEffectivePassword = input.BindPassword!;
            }
            catch (Exception)
            {
                error = "Failed to protect LDAP bind password using server DataProtection keys.";
                return false;
            }
        }
        else
        {
            // Keep existing password if valid and bound to the same destination.
            if (string.Equals(currentPasswordMode, LdapBindPasswordModes.Protected, StringComparison.Ordinal)
                && !string.IsNullOrWhiteSpace(currentPasswordProtected)
                && !string.IsNullOrEmpty(currentEffectivePassword))
            {
                resolvedMode = LdapBindPasswordModes.Protected;
                resolvedProtected = currentPasswordProtected;
                resolvedEffectivePassword = currentEffectivePassword;
            }
            else if (string.Equals(currentPasswordMode, LdapBindPasswordModes.InheritEnv, StringComparison.Ordinal)
                && !string.IsNullOrEmpty(deploymentBaseline.BindPassword)
                && LdapUrlValidator.AreSameDestinationUrl(serverUrl, deploymentBaseline.ServerUrl)
                && string.Equals(bindDn, (deploymentBaseline.BindDn ?? string.Empty).Trim(), StringComparison.Ordinal))
            {
                resolvedMode = LdapBindPasswordModes.InheritEnv;
                resolvedProtected = null;
                resolvedEffectivePassword = deploymentBaseline.BindPassword;
            }
            else
            {
                resolvedMode = LdapBindPasswordModes.Cleared;
                resolvedProtected = null;
                resolvedEffectivePassword = string.Empty;
            }
        }

        if (input.Enabled)
        {
            if (serverUrl.Length == 0)
            {
                error = "Enabled LDAP requires a valid ldaps:// serverUrl.";
                return false;
            }

            if (searchBaseDn.Length == 0 || !LdapAuthProvider.IsDnWithinSearchBase(searchBaseDn, searchBaseDn))
            {
                error = "Enabled LDAP requires a valid searchBaseDn.";
                return false;
            }

            if (userFilterAttr.Length == 0)
            {
                error = "Enabled LDAP requires a valid userFilterAttribute.";
                return false;
            }

            var hasBindDn = bindDn.Length > 0;
            var hasBindPassword = !string.IsNullOrEmpty(resolvedEffectivePassword);
            var hasUpn = upnDomain.Length > 0;

            if (hasBindDn != hasBindPassword)
            {
                error = "LDAP bindDn and bindPassword must be configured together as a pair.";
                return false;
            }

            if (!(hasBindDn && hasBindPassword) && !hasUpn)
            {
                error = "Enabled LDAP requires either bindDn/bindPassword or userPrincipalDomain.";
                return false;
            }

            var groupRoles = new LdapGroupRoleMap
            {
                AdminGroups = [.. adminGroups],
                LeadGroups = [.. leadGroups],
                EngineerGroups = [.. engineerGroups],
                ViewerGroups = [.. viewerGroups],
            };
            if (!LdapGroupRoleMapper.HasAnyAllowlistedGroup(groupRoles))
            {
                error = "Enabled LDAP requires at least one configured group mapping.";
                return false;
            }

            var candidateOptions = new LdapOptions
            {
                Enabled = true,
                ServerUrl = serverUrl,
                SearchBaseDn = searchBaseDn,
                BindDn = bindDn,
                BindPassword = resolvedEffectivePassword,
                UserPrincipalDomain = upnDomain,
                UserFilterAttribute = userFilterAttr,
                TrustedCaCertificatePath = deploymentBaseline.TrustedCaCertificatePath,
                TimeoutSeconds = input.TimeoutSeconds,
                GroupRoles = groupRoles,
            };

            if (!LdapConfigValidator.TryValidate(candidateOptions, out var validated, out var safeReason))
            {
                error = safeReason;
                return false;
            }

            if (validated?.TrustedCaCertificates is not null)
            {
                foreach (var cert in validated.TrustedCaCertificates)
                {
                    cert.Dispose();
                }
            }
        }

        normalized = new StoredLdapSettingsRecord(
            Enabled: input.Enabled,
            ServerUrl: serverUrl,
            SearchBaseDn: searchBaseDn,
            BindDn: bindDn,
            UserPrincipalDomain: upnDomain,
            UserFilterAttribute: userFilterAttr,
            TimeoutSeconds: input.TimeoutSeconds,
            AdminGroups: adminGroups,
            LeadGroups: leadGroups,
            EngineerGroups: engineerGroups,
            ViewerGroups: viewerGroups);
        error = string.Empty;
        return true;
    }

    private static bool TryNormalizeGroups(
        IReadOnlyList<string> raw,
        out List<string> normalized,
        out string error)
    {
        normalized = [];
        if (raw.Count > SystemSettingsLimits.MaxGroupsPerRole)
        {
            error = $"Each LDAP role group list supports at most {SystemSettingsLimits.MaxGroupsPerRole} entries.";
            return false;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in raw)
        {
            if (string.IsNullOrWhiteSpace(item)
                || item.Length > SystemSettingsLimits.MaxDnLength
                || ContainsControlChars(item))
            {
                error = "LDAP group entries must be non-empty strings without control characters.";
                return false;
            }

            var trimmed = item.Trim();
            if (seen.Add(trimmed))
            {
                normalized.Add(trimmed);
            }
        }

        error = string.Empty;
        return true;
    }

    private static bool ContainsControlChars(string? s) =>
        !string.IsNullOrEmpty(s) && s.Any(char.IsControl);

    private static StoredLdapSettingsRecord BuildCurrentEffectiveLdapSnapshot(
        LdapOptions baseline,
        StoredLdapSettingsRecord? existingOverride)
    {
        if (existingOverride is not null)
        {
            return existingOverride;
        }

        return new StoredLdapSettingsRecord(
            Enabled: baseline.Enabled,
            ServerUrl: (baseline.ServerUrl ?? string.Empty).Trim(),
            SearchBaseDn: (baseline.SearchBaseDn ?? string.Empty).Trim(),
            BindDn: (baseline.BindDn ?? string.Empty).Trim(),
            UserPrincipalDomain: (baseline.UserPrincipalDomain ?? string.Empty).Trim(),
            UserFilterAttribute: (baseline.UserFilterAttribute ?? string.Empty).Trim(),
            TimeoutSeconds: Math.Clamp(baseline.TimeoutSeconds, SystemSettingsLimits.MinLdapTimeoutSeconds, SystemSettingsLimits.MaxLdapTimeoutSeconds),
            AdminGroups: NormalizeReadOnlyGroups(baseline.GroupRoles?.AdminGroups),
            LeadGroups: NormalizeReadOnlyGroups(baseline.GroupRoles?.LeadGroups),
            EngineerGroups: NormalizeReadOnlyGroups(baseline.GroupRoles?.EngineerGroups),
            ViewerGroups: NormalizeReadOnlyGroups(baseline.GroupRoles?.ViewerGroups));
    }

    private static RuntimeSettingsDto BuildRuntimeDto(CentralOptions options) =>
        new(
            SessionTimeoutMinutes: Math.Clamp(options.SessionTimeoutMinutes, SystemSettingsLimits.MinSessionTimeoutMinutes, SystemSettingsLimits.MaxSessionTimeoutMinutes),
            LoginPermitLimit: Math.Clamp(options.RateLimit.LoginPermitLimit, SystemSettingsLimits.MinLoginPermitLimit, SystemSettingsLimits.MaxLoginPermitLimit),
            LoginWindowSeconds: Math.Clamp(options.RateLimit.LoginWindowSeconds, SystemSettingsLimits.MinLoginWindowSeconds, SystemSettingsLimits.MaxLoginWindowSeconds),
            ActionTimeoutSeconds: Math.Clamp(options.Diagnostics.ActionTimeoutSeconds, SystemSettingsLimits.MinActionTimeoutSeconds, SystemSettingsLimits.MaxActionTimeoutSeconds),
            ActionCooldownMs: Math.Clamp(options.Diagnostics.ActionCooldownMs, SystemSettingsLimits.MinActionCooldownMs, SystemSettingsLimits.MaxActionCooldownMs));

    private static DeviceSettingsDto BuildDeviceDto(DeviceServerOptions options) =>
        new(
            Enabled: options.Enabled,
            ApprovalTimeoutSeconds: Math.Clamp(options.ApprovalTimeoutSeconds, SystemSettingsLimits.MinApprovalTimeoutSeconds, SystemSettingsLimits.MaxApprovalTimeoutSeconds),
            SessionLifetimeMinutes: Math.Clamp(options.SessionLifetimeMinutes, SystemSettingsLimits.MinDeviceSessionLifetimeMinutes, SystemSettingsLimits.MaxDeviceSessionLifetimeMinutes),
            DisconnectGraceSeconds: Math.Clamp(options.DisconnectGraceSeconds, SystemSettingsLimits.MinDisconnectGraceSeconds, SystemSettingsLimits.MaxDisconnectGraceSeconds));

    private static LdapSettingsDto BuildLdapDto(LdapOptions options, bool decryptFailed) =>
        new(
            Enabled: decryptFailed ? false : options.Enabled,
            ServerUrl: (options.ServerUrl ?? string.Empty).Trim(),
            SearchBaseDn: (options.SearchBaseDn ?? string.Empty).Trim(),
            BindDn: (options.BindDn ?? string.Empty).Trim(),
            UserPrincipalDomain: (options.UserPrincipalDomain ?? string.Empty).Trim(),
            UserFilterAttribute: (options.UserFilterAttribute ?? string.Empty).Trim(),
            TimeoutSeconds: Math.Clamp(options.TimeoutSeconds, SystemSettingsLimits.MinLdapTimeoutSeconds, SystemSettingsLimits.MaxLdapTimeoutSeconds),
            AdminGroups: NormalizeReadOnlyGroups(options.GroupRoles?.AdminGroups),
            LeadGroups: NormalizeReadOnlyGroups(options.GroupRoles?.LeadGroups),
            EngineerGroups: NormalizeReadOnlyGroups(options.GroupRoles?.EngineerGroups),
            ViewerGroups: NormalizeReadOnlyGroups(options.GroupRoles?.ViewerGroups),
            HasBindPassword: !decryptFailed && !string.IsNullOrEmpty(options.BindPassword));

    private static IReadOnlyList<string> NormalizeReadOnlyGroups(List<string>? groups)
    {
        if (groups is null || groups.Count == 0)
        {
            return [];
        }

        return groups
            .Where(static g => !string.IsNullOrWhiteSpace(g))
            .Select(static g => g.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static T? DeserializeOptional<T>(string? json) where T : class
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<T>(json, StorageJsonOptions);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
