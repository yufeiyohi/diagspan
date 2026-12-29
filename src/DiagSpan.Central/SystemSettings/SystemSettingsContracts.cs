namespace DiagSpan.Central.SystemSettings;

public static class SystemSettingsLimits
{
    public const int MinSessionTimeoutMinutes = 5;
    public const int MaxSessionTimeoutMinutes = 1440;
    public const int MinLoginPermitLimit = 1;
    public const int MaxLoginPermitLimit = 100;
    public const int MinLoginWindowSeconds = 1;
    public const int MaxLoginWindowSeconds = 3600;
    public const int MinActionTimeoutSeconds = 1;
    public const int MaxActionTimeoutSeconds = 60;
    public const int MinActionCooldownMs = 0;
    public const int MaxActionCooldownMs = 60_000;

    public const int MinApprovalTimeoutSeconds = 5;
    public const int MaxApprovalTimeoutSeconds = 300;
    public const int MinDeviceSessionLifetimeMinutes = 5;
    public const int MaxDeviceSessionLifetimeMinutes = 1440;
    public const int MinDisconnectGraceSeconds = 5;
    public const int MaxDisconnectGraceSeconds = 300;

    public const int MinLdapTimeoutSeconds = 1;
    public const int MaxLdapTimeoutSeconds = 60;

    public const int MaxUrlLength = 512;
    public const int MaxDnLength = 512;
    public const int MaxDomainLength = 255;
    public const int MaxAttributeLength = 64;
    public const int MaxPasswordLength = 1024;
    public const int MaxGroupsPerRole = 128;
}

public static class LdapBindPasswordModes
{
    public const string InheritEnv = "inherit_env";
    public const string Protected = "protected";
    public const string Cleared = "cleared";

    public static bool IsValid(string? mode) =>
        string.Equals(mode, InheritEnv, StringComparison.Ordinal)
        || string.Equals(mode, Protected, StringComparison.Ordinal)
        || string.Equals(mode, Cleared, StringComparison.Ordinal);
}

public sealed record RuntimeSettingsDto(
    int SessionTimeoutMinutes,
    int LoginPermitLimit,
    int LoginWindowSeconds,
    int ActionTimeoutSeconds,
    int ActionCooldownMs);

public sealed record DeviceSettingsDto(
    bool Enabled,
    int ApprovalTimeoutSeconds,
    int SessionLifetimeMinutes,
    int DisconnectGraceSeconds);

public sealed record LdapSettingsDto(
    bool Enabled,
    string ServerUrl,
    string SearchBaseDn,
    string BindDn,
    string UserPrincipalDomain,
    string UserFilterAttribute,
    int TimeoutSeconds,
    IReadOnlyList<string> AdminGroups,
    IReadOnlyList<string> LeadGroups,
    IReadOnlyList<string> EngineerGroups,
    IReadOnlyList<string> ViewerGroups,
    bool HasBindPassword);

public sealed record SystemSettingsResponse(
    int Revision,
    bool CanEditLdap,
    bool DeviceRunning,
    bool DeviceRestartRequired,
    RuntimeSettingsDto Runtime,
    DeviceSettingsDto Device,
    LdapSettingsDto Ldap);

public sealed record StoredLdapSettingsRecord(
    bool Enabled,
    string ServerUrl,
    string SearchBaseDn,
    string BindDn,
    string UserPrincipalDomain,
    string UserFilterAttribute,
    int TimeoutSeconds,
    IReadOnlyList<string> AdminGroups,
    IReadOnlyList<string> LeadGroups,
    IReadOnlyList<string> EngineerGroups,
    IReadOnlyList<string> ViewerGroups);

public sealed record UpdateLdapSettingsInput(
    bool Enabled,
    string ServerUrl,
    string SearchBaseDn,
    string BindDn,
    string UserPrincipalDomain,
    string UserFilterAttribute,
    int TimeoutSeconds,
    IReadOnlyList<string> AdminGroups,
    IReadOnlyList<string> LeadGroups,
    IReadOnlyList<string> EngineerGroups,
    IReadOnlyList<string> ViewerGroups,
    string? BindPassword,
    bool ClearBindPassword);

public sealed record UpdateSystemSettingsInput(
    int Revision,
    bool Reset,
    RuntimeSettingsDto? Runtime,
    DeviceSettingsDto? Device,
    UpdateLdapSettingsInput? Ldap);
