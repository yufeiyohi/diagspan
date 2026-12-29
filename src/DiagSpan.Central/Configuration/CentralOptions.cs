namespace DiagSpan.Central.Configuration;

public sealed class CentralOptions
{
    public const string SectionName = "Central";

    public StorageOptions Storage { get; set; } = new();
    public LocalAdminOptions LocalAdmin { get; set; } = new();
    public LdapOptions Ldap { get; set; } = new();
    public RateLimitOptions RateLimit { get; set; } = new();
    public DeviceServerOptions DeviceServer { get; set; } = new();
    public DiagnosticsOptions Diagnostics { get; set; } = new();
    public ProxyOptions Proxy { get; set; } = new();
    public int SessionTimeoutMinutes { get; set; } = 480;
}

public sealed class DiagnosticsOptions
{
    public int ActionTimeoutSeconds { get; set; } = 10;
    public int ActionCooldownMs { get; set; } = 1500;
}

public sealed class StorageOptions
{
    public string ConnectionString { get; set; } = string.Empty;
    public bool InitializeSchemaOnStartup { get; set; } = true;
    public bool UseInMemoryForTesting { get; set; }
    public string? DataProtectionKeysPath { get; set; }
}

public sealed class LocalAdminOptions
{
    public string? Username { get; set; }
    public string? PasswordHash { get; set; }
}

public sealed class LdapOptions
{
    public bool Enabled { get; set; }
    public string? ServerUrl { get; set; }
    public string? SearchBaseDn { get; set; }
    public string? BindDn { get; set; }
    public string? BindPassword { get; set; }
    public string? UserPrincipalDomain { get; set; }
    public string UserFilterAttribute { get; set; } = "sAMAccountName";
    public string? TrustedCaCertificatePath { get; set; }
    public int TimeoutSeconds { get; set; } = 10;
    public LdapGroupRoleMap GroupRoles { get; set; } = new();
}

public sealed class LdapGroupRoleMap
{
    public List<string> AdminGroups { get; set; } = [];
    public List<string> LeadGroups { get; set; } = [];
    public List<string> EngineerGroups { get; set; } = [];
    public List<string> ViewerGroups { get; set; } = [];
}

public sealed class RateLimitOptions
{
    public int LoginPermitLimit { get; set; } = 10;
    public int LoginWindowSeconds { get; set; } = 60;
}

public sealed class DeviceServerOptions
{
    public bool Enabled { get; set; }
    public string BindAddress { get; set; } = "127.0.0.1";
    public int Port { get; set; } = 8443;
    public string? CertificatePath { get; set; }
    public string? CertificateKeyPath { get; set; }
    public string? CertificatePassword { get; set; }
    public int ApprovalTimeoutSeconds { get; set; } = 60;
    public int SessionLifetimeMinutes { get; set; } = 120;
    public int DisconnectGraceSeconds { get; set; } = 45;
}

public sealed class ProxyOptions
{
    public bool TrustForwardedHeaders { get; set; } = true;
    public List<string> KnownProxies { get; set; } = ["127.0.0.1", "::1"];
    public List<string> KnownNetworks { get; set; } = [];
}
