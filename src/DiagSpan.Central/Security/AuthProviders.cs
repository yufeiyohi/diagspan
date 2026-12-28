using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using DiagSpan.Central.Configuration;
using DiagSpan.Central.Models;
using Microsoft.Extensions.Options;

namespace DiagSpan.Central.Security;

public interface IAuthProvider
{
    string ProviderName { get; }
    Task<AuthenticatedUser?> AuthenticateAsync(string username, string password, CancellationToken ct);
}

public interface ICentralAuthenticator
{
    Task<AuthenticatedUser?> AuthenticateAsync(string? provider, string? username, string? password, CancellationToken ct);
}

public sealed class CentralAuthenticator : ICentralAuthenticator
{
    private readonly Dictionary<string, IAuthProvider> _providers;
    private readonly ILogger<CentralAuthenticator> _logger;

    public CentralAuthenticator(
        IEnumerable<IAuthProvider> providers,
        ILogger<CentralAuthenticator> logger)
    {
        _providers = providers.ToDictionary(p => p.ProviderName, StringComparer.Ordinal);
        _logger = logger;
    }

    public async Task<AuthenticatedUser?> AuthenticateAsync(
        string? provider,
        string? username,
        string? password,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(provider)
            || string.IsNullOrWhiteSpace(username)
            || string.IsNullOrEmpty(password))
        {
            _logger.LogInformation("Authentication rejected: missing required credentials.");
            return null;
        }

        var normalizedProvider = provider.Trim().ToLowerInvariant();
        if (!CentralAuthProviders.IsValid(normalizedProvider)
            || !_providers.TryGetValue(normalizedProvider, out var authProvider))
        {
            _logger.LogInformation("Authentication rejected: unsupported provider.");
            return null;
        }

        var trimmedUser = username.Trim();
        if (trimmedUser.Length > 256 || password.Length > 1024)
        {
            _logger.LogInformation("Authentication rejected: credential length out of bounds.");
            return null;
        }

        var user = await authProvider.AuthenticateAsync(trimmedUser, password, ct).ConfigureAwait(false);
        if (user is null)
        {
            _logger.LogInformation("Authentication failed for provider {Provider}.", normalizedProvider);
            return null;
        }

        if (!CentralRoles.IsValid(user.Role) || string.IsNullOrWhiteSpace(user.UserKey))
        {
            _logger.LogWarning("Authentication rejected: invalid resolved identity for provider {Provider}.", normalizedProvider);
            return null;
        }

        _logger.LogInformation("Authentication succeeded for provider {Provider} with role {Role}.", normalizedProvider, user.Role);
        return user;
    }
}

public sealed class LocalAdminAuthProvider : IAuthProvider
{
    private readonly IOptionsMonitor<CentralOptions> _options;

    public LocalAdminAuthProvider(IOptionsMonitor<CentralOptions> options)
    {
        _options = options;
    }

    public string ProviderName => CentralAuthProviders.Local;

    public Task<AuthenticatedUser?> AuthenticateAsync(string username, string password, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var local = _options.CurrentValue.LocalAdmin;
        if (string.IsNullOrWhiteSpace(local.Username) || string.IsNullOrWhiteSpace(local.PasswordHash))
        {
            return Task.FromResult<AuthenticatedUser?>(null);
        }

        var configuredUser = local.Username.Trim();
        var userMatches = string.Equals(configuredUser, username, StringComparison.OrdinalIgnoreCase);
        var passwordMatches = LocalAdminPasswordHasher.VerifyPassword(local.PasswordHash, password);

        if (!userMatches || !passwordMatches)
        {
            return Task.FromResult<AuthenticatedUser?>(null);
        }

        var userKey = configuredUser.ToLowerInvariant();
        return Task.FromResult<AuthenticatedUser?>(new AuthenticatedUser(
            Provider: CentralAuthProviders.Local,
            UserKey: userKey,
            Username: configuredUser,
            Role: CentralRoles.Admin));
    }
}

public sealed record ValidatedLdapConfig(
    string Host,
    int Port,
    string SearchBaseDn,
    string UserFilterAttribute,
    string? BindDn,
    string? BindPassword,
    string? UserPrincipalDomain,
    string? TrustedCaCertificatePath,
    X509Certificate2Collection? TrustedCaCertificates,
    TimeSpan Timeout,
    LdapGroupRoleMap GroupRoles);

public static partial class LdapConfigValidator
{
    [GeneratedRegex("^[A-Za-z][A-Za-z0-9-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex AttributeNameRegex();

    public static bool TryValidate(
        LdapOptions? options,
        out ValidatedLdapConfig? validated,
        out string safeReason)
    {
        validated = null;
        if (options is null || !options.Enabled)
        {
            safeReason = "LDAP is disabled.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(options.ServerUrl)
            || !Uri.TryCreate(options.ServerUrl.Trim(), UriKind.Absolute, out var uri))
        {
            safeReason = "LDAP server URL is missing or invalid.";
            return false;
        }

        if (!string.Equals(uri.Scheme, "ldaps", StringComparison.OrdinalIgnoreCase))
        {
            safeReason = "Only LDAPS (ldaps://) is permitted.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(uri.Host))
        {
            safeReason = "LDAP host is required.";
            return false;
        }

        var port = uri.IsDefaultPort ? 636 : uri.Port;
        if (port <= 0 || port > 65535)
        {
            safeReason = "LDAP port is out of range.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(options.SearchBaseDn))
        {
            safeReason = "LDAP SearchBaseDn is required.";
            return false;
        }

        var attr = string.IsNullOrWhiteSpace(options.UserFilterAttribute)
            ? "sAMAccountName"
            : options.UserFilterAttribute.Trim();
        if (!AttributeNameRegex().IsMatch(attr))
        {
            safeReason = "LDAP UserFilterAttribute is invalid.";
            return false;
        }

        var hasServiceBind = !string.IsNullOrWhiteSpace(options.BindDn) && !string.IsNullOrEmpty(options.BindPassword);
        var hasUpnBind = !string.IsNullOrWhiteSpace(options.UserPrincipalDomain);
        if (!hasServiceBind && !hasUpnBind)
        {
            safeReason = "LDAP requires either BindDn/BindPassword or UserPrincipalDomain.";
            return false;
        }

        if (!LdapGroupRoleMapper.HasAnyAllowlistedGroup(options.GroupRoles))
        {
            safeReason = "LDAP requires at least one configured AD group role allowlist entry.";
            return false;
        }

        string? normalizedCaPath = null;
        X509Certificate2Collection? caCerts = null;
        if (!string.IsNullOrWhiteSpace(options.TrustedCaCertificatePath))
        {
            var caPath = Path.GetFullPath(options.TrustedCaCertificatePath.Trim());
            if (!File.Exists(caPath))
            {
                safeReason = "Configured LDAP trusted CA certificate path does not exist.";
                return false;
            }

            try
            {
                var loaded = new X509Certificate2Collection();
                loaded.ImportFromPemFile(caPath);
                if (loaded.Count == 0)
                {
                    safeReason = "Configured LDAP trusted CA file contains no certificates.";
                    return false;
                }

                normalizedCaPath = caPath;
                caCerts = loaded;
            }
            catch
            {
                safeReason = "Failed to load configured LDAP trusted CA certificates.";
                return false;
            }
        }

        var timeoutSeconds = Math.Clamp(options.TimeoutSeconds, 1, 60);
        validated = new ValidatedLdapConfig(
            Host: uri.Host,
            Port: port,
            SearchBaseDn: options.SearchBaseDn.Trim(),
            UserFilterAttribute: attr,
            BindDn: hasServiceBind ? options.BindDn!.Trim() : null,
            BindPassword: hasServiceBind ? options.BindPassword : null,
            UserPrincipalDomain: hasUpnBind ? options.UserPrincipalDomain!.Trim() : null,
            TrustedCaCertificatePath: normalizedCaPath,
            TrustedCaCertificates: caCerts,
            Timeout: TimeSpan.FromSeconds(timeoutSeconds),
            GroupRoles: options.GroupRoles);
        safeReason = string.Empty;
        return true;
    }
}

public static class LdapFilterEncoder
{
    public static string Escape(string input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var sb = new StringBuilder(input.Length + 8);
        foreach (var ch in input)
        {
            switch (ch)
            {
                case '\\':
                    sb.Append("\\5c");
                    break;
                case '*':
                    sb.Append("\\2a");
                    break;
                case '(':
                    sb.Append("\\28");
                    break;
                case ')':
                    sb.Append("\\29");
                    break;
                case '\0':
                    sb.Append("\\00");
                    break;
                default:
                    sb.Append(ch);
                    break;
            }
        }

        return sb.ToString();
    }
}

public static class LdapGroupRoleMapper
{
    public static bool HasAnyAllowlistedGroup(LdapGroupRoleMap? map)
    {
        if (map is null)
        {
            return false;
        }

        return HasEntries(map.AdminGroups)
            || HasEntries(map.LeadGroups)
            || HasEntries(map.EngineerGroups)
            || HasEntries(map.ViewerGroups);
    }

    public static string? ResolveRole(IEnumerable<string> memberOfDns, LdapGroupRoleMap? map)
    {
        if (map is null)
        {
            return null;
        }

        var normalizedMemberOf = new HashSet<string>(
            memberOfDns.Where(static g => !string.IsNullOrWhiteSpace(g)).Select(NormalizeDn),
            StringComparer.OrdinalIgnoreCase);

        if (normalizedMemberOf.Count == 0)
        {
            return null;
        }

        if (MatchesAny(normalizedMemberOf, map.AdminGroups))
        {
            return CentralRoles.Admin;
        }

        if (MatchesAny(normalizedMemberOf, map.LeadGroups))
        {
            return CentralRoles.Lead;
        }

        if (MatchesAny(normalizedMemberOf, map.EngineerGroups))
        {
            return CentralRoles.Engineer;
        }

        if (MatchesAny(normalizedMemberOf, map.ViewerGroups))
        {
            return CentralRoles.Viewer;
        }

        return null;
    }

    private static bool HasEntries(List<string>? list) =>
        list is not null && list.Any(static item => !string.IsNullOrWhiteSpace(item));

    private static bool MatchesAny(HashSet<string> memberOf, List<string>? allowlist) =>
        allowlist is not null
        && allowlist.Any(g => !string.IsNullOrWhiteSpace(g) && memberOf.Contains(NormalizeDn(g)));

    private static string NormalizeDn(string dn) => dn.Trim();
}

/// <summary>
/// Enforces OpenLDAP native TLS verification policy on Linux using the process-start environment.
/// On Linux, .NET Environment.SetEnvironmentVariable does not reliably configure native libldap,
/// and System.DirectoryServices.Protocols throws LdapException (ServerUnavailable) if
/// SessionOptions.VerifyServerCertificate is set. Therefore, when LDAP is enabled on Linux,
/// LDAPTLS_REQCERT=demand (and matching LDAPTLS_CACERT when TrustedCaCertificatePath is configured)
/// MUST be present in the host/container process environment before process launch; otherwise
/// authentication and startup fail closed without mutating process environment variables.
/// </summary>
public static class LinuxLdapTlsPolicy
{
    public const string ReqCertEnvVar = "LDAPTLS_REQCERT";
    public const string CaCertEnvVar = "LDAPTLS_CACERT";
    private const string DemandValue = "demand";

    // Captured once from the genuine process-start environment that native libldap inherits.
    private static readonly string? ProcessStartReqCert = Environment.GetEnvironmentVariable(ReqCertEnvVar);
    private static readonly string? ProcessStartCaCert = Environment.GetEnvironmentVariable(CaCertEnvVar);

    public static void ValidateForStartup(LdapOptions? options, Func<string, string?>? getEnvVar = null)
    {
        if (!OperatingSystem.IsLinux() || options is not { Enabled: true })
        {
            return;
        }

        ValidateLinuxTlsEnvOrThrow(options.TrustedCaCertificatePath, getEnvVar);
    }

    public static void EnsureLinuxTlsPolicyOrThrow(ValidatedLdapConfig config, Func<string, string?>? getEnvVar = null)
    {
        ArgumentNullException.ThrowIfNull(config);

        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        ValidateLinuxTlsEnvOrThrow(config.TrustedCaCertificatePath, getEnvVar);
    }

    private static void ValidateLinuxTlsEnvOrThrow(string? trustedCaCertificatePath, Func<string, string?>? getEnvVar)
    {
        var reqCert = getEnvVar is not null ? getEnvVar(ReqCertEnvVar) : ProcessStartReqCert;
        if (!string.Equals(reqCert, DemandValue, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                "Linux LDAPS requires LDAPTLS_REQCERT=demand in the process-start environment before launch (native OpenLDAP certificate and hostname verification).");
        }

        if (string.IsNullOrWhiteSpace(trustedCaCertificatePath))
        {
            return;
        }

        var expectedPath = Path.GetFullPath(trustedCaCertificatePath.Trim());
        if (!File.Exists(expectedPath))
        {
            throw new FileNotFoundException(
                "Configured Central:Ldap:TrustedCaCertificatePath does not exist.",
                expectedPath);
        }

        var loaded = new X509Certificate2Collection();
        loaded.ImportFromPemFile(expectedPath);
        if (loaded.Count == 0)
        {
            throw new InvalidOperationException(
                "Configured Central:Ldap:TrustedCaCertificatePath contains no valid PEM certificates.");
        }

        var envCaRaw = getEnvVar is not null ? getEnvVar(CaCertEnvVar) : ProcessStartCaCert;
        if (string.IsNullOrWhiteSpace(envCaRaw))
        {
            throw new InvalidOperationException(
                "Linux LDAPS with Central:Ldap:TrustedCaCertificatePath requires matching LDAPTLS_CACERT in the process-start environment before launch.");
        }

        var actualCaPath = Path.GetFullPath(envCaRaw.Trim());
        if (!string.Equals(actualCaPath, expectedPath, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                "Linux LDAPS process-start LDAPTLS_CACERT does not match Central:Ldap:TrustedCaCertificatePath; refusing to connect.");
        }
    }
}

public sealed class LdapAuthProvider : IAuthProvider
{
    private readonly IOptionsMonitor<CentralOptions> _options;
    private readonly ILogger<LdapAuthProvider> _logger;

    public LdapAuthProvider(
        IOptionsMonitor<CentralOptions> options,
        ILogger<LdapAuthProvider> logger)
    {
        _options = options;
        _logger = logger;
    }

    public string ProviderName => CentralAuthProviders.Ldap;

    public Task<AuthenticatedUser?> AuthenticateAsync(string username, string password, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        if (!LdapConfigValidator.TryValidate(_options.CurrentValue.Ldap, out var config, out _))
        {
            _logger.LogInformation("LDAP authentication unavailable or not configured.");
            return Task.FromResult<AuthenticatedUser?>(null);
        }

        // Reject control chars in username before touching directory.
        if (username.Any(char.IsControl))
        {
            return Task.FromResult<AuthenticatedUser?>(null);
        }

        return Task.Run(() => AuthenticateSync(config!, username, password), ct);
    }

    /// <summary>
    /// Live service-bind LDAPS re-evaluation by stable userKey (guid:... or dn:...) for MCP Bearer tokens.
    /// Fails closed when LDAP is disabled, lacks a service BindDn/BindPassword, account is disabled
    /// (userAccountControl bit 0x0002), or role mapping no longer matches. Never persists user passwords.
    /// </summary>
    public Task<AuthenticatedUser?> LookupLiveUserByKeyAsync(string normalizedUserKey, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(normalizedUserKey))
        {
            return Task.FromResult<AuthenticatedUser?>(null);
        }

        if (!LdapConfigValidator.TryValidate(_options.CurrentValue.Ldap, out var config, out _)
            || string.IsNullOrWhiteSpace(config!.BindDn)
            || string.IsNullOrEmpty(config.BindPassword))
        {
            _logger.LogInformation("Live LDAP re-evaluation unavailable (requires enabled LDAPS with service bind).");
            return Task.FromResult<AuthenticatedUser?>(null);
        }

        return Task.Run(() => LookupLiveUserByKeySync(config, normalizedUserKey.Trim().ToLowerInvariant()), ct);
    }

    private AuthenticatedUser? LookupLiveUserByKeySync(ValidatedLdapConfig config, string normalizedUserKey)
    {
        try
        {
            string[] attributes = ["distinguishedName", "objectGUID", "sAMAccountName", "memberOf", "userAccountControl"];
            using var conn = CreateLdapsConnection(config);
            conn.Bind(new NetworkCredential(config.BindDn!, config.BindPassword));

            var isGuidIdentity = normalizedUserKey.StartsWith("guid:", StringComparison.Ordinal);
            SearchResultEntry? entry;
            if (isGuidIdentity)
            {
                if (!TryBuildObjectGuidFilter(normalizedUserKey, out var guidFilter))
                {
                    return null;
                }

                entry = SearchSingleUser(conn, config.SearchBaseDn, $"(&(objectClass=user){guidFilter})", attributes);
            }
            else if (normalizedUserKey.StartsWith("dn:", StringComparison.Ordinal))
            {
                var dn = normalizedUserKey["dn:".Length..].Trim();
                if (string.IsNullOrWhiteSpace(dn)
                    || dn.Any(char.IsControl)
                    || !IsDnWithinSearchBase(dn, config.SearchBaseDn))
                {
                    return null;
                }

                var req = new SearchRequest(dn, "(objectClass=user)", SearchScope.Base, attributes) { SizeLimit = 2 };
                entry = conn.SendRequest(req) is SearchResponse resp && resp.Entries.Count == 1
                    ? resp.Entries[0]
                    : null;
            }
            else
            {
                return null;
            }

            if (entry is null
                || string.IsNullOrWhiteSpace(entry.DistinguishedName)
                || !IsDnWithinSearchBase(entry.DistinguishedName, config.SearchBaseDn)
                || !IsAccountEnabledForLiveCheck(entry, isGuidIdentity))
            {
                return null;
            }

            var resolved = BuildAuthenticatedUser(entry, fallbackUsername: string.Empty, config.GroupRoles);
            if (resolved is null
                || string.IsNullOrWhiteSpace(resolved.Username)
                || !string.Equals(resolved.UserKey, normalizedUserKey, StringComparison.Ordinal))
            {
                return null;
            }

            return resolved;
        }
        catch (Exception)
        {
            _logger.LogInformation("Live LDAP re-evaluation failed.");
            return null;
        }
    }

    public static bool TryBuildObjectGuidFilter(string normalizedUserKey, out string filter)
    {
        filter = string.Empty;
        if (!normalizedUserKey.StartsWith("guid:", StringComparison.Ordinal))
        {
            return false;
        }

        var hex = normalizedUserKey["guid:".Length..];
        if (hex.Length != 32)
        {
            return false;
        }

        var sb = new StringBuilder("(objectGUID=", 64);
        for (var i = 0; i < hex.Length; i += 2)
        {
            var hi = hex[i];
            var lo = hex[i + 1];
            if (!Uri.IsHexDigit(hi) || !Uri.IsHexDigit(lo))
            {
                return false;
            }

            sb.Append('\\');
            sb.Append(char.ToLowerInvariant(hi));
            sb.Append(char.ToLowerInvariant(lo));
        }

        sb.Append(')');
        filter = sb.ToString();
        return true;
    }

    /// <summary>
    /// Validates RFC 4514 RDN suffix containment so DN-based lookups stay strictly within SearchBaseDn.
    /// </summary>
    public static bool IsDnWithinSearchBase(string? candidateDn, string? searchBaseDn)
    {
        if (!TrySplitRdns(candidateDn, out var candidateRdns)
            || !TrySplitRdns(searchBaseDn, out var baseRdns)
            || candidateRdns.Count < baseRdns.Count)
        {
            return false;
        }

        var offset = candidateRdns.Count - baseRdns.Count;
        for (var i = 0; i < baseRdns.Count; i++)
        {
            if (!string.Equals(candidateRdns[offset + i], baseRdns[i], StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    private static bool TrySplitRdns(string? dn, out List<string> rdns)
    {
        rdns = [];
        if (string.IsNullOrWhiteSpace(dn) || dn.Any(char.IsControl))
        {
            return false;
        }

        var current = new StringBuilder(dn.Length);
        var inQuotes = false;
        var escaped = false;

        foreach (var ch in dn)
        {
            if (escaped)
            {
                current.Append(ch);
                escaped = false;
                continue;
            }

            if (ch == '\\')
            {
                current.Append(ch);
                escaped = true;
                continue;
            }

            if (ch == '"')
            {
                inQuotes = !inQuotes;
                current.Append(ch);
                continue;
            }

            if (ch == ',' && !inQuotes)
            {
                var segment = NormalizeRdnSegment(current.ToString());
                if (segment is null)
                {
                    return false;
                }

                rdns.Add(segment);
                current.Clear();
                continue;
            }

            current.Append(ch);
        }

        if (escaped || inQuotes)
        {
            return false;
        }

        var last = NormalizeRdnSegment(current.ToString());
        if (last is null)
        {
            return false;
        }

        rdns.Add(last);
        return rdns.Count > 0;
    }

    private static string? NormalizeRdnSegment(string raw)
    {
        var trimmed = raw.Trim();
        var eqIdx = trimmed.IndexOf('=');
        if (eqIdx <= 0 || eqIdx == trimmed.Length - 1)
        {
            return null;
        }

        var attr = trimmed[..eqIdx].Trim();
        var val = trimmed[(eqIdx + 1)..].Trim();
        if (attr.Length == 0 || val.Length == 0)
        {
            return null;
        }

        return $"{attr}={val}";
    }

    /// <summary>
    /// Evaluates userAccountControl fail-closed:
    /// - Malformed/non-integer/negative values always fail closed (disabled).
    /// - ACCOUNTDISABLE bit (0x0002) fails closed (disabled).
    /// - Missing UAC fails closed for AD GUID identities (requirePresent=true), while non-AD DN-based
    ///   service-bind directories without userAccountControl are permitted when requirePresent=false.
    /// </summary>
    public static bool IsAccountEnabledForLiveCheck(string? userAccountControlRaw, bool isGuidIdentity)
    {
        if (userAccountControlRaw is null)
        {
            return !isGuidIdentity;
        }

        var trimmed = userAccountControlRaw.Trim();
        if (trimmed.Length == 0
            || !int.TryParse(trimmed, NumberStyles.None, CultureInfo.InvariantCulture, out var uac))
        {
            return false;
        }

        return (uac & 0x0002) == 0;
    }

    public static bool IsAccountDisabled(string? userAccountControlRaw)
    {
        if (userAccountControlRaw is null)
        {
            return false;
        }

        return !IsAccountEnabledForLiveCheck(userAccountControlRaw, isGuidIdentity: false);
    }

    private static bool IsAccountEnabledForLiveCheck(SearchResultEntry entry, bool isGuidIdentity)
    {
        if (!entry.Attributes.Contains("userAccountControl")
            || entry.Attributes["userAccountControl"].Count == 0)
        {
            return IsAccountEnabledForLiveCheck((string?)null, isGuidIdentity);
        }

        var raw = entry.Attributes["userAccountControl"][0] switch
        {
            string s => s,
            byte[] bytes => Encoding.UTF8.GetString(bytes),
            _ => string.Empty,
        };
        return IsAccountEnabledForLiveCheck(raw, isGuidIdentity);
    }

    private AuthenticatedUser? AuthenticateSync(ValidatedLdapConfig config, string username, string password)
    {
        try
        {
            var escapedUser = LdapFilterEncoder.Escape(username);
            var filter = $"(&(objectClass=user)({config.UserFilterAttribute}={escapedUser}))";
            string[] attributes = ["distinguishedName", "objectGUID", "sAMAccountName", "memberOf"];

            if (!string.IsNullOrWhiteSpace(config.BindDn))
            {
                using var searchConn = CreateLdapsConnection(config);
                searchConn.Bind(new NetworkCredential(config.BindDn, config.BindPassword));

                var entry = SearchSingleUser(searchConn, config.SearchBaseDn, filter, attributes);
                if (entry is null || string.IsNullOrWhiteSpace(entry.DistinguishedName))
                {
                    return null;
                }

                // Verify user's password via a dedicated LDAPS bind.
                using var userConn = CreateLdapsConnection(config);
                userConn.Bind(new NetworkCredential(entry.DistinguishedName, password));

                return BuildAuthenticatedUser(entry, username, config.GroupRoles);
            }
            else
            {
                if (username.Contains('@') || username.Contains('\\'))
                {
                    return null;
                }

                var upn = $"{username}@{config.UserPrincipalDomain}";
                using var userConn = CreateLdapsConnection(config);
                userConn.Bind(new NetworkCredential(upn, password));

                var entry = SearchSingleUser(userConn, config.SearchBaseDn, filter, attributes);
                if (entry is null || string.IsNullOrWhiteSpace(entry.DistinguishedName))
                {
                    return null;
                }

                return BuildAuthenticatedUser(entry, username, config.GroupRoles);
            }
        }
        catch (Exception)
        {
            // Never log raw LDAP exceptions, credentials, or directory internals.
            _logger.LogInformation("LDAP authentication failed.");
            return null;
        }
    }

    public static LdapConnection CreateLdapsConnection(
        ValidatedLdapConfig config,
        Func<string, string?>? getEnvVar = null)
    {
        ArgumentNullException.ThrowIfNull(config);

        if (OperatingSystem.IsLinux())
        {
            LinuxLdapTlsPolicy.EnsureLinuxTlsPolicyOrThrow(config, getEnvVar);
        }

        var identifier = new LdapDirectoryIdentifier(
            config.Host,
            config.Port,
            fullyQualifiedDnsHostName: true,
            connectionless: false);

        var connection = new LdapConnection(identifier)
        {
            AuthType = AuthType.Basic,
            Timeout = config.Timeout,
        };

        connection.SessionOptions.ProtocolVersion = 3;
        connection.SessionOptions.SecureSocketLayer = true;
        connection.SessionOptions.ReferralChasing = ReferralChasingOptions.None;

        if (OperatingSystem.IsWindows())
        {
            connection.SessionOptions.VerifyServerCertificate = (_, cert) =>
                ValidateServerCertificate(cert, config.Host, config.TrustedCaCertificates);
        }

        return connection;
    }

    public static bool ValidateServerCertificate(
        X509Certificate? certificate,
        string expectedHost,
        X509Certificate2Collection? customTrustRoots)
    {
        if (certificate is null)
        {
            return false;
        }

        using var cert2 = X509CertificateLoader.LoadCertificate(certificate.Export(X509ContentType.Cert));
        var now = DateTimeOffset.UtcNow;
        if (now < cert2.NotBefore.ToUniversalTime() || now > cert2.NotAfter.ToUniversalTime())
        {
            return false;
        }

        if (!cert2.MatchesHostname(expectedHost, allowWildcards: true, allowCommonName: true))
        {
            return false;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        if (customTrustRoots is not null && customTrustRoots.Count > 0)
        {
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.AddRange(customTrustRoots);
        }
        else
        {
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.System;
        }

        return chain.Build(cert2);
    }

    private static SearchResultEntry? SearchSingleUser(
        LdapConnection connection,
        string searchBaseDn,
        string filter,
        string[] attributes)
    {
        var request = new SearchRequest(searchBaseDn, filter, SearchScope.Subtree, attributes)
        {
            SizeLimit = 2,
        };

        if (connection.SendRequest(request) is not SearchResponse response
            || response.Entries.Count != 1)
        {
            return null;
        }

        return response.Entries[0];
    }

    private static AuthenticatedUser? BuildAuthenticatedUser(
        SearchResultEntry entry,
        string fallbackUsername,
        LdapGroupRoleMap groupRoles)
    {
        var memberOfValues = new List<string>();
        if (entry.Attributes.Contains("memberOf"))
        {
            var attr = entry.Attributes["memberOf"];
            for (var i = 0; i < attr.Count; i++)
            {
                if (attr[i] is string dn)
                {
                    memberOfValues.Add(dn);
                }
                else if (attr[i] is byte[] bytes)
                {
                    memberOfValues.Add(Encoding.UTF8.GetString(bytes));
                }
            }
        }

        var role = LdapGroupRoleMapper.ResolveRole(memberOfValues, groupRoles);
        if (role is null)
        {
            return null;
        }

        string userKey;
        if (entry.Attributes.Contains("objectGUID")
            && entry.Attributes["objectGUID"].Count > 0
            && entry.Attributes["objectGUID"][0] is byte[] guidBytes
            && guidBytes.Length > 0)
        {
            userKey = $"guid:{Convert.ToHexStringLower(guidBytes)}";
        }
        else
        {
            userKey = $"dn:{entry.DistinguishedName.Trim().ToLowerInvariant()}";
        }

        var resolvedUsername = fallbackUsername;
        if (entry.Attributes.Contains("sAMAccountName")
            && entry.Attributes["sAMAccountName"].Count > 0
            && entry.Attributes["sAMAccountName"][0] is string sam
            && !string.IsNullOrWhiteSpace(sam))
        {
            resolvedUsername = sam.Trim();
        }

        var normalizedMemberOf = memberOfValues
            .Where(static d => !string.IsNullOrWhiteSpace(d))
            .Select(static d => d.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new AuthenticatedUser(
            Provider: CentralAuthProviders.Ldap,
            UserKey: userKey,
            Username: resolvedUsername,
            Role: role)
        {
            DirectoryGroupDns = normalizedMemberOf,
        };
    }
}
