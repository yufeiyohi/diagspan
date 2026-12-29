using System.Security.Cryptography;
using System.Text;
using DiagSpan.Central.Configuration;
using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;
using DiagSpan.Central.Security;
using Microsoft.Extensions.Options;

namespace DiagSpan.Central.Mcp;

public static class McpTokenSecretHelper
{
    public const string SecretPrefix = "dsp_";
    private const int SecretEntropyBytes = 32;

    public static (string PlaintextSecret, string Sha256Hex) GenerateSecret()
    {
        Span<byte> raw = stackalloc byte[SecretEntropyBytes];
        RandomNumberGenerator.Fill(raw);
        var encoded = Convert.ToBase64String(raw)
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');
        CryptographicOperations.ZeroMemory(raw);

        var secret = $"{SecretPrefix}{encoded}";
        var digest = ComputeSha256Hex(secret);
        return (secret, digest);
    }

    public static string ComputeSha256Hex(string secret)
    {
        var bytes = Encoding.UTF8.GetBytes(secret);
        try
        {
            return Convert.ToHexStringLower(SHA256.HashData(bytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static bool FixedTimeDigestEquals(string expectedHex, string providedHex)
    {
        if (expectedHex.Length != 64 || providedHex.Length != 64)
        {
            return false;
        }

        var a = Encoding.ASCII.GetBytes(expectedHex);
        var b = Encoding.ASCII.GetBytes(providedHex);
        return CryptographicOperations.FixedTimeEquals(a, b);
    }
}

public sealed record LiveMcpIdentityResult(
    AuthenticatedUser User,
    StaffAccessScope Scope);

public interface ILiveMcpIdentityResolver
{
    Task<LiveMcpIdentityResult?> ResolveAsync(string provider, string userKey, CancellationToken ct);
}

/// <summary>
/// Re-evaluates MCP Bearer token identity live on every request (never relies on a long-lived
/// role/group snapshot inside the token): checks local enabled admin config or performs a live
/// service-bind LDAPS lookup by stable userKey checking ACCOUNTDISABLE, current role, and memberOf.
/// </summary>
public sealed class LiveMcpIdentityResolver : ILiveMcpIdentityResolver
{
    private readonly IOptionsMonitor<CentralOptions> _options;
    private readonly IDeviceGroupStore _deviceGroupStore;
    private readonly LdapAuthProvider _ldapAuthProvider;

    public LiveMcpIdentityResolver(
        IOptionsMonitor<CentralOptions> options,
        IDeviceGroupStore deviceGroupStore,
        LdapAuthProvider ldapAuthProvider)
    {
        _options = options;
        _deviceGroupStore = deviceGroupStore;
        _ldapAuthProvider = ldapAuthProvider;
    }

    public async Task<LiveMcpIdentityResult?> ResolveAsync(string provider, string userKey, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(provider) || string.IsNullOrWhiteSpace(userKey))
        {
            return null;
        }

        var normProvider = provider.Trim().ToLowerInvariant();
        var normKey = userKey.Trim().ToLowerInvariant();

        if (string.Equals(normProvider, CentralAuthProviders.Local, StringComparison.Ordinal))
        {
            var local = _options.CurrentValue.LocalAdmin;
            if (string.IsNullOrWhiteSpace(local.Username) || string.IsNullOrWhiteSpace(local.PasswordHash))
            {
                return null;
            }

            var configuredUser = local.Username.Trim();
            if (!string.Equals(configuredUser.ToLowerInvariant(), normKey, StringComparison.Ordinal))
            {
                return null;
            }

            var user = new AuthenticatedUser(CentralAuthProviders.Local, normKey, configuredUser, CentralRoles.Admin);
            return new LiveMcpIdentityResult(user, StaffAccessScope.AllDevices);
        }

        if (string.Equals(normProvider, CentralAuthProviders.Ldap, StringComparison.Ordinal))
        {
            var liveUser = await _ldapAuthProvider.LookupLiveUserByKeyAsync(normKey, ct).ConfigureAwait(false);
            if (liveUser is null || !CentralRoles.IsValid(liveUser.Role))
            {
                return null;
            }

            if (string.Equals(liveUser.Role, CentralRoles.Admin, StringComparison.Ordinal))
            {
                return new LiveMcpIdentityResult(liveUser, StaffAccessScope.AllDevices);
            }

            var allowed = liveUser.DirectoryGroupDns.Count > 0
                ? await _deviceGroupStore.GetAllowedGroupIdsForAdDnsAsync(liveUser.DirectoryGroupDns, ct).ConfigureAwait(false)
                : new HashSet<string>(StringComparer.Ordinal);
            var scope = allowed.Count == 0
                ? StaffAccessScope.Empty
                : new StaffAccessScope(HasAllDevicesScope: false, AllowedGroupIds: allowed);
            return new LiveMcpIdentityResult(liveUser, scope);
        }

        return null;
    }
}

public sealed class McpTokenRateLimiter
{
    private const int MaxTrackedTokens = 4_096;
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(1);

    private readonly object _sync = new();
    private readonly Dictionary<string, Queue<DateTimeOffset>> _timestampsByToken = new(StringComparer.Ordinal);
    private readonly TimeProvider _timeProvider;

    public McpTokenRateLimiter(TimeProvider timeProvider)
    {
        _timeProvider = timeProvider;
    }

    public bool TryConsume(string tokenId, int requestsPerMinute)
    {
        if (string.IsNullOrWhiteSpace(tokenId) || requestsPerMinute < 1)
        {
            return false;
        }

        var key = tokenId.Trim();
        var nowUtc = _timeProvider.GetUtcNow();
        var cutoff = nowUtc - Window;

        lock (_sync)
        {
            if (_timestampsByToken.TryGetValue(key, out var queue))
            {
                while (queue.Count > 0 && queue.Peek() <= cutoff)
                {
                    queue.Dequeue();
                }

                if (queue.Count >= requestsPerMinute)
                {
                    return false;
                }

                queue.Enqueue(nowUtc);
                return true;
            }

            PruneStaleLocked(cutoff);
            if (_timestampsByToken.Count >= MaxTrackedTokens)
            {
                return false;
            }

            var created = new Queue<DateTimeOffset>();
            created.Enqueue(nowUtc);
            _timestampsByToken[key] = created;
            return true;
        }
    }

    private void PruneStaleLocked(DateTimeOffset cutoff)
    {
        if (_timestampsByToken.Count < MaxTrackedTokens)
        {
            return;
        }

        var emptyKeys = new List<string>();
        foreach (var (key, queue) in _timestampsByToken)
        {
            while (queue.Count > 0 && queue.Peek() <= cutoff)
            {
                queue.Dequeue();
            }

            if (queue.Count == 0)
            {
                emptyKeys.Add(key);
            }
        }

        foreach (var k in emptyKeys)
        {
            _timestampsByToken.Remove(k);
        }
    }
}

public sealed record McpRequestContext(
    string TokenId,
    string UserId,
    AuthenticatedUser User,
    StaffAccessScope Scope,
    IReadOnlySet<string> EffectiveScopes);

public enum McpAuthStatus
{
    Succeeded = 0,
    GlobalDisabled = 1,
    Unauthorized = 2,
    Forbidden = 3,
    RateLimited = 4,
}

public sealed record McpAuthResult(
    McpAuthStatus Status,
    McpRequestContext? Context = null);

public sealed class McpBearerAuthenticator
{
    private readonly IMcpStore _mcpStore;
    private readonly IDeviceGroupStore _deviceGroupStore;
    private readonly ILiveMcpIdentityResolver _identityResolver;
    private readonly McpTokenRateLimiter _rateLimiter;
    private readonly TimeProvider _timeProvider;

    public McpBearerAuthenticator(
        IMcpStore mcpStore,
        IDeviceGroupStore deviceGroupStore,
        ILiveMcpIdentityResolver identityResolver,
        McpTokenRateLimiter rateLimiter,
        TimeProvider timeProvider)
    {
        _mcpStore = mcpStore;
        _deviceGroupStore = deviceGroupStore;
        _identityResolver = identityResolver;
        _rateLimiter = rateLimiter;
        _timeProvider = timeProvider;
    }

    public async Task<McpAuthResult> AuthenticateAsync(string? rawSecret, CancellationToken ct)
    {
        var settings = await _mcpStore.GetSettingsAsync(ct).ConfigureAwait(false);
        if (!settings.Enabled)
        {
            return new McpAuthResult(McpAuthStatus.GlobalDisabled);
        }

        if (string.IsNullOrWhiteSpace(rawSecret) || rawSecret.Length > 256)
        {
            return new McpAuthResult(McpAuthStatus.Unauthorized);
        }

        var digest = McpTokenSecretHelper.ComputeSha256Hex(rawSecret.Trim());
        var found = await _mcpStore.FindTokenBySecretSha256Async(digest, ct).ConfigureAwait(false);
        if (found is null || !McpTokenSecretHelper.FixedTimeDigestEquals(found.Token.SecretSha256Hex, digest))
        {
            return new McpAuthResult(McpAuthStatus.Unauthorized);
        }

        var nowUtc = _timeProvider.GetUtcNow();
        if (found.Token.RevokedAtUtc is not null || nowUtc >= found.Token.ExpiresAtUtc)
        {
            return new McpAuthResult(McpAuthStatus.Unauthorized);
        }

        if (!found.User.Enabled)
        {
            return new McpAuthResult(McpAuthStatus.Forbidden);
        }

        // Enforce per-token rate limit BEFORE expensive live external LDAP resolution.
        if (!_rateLimiter.TryConsume(found.Token.Id, settings.RequestsPerMinute))
        {
            return new McpAuthResult(McpAuthStatus.RateLimited);
        }

        var liveIdentity = await _identityResolver.ResolveAsync(found.User.Provider, found.User.UserKey, ct).ConfigureAwait(false);
        if (liveIdentity is null)
        {
            return new McpAuthResult(McpAuthStatus.Unauthorized);
        }

        var effectiveScopes = ComputeEffectiveScopes(found.Token.Scopes, liveIdentity.User.Role, found.User.AllowHistory);
        await _mcpStore.TouchTokenLastUsedAsync(found.Token.Id, nowUtc, CancellationToken.None).ConfigureAwait(false);

        return new McpAuthResult(
            McpAuthStatus.Succeeded,
            new McpRequestContext(
                TokenId: found.Token.Id,
                UserId: found.User.UserId,
                User: liveIdentity.User,
                Scope: liveIdentity.Scope,
                EffectiveScopes: effectiveScopes));
    }

    /// <summary>
    /// Performs live external directory/local identity resolution OUTSIDE CentralMutationGate.
    /// </summary>
    public async Task<AuthenticatedUser?> ResolveLiveIdentityOutsideGateAsync(string tokenId, CancellationToken ct)
    {
        var found = await _mcpStore.FindTokenByIdAsync(tokenId, ct).ConfigureAwait(false);
        var nowUtc = _timeProvider.GetUtcNow();
        if (found is null
            || found.Token.RevokedAtUtc is not null
            || nowUtc >= found.Token.ExpiresAtUtc
            || !found.User.Enabled)
        {
            return null;
        }

        var liveIdentity = await _identityResolver.ResolveAsync(found.User.Provider, found.User.UserKey, ct).ConfigureAwait(false);
        return liveIdentity?.User;
    }

    /// <summary>
    /// Cheaply revalidates DB MCP settings, user enablement, token revocation/expiry, and recomputes
    /// allowedGroupIds from current device-group AD DN mappings WITHOUT invoking external LDAP.
    /// Safe to execute while holding CentralMutationGate.
    /// </summary>
    public async Task<McpRequestContext?> RevalidatePolicyAndScopeUnderGateAsync(
        string tokenId,
        AuthenticatedUser liveUser,
        CancellationToken ct)
    {
        var settings = await _mcpStore.GetSettingsAsync(ct).ConfigureAwait(false);
        if (!settings.Enabled)
        {
            return null;
        }

        var found = await _mcpStore.FindTokenByIdAsync(tokenId, ct).ConfigureAwait(false);
        var nowUtc = _timeProvider.GetUtcNow();
        if (found is null
            || found.Token.RevokedAtUtc is not null
            || nowUtc >= found.Token.ExpiresAtUtc
            || !found.User.Enabled)
        {
            return null;
        }

        if (!string.Equals(found.User.Provider, liveUser.Provider, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(found.User.UserKey, liveUser.UserKey, StringComparison.OrdinalIgnoreCase)
            || !CentralRoles.IsValid(liveUser.Role))
        {
            return null;
        }

        StaffAccessScope scope;
        if (string.Equals(liveUser.Role, CentralRoles.Admin, StringComparison.Ordinal))
        {
            scope = StaffAccessScope.AllDevices;
        }
        else if (liveUser.DirectoryGroupDns.Count > 0)
        {
            var allowed = await _deviceGroupStore.GetAllowedGroupIdsForAdDnsAsync(liveUser.DirectoryGroupDns, ct)
                .ConfigureAwait(false);
            scope = allowed.Count == 0
                ? StaffAccessScope.Empty
                : new StaffAccessScope(HasAllDevicesScope: false, AllowedGroupIds: allowed);
        }
        else
        {
            scope = StaffAccessScope.Empty;
        }

        var effectiveScopes = ComputeEffectiveScopes(found.Token.Scopes, liveUser.Role, found.User.AllowHistory);
        return new McpRequestContext(
            TokenId: found.Token.Id,
            UserId: found.User.UserId,
            User: liveUser,
            Scope: scope,
            EffectiveScopes: effectiveScopes);
    }

    /// <summary>
    /// Convenience full revalidation (live identity + DB policy/scope); callers holding CentralMutationGate
    /// must instead call ResolveLiveIdentityOutsideGateAsync before the gate and RevalidatePolicyAndScopeUnderGateAsync inside it.
    /// </summary>
    public async Task<McpRequestContext?> RevalidateActiveTokenAsync(string tokenId, CancellationToken ct)
    {
        var liveUser = await ResolveLiveIdentityOutsideGateAsync(tokenId, ct).ConfigureAwait(false);
        if (liveUser is null)
        {
            return null;
        }

        return await RevalidatePolicyAndScopeUnderGateAsync(tokenId, liveUser, ct).ConfigureAwait(false);
    }

    private static HashSet<string> ComputeEffectiveScopes(
        IReadOnlyList<string> tokenScopes,
        string liveRole,
        bool userAllowHistory)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var s in tokenScopes)
        {
            if (string.Equals(s, McpTokenScopes.Read, StringComparison.Ordinal))
            {
                set.Add(McpTokenScopes.Read);
            }
            else if ((string.Equals(s, McpTokenScopes.Refresh, StringComparison.Ordinal)
                    || string.Equals(s, McpTokenScopes.Connectivity, StringComparison.Ordinal))
                && !string.Equals(liveRole, CentralRoles.Viewer, StringComparison.Ordinal))
            {
                set.Add(s);
            }
            else if (string.Equals(s, McpTokenScopes.History, StringComparison.Ordinal) && userAllowHistory)
            {
                set.Add(McpTokenScopes.History);
            }
        }

        return set;
    }
}
