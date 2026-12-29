using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using DiagSpan.Central.Configuration;
using DiagSpan.Central.Mcp;
using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;
using DiagSpan.Central.Security;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace DiagSpan.Central.Tests;

public sealed class McpManagementApiTests
{
    private const string AdminUser = "m4-admin";
    private const string AdminPass = "M4-Admin-Pass-2026!";

    private static string CreateHash(string username, string password)
        => new PasswordHasher<string>().HashPassword(username, password);

    private static HttpRequestMessage CreateRawJsonRequest(
        HttpMethod method,
        string path,
        string rawJson,
        string? diagSpanHeader = "1",
        string? csrfToken = null)
    {
        var req = new HttpRequestMessage(method, path);
        if (diagSpanHeader is not null)
        {
            req.Headers.Add("X-DiagSpan", diagSpanHeader);
        }

        if (csrfToken is not null)
        {
            req.Headers.Add("X-CSRF-Token", csrfToken);
        }

        req.Content = new StringContent(rawJson, Encoding.UTF8, "application/json");
        return req;
    }

    private static HttpRequestMessage CreateJsonRequest(
        HttpMethod method,
        string path,
        object body,
        string? csrfToken = null)
        => CreateRawJsonRequest(method, path, JsonSerializer.Serialize(body), csrfToken: csrfToken);

    private static HttpClient CreateHttpsClient(WebApplicationFactory<Program> factory, bool handleCookies = true) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false,
            HandleCookies = handleCookies,
        });

    private static async Task<string> LoginAsync(HttpClient client, string username, string password, string provider)
    {
        using var req = CreateJsonRequest(HttpMethod.Post, "/api/login", new { username, password, provider });
        var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return (await resp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("csrfToken").GetString()!;
    }

    private static WebApplicationFactory<Program> CreateFactory(
        IReadOnlyDictionary<string, AuthenticatedUser>? stubLdapUsers = null,
        TimeProvider? timeProvider = null,
        LogCaptureProvider? logCapture = null)
    {
        var config = new Dictionary<string, string?>
        {
            ["Central:Storage:UseInMemoryForTesting"] = "true",
            ["Central:LocalAdmin:Username"] = AdminUser,
            ["Central:LocalAdmin:PasswordHash"] = CreateHash(AdminUser, AdminPass),
            ["Central:RateLimit:LoginPermitLimit"] = "100",
            ["Central:RateLimit:LoginWindowSeconds"] = "60",
            ["Central:DeviceServer:Enabled"] = "false",
        };

        return new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseEnvironment("Testing");
                builder.ConfigureAppConfiguration((_, cfg) => cfg.AddInMemoryCollection(config));
                builder.ConfigureServices(services =>
                {
                    if (stubLdapUsers is not null)
                    {
                        var existing = services.FirstOrDefault(d => d.ImplementationType == typeof(LdapAuthProvider));
                        if (existing is not null)
                        {
                            services.Remove(existing);
                        }

                        services.AddSingleton<IAuthProvider>(new StubLdapProvider(stubLdapUsers));
                    }

                    if (timeProvider is not null)
                    {
                        var existingTime = services.FirstOrDefault(d => d.ServiceType == typeof(TimeProvider));
                        if (existingTime is not null)
                        {
                            services.Remove(existingTime);
                        }

                        services.AddSingleton(timeProvider);
                    }
                });

                if (logCapture is not null)
                {
                    builder.ConfigureLogging(logging =>
                    {
                        logging.ClearProviders();
                        logging.AddProvider(logCapture);
                        logging.SetMinimumLevel(LogLevel.Trace);
                    });
                }
            });
    }

    [Fact]
    public async Task McpManagementApi_DefaultsPoliciesTokenLifecycleIsolationAndValidation()
    {
        var clock = new TestClock(DateTimeOffset.Parse("2026-12-27T22:00:00Z"));
        var logs = new LogCaptureProvider();
        const string secretDn = "CN=Hidden-Ldap-Group,OU=Groups,DC=example,DC=com";
        const string rawGuidKey = "guid:0123456789abcdef0123456789abcdef";

        var staffUsers = new Dictionary<string, AuthenticatedUser>(StringComparer.OrdinalIgnoreCase)
        {
            ["eng.alice"] = new AuthenticatedUser(CentralAuthProviders.Ldap, rawGuidKey, "eng.alice", CentralRoles.Engineer)
            {
                DirectoryGroupDns = [secretDn],
            },
            ["viewer.bob"] = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:fedcba9876543210fedcba9876543210", "viewer.bob", CentralRoles.Viewer)
            {
                DirectoryGroupDns = [secretDn],
            },
        };

        await using var factory = CreateFactory(stubLdapUsers: staffUsers, timeProvider: clock, logCapture: logs);
        using var unauth = CreateHttpsClient(factory, handleCookies: false);
        using var admin = CreateHttpsClient(factory);
        using var engAlice = CreateHttpsClient(factory);
        using var viewerBob = CreateHttpsClient(factory);

        var adminCsrf = await LoginAsync(admin, AdminUser, AdminPass, "local");
        var aliceCsrf = await LoginAsync(engAlice, "eng.alice", "pass", "ldap");
        var bobCsrf = await LoginAsync(viewerBob, "viewer.bob", "pass", "ldap");

        // Unauthenticated -> 401
        Assert.Equal(HttpStatusCode.Unauthorized, (await unauth.GetAsync("/api/mcp/tokens")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await unauth.GetAsync("/api/admin/mcp")).StatusCode);

        // Non-admin denied on all /api/admin/mcp* endpoints
        Assert.Equal(HttpStatusCode.Forbidden, (await engAlice.GetAsync("/api/admin/mcp")).StatusCode);
        using (var staffSettings = CreateJsonRequest(HttpMethod.Put, "/api/admin/mcp/settings", new { enabled = true, requestsPerMinute = 60 }, aliceCsrf))
            Assert.Equal(HttpStatusCode.Forbidden, (await engAlice.SendAsync(staffSettings)).StatusCode);

        // Global disabled by default, individual enabled by default, allowHistory false by default
        var aliceInit = await (await engAlice.GetAsync("/api/mcp/tokens")).Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(aliceInit.GetProperty("enabled").GetBoolean());
        Assert.True(aliceInit.GetProperty("userEnabled").GetBoolean());
        Assert.False(aliceInit.GetProperty("allowHistory").GetBoolean());
        Assert.Empty(aliceInit.GetProperty("tokens").EnumerateArray());

        // Disabled global MCP prevents issuing tokens -> 403
        using (var disabledIssue = CreateJsonRequest(HttpMethod.Post, "/api/mcp/tokens", new { name = "Blocked", expiresInDays = 30, scopes = new[] { "read" } }, aliceCsrf))
            Assert.Equal(HttpStatusCode.Forbidden, (await engAlice.SendAsync(disabledIssue)).StatusCode);

        // Admin inspects /api/admin/mcp -> opaque userId, NO LDAP DNs or raw keys leaked!
        var adminView0 = await (await admin.GetAsync("/api/admin/mcp")).Content.ReadFromJsonAsync<JsonElement>();
        var adminViewText = adminView0.GetRawText();
        Assert.DoesNotContain(secretDn, adminViewText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(rawGuidKey, adminViewText, StringComparison.OrdinalIgnoreCase);
        Assert.False(adminView0.GetProperty("enabled").GetBoolean());
        Assert.True(adminView0.GetProperty("requestsPerMinute").GetInt32() is >= 1 and <= 600);
        var users = adminView0.GetProperty("users").EnumerateArray().ToList();
        var aliceUserObj = users.Single(u => u.GetProperty("username").GetString() == "eng.alice");
        var aliceUserId = aliceUserObj.GetProperty("userId").GetString()!;
        Assert.StartsWith("usr-", aliceUserId, StringComparison.Ordinal);
        Assert.True(aliceUserObj.GetProperty("enabled").GetBoolean());
        Assert.False(aliceUserObj.GetProperty("allowHistory").GetBoolean());

        // Strict validation on admin settings (out-of-range RPM, duplicate keys -> 400)
        using (var badRpm = CreateJsonRequest(HttpMethod.Put, "/api/admin/mcp/settings", new { enabled = true, requestsPerMinute = 601 }, adminCsrf))
            Assert.Equal(HttpStatusCode.BadRequest, (await admin.SendAsync(badRpm)).StatusCode);
        using (var dupSettings = CreateRawJsonRequest(HttpMethod.Put, "/api/admin/mcp/settings", """{"enabled":true,"enabled":false,"requestsPerMinute":60}""", csrfToken: adminCsrf))
            Assert.Equal(HttpStatusCode.BadRequest, (await admin.SendAsync(dupSettings)).StatusCode);

        // Admin enables global MCP with 30 RPM -> 204
        using (var enableGlobal = CreateJsonRequest(HttpMethod.Put, "/api/admin/mcp/settings", new { enabled = true, requestsPerMinute = 30 }, adminCsrf))
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(enableGlobal)).StatusCode);

        // Token issuance validation: missing "read", duplicate scopes, bad name, bad days -> 400
        foreach (var badBody in new[]
        {
            """{"name":"","expiresInDays":30,"scopes":["read"]}""",
            $$"""{"name":"{{new string('A', 65)}}","expiresInDays":30,"scopes":["read"]}""",
            """{"name":"BadDays","expiresInDays":0,"scopes":["read"]}""",
            """{"name":"BadDays","expiresInDays":366,"scopes":["read"]}""",
            """{"name":"NoRead","expiresInDays":30,"scopes":["refresh"]}""",
            """{"name":"DupScope","expiresInDays":30,"scopes":["read","read"]}""",
            """{"name":"UnknownScope","expiresInDays":30,"scopes":["read","admin"]}""",
            """{"name":"DupKey","name":"DupKey2","expiresInDays":30,"scopes":["read"]}""",
        })
        {
            using var badReq = CreateRawJsonRequest(HttpMethod.Post, "/api/mcp/tokens", badBody, csrfToken: aliceCsrf);
            Assert.Equal(HttpStatusCode.BadRequest, (await engAlice.SendAsync(badReq)).StatusCode);
        }

        // Viewer CANNOT request refresh or connectivity -> 403; CAN issue read-only token -> 201
        using (var viewerRefresh = CreateJsonRequest(HttpMethod.Post, "/api/mcp/tokens", new { name = "VRef", expiresInDays = 7, scopes = new[] { "read", "refresh" } }, bobCsrf))
            Assert.Equal(HttpStatusCode.Forbidden, (await viewerBob.SendAsync(viewerRefresh)).StatusCode);
        using (var viewerConn = CreateJsonRequest(HttpMethod.Post, "/api/mcp/tokens", new { name = "VConn", expiresInDays = 7, scopes = new[] { "read", "connectivity" } }, bobCsrf))
            Assert.Equal(HttpStatusCode.Forbidden, (await viewerBob.SendAsync(viewerConn)).StatusCode);

        // History denied unless admin grants allowHistory -> 403
        using (var noHist = CreateJsonRequest(HttpMethod.Post, "/api/mcp/tokens", new { name = "Hist", expiresInDays = 7, scopes = new[] { "read", "history" } }, aliceCsrf))
            Assert.Equal(HttpStatusCode.Forbidden, (await engAlice.SendAsync(noHist)).StatusCode);

        // Alice issues token -> 201 { token, secret } ONCE; secret NEVER logged or returned on GET!
        string aliceTokenId;
        string aliceSecret;
        using (var issueAlice = CreateJsonRequest(HttpMethod.Post, "/api/mcp/tokens", new { name = "  CLI Token 1  ", expiresInDays = 30, scopes = new[] { "read", "refresh" } }, aliceCsrf))
        {
            var resp = await engAlice.SendAsync(issueAlice);
            Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
            var body = await resp.Content.ReadFromJsonAsync<JsonElement>();
            aliceSecret = body.GetProperty("secret").GetString()!;
            Assert.True(aliceSecret.Length >= 40);
            var tok = body.GetProperty("token");
            aliceTokenId = tok.GetProperty("id").GetString()!;
            Assert.Equal("CLI Token 1", tok.GetProperty("name").GetString());
            Assert.Equal(aliceUserId, tok.GetProperty("userId").GetString());
            Assert.Equal("eng.alice", tok.GetProperty("username").GetString());
            Assert.Equal("ldap", tok.GetProperty("provider").GetString());
            Assert.Equal(["read", "refresh"], tok.GetProperty("scopes").EnumerateArray().Select(s => s.GetString()!).ToArray());
            Assert.Equal("2026-12-27T22:00:00.0000000Z", tok.GetProperty("createdAtUtc").GetString());
            Assert.Equal("2027-01-26T22:00:00.0000000Z", tok.GetProperty("expiresAtUtc").GetString());
            Assert.Equal(JsonValueKind.Null, tok.GetProperty("lastUsedAtUtc").ValueKind);
            Assert.Equal(JsonValueKind.Null, tok.GetProperty("revokedAtUtc").ValueKind);
        }

        // Secret MUST NOT appear in logs or subsequent GET /api/mcp/tokens or /api/admin/mcp!
        Assert.DoesNotContain(logs.Messages, m => m.Contains(aliceSecret, StringComparison.Ordinal));
        var aliceGetText = await (await engAlice.GetAsync("/api/mcp/tokens")).Content.ReadAsStringAsync();
        Assert.DoesNotContain(aliceSecret, aliceGetText, StringComparison.Ordinal);

        // Bearer token MUST NOT authenticate /api/* endpoints!
        using (var bearerApiReq = new HttpRequestMessage(HttpMethod.Get, "/api/me"))
        {
            bearerApiReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", aliceSecret);
            Assert.Equal(HttpStatusCode.Unauthorized, (await unauth.SendAsync(bearerApiReq)).StatusCode);
        }

        // User isolation: Bob cannot see or revoke Alice's token
        var bobTokens = await (await viewerBob.GetAsync("/api/mcp/tokens")).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Empty(bobTokens.GetProperty("tokens").EnumerateArray());
        using (var bobRevokeAlice = CreateRawJsonRequest(HttpMethod.Post, $"/api/mcp/tokens/{aliceTokenId}/revoke", "{}", csrfToken: bobCsrf))
            Assert.Equal(HttpStatusCode.Forbidden, (await viewerBob.SendAsync(bobRevokeAlice)).StatusCode);

        // Admin disables Alice's MCP access -> Alice cannot issue new tokens (403) but CAN still list & revoke!
        using (var disableAlice = CreateJsonRequest(HttpMethod.Put, $"/api/admin/mcp/users/{aliceUserId}", new { enabled = false, allowHistory = false }, adminCsrf))
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(disableAlice)).StatusCode);

        using (var blockedIssue = CreateJsonRequest(HttpMethod.Post, "/api/mcp/tokens", new { name = "Second", expiresInDays = 7, scopes = new[] { "read" } }, aliceCsrf))
            Assert.Equal(HttpStatusCode.Forbidden, (await engAlice.SendAsync(blockedIssue)).StatusCode);

        // Alice can STILL list and revoke her own token while disabled!
        var aliceListDisabled = await (await engAlice.GetAsync("/api/mcp/tokens")).Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(aliceListDisabled.GetProperty("userEnabled").GetBoolean());
        Assert.Single(aliceListDisabled.GetProperty("tokens").EnumerateArray());

        // CSRF enforced on revoke
        using (var noCsrfRevoke = CreateRawJsonRequest(HttpMethod.Post, $"/api/mcp/tokens/{aliceTokenId}/revoke", "{}"))
            Assert.Equal(HttpStatusCode.Forbidden, (await engAlice.SendAsync(noCsrfRevoke)).StatusCode);

        clock.Advance(TimeSpan.FromMinutes(5));
        using (var selfRevoke = CreateRawJsonRequest(HttpMethod.Post, $"/api/mcp/tokens/{aliceTokenId}/revoke", "{}", csrfToken: aliceCsrf))
            Assert.Equal(HttpStatusCode.NoContent, (await engAlice.SendAsync(selfRevoke)).StatusCode);

        var afterRevoke = await (await engAlice.GetAsync("/api/mcp/tokens")).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("2026-12-27T22:05:00.0000000Z", afterRevoke.GetProperty("tokens")[0].GetProperty("revokedAtUtc").GetString());

        // Re-enable Alice with allowHistory=true -> can issue history token, and admin can revoke any token
        using (var enableAliceHist = CreateJsonRequest(HttpMethod.Put, $"/api/admin/mcp/users/{aliceUserId}", new { enabled = true, allowHistory = true }, adminCsrf))
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(enableAliceHist)).StatusCode);

        string aliceToken2Id;
        using (var issueHist = CreateJsonRequest(HttpMethod.Post, "/api/mcp/tokens", new { name = "HistoryToken", expiresInDays = 10, scopes = new[] { "read", "history" } }, aliceCsrf))
        {
            var resp = await engAlice.SendAsync(issueHist);
            Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
            aliceToken2Id = (await resp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetProperty("id").GetString()!;
        }

        using (var adminRevoke = CreateRawJsonRequest(HttpMethod.Post, $"/api/admin/mcp/tokens/{aliceToken2Id}/revoke", "{}", csrfToken: adminCsrf))
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(adminRevoke)).StatusCode);

        var adminFinal = await (await admin.GetAsync("/api/admin/mcp")).Content.ReadFromJsonAsync<JsonElement>();
        var tok2 = adminFinal.GetProperty("tokens").EnumerateArray().Single(t => t.GetProperty("id").GetString() == aliceToken2Id);
        Assert.Equal(JsonValueKind.String, tok2.GetProperty("revokedAtUtc").ValueKind);
    }

    [Fact]
    public async Task McpBearerAuthenticator_EnforcesExpiryRevokeDisableRpmAndLiveDemotion()
    {
        var clock = new TestClock(DateTimeOffset.Parse("2026-12-27T22:00:00Z"));
        var store = new InMemoryMcpStore();
        var groupStore = new InMemoryDeviceGroupStore(new InMemorySessionOwnershipStore(), new InMemorySessionWorkStore());
        var liveUser = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:0123456789abcdef0123456789abcdef", "eng.alice", CentralRoles.Engineer);
        var liveScope = new StaffAccessScope(false, new HashSet<string>(["grp-alpha"], StringComparer.Ordinal));
        var liveResolver = new MutableLiveResolver(() => new LiveMcpIdentityResult(liveUser, liveScope));
        var limiter = new McpTokenRateLimiter(clock);
        var auth = new McpBearerAuthenticator(store, groupStore, liveResolver, limiter, clock);

        var mcpUser = await store.EnsureUserAsync(liveUser.Provider, liveUser.UserKey, liveUser.Username, clock.GetUtcNow(), CancellationToken.None);
        var (secret, digest) = McpTokenSecretHelper.GenerateSecret();
        var tok = await store.CreateTokenAsync(
            mcpUser.UserId,
            "My CLI",
            digest,
            [McpTokenScopes.Read, McpTokenScopes.Refresh, McpTokenScopes.Connectivity],
            clock.GetUtcNow(),
            clock.GetUtcNow().AddDays(1),
            CancellationToken.None);

        // Global disabled by default -> GlobalDisabled
        Assert.Equal(McpAuthStatus.GlobalDisabled, (await auth.AuthenticateAsync(secret, CancellationToken.None)).Status);

        // Enable with 2 RPM
        await store.UpdateSettingsAsync(true, 2, clock.GetUtcNow(), CancellationToken.None);

        // First call succeeds & records lastUsedAtUtc
        var r1 = await auth.AuthenticateAsync(secret, CancellationToken.None);
        Assert.Equal(McpAuthStatus.Succeeded, r1.Status);
        Assert.Contains(McpTokenScopes.Refresh, r1.Context!.EffectiveScopes);
        Assert.Contains(McpTokenScopes.Connectivity, r1.Context!.EffectiveScopes);
        Assert.Equal(clock.GetUtcNow(), (await store.FindTokenByIdAsync(tok.Id, CancellationToken.None))!.Token.LastUsedAtUtc);

        // Live role demotion to viewer strips refresh/connectivity immediately on EXISTING token!
        liveUser = liveUser with { Role = CentralRoles.Viewer };
        var r2 = await auth.AuthenticateAsync(secret, CancellationToken.None);
        Assert.Equal(McpAuthStatus.Succeeded, r2.Status);
        Assert.Equal([McpTokenScopes.Read], r2.Context!.EffectiveScopes.ToArray());

        // 3rd call in same minute hits per-token RPM limit -> RateLimited
        Assert.Equal(McpAuthStatus.RateLimited, (await auth.AuthenticateAsync(secret, CancellationToken.None)).Status);

        // Advance past 1-minute window -> succeeds again
        clock.Advance(TimeSpan.FromSeconds(61));
        Assert.Equal(McpAuthStatus.Succeeded, (await auth.AuthenticateAsync(secret, CancellationToken.None)).Status);

        // Live directory account disabled/missing -> Unauthorized (fail closed)
        liveResolver.Set(() => null);
        Assert.Equal(McpAuthStatus.Unauthorized, (await auth.AuthenticateAsync(secret, CancellationToken.None)).Status);
        Assert.Null(await auth.RevalidateActiveTokenAsync(tok.Id, CancellationToken.None));

        // Restore live identity, disable user in MCP policy -> Forbidden
        liveResolver.Set(() => new LiveMcpIdentityResult(liveUser, liveScope));
        await store.UpdateUserPolicyAsync(mcpUser.UserId, enabled: false, allowHistory: false, clock.GetUtcNow(), CancellationToken.None);
        Assert.Equal(McpAuthStatus.Forbidden, (await auth.AuthenticateAsync(secret, CancellationToken.None)).Status);

        // Re-enable user, expire token via TimeProvider -> Unauthorized
        await store.UpdateUserPolicyAsync(mcpUser.UserId, enabled: true, allowHistory: false, clock.GetUtcNow(), CancellationToken.None);
        clock.Advance(TimeSpan.FromDays(2));
        Assert.Equal(McpAuthStatus.Unauthorized, (await auth.AuthenticateAsync(secret, CancellationToken.None)).Status);
    }

    [Fact]
    public async Task LiveMcpIdentityResolver_AndLdapHelpers_FailClosedWhenUnconfiguredOrDisabled()
    {
        // TryBuildObjectGuidFilter validates exact 32-hex guid format and escapes RFC 4515 bytes
        Assert.True(LdapAuthProvider.TryBuildObjectGuidFilter("guid:0123456789abcdef0123456789abcdef", out var guidFilter));
        Assert.Equal("(objectGUID=\\01\\23\\45\\67\\89\\ab\\cd\\ef\\01\\23\\45\\67\\89\\ab\\cd\\ef)", guidFilter);
        Assert.False(LdapAuthProvider.TryBuildObjectGuidFilter("guid:short", out _));
        Assert.False(LdapAuthProvider.TryBuildObjectGuidFilter("dn:cn=bob", out _));

        // ACCOUNTDISABLE bit (0x0002) detection
        Assert.False(LdapAuthProvider.IsAccountDisabled(null));
        Assert.False(LdapAuthProvider.IsAccountDisabled("512")); // NORMAL_ACCOUNT
        Assert.True(LdapAuthProvider.IsAccountDisabled("514"));  // NORMAL_ACCOUNT | ACCOUNTDISABLE
        Assert.True(LdapAuthProvider.IsAccountDisabled("2"));

        // Local admin disabled or renamed -> fail closed (null)
        var options = new StaticOptionsMonitor<CentralOptions>(new CentralOptions
        {
            LocalAdmin = new LocalAdminOptions
            {
                Username = "admin",
                PasswordHash = CreateHash("admin", "Secret123!"),
            },
            Ldap = new LdapOptions
            {
                Enabled = true,
                ServerUrl = "ldaps://ldaps.example.invalid:636",
                SearchBaseDn = "DC=example,DC=com",
                BindDn = "", // missing service bind!
                BindPassword = "",
            },
        });
        var ownership = new InMemorySessionOwnershipStore();
        var work = new InMemorySessionWorkStore();
        var groups = new InMemoryDeviceGroupStore(ownership, work);
        var ldap = new LdapAuthProvider(options, NullLogger<LdapAuthProvider>.Instance);
        var resolver = new LiveMcpIdentityResolver(options, groups, ldap);

        var okLocal = await resolver.ResolveAsync(CentralAuthProviders.Local, "admin", CancellationToken.None);
        Assert.NotNull(okLocal);
        Assert.Equal(CentralRoles.Admin, okLocal!.User.Role);
        Assert.True(okLocal.Scope.HasAllDevicesScope);

        // Wrong local username -> fail closed
        Assert.Null(await resolver.ResolveAsync(CentralAuthProviders.Local, "other-admin", CancellationToken.None));

        // LDAP without service bind -> fail closed immediately without touching network
        Assert.Null(await resolver.ResolveAsync(CentralAuthProviders.Ldap, "guid:0123456789abcdef0123456789abcdef", CancellationToken.None));
    }

    private sealed class MutableLiveResolver(Func<LiveMcpIdentityResult?> factory) : ILiveMcpIdentityResolver
    {
        private Func<LiveMcpIdentityResult?> _factory = factory;
        public void Set(Func<LiveMcpIdentityResult?> next) => _factory = next;
        public Task<LiveMcpIdentityResult?> ResolveAsync(string provider, string userKey, CancellationToken ct) =>
            Task.FromResult(_factory());
    }

    private sealed class StaticOptionsMonitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue => value;
        public T Get(string? name) => value;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }

    private sealed class TestClock(DateTimeOffset initialUtc) : TimeProvider
    {
        private DateTimeOffset _now = initialUtc;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
        public override DateTimeOffset GetUtcNow() => _now;
    }

    private sealed class StubLdapProvider(IReadOnlyDictionary<string, AuthenticatedUser> users) : IAuthProvider
    {
        public string ProviderName => CentralAuthProviders.Ldap;

        public Task<AuthenticatedUser?> AuthenticateAsync(string username, string password, CancellationToken ct) =>
            Task.FromResult(users.TryGetValue(username, out var user) && !string.IsNullOrEmpty(password) ? user : null);
    }

    private sealed class LogCaptureProvider : ILoggerProvider
    {
        private readonly object _sync = new();
        private readonly List<string> _messages = [];

        public IReadOnlyList<string> Messages
        {
            get
            {
                lock (_sync)
                {
                    return _messages.ToList();
                }
            }
        }

        public ILogger CreateLogger(string categoryName) => new CaptureLogger(this);
        public void Dispose() { }

        private void Add(string msg)
        {
            lock (_sync)
            {
                _messages.Add(msg);
            }
        }

        private sealed class CaptureLogger(LogCaptureProvider owner) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter) => owner.Add(formatter(state, exception));
        }
    }
}
