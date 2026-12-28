using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;
using DiagSpan.Central.Security;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace DiagSpan.Central.Tests;

public sealed class AuthAndPreferencesApiTests
{
    private const string AdminUser = "emergency-admin";
    private const string AdminPass = "Synthetic-Pass-987654!";

    private static string CreateHash(string username, string password)
    {
        var hasher = new PasswordHasher<string>();
        return hasher.HashPassword(username, password);
    }

    private static WebApplicationFactory<Program> CreateFactory(
        Dictionary<string, string?>? overrides = null,
        TestLogCollector? logCollector = null)
    {
        var hash = CreateHash(AdminUser, AdminPass);
        var config = new Dictionary<string, string?>
        {
            ["Central:Storage:UseInMemoryForTesting"] = "true",
            ["Central:LocalAdmin:Username"] = AdminUser,
            ["Central:LocalAdmin:PasswordHash"] = hash,
            ["Central:RateLimit:LoginPermitLimit"] = "5",
            ["Central:RateLimit:LoginWindowSeconds"] = "60",
            ["Central:DeviceServer:Enabled"] = "false",
        };

        if (overrides is not null)
        {
            foreach (var kv in overrides)
            {
                config[kv.Key] = kv.Value;
            }
        }

        return new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseEnvironment("Testing");
                builder.ConfigureAppConfiguration((_, cfg) =>
                {
                    cfg.AddInMemoryCollection(config);
                });
                if (logCollector is not null)
                {
                    builder.ConfigureLogging(logging =>
                    {
                        logging.ClearProviders();
                        logging.AddProvider(logCollector);
                        logging.SetMinimumLevel(LogLevel.Trace);
                    });
                }
            });
    }

    private static HttpClient CreateHttpsClient(WebApplicationFactory<Program> factory, bool handleCookies = true)
    {
        return factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false,
            HandleCookies = handleCookies,
        });
    }

    private static HttpRequestMessage CreateJsonRequest(
        HttpMethod method,
        string path,
        object? body = null,
        string? diagSpanHeader = "1",
        string? csrfToken = null,
        string contentType = "application/json")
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

        if (body is not null)
        {
            req.Content = new StringContent(
                JsonSerializer.Serialize(body),
                Encoding.UTF8,
                contentType);
        }

        return req;
    }

    [Fact]
    public async Task Health_Returns200WithHealthyJson()
    {
        await using var factory = CreateFactory();
        using var client = CreateHttpsClient(factory);

        var resp = await client.GetAsync("/health");
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        var json = await resp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("healthy", json.GetProperty("status").GetString());
    }

    [Fact]
    public async Task GetMe_Unauthenticated_Returns401WithoutRedirect()
    {
        await using var factory = CreateFactory();
        using var client = CreateHttpsClient(factory);

        var resp = await client.GetAsync("/api/me");
        Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
        Assert.Null(resp.Headers.Location);
    }

    [Fact]
    public async Task Login_RequiresApplicationJsonAndXDiagSpanHeader()
    {
        await using var factory = CreateFactory();
        using var client = CreateHttpsClient(factory);

        // Missing X-DiagSpan header -> 403
        using var noHeaderReq = CreateJsonRequest(
            HttpMethod.Post,
            "/api/login",
            new { username = AdminUser, password = AdminPass, provider = "local" },
            diagSpanHeader: null);
        var noHeaderResp = await client.SendAsync(noHeaderReq);
        Assert.Equal(HttpStatusCode.Forbidden, noHeaderResp.StatusCode);

        // Wrong X-DiagSpan value -> 403
        using var wrongHeaderReq = CreateJsonRequest(
            HttpMethod.Post,
            "/api/login",
            new { username = AdminUser, password = AdminPass, provider = "local" },
            diagSpanHeader: "0");
        var wrongHeaderResp = await client.SendAsync(wrongHeaderReq);
        Assert.Equal(HttpStatusCode.Forbidden, wrongHeaderResp.StatusCode);

        // Non-JSON content type -> 415
        using var wrongCtReq = CreateJsonRequest(
            HttpMethod.Post,
            "/api/login",
            new { username = AdminUser, password = AdminPass, provider = "local" },
            diagSpanHeader: "1",
            contentType: "text/plain");
        var wrongCtResp = await client.SendAsync(wrongCtReq);
        Assert.Equal(HttpStatusCode.UnsupportedMediaType, wrongCtResp.StatusCode);
    }

    [Fact]
    public async Task Login_NoDefaultCredentials_FailsClosedWhenUnconfigured()
    {
        await using var factory = CreateFactory(new Dictionary<string, string?>
        {
            ["Central:LocalAdmin:Username"] = "",
            ["Central:LocalAdmin:PasswordHash"] = "",
        });
        using var client = CreateHttpsClient(factory);

        using var req = CreateJsonRequest(
            HttpMethod.Post,
            "/api/login",
            new { username = "admin", password = "admin", provider = "local" });
        var resp = await client.SendAsync(req);

        Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
    }

    [Fact]
    public async Task Login_LocalAdminSuccess_SetsSecureHttpOnlyStrictCookie_AndReturnsContract()
    {
        var logs = new TestLogCollector();
        await using var factory = CreateFactory(logCollector: logs);
        using var client = CreateHttpsClient(factory);

        using var loginReq = CreateJsonRequest(
            HttpMethod.Post,
            "/api/login",
            new { username = AdminUser, password = AdminPass, provider = "local", role = "viewer" });
        var loginResp = await client.SendAsync(loginReq);

        Assert.Equal(HttpStatusCode.OK, loginResp.StatusCode);
        Assert.True(loginResp.Headers.TryGetValues("Set-Cookie", out var cookies));
        var setCookie = string.Join("; ", cookies);
        Assert.Contains("httponly", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=strict", setCookie, StringComparison.OrdinalIgnoreCase);

        var body = await loginResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(AdminUser, body.GetProperty("username").GetString());
        Assert.Equal("admin", body.GetProperty("role").GetString()); // ignores client-sent role!
        Assert.Equal("table", body.GetProperty("layout").GetString()); // default for admin
        var csrfToken = body.GetProperty("csrfToken").GetString();
        Assert.False(string.IsNullOrWhiteSpace(csrfToken));

        // GET /api/me returns identical contract
        var meResp = await client.GetAsync("/api/me");
        Assert.Equal(HttpStatusCode.OK, meResp.StatusCode);
        var meBody = await meResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(AdminUser, meBody.GetProperty("username").GetString());
        Assert.Equal("admin", meBody.GetProperty("role").GetString());
        Assert.Equal("table", meBody.GetProperty("layout").GetString());
        Assert.Equal(csrfToken, meBody.GetProperty("csrfToken").GetString());

        // Ensure no raw password or csrfToken leaked into logs
        Assert.DoesNotContain(logs.Messages, m => m.Contains(AdminPass, StringComparison.Ordinal));
        Assert.DoesNotContain(logs.Messages, m => m.Contains(csrfToken!, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Login_InvalidPasswordAndUnconfiguredLdap_ReturnGeneric401AndNoSecretsInLogs()
    {
        var logs = new TestLogCollector();
        await using var factory = CreateFactory(logCollector: logs);
        using var client = CreateHttpsClient(factory);

        const string wrongPass = "WrongSecret-424242!";
        using var badLocal = CreateJsonRequest(
            HttpMethod.Post,
            "/api/login",
            new { username = AdminUser, password = wrongPass, provider = "local" });
        var badLocalResp = await client.SendAsync(badLocal);
        Assert.Equal(HttpStatusCode.Unauthorized, badLocalResp.StatusCode);
        var badLocalText = await badLocalResp.Content.ReadAsStringAsync();

        using var badUser = CreateJsonRequest(
            HttpMethod.Post,
            "/api/login",
            new { username = "nonexistent-user", password = wrongPass, provider = "local" });
        var badUserResp = await client.SendAsync(badUser);
        Assert.Equal(HttpStatusCode.Unauthorized, badUserResp.StatusCode);
        var badUserText = await badUserResp.Content.ReadAsStringAsync();

        // Identical generic failure payload (prevents enumeration)
        Assert.Equal(badLocalText, badUserText);

        // LDAP unconfigured -> fails closed with same generic 401
        using var badLdap = CreateJsonRequest(
            HttpMethod.Post,
            "/api/login",
            new { username = "staff.user", password = wrongPass, provider = "ldap" });
        var badLdapResp = await client.SendAsync(badLdap);
        Assert.Equal(HttpStatusCode.Unauthorized, badLdapResp.StatusCode);

        Assert.DoesNotContain(logs.Messages, m => m.Contains(wrongPass, StringComparison.Ordinal));
    }

    [Fact]
    public async Task PutLayout_EnforcesCsrfAndHeaders_AndPersistsPreferenceOverRoleDefault()
    {
        await using var factory = CreateFactory();
        using var client = CreateHttpsClient(factory);

        using var loginReq = CreateJsonRequest(
            HttpMethod.Post,
            "/api/login",
            new { username = AdminUser, password = AdminPass, provider = "local" });
        var loginResp = await client.SendAsync(loginReq);
        Assert.Equal(HttpStatusCode.OK, loginResp.StatusCode);
        var csrf = (await loginResp.Content.ReadFromJsonAsync<JsonElement>())
            .GetProperty("csrfToken").GetString()!;

        // Missing CSRF token -> 403
        using var noCsrfReq = CreateJsonRequest(HttpMethod.Put, "/api/me/layout", new { layout = "board" });
        var noCsrfResp = await client.SendAsync(noCsrfReq);
        Assert.Equal(HttpStatusCode.Forbidden, noCsrfResp.StatusCode);

        // Wrong CSRF token -> 403
        using var badCsrfReq = CreateJsonRequest(
            HttpMethod.Put,
            "/api/me/layout",
            new { layout = "board" },
            csrfToken: "invalid-token");
        var badCsrfResp = await client.SendAsync(badCsrfReq);
        Assert.Equal(HttpStatusCode.Forbidden, badCsrfResp.StatusCode);

        // Invalid layout value -> 400
        using var invalidLayoutReq = CreateJsonRequest(
            HttpMethod.Put,
            "/api/me/layout",
            new { layout = "cards" },
            csrfToken: csrf);
        var invalidLayoutResp = await client.SendAsync(invalidLayoutReq);
        Assert.Equal(HttpStatusCode.BadRequest, invalidLayoutResp.StatusCode);

        // Valid layout update -> 200 { layout: "board" }
        using var validReq = CreateJsonRequest(
            HttpMethod.Put,
            "/api/me/layout",
            new { layout = "board" },
            csrfToken: csrf);
        var validResp = await client.SendAsync(validReq);
        Assert.Equal(HttpStatusCode.OK, validResp.StatusCode);
        var validJson = await validResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("board", validJson.GetProperty("layout").GetString());

        // Subsequent GET /api/me returns saved layout "board" instead of default "table"
        var meResp = await client.GetAsync("/api/me");
        var meJson = await meResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("board", meJson.GetProperty("layout").GetString());
    }

    [Fact]
    public async Task Logout_EnforcesCsrf_Returns204_AndInvalidatesSession()
    {
        await using var factory = CreateFactory();
        using var client = CreateHttpsClient(factory);

        using var loginReq = CreateJsonRequest(
            HttpMethod.Post,
            "/api/login",
            new { username = AdminUser, password = AdminPass, provider = "local" });
        var loginResp = await client.SendAsync(loginReq);
        var csrf = (await loginResp.Content.ReadFromJsonAsync<JsonElement>())
            .GetProperty("csrfToken").GetString()!;

        // Logout without CSRF -> 403
        using var noCsrfLogout = CreateJsonRequest(HttpMethod.Post, "/api/logout", new { });
        var noCsrfResp = await client.SendAsync(noCsrfLogout);
        Assert.Equal(HttpStatusCode.Forbidden, noCsrfResp.StatusCode);

        // Valid logout -> 204
        using var logoutReq = CreateJsonRequest(HttpMethod.Post, "/api/logout", new { }, csrfToken: csrf);
        var logoutResp = await client.SendAsync(logoutReq);
        Assert.Equal(HttpStatusCode.NoContent, logoutResp.StatusCode);

        // Subsequent GET /api/me -> 401
        var meResp = await client.GetAsync("/api/me");
        Assert.Equal(HttpStatusCode.Unauthorized, meResp.StatusCode);
    }

    [Fact]
    public async Task Login_RateLimit_Returns429WhenExceeded()
    {
        await using var factory = CreateFactory(new Dictionary<string, string?>
        {
            ["Central:RateLimit:LoginPermitLimit"] = "3",
            ["Central:RateLimit:LoginWindowSeconds"] = "60",
        });
        using var client = CreateHttpsClient(factory);

        for (var i = 0; i < 3; i++)
        {
            using var req = CreateJsonRequest(
                HttpMethod.Post,
                "/api/login",
                new { username = AdminUser, password = "wrong-password", provider = "local" });
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
        }

        using var fourthReq = CreateJsonRequest(
            HttpMethod.Post,
            "/api/login",
            new { username = AdminUser, password = AdminPass, provider = "local" });
        var fourthResp = await client.SendAsync(fourthReq);
        Assert.Equal(HttpStatusCode.TooManyRequests, fourthResp.StatusCode);
    }

    [Fact]
    public async Task Health_Returns503WhenDatabaseProbeIsUnhealthy()
    {
        await using var factory = CreateFactory();
        var probe = factory.Services.GetRequiredService<InMemoryHealthProbe>();
        probe.Healthy = false;
        using var client = CreateHttpsClient(factory);

        var resp = await client.GetAsync("/health");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, resp.StatusCode);
        var json = await resp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("unhealthy", json.GetProperty("status").GetString());
    }

    [Theory]
    [InlineData("admin", "table")]
    [InlineData("lead", "table")]
    [InlineData("viewer", "table")]
    [InlineData("engineer", "board")]
    public async Task RoleDefaultLayout_MatchesContract_AndSavedPersonalLayoutWins_WithProviderKeyIsolation(
        string role,
        string expectedDefaultLayout)
    {
        const string sharedUsername = "shared.person";
        var stubLdap = new StubLdapAuthProvider(new Dictionary<string, AuthenticatedUser>(StringComparer.OrdinalIgnoreCase)
        {
            [sharedUsername] = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:shared-1", sharedUsername, role),
        });

        await using var factory = CreateFactory(new Dictionary<string, string?>
        {
            ["Central:LocalAdmin:Username"] = sharedUsername,
            ["Central:LocalAdmin:PasswordHash"] = CreateHash(sharedUsername, AdminPass),
        }).WithWebHostBuilder(builder =>
        {
            builder.ConfigureServices(services =>
            {
                var descriptor = services.FirstOrDefault(d => d.ImplementationType == typeof(LdapAuthProvider));
                if (descriptor is not null)
                {
                    services.Remove(descriptor);
                }

                services.AddSingleton<IAuthProvider>(stubLdap);
            });
        });

        using var ldapClient = CreateHttpsClient(factory);
        using var localClient = CreateHttpsClient(factory);

        // LDAP login receives role-based default layout
        using var ldapLogin = CreateJsonRequest(
            HttpMethod.Post,
            "/api/login",
            new { username = sharedUsername, password = "ldap-password", provider = "ldap" });
        var ldapResp = await ldapClient.SendAsync(ldapLogin);
        Assert.Equal(HttpStatusCode.OK, ldapResp.StatusCode);
        var ldapBody = await ldapResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(role, ldapBody.GetProperty("role").GetString());
        Assert.Equal(expectedDefaultLayout, ldapBody.GetProperty("layout").GetString());
        var ldapCsrf = ldapBody.GetProperty("csrfToken").GetString()!;

        // Save flipped personal layout for LDAP user
        var flippedLayout = expectedDefaultLayout == "table" ? "board" : "table";
        using var putLdapLayout = CreateJsonRequest(
            HttpMethod.Put,
            "/api/me/layout",
            new { layout = flippedLayout },
            csrfToken: ldapCsrf);
        var putResp = await ldapClient.SendAsync(putLdapLayout);
        Assert.Equal(HttpStatusCode.OK, putResp.StatusCode);

        // Local user with SAME username still gets their own default ("table"), completely isolated by (provider, userKey)!
        using var localLogin = CreateJsonRequest(
            HttpMethod.Post,
            "/api/login",
            new { username = sharedUsername, password = AdminPass, provider = "local" });
        var localResp = await localClient.SendAsync(localLogin);
        Assert.Equal(HttpStatusCode.OK, localResp.StatusCode);
        var localBody = await localResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("admin", localBody.GetProperty("role").GetString());
        Assert.Equal("table", localBody.GetProperty("layout").GetString());

        // LDAP user's saved layout still wins on /api/me
        var ldapMe = await (await ldapClient.GetAsync("/api/me")).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(flippedLayout, ldapMe.GetProperty("layout").GetString());
    }

    [Fact]
    public async Task StaticWwwroot_ServesIndexHtml_WithoutInterceptingApiRoutes()
    {
        var tempWwwroot = Path.Combine(Path.GetTempPath(), $"diagspan-wwwroot-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempWwwroot);
        await File.WriteAllTextAsync(Path.Combine(tempWwwroot, "index.html"), "<!doctype html><html><body>Central UI</body></html>");

        try
        {
            await using var factory = CreateFactory().WithWebHostBuilder(builder =>
            {
                builder.UseWebRoot(tempWwwroot);
            });
            using var client = CreateHttpsClient(factory);

            var rootResp = await client.GetAsync("/");
            Assert.Equal(HttpStatusCode.OK, rootResp.StatusCode);
            Assert.Contains("Central UI", await rootResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);

            // SPA fallback works for non-API route
            var spaResp = await client.GetAsync("/dashboard");
            Assert.Equal(HttpStatusCode.OK, spaResp.StatusCode);
            Assert.Contains("Central UI", await spaResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);

            // Unknown /api/* route MUST return 404, never HTML!
            var api404 = await client.GetAsync("/api/does-not-exist");
            Assert.Equal(HttpStatusCode.NotFound, api404.StatusCode);

            // Reserved /mcp and /mcp/* routes MUST return 404, never SPA HTML!
            var mcpRoot = await client.GetAsync("/mcp");
            Assert.Equal(HttpStatusCode.NotFound, mcpRoot.StatusCode);

            var mcpSub = await client.GetAsync("/mcp/v1/tools");
            Assert.Equal(HttpStatusCode.NotFound, mcpSub.StatusCode);
        }
        finally
        {
            if (Directory.Exists(tempWwwroot))
            {
                Directory.Delete(tempWwwroot, recursive: true);
            }
        }
    }

    [Fact]
    public void ProductionEnvironment_IgnoresUseInMemoryForTesting_AndFailsClosedWithoutMySqlConnectionString()
    {
        using var factory = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseEnvironment("Production");
                builder.ConfigureAppConfiguration((_, cfg) =>
                {
                    cfg.AddInMemoryCollection(new Dictionary<string, string?>
                    {
                        ["Central:Storage:UseInMemoryForTesting"] = "true",
                        ["Central:Storage:ConnectionString"] = "",
                    });
                });
            });

        Assert.ThrowsAny<InvalidOperationException>(() => factory.CreateClient());
    }

    private sealed class StubLdapAuthProvider(IReadOnlyDictionary<string, AuthenticatedUser> users) : IAuthProvider
    {
        public string ProviderName => CentralAuthProviders.Ldap;

        public Task<AuthenticatedUser?> AuthenticateAsync(string username, string password, CancellationToken ct)
        {
            if (users.TryGetValue(username, out var user) && !string.IsNullOrEmpty(password))
            {
                return Task.FromResult<AuthenticatedUser?>(user);
            }

            return Task.FromResult<AuthenticatedUser?>(null);
        }
    }

    private sealed class TestLogCollector : ILoggerProvider
    {
        private readonly List<string> _messages = [];
        private readonly object _sync = new();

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

        public ILogger CreateLogger(string categoryName) => new CollectorLogger(this);

        public void Dispose() { }

        private void Add(string message)
        {
            lock (_sync)
            {
                _messages.Add(message);
            }
        }

        private sealed class CollectorLogger(TestLogCollector owner) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter)
            {
                owner.Add(formatter(state, exception));
                if (exception is not null)
                {
                    owner.Add(exception.ToString());
                }
            }
        }
    }
}
