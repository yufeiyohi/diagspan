using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DiagSpan.Central.Devices;
using DiagSpan.Central.Mcp;
using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;
using DiagSpan.Central.Security;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Security;
using DiagSpan.Core.Transport;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Client;
using Xunit;

namespace DiagSpan.Central.Tests;

public sealed class McpServerEndpointTests
{
    private const string AdminUser = "m42-admin";
    private const string AdminPass = "M42-Admin-Pass-2026!";

    private static readonly string[] ExpectedToolNames =
    [
        "check_connectivity",
        "get_device_overview",
        "get_diagnostic_snapshot",
        "get_event_logs",
        "get_network_info",
        "get_system_info",
        "list_devices",
        "list_diagnostic_history",
        "list_processes",
        "list_services",
        "list_sessions",
        "refresh_diagnostics",
    ];

    private static string CreateHash(string username, string password)
        => new PasswordHasher<string>().HashPassword(username, password);

    private static HttpRequestMessage CreateApiJsonRequest(
        HttpMethod method,
        string path,
        object? body = null,
        string? csrfToken = null)
    {
        var req = new HttpRequestMessage(method, path);
        req.Headers.Add("X-DiagSpan", "1");
        if (csrfToken is not null)
        {
            req.Headers.Add("X-CSRF-Token", csrfToken);
        }

        if (body is not null)
        {
            req.Content = new StringContent(
                body is string raw ? raw : JsonSerializer.Serialize(body),
                Encoding.UTF8,
                "application/json");
        }

        return req;
    }

    private static HttpClient CreateHttpsClient(WebApplicationFactory<Program> factory, bool handleCookies = true) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false,
            HandleCookies = handleCookies,
        });

    private static HttpClient CreateHttpClient(WebApplicationFactory<Program> factory) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("http://localhost"),
            AllowAutoRedirect = false,
            HandleCookies = false,
        });

    private static async Task<string> LoginAsync(HttpClient client, string username, string password, string provider)
    {
        using var req = CreateApiJsonRequest(HttpMethod.Post, "/api/login", new { username, password, provider });
        var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return (await resp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("csrfToken").GetString()!;
    }

    private static async Task<(string TokenId, string Secret)> IssueTokenAsync(
        HttpClient client,
        string csrf,
        string name,
        string[] scopes,
        int expiresInDays = 30)
    {
        using var req = CreateApiJsonRequest(
            HttpMethod.Post,
            "/api/mcp/tokens",
            new { name, expiresInDays, scopes },
            csrf);
        var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        var body = await resp.Content.ReadFromJsonAsync<JsonElement>();
        return (
            body.GetProperty("token").GetProperty("id").GetString()!,
            body.GetProperty("secret").GetString()!);
    }

    private static async Task<(HttpStatusCode Status, string RawBody, HttpResponseMessage Response)> SendMcpPostAsync(
        HttpClient client,
        string? bearerSecret,
        object payload,
        string path = "/mcp",
        Action<HttpRequestMessage>? customize = null)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, path);
        if (bearerSecret is not null)
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerSecret);
        }

        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        req.Content = new StringContent(
            payload is string raw ? raw : JsonSerializer.Serialize(payload),
            Encoding.UTF8,
            "application/json");
        customize?.Invoke(req);

        var resp = await client.SendAsync(req);
        var body = await resp.Content.ReadAsStringAsync();
        return (resp.StatusCode, body, resp);
    }

    private static string ExtractJsonRpcBody(string raw)
    {
        var trimmed = raw.Trim();
        if (trimmed.StartsWith('{'))
        {
            return trimmed;
        }

        foreach (var line in trimmed.Split('\n'))
        {
            var l = line.Trim();
            if (l.StartsWith("data:", StringComparison.Ordinal))
            {
                var data = l["data:".Length..].Trim();
                if (data.StartsWith('{'))
                {
                    return data;
                }
            }
        }

        return trimmed;
    }

    private static async Task<(bool IsError, string Text, JsonElement? JsonPayload)> CallToolAsync(
        HttpClient client,
        string bearerSecret,
        string toolName,
        object arguments)
    {
        var (status, raw, resp) = await SendMcpPostAsync(
            client,
            bearerSecret,
            new
            {
                jsonrpc = "2.0",
                id = 100,
                method = "tools/call",
                @params = new { name = toolName, arguments },
            });
        using (resp)
        {
            Assert.Equal(HttpStatusCode.OK, status);
        }

        using var doc = JsonDocument.Parse(ExtractJsonRpcBody(raw));
        var result = doc.RootElement.GetProperty("result");
        var isError = result.TryGetProperty("isError", out var errProp) && errProp.GetBoolean();
        var text = result.TryGetProperty("content", out var contentArr) && contentArr.GetArrayLength() > 0
            ? contentArr[0].GetProperty("text").GetString() ?? string.Empty
            : string.Empty;

        JsonElement? parsed = null;
        if (!isError && text.TrimStart().StartsWith('{'))
        {
            using var payloadDoc = JsonDocument.Parse(text);
            parsed = payloadDoc.RootElement.Clone();
        }
        else if (!isError && result.TryGetProperty("structuredContent", out var structured))
        {
            parsed = structured.Clone();
        }

        return (isError, text, parsed);
    }

    private static WebApplicationFactory<Program> CreateFactory(
        Dictionary<string, string?>? overrides = null,
        IReadOnlyDictionary<string, AuthenticatedUser>? stubLdapUsers = null,
        Func<string, string, IDeviceGroupStore, Task<LiveMcpIdentityResult?>>? liveResolverOverride = null,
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
            ["Central:Diagnostics:ActionTimeoutSeconds"] = "5",
            ["Central:Diagnostics:ActionCooldownMs"] = "0",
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

                    if (liveResolverOverride is not null)
                    {
                        var existingLive = services.FirstOrDefault(d => d.ServiceType == typeof(ILiveMcpIdentityResolver));
                        if (existingLive is not null)
                        {
                            services.Remove(existingLive);
                        }

                        services.AddSingleton<ILiveMcpIdentityResolver>(sp =>
                            new DelegateLiveMcpIdentityResolver(
                                liveResolverOverride,
                                sp.GetRequiredService<IDeviceGroupStore>()));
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
    public async Task McpEndpoint_HttpHardening_Auth_RateLimit_Expiry_SdkClient_AndLiveDirectoryReevaluation()
    {
        var clock = new TestClock(DateTimeOffset.Parse("2026-12-27T23:00:00Z"));
        var logs = new LogCaptureProvider();
        const string adAlpha = "CN=M42-Alpha,OU=Groups,DC=example,DC=com";
        const string aliceKey = "guid:0123456789abcdef0123456789abcdef";

        var liveAlice = new AuthenticatedUser(CentralAuthProviders.Ldap, aliceKey, "eng.alice", CentralRoles.Engineer)
        {
            DirectoryGroupDns = [adAlpha],
        };
        var liveAliceActive = true;

        var stubUsers = new Dictionary<string, AuthenticatedUser>(StringComparer.OrdinalIgnoreCase)
        {
            ["eng.alice"] = liveAlice,
        };

        await using var factory = CreateFactory(
            stubLdapUsers: stubUsers,
            liveResolverOverride: async (provider, userKey, groupStore) =>
            {
                if (provider == CentralAuthProviders.Local && userKey == AdminUser)
                {
                    return new LiveMcpIdentityResult(
                        new AuthenticatedUser(CentralAuthProviders.Local, AdminUser, AdminUser, CentralRoles.Admin),
                        StaffAccessScope.AllDevices);
                }

                if (provider == CentralAuthProviders.Ldap && userKey == aliceKey && liveAliceActive)
                {
                    var allowed = await groupStore.GetAllowedGroupIdsForAdDnsAsync(liveAlice.DirectoryGroupDns, CancellationToken.None);
                    var scope = allowed.Count == 0
                        ? StaffAccessScope.Empty
                        : new StaffAccessScope(false, allowed);
                    return new LiveMcpIdentityResult(liveAlice, scope);
                }

                return null;
            },
            timeProvider: clock,
            logCapture: logs);

        using var admin = CreateHttpsClient(factory);
        using var alice = CreateHttpsClient(factory);
        using var mcpClient = CreateHttpsClient(factory, handleCookies: false);
        using var plainHttp = CreateHttpClient(factory);

        var adminCsrf = await LoginAsync(admin, AdminUser, AdminPass, "local");
        var aliceCsrf = await LoginAsync(alice, "eng.alice", "pass", "ldap");

        // 1. While global MCP is disabled: GET /mcp -> 404 (preserves M1 reservation), POST /mcp -> 403
        Assert.Equal(HttpStatusCode.NotFound, (await mcpClient.GetAsync("/mcp")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await mcpClient.GetAsync("/mcp/sse")).StatusCode);
        var (disabledPostStatus, _, disabledPostResp) = await SendMcpPostAsync(
            mcpClient,
            bearerSecret: null,
            new { jsonrpc = "2.0", id = 1, method = "initialize", @params = new { } });
        using (disabledPostResp)
        {
            Assert.Equal(HttpStatusCode.Forbidden, disabledPostStatus);
        }

        // Admin enables MCP with 20 RPM
        using (var enableReq = CreateApiJsonRequest(HttpMethod.Put, "/api/admin/mcp/settings", new { enabled = true, requestsPerMinute = 20 }, adminCsrf))
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(enableReq)).StatusCode);

        var (aliceTokenId, aliceSecret) = await IssueTokenAsync(alice, aliceCsrf, "AliceCLI", ["read", "refresh"], expiresInDays: 7);

        // 2. HTTP hardening checks
        // Legacy SSE GET /mcp -> 405 Method Not Allowed when enabled; /mcp/sse -> 404
        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await mcpClient.GetAsync("/mcp")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await mcpClient.GetAsync("/mcp/sse")).StatusCode);

        // Plain HTTP rejected -> 403
        var (httpStatus, _, httpResp) = await SendMcpPostAsync(
            plainHttp,
            aliceSecret,
            new { jsonrpc = "2.0", id = 1, method = "tools/list", @params = new { } });
        using (httpResp)
        {
            Assert.Equal(HttpStatusCode.Forbidden, httpStatus);
        }

        // Trusted proxy X-Forwarded-Proto: https on loopback HTTP allowed -> 200
        var (proxiedStatus, _, proxiedResp) = await SendMcpPostAsync(
            plainHttp,
            aliceSecret,
            new { jsonrpc = "2.0", id = 1, method = "tools/list", @params = new { } },
            customize: r => r.Headers.Add("X-Forwarded-Proto", "https"));
        using (proxiedResp)
        {
            Assert.Equal(HttpStatusCode.OK, proxiedStatus);
        }

        // Origin header rejected -> 403
        var (originStatus, _, originResp) = await SendMcpPostAsync(
            mcpClient,
            aliceSecret,
            new { jsonrpc = "2.0", id = 1, method = "tools/list", @params = new { } },
            customize: r => r.Headers.Add("Origin", "https://evil.example"));
        using (originResp)
        {
            Assert.Equal(HttpStatusCode.Forbidden, originStatus);
        }

        // Query string rejected -> 400
        var (queryStatus, _, queryResp) = await SendMcpPostAsync(
            mcpClient,
            aliceSecret,
            new { jsonrpc = "2.0", id = 1, method = "tools/list", @params = new { } },
            path: "/mcp?token=nope");
        using (queryResp)
        {
            Assert.Equal(HttpStatusCode.BadRequest, queryStatus);
        }

        // Oversized body (> 64 KiB) rejected -> 413
        var hugePayload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{\"pad\":\"" + new string('x', 70_000) + "\"}}";
        var (hugeStatus, _, hugeResp) = await SendMcpPostAsync(mcpClient, aliceSecret, hugePayload);
        using (hugeResp)
        {
            Assert.Equal(HttpStatusCode.RequestEntityTooLarge, hugeStatus);
        }

        // Cookie-only auth on /mcp MUST be rejected (401, no cookie/session confusion!)
        var (cookieStatus, _, cookieResp) = await SendMcpPostAsync(
            alice,
            bearerSecret: null,
            new { jsonrpc = "2.0", id = 1, method = "tools/list", @params = new { } });
        using (cookieResp)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, cookieStatus);
        }

        // 3. initialize & tools/list expose EXACT 10 tools + security headers (no-store, nosniff, no Set-Cookie)
        var (initStatus, initRaw, initResp) = await SendMcpPostAsync(
            mcpClient,
            aliceSecret,
            new
            {
                jsonrpc = "2.0",
                id = 2,
                method = "initialize",
                @params = new
                {
                    protocolVersion = "2025-03-26",
                    capabilities = new { },
                    clientInfo = new { name = "central-test", version = "1.0.0" },
                },
            });
        using (initResp)
        {
            Assert.Equal(HttpStatusCode.OK, initStatus);
            Assert.True(initResp.Headers.CacheControl?.NoStore);
            Assert.Contains("nosniff", initResp.Headers.GetValues("X-Content-Type-Options"));
            Assert.False(initResp.Headers.Contains("Set-Cookie"));
        }

        var (listStatus, listRaw, listResp) = await SendMcpPostAsync(
            mcpClient,
            aliceSecret,
            new { jsonrpc = "2.0", id = 3, method = "tools/list", @params = new { } });
        using (listResp)
        {
            Assert.Equal(HttpStatusCode.OK, listStatus);
        }

        using (var listDoc = JsonDocument.Parse(ExtractJsonRpcBody(listRaw)))
        {
            var names = listDoc.RootElement
                .GetProperty("result")
                .GetProperty("tools")
                .EnumerateArray()
                .Select(t => t.GetProperty("name").GetString()!)
                .OrderBy(static n => n, StringComparer.Ordinal)
                .ToArray();
            Assert.Equal(ExpectedToolNames, names);
        }

        // 4. Real ModelContextProtocol.Client SDK end-to-end test over Streamable HTTP!
        using (var sdkHttp = CreateHttpsClient(factory, handleCookies: false))
        {
            sdkHttp.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", aliceSecret);
            await using var sdkClient = await McpClient.CreateAsync(
                new HttpClientTransport(
                    new HttpClientTransportOptions
                    {
                        Endpoint = new Uri("https://localhost/mcp"),
                        TransportMode = HttpTransportMode.StreamableHttp,
                    },
                    sdkHttp,
                    ownsHttpClient: false));

            var sdkTools = await sdkClient.ListToolsAsync();
            Assert.Equal(
                ExpectedToolNames,
                sdkTools.Select(t => t.Name).OrderBy(static n => n, StringComparer.Ordinal).ToArray());

            var devicesResult = await sdkClient.CallToolAsync("list_devices", new Dictionary<string, object?>());
            Assert.False(devicesResult.IsError == true);
        }

        // 5. Verify admin calls log recorded list_devices without args/payload and NO secret in logs!
        var adminSummary = await (await admin.GetAsync("/api/admin/mcp")).Content.ReadFromJsonAsync<JsonElement>();
        var calls = adminSummary.GetProperty("calls").EnumerateArray().ToList();
        Assert.Contains(calls, c =>
            c.GetProperty("tool").GetString() == "list_devices"
            && c.GetProperty("username").GetString() == "eng.alice"
            && c.GetProperty("tokenId").GetString() == aliceTokenId
            && c.GetProperty("outcome").GetString() == "ok");
        Assert.DoesNotContain(logs.Messages, m => m.Contains(aliceSecret, StringComparison.Ordinal));
        Assert.DoesNotContain(logs.Messages, m => m.Contains("tools/call", StringComparison.Ordinal));

        // 6. Live directory disable immediately fails closed on EXISTING Bearer token -> 401
        liveAliceActive = false;
        var (disabledDirStatus, _, disabledDirResp) = await SendMcpPostAsync(
            mcpClient,
            aliceSecret,
            new { jsonrpc = "2.0", id = 4, method = "tools/list", @params = new { } });
        using (disabledDirResp)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, disabledDirStatus);
        }

        // Restore live identity, lower RPM to 1 -> 2nd request in same minute returns 429
        liveAliceActive = true;
        using (var lowRpmReq = CreateApiJsonRequest(HttpMethod.Put, "/api/admin/mcp/settings", new { enabled = true, requestsPerMinute = 1 }, adminCsrf))
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(lowRpmReq)).StatusCode);

        var (rpm2Status, _, rpm2Resp) = await SendMcpPostAsync(
            mcpClient,
            aliceSecret,
            new { jsonrpc = "2.0", id = 5, method = "tools/list", @params = new { } });
        using (rpm2Resp)
        {
            Assert.Equal(HttpStatusCode.TooManyRequests, rpm2Status);
        }

        // Advance past 1-minute window + past 7-day expiry -> 401
        clock.Advance(TimeSpan.FromDays(8));
        var (expiredStatus, _, expiredResp) = await SendMcpPostAsync(
            mcpClient,
            aliceSecret,
            new { jsonrpc = "2.0", id = 6, method = "tools/list", @params = new { } });
        using (expiredResp)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, expiredStatus);
        }
    }

    [Fact]
    public async Task McpEndpoint_RealMtlsV4_AllTenTools_ScopingSanitizationOwnershipGrantsAndPostIoRevoke()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"diagspan-m42-e2e-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var pfxPath = Path.Combine(tempDir, "server.pfx");

        using var serverCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("DiagSpan M42 Server");
        var expectedServerFp = SpkiFingerprint.ComputeHex(serverCert);
        await File.WriteAllBytesAsync(pfxPath, serverCert.Export(X509ContentType.Pfx));
        using var clientCert = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("DiagSpan M42 Client");

        const string adAlpha = "CN=M42-Alpha,OU=Groups,DC=example,DC=com";
        const string adBeta = "CN=M42-Beta,OU=Groups,DC=example,DC=com";
        const string engAlphaKey = "guid:11111111111111111111111111111111";
        const string peerAlphaKey = "guid:22222222222222222222222222222222";
        const string viewerAlphaKey = "guid:33333333333333333333333333333333";
        const string engBetaKey = "guid:44444444444444444444444444444444";

        var liveUsers = new Dictionary<string, AuthenticatedUser>(StringComparer.Ordinal)
        {
            [engAlphaKey] = new AuthenticatedUser(CentralAuthProviders.Ldap, engAlphaKey, "eng.alpha", CentralRoles.Engineer) { DirectoryGroupDns = [adAlpha] },
            [peerAlphaKey] = new AuthenticatedUser(CentralAuthProviders.Ldap, peerAlphaKey, "peer.alpha", CentralRoles.Engineer) { DirectoryGroupDns = [adAlpha] },
            [viewerAlphaKey] = new AuthenticatedUser(CentralAuthProviders.Ldap, viewerAlphaKey, "viewer.alpha", CentralRoles.Viewer) { DirectoryGroupDns = [adAlpha] },
            [engBetaKey] = new AuthenticatedUser(CentralAuthProviders.Ldap, engBetaKey, "eng.beta", CentralRoles.Engineer) { DirectoryGroupDns = [adBeta] },
        };

        var stubLoginUsers = liveUsers.Values.ToDictionary(u => u.Username, StringComparer.OrdinalIgnoreCase);

        try
        {
            await using var factory = CreateFactory(
                overrides: new Dictionary<string, string?>
                {
                    ["Central:DeviceServer:Enabled"] = "true",
                    ["Central:DeviceServer:BindAddress"] = "127.0.0.1",
                    ["Central:DeviceServer:Port"] = "0",
                    ["Central:DeviceServer:CertificatePath"] = pfxPath,
                    ["Central:Diagnostics:ActionTimeoutSeconds"] = "5",
                    ["Central:Diagnostics:ActionCooldownMs"] = "0",
                },
                stubLdapUsers: stubLoginUsers,
                liveResolverOverride: async (provider, userKey, groupStore) =>
                {
                    if (provider == CentralAuthProviders.Local && userKey == AdminUser)
                    {
                        return new LiveMcpIdentityResult(
                            new AuthenticatedUser(CentralAuthProviders.Local, AdminUser, AdminUser, CentralRoles.Admin),
                            StaffAccessScope.AllDevices);
                    }

                    if (provider == CentralAuthProviders.Ldap && liveUsers.TryGetValue(userKey, out var u))
                    {
                        var allowed = await groupStore.GetAllowedGroupIdsForAdDnsAsync(u.DirectoryGroupDns, CancellationToken.None);
                        var scope = allowed.Count == 0
                            ? StaffAccessScope.Empty
                            : new StaffAccessScope(false, allowed);
                        return new LiveMcpIdentityResult(u, scope);
                    }

                    return null;
                });

            using var admin = CreateHttpsClient(factory);
            using var engAlpha = CreateHttpsClient(factory);
            using var peerAlpha = CreateHttpsClient(factory);
            using var viewerAlpha = CreateHttpsClient(factory);
            using var engBeta = CreateHttpsClient(factory);
            using var mcpClient = CreateHttpsClient(factory, handleCookies: false);

            var adminCsrf = await LoginAsync(admin, AdminUser, AdminPass, "local");
            var engAlphaCsrf = await LoginAsync(engAlpha, "eng.alpha", "pass", "ldap");
            var peerAlphaCsrf = await LoginAsync(peerAlpha, "peer.alpha", "pass", "ldap");
            var viewerAlphaCsrf = await LoginAsync(viewerAlpha, "viewer.alpha", "pass", "ldap");
            var engBetaCsrf = await LoginAsync(engBeta, "eng.beta", "pass", "ldap");

            // Enable MCP globally
            using (var enableReq = CreateApiJsonRequest(HttpMethod.Put, "/api/admin/mcp/settings", new { enabled = true, requestsPerMinute = 300 }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(enableReq)).StatusCode);

            // Create Alpha and Beta device groups
            string alphaGroupId;
            using (var gReq = CreateApiJsonRequest(HttpMethod.Post, "/api/device-groups", new { name = "Alpha", cidrs = new[] { "127.0.0.1/32" }, adGroupDns = new[] { adAlpha } }, adminCsrf))
            {
                var gResp = await admin.SendAsync(gReq);
                Assert.Equal(HttpStatusCode.OK, gResp.StatusCode);
                alphaGroupId = (await gResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString()!;
            }

            using (var gReq = CreateApiJsonRequest(HttpMethod.Post, "/api/device-groups", new { name = "Beta", cidrs = new[] { "10.200.0.0/16" }, adGroupDns = new[] { adBeta } }, adminCsrf))
                Assert.Equal(HttpStatusCode.OK, (await admin.SendAsync(gReq)).StatusCode);

            // Issue MCP tokens
            var (_, adminSecret) = await IssueTokenAsync(admin, adminCsrf, "AdminMCP", ["read", "refresh", "connectivity"]);
            var (_, engAlphaReadOnlySecret) = await IssueTokenAsync(engAlpha, engAlphaCsrf, "AlphaRO", ["read"]);
            var (engAlphaFullTokenId, engAlphaFullSecret) = await IssueTokenAsync(engAlpha, engAlphaCsrf, "AlphaFull", ["read", "refresh", "connectivity"]);
            var (_, peerAlphaSecret) = await IssueTokenAsync(peerAlpha, peerAlphaCsrf, "PeerFull", ["read", "refresh", "connectivity"]);
            var (_, viewerAlphaSecret) = await IssueTokenAsync(viewerAlpha, viewerAlphaCsrf, "ViewerRO", ["read"]);
            var (_, engBetaSecret) = await IssueTokenAsync(engBeta, engBetaCsrf, "BetaFull", ["read", "refresh", "connectivity"]);

            // Start real loopback v4 mTLS client with synthetic overview + details + refresh/connectivity handlers
            var accessor = factory.Services.GetRequiredService<IDeviceServerAccessor>();
            var mtlsPort = accessor.BoundEndPoint!.Port;
            Assert.True(mtlsPort > 0);
            var pinStore = new InMemoryServerFingerprintPinStore();
            pinStore.SavePin("127.0.0.1", mtlsPort, expectedServerFp);

            TaskCompletionSource<bool>? pauseRefreshEntered = null;
            TaskCompletionSource<bool>? releaseRefresh = null;

            var collector = new SyntheticMcpCollector(
                onBeforeCollect: async ct =>
                {
                    if (pauseRefreshEntered is not null && releaseRefresh is not null)
                    {
                        pauseRefreshEntered.TrySetResult(true);
                        await releaseRefresh.Task.WaitAsync(ct);
                    }
                });

            await using var tlsClient = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = "127.0.0.1",
                    Port = mtlsPort,
                    ClientCertificate = clientCert,
                    ClientVersion = "0.3.0-m42-test",
                    PinStore = pinStore,
                },
                collector);

            var connectTask = tlsClient.ConnectAsync();

            // Wait for pending approval, route to Alpha, and approve
            string requestId = string.Empty;
            for (var i = 0; i < 60; i++)
            {
                var dash = await (await admin.GetAsync("/api/dashboard")).Content.ReadFromJsonAsync<JsonElement>();
                if (dash.GetProperty("pending").GetArrayLength() > 0)
                {
                    requestId = dash.GetProperty("pending")[0].GetProperty("requestId").GetString()!;
                    break;
                }

                await Task.Delay(50);
            }
            Assert.False(string.IsNullOrEmpty(requestId));

            using (var routeReq = CreateApiJsonRequest(HttpMethod.Put, $"/api/approvals/{requestId}/group", new { groupId = alphaGroupId }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(routeReq)).StatusCode);
            using (var approveReq = CreateApiJsonRequest(HttpMethod.Post, $"/api/approvals/{requestId}/approve", "{}", adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(approveReq)).StatusCode);

            var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(auth.Succeeded);

            // Wait for live session with overview
            string sessionId = string.Empty;
            long generation = -1;
            for (var i = 0; i < 60; i++)
            {
                var dash = await (await engAlpha.GetAsync("/api/dashboard")).Content.ReadFromJsonAsync<JsonElement>();
                if (dash.GetProperty("sessions").GetArrayLength() > 0)
                {
                    sessionId = dash.GetProperty("sessions")[0].GetProperty("sessionId").GetString()!;
                    var diagResp = await engAlpha.GetAsync($"/api/sessions/{sessionId}/diagnostics");
                    if (diagResp.StatusCode == HttpStatusCode.OK)
                    {
                        var diagJson = await diagResp.Content.ReadFromJsonAsync<JsonElement>();
                        if (diagJson.GetProperty("overview").ValueKind == JsonValueKind.Object)
                        {
                            generation = diagJson.GetProperty("generation").GetInt64();
                            break;
                        }
                    }
                }

                await Task.Delay(50);
            }
            Assert.False(string.IsNullOrEmpty(sessionId));
            Assert.True(generation >= 0);

            // EngAlpha claims session & saves private manual work notes (MUST NEVER leak over MCP!)
            using (var claimReq = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/claim", "{}", engAlphaCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await engAlpha.SendAsync(claimReq)).StatusCode);
            using (var workReq = CreateApiJsonRequest(HttpMethod.Put, $"/api/sessions/{sessionId}/diagnostics/work", new { generation, ticket = "INC-999", notes = "TOP_SECRET_MANUAL_NOTE_NEVER_IN_MCP", revision = 0 }, engAlphaCsrf))
                Assert.Equal(HttpStatusCode.OK, (await engAlpha.SendAsync(workReq)).StatusCode);

            // === Tool 1 & 2: list_devices & list_sessions ===
            var (devErr, devText, devJson) = await CallToolAsync(mcpClient, viewerAlphaSecret, "list_devices", new { });
            Assert.False(devErr, devText);
            Assert.Single(devJson!.Value.GetProperty("devices").EnumerateArray());
            Assert.DoesNotContain("TOP_SECRET_MANUAL_NOTE_NEVER_IN_MCP", devText, StringComparison.Ordinal);

            // Cross-group Beta sees ZERO devices and ZERO sessions
            var (betaDevErr, _, betaDevJson) = await CallToolAsync(mcpClient, engBetaSecret, "list_devices", new { });
            Assert.False(betaDevErr);
            Assert.Empty(betaDevJson!.Value.GetProperty("devices").EnumerateArray());

            var (sessErr, sessText, sessJson) = await CallToolAsync(mcpClient, viewerAlphaSecret, "list_sessions", new { });
            Assert.False(sessErr, sessText);
            var sessItem = Assert.Single(sessJson!.Value.GetProperty("sessions").EnumerateArray());
            Assert.Equal(sessionId, sessItem.GetProperty("sessionId").GetString());
            Assert.Equal(generation, sessItem.GetProperty("generation").GetInt64());

            // === Tools 3..8: passive reads (sanitized, bounded, NO notes, NO command lines, NO SecurityEvents) ===
            var (ovErr, ovText, _) = await CallToolAsync(mcpClient, viewerAlphaSecret, "get_device_overview", new { sessionId });
            Assert.False(ovErr, ovText);
            Assert.Contains("Windows 11 Enterprise", ovText, StringComparison.Ordinal);
            Assert.DoesNotContain("TOP_SECRET_MANUAL_NOTE_NEVER_IN_MCP", ovText, StringComparison.Ordinal);
            Assert.DoesNotContain("SHOULD_NOT_LEAK_VIA_MCP", ovText, StringComparison.Ordinal);
            Assert.DoesNotContain("SECRET_SECURITY_EVENT_MUST_NEVER_LEAK", ovText, StringComparison.Ordinal);

            var (sysErr, sysText, _) = await CallToolAsync(mcpClient, viewerAlphaSecret, "get_system_info", new { sessionId });
            Assert.False(sysErr, sysText);
            Assert.DoesNotContain("SHOULD_NOT_LEAK_VIA_MCP", sysText, StringComparison.Ordinal);

            var (netErr, netText, _) = await CallToolAsync(mcpClient, viewerAlphaSecret, "get_network_info", new { sessionId });
            Assert.False(netErr, netText);
            Assert.Contains("Ethernet0", netText, StringComparison.Ordinal);

            var (procErr, procText, _) = await CallToolAsync(mcpClient, viewerAlphaSecret, "list_processes", new { sessionId });
            Assert.False(procErr, procText);
            Assert.Contains("diag-worker.exe", procText, StringComparison.Ordinal);
            Assert.DoesNotContain("SHOULD_NOT_LEAK_VIA_MCP", procText, StringComparison.Ordinal);
            Assert.DoesNotContain("sanitizedArguments", procText, StringComparison.OrdinalIgnoreCase);

            var (svcErr, svcText, _) = await CallToolAsync(mcpClient, viewerAlphaSecret, "list_services", new { sessionId });
            Assert.False(svcErr, svcText);
            Assert.Contains("DiagSpanSvc", svcText, StringComparison.Ordinal);

            var (evErr, evText, _) = await CallToolAsync(mcpClient, viewerAlphaSecret, "get_event_logs", new { sessionId });
            Assert.False(evErr, evText);
            Assert.Contains("Synthetic system event", evText, StringComparison.Ordinal);
            Assert.DoesNotContain("SECRET_SECURITY_EVENT_MUST_NEVER_LEAK", evText, StringComparison.Ordinal);
            Assert.DoesNotContain("Security", evText, StringComparison.Ordinal);

            // Cross-group Beta DENIED on direct sessionId reads
            var (betaReadErr, _, _) = await CallToolAsync(mcpClient, engBetaSecret, "get_device_overview", new { sessionId });
            Assert.True(betaReadErr);

            // === Tools 9 & 10: refresh_diagnostics & check_connectivity ===
            // Denied for read-only token, viewer, peer non-owner, and unclaimed admin!
            Assert.True((await CallToolAsync(mcpClient, engAlphaReadOnlySecret, "refresh_diagnostics", new { sessionId, generation })).IsError);
            Assert.True((await CallToolAsync(mcpClient, viewerAlphaSecret, "refresh_diagnostics", new { sessionId, generation })).IsError);
            Assert.True((await CallToolAsync(mcpClient, peerAlphaSecret, "refresh_diagnostics", new { sessionId, generation })).IsError);
            Assert.True((await CallToolAsync(mcpClient, adminSecret, "refresh_diagnostics", new { sessionId, generation })).IsError);

            // Stale generation denied
            Assert.True((await CallToolAsync(mcpClient, engAlphaFullSecret, "refresh_diagnostics", new { sessionId, generation = generation + 99 })).IsError);

            // Unrestricted host / invalid method denied on check_connectivity
            Assert.True((await CallToolAsync(mcpClient, engAlphaFullSecret, "check_connectivity", new { sessionId, generation, alias = "8.8.8.8", method = "icmp" })).IsError);
            Assert.True((await CallToolAsync(mcpClient, engAlphaFullSecret, "check_connectivity", new { sessionId, generation, alias = "dns-local", method = "http" })).IsError);

            // Claim owner with proper scopes SUCCEEDS on refresh_diagnostics & check_connectivity!
            var (refErr, refText, _) = await CallToolAsync(mcpClient, engAlphaFullSecret, "refresh_diagnostics", new { sessionId, generation });
            Assert.False(refErr, refText);
            Assert.DoesNotContain("TOP_SECRET_MANUAL_NOTE_NEVER_IN_MCP", refText, StringComparison.Ordinal);
            Assert.DoesNotContain("SHOULD_NOT_LEAK_VIA_MCP", refText, StringComparison.Ordinal);

            var (chkErr, chkText, chkJson) = await CallToolAsync(mcpClient, engAlphaFullSecret, "check_connectivity", new { sessionId, generation, alias = "dns-local", method = "dns" });
            Assert.False(chkErr, chkText);
            Assert.Equal("dns-local", chkJson!.Value.GetProperty("alias").GetString());
            Assert.Equal("dns", chkJson.Value.GetProperty("method").GetString());
            Assert.True(chkJson.Value.GetProperty("success").GetBoolean());

            // Live role demotion to viewer IMMEDIATELY blocks refresh_diagnostics on EXISTING token!
            liveUsers[engAlphaKey] = liveUsers[engAlphaKey] with { Role = CentralRoles.Viewer };
            Assert.True((await CallToolAsync(mcpClient, engAlphaFullSecret, "refresh_diagnostics", new { sessionId, generation })).IsError);
            liveUsers[engAlphaKey] = liveUsers[engAlphaKey] with { Role = CentralRoles.Engineer };

            // Post-I/O token revocation check: revoke token mid-flight -> MUST fail closed without leaking result!
            pauseRefreshEntered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            releaseRefresh = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

            var inflightRefreshTask = CallToolAsync(mcpClient, engAlphaFullSecret, "refresh_diagnostics", new { sessionId, generation });
            await pauseRefreshEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

            using (var revokeReq = CreateApiJsonRequest(HttpMethod.Post, $"/api/mcp/tokens/{engAlphaFullTokenId}/revoke", "{}", engAlphaCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await engAlpha.SendAsync(revokeReq)).StatusCode);

            releaseRefresh.TrySetResult(true);
            var (postRevokeErr, postRevokeText, _) = await inflightRefreshTask;
            Assert.True(postRevokeErr);
            Assert.DoesNotContain("Windows 11 Enterprise", postRevokeText, StringComparison.Ordinal);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }
    }

    private sealed class SyntheticMcpCollector(Func<CancellationToken, Task> onBeforeCollect)
        : ISystemOverviewCollector, IEndpointChecks
    {
        private int _seq;

        public async Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken)
        {
            var seq = Interlocked.Increment(ref _seq);
            await onBeforeCollect(cancellationToken);

            var now = DateTimeOffset.UtcNow;
            return new SystemOverview
            {
                DeviceId = deviceId,
                ClientVersion = "0.3.0-m42-test",
                ComputerName = OverviewField<string>.FromValue("M42-WORKSTATION"),
                WindowsVersion = OverviewField<string>.FromValue("Windows 11 Enterprise"),
                WindowsBuild = OverviewField<string>.FromValue($"26100.{seq}"),
                OsArchitecture = OverviewField<string>.FromValue("X64"),
                Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(10 + seq)),
                CollectedAtUtc = now,
                Details = new DiagnosticDetails
                {
                    Scopes = DiagnosticScopes.Identity
                        | DiagnosticScopes.SystemInfo
                        | DiagnosticScopes.Network
                        | DiagnosticScopes.Events
                        | DiagnosticScopes.Refresh
                        | DiagnosticScopes.Connectivity
                        | DiagnosticScopes.SecurityEvents
                        | DiagnosticScopes.ProcessArguments,
                    DomainName = "lab.invalid",
                    LastBootTime = DateTimeOffset.Parse("2026-12-27T12:00:00Z"),
                    ProbeAliases = ["dns-local", "gateway-tcp"],
                    SystemInfo = new SystemDetails
                    {
                        Processes =
                        [
                            new ProcessDetail
                            {
                                Pid = 4242,
                                Name = "diag-worker.exe",
                                CpuPercent = 4.5,
                                WorkingSetBytes = 64_000_000,
                                SanitizedArguments = "--secret-flag=SHOULD_NOT_LEAK_VIA_MCP",
                            },
                        ],
                        Services =
                        [
                            new ServiceDetail { Name = "DiagSpanSvc", DisplayName = "DiagSpan Agent", Status = "Running", StartType = "Automatic" },
                        ],
                        Cpu = new CpuDetails { UsagePercent = 12.5, LogicalProcessorCount = 8 },
                        Memory = new MemoryDetails { TotalBytes = 16_000_000_000, AvailableBytes = 8_000_000_000 },
                    },
                    Network = new NetworkDetails
                    {
                        Adapters =
                        [
                            new NetworkAdapterDetail { Name = "Ethernet0", Status = "Up", Ipv4Address = "10.0.0.50", LinkSpeedMbps = 1000 },
                        ],
                    },
                    Events =
                    [
                        new DiagnosticEvent("System", 101, DateTimeOffset.Parse("2026-12-27T21:00:00Z"), "Service Control Manager", "Error", 7031, "Synthetic system event"),
                    ],
                    SecurityEvents =
                    [
                        new DiagnosticEvent("Security", 999, DateTimeOffset.Parse("2026-12-27T21:01:00Z"), "Microsoft-Windows-Security-Auditing", "Information", 4624, "SECRET_SECURITY_EVENT_MUST_NEVER_LEAK"),
                    ],
                },
            };
        }

        public Task<ProbeResult[]> CheckAsync(string[] targets, string[] methods, CancellationToken cancellationToken)
        {
            var results = new List<ProbeResult>();
            foreach (var t in targets)
            {
                foreach (var m in methods)
                {
                    results.Add(new ProbeResult(t, m.ToUpperInvariant(), true, 7, null, DateTimeOffset.UtcNow));
                }
            }

            return Task.FromResult(results.ToArray());
        }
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

    private sealed class DelegateLiveMcpIdentityResolver(
        Func<string, string, IDeviceGroupStore, Task<LiveMcpIdentityResult?>> fn,
        IDeviceGroupStore groupStore) : ILiveMcpIdentityResolver
    {
        public Task<LiveMcpIdentityResult?> ResolveAsync(string provider, string userKey, CancellationToken ct) =>
            fn(provider, userKey, groupStore);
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
