using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DiagSpan.Central.Devices;
using DiagSpan.Central.Diagnostics;
using DiagSpan.Central.Mcp;
using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;
using DiagSpan.Central.Security;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Security;
using DiagSpan.Core.Storage;
using DiagSpan.Core.Transport;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace DiagSpan.Central.Tests;

public sealed class M42ReviewFixesTests
{
    private const string AdminUser = "rev-admin";
    private const string AdminPass = "Rev-Admin-Pass-2026!";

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
        string[] scopes)
    {
        using var req = CreateApiJsonRequest(
            HttpMethod.Post,
            "/api/mcp/tokens",
            new { name, expiresInDays = 30, scopes },
            csrf);
        var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        var body = await resp.Content.ReadFromJsonAsync<JsonElement>();
        return (
            body.GetProperty("token").GetProperty("id").GetString()!,
            body.GetProperty("secret").GetString()!);
    }

    private static async Task<(HttpStatusCode Status, string RawBody)> SendMcpPostAsync(
        HttpClient client,
        string bearerSecret,
        object payload)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, "/mcp");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerSecret);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        req.Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
        using var resp = await client.SendAsync(req);
        return (resp.StatusCode, await resp.Content.ReadAsStringAsync());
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
        var (status, raw) = await SendMcpPostAsync(
            client,
            bearerSecret,
            new
            {
                jsonrpc = "2.0",
                id = 1,
                method = "tools/call",
                @params = new { name = toolName, arguments },
            });
        Assert.Equal(HttpStatusCode.OK, status);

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

        return (isError, text, parsed);
    }

    private static async Task<bool> IsMutationGateCurrentlyHeldAsync(CentralMutationGate gate)
    {
        using var probeCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(25));
        try
        {
            using var _ = await gate.AcquireAsync(probeCts.Token);
            return false;
        }
        catch (OperationCanceledException)
        {
            return true;
        }
    }

    [Fact]
    public async Task Fix1And3_AtomicWorkUnderGate_NoLdapUnderGate_AndConcurrentListPassiveRecheck()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"diagspan-m42-rev1-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var pfxPath = Path.Combine(tempDir, "server.pfx");

        using var serverCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("DiagSpan Rev Server");
        var expectedServerFp = SpkiFingerprint.ComputeHex(serverCert);
        await File.WriteAllBytesAsync(pfxPath, serverCert.Export(X509ContentType.Pfx));
        using var clientCert = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("DiagSpan Rev Client");

        const string adAlpha = "CN=Rev-Alpha,OU=Groups,DC=example,DC=com";
        const string engKey = "guid:aaaa1111bbbb2222cccc3333dddd4444";
        var liveEng = new AuthenticatedUser(CentralAuthProviders.Ldap, engKey, "eng.rev", CentralRoles.Engineer)
        {
            DirectoryGroupDns = [adAlpha],
        };

        var workReadGateStates = new List<(string SessionId, bool GateHeld)>();
        var ldapCallGateStates = new List<bool>();

        try
        {
            await using var factory = new WebApplicationFactory<Program>()
                .WithWebHostBuilder(builder =>
                {
                    builder.UseEnvironment("Testing");
                    builder.ConfigureAppConfiguration((_, cfg) => cfg.AddInMemoryCollection(new Dictionary<string, string?>
                    {
                        ["Central:Storage:UseInMemoryForTesting"] = "true",
                        ["Central:LocalAdmin:Username"] = AdminUser,
                        ["Central:LocalAdmin:PasswordHash"] = CreateHash(AdminUser, AdminPass),
                        ["Central:RateLimit:LoginPermitLimit"] = "100",
                        ["Central:RateLimit:LoginWindowSeconds"] = "60",
                        ["Central:DeviceServer:Enabled"] = "true",
                        ["Central:DeviceServer:BindAddress"] = "127.0.0.1",
                        ["Central:DeviceServer:Port"] = "0",
                        ["Central:DeviceServer:CertificatePath"] = pfxPath,
                        ["Central:Diagnostics:ActionTimeoutSeconds"] = "5",
                        ["Central:Diagnostics:ActionCooldownMs"] = "0",
                    }));
                    builder.ConfigureServices(services =>
                    {
                        var existingLdap = services.FirstOrDefault(d => d.ImplementationType == typeof(LdapAuthProvider));
                        if (existingLdap is not null) services.Remove(existingLdap);
                        services.AddSingleton<IAuthProvider>(new StubLdapProvider(new Dictionary<string, AuthenticatedUser>(StringComparer.OrdinalIgnoreCase)
                        {
                            ["eng.rev"] = liveEng,
                        }));

                        var existingWork = services.FirstOrDefault(d => d.ServiceType == typeof(ISessionWorkStore));
                        if (existingWork is not null) services.Remove(existingWork);
                        services.AddSingleton<ISessionWorkStore>(sp => new GateObservingWorkStore(
                            sp.GetRequiredService<InMemorySessionWorkStore>(),
                            sp.GetRequiredService<CentralMutationGate>(),
                            (sid, held) => { lock (workReadGateStates) { workReadGateStates.Add((sid, held)); } }));

                        var existingLive = services.FirstOrDefault(d => d.ServiceType == typeof(ILiveMcpIdentityResolver));
                        if (existingLive is not null) services.Remove(existingLive);
                        services.AddSingleton<ILiveMcpIdentityResolver>(sp => new GateObservingLiveResolver(
                            sp.GetRequiredService<CentralMutationGate>(),
                            sp.GetRequiredService<IDeviceGroupStore>(),
                            liveEng,
                            held => { lock (ldapCallGateStates) { ldapCallGateStates.Add(held); } }));
                    });
                });

            using var admin = CreateHttpsClient(factory);
            using var eng = CreateHttpsClient(factory);
            using var mcpClient = CreateHttpsClient(factory, handleCookies: false);

            var adminCsrf = await LoginAsync(admin, AdminUser, AdminPass, "local");
            var engCsrf = await LoginAsync(eng, "eng.rev", "pass", "ldap");

            using (var enableReq = CreateApiJsonRequest(HttpMethod.Put, "/api/admin/mcp/settings", new { enabled = true, requestsPerMinute = 300 }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(enableReq)).StatusCode);

            string alphaGroupId;
            using (var gReq = CreateApiJsonRequest(HttpMethod.Post, "/api/device-groups", new { name = "RevAlpha", cidrs = Array.Empty<string>(), adGroupDns = new[] { adAlpha } }, adminCsrf))
                alphaGroupId = (await (await admin.SendAsync(gReq)).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString()!;

            var (engTokenId, engSecret) = await IssueTokenAsync(eng, engCsrf, "EngCLI", ["read", "refresh", "connectivity"]);

            // Connect real v4 mTLS client
            var accessor = factory.Services.GetRequiredService<IDeviceServerAccessor>();
            var mtlsPort = accessor.BoundEndPoint!.Port;
            var pinStore = new InMemoryServerFingerprintPinStore();
            pinStore.SavePin("127.0.0.1", mtlsPort, expectedServerFp);

            await using var tlsClient = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = "127.0.0.1",
                    Port = mtlsPort,
                    ClientCertificate = clientCert,
                    ClientVersion = "0.3.0-rev",
                    PinStore = pinStore,
                },
                new MinimalSyntheticCollector());

            var connectTask = tlsClient.ConnectAsync();

            string reqId = string.Empty;
            for (var i = 0; i < 60; i++)
            {
                var dash = await (await admin.GetAsync("/api/dashboard")).Content.ReadFromJsonAsync<JsonElement>();
                if (dash.GetProperty("pending").GetArrayLength() > 0)
                {
                    reqId = dash.GetProperty("pending")[0].GetProperty("requestId").GetString()!;
                    break;
                }

                await Task.Delay(50);
            }

            using (var route = CreateApiJsonRequest(HttpMethod.Put, $"/api/approvals/{reqId}/group", new { groupId = alphaGroupId }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(route)).StatusCode);
            using (var approve = CreateApiJsonRequest(HttpMethod.Post, $"/api/approvals/{reqId}/approve", "{}", adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(approve)).StatusCode);
            Assert.True((await connectTask.WaitAsync(TimeSpan.FromSeconds(5))).Succeeded);

            string sessionId = string.Empty;
            long generation = -1;
            for (var i = 0; i < 60; i++)
            {
                var dash = await (await eng.GetAsync("/api/dashboard")).Content.ReadFromJsonAsync<JsonElement>();
                if (dash.GetProperty("sessions").GetArrayLength() > 0)
                {
                    sessionId = dash.GetProperty("sessions")[0].GetProperty("sessionId").GetString()!;
                    var diagResp = await eng.GetAsync($"/api/sessions/{sessionId}/diagnostics");
                    if (diagResp.StatusCode == HttpStatusCode.OK)
                    {
                        var j = await diagResp.Content.ReadFromJsonAsync<JsonElement>();
                        if (j.GetProperty("overview").ValueKind == JsonValueKind.Object)
                        {
                            generation = j.GetProperty("generation").GetInt64();
                            break;
                        }
                    }
                }

                await Task.Delay(50);
            }

            using (var claim = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/claim", "{}", engCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await eng.SendAsync(claim)).StatusCode);

            // (1) Web GET diagnostics & POST refresh MUST read workStore.GetAsync WHILE CentralMutationGate is held!
            lock (workReadGateStates) { workReadGateStates.Clear(); }
            Assert.Equal(HttpStatusCode.OK, (await eng.GetAsync($"/api/sessions/{sessionId}/diagnostics")).StatusCode);
            using (var refreshReq = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/diagnostics/refresh", new { generation }, engCsrf))
                Assert.Equal(HttpStatusCode.OK, (await eng.SendAsync(refreshReq)).StatusCode);

            lock (workReadGateStates)
            {
                Assert.Equal(2, workReadGateStates.Count);
                Assert.All(workReadGateStates, entry =>
                {
                    Assert.Equal(sessionId, entry.SessionId);
                    Assert.True(entry.GateHeld, "Web diagnostics GET and refresh must fetch session work atomically under CentralMutationGate.");
                });
            }

            // (1) MCP passive read & refresh MUST NEVER read workStore, and (3) LDAP MUST NEVER run while CentralMutationGate is held!
            lock (workReadGateStates) { workReadGateStates.Clear(); }
            lock (ldapCallGateStates) { ldapCallGateStates.Clear(); }

            var (ovErr, ovText, _) = await CallToolAsync(mcpClient, engSecret, "get_device_overview", new { sessionId });
            Assert.False(ovErr, ovText);
            var (refErr, refText, _) = await CallToolAsync(mcpClient, engSecret, "refresh_diagnostics", new { sessionId, generation });
            Assert.False(refErr, refText);

            lock (workReadGateStates)
            {
                Assert.Empty(workReadGateStates);
            }

            lock (ldapCallGateStates)
            {
                Assert.NotEmpty(ldapCallGateStates);
                Assert.All(ldapCallGateStates, held =>
                    Assert.False(held, "External live LDAP identity resolution must NEVER execute while holding CentralMutationGate."));
            }

            // (3) Concurrent policy/token revocation while list_devices & get_device_overview wait on CentralMutationGate MUST be enforced!
            var gate = factory.Services.GetRequiredService<CentralMutationGate>();
            var mcpStore = factory.Services.GetRequiredService<IMcpStore>();

            Task<(bool IsError, string Text, JsonElement? JsonPayload)> queuedListTask;
            Task<(bool IsError, string Text, JsonElement? JsonPayload)> queuedPassiveTask;
            using (await gate.AcquireAsync(CancellationToken.None))
            {
                queuedListTask = CallToolAsync(mcpClient, engSecret, "list_devices", new { });
                queuedPassiveTask = CallToolAsync(mcpClient, engSecret, "get_device_overview", new { sessionId });

                // Wait briefly so both requests clear middleware (which uses pre-revoke token) and queue on CentralMutationGate
                await Task.Delay(150);

                // Revoke the token directly in store while gate is held (simulating concurrent revoke mutation)
                await mcpStore.RevokeTokenAsync(engTokenId, requiredOwnerUserId: null, DateTimeOffset.UtcNow, CancellationToken.None);
            }

            var listAfterRevoke = await queuedListTask;
            var passiveAfterRevoke = await queuedPassiveTask;
            Assert.True(listAfterRevoke.IsError, "list_devices must recheck token/policy under CentralMutationGate and deny concurrently revoked tokens.");
            Assert.True(passiveAfterRevoke.IsError, "get_device_overview must recheck token/policy under CentralMutationGate and deny concurrently revoked tokens.");
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }
    }

    [Fact]
    public async Task Fix2And4_PaginationOnListTools_AndActiveToolAnnotationsReadOnlyFalse()
    {
        const string adAlpha = "CN=Page-Alpha,OU=Groups,DC=example,DC=com";
        const string adBeta = "CN=Page-Beta,OU=Groups,DC=example,DC=com";
        const string engKey = "guid:12121212121212121212121212121212";
        var liveEng = new AuthenticatedUser(CentralAuthProviders.Ldap, engKey, "eng.page", CentralRoles.Engineer)
        {
            DirectoryGroupDns = [adAlpha],
        };

        await using var factory = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseEnvironment("Testing");
                builder.ConfigureAppConfiguration((_, cfg) => cfg.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Central:Storage:UseInMemoryForTesting"] = "true",
                    ["Central:LocalAdmin:Username"] = AdminUser,
                    ["Central:LocalAdmin:PasswordHash"] = CreateHash(AdminUser, AdminPass),
                    ["Central:RateLimit:LoginPermitLimit"] = "100",
                    ["Central:RateLimit:LoginWindowSeconds"] = "60",
                    ["Central:DeviceServer:Enabled"] = "false",
                }));
                builder.ConfigureServices(services =>
                {
                    var existingLdap = services.FirstOrDefault(d => d.ImplementationType == typeof(LdapAuthProvider));
                    if (existingLdap is not null) services.Remove(existingLdap);
                    services.AddSingleton<IAuthProvider>(new StubLdapProvider(new Dictionary<string, AuthenticatedUser>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["eng.page"] = liveEng,
                    }));

                    var existingLive = services.FirstOrDefault(d => d.ServiceType == typeof(ILiveMcpIdentityResolver));
                    if (existingLive is not null) services.Remove(existingLive);
                    services.AddSingleton<ILiveMcpIdentityResolver>(sp => new GateObservingLiveResolver(
                        sp.GetRequiredService<CentralMutationGate>(),
                        sp.GetRequiredService<IDeviceGroupStore>(),
                        liveEng,
                        _ => { }));
                });
            });

        using var admin = CreateHttpsClient(factory);
        using var eng = CreateHttpsClient(factory);
        using var mcpClient = CreateHttpsClient(factory, handleCookies: false);

        var adminCsrf = await LoginAsync(admin, AdminUser, AdminPass, "local");
        var engCsrf = await LoginAsync(eng, "eng.page", "pass", "ldap");

        using (var enableReq = CreateApiJsonRequest(HttpMethod.Put, "/api/admin/mcp/settings", new { enabled = true, requestsPerMinute = 300 }, adminCsrf))
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(enableReq)).StatusCode);

        string alphaId;
        string betaId;
        using (var g1 = CreateApiJsonRequest(HttpMethod.Post, "/api/device-groups", new { name = "PageAlpha", cidrs = Array.Empty<string>(), adGroupDns = new[] { adAlpha } }, adminCsrf))
            alphaId = (await (await admin.SendAsync(g1)).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString()!;
        using (var g2 = CreateApiJsonRequest(HttpMethod.Post, "/api/device-groups", new { name = "PageBeta", cidrs = Array.Empty<string>(), adGroupDns = new[] { adBeta } }, adminCsrf))
            betaId = (await (await admin.SendAsync(g2)).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString()!;

        // Seed 215 Alpha devices + 35 Beta devices (250 total) -> scope BEFORE page must yield 215 total across 2 pages!
        var trustedStore = factory.Services.GetRequiredService<ITrustedDeviceStore>();
        var groupStore = factory.Services.GetRequiredService<IDeviceGroupStore>();
        var now = DateTimeOffset.Parse("2026-12-27T23:00:00Z");

        for (var i = 0; i < 215; i++)
        {
            var key = $"a{i:x63}";
            trustedStore.UpsertApprovedDevice(key, $"ALPHA-{i:D3}", "10.0.1.1", "0.3.0", now);
            await groupStore.SetDeviceGroupAsync(key, alphaId, now, CancellationToken.None);
        }

        for (var i = 0; i < 35; i++)
        {
            var key = $"b{i:x63}";
            trustedStore.UpsertApprovedDevice(key, $"BETA-{i:D3}", "10.0.2.1", "0.3.0", now);
            await groupStore.SetDeviceGroupAsync(key, betaId, now, CancellationToken.None);
        }

        var (_, engSecret) = await IssueTokenAsync(eng, engCsrf, "PageCLI", ["read", "refresh", "connectivity"]);

        // (4) Verify active tool annotations: refresh_diagnostics & check_connectivity MUST have readOnlyHint == false!
        var (listStatus, listRaw) = await SendMcpPostAsync(mcpClient, engSecret, new { jsonrpc = "2.0", id = 1, method = "tools/list", @params = new { } });
        Assert.Equal(HttpStatusCode.OK, listStatus);
        using (var listDoc = JsonDocument.Parse(ExtractJsonRpcBody(listRaw)))
        {
            var byName = listDoc.RootElement.GetProperty("result").GetProperty("tools")
                .EnumerateArray()
                .ToDictionary(t => t.GetProperty("name").GetString()!, StringComparer.Ordinal);

            var refAnn = byName["refresh_diagnostics"].GetProperty("annotations");
            Assert.False(refAnn.GetProperty("readOnlyHint").GetBoolean());
            Assert.False(refAnn.GetProperty("destructiveHint").GetBoolean());
            Assert.False(refAnn.GetProperty("idempotentHint").GetBoolean());

            var chkAnn = byName["check_connectivity"].GetProperty("annotations");
            Assert.False(chkAnn.GetProperty("readOnlyHint").GetBoolean());
            Assert.False(chkAnn.GetProperty("destructiveHint").GetBoolean());
            Assert.False(chkAnn.GetProperty("idempotentHint").GetBoolean());
            Assert.True(chkAnn.GetProperty("openWorldHint").GetBoolean());

            var devAnn = byName["list_devices"].GetProperty("annotations");
            Assert.True(devAnn.GetProperty("readOnlyHint").GetBoolean());
            Assert.False(devAnn.GetProperty("destructiveHint").GetBoolean());
            Assert.True(devAnn.GetProperty("idempotentHint").GetBoolean());
        }

        // (2) Paginate list_devices across all 215 scoped Alpha devices (never seeing Beta)
        var (p1Err, p1Text, p1Json) = await CallToolAsync(mcpClient, engSecret, "list_devices", new { });
        Assert.False(p1Err, p1Text);
        Assert.Equal(0, p1Json!.Value.GetProperty("offset").GetInt32());
        Assert.Equal(200, p1Json.Value.GetProperty("limit").GetInt32());
        Assert.Equal(215, p1Json.Value.GetProperty("totalCount").GetInt32());
        Assert.True(p1Json.Value.GetProperty("truncated").GetBoolean());
        Assert.Equal(200, p1Json.Value.GetProperty("nextOffset").GetInt32());
        var page1Ids = p1Json.Value.GetProperty("devices").EnumerateArray().Select(d => d.GetProperty("deviceId").GetString()!).ToList();
        Assert.Equal(200, page1Ids.Count);

        var (p2Err, p2Text, p2Json) = await CallToolAsync(mcpClient, engSecret, "list_devices", new { offset = 200, limit = 200 });
        Assert.False(p2Err, p2Text);
        Assert.Equal(200, p2Json!.Value.GetProperty("offset").GetInt32());
        Assert.Equal(215, p2Json.Value.GetProperty("totalCount").GetInt32());
        Assert.False(p2Json.Value.GetProperty("truncated").GetBoolean());
        Assert.Equal(JsonValueKind.Null, p2Json.Value.GetProperty("nextOffset").ValueKind);
        var page2Ids = p2Json.Value.GetProperty("devices").EnumerateArray().Select(d => d.GetProperty("deviceId").GetString()!).ToList();
        Assert.Equal(15, page2Ids.Count);

        var combined = page1Ids.Concat(page2Ids).ToList();
        Assert.Equal(215, combined.Distinct(StringComparer.Ordinal).Count());
        Assert.All(combined, id => Assert.StartsWith("a", id, StringComparison.Ordinal));
        Assert.Equal(combined.OrderBy(static x => x, StringComparer.Ordinal).ToList(), combined);

        // Invalid offset/limit rejected on both list_devices and list_sessions
        Assert.True((await CallToolAsync(mcpClient, engSecret, "list_devices", new { offset = -1 })).IsError);
        Assert.True((await CallToolAsync(mcpClient, engSecret, "list_devices", new { limit = 0 })).IsError);
        Assert.True((await CallToolAsync(mcpClient, engSecret, "list_devices", new { limit = 201 })).IsError);
        Assert.True((await CallToolAsync(mcpClient, engSecret, "list_sessions", new { offset = -1 })).IsError);
        Assert.True((await CallToolAsync(mcpClient, engSecret, "list_sessions", new { limit = 201 })).IsError);

        var (sessErr, sessText, sessJson) = await CallToolAsync(mcpClient, engSecret, "list_sessions", new { offset = 0, limit = 10 });
        Assert.False(sessErr, sessText);
        Assert.Equal(0, sessJson!.Value.GetProperty("offset").GetInt32());
        Assert.Equal(10, sessJson.Value.GetProperty("limit").GetInt32());
        Assert.Equal(0, sessJson.Value.GetProperty("totalCount").GetInt32());
        Assert.Equal(JsonValueKind.Null, sessJson.Value.GetProperty("nextOffset").ValueKind);
    }

    [Fact]
    public async Task Fix3And4_RateLimitRunsBeforeLiveLdap_AndMalformedUacFailsClosed()
    {
        // (3) Rate limit check MUST run BEFORE expensive live LDAP resolution!
        var clock = new TestClock(DateTimeOffset.Parse("2026-12-27T23:00:00Z"));
        var store = new InMemoryMcpStore();
        await store.UpdateSettingsAsync(true, requestsPerMinute: 1, clock.GetUtcNow(), CancellationToken.None);

        var user = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:0123456789abcdef0123456789abcdef", "eng.rl", CentralRoles.Engineer);
        var mcpUser = await store.EnsureUserAsync(user.Provider, user.UserKey, user.Username, clock.GetUtcNow(), CancellationToken.None);
        var (secret, digest) = McpTokenSecretHelper.GenerateSecret();
        await store.CreateTokenAsync(mcpUser.UserId, "RL", digest, [McpTokenScopes.Read], clock.GetUtcNow(), clock.GetUtcNow().AddDays(1), CancellationToken.None);

        var resolveCount = 0;
        var countingResolver = new CountingLiveResolver(() =>
        {
            Interlocked.Increment(ref resolveCount);
            return new LiveMcpIdentityResult(user, StaffAccessScope.Empty);
        });

        var groupStore = new InMemoryDeviceGroupStore(new InMemorySessionOwnershipStore(), new InMemorySessionWorkStore());
        var auth = new McpBearerAuthenticator(store, groupStore, countingResolver, new McpTokenRateLimiter(clock), clock);
        Assert.Equal(McpAuthStatus.Succeeded, (await auth.AuthenticateAsync(secret, CancellationToken.None)).Status);
        Assert.Equal(1, resolveCount);

        // 2nd request hits 429 WITHOUT invoking expensive live LDAP resolver!
        Assert.Equal(McpAuthStatus.RateLimited, (await auth.AuthenticateAsync(secret, CancellationToken.None)).Status);
        Assert.Equal(1, resolveCount);

        // (4) Malformed UAC & missing UAC for AD GUID identities MUST fail closed; non-AD DN without UAC allowed
        Assert.True(LdapAuthProvider.IsAccountDisabled("not-a-number"));
        Assert.True(LdapAuthProvider.IsAccountDisabled("-5"));
        Assert.True(LdapAuthProvider.IsAccountDisabled("514"));
        Assert.False(LdapAuthProvider.IsAccountDisabled("512"));

        Assert.True(LdapAuthProvider.IsAccountEnabledForLiveCheck("512", isGuidIdentity: true));
        Assert.False(LdapAuthProvider.IsAccountEnabledForLiveCheck("514", isGuidIdentity: true));
        Assert.False(LdapAuthProvider.IsAccountEnabledForLiveCheck(null, isGuidIdentity: true));
        Assert.False(LdapAuthProvider.IsAccountEnabledForLiveCheck("", isGuidIdentity: true));
        Assert.False(LdapAuthProvider.IsAccountEnabledForLiveCheck("corrupt", isGuidIdentity: true));

        Assert.True(LdapAuthProvider.IsAccountEnabledForLiveCheck(null, isGuidIdentity: false));
        Assert.True(LdapAuthProvider.IsAccountEnabledForLiveCheck("512", isGuidIdentity: false));
        Assert.False(LdapAuthProvider.IsAccountEnabledForLiveCheck("514", isGuidIdentity: false));
        Assert.False(LdapAuthProvider.IsAccountEnabledForLiveCheck("corrupt", isGuidIdentity: false));

        // (4) DN fallback lookup MUST stay strictly within configured SearchBaseDn
        Assert.True(LdapAuthProvider.IsDnWithinSearchBase("cn=alice,ou=staff,dc=example,dc=com", "ou=staff,dc=example,dc=com"));
        Assert.True(LdapAuthProvider.IsDnWithinSearchBase("cn=alice,ou=staff,dc=example,dc=com", "dc=example,dc=com"));
        Assert.True(LdapAuthProvider.IsDnWithinSearchBase("cn=Doe\\, Jane, ou=staff, dc=example, dc=com", "OU=Staff,DC=example,DC=com"));
        Assert.False(LdapAuthProvider.IsDnWithinSearchBase("cn=alice,ou=evil-staff,dc=example,dc=com", "ou=staff,dc=example,dc=com"));
        Assert.False(LdapAuthProvider.IsDnWithinSearchBase("cn=alice,dc=other,dc=com", "dc=example,dc=com"));
        Assert.False(LdapAuthProvider.IsDnWithinSearchBase("", "dc=example,dc=com"));
        Assert.False(LdapAuthProvider.IsDnWithinSearchBase("not-a-dn", "dc=example,dc=com"));
    }

    private sealed class TestClock(DateTimeOffset initialUtc) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => initialUtc;
    }

    private sealed class CountingLiveResolver(Func<LiveMcpIdentityResult?> fn) : ILiveMcpIdentityResolver
    {
        public Task<LiveMcpIdentityResult?> ResolveAsync(string provider, string userKey, CancellationToken ct) =>
            Task.FromResult(fn());
    }

    private sealed class StubLdapProvider(IReadOnlyDictionary<string, AuthenticatedUser> users) : IAuthProvider
    {
        public string ProviderName => CentralAuthProviders.Ldap;
        public Task<AuthenticatedUser?> AuthenticateAsync(string username, string password, CancellationToken ct) =>
            Task.FromResult(users.TryGetValue(username, out var user) && !string.IsNullOrEmpty(password) ? user : null);
    }

    private sealed class GateObservingWorkStore(
        ISessionWorkStore inner,
        CentralMutationGate gate,
        Action<string, bool> onGet) : ISessionWorkStore
    {
        public async Task<SessionWorkDto> GetAsync(string sessionId, CancellationToken ct)
        {
            var held = await IsMutationGateCurrentlyHeldAsync(gate);
            onGet(sessionId, held);
            return await inner.GetAsync(sessionId, ct);
        }

        public Task<(bool Succeeded, SessionWorkDto? Work)> TrySaveAsync(
            string sessionId, string ticket, string notes, int expectedRevision, string updatedBy, DateTimeOffset nowUtc, CancellationToken ct)
            => inner.TrySaveAsync(sessionId, ticket, notes, expectedRevision, updatedBy, nowUtc, ct);

        public Task RemoveForSessionsAsync(IEnumerable<string> sessionIds, CancellationToken ct)
            => inner.RemoveForSessionsAsync(sessionIds, ct);

        public Task<int> DeleteOrphanedOlderThanAsync(DateTimeOffset cutoffUtc, IReadOnlySet<string> protectedSessionIds, CancellationToken ct, int batchSize = 500)
            => inner.DeleteOrphanedOlderThanAsync(cutoffUtc, protectedSessionIds, ct, batchSize);
    }

    private sealed class GateObservingLiveResolver(
        CentralMutationGate gate,
        IDeviceGroupStore groupStore,
        AuthenticatedUser liveEng,
        Action<bool> onResolve) : ILiveMcpIdentityResolver
    {
        public async Task<LiveMcpIdentityResult?> ResolveAsync(string provider, string userKey, CancellationToken ct)
        {
            var held = await IsMutationGateCurrentlyHeldAsync(gate);
            onResolve(held);

            if (provider == CentralAuthProviders.Local && userKey == AdminUser)
            {
                return new LiveMcpIdentityResult(
                    new AuthenticatedUser(CentralAuthProviders.Local, AdminUser, AdminUser, CentralRoles.Admin),
                    StaffAccessScope.AllDevices);
            }

            if (provider == CentralAuthProviders.Ldap && userKey == liveEng.UserKey)
            {
                var allowed = await groupStore.GetAllowedGroupIdsForAdDnsAsync(liveEng.DirectoryGroupDns, ct);
                return new LiveMcpIdentityResult(
                    liveEng,
                    allowed.Count == 0 ? StaffAccessScope.Empty : new StaffAccessScope(false, allowed));
            }

            return null;
        }
    }

    private sealed class MinimalSyntheticCollector : ISystemOverviewCollector
    {
        public Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken)
        {
            var now = DateTimeOffset.UtcNow;
            return Task.FromResult(new SystemOverview
            {
                DeviceId = deviceId,
                ClientVersion = "0.3.0-rev",
                ComputerName = OverviewField<string>.FromValue("REV-HOST-01"),
                WindowsVersion = OverviewField<string>.FromValue("Windows 11 Enterprise"),
                WindowsBuild = OverviewField<string>.FromValue("26100.1"),
                OsArchitecture = OverviewField<string>.FromValue("X64"),
                Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(1)),
                CollectedAtUtc = now,
                Details = new DiagnosticDetails
                {
                    Scopes = DiagnosticScopes.Identity | DiagnosticScopes.Refresh,
                },
            });
        }
    }
}
