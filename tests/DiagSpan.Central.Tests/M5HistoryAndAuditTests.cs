using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DiagSpan.Central.Devices;
using DiagSpan.Central.History;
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
using Xunit;

namespace DiagSpan.Central.Tests;

public sealed class M5HistoryAndAuditTests
{
    private const string AdminUser = "m5-admin";
    private const string AdminPass = "M5-Admin-Pass-2026!";

    private static readonly string[] Expected12ToolNames =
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

    private static WebApplicationFactory<Program> CreateMtlsFactory(
        string pfxPath,
        IReadOnlyDictionary<string, AuthenticatedUser> liveUsersByKey,
        TimeProvider clock)
    {
        var loginUsers = liveUsersByKey.Values.ToDictionary(u => u.Username, StringComparer.OrdinalIgnoreCase);

        return new WebApplicationFactory<Program>()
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
                    services.AddSingleton<IAuthProvider>(new StubLdapProvider(loginUsers));

                    var existingLive = services.FirstOrDefault(d => d.ServiceType == typeof(ILiveMcpIdentityResolver));
                    if (existingLive is not null) services.Remove(existingLive);
                    services.AddSingleton<ILiveMcpIdentityResolver>(sp => new DelegateLiveResolver(
                        liveUsersByKey,
                        sp.GetRequiredService<IDeviceGroupStore>()));

                    var existingTime = services.FirstOrDefault(d => d.ServiceType == typeof(TimeProvider));
                    if (existingTime is not null) services.Remove(existingTime);
                    services.AddSingleton(clock);
                });
            });
    }

    private static async Task<(string SessionId, long Generation, string DeviceId)> ConnectAndApproveAsync(
        WebApplicationFactory<Program> factory,
        HttpClient admin,
        string adminCsrf,
        HttpClient viewerClient,
        X509Certificate2 clientCert,
        string expectedServerFp,
        string groupId,
        M5SyntheticCollector collector)
    {
        var accessor = factory.Services.GetRequiredService<IDeviceServerAccessor>();
        var mtlsPort = accessor.BoundEndPoint!.Port;
        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", mtlsPort, expectedServerFp);

        var tlsClient = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = mtlsPort,
                ClientCertificate = clientCert,
                ClientVersion = "0.3.0-m5",
                PinStore = pinStore,
            },
            collector);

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
        Assert.False(string.IsNullOrEmpty(reqId));

        using (var route = CreateApiJsonRequest(HttpMethod.Put, $"/api/approvals/{reqId}/group", new { groupId }, adminCsrf))
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(route)).StatusCode);
        using (var approve = CreateApiJsonRequest(HttpMethod.Post, $"/api/approvals/{reqId}/approve", "{}", adminCsrf))
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(approve)).StatusCode);

        var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(auth.Succeeded);

        string sessionId = string.Empty;
        long generation = -1;
        for (var i = 0; i < 60; i++)
        {
            var dash = await (await viewerClient.GetAsync("/api/dashboard")).Content.ReadFromJsonAsync<JsonElement>();
            if (dash.GetProperty("sessions").GetArrayLength() > 0)
            {
                sessionId = dash.GetProperty("sessions")[0].GetProperty("sessionId").GetString()!;
                var diagResp = await viewerClient.GetAsync($"/api/sessions/{sessionId}/diagnostics");
                if (diagResp.StatusCode == HttpStatusCode.OK)
                {
                    var j = await diagResp.Content.ReadFromJsonAsync<JsonElement>();
                    if (j.GetProperty("overview").ValueKind == JsonValueKind.Object
                        && j.GetProperty("details").ValueKind == JsonValueKind.Object)
                    {
                        generation = j.GetProperty("generation").GetInt64();
                        break;
                    }
                }
            }

            await Task.Delay(50);
        }

        Assert.False(string.IsNullOrEmpty(sessionId));
        var deviceId = SpkiFingerprint.ComputeHex(clientCert);
        return (sessionId, generation, deviceId);
    }

    [Fact]
    public async Task M5_WebHistory_SettingsPermissionsExplicitSaveImmutabilityExpiryAndFilters()
    {
        var clock = new TestClock(DateTimeOffset.UtcNow);
        var tempDir = Path.Combine(Path.GetTempPath(), $"diagspan-m5-web-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var pfxPath = Path.Combine(tempDir, "server.pfx");

        using var serverCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("DiagSpan M5 Server");
        var expectedServerFp = SpkiFingerprint.ComputeHex(serverCert);
        await File.WriteAllBytesAsync(pfxPath, serverCert.Export(X509ContentType.Pfx));
        using var clientCert = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("DiagSpan M5 Client");

        const string adAlpha = "CN=M5-Alpha,OU=Groups,DC=example,DC=com";
        const string engKey = "guid:55551111222233334444555566667777";
        const string viewerKey = "guid:55551111222233334444555566668888";

        var liveUsers = new Dictionary<string, AuthenticatedUser>(StringComparer.Ordinal)
        {
            [engKey] = new AuthenticatedUser(CentralAuthProviders.Ldap, engKey, "eng.alpha", CentralRoles.Engineer) { DirectoryGroupDns = [adAlpha] },
            [viewerKey] = new AuthenticatedUser(CentralAuthProviders.Ldap, viewerKey, "viewer.alpha", CentralRoles.Viewer) { DirectoryGroupDns = [adAlpha] },
        };

        try
        {
            await using var factory = CreateMtlsFactory(pfxPath, liveUsers, clock);
            using var admin = CreateHttpsClient(factory);
            using var eng = CreateHttpsClient(factory);
            using var viewer = CreateHttpsClient(factory);

            var adminCsrf = await LoginAsync(admin, AdminUser, AdminPass, "local");
            var engCsrf = await LoginAsync(eng, "eng.alpha", "pass", "ldap");
            var viewerCsrf = await LoginAsync(viewer, "viewer.alpha", "pass", "ldap");

            // Admin history settings defaults
            Assert.Equal(HttpStatusCode.Forbidden, (await eng.GetAsync("/api/admin/history")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await eng.GetAsync("/api/admin/audit")).StatusCode);

            var adminHistResp = await admin.GetAsync("/api/admin/history");
            Assert.Equal(HttpStatusCode.OK, adminHistResp.StatusCode);
            var adminHist = await adminHistResp.Content.ReadFromJsonAsync<JsonElement>();
            var settings = adminHist.GetProperty("settings");
            Assert.Equal("off", settings.GetProperty("mode").GetString());
            Assert.Equal(90, settings.GetProperty("overviewDays").GetInt32());
            Assert.Equal(30, settings.GetProperty("detailsDays").GetInt32());
            Assert.Equal(180, settings.GetProperty("auditDays").GetInt32());
            Assert.Equal(90, settings.GetProperty("mcpDays").GetInt32());
            Assert.Equal(19, settings.GetProperty("cleanupHourUtc").GetInt32());

            var users = adminHist.GetProperty("users").EnumerateArray().ToList();
            var adminGrant = users.Single(u => u.GetProperty("username").GetString() == AdminUser);
            var engGrant = users.Single(u => u.GetProperty("username").GetString() == "eng.alpha");
            var viewerGrant = users.Single(u => u.GetProperty("username").GetString() == "viewer.alpha");
            Assert.False(adminGrant.GetProperty("canView").GetBoolean());
            Assert.False(adminGrant.GetProperty("canSave").GetBoolean());
            Assert.False(engGrant.GetProperty("canView").GetBoolean());
            Assert.False(engGrant.GetProperty("canSave").GetBoolean());

            var adminUserId = adminGrant.GetProperty("userId").GetString()!;
            var engUserId = engGrant.GetProperty("userId").GetString()!;
            var viewerUserId = viewerGrant.GetProperty("userId").GetString()!;

            // Explicit Web history grant required EVEN FOR ADMIN -> 403!
            Assert.Equal(HttpStatusCode.Forbidden, (await admin.GetAsync("/api/history")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await eng.GetAsync("/api/history")).StatusCode);

            // Settings validation (detailsDays > overviewDays, bad mode, bad hour, duplicate keys -> 400)
            using (var badSettings = CreateApiJsonRequest(HttpMethod.Put, "/api/admin/history/settings",
                new { mode = "timeline", overviewDays = 10, detailsDays = 20, auditDays = 180, mcpDays = 90, cleanupHourUtc = 19 }, adminCsrf))
                Assert.Equal(HttpStatusCode.BadRequest, (await admin.SendAsync(badSettings)).StatusCode);
            using (var badHour = CreateApiJsonRequest(HttpMethod.Put, "/api/admin/history/settings",
                new { mode = "timeline", overviewDays = 90, detailsDays = 30, auditDays = 180, mcpDays = 90, cleanupHourUtc = 24 }, adminCsrf))
                Assert.Equal(HttpStatusCode.BadRequest, (await admin.SendAsync(badHour)).StatusCode);

            // Create Alpha group & connect real v4 mTLS client
            string alphaId;
            using (var gReq = CreateApiJsonRequest(HttpMethod.Post, "/api/device-groups", new { name = "M5Alpha", cidrs = Array.Empty<string>(), adGroupDns = new[] { adAlpha } }, adminCsrf))
                alphaId = (await (await admin.SendAsync(gReq)).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString()!;

            var collector = new M5SyntheticCollector();
            var (sessionId, generation, deviceId) = await ConnectAndApproveAsync(factory, admin, adminCsrf, eng, clientCert, expectedServerFp, alphaId, collector);
            Assert.Equal(1, collector.InvocationCount);

            // Eng claims session & saves work
            using (var claim = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/claim", "{}", engCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await eng.SendAsync(claim)).StatusCode);
            using (var work = CreateApiJsonRequest(HttpMethod.Put, $"/api/sessions/{sessionId}/diagnostics/work",
                new { generation, ticket = "INC-1001", notes = "Initial triage note", revision = 0 }, engCsrf))
                Assert.Equal(HttpStatusCode.OK, (await eng.SendAsync(work)).StatusCode);

            // Grant eng Web canView+canSave, viewer canView+canSave (viewer still cannot save!)
            using (var gEng = CreateApiJsonRequest(HttpMethod.Put, $"/api/admin/history/users/{engUserId}", new { canView = true, canSave = true }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(gEng)).StatusCode);
            using (var gViewer = CreateApiJsonRequest(HttpMethod.Put, $"/api/admin/history/users/{viewerUserId}", new { canView = true, canSave = true }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(gViewer)).StatusCode);

            // Mode is still "off" -> explicit save denied!
            using (var offSave = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/history", new { generation, confirm = true }, engCsrf))
                Assert.Equal(HttpStatusCode.Forbidden, (await eng.SendAsync(offSave)).StatusCode);

            // Enable "latest" mode
            using (var latestMode = CreateApiJsonRequest(HttpMethod.Put, "/api/admin/history/settings",
                new { mode = "latest", overviewDays = 90, detailsDays = 30, auditDays = 180, mcpDays = 90, cleanupHourUtc = 19 }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(latestMode)).StatusCode);

            // Validation & permission checks on save
            using (var noConfirm = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/history", new { generation, confirm = false }, engCsrf))
                Assert.Equal(HttpStatusCode.BadRequest, (await eng.SendAsync(noConfirm)).StatusCode);
            using (var staleGen = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/history", new { generation = generation + 1, confirm = true }, engCsrf))
                Assert.Equal(HttpStatusCode.Conflict, (await eng.SendAsync(staleGen)).StatusCode);
            using (var viewerSave = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/history", new { generation, confirm = true }, viewerCsrf))
                Assert.Equal(HttpStatusCode.Forbidden, (await viewer.SendAsync(viewerSave)).StatusCode);
            using (var adminNoGrantSave = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/history", new { generation, confirm = true }, adminCsrf))
                Assert.Equal(HttpStatusCode.Forbidden, (await admin.SendAsync(adminNoGrantSave)).StatusCode);

            // Save 1st snapshot in "latest" mode -> 201 Row, ZERO client traffic!
            string snap1Id;
            using (var save1 = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/history", new { generation, confirm = true }, engCsrf))
            {
                var resp = await eng.SendAsync(save1);
                Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
                var row = await resp.Content.ReadFromJsonAsync<JsonElement>();
                snap1Id = row.GetProperty("id").GetString()!;
                Assert.Equal(sessionId, row.GetProperty("sessionId").GetString());
                Assert.Equal(deviceId, row.GetProperty("deviceId").GetString());
                Assert.Equal(alphaId, row.GetProperty("groupId").GetString());
                Assert.Equal("INC-1001", row.GetProperty("ticket").GetString());
                Assert.True(row.GetProperty("hasDetails").GetBoolean());
            }
            Assert.Equal(1, collector.InvocationCount); // No client network traffic on history save!

            // Update live work & save 2nd snapshot in "latest" mode -> replaces 1st (only 1 snapshot retained!)
            clock.Advance(TimeSpan.FromMinutes(10));
            using (var work2 = CreateApiJsonRequest(HttpMethod.Put, $"/api/sessions/{sessionId}/diagnostics/work",
                new { generation, ticket = "INC-1002", notes = "Updated triage note", revision = 1 }, engCsrf))
                Assert.Equal(HttpStatusCode.OK, (await eng.SendAsync(work2)).StatusCode);

            string snap2Id;
            using (var save2 = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/history", new { generation, confirm = true }, engCsrf))
            {
                var resp = await eng.SendAsync(save2);
                Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
                snap2Id = (await resp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString()!;
            }

            var listLatest = await (await eng.GetAsync("/api/history")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(1, listLatest.GetProperty("totalCount").GetInt32());
            Assert.Equal(snap2Id, listLatest.GetProperty("items")[0].GetProperty("id").GetString());
            Assert.NotEqual(snap1Id, snap2Id);

            // Switch to "timeline" mode, mutate live work again -> snap2 remains immutable, snap3 appended!
            using (var timelineMode = CreateApiJsonRequest(HttpMethod.Put, "/api/admin/history/settings",
                new { mode = "timeline", overviewDays = 90, detailsDays = 30, auditDays = 180, mcpDays = 90, cleanupHourUtc = 19 }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(timelineMode)).StatusCode);

            clock.Advance(TimeSpan.FromMinutes(10));
            using (var work3 = CreateApiJsonRequest(HttpMethod.Put, $"/api/sessions/{sessionId}/diagnostics/work",
                new { generation, ticket = "INC-1003", notes = "Live note changed after snap2", revision = 2 }, engCsrf))
                Assert.Equal(HttpStatusCode.OK, (await eng.SendAsync(work3)).StatusCode);

            using (var save3 = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/history", new { generation, confirm = true }, engCsrf))
                Assert.Equal(HttpStatusCode.Created, (await eng.SendAsync(save3)).StatusCode);

            // Immutability & sanitization check on snap2 detail
            var snap2DetailResp = await eng.GetAsync($"/api/history/{snap2Id}");
            Assert.Equal(HttpStatusCode.OK, snap2DetailResp.StatusCode);
            var snap2DetailText = await snap2DetailResp.Content.ReadAsStringAsync();
            Assert.DoesNotContain("M5_SECRET_ARG_NEVER_SAVE", snap2DetailText, StringComparison.Ordinal);
            Assert.DoesNotContain("M5_SECURITY_EVENT_NEVER_SAVE", snap2DetailText, StringComparison.Ordinal);
            using (var snap2Doc = JsonDocument.Parse(snap2DetailText))
            {
                var root = snap2Doc.RootElement;
                Assert.Equal("INC-1002", root.GetProperty("work").GetProperty("ticket").GetString());
                Assert.Equal("Updated triage note", root.GetProperty("work").GetProperty("notes").GetString());
                Assert.Equal(JsonValueKind.Object, root.GetProperty("overview").ValueKind);
                Assert.Equal(JsonValueKind.Object, root.GetProperty("details").ValueKind);
            }

            // Filters (ticket contains, exact deviceId, exact sessionId) + pagination
            var byTicket = await (await eng.GetAsync("/api/history?ticket=1002")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(1, byTicket.GetProperty("totalCount").GetInt32());
            Assert.Equal(snap2Id, byTicket.GetProperty("items")[0].GetProperty("id").GetString());

            var paged1 = await (await eng.GetAsync($"/api/history?deviceId={deviceId}&sessionId={sessionId}&offset=0&limit=1")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(2, paged1.GetProperty("totalCount").GetInt32());
            Assert.Equal(1, paged1.GetProperty("nextOffset").GetInt32());

            // Turning mode back to "off" MUST NOT purge unexpired snapshots!
            using (var offAgain = CreateApiJsonRequest(HttpMethod.Put, "/api/admin/history/settings",
                new { mode = "off", overviewDays = 90, detailsDays = 30, auditDays = 180, mcpDays = 90, cleanupHourUtc = 19 }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(offAgain)).StatusCode);

            var afterOffList = await (await eng.GetAsync("/api/history")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(2, afterOffList.GetProperty("totalCount").GetInt32());

            // Grant admin canView -> admin can also read; enforce expiry on read INDEPENDENT of cleanup!
            using (var gAdmin = CreateApiJsonRequest(HttpMethod.Put, $"/api/admin/history/users/{adminUserId}", new { canView = true, canSave = false }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(gAdmin)).StatusCode);

            // Advance 31 days -> details expired on read BEFORE cleanup! (re-login after 8h cookie expiry)
            clock.Advance(TimeSpan.FromDays(31));
            _ = await LoginAsync(admin, AdminUser, AdminPass, "local");
            var afterDetailsExp = await (await admin.GetAsync($"/api/history/{snap2Id}")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.False(afterDetailsExp.GetProperty("snapshot").GetProperty("hasDetails").GetBoolean());
            Assert.Equal(JsonValueKind.Null, afterDetailsExp.GetProperty("details").ValueKind);

            // Advance another 65 days (96 days total > 90) -> overview expired on read BEFORE cleanup!
            clock.Advance(TimeSpan.FromDays(65));
            _ = await LoginAsync(admin, AdminUser, AdminPass, "local");
            var afterOverviewExpList = await (await admin.GetAsync("/api/history")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(0, afterOverviewExpList.GetProperty("totalCount").GetInt32());
            Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"/api/history/{snap2Id}")).StatusCode);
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
    public async Task M5_HistoryIsolation_MoveAndMoveBack_RevokeAndReapproval_Cleanup_Audit_AndMcp12Tools()
    {
        var clock = new TestClock(DateTimeOffset.UtcNow);
        var tempDir = Path.Combine(Path.GetTempPath(), $"diagspan-m5-iso-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var pfxPath = Path.Combine(tempDir, "server.pfx");

        using var serverCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("DiagSpan M5 Iso Server");
        var expectedServerFp = SpkiFingerprint.ComputeHex(serverCert);
        await File.WriteAllBytesAsync(pfxPath, serverCert.Export(X509ContentType.Pfx));
        using var clientCert = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("DiagSpan M5 Iso Client");

        const string adAlpha = "CN=M5-Iso-Alpha,OU=Groups,DC=example,DC=com";
        const string adBeta = "CN=M5-Iso-Beta,OU=Groups,DC=example,DC=com";
        const string alphaEngKey = "guid:aaaa5555111122223333444455556666";
        const string betaEngKey = "guid:bbbb5555111122223333444455556666";
        const string aiOnlyKey = "guid:cccc5555111122223333444455556666";

        var liveUsers = new Dictionary<string, AuthenticatedUser>(StringComparer.Ordinal)
        {
            [alphaEngKey] = new AuthenticatedUser(CentralAuthProviders.Ldap, alphaEngKey, "eng.alpha", CentralRoles.Engineer) { DirectoryGroupDns = [adAlpha] },
            [betaEngKey] = new AuthenticatedUser(CentralAuthProviders.Ldap, betaEngKey, "eng.beta", CentralRoles.Engineer) { DirectoryGroupDns = [adBeta] },
            [aiOnlyKey] = new AuthenticatedUser(CentralAuthProviders.Ldap, aiOnlyKey, "ai.alpha", CentralRoles.Viewer) { DirectoryGroupDns = [adAlpha] },
        };

        try
        {
            await using var factory = CreateMtlsFactory(pfxPath, liveUsers, clock);
            using var admin = CreateHttpsClient(factory);
            using var engAlpha = CreateHttpsClient(factory);
            using var engBeta = CreateHttpsClient(factory);
            using var aiAlpha = CreateHttpsClient(factory);
            using var mcpClient = CreateHttpsClient(factory, handleCookies: false);

            var adminCsrf = await LoginAsync(admin, AdminUser, AdminPass, "local");
            var alphaCsrf = await LoginAsync(engAlpha, "eng.alpha", "pass", "ldap");
            var betaCsrf = await LoginAsync(engBeta, "eng.beta", "pass", "ldap");
            var aiCsrf = await LoginAsync(aiAlpha, "ai.alpha", "pass", "ldap");

            // Enable history (timeline) and MCP globally
            using (var histSettings = CreateApiJsonRequest(HttpMethod.Put, "/api/admin/history/settings",
                new { mode = "timeline", overviewDays = 30, detailsDays = 10, auditDays = 60, mcpDays = 30, cleanupHourUtc = 19 }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(histSettings)).StatusCode);
            using (var mcpSettings = CreateApiJsonRequest(HttpMethod.Put, "/api/admin/mcp/settings",
                new { enabled = true, requestsPerMinute = 300 }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(mcpSettings)).StatusCode);

            var adminHist = await (await admin.GetAsync("/api/admin/history")).Content.ReadFromJsonAsync<JsonElement>();
            var usersArr = adminHist.GetProperty("users").EnumerateArray().ToList();
            var alphaUserId = usersArr.Single(u => u.GetProperty("username").GetString() == "eng.alpha").GetProperty("userId").GetString()!;
            var betaUserId = usersArr.Single(u => u.GetProperty("username").GetString() == "eng.beta").GetProperty("userId").GetString()!;
            var aiUserId = usersArr.Single(u => u.GetProperty("username").GetString() == "ai.alpha").GetProperty("userId").GetString()!;

            // Grant Web history to engAlpha & engBeta ONLY (NOT aiAlpha), and grant MCP allowHistory to aiAlpha ONLY (NOT engAlpha)!
            using (var g1 = CreateApiJsonRequest(HttpMethod.Put, $"/api/admin/history/users/{alphaUserId}", new { canView = true, canSave = true }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(g1)).StatusCode);
            using (var g2 = CreateApiJsonRequest(HttpMethod.Put, $"/api/admin/history/users/{betaUserId}", new { canView = true, canSave = true }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(g2)).StatusCode);
            using (var m1 = CreateApiJsonRequest(HttpMethod.Put, $"/api/admin/mcp/users/{aiUserId}", new { enabled = true, allowHistory = true }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(m1)).StatusCode);

            var (_, aiHistSecret) = await IssueTokenAsync(aiAlpha, aiCsrf, "AiHist", ["read", "history"]);
            var (_, aiReadOnlySecret) = await IssueTokenAsync(aiAlpha, aiCsrf, "AiRO", ["read"]);
            var (_, alphaNoMcpHistSecret) = await IssueTokenAsync(engAlpha, alphaCsrf, "AlphaNoHist", ["read"]);

            // Verify EXACT 12 tools in tools/list + annotations on new tools
            var (listStatus, listRaw) = await SendMcpPostAsync(mcpClient, aiHistSecret, new { jsonrpc = "2.0", id = 1, method = "tools/list", @params = new { } });
            Assert.Equal(HttpStatusCode.OK, listStatus);
            using (var doc = JsonDocument.Parse(ExtractJsonRpcBody(listRaw)))
            {
                var tools = doc.RootElement.GetProperty("result").GetProperty("tools").EnumerateArray().ToList();
                var names = tools.Select(t => t.GetProperty("name").GetString()!).OrderBy(static n => n, StringComparer.Ordinal).ToArray();
                Assert.Equal(Expected12ToolNames, names);

                var byName = tools.ToDictionary(t => t.GetProperty("name").GetString()!, StringComparer.Ordinal);
                Assert.True(byName["list_diagnostic_history"].GetProperty("annotations").GetProperty("readOnlyHint").GetBoolean());
                Assert.True(byName["get_diagnostic_snapshot"].GetProperty("annotations").GetProperty("readOnlyHint").GetBoolean());
                Assert.False(byName["list_diagnostic_history"].GetProperty("inputSchema").GetProperty("properties").TryGetProperty("ticket", out _));
            }

            // Create Alpha and Beta groups & connect device in Alpha
            string alphaId, betaId;
            using (var gA = CreateApiJsonRequest(HttpMethod.Post, "/api/device-groups", new { name = "IsoAlpha", cidrs = Array.Empty<string>(), adGroupDns = new[] { adAlpha } }, adminCsrf))
                alphaId = (await (await admin.SendAsync(gA)).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString()!;
            using (var gB = CreateApiJsonRequest(HttpMethod.Post, "/api/device-groups", new { name = "IsoBeta", cidrs = Array.Empty<string>(), adGroupDns = new[] { adBeta } }, adminCsrf))
                betaId = (await (await admin.SendAsync(gB)).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString()!;

            var collector = new M5SyntheticCollector();
            var (sessionId, generation, deviceId) = await ConnectAndApproveAsync(factory, admin, adminCsrf, engAlpha, clientCert, expectedServerFp, alphaId, collector);

            using (var claim = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/claim", "{}", alphaCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await engAlpha.SendAsync(claim)).StatusCode);
            using (var work = CreateApiJsonRequest(HttpMethod.Put, $"/api/sessions/{sessionId}/diagnostics/work",
                new { generation, ticket = "SECRET-TICKET-999", notes = "SECRET-WORK-NOTE-NEVER-IN-MCP-OR-AUDIT", revision = 0 }, alphaCsrf))
                Assert.Equal(HttpStatusCode.OK, (await engAlpha.SendAsync(work)).StatusCode);

            string snapId;
            using (var save = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/history", new { generation, confirm = true }, alphaCsrf))
            {
                var resp = await engAlpha.SendAsync(save);
                Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
                snapId = (await resp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString()!;
            }

            // Cross-group Beta cannot view Alpha snapshot via Web!
            var betaWebList = await (await engBeta.GetAsync("/api/history")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(0, betaWebList.GetProperty("totalCount").GetInt32());
            Assert.Equal(HttpStatusCode.Forbidden, (await engBeta.GetAsync($"/api/history/{snapId}")).StatusCode);

            // MCP history tools: aiAlpha (NO Web history grant, YES MCP allowHistory + history scope) SUCCEEDS & sees NO work/ticket/notes!
            var (mcpListErr, mcpListText, mcpListJson) = await CallToolAsync(mcpClient, aiHistSecret, "list_diagnostic_history", new { deviceId });
            Assert.False(mcpListErr, mcpListText);
            Assert.Equal(1, mcpListJson!.Value.GetProperty("totalCount").GetInt32());
            Assert.DoesNotContain("SECRET-TICKET-999", mcpListText, StringComparison.Ordinal);
            Assert.DoesNotContain("SECRET-WORK-NOTE-NEVER-IN-MCP-OR-AUDIT", mcpListText, StringComparison.Ordinal);

            var (mcpSnapErr, mcpSnapText, _) = await CallToolAsync(mcpClient, aiHistSecret, "get_diagnostic_snapshot", new { id = snapId });
            Assert.False(mcpSnapErr, mcpSnapText);
            Assert.Contains("Windows 11 Enterprise", mcpSnapText, StringComparison.Ordinal);
            Assert.DoesNotContain("SECRET-TICKET-999", mcpSnapText, StringComparison.Ordinal);
            Assert.DoesNotContain("SECRET-WORK-NOTE-NEVER-IN-MCP-OR-AUDIT", mcpSnapText, StringComparison.Ordinal);
            Assert.DoesNotContain("M5_SECRET_ARG_NEVER_SAVE", mcpSnapText, StringComparison.Ordinal);
            Assert.DoesNotContain("M5_SECURITY_EVENT_NEVER_SAVE", mcpSnapText, StringComparison.Ordinal);

            // Token without "history" scope DENIED; user with Web grant but NO MCP allowHistory DENIED!
            Assert.True((await CallToolAsync(mcpClient, aiReadOnlySecret, "list_diagnostic_history", new { })).IsError);
            Assert.True((await CallToolAsync(mcpClient, alphaNoMcpHistSecret, "list_diagnostic_history", new { })).IsError);

            // Revoking MCP allowHistory immediately denies EXISTING ["read","history"] token!
            using (var revokeAiHist = CreateApiJsonRequest(HttpMethod.Put, $"/api/admin/mcp/users/{aiUserId}", new { enabled = true, allowHistory = false }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(revokeAiHist)).StatusCode);
            Assert.True((await CallToolAsync(mcpClient, aiHistSecret, "list_diagnostic_history", new { })).IsError);
            Assert.True((await CallToolAsync(mcpClient, aiHistSecret, "get_diagnostic_snapshot", new { id = snapId })).IsError);
            using (var restoreAiHist = CreateApiJsonRequest(HttpMethod.Put, $"/api/admin/mcp/users/{aiUserId}", new { enabled = true, allowHistory = true }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(restoreAiHist)).StatusCode);

            // No-op move (Alpha -> Alpha) retains snapshot!
            using (var noopMove = CreateApiJsonRequest(HttpMethod.Put, $"/api/devices/{deviceId}/group", new { groupId = alphaId }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(noopMove)).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await engAlpha.GetAsync($"/api/history/{snapId}")).StatusCode);

            // Actual move Alpha -> Beta -> Alpha MUST exclude pre-move snapshot even after moving back!
            using (var moveBeta = CreateApiJsonRequest(HttpMethod.Put, $"/api/devices/{deviceId}/group", new { groupId = betaId }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(moveBeta)).StatusCode);
            Assert.Equal(0, (await (await engBeta.GetAsync("/api/history")).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("totalCount").GetInt32());

            using (var moveBackAlpha = CreateApiJsonRequest(HttpMethod.Put, $"/api/devices/{deviceId}/group", new { groupId = alphaId }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(moveBackAlpha)).StatusCode);
            Assert.Equal(0, (await (await engAlpha.GetAsync("/api/history")).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("totalCount").GetInt32());
            Assert.True((await CallToolAsync(mcpClient, aiHistSecret, "get_diagnostic_snapshot", new { id = snapId })).IsError);

            // Reclaim & save S2, then revoke device -> S2 immediately excluded!
            using (var claim2 = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/claim", "{}", alphaCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await engAlpha.SendAsync(claim2)).StatusCode);
            string snap2Id;
            using (var save2 = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/history", new { generation, confirm = true }, alphaCsrf))
                snap2Id = (await (await engAlpha.SendAsync(save2)).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString()!;

            using (var revoke = CreateApiJsonRequest(HttpMethod.Post, $"/api/devices/{deviceId}/revoke", new { confirm = true }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(revoke)).StatusCode);
            Assert.Equal(0, (await (await engAlpha.GetAsync("/api/history")).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("totalCount").GetInt32());
            Assert.True((await CallToolAsync(mcpClient, aiHistSecret, "get_diagnostic_snapshot", new { id = snap2Id })).IsError);

            // Re-approve the same device certificate into Alpha -> pre-revocation S2 MUST STILL be excluded!
            clock.Advance(TimeSpan.FromMinutes(1));
            var (reapprovedSessionId, reapprovedGen, _) = await ConnectAndApproveAsync(factory, admin, adminCsrf, engAlpha, clientCert, expectedServerFp, alphaId, collector);
            Assert.Equal(0, (await (await engAlpha.GetAsync("/api/history")).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("totalCount").GetInt32());
            Assert.True((await CallToolAsync(mcpClient, aiHistSecret, "get_diagnostic_snapshot", new { id = snap2Id })).IsError);

            // Seed old work on BOTH an active session AND an orphan session: cleanup MUST protect active session work and delete only old orphan!
            var workStore = factory.Services.GetRequiredService<ISessionWorkStore>();
            await workStore.TrySaveAsync(reapprovedSessionId, "ACTIVE-T", "active note", 0, "eng.alpha", clock.GetUtcNow().AddDays(-45), CancellationToken.None);
            await workStore.TrySaveAsync("sess-old-orphan", "OLD-T", "old orphan", 0, "eng.alpha", clock.GetUtcNow().AddDays(-45), CancellationToken.None);

            using (var badCleanup = CreateApiJsonRequest(HttpMethod.Post, "/api/admin/history/cleanup", new { confirm = false }, adminCsrf))
                Assert.Equal(HttpStatusCode.BadRequest, (await admin.SendAsync(badCleanup)).StatusCode);

            using (var cleanupReq = CreateApiJsonRequest(HttpMethod.Post, "/api/admin/history/cleanup", new { confirm = true }, adminCsrf))
            {
                var cResp = await admin.SendAsync(cleanupReq);
                Assert.Equal(HttpStatusCode.OK, cResp.StatusCode);
                var cJson = await cResp.Content.ReadFromJsonAsync<JsonElement>();
                Assert.Equal(1, cJson.GetProperty("workDeleted").GetInt32());
            }

            // Active session work MUST still exist!
            Assert.Equal("ACTIVE-T", (await workStore.GetAsync(reapprovedSessionId, CancellationToken.None)).Ticket);
            Assert.Equal(string.Empty, (await workStore.GetAsync("sess-old-orphan", CancellationToken.None)).Ticket);

            // Automatic daily UTC cleanup via HistoryRetentionCleanupHostedService:
            // Same UTC day -> skipped (null); next UTC day at cleanupHourUtc (19:00Z) -> runs once and audits source="system"!
            var cleanupHosted = factory.Services.GetRequiredService<HistoryRetentionCleanupHostedService>();
            Assert.Null(await cleanupHosted.RunDueCleanupIfNeededAsync(CancellationToken.None));

            var currentUtc = clock.GetUtcNow();
            var nextCleanupDueUtc = new DateTimeOffset(currentUtc.UtcDateTime.Date.AddDays(1).AddHours(19), TimeSpan.Zero);
            clock.Advance(nextCleanupDueUtc - currentUtc);
            var autoResult = await cleanupHosted.RunDueCleanupIfNeededAsync(CancellationToken.None);
            Assert.NotNull(autoResult);
            // Second trigger same UTC day -> skipped (bounded once per UTC day)
            Assert.Null(await cleanupHosted.RunDueCleanupIfNeededAsync(CancellationToken.None));
            _ = reapprovedGen;

            // Re-login admin after advancing clock past 8h cookie lifetime
            _ = await LoginAsync(admin, AdminUser, AdminPass, "local");
            var usageAfter = (await (await admin.GetAsync("/api/admin/history")).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("usage");
            Assert.Equal(JsonValueKind.String, usageAfter.GetProperty("lastCleanupAtUtc").ValueKind);

            // Central audit log: admin-only, paginated, filterable by source/action, ZERO secrets/DNs/tickets/notes!
            var auditResp = await admin.GetAsync("/api/admin/audit?offset=0&limit=100");
            Assert.Equal(HttpStatusCode.OK, auditResp.StatusCode);
            var auditText = await auditResp.Content.ReadAsStringAsync();
            Assert.DoesNotContain("SECRET-TICKET-999", auditText, StringComparison.Ordinal);
            Assert.DoesNotContain("SECRET-WORK-NOTE-NEVER-IN-MCP-OR-AUDIT", auditText, StringComparison.Ordinal);
            Assert.DoesNotContain(adAlpha, auditText, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(aiHistSecret, auditText, StringComparison.Ordinal);

            using (var auditDoc = JsonDocument.Parse(auditText))
            {
                var items = auditDoc.RootElement.GetProperty("items").EnumerateArray().ToList();
                Assert.NotEmpty(items);
                Assert.Contains(items, i => i.GetProperty("source").GetString() == "web" && i.GetProperty("action").GetString() == "history.cleanup");
                Assert.Contains(items, i => i.GetProperty("source").GetString() == "system" && i.GetProperty("action").GetString() == "history.cleanup");
                Assert.Contains(items, i => i.GetProperty("source").GetString() == "mcp" && i.GetProperty("action").GetString() == "mcp.tool.list_diagnostic_history");
            }

            var mcpAuditOnly = await (await admin.GetAsync("/api/admin/audit?source=mcp")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.All(mcpAuditOnly.GetProperty("items").EnumerateArray(), i => Assert.Equal("mcp", i.GetProperty("source").GetString()));
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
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

    private sealed class DelegateLiveResolver(
        IReadOnlyDictionary<string, AuthenticatedUser> usersByKey,
        IDeviceGroupStore groupStore) : ILiveMcpIdentityResolver
    {
        public async Task<LiveMcpIdentityResult?> ResolveAsync(string provider, string userKey, CancellationToken ct)
        {
            if (provider == CentralAuthProviders.Local && userKey == AdminUser)
            {
                return new LiveMcpIdentityResult(
                    new AuthenticatedUser(CentralAuthProviders.Local, AdminUser, AdminUser, CentralRoles.Admin),
                    StaffAccessScope.AllDevices);
            }

            if (provider == CentralAuthProviders.Ldap && usersByKey.TryGetValue(userKey, out var u))
            {
                var allowed = await groupStore.GetAllowedGroupIdsForAdDnsAsync(u.DirectoryGroupDns, ct);
                return new LiveMcpIdentityResult(
                    u,
                    allowed.Count == 0 ? StaffAccessScope.Empty : new StaffAccessScope(false, allowed));
            }

            return null;
        }
    }

    private sealed class M5SyntheticCollector : ISystemOverviewCollector
    {
        private int _count;
        public int InvocationCount => Volatile.Read(ref _count);

        public Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _count);
            var now = DateTimeOffset.UtcNow;
            return Task.FromResult(new SystemOverview
            {
                DeviceId = deviceId,
                ClientVersion = "0.3.0-m5",
                ComputerName = OverviewField<string>.FromValue("M5-HOST-01"),
                WindowsVersion = OverviewField<string>.FromValue("Windows 11 Enterprise"),
                WindowsBuild = OverviewField<string>.FromValue("26100.5"),
                OsArchitecture = OverviewField<string>.FromValue("X64"),
                Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(5)),
                CollectedAtUtc = now,
                Details = new DiagnosticDetails
                {
                    Scopes = DiagnosticScopes.Identity
                        | DiagnosticScopes.SystemInfo
                        | DiagnosticScopes.Network
                        | DiagnosticScopes.Events
                        | DiagnosticScopes.SecurityEvents
                        | DiagnosticScopes.ProcessArguments,
                    DomainName = "lab.invalid",
                    LastBootTime = DateTimeOffset.Parse("2026-12-27T18:00:00Z"),
                    SystemInfo = new SystemDetails
                    {
                        Processes =
                        [
                            new ProcessDetail
                            {
                                Pid = 1001,
                                Name = "agent.exe",
                                CpuPercent = 1.5,
                                WorkingSetBytes = 32_000_000,
                                SanitizedArguments = "--secret=M5_SECRET_ARG_NEVER_SAVE",
                            },
                        ],
                        Services =
                        [
                            new ServiceDetail { Name = "DiagSpanSvc", DisplayName = "DiagSpan", Status = "Running", StartType = "Automatic" },
                        ],
                    },
                    Events =
                    [
                        new DiagnosticEvent("System", 10, now, "Synthetic", "Error", 7001, "Synthetic M5 event"),
                    ],
                    SecurityEvents =
                    [
                        new DiagnosticEvent("Security", 99, now, "SecAudit", "Information", 4624, "M5_SECURITY_EVENT_NEVER_SAVE"),
                    ],
                },
            });
        }
    }
}
