using System.Net;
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
using Microsoft.Extensions.Logging;
using Xunit;

namespace DiagSpan.Central.Tests;

public sealed class M5ReviewFollowupTests
{
    private const string AdminUser = "m5r-admin";
    private const string AdminPass = "M5R-Admin-Pass-2026!";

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

    [Fact]
    public async Task M5Review2_CleanupDrainsOver500Batches_McpAuditUsesMcpDays_AndAuditLoggerWarnsOnFailure()
    {
        var clock = new TestClock(DateTimeOffset.UtcNow);
        var logs = new LogCaptureProvider();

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
                builder.ConfigureLogging(logging =>
                {
                    logging.ClearProviders();
                    logging.AddProvider(logs);
                    logging.SetMinimumLevel(LogLevel.Warning);
                });
            });

        using var admin = CreateHttpsClient(factory);
        var adminCsrf = await LoginAsync(admin, AdminUser, AdminPass, "local");

        // Configure auditDays = 180, mcpDays = 10, overviewDays = 30
        using (var setReq = CreateApiJsonRequest(HttpMethod.Put, "/api/admin/history/settings",
            new { mode = "timeline", overviewDays = 30, detailsDays = 10, auditDays = 180, mcpDays = 10, cleanupHourUtc = 19 }, adminCsrf))
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(setReq)).StatusCode);

        var histStore = factory.Services.GetRequiredService<IHistoryStore>();
        var auditStore = factory.Services.GetRequiredService<IAuditStore>();
        var workStore = factory.Services.GetRequiredService<ISessionWorkStore>();
        var now = clock.GetUtcNow();

        // Seed 620 expired snapshots, 620 expired web audits (>180d), 620 expired mcp audits (>10d), and 620 old orphan work rows (>30d)!
        for (var i = 0; i < 620; i++)
        {
            await histStore.SaveSnapshotAsync(
                new DiagnosticSnapshotRecord(
                    Id: $"snap-exp-{i:D4}",
                    SessionId: $"sess-{i}",
                    DeviceId: $"dev-{i:D4}",
                    DeviceApprovedAtUtc: now.AddDays(-60),
                    ComputerName: $"HOST-{i}",
                    GroupId: null,
                    Generation: 0,
                    CapturedAtUtc: now.AddDays(-40),
                    Reason: HistorySnapshotReasons.ManualSave,
                    Ticket: "",
                    Notes: "",
                    WorkRevision: 0,
                    WorkUpdatedAtUtc: null,
                    WorkUpdatedBy: null,
                    HasDetails: false,
                    OverviewJson: "{}",
                    DetailsJson: null,
                    PayloadBytes: 2,
                    OverviewExpiresAtUtc: now.AddDays(-5),
                    DetailsExpiresAtUtc: null),
                replaceExistingForDevice: false,
                CancellationToken.None);

            await auditStore.RecordAsync(now.AddDays(-200), AuditSources.Web, "admin", AuditActions.HistoryList, null, "ok", CancellationToken.None);
            await auditStore.RecordAsync(now.AddDays(-20), AuditSources.Mcp, "eng", AuditActions.ForMcpTool("list_devices"), "tok-1", "ok", CancellationToken.None);
            await workStore.TrySaveAsync($"sess-orphan-{i:D4}", "T", "N", 0, "eng", now.AddDays(-45), CancellationToken.None);
        }

        // Also seed 1 web audit row at -20d (MUST remain visible under auditDays=180 while -20d MCP audits MUST be hidden under mcpDays=10!)
        await auditStore.RecordAsync(now.AddDays(-20), AuditSources.Web, "admin", AuditActions.DeviceGroupCreate, "grp-20d", "ok", CancellationToken.None);

        // BEFORE cleanup: GET /api/admin/audit MUST enforce mcpDays=10 for source=mcp and auditDays=180 for source=web!
        var mcpAuditBefore = await (await admin.GetAsync("/api/admin/audit?source=mcp&limit=100")).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(0, mcpAuditBefore.GetProperty("totalCount").GetInt32());

        var webAuditBefore = await (await admin.GetAsync("/api/admin/audit?source=web&action=device_group.create&limit=100")).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, webAuditBefore.GetProperty("totalCount").GetInt32());

        // Manual cleanup MUST drain ALL 620 snapshots, ALL 1240 expired audits (620 web + 620 mcp), and ALL 620 orphan works across >1 batch!
        using (var cleanupReq = CreateApiJsonRequest(HttpMethod.Post, "/api/admin/history/cleanup", new { confirm = true }, adminCsrf))
        {
            var cResp = await admin.SendAsync(cleanupReq);
            Assert.Equal(HttpStatusCode.OK, cResp.StatusCode);
            var cJson = await cResp.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(620, cJson.GetProperty("snapshotsDeleted").GetInt32());
            Assert.Equal(1240, cJson.GetProperty("auditsDeleted").GetInt32());
            Assert.Equal(620, cJson.GetProperty("workDeleted").GetInt32());
        }

        // The 20-day-old web audit entry MUST still survive cleanup!
        var webAuditAfter = await (await admin.GetAsync("/api/admin/audit?source=web&action=device_group.create&limit=100")).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, webAuditAfter.GetProperty("totalCount").GetInt32());

        // CentralAuditLogger failure MUST emit a safe warning (NOT silent, and NO raw exception secret!)
        var loggerFactory = factory.Services.GetRequiredService<ILoggerFactory>();
        var failingAuditLogger = new CentralAuditLogger(
            new ThrowingAuditStore("RAW_DB_SECRET_DO_NOT_LOG"),
            clock,
            loggerFactory.CreateLogger<CentralAuditLogger>());
        await failingAuditLogger.RecordAsync(AuditSources.Web, "admin", AuditActions.HistorySave, "snap-1", "ok");
        Assert.Contains(logs.Entries, e => e.Level == LogLevel.Warning && e.Message.Contains("audit", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(logs.Entries, e => e.Message.Contains("RAW_DB_SECRET_DO_NOT_LOG", StringComparison.Ordinal));
    }

    [Fact]
    public async Task M5Review1_InMemoryParity_AdminSeesUnassigned_ScopedNonAdminExcludesUnassigned_AndScopeBeforePaging()
    {
        var now = DateTimeOffset.UtcNow;
        var trusted = new InMemoryTrustedDeviceStore();
        var ownership = new InMemorySessionOwnershipStore();
        var work = new InMemorySessionWorkStore();
        InMemoryDeviceGroupStore? groupsRef = null;
        var history = new InMemoryHistoryStore(trusted, () => groupsRef!.GetDeviceMembershipsSnapshot());
        groupsRef = new InMemoryDeviceGroupStore(ownership, work, history);

        var grpA = (await groupsRef.CreateGroupAsync("Alpha", "alpha", [], [], now, CancellationToken.None)).Group!;
        var grpB = (await groupsRef.CreateGroupAsync("Beta", "beta", [], [], now, CancellationToken.None)).Group!;

        trusted.UpsertApprovedDevice("dev-unassigned", "HOST-U", "10.0.0.1", "0.3.0", now);
        trusted.UpsertApprovedDevice("dev-alpha", "HOST-A", "10.0.0.2", "0.3.0", now);
        trusted.UpsertApprovedDevice("dev-beta", "HOST-B", "10.0.0.3", "0.3.0", now);
        await groupsRef.SetDeviceGroupAsync("dev-alpha", grpA.Id, now, CancellationToken.None);
        await groupsRef.SetDeviceGroupAsync("dev-beta", grpB.Id, now, CancellationToken.None);

        DiagnosticSnapshotRecord MakeSnap(string id, string devId, string? groupId, int minsAgo) =>
            new(id, $"sess-{id}", devId, now, $"HOST-{id}", groupId, 0, now.AddMinutes(-minsAgo),
                HistorySnapshotReasons.ManualSave, "T-1", "N-1", 1, now, "op", false, "{}", null, 2,
                now.AddDays(30), null);

        await history.SaveSnapshotAsync(MakeSnap("snap-u", "dev-unassigned", null, 1), false, CancellationToken.None);
        await history.SaveSnapshotAsync(MakeSnap("snap-b", "dev-beta", grpB.Id, 2), false, CancellationToken.None);
        await history.SaveSnapshotAsync(MakeSnap("snap-a1", "dev-alpha", grpA.Id, 3), false, CancellationToken.None);
        await history.SaveSnapshotAsync(MakeSnap("snap-a2", "dev-alpha", grpA.Id, 4), false, CancellationToken.None);

        // Admin sees all 3 groups (including unassigned)
        var (adminItems, adminTotal) = await history.QueryAuthorizedPageAsync(
            new HistoryPageQuery(now, StaffAccessScope.AllDevices, true, null, null, null, 0, 10),
            CancellationToken.None);
        Assert.Equal(4, adminTotal);
        Assert.Contains(adminItems, i => i.Id == "snap-u" && i.GroupId is null);

        // Scoped Alpha non-admin: scope BEFORE paging -> excludes snap-u (unassigned) and snap-b (Beta), pages ONLY the 2 Alpha snapshots!
        var alphaScope = new StaffAccessScope(false, new HashSet<string>([grpA.Id], StringComparer.Ordinal));
        var (p1, totalA) = await history.QueryAuthorizedPageAsync(
            new HistoryPageQuery(now, alphaScope, false, null, null, "T-1", 0, 1),
            CancellationToken.None);
        Assert.Equal(2, totalA);
        Assert.Single(p1);
        Assert.Equal("snap-a1", p1[0].Id);
        Assert.Null(p1[0].Ticket); // IncludeTicket == false (MCP) never returns ticket!

        var (p2, _) = await history.QueryAuthorizedPageAsync(
            new HistoryPageQuery(now, alphaScope, false, null, null, null, 1, 1),
            CancellationToken.None);
        Assert.Single(p2);
        Assert.Equal("snap-a2", p2[0].Id);
    }

    [Fact]
    public async Task M5Review3_MoveAndRevokeInvalidateNotDelete_AgeOutByRetention_AndAuditNeverTrustsRawRouteOrLogin()
    {
        var clock = new TestClock(DateTimeOffset.UtcNow);
        var tempDir = Path.Combine(Path.GetTempPath(), $"diagspan-m5r3-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var pfxPath = Path.Combine(tempDir, "server.pfx");

        using var serverCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("DiagSpan M5R3 Server");
        var expectedServerFp = SpkiFingerprint.ComputeHex(serverCert);
        await File.WriteAllBytesAsync(pfxPath, serverCert.Export(X509ContentType.Pfx));
        using var clientCert = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("DiagSpan M5R3 Client");

        const string adAlpha = "CN=M5R3-Alpha,OU=Groups,DC=example,DC=com";
        const string adBeta = "CN=M5R3-Beta,OU=Groups,DC=example,DC=com";
        const string engKey = "guid:99991111222233334444555566667777";
        var liveEng = new AuthenticatedUser(CentralAuthProviders.Ldap, engKey, "eng.m5r", CentralRoles.Engineer)
        {
            DirectoryGroupDns = [adAlpha],
        };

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
                            ["eng.m5r"] = liveEng,
                        }));

                        var existingTime = services.FirstOrDefault(d => d.ServiceType == typeof(TimeProvider));
                        if (existingTime is not null) services.Remove(existingTime);
                        services.AddSingleton<TimeProvider>(clock);
                    });
                });

            using var admin = CreateHttpsClient(factory);
            using var eng = CreateHttpsClient(factory);
            using var anon = CreateHttpsClient(factory, handleCookies: false);

            var adminCsrf = await LoginAsync(admin, AdminUser, AdminPass, "local");
            var engCsrf = await LoginAsync(eng, "eng.m5r", "pass", "ldap");

            // (3) Failed login with attacker-controlled username & denied arbitrary routes MUST NOT store raw untrusted strings in audit!
            using (var badLogin = CreateApiJsonRequest(HttpMethod.Post, "/api/login",
                new { username = "ATTACKER_RAW_LOGIN_SECRET_123", password = "bad", provider = "local" }))
                Assert.Equal(HttpStatusCode.Unauthorized, (await anon.SendAsync(badLogin)).StatusCode);

            Assert.Equal(HttpStatusCode.Forbidden, (await eng.GetAsync("/api/history/ATTACKER_RAW_ROUTE_SNAP")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await eng.GetAsync("/api/sessions/ATTACKER_RAW_ROUTE_SESS/diagnostics")).StatusCode);

            var auditCheckText = await (await admin.GetAsync("/api/admin/audit?limit=100")).Content.ReadAsStringAsync();
            Assert.DoesNotContain("ATTACKER_RAW_LOGIN_SECRET_123", auditCheckText, StringComparison.Ordinal);
            Assert.DoesNotContain("ATTACKER_RAW_ROUTE_SNAP", auditCheckText, StringComparison.Ordinal);
            Assert.DoesNotContain("ATTACKER_RAW_ROUTE_SESS", auditCheckText, StringComparison.Ordinal);

            // Enable timeline history (30d overview) & grant eng Web canView+canSave
            using (var setReq = CreateApiJsonRequest(HttpMethod.Put, "/api/admin/history/settings",
                new { mode = "timeline", overviewDays = 30, detailsDays = 10, auditDays = 180, mcpDays = 90, cleanupHourUtc = 19 }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(setReq)).StatusCode);

            var histAdmin = await (await admin.GetAsync("/api/admin/history")).Content.ReadFromJsonAsync<JsonElement>();
            var engUserId = histAdmin.GetProperty("users").EnumerateArray()
                .Single(u => u.GetProperty("username").GetString() == "eng.m5r")
                .GetProperty("userId").GetString()!;
            using (var gReq = CreateApiJsonRequest(HttpMethod.Put, $"/api/admin/history/users/{engUserId}", new { canView = true, canSave = true }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(gReq)).StatusCode);

            // Create Alpha and Beta groups & connect real v4 mTLS device
            string alphaId, betaId;
            using (var gA = CreateApiJsonRequest(HttpMethod.Post, "/api/device-groups", new { name = "R3Alpha", cidrs = Array.Empty<string>(), adGroupDns = new[] { adAlpha } }, adminCsrf))
                alphaId = (await (await admin.SendAsync(gA)).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString()!;
            using (var gB = CreateApiJsonRequest(HttpMethod.Post, "/api/device-groups", new { name = "R3Beta", cidrs = Array.Empty<string>(), adGroupDns = new[] { adBeta } }, adminCsrf))
                betaId = (await (await admin.SendAsync(gB)).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString()!;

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
                    ClientVersion = "0.3.0-m5r3",
                    PinStore = pinStore,
                },
                new MinimalOverviewCollector());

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

            using (var route = CreateApiJsonRequest(HttpMethod.Put, $"/api/approvals/{reqId}/group", new { groupId = alphaId }, adminCsrf))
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
                    var dResp = await eng.GetAsync($"/api/sessions/{sessionId}/diagnostics");
                    if (dResp.StatusCode == HttpStatusCode.OK)
                    {
                        var j = await dResp.Content.ReadFromJsonAsync<JsonElement>();
                        if (j.GetProperty("overview").ValueKind == JsonValueKind.Object)
                        {
                            generation = j.GetProperty("generation").GetInt64();
                            break;
                        }
                    }
                }
                await Task.Delay(50);
            }
            var deviceId = SpkiFingerprint.ComputeHex(clientCert);

            // Claim & save S1
            using (var claim = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/claim", "{}", engCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await eng.SendAsync(claim)).StatusCode);
            string snap1Id;
            using (var save1 = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/history", new { generation, confirm = true }, engCsrf))
                snap1Id = (await (await eng.SendAsync(save1)).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString()!;

            // Move Alpha -> Beta -> Alpha: S1 MUST be permanently invalidated (inaccessible) WITHOUT being deleted prematurely!
            using (var moveB = CreateApiJsonRequest(HttpMethod.Put, $"/api/devices/{deviceId}/group", new { groupId = betaId }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(moveB)).StatusCode);
            using (var moveA = CreateApiJsonRequest(HttpMethod.Put, $"/api/devices/{deviceId}/group", new { groupId = alphaId }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(moveA)).StatusCode);

            Assert.Equal(0, (await (await eng.GetAsync("/api/history")).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("totalCount").GetInt32());
            Assert.Equal(HttpStatusCode.NotFound, (await eng.GetAsync($"/api/history/{snap1Id}")).StatusCode);

            // S1 row MUST still exist in storage (invalidated, NOT prematurely deleted!) until retention cleanup!
            var usageAfterMove = (await (await admin.GetAsync("/api/admin/history")).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("usage");
            Assert.Equal(1, usageAfterMove.GetProperty("snapshotCount").GetInt32());

            // Reclaim, save S2, revoke device: S2 invalidated (NOT deleted), usage.snapshotCount == 2!
            using (var claim2 = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/claim", "{}", engCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await eng.SendAsync(claim2)).StatusCode);
            using (var save2 = CreateApiJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/history", new { generation, confirm = true }, engCsrf))
                Assert.Equal(HttpStatusCode.Created, (await eng.SendAsync(save2)).StatusCode);
            using (var rev = CreateApiJsonRequest(HttpMethod.Post, $"/api/devices/{deviceId}/revoke", new { confirm = true }, adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(rev)).StatusCode);

            Assert.Equal(0, (await (await eng.GetAsync("/api/history")).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("totalCount").GetInt32());
            var usageAfterRevoke = (await (await admin.GetAsync("/api/admin/history")).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("usage");
            Assert.Equal(2, usageAfterRevoke.GetProperty("snapshotCount").GetInt32());

            // Advance past overviewDays (31d) & run retention cleanup -> BOTH invalidated snapshots age out cleanly!
            clock.Advance(TimeSpan.FromDays(31));
            adminCsrf = await LoginAsync(admin, AdminUser, AdminPass, "local");
            using (var cleanup = CreateApiJsonRequest(HttpMethod.Post, "/api/admin/history/cleanup", new { confirm = true }, adminCsrf))
            {
                var cJson = await (await admin.SendAsync(cleanup)).Content.ReadFromJsonAsync<JsonElement>();
                Assert.Equal(2, cJson.GetProperty("snapshotsDeleted").GetInt32());
            }

            var usageAfterRetention = (await (await admin.GetAsync("/api/admin/history")).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("usage");
            Assert.Equal(0, usageAfterRetention.GetProperty("snapshotCount").GetInt32());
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
    public async Task M5Review4_AdminMcpSummary_FiltersAgedOutCallsByMcpDaysBeforeCleanup_Preserving200Cap()
    {
        var clock = new TestClock(DateTimeOffset.Parse("2026-12-28T00:00:00Z"));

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
                    var existingTime = services.FirstOrDefault(d => d.ServiceType == typeof(TimeProvider));
                    if (existingTime is not null) services.Remove(existingTime);
                    services.AddSingleton<TimeProvider>(clock);
                });
            });

        using var admin = CreateHttpsClient(factory);
        var adminCsrf = await LoginAsync(admin, AdminUser, AdminPass, "local");

        // Persist mcpDays = 90
        using (var set90 = CreateApiJsonRequest(HttpMethod.Put, "/api/admin/history/settings",
            new { mode = "off", overviewDays = 90, detailsDays = 30, auditDays = 180, mcpDays = 90, cleanupHourUtc = 19 }, adminCsrf))
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(set90)).StatusCode);

        var mcpStore = factory.Services.GetRequiredService<IMcpStore>();
        var now = clock.GetUtcNow();

        // Seed 2000-01-01 aged-out row, exact -90d boundary row (must be excluded by strict >), and recent -10d row — WITHOUT running cleanup!
        await mcpStore.RecordCallAsync(DateTimeOffset.Parse("2000-01-01T00:00:00Z"), "old-user", "tok-old", "list_devices", "ok", CancellationToken.None);
        await mcpStore.RecordCallAsync(now.AddDays(-90), "boundary-user", "tok-bnd", "list_sessions", "ok", CancellationToken.None);
        await mcpStore.RecordCallAsync(now.AddDays(-10), "recent-user", "tok-rec", "list_devices", "ok", CancellationToken.None);

        var resp90 = await (await admin.GetAsync("/api/admin/mcp")).Content.ReadFromJsonAsync<JsonElement>();
        var calls90 = resp90.GetProperty("calls").EnumerateArray().ToList();
        Assert.Single(calls90);
        Assert.Equal("tok-rec", calls90[0].GetProperty("tokenId").GetString());

        // Lower mcpDays to 5 (still without running cleanup) -> -10d row is now hidden on read immediately!
        using (var set5 = CreateApiJsonRequest(HttpMethod.Put, "/api/admin/history/settings",
            new { mode = "off", overviewDays = 90, detailsDays = 30, auditDays = 180, mcpDays = 5, cleanupHourUtc = 19 }, adminCsrf))
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(set5)).StatusCode);

        var resp5 = await (await admin.GetAsync("/api/admin/mcp")).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Empty(resp5.GetProperty("calls").EnumerateArray());

        // M4 200-call cap remains intact for recent unexpired calls
        for (var i = 0; i < 205; i++)
        {
            await mcpStore.RecordCallAsync(now.AddMinutes(-1).AddSeconds(i * 0.1), "cap-user", $"tok-{i:D3}", "list_devices", "ok", CancellationToken.None);
        }

        var respCap = await (await admin.GetAsync("/api/admin/mcp")).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(MySqlMcpStore.MaxRecentCalls, respCap.GetProperty("calls").GetArrayLength());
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

    private sealed class ThrowingAuditStore(string secretMsg) : IAuditStore
    {
        public Task RecordAsync(DateTimeOffset atUtc, string source, string actor, string action, string? target, string outcome, CancellationToken ct)
            => throw new InvalidOperationException(secretMsg);
        public Task<(IReadOnlyList<AuditRowDto> Items, int TotalCount)> QueryAsync(string? sourceFilter, string? actionFilter, DateTimeOffset minWebSystemAtUtc, DateTimeOffset minMcpAtUtc, int offset, int limit, CancellationToken ct)
            => throw new NotImplementedException();
        public Task<int> DeleteExpiredInBatchesAsync(DateTimeOffset webSystemCutoffUtc, DateTimeOffset mcpCutoffUtc, int batchSize, CancellationToken ct)
            => throw new NotImplementedException();
        public Task<int> GetCountAsync(CancellationToken ct)
            => throw new NotImplementedException();
    }

    private sealed class LogCaptureProvider : ILoggerProvider
    {
        private readonly object _sync = new();
        private readonly List<(LogLevel Level, string Message)> _entries = [];
        public IReadOnlyList<(LogLevel Level, string Message)> Entries { get { lock (_sync) { return _entries.ToList(); } } }
        public ILogger CreateLogger(string categoryName) => new CaptureLogger(this);
        public void Dispose() { }
        private void Add(LogLevel level, string msg) { lock (_sync) { _entries.Add((level, msg)); } }
        private sealed class CaptureLogger(LogCaptureProvider owner) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
                => owner.Add(logLevel, formatter(state, exception));
        }
    }

    private sealed class MinimalOverviewCollector : ISystemOverviewCollector
    {
        public Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken) =>
            Task.FromResult(new SystemOverview
            {
                DeviceId = deviceId,
                ClientVersion = "0.3.0-m5r3",
                ComputerName = OverviewField<string>.FromValue("M5R3-HOST"),
                WindowsVersion = OverviewField<string>.FromValue("Windows 11 Enterprise"),
                WindowsBuild = OverviewField<string>.FromValue("26100.1"),
                OsArchitecture = OverviewField<string>.FromValue("X64"),
                Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(1)),
                CollectedAtUtc = DateTimeOffset.UtcNow,
            });
    }
}
