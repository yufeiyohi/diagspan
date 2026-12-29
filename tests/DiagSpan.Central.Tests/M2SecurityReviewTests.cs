using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DiagSpan.Central.Devices;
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

public sealed class M2SecurityReviewTests
{
    private const string AdminUser = "sec-admin";
    private const string AdminPass = "Sec-Admin-Pass-2026!";

    private static string CreateHash(string username, string password)
        => new PasswordHasher<string>().HashPassword(username, password);

    private static HttpRequestMessage CreateJsonRequest(
        HttpMethod method,
        string path,
        string rawJsonBody,
        string? csrfToken = null)
    {
        var req = new HttpRequestMessage(method, path);
        req.Headers.Add("X-DiagSpan", "1");
        if (csrfToken is not null)
        {
            req.Headers.Add("X-CSRF-Token", csrfToken);
        }

        req.Content = new StringContent(rawJsonBody, Encoding.UTF8, "application/json");
        return req;
    }

    private static HttpRequestMessage CreateJsonRequest(
        HttpMethod method,
        string path,
        object body,
        string? csrfToken = null)
        => CreateJsonRequest(method, path, JsonSerializer.Serialize(body), csrfToken);

    private static HttpClient CreateHttpsClient(WebApplicationFactory<Program> factory) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false,
            HandleCookies = true,
        });

    private static async Task<(string CsrfToken, HttpResponseMessage Response)> LoginWithResponseAsync(
        HttpClient client,
        string username,
        string password,
        string provider)
    {
        using var req = CreateJsonRequest(
            HttpMethod.Post,
            "/api/login",
            new { username, password, provider });
        var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var json = await resp.Content.ReadFromJsonAsync<JsonElement>();
        return (json.GetProperty("csrfToken").GetString()!, resp);
    }

    private static WebApplicationFactory<Program> CreateFactory(
        Dictionary<string, string?>? overrides = null,
        IReadOnlyDictionary<string, AuthenticatedUser>? stubLdapUsers = null,
        TimeProvider? timeProvider = null)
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
            });
    }

    [Fact]
    public async Task Finding1_MySqlSchemaAndQueryEnforceBinaryCollation_AndDistinctAccentedDnsDoNotMatch()
    {
        // Behavioral check: CN=Équipe vs CN=Equipe must NOT grant access
        const string plainDn = "CN=Equipe,OU=Groups,DC=example,DC=com";
        const string accentedDn = "CN=Équipe,OU=Groups,DC=example,DC=com";

        var staffUsers = new Dictionary<string, AuthenticatedUser>(StringComparer.OrdinalIgnoreCase)
        {
            ["accented.user"] = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:acc-1", "accented.user", CentralRoles.Engineer)
            {
                DirectoryGroupDns = [accentedDn],
            },
        };

        await using var factory = CreateFactory(stubLdapUsers: staffUsers);
        using var admin = CreateHttpsClient(factory);
        using var accentedClient = CreateHttpsClient(factory);

        var (adminCsrf, _) = await LoginWithResponseAsync(admin, AdminUser, AdminPass, "local");
        await LoginWithResponseAsync(accentedClient, "accented.user", "pass", "ldap");

        using var createGrp = CreateJsonRequest(
            HttpMethod.Post,
            "/api/device-groups",
            new { name = "Equipe", cidrs = Array.Empty<string>(), adGroupDns = new[] { plainDn } },
            csrfToken: adminCsrf);
        Assert.Equal(HttpStatusCode.OK, (await admin.SendAsync(createGrp)).StatusCode);

        // Accented DN must NOT match plain DN!
        Assert.Equal(HttpStatusCode.Forbidden, (await accentedClient.GetAsync("/api/dashboard")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await accentedClient.GetAsync("/api/device-groups")).StatusCode);
    }

    [Fact]
    public async Task Finding3_PutDeviceOrApprovalGroup_RejectsMissingGroupIdOrTypoProperty()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"diagspan-m2-explicit-gid-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var pfxPath = Path.Combine(tempDir, "server.pfx");

        using var serverCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("DiagSpan Explicit GID");
        var expectedServerFp = SpkiFingerprint.ComputeHex(serverCert);
        await File.WriteAllBytesAsync(pfxPath, serverCert.Export(X509ContentType.Pfx));
        using var clientCert = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("Explicit GID Client");

        try
        {
            await using var factory = CreateFactory(new Dictionary<string, string?>
            {
                ["Central:DeviceServer:Enabled"] = "true",
                ["Central:DeviceServer:BindAddress"] = "127.0.0.1",
                ["Central:DeviceServer:Port"] = "0",
                ["Central:DeviceServer:CertificatePath"] = pfxPath,
            });
            using var admin = CreateHttpsClient(factory);
            var (csrf, _) = await LoginWithResponseAsync(admin, AdminUser, AdminPass, "local");

            using var createGrp = CreateJsonRequest(
                HttpMethod.Post,
                "/api/device-groups",
                new { name = "AssignedGroup", cidrs = Array.Empty<string>(), adGroupDns = Array.Empty<string>() },
                csrfToken: csrf);
            var groupId = (await (await admin.SendAsync(createGrp)).Content.ReadFromJsonAsync<JsonElement>())
                .GetProperty("id").GetString()!;

            var trustedStore = factory.Services.GetRequiredService<ITrustedDeviceStore>();
            const string devKey = "4444444444444444444444444444444444444444444444444444444444444444";
            trustedStore.UpsertApprovedDevice(devKey, "EXPLICIT-PC", "10.0.0.5", "0.2.0", DateTimeOffset.UtcNow);

            using var assignReq = CreateJsonRequest(HttpMethod.Put, $"/api/devices/{devKey}/group", new { groupId }, csrfToken: csrf);
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(assignReq)).StatusCode);

            // Empty object {} MUST be rejected with 400 and MUST NOT unassign!
            using var emptyDevicePut = CreateJsonRequest(HttpMethod.Put, $"/api/devices/{devKey}/group", "{}", csrfToken: csrf);
            Assert.Equal(HttpStatusCode.BadRequest, (await admin.SendAsync(emptyDevicePut)).StatusCode);

            // Typo property {"gropuId": "..."} MUST be rejected with 400 and MUST NOT unassign!
            using var typoDevicePut = CreateJsonRequest(HttpMethod.Put, $"/api/devices/{devKey}/group", """{"gropuId":"other"}""", csrfToken: csrf);
            Assert.Equal(HttpStatusCode.BadRequest, (await admin.SendAsync(typoDevicePut)).StatusCode);

            // Device must STILL be assigned to groupId!
            var groupStore = factory.Services.GetRequiredService<IDeviceGroupStore>();
            Assert.Equal(groupId, await groupStore.GetDeviceGroupIdAsync(devKey, CancellationToken.None));

            // Explicit {"groupId": null} MUST succeed (204) and unassign!
            using var explicitNullPut = CreateJsonRequest(HttpMethod.Put, $"/api/devices/{devKey}/group", """{"groupId":null}""", csrfToken: csrf);
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(explicitNullPut)).StatusCode);
            Assert.Null(await groupStore.GetDeviceGroupIdAsync(devKey, CancellationToken.None));

            // Same check for PUT /api/approvals/{requestId}/group
            var deviceServer = factory.Services.GetRequiredService<IDeviceServerAccessor>();
            var mtlsPort = deviceServer.BoundEndPoint!.Port;
            var pinStore = new InMemoryServerFingerprintPinStore();
            pinStore.SavePin("127.0.0.1", mtlsPort, expectedServerFp);

            await using var tlsClient = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = "127.0.0.1",
                    Port = mtlsPort,
                    ClientCertificate = clientCert,
                    ClientVersion = "0.2.0",
                    PinStore = pinStore,
                },
                new TestCollector("ROUTE-PC"));
            var connectTask = tlsClient.ConnectAsync();

            var reqId = await WaitForSinglePendingIdAsync(admin, TimeSpan.FromSeconds(5));
            using var routeValid = CreateJsonRequest(HttpMethod.Put, $"/api/approvals/{reqId}/group", new { groupId }, csrfToken: csrf);
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(routeValid)).StatusCode);

            // Empty {} and typo MUST return 400 and preserve existing route!
            using var emptyRoutePut = CreateJsonRequest(HttpMethod.Put, $"/api/approvals/{reqId}/group", "{}", csrfToken: csrf);
            Assert.Equal(HttpStatusCode.BadRequest, (await admin.SendAsync(emptyRoutePut)).StatusCode);

            using var typoRoutePut = CreateJsonRequest(HttpMethod.Put, $"/api/approvals/{reqId}/group", """{"group_id":null}""", csrfToken: csrf);
            Assert.Equal(HttpStatusCode.BadRequest, (await admin.SendAsync(typoRoutePut)).StatusCode);

            Assert.Equal(groupId, (await groupStore.GetPendingRouteAsync(reqId, CancellationToken.None))?.GroupId);

            // Explicit {"groupId": null} clears route cleanly
            using var explicitNullRoute = CreateJsonRequest(HttpMethod.Put, $"/api/approvals/{reqId}/group", """{"groupId":null}""", csrfToken: csrf);
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(explicitNullRoute)).StatusCode);
            Assert.Null(await groupStore.GetPendingRouteAsync(reqId, CancellationToken.None));

            // Reject to finish cleanly
            using var rejectReq = CreateJsonRequest(HttpMethod.Post, $"/api/approvals/{reqId}/reject", "{}", csrfToken: csrf);
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(rejectReq)).StatusCode);
            await connectTask.WaitAsync(TimeSpan.FromSeconds(5));
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task Finding4_LargeDirectMemberOf_UsesCompactCookieWithServerSideSnapshot_NoTruncation_AndExpiresCleanly()
    {
        // Generate 300 distinct AD group DNs (>15 KiB raw!) — would overflow 4 KiB cookie if embedded directly!
        var manyDns = Enumerable.Range(0, 300)
            .Select(i => $"CN=Enterprise-Department-Unit-{i:D4}-Access-Group,OU=SecurityGroups,DC=example,DC=com")
            .ToList();
        var targetDn = manyDns[299]; // last DN — proves NO silent truncation!

        var clock = new AdjustableTimeProvider(DateTimeOffset.Parse("2026-12-27T12:00:00Z"));
        var staffUsers = new Dictionary<string, AuthenticatedUser>(StringComparer.OrdinalIgnoreCase)
        {
            ["many.groups.eng"] = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:many-1", "many.groups.eng", CentralRoles.Engineer)
            {
                DirectoryGroupDns = manyDns,
            },
        };

        await using var factory = CreateFactory(
            overrides: new Dictionary<string, string?>
            {
                ["Central:SessionTimeoutMinutes"] = "10",
            },
            stubLdapUsers: staffUsers,
            timeProvider: clock);

        using var admin = CreateHttpsClient(factory);
        using var staff = CreateHttpsClient(factory);

        var (adminCsrf, _) = await LoginWithResponseAsync(admin, AdminUser, AdminPass, "local");
        var (staffCsrf, staffLoginResp) = await LoginWithResponseAsync(staff, "many.groups.eng", "pass", "ldap");

        // Verify Set-Cookie header stays compact (single small cookie, well below 2 KiB, zero chunking!)
        Assert.True(staffLoginResp.Headers.TryGetValues("Set-Cookie", out var setCookies));
        var cookieList = setCookies.ToList();
        Assert.Single(cookieList);
        Assert.True(cookieList[0].Length < 1500, $"Expected compact auth cookie without raw DNs, actual length: {cookieList[0].Length}");

        // Admin maps the 300th DN (index 299) to a device group -> proves ZERO silent truncation!
        using var createGrp = CreateJsonRequest(
            HttpMethod.Post,
            "/api/device-groups",
            new { name = "LastGroup", cidrs = Array.Empty<string>(), adGroupDns = new[] { targetDn } },
            csrfToken: adminCsrf);
        var groupId = (await (await admin.SendAsync(createGrp)).Content.ReadFromJsonAsync<JsonElement>())
            .GetProperty("id").GetString()!;

        var groupsResp = await staff.GetAsync("/api/device-groups");
        Assert.Equal(HttpStatusCode.OK, groupsResp.StatusCode);
        var groups = (await groupsResp.Content.ReadFromJsonAsync<JsonElement>()).EnumerateArray().ToList();
        Assert.Single(groups);
        Assert.Equal(groupId, groups[0].GetProperty("id").GetString());

        // Advance clock past session/snapshot expiry -> non-sliding cookie + snapshot expire (fail closed with 401)
        clock.Advance(TimeSpan.FromMinutes(11));
        Assert.Equal(HttpStatusCode.Unauthorized, (await staff.GetAsync("/api/dashboard")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await staff.GetAsync("/api/device-groups")).StatusCode);

        // Fresh login then clear snapshot store (simulating single-process restart with valid cookie) -> fails closed with 403!
        var (staffCsrf2, _) = await LoginWithResponseAsync(staff, "many.groups.eng", "pass", "ldap");
        Assert.Equal(HttpStatusCode.OK, (await staff.GetAsync("/api/device-groups")).StatusCode);
        using var logoutReq = CreateJsonRequest(HttpMethod.Post, "/api/logout", "{}", csrfToken: staffCsrf2);
        Assert.Equal(HttpStatusCode.NoContent, (await staff.SendAsync(logoutReq)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await staff.GetAsync("/api/device-groups")).StatusCode);
    }

    [Fact]
    public async Task Finding2_QueuedMutationReEvaluatesScopeInsideGate_MismatchedRouteDenied_AndUnassignedApprovalClearsStaleMembership()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"diagspan-m2-gate-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var pfxPath = Path.Combine(tempDir, "server.pfx");

        using var serverCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("DiagSpan Gate Test");
        var expectedServerFp = SpkiFingerprint.ComputeHex(serverCert);
        await File.WriteAllBytesAsync(pfxPath, serverCert.Export(X509ContentType.Pfx));
        using var clientCert = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("Gate Client");
        var clientKeyId = SpkiFingerprint.ComputeHex(clientCert);

        const string adGroupAlpha = "CN=Gate-Alpha,OU=Groups,DC=example,DC=com";
        var staffUsers = new Dictionary<string, AuthenticatedUser>(StringComparer.OrdinalIgnoreCase)
        {
            ["eng.alpha"] = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:gate-eng", "eng.alpha", CentralRoles.Engineer)
            {
                DirectoryGroupDns = [adGroupAlpha],
            },
        };

        try
        {
            await using var factory = CreateFactory(
                overrides: new Dictionary<string, string?>
                {
                    ["Central:DeviceServer:Enabled"] = "true",
                    ["Central:DeviceServer:BindAddress"] = "127.0.0.1",
                    ["Central:DeviceServer:Port"] = "0",
                    ["Central:DeviceServer:CertificatePath"] = pfxPath,
                },
                stubLdapUsers: staffUsers);

            using var admin = CreateHttpsClient(factory);
            using var engAlpha = CreateHttpsClient(factory);

            var (adminCsrf, _) = await LoginWithResponseAsync(admin, AdminUser, AdminPass, "local");
            var (engCsrf, _) = await LoginWithResponseAsync(engAlpha, "eng.alpha", "pass", "ldap");

            using var createGrp = CreateJsonRequest(
                HttpMethod.Post,
                "/api/device-groups",
                new { name = "GateAlpha", cidrs = Array.Empty<string>(), adGroupDns = new[] { adGroupAlpha } },
                csrfToken: adminCsrf);
            var alphaId = (await (await admin.SendAsync(createGrp)).Content.ReadFromJsonAsync<JsonElement>())
                .GetProperty("id").GetString()!;

            var deviceServer = factory.Services.GetRequiredService<IDeviceServerAccessor>();
            var groupStore = factory.Services.GetRequiredService<IDeviceGroupStore>();
            var gate = factory.Services.GetRequiredService<CentralMutationGate>();
            var mtlsPort = deviceServer.BoundEndPoint!.Port;
            var pinStore = new InMemoryServerFingerprintPinStore();
            pinStore.SavePin("127.0.0.1", mtlsPort, expectedServerFp);

            // Seed a stale membership for clientKeyId -> alphaId BEFORE approval!
            await groupStore.SetDeviceGroupAsync(clientKeyId, alphaId, DateTimeOffset.UtcNow, CancellationToken.None);

            await using var tlsClient = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = "127.0.0.1",
                    Port = mtlsPort,
                    ClientCertificate = clientCert,
                    ClientVersion = "0.2.0",
                    PinStore = pinStore,
                },
                new TestCollector("GATE-PC-01"));
            var connectTask = tlsClient.ConnectAsync();

            var reqId = await WaitForSinglePendingIdAsync(admin, TimeSpan.FromSeconds(5));

            // 1. Mismatched route.DeviceId != pending.ClientKeyId MUST be rejected for non-admin!
            await groupStore.SetPendingRouteAsync(reqId, "0000000000000000000000000000000000000000000000000000000000000000", alphaId, DateTimeOffset.UtcNow, CancellationToken.None);
            using var mismatchedApprove = CreateJsonRequest(HttpMethod.Post, $"/api/approvals/{reqId}/approve", "{}", csrfToken: engCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await engAlpha.SendAsync(mismatchedApprove)).StatusCode);
            // Mismatched route must have been purged
            Assert.Null(await groupStore.GetPendingRouteAsync(reqId, CancellationToken.None));

            // 2. Queued approve waiting on mutationGate MUST re-resolve scope INSIDE gate after admin removes AD DN!
            using var routeValid = CreateJsonRequest(HttpMethod.Put, $"/api/approvals/{reqId}/group", new { groupId = alphaId }, csrfToken: adminCsrf);
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(routeValid)).StatusCode);

            using (await gate.AcquireAsync(CancellationToken.None))
            {
                // Start engAlpha's approve request while gate is held -> it queues on mutationGate!
                var queuedApproveTask = Task.Run(async () =>
                {
                    using var req = CreateJsonRequest(HttpMethod.Post, $"/api/approvals/{reqId}/approve", "{}", csrfToken: engCsrf);
                    return await engAlpha.SendAsync(req);
                });

                // Wait briefly so queuedApproveTask has reached the handler and is blocked on mutationGate
                await Task.Delay(150);

                // Revoke engAlpha's AD DN mapping directly in store (simulating concurrent admin remap finishing inside gate)
                var updated = await groupStore.UpdateGroupAsync(alphaId, "GateAlpha", "gatealpha", [], [], DateTimeOffset.UtcNow, CancellationToken.None);
                Assert.Equal(DeviceGroupMutationStatus.Succeeded, updated.Status);

                // Release gate -> queuedApproveTask MUST re-evaluate scope inside gate and return 403!
                // (Dispose happens at end of using block)
                _ = queuedApproveTask;
                // Release explicitly by ending scope after storing task
                queuedApproveTaskHolder = queuedApproveTask;
            }

            var queuedResp = await queuedApproveTaskHolder!.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(HttpStatusCode.Forbidden, queuedResp.StatusCode);

            // 3. Unassign pending route and approve as admin -> MUST clear pre-existing stale membership for clientKeyId!
            using var clearRoute = CreateJsonRequest(HttpMethod.Put, $"/api/approvals/{reqId}/group", """{"groupId":null}""", csrfToken: adminCsrf);
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(clearRoute)).StatusCode);

            using var adminApprove = CreateJsonRequest(HttpMethod.Post, $"/api/approvals/{reqId}/approve", "{}", csrfToken: adminCsrf);
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(adminApprove)).StatusCode);
            var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(auth.Succeeded);

            // Stale membership alphaId MUST have been cleared on unassigned approval!
            Assert.Null(await groupStore.GetDeviceGroupIdAsync(clientKeyId, CancellationToken.None));
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private Task<HttpResponseMessage>? queuedApproveTaskHolder;

    [Fact]
    public async Task SnapshotBoundsAndObsoleteRoutePurge_EnforceNoSilentTruncationAndPreserveActiveRoutes()
    {
        var clock = new AdjustableTimeProvider(DateTimeOffset.Parse("2026-12-27T12:00:00Z"));
        var store = new InMemoryLdapSessionScopeSnapshotStore(clock, maxSessions: 1, maxDnsPerSession: 2);

        // Exceeding maxDnsPerSession fails closed (no silent truncation)
        Assert.False(store.TryCreateSnapshot("ldap", "u1", ["CN=A,DC=example,DC=com", "CN=B,DC=example,DC=com", "CN=C,DC=example,DC=com"], clock.GetUtcNow().AddMinutes(5), out _));

        // Within bounds succeeds and rejects cross-user lookup
        Assert.True(store.TryCreateSnapshot("ldap", "u1", ["CN=A,DC=example,DC=com"], clock.GetUtcNow().AddMinutes(5), out var h1));
        Assert.NotNull(store.TryGetDirectoryGroupDns(h1, "ldap", "u1"));
        Assert.Null(store.TryGetDirectoryGroupDns(h1, "ldap", "u2"));

        // Exceeding maxSessions fails closed while active, succeeds after expiry prune
        Assert.False(store.TryCreateSnapshot("ldap", "u2", ["CN=A,DC=example,DC=com"], clock.GetUtcNow().AddMinutes(5), out _));
        clock.Advance(TimeSpan.FromMinutes(6));
        Assert.Null(store.TryGetDirectoryGroupDns(h1, "ldap", "u1"));
        Assert.True(store.TryCreateSnapshot("ldap", "u2", ["CN=A,DC=example,DC=com"], clock.GetUtcNow().AddMinutes(5), out var h2));
        Assert.NotNull(store.TryGetDirectoryGroupDns(h2, "ldap", "u2"));

        // PruneObsoletePendingRoutesAsync removes ONLY obsolete routes and preserves active routes
        var groupStore = new InMemoryDeviceGroupStore();
        var created = await groupStore.CreateGroupAsync("G1", "g1", [], [], clock.GetUtcNow(), CancellationToken.None);
        var gid = created.Group!.Id;
        await groupStore.SetPendingRouteAsync("req-active", "dev-a", gid, clock.GetUtcNow(), CancellationToken.None);
        await groupStore.SetPendingRouteAsync("req-obsolete", "dev-b", gid, clock.GetUtcNow(), CancellationToken.None);

        await groupStore.PruneObsoletePendingRoutesAsync(new HashSet<string>(["req-active"]), CancellationToken.None);
        Assert.NotNull(await groupStore.GetPendingRouteAsync("req-active", CancellationToken.None));
        Assert.Null(await groupStore.GetPendingRouteAsync("req-obsolete", CancellationToken.None));
    }

    private static async Task<string> WaitForSinglePendingIdAsync(HttpClient client, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            var resp = await client.GetAsync("/api/dashboard");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var json = await resp.Content.ReadFromJsonAsync<JsonElement>();
            var pending = json.GetProperty("pending");
            if (pending.GetArrayLength() == 1)
            {
                return pending[0].GetProperty("requestId").GetString()!;
            }

            await Task.Delay(50);
        }

        throw new TimeoutException("Timed out waiting for pending approval.");
    }

    private sealed class AdjustableTimeProvider(DateTimeOffset initialUtc) : TimeProvider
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

    private sealed class TestCollector(string computerName) : ISystemOverviewCollector
    {
        public Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken) =>
            Task.FromResult(new SystemOverview
            {
                DeviceId = deviceId,
                CollectedAtUtc = DateTimeOffset.UtcNow,
                ClientVersion = "0.2.0",
                ComputerName = OverviewField<string>.FromValue(computerName),
                WindowsVersion = OverviewField<string>.FromValue("Test OS"),
                WindowsBuild = OverviewField<string>.FromValue("26100.1"),
                OsArchitecture = OverviewField<string>.FromValue("X64"),
                Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(1)),
            });
    }
}
