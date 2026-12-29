using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DiagSpan.Central.Devices;
using DiagSpan.Central.Models;
using DiagSpan.Central.Security;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Storage;
using DiagSpan.Core.Transport;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace DiagSpan.Central.Tests;

public sealed class DeviceGroupsScopingAndRevokeApiTests
{
    private const string AdminUser = "m2-admin";
    private const string AdminPass = "M2-Admin-Pass-2026!";

    private static string CreateHash(string username, string password)
        => new PasswordHasher<string>().HashPassword(username, password);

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

    private static HttpClient CreateHttpsClient(WebApplicationFactory<Program> factory) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false,
            HandleCookies = true,
        });

    private static async Task<string> LoginAsync(HttpClient client, string username, string password, string provider)
    {
        using var req = CreateJsonRequest(
            HttpMethod.Post,
            "/api/login",
            new { username, password, provider });
        var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var json = await resp.Content.ReadFromJsonAsync<JsonElement>();
        return json.GetProperty("csrfToken").GetString()!;
    }

    private static WebApplicationFactory<Program> CreateFactory(
        Dictionary<string, string?>? overrides = null,
        IReadOnlyDictionary<string, AuthenticatedUser>? stubLdapUsers = null)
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
                if (stubLdapUsers is not null)
                {
                    builder.ConfigureServices(services =>
                    {
                        var existing = services.FirstOrDefault(d => d.ImplementationType == typeof(LdapAuthProvider));
                        if (existing is not null)
                        {
                            services.Remove(existing);
                        }

                        services.AddSingleton<IAuthProvider>(new StubLdapProvider(stubLdapUsers));
                    });
                }
            });
    }

    [Fact]
    public async Task DeviceGroupsCrud_ValidatesInputUniqueCidrsCsrfAndNonEmptyDelete()
    {
        await using var factory = CreateFactory();
        using var admin = CreateHttpsClient(factory);
        var csrf = await LoginAsync(admin, AdminUser, AdminPass, "local");

        // Initially empty JSON array
        var list0 = await admin.GetAsync("/api/device-groups");
        Assert.Equal(HttpStatusCode.OK, list0.StatusCode);
        var list0Json = await list0.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(JsonValueKind.Array, list0Json.ValueKind);
        Assert.Empty(list0Json.EnumerateArray());

        // CSRF / header / content-type enforced on POST/PUT/DELETE
        using var noCsrfPost = CreateJsonRequest(
            HttpMethod.Post,
            "/api/device-groups",
            new { name = "HQ", cidrs = new[] { "10.10.0.0/16" }, adGroupDns = Array.Empty<string>() });
        Assert.Equal(HttpStatusCode.Forbidden, (await admin.SendAsync(noCsrfPost)).StatusCode);

        // Invalid name / invalid CIDR / invalid DN rejected with 400
        using var badCidr = CreateJsonRequest(
            HttpMethod.Post,
            "/api/device-groups",
            new { name = "BadCidr", cidrs = new[] { "10.10.0.1/16" }, adGroupDns = Array.Empty<string>() },
            csrfToken: csrf);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.SendAsync(badCidr)).StatusCode);

        using var badDn = CreateJsonRequest(
            HttpMethod.Post,
            "/api/device-groups",
            new { name = "BadDn", cidrs = Array.Empty<string>(), adGroupDns = new[] { "not-a-dn" } },
            csrfToken: csrf);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.SendAsync(badDn)).StatusCode);

        // Create Group A -> 200 { id, name, cidrs, adGroupDns }
        using var createA = CreateJsonRequest(
            HttpMethod.Post,
            "/api/device-groups",
            new
            {
                name = "Branch Alpha",
                cidrs = new[] { "10.10.0.0/16", "2001:db8:1::/48" },
                adGroupDns = new[] { "CN=Alpha-Team,OU=Groups,DC=example,DC=com" },
            },
            csrfToken: csrf);
        var respA = await admin.SendAsync(createA);
        Assert.Equal(HttpStatusCode.OK, respA.StatusCode);
        var groupA = await respA.Content.ReadFromJsonAsync<JsonElement>();
        var groupAId = groupA.GetProperty("id").GetString()!;
        Assert.False(string.IsNullOrWhiteSpace(groupAId));
        Assert.Equal("Branch Alpha", groupA.GetProperty("name").GetString());
        Assert.Equal(2, groupA.GetProperty("cidrs").GetArrayLength());
        Assert.Equal(1, groupA.GetProperty("adGroupDns").GetArrayLength());

        // Duplicate CIDR (including IPv4-mapped IPv6 equivalent!) -> 409 Conflict
        using var dupCidr = CreateJsonRequest(
            HttpMethod.Post,
            "/api/device-groups",
            new { name = "Branch Beta", cidrs = new[] { "::ffff:10.10.0.0/112" }, adGroupDns = Array.Empty<string>() },
            csrfToken: csrf);
        Assert.Equal(HttpStatusCode.Conflict, (await admin.SendAsync(dupCidr)).StatusCode);

        // Duplicate name -> 409 Conflict
        using var dupName = CreateJsonRequest(
            HttpMethod.Post,
            "/api/device-groups",
            new { name = "branch alpha", cidrs = Array.Empty<string>(), adGroupDns = Array.Empty<string>() },
            csrfToken: csrf);
        Assert.Equal(HttpStatusCode.Conflict, (await admin.SendAsync(dupName)).StatusCode);

        // Update Group A -> 200
        using var updateA = CreateJsonRequest(
            HttpMethod.Put,
            $"/api/device-groups/{groupAId}",
            new
            {
                name = "Branch Alpha Updated",
                cidrs = new[] { "10.10.0.0/16", "10.10.5.0/24" },
                adGroupDns = new[] { "CN=Alpha-Team,OU=Groups,DC=example,DC=com" },
            },
            csrfToken: csrf);
        var updatedResp = await admin.SendAsync(updateA);
        Assert.Equal(HttpStatusCode.OK, updatedResp.StatusCode);
        var updatedJson = await updatedResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("Branch Alpha Updated", updatedJson.GetProperty("name").GetString());

        // Assign an offline device to Group A -> DELETE must return 409 Conflict (nonempty)
        var trustedStore = factory.Services.GetRequiredService<ITrustedDeviceStore>();
        const string devKey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        trustedStore.UpsertApprovedDevice(devKey, "OFFLINE-PC-01", "10.10.5.42", "0.2.0", DateTimeOffset.UtcNow);

        using var assignReq = CreateJsonRequest(
            HttpMethod.Put,
            $"/api/devices/{devKey}/group",
            new { groupId = groupAId },
            csrfToken: csrf);
        Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(assignReq)).StatusCode);

        // DELETE without CSRF -> 403
        using var deleteNoCsrf = CreateJsonRequest(HttpMethod.Delete, $"/api/device-groups/{groupAId}", new { });
        Assert.Equal(HttpStatusCode.Forbidden, (await admin.SendAsync(deleteNoCsrf)).StatusCode);

        // DELETE nonempty -> 409
        using var deleteNonEmpty = CreateJsonRequest(HttpMethod.Delete, $"/api/device-groups/{groupAId}", new { }, csrfToken: csrf);
        Assert.Equal(HttpStatusCode.Conflict, (await admin.SendAsync(deleteNonEmpty)).StatusCode);

        // Unassign device -> DELETE succeeds with 204
        using var unassignReq = CreateJsonRequest(
            HttpMethod.Put,
            $"/api/devices/{devKey}/group",
            new { groupId = (string?)null },
            csrfToken: csrf);
        Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(unassignReq)).StatusCode);

        using var deleteEmpty = CreateJsonRequest(HttpMethod.Delete, $"/api/device-groups/{groupAId}", new { }, csrfToken: csrf);
        Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(deleteEmpty)).StatusCode);
    }

    [Fact]
    public async Task DevicesList_LongestPrefixRecommendation_IncludesIpv4Ipv6AndMapped_AndOfflineRevokeWorks()
    {
        await using var factory = CreateFactory();
        using var admin = CreateHttpsClient(factory);
        var csrf = await LoginAsync(admin, AdminUser, AdminPass, "local");

        // Broad /16 group and more-specific /24 group + IPv6 /64 group
        var broadId = await CreateGroupAsync(admin, csrf, "Broad16", ["10.20.0.0/16"], []);
        var specificId = await CreateGroupAsync(admin, csrf, "Specific24", ["10.20.30.0/24"], []);
        var ipv6Id = await CreateGroupAsync(admin, csrf, "IPv6Lab", ["2001:db8:abcd::/48"], []);

        var trustedStore = factory.Services.GetRequiredService<ITrustedDeviceStore>();
        const string devMapped = "1111111111111111111111111111111111111111111111111111111111111111";
        const string devBroad = "2222222222222222222222222222222222222222222222222222222222222222";
        const string devV6 = "3333333333333333333333333333333333333333333333333333333333333333";

        trustedStore.UpsertApprovedDevice(devMapped, "PC-MAPPED", "::ffff:10.20.30.77", "0.2.0", DateTimeOffset.UtcNow);
        trustedStore.UpsertApprovedDevice(devBroad, "PC-BROAD", "10.20.99.5", "0.2.0", DateTimeOffset.UtcNow);
        trustedStore.UpsertApprovedDevice(devV6, "PC-V6", "2001:db8:abcd:1::9", "0.2.0", DateTimeOffset.UtcNow);

        var devicesResp = await admin.GetAsync("/api/devices");
        Assert.Equal(HttpStatusCode.OK, devicesResp.StatusCode);
        var devices = (await devicesResp.Content.ReadFromJsonAsync<JsonElement>()).EnumerateArray().ToList();
        Assert.Equal(3, devices.Count);

        var dMapped = devices.Single(d => d.GetProperty("deviceId").GetString() == devMapped);
        Assert.Equal(specificId, dMapped.GetProperty("suggestedGroupId").GetString());
        Assert.Equal(JsonValueKind.Null, dMapped.GetProperty("groupId").ValueKind);
        Assert.False(dMapped.GetProperty("online").GetBoolean());
        Assert.True(!dMapped.TryGetProperty("sessionId", out var offlineSid) || offlineSid.ValueKind == JsonValueKind.Null);
        Assert.EndsWith("Z", dMapped.GetProperty("lastSeenAtUtc").GetString()!, StringComparison.Ordinal);

        var dBroad = devices.Single(d => d.GetProperty("deviceId").GetString() == devBroad);
        Assert.Equal(broadId, dBroad.GetProperty("suggestedGroupId").GetString());

        var dV6 = devices.Single(d => d.GetProperty("deviceId").GetString() == devV6);
        Assert.Equal(ipv6Id, dV6.GetProperty("suggestedGroupId").GetString());

        // Offline revoke requires { confirm: true }
        using var badRevoke = CreateJsonRequest(HttpMethod.Post, $"/api/devices/{devMapped}/revoke", new { confirm = false }, csrfToken: csrf);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.SendAsync(badRevoke)).StatusCode);

        using var okRevoke = CreateJsonRequest(HttpMethod.Post, $"/api/devices/{devMapped}/revoke", new { confirm = true }, csrfToken: csrf);
        Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(okRevoke)).StatusCode);
        Assert.False(trustedStore.IsTrusted(devMapped));
    }

    [Fact]
    public async Task RealMtlsV4_ExplicitPendingRouting_ScopedRoles_CrossGroupIsolation_DynamicRemap_AndLiveRevokeReconnect()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"diagspan-m2-mtls-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var pfxPath = Path.Combine(tempDir, "server.pfx");

        using var serverCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("DiagSpan Central M2 Test");
        var expectedServerFp = SpkiFingerprint.ComputeHex(serverCert);
        await File.WriteAllBytesAsync(pfxPath, serverCert.Export(X509ContentType.Pfx));

        using var clientCertA = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("M2 Client A");
        using var clientCertB = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("M2 Client B");
        var devKeyA = SpkiFingerprint.ComputeHex(clientCertA);
        var devKeyB = SpkiFingerprint.ComputeHex(clientCertB);

        const string adGroupAlpha = "CN=DiagSpan-Alpha,OU=Groups,DC=example,DC=com";
        const string adGroupBeta = "CN=DiagSpan-Beta,OU=Groups,DC=example,DC=com";

        var staffUsers = new Dictionary<string, AuthenticatedUser>(StringComparer.OrdinalIgnoreCase)
        {
            ["eng.alpha"] = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:eng-a", "eng.alpha", CentralRoles.Engineer)
            {
                DirectoryGroupDns = [adGroupAlpha],
            },
            ["lead.alpha"] = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:lead-a", "lead.alpha", CentralRoles.Lead)
            {
                DirectoryGroupDns = [adGroupAlpha],
            },
            ["viewer.alpha"] = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:view-a", "viewer.alpha", CentralRoles.Viewer)
            {
                DirectoryGroupDns = [adGroupAlpha],
            },
            ["eng.beta"] = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:eng-b", "eng.beta", CentralRoles.Engineer)
            {
                DirectoryGroupDns = [adGroupBeta],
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
            using var leadAlpha = CreateHttpsClient(factory);
            using var viewerAlpha = CreateHttpsClient(factory);
            using var engBeta = CreateHttpsClient(factory);

            var adminCsrf = await LoginAsync(admin, AdminUser, AdminPass, "local");
            var engAlphaCsrf = await LoginAsync(engAlpha, "eng.alpha", "pass", "ldap");
            var leadAlphaCsrf = await LoginAsync(leadAlpha, "lead.alpha", "pass", "ldap");
            var viewerAlphaCsrf = await LoginAsync(viewerAlpha, "viewer.alpha", "pass", "ldap");
            var engBetaCsrf = await LoginAsync(engBeta, "eng.beta", "pass", "ldap");

            // Before any device-group mapping exists, staff are unscoped -> 403 everywhere operational
            Assert.Equal(HttpStatusCode.Forbidden, (await engAlpha.GetAsync("/api/dashboard")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await engAlpha.GetAsync("/api/devices")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await engAlpha.GetAsync("/api/device-groups")).StatusCode);

            // Admin creates Alpha (with loopback CIDR 127.0.0.0/8 to test IP recommendation != authorization!) and Beta
            var alphaId = await CreateGroupAsync(admin, adminCsrf, "Alpha", ["127.0.0.0/8"], [adGroupAlpha]);
            var betaId = await CreateGroupAsync(admin, adminCsrf, "Beta", ["192.0.2.0/24"], [adGroupBeta]);

            // Scoped non-admins can list ONLY their allowed groups with cidrs & adGroupDns REDACTED to []
            var alphaGroupsResp = await viewerAlpha.GetAsync("/api/device-groups");
            Assert.Equal(HttpStatusCode.OK, alphaGroupsResp.StatusCode);
            var alphaGroups = (await alphaGroupsResp.Content.ReadFromJsonAsync<JsonElement>()).EnumerateArray().ToList();
            Assert.Single(alphaGroups);
            Assert.Equal(alphaId, alphaGroups[0].GetProperty("id").GetString());
            Assert.Empty(alphaGroups[0].GetProperty("cidrs").EnumerateArray());
            Assert.Empty(alphaGroups[0].GetProperty("adGroupDns").EnumerateArray());

            // Non-admins CANNOT create/update/delete groups, route, move, or revoke
            using var staffCreateGrp = CreateJsonRequest(
                HttpMethod.Post,
                "/api/device-groups",
                new { name = "Rogue", cidrs = Array.Empty<string>(), adGroupDns = Array.Empty<string>() },
                csrfToken: leadAlphaCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await leadAlpha.SendAsync(staffCreateGrp)).StatusCode);

            var deviceServer = factory.Services.GetRequiredService<IDeviceServerAccessor>();
            var mtlsPort = deviceServer.BoundEndPoint!.Port;
            var pinStore = new InMemoryServerFingerprintPinStore();
            pinStore.SavePin("127.0.0.1", mtlsPort, expectedServerFp);

            // Client A connects from 127.0.0.1 (matches Alpha's CIDR recommendation, but NOT explicitly routed yet!)
            var collectorA = new TestCollector("ALPHA-PC-01");
            await using var tlsClientA = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = "127.0.0.1",
                    Port = mtlsPort,
                    ClientCertificate = clientCertA,
                    ClientVersion = "0.2.0",
                    PinStore = pinStore,
                },
                collectorA);
            var connectTaskA = tlsClientA.ConnectAsync();

            var adminPendingA = await WaitForPendingCountAsync(admin, 1, TimeSpan.FromSeconds(5));
            var reqIdA = adminPendingA[0].GetProperty("requestId").GetString()!;
            Assert.Equal(JsonValueKind.Null, adminPendingA[0].GetProperty("groupId").ValueKind);
            Assert.Equal(alphaId, adminPendingA[0].GetProperty("suggestedGroupId").GetString());

            // IP recommendation is NOT authorization nor auto-assignment: eng.alpha MUST NOT see or approve unassigned reqIdA!
            var engAlphaDashBeforeRoute = await (await engAlpha.GetAsync("/api/dashboard")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.Empty(engAlphaDashBeforeRoute.GetProperty("pending").EnumerateArray());
            using var prematureApprove = CreateJsonRequest(HttpMethod.Post, $"/api/approvals/{reqIdA}/approve", new { }, csrfToken: engAlphaCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await engAlpha.SendAsync(prematureApprove)).StatusCode);

            // Non-admin CANNOT route pending request
            using var staffRoute = CreateJsonRequest(HttpMethod.Put, $"/api/approvals/{reqIdA}/group", new { groupId = alphaId }, csrfToken: leadAlphaCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await leadAlpha.SendAsync(staffRoute)).StatusCode);

            // Admin explicitly routes reqIdA to Alpha
            using var adminRouteA = CreateJsonRequest(HttpMethod.Put, $"/api/approvals/{reqIdA}/group", new { groupId = alphaId }, csrfToken: adminCsrf);
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(adminRouteA)).StatusCode);

            // Group Alpha cannot be deleted while it has a routed pending request -> 409
            using var delWhilePending = CreateJsonRequest(HttpMethod.Delete, $"/api/device-groups/{alphaId}", new { }, csrfToken: adminCsrf);
            Assert.Equal(HttpStatusCode.Conflict, (await admin.SendAsync(delWhilePending)).StatusCode);

            // Cross-group eng.beta CANNOT see or approve Alpha's routed request (guessed reqIdA -> 403!)
            var betaDash = await (await engBeta.GetAsync("/api/dashboard")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.Empty(betaDash.GetProperty("pending").EnumerateArray());
            using var crossApprove = CreateJsonRequest(HttpMethod.Post, $"/api/approvals/{reqIdA}/approve", new { }, csrfToken: engBetaCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await engBeta.SendAsync(crossApprove)).StatusCode);

            // Viewer in Alpha sees routed pending, CANNOT approve
            var viewerDash = await (await viewerAlpha.GetAsync("/api/dashboard")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.Single(viewerDash.GetProperty("pending").EnumerateArray());
            using var viewerApprove = CreateJsonRequest(HttpMethod.Post, $"/api/approvals/{reqIdA}/approve", new { }, csrfToken: viewerAlphaCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await viewerAlpha.SendAsync(viewerApprove)).StatusCode);

            // Scoped eng.alpha approves routed reqIdA -> 204, membership persisted to Alpha!
            using var engApproveA = CreateJsonRequest(HttpMethod.Post, $"/api/approvals/{reqIdA}/approve", new { }, csrfToken: engAlphaCsrf);
            Assert.Equal(HttpStatusCode.NoContent, (await engAlpha.SendAsync(engApproveA)).StatusCode);
            var authA = await connectTaskA.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(authA.Succeeded);

            var sessionA = await WaitForSessionAsync(engAlpha, "ALPHA-PC-01", TimeSpan.FromSeconds(5));
            var sessionAId = sessionA.GetProperty("sessionId").GetString()!;
            Assert.Equal(alphaId, sessionA.GetProperty("groupId").GetString());

            // Verify persisted device membership and active sessionId on GET /api/devices for authorized group
            var engDevices = (await (await engAlpha.GetAsync("/api/devices")).Content.ReadFromJsonAsync<JsonElement>()).EnumerateArray().ToList();
            Assert.Single(engDevices);
            Assert.Equal(devKeyA, engDevices[0].GetProperty("deviceId").GetString());
            Assert.Equal(alphaId, engDevices[0].GetProperty("groupId").GetString());
            Assert.True(engDevices[0].GetProperty("online").GetBoolean());
            Assert.Equal(sessionAId, engDevices[0].GetProperty("sessionId").GetString());

            // Cross-group eng.beta sees 0 managed, 0 online, 0 devices, 0 sessions, and guessing sessionAId -> 403!
            var betaDashAfter = await (await engBeta.GetAsync("/api/dashboard")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(0, betaDashAfter.GetProperty("managedCount").GetInt32());
            Assert.Equal(0, betaDashAfter.GetProperty("onlineCount").GetInt32());
            Assert.Empty(betaDashAfter.GetProperty("sessions").EnumerateArray());
            Assert.Empty((await (await engBeta.GetAsync("/api/devices")).Content.ReadFromJsonAsync<JsonElement>()).EnumerateArray());
            using var crossClaim = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionAId}/claim", new { }, csrfToken: engBetaCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await engBeta.SendAsync(crossClaim)).StatusCode);

            // eng.alpha claims sessionA -> 204; lead.alpha CANNOT release eng.alpha's claim (403); admin CAN force-release
            using var alphaClaim = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionAId}/claim", new { }, csrfToken: engAlphaCsrf);
            Assert.Equal(HttpStatusCode.NoContent, (await engAlpha.SendAsync(alphaClaim)).StatusCode);
            using var leadStealRelease = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionAId}/release", new { }, csrfToken: leadAlphaCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await leadAlpha.SendAsync(leadStealRelease)).StatusCode);

            // Admin moves devKeyA from Alpha to Beta -> clears stale eng.alpha claim!
            using var moveToBeta = CreateJsonRequest(HttpMethod.Put, $"/api/devices/{devKeyA}/group", new { groupId = betaId }, csrfToken: adminCsrf);
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(moveToBeta)).StatusCode);

            // eng.beta now sees devKeyA with owner == null (stale claim cleared!) and suggestedGroupId redacted (no Alpha leakage!)
            var betaDashMoved = await (await engBeta.GetAsync("/api/dashboard")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(1, betaDashMoved.GetProperty("managedCount").GetInt32());
            Assert.Equal(1, betaDashMoved.GetProperty("onlineCount").GetInt32());
            Assert.Equal(JsonValueKind.Null, betaDashMoved.GetProperty("sessions")[0].GetProperty("owner").ValueKind);
            var betaDevicesMoved = (await (await engBeta.GetAsync("/api/devices")).Content.ReadFromJsonAsync<JsonElement>()).EnumerateArray().ToList();
            Assert.Single(betaDevicesMoved);
            Assert.Equal(JsonValueKind.Null, betaDevicesMoved[0].GetProperty("suggestedGroupId").ValueKind); // must NOT leak alphaId!

            // Dynamic remap with existing cookie: Admin removes adGroupBeta from Beta -> eng.beta immediately gets 403 with existing cookie!
            using var removeAdDn = CreateJsonRequest(
                HttpMethod.Put,
                $"/api/device-groups/{betaId}",
                new { name = "Beta", cidrs = new[] { "192.0.2.0/24" }, adGroupDns = Array.Empty<string>() },
                csrfToken: adminCsrf);
            Assert.Equal(HttpStatusCode.OK, (await admin.SendAsync(removeAdDn)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await engBeta.GetAsync("/api/dashboard")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await engBeta.GetAsync("/api/devices")).StatusCode);

            // Remapping adGroupBeta onto Alpha -> eng.beta's EXISTING cookie immediately gains Alpha scope without re-login!
            using var remapAdDnToAlpha = CreateJsonRequest(
                HttpMethod.Put,
                $"/api/device-groups/{alphaId}",
                new { name = "Alpha", cidrs = new[] { "127.0.0.0/8" }, adGroupDns = new[] { adGroupAlpha, adGroupBeta } },
                csrfToken: adminCsrf);
            Assert.Equal(HttpStatusCode.OK, (await admin.SendAsync(remapAdDnToAlpha)).StatusCode);
            var engBetaRemappedGroups = (await (await engBeta.GetAsync("/api/device-groups")).Content.ReadFromJsonAsync<JsonElement>())
                .EnumerateArray().ToList();
            Assert.Single(engBetaRemappedGroups);
            Assert.Equal(alphaId, engBetaRemappedGroups[0].GetProperty("id").GetString());
            Assert.Empty(engBetaRemappedGroups[0].GetProperty("adGroupDns").EnumerateArray());
            // Verify /api/me never leaks directory DNs
            var engBetaMeText = await (await engBeta.GetAsync("/api/me")).Content.ReadAsStringAsync();
            Assert.DoesNotContain(adGroupBeta, engBetaMeText, StringComparison.OrdinalIgnoreCase);

            // Verify CSRF enforced on device move and revoke endpoints
            using var moveNoCsrf = CreateJsonRequest(HttpMethod.Put, $"/api/devices/{devKeyA}/group", new { groupId = (string?)null });
            Assert.Equal(HttpStatusCode.Forbidden, (await admin.SendAsync(moveNoCsrf)).StatusCode);
            using var revokeNoCsrf = CreateJsonRequest(HttpMethod.Post, $"/api/devices/{devKeyA}/revoke", new { confirm = true });
            Assert.Equal(HttpStatusCode.Forbidden, (await admin.SendAsync(revokeNoCsrf)).StatusCode);

            // Negative role matrix: non-admin (lead/engineer/viewer) cannot move devices or update/delete groups
            using var staffMove = CreateJsonRequest(HttpMethod.Put, $"/api/devices/{devKeyA}/group", new { groupId = alphaId }, csrfToken: leadAlphaCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await leadAlpha.SendAsync(staffMove)).StatusCode);
            using var staffUpdateGrp = CreateJsonRequest(
                HttpMethod.Put,
                $"/api/device-groups/{alphaId}",
                new { name = "Hacked", cidrs = Array.Empty<string>(), adGroupDns = Array.Empty<string>() },
                csrfToken: engAlphaCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await engAlpha.SendAsync(staffUpdateGrp)).StatusCode);
            using var staffDeleteGrp = CreateJsonRequest(HttpMethod.Delete, $"/api/device-groups/{alphaId}", new { }, csrfToken: viewerAlphaCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await viewerAlpha.SendAsync(staffDeleteGrp)).StatusCode);

            // Cross-group guessed nonexistent IDs return 403 (not 409) for non-admin
            using var guessedPending = CreateJsonRequest(HttpMethod.Post, "/api/approvals/req-does-not-exist/reject", new { }, csrfToken: engAlphaCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await engAlpha.SendAsync(guessedPending)).StatusCode);
            using var guessedSession = CreateJsonRequest(HttpMethod.Post, "/api/sessions/sess-does-not-exist/claim", new { }, csrfToken: engAlphaCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await engAlpha.SendAsync(guessedSession)).StatusCode);

            // Live Revoke of connected devKeyA: ends session, invalidates trust, removes membership/ownership, reconnect requires manual approval!
            using var staffRevoke = CreateJsonRequest(HttpMethod.Post, $"/api/devices/{devKeyA}/revoke", new { confirm = true }, csrfToken: leadAlphaCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await leadAlpha.SendAsync(staffRevoke)).StatusCode);

            using var adminRevoke = CreateJsonRequest(HttpMethod.Post, $"/api/devices/{devKeyA}/revoke", new { confirm = true }, csrfToken: adminCsrf);
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(adminRevoke)).StatusCode);

            await WaitForOnlineCountAsync(admin, 0, TimeSpan.FromSeconds(5));
            var adminDashRevoked = await (await admin.GetAsync("/api/dashboard")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(0, adminDashRevoked.GetProperty("managedCount").GetInt32());
            Assert.Equal(0, adminDashRevoked.GetProperty("onlineCount").GetInt32());

            // Client A reconnects with same cert -> MUST require manual approval again (NOT auto-trusted!)
            var reconnectCollector = new TestCollector("ALPHA-PC-01-RECONNECT");
            await using var reconnectClient = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = "127.0.0.1",
                    Port = mtlsPort,
                    ClientCertificate = clientCertA,
                    ClientVersion = "0.2.0",
                    PinStore = pinStore,
                },
                reconnectCollector);
            var reconnectTask = reconnectClient.ConnectAsync();

            var pendingReconnect = await WaitForPendingCountAsync(admin, 1, TimeSpan.FromSeconds(5));
            Assert.Equal(0, reconnectCollector.InvocationCount); // no pre-approval collection
            var reconnectReqId = pendingReconnect[0].GetProperty("requestId").GetString()!;
            Assert.Equal(JsonValueKind.Null, pendingReconnect[0].GetProperty("groupId").ValueKind); // old membership removed!

            // Admin can approve unassigned as before
            using var approveUnassigned = CreateJsonRequest(HttpMethod.Post, $"/api/approvals/{reconnectReqId}/approve", new { }, csrfToken: adminCsrf);
            Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(approveUnassigned)).StatusCode);
            var reconnectAuth = await reconnectTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(reconnectAuth.Succeeded);

            // Clean disconnect -> offline device on /api/devices must report online: false and sessionId: null
            await reconnectClient.DisconnectAsync();
            await WaitForOnlineCountAsync(admin, 0, TimeSpan.FromSeconds(5));
            var offlineAdminDevices = (await (await admin.GetAsync("/api/devices")).Content.ReadFromJsonAsync<JsonElement>()).EnumerateArray().ToList();
            Assert.Single(offlineAdminDevices);
            Assert.False(offlineAdminDevices[0].GetProperty("online").GetBoolean());
            Assert.True(!offlineAdminDevices[0].TryGetProperty("sessionId", out var discSid) || discSid.ValueKind == JsonValueKind.Null);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private static async Task<string> CreateGroupAsync(
        HttpClient admin,
        string csrf,
        string name,
        string[] cidrs,
        string[] adGroupDns)
    {
        using var req = CreateJsonRequest(
            HttpMethod.Post,
            "/api/device-groups",
            new { name, cidrs, adGroupDns },
            csrfToken: csrf);
        var resp = await admin.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var json = await resp.Content.ReadFromJsonAsync<JsonElement>();
        return json.GetProperty("id").GetString()!;
    }

    private static async Task<List<JsonElement>> WaitForPendingCountAsync(HttpClient client, int expected, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            var resp = await client.GetAsync("/api/dashboard");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var json = await resp.Content.ReadFromJsonAsync<JsonElement>();
            var pending = json.GetProperty("pending").EnumerateArray().Select(e => e.Clone()).ToList();
            if (pending.Count == expected)
            {
                return pending;
            }

            await Task.Delay(50);
        }

        throw new TimeoutException($"Timed out waiting for pending count == {expected}.");
    }

    private static async Task<JsonElement> WaitForSessionAsync(HttpClient client, string computerName, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            var resp = await client.GetAsync("/api/dashboard");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var json = await resp.Content.ReadFromJsonAsync<JsonElement>();
            foreach (var s in json.GetProperty("sessions").EnumerateArray())
            {
                if (string.Equals(s.GetProperty("computerName").GetString(), computerName, StringComparison.Ordinal))
                {
                    return s.Clone();
                }
            }

            await Task.Delay(50);
        }

        throw new TimeoutException($"Timed out waiting for session '{computerName}'.");
    }

    private static async Task WaitForOnlineCountAsync(HttpClient client, int expected, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            var resp = await client.GetAsync("/api/dashboard");
            var json = await resp.Content.ReadFromJsonAsync<JsonElement>();
            if (json.GetProperty("onlineCount").GetInt32() == expected)
            {
                return;
            }

            await Task.Delay(50);
        }

        throw new TimeoutException($"Timed out waiting for onlineCount == {expected}.");
    }

    private sealed class StubLdapProvider(IReadOnlyDictionary<string, AuthenticatedUser> users) : IAuthProvider
    {
        public string ProviderName => CentralAuthProviders.Ldap;

        public Task<AuthenticatedUser?> AuthenticateAsync(string username, string password, CancellationToken ct) =>
            Task.FromResult(users.TryGetValue(username, out var user) && !string.IsNullOrEmpty(password) ? user : null);
    }

    private sealed class TestCollector(string computerName) : ISystemOverviewCollector
    {
        private int _count;
        public int InvocationCount => Volatile.Read(ref _count);

        public Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _count);
            return Task.FromResult(new SystemOverview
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
}
