using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DiagSpan.Central.Configuration;
using DiagSpan.Central.Devices;
using DiagSpan.Central.Models;
using DiagSpan.Central.Security;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Transport;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace DiagSpan.Central.Tests;

public sealed class DashboardMtlsAndOwnershipTests
{
    private const string AdminUser = "central-admin";
    private const string AdminPass = "Central-Admin-Pass-2026!";

    private static string CreateHash(string username, string password)
        => new PasswordHasher<string>().HashPassword(username, password);

    private static HttpRequestMessage CreateJsonRequest(
        HttpMethod method,
        string path,
        object? body = null,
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

        if (body is not null)
        {
            req.Content = new StringContent(
                JsonSerializer.Serialize(body),
                Encoding.UTF8,
                "application/json");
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
            ["Central:RateLimit:LoginPermitLimit"] = "50",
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
    public async Task DashboardAndMutations_RequireAuthentication()
    {
        await using var factory = CreateFactory();
        using var client = CreateHttpsClient(factory);

        var dashResp = await client.GetAsync("/api/dashboard");
        Assert.Equal(HttpStatusCode.Unauthorized, dashResp.StatusCode);
        Assert.Null(dashResp.Headers.Location);

        using var approveReq = CreateJsonRequest(HttpMethod.Post, "/api/approvals/req-1/approve", new { });
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(approveReq)).StatusCode);

        using var claimReq = CreateJsonRequest(HttpMethod.Post, "/api/sessions/sess-1/claim", new { });
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(claimReq)).StatusCode);
    }

    [Fact]
    public async Task DeviceServerDisabled_AdminGetsTruthfulEmptyDashboard_AndMutationsReturn409()
    {
        await using var factory = CreateFactory();
        using var client = CreateHttpsClient(factory);
        var csrf = await LoginAsync(client, AdminUser, AdminPass, "local");

        var dashResp = await client.GetAsync("/api/dashboard");
        Assert.Equal(HttpStatusCode.OK, dashResp.StatusCode);

        var json = await dashResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(0, json.GetProperty("managedCount").GetInt32());
        Assert.Equal(0, json.GetProperty("onlineCount").GetInt32());
        Assert.Empty(json.GetProperty("pending").EnumerateArray());
        Assert.Empty(json.GetProperty("sessions").EnumerateArray());

        // No fake success when no real request/session exists
        using var approveReq = CreateJsonRequest(HttpMethod.Post, "/api/approvals/req-missing/approve", new { }, csrfToken: csrf);
        Assert.Equal(HttpStatusCode.Conflict, (await client.SendAsync(approveReq)).StatusCode);

        using var rejectReq = CreateJsonRequest(HttpMethod.Post, "/api/approvals/req-missing/reject", new { }, csrfToken: csrf);
        Assert.Equal(HttpStatusCode.Conflict, (await client.SendAsync(rejectReq)).StatusCode);

        using var claimReq = CreateJsonRequest(HttpMethod.Post, "/api/sessions/sess-missing/claim", new { }, csrfToken: csrf);
        Assert.Equal(HttpStatusCode.Conflict, (await client.SendAsync(claimReq)).StatusCode);

        using var releaseReq = CreateJsonRequest(HttpMethod.Post, "/api/sessions/sess-missing/release", new { }, csrfToken: csrf);
        Assert.Equal(HttpStatusCode.Conflict, (await client.SendAsync(releaseReq)).StatusCode);
    }

    [Theory]
    [InlineData("lead")]
    [InlineData("engineer")]
    [InlineData("viewer")]
    public async Task UnscopedStaff_DeniedByDefaultWith403_OnDashboardApprovalsAndSessions(string role)
    {
        var staffUsers = new Dictionary<string, AuthenticatedUser>(StringComparer.OrdinalIgnoreCase)
        {
            ["staff.user"] = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:staff-1", "staff.user", role),
        };

        await using var factory = CreateFactory(stubLdapUsers: staffUsers);
        using var client = CreateHttpsClient(factory);
        var csrf = await LoginAsync(client, "staff.user", "staff-pass", "ldap");

        // Personal profile still accessible
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/me")).StatusCode);

        // Operational endpoints denied by default until device groups are implemented
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/dashboard")).StatusCode);

        using var approveReq = CreateJsonRequest(HttpMethod.Post, "/api/approvals/req-1/approve", new { }, csrfToken: csrf);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(approveReq)).StatusCode);

        using var rejectReq = CreateJsonRequest(HttpMethod.Post, "/api/approvals/req-1/reject", new { }, csrfToken: csrf);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(rejectReq)).StatusCode);

        using var claimReq = CreateJsonRequest(HttpMethod.Post, "/api/sessions/sess-1/claim", new { }, csrfToken: csrf);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(claimReq)).StatusCode);

        using var releaseReq = CreateJsonRequest(HttpMethod.Post, "/api/sessions/sess-1/release", new { }, csrfToken: csrf);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(releaseReq)).StatusCode);
    }

    [Fact]
    public async Task RealMtlsV4Server_EndToEnd_PendingRejectApproveAndAtomicSessionOwnership()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"diagspan-central-cert-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var pfxPath = Path.Combine(tempDir, "server.pfx");
        const string pfxPassword = "Synthetic-Cert-Password-123";

        using var serverCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("DiagSpan Central Test");
        var expectedServerFp = SpkiFingerprint.ComputeHex(serverCert);
        await File.WriteAllBytesAsync(pfxPath, serverCert.Export(X509ContentType.Pfx, pfxPassword));

        using var clientCertA = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("Test Client A");
        using var clientCertB = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("Test Client B");
        var expectedClientBFpDisplay = SpkiFingerprint.FormatForDisplay(SpkiFingerprint.ComputeHex(clientCertB));

        try
        {
            await using var factory = CreateFactory(new Dictionary<string, string?>
            {
                ["Central:DeviceServer:Enabled"] = "true",
                ["Central:DeviceServer:BindAddress"] = "127.0.0.1",
                ["Central:DeviceServer:Port"] = "0",
                ["Central:DeviceServer:CertificatePath"] = pfxPath,
                ["Central:DeviceServer:CertificatePassword"] = pfxPassword,
            });

            using var adminClient = CreateHttpsClient(factory);
            var csrf = await LoginAsync(adminClient, AdminUser, AdminPass, "local");

            // Retrieve bound ephemeral mTLS port from running DiagSpanTlsServer via /health or service provider
            var deviceServer = factory.Services.GetRequiredService<DiagSpan.Central.Devices.IDeviceServerAccessor>();
            Assert.True(deviceServer.IsRunning);
            Assert.NotNull(deviceServer.BoundEndPoint);
            var mtlsPort = deviceServer.BoundEndPoint.Port;

            var pinStore = new InMemoryServerFingerprintPinStore();
            pinStore.SavePin("127.0.0.1", mtlsPort, expectedServerFp);

            // 1. Client A connects -> pending -> ZERO diagnostic data collected pre-approval -> Admin REJECTS
            var collectorA = new CountingOverviewCollector("CLIENT-A-PC");
            await using (var tlsClientA = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = "127.0.0.1",
                    Port = mtlsPort,
                    ClientCertificate = clientCertA,
                    ClientVersion = "0.2.0",
                    PinStore = pinStore,
                },
                collectorA))
            {
                var connectTaskA = tlsClientA.ConnectAsync();

                var pendingA = await WaitForSinglePendingAsync(adminClient, TimeSpan.FromSeconds(5));
                Assert.Equal(0, collectorA.InvocationCount);

                // Ensure pending payload contains ONLY the exact M2 contract fields (no diagnostic data or secrets)
                var pendingProps = pendingA.EnumerateObject().Select(p => p.Name).OrderBy(n => n).ToArray();
                Assert.Equal(["clientVersion", "expiresAtUtc", "fingerprint", "groupId", "remoteAddress", "requestId", "suggestedGroupId"], pendingProps);
                Assert.Equal(JsonValueKind.Null, pendingA.GetProperty("groupId").ValueKind);
                Assert.Equal(JsonValueKind.Null, pendingA.GetProperty("suggestedGroupId").ValueKind);
                Assert.EndsWith("Z", pendingA.GetProperty("expiresAtUtc").GetString()!, StringComparison.Ordinal);

                var reqIdA = pendingA.GetProperty("requestId").GetString()!;
                using var rejectReq = CreateJsonRequest(
                    HttpMethod.Post,
                    $"/api/approvals/{reqIdA}/reject",
                    new { },
                    csrfToken: csrf);
                var rejectResp = await adminClient.SendAsync(rejectReq);
                Assert.Equal(HttpStatusCode.NoContent, rejectResp.StatusCode);

                var authA = await connectTaskA.WaitAsync(TimeSpan.FromSeconds(5));
                Assert.False(authA.Succeeded);
                Assert.Equal(SafeErrorCategory.ApprovalRejected, authA.ErrorCategory);
                Assert.Equal(0, collectorA.InvocationCount);

                // Second reject on same requestId -> 409 Conflict
                using var dupReject = CreateJsonRequest(
                    HttpMethod.Post,
                    $"/api/approvals/{reqIdA}/reject",
                    new { },
                    csrfToken: csrf);
                Assert.Equal(HttpStatusCode.Conflict, (await adminClient.SendAsync(dupReject)).StatusCode);
            }

            // 2. Client B connects -> pending -> Admin APPROVES -> truthful dashboard + atomic claim/release
            var collectorB = new CountingOverviewCollector("WORKSTATION-B-01");
            await using (var tlsClientB = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = "127.0.0.1",
                    Port = mtlsPort,
                    ClientCertificate = clientCertB,
                    ClientVersion = "0.2.0",
                    PinStore = pinStore,
                },
                collectorB))
            {
                var connectTaskB = tlsClientB.ConnectAsync();

                var pendingB = await WaitForSinglePendingAsync(adminClient, TimeSpan.FromSeconds(5));
                Assert.Equal(expectedClientBFpDisplay, pendingB.GetProperty("fingerprint").GetString());
                Assert.Equal(0, collectorB.InvocationCount);

                var reqIdB = pendingB.GetProperty("requestId").GetString()!;
                using var approveReq = CreateJsonRequest(
                    HttpMethod.Post,
                    $"/api/approvals/{reqIdB}/approve",
                    new { },
                    csrfToken: csrf);
                var approveResp = await adminClient.SendAsync(approveReq);
                Assert.Equal(HttpStatusCode.NoContent, approveResp.StatusCode);

                var authB = await connectTaskB.WaitAsync(TimeSpan.FromSeconds(5));
                Assert.True(authB.Succeeded);
                Assert.Equal(1, collectorB.InvocationCount);

                // Wait briefly for initial overview computer name to land on server
                var sessionObj = await WaitForSessionWithComputerNameAsync(adminClient, "WORKSTATION-B-01", TimeSpan.FromSeconds(5));
                var sessionProps = sessionObj.EnumerateObject().Select(p => p.Name).OrderBy(n => n).ToArray();
                Assert.Equal(["clientVersion", "computerName", "connectedAtUtc", "groupId", "owner", "remoteAddress", "sessionId"], sessionProps);
                Assert.Equal(JsonValueKind.Null, sessionObj.GetProperty("groupId").ValueKind);
                Assert.Equal(JsonValueKind.Null, sessionObj.GetProperty("owner").ValueKind);
                Assert.EndsWith("Z", sessionObj.GetProperty("connectedAtUtc").GetString()!, StringComparison.Ordinal);

                var sessionId = sessionObj.GetProperty("sessionId").GetString()!;

                var dashAfterApprove = await (await adminClient.GetAsync("/api/dashboard")).Content.ReadFromJsonAsync<JsonElement>();
                Assert.Equal(1, dashAfterApprove.GetProperty("managedCount").GetInt32());
                Assert.Equal(1, dashAfterApprove.GetProperty("onlineCount").GetInt32());
                Assert.Empty(dashAfterApprove.GetProperty("pending").EnumerateArray());

                // Claim session -> 204, owner becomes AdminUser
                using var claimReq = CreateJsonRequest(
                    HttpMethod.Post,
                    $"/api/sessions/{sessionId}/claim",
                    new { },
                    csrfToken: csrf);
                Assert.Equal(HttpStatusCode.NoContent, (await adminClient.SendAsync(claimReq)).StatusCode);

                var dashAfterClaim = await (await adminClient.GetAsync("/api/dashboard")).Content.ReadFromJsonAsync<JsonElement>();
                Assert.Equal(AdminUser, dashAfterClaim.GetProperty("sessions")[0].GetProperty("owner").GetString());

                // Release session -> 204, owner returns to null
                using var releaseReq = CreateJsonRequest(
                    HttpMethod.Post,
                    $"/api/sessions/{sessionId}/release",
                    new { },
                    csrfToken: csrf);
                Assert.Equal(HttpStatusCode.NoContent, (await adminClient.SendAsync(releaseReq)).StatusCode);

                var dashAfterRelease = await (await adminClient.GetAsync("/api/dashboard")).Content.ReadFromJsonAsync<JsonElement>();
                Assert.Equal(JsonValueKind.Null, dashAfterRelease.GetProperty("sessions")[0].GetProperty("owner").ValueKind);

                // Releasing already unclaimed session -> 409 Conflict
                using var dupRelease = CreateJsonRequest(
                    HttpMethod.Post,
                    $"/api/sessions/{sessionId}/release",
                    new { },
                    csrfToken: csrf);
                Assert.Equal(HttpStatusCode.Conflict, (await adminClient.SendAsync(dupRelease)).StatusCode);

                // Disconnect client cleanly -> onlineCount drops to 0, managedCount remains 1
                await tlsClientB.DisconnectAsync();
                await WaitForOnlineCountAsync(adminClient, expectedOnline: 0, TimeSpan.FromSeconds(5));

                var dashAfterDisconnect = await (await adminClient.GetAsync("/api/dashboard")).Content.ReadFromJsonAsync<JsonElement>();
                Assert.Equal(1, dashAfterDisconnect.GetProperty("managedCount").GetInt32());
                Assert.Equal(0, dashAfterDisconnect.GetProperty("onlineCount").GetInt32());
                Assert.Empty(dashAfterDisconnect.GetProperty("sessions").EnumerateArray());

                // Claiming ended session -> 409 Conflict
                using var endedClaim = CreateJsonRequest(
                    HttpMethod.Post,
                    $"/api/sessions/{sessionId}/claim",
                    new { },
                    csrfToken: csrf);
                Assert.Equal(HttpStatusCode.Conflict, (await adminClient.SendAsync(endedClaim)).StatusCode);
            }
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
    public async Task ScopedStaff_ViewerCannotApproveOrClaim_AndConcurrentEngineerClaimsAreAtomic()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"diagspan-central-race-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var pfxPath = Path.Combine(tempDir, "server.pfx");

        using var serverCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("DiagSpan Central Race Test");
        var expectedServerFp = SpkiFingerprint.ComputeHex(serverCert);
        await File.WriteAllBytesAsync(pfxPath, serverCert.Export(X509ContentType.Pfx));
        using var clientCert = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("Race Client");

        var staffUsers = new Dictionary<string, AuthenticatedUser>(StringComparer.OrdinalIgnoreCase)
        {
            ["viewer.one"] = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:viewer-1", "viewer.one", CentralRoles.Viewer),
            ["eng.one"] = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:eng-1", "eng.one", CentralRoles.Engineer),
            ["eng.two"] = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:eng-2", "eng.two", CentralRoles.Engineer),
        };

        var mutableScope = new MutableGroupScopeResolver();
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
                stubLdapUsers: staffUsers)
                .WithWebHostBuilder(builder =>
                {
                    builder.ConfigureServices(services =>
                    {
                        var existing = services.FirstOrDefault(d => d.ServiceType == typeof(IStaffScopeResolver));
                        if (existing is not null)
                        {
                            services.Remove(existing);
                        }

                        services.AddSingleton<IStaffScopeResolver>(mutableScope);
                    });
                });

            using var viewerClient = CreateHttpsClient(factory);
            using var eng1Client = CreateHttpsClient(factory);
            using var eng2Client = CreateHttpsClient(factory);
            using var adminClient = CreateHttpsClient(factory);

            var viewerCsrf = await LoginAsync(viewerClient, "viewer.one", "pass", "ldap");
            var eng1Csrf = await LoginAsync(eng1Client, "eng.one", "pass", "ldap");
            var eng2Csrf = await LoginAsync(eng2Client, "eng.two", "pass", "ldap");
            var adminCsrf = await LoginAsync(adminClient, AdminUser, AdminPass, "local");

            // Admin creates a real device group and grants fixed scope to that group ID
            using var createGrpReq = CreateJsonRequest(
                HttpMethod.Post,
                "/api/device-groups",
                new { name = "Race-Alpha", cidrs = Array.Empty<string>(), adGroupDns = Array.Empty<string>() },
                csrfToken: adminCsrf);
            var createGrpResp = await adminClient.SendAsync(createGrpReq);
            Assert.Equal(HttpStatusCode.OK, createGrpResp.StatusCode);
            var raceGroupId = (await createGrpResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString()!;
            mutableScope.SetAllowedGroup(raceGroupId);

            var deviceServer = factory.Services.GetRequiredService<IDeviceServerAccessor>();
            var mtlsPort = deviceServer.BoundEndPoint!.Port;
            var pinStore = new InMemoryServerFingerprintPinStore();
            pinStore.SavePin("127.0.0.1", mtlsPort, expectedServerFp);

            var collector = new CountingOverviewCollector("RACE-PC-01");
            await using var tlsClient = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = "127.0.0.1",
                    Port = mtlsPort,
                    ClientCertificate = clientCert,
                    ClientVersion = "0.2.0",
                    PinStore = pinStore,
                },
                collector);

            var connectTask = tlsClient.ConnectAsync();
            var adminPending = await WaitForSinglePendingAsync(adminClient, TimeSpan.FromSeconds(5));
            var reqId = adminPending.GetProperty("requestId").GetString()!;

            // Before explicit routing by admin, scoped engineer cannot approve unassigned request
            using var unroutedApprove = CreateJsonRequest(HttpMethod.Post, $"/api/approvals/{reqId}/approve", new { }, csrfToken: eng1Csrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await eng1Client.SendAsync(unroutedApprove)).StatusCode);

            // Admin explicitly routes pending request to raceGroupId
            using var routeReq = CreateJsonRequest(HttpMethod.Put, $"/api/approvals/{reqId}/group", new { groupId = raceGroupId }, csrfToken: adminCsrf);
            Assert.Equal(HttpStatusCode.NoContent, (await adminClient.SendAsync(routeReq)).StatusCode);

            var pending = await WaitForSinglePendingAsync(viewerClient, TimeSpan.FromSeconds(5));
            Assert.Equal(reqId, pending.GetProperty("requestId").GetString());

            // Scoped viewer can READ dashboard, but CANNOT approve or reject!
            using var viewerApprove = CreateJsonRequest(HttpMethod.Post, $"/api/approvals/{reqId}/approve", new { }, csrfToken: viewerCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.SendAsync(viewerApprove)).StatusCode);

            using var viewerReject = CreateJsonRequest(HttpMethod.Post, $"/api/approvals/{reqId}/reject", new { }, csrfToken: viewerCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.SendAsync(viewerReject)).StatusCode);

            // Scoped engineer approves
            using var engApprove = CreateJsonRequest(HttpMethod.Post, $"/api/approvals/{reqId}/approve", new { }, csrfToken: eng1Csrf);
            Assert.Equal(HttpStatusCode.NoContent, (await eng1Client.SendAsync(engApprove)).StatusCode);

            var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(auth.Succeeded);

            var sessionObj = await WaitForSessionWithComputerNameAsync(viewerClient, "RACE-PC-01", TimeSpan.FromSeconds(5));
            var sessionId = sessionObj.GetProperty("sessionId").GetString()!;

            // Scoped viewer CANNOT claim or release
            using var viewerClaim = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/claim", new { }, csrfToken: viewerCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.SendAsync(viewerClaim)).StatusCode);

            using var viewerRelease = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/release", new { }, csrfToken: viewerCsrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.SendAsync(viewerRelease)).StatusCode);

            // Concurrent atomic claim race between eng.one and eng.two: exactly ONE 204 and ONE 409!
            var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var t1 = Task.Run(async () =>
            {
                await gate.Task;
                using var req = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/claim", new { }, csrfToken: eng1Csrf);
                return (User: "eng.one", Client: eng1Client, Csrf: eng1Csrf, Status: (await eng1Client.SendAsync(req)).StatusCode);
            });
            var t2 = Task.Run(async () =>
            {
                await gate.Task;
                using var req = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/claim", new { }, csrfToken: eng2Csrf);
                return (User: "eng.two", Client: eng2Client, Csrf: eng2Csrf, Status: (await eng2Client.SendAsync(req)).StatusCode);
            });
            gate.SetResult();

            var results = await Task.WhenAll(t1, t2);
            Assert.Single(results, r => r.Status == HttpStatusCode.NoContent);
            Assert.Single(results, r => r.Status == HttpStatusCode.Conflict);

            var winner = results.Single(r => r.Status == HttpStatusCode.NoContent);
            var loser = results.Single(r => r.Status == HttpStatusCode.Conflict);

            // Loser cannot release winner's claimed session -> 403 Forbidden
            using var loserRelease = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/release", new { }, csrfToken: loser.Csrf);
            Assert.Equal(HttpStatusCode.Forbidden, (await loser.Client.SendAsync(loserRelease)).StatusCode);

            // Admin can force-release -> 204 No Content
            using var adminRelease = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/release", new { }, csrfToken: adminCsrf);
            Assert.Equal(HttpStatusCode.NoContent, (await adminClient.SendAsync(adminRelease)).StatusCode);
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
    public void DeviceServerCertificateLoader_SupportsPemAndRejectsInvalidCerts()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"diagspan-cert-loader-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            // Missing config fails closed
            Assert.Throws<InvalidOperationException>(() =>
                DeviceServerCertificateLoader.LoadAndValidate(new DeviceServerOptions { Enabled = true }));

            // Valid PEM cert + key loads cleanly
            using var rsa = RSA.Create(2048);
            using var validCert = SelfSignedIdentityFactory.CreateServerCertificate(rsa, "DiagSpan PEM Test");
            var certPemPath = Path.Combine(tempDir, "server.crt");
            var keyPemPath = Path.Combine(tempDir, "server.key");
            File.WriteAllText(certPemPath, validCert.ExportCertificatePem());
            File.WriteAllText(keyPemPath, rsa.ExportPkcs8PrivateKeyPem());

            using var loaded = DeviceServerCertificateLoader.LoadAndValidate(new DeviceServerOptions
            {
                Enabled = true,
                CertificatePath = certPemPath,
                CertificateKeyPath = keyPemPath,
            });
            Assert.True(loaded.HasPrivateKey);
            Assert.Equal(SpkiFingerprint.ComputeHex(validCert), SpkiFingerprint.ComputeHex(loaded));

            // Wrong EKU (ClientAuth instead of ServerAuth) fails closed
            using var wrongEku = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("Wrong EKU");
            var wrongEkuPath = Path.Combine(tempDir, "wrong-eku.pfx");
            File.WriteAllBytes(wrongEkuPath, wrongEku.Export(X509ContentType.Pfx));
            Assert.Throws<InvalidOperationException>(() =>
                DeviceServerCertificateLoader.LoadAndValidate(new DeviceServerOptions
                {
                    Enabled = true,
                    CertificatePath = wrongEkuPath,
                }));

            // Expired server cert fails closed
            using var expired = SelfSignedIdentityFactory.CreateEphemeralServerCertificate(
                "Expired Server",
                notBeforeOverride: DateTimeOffset.UtcNow.AddDays(-10),
                notAfterOverride: DateTimeOffset.UtcNow.AddDays(-1));
            var expiredPath = Path.Combine(tempDir, "expired.pfx");
            File.WriteAllBytes(expiredPath, expired.Export(X509ContentType.Pfx));
            Assert.Throws<InvalidOperationException>(() =>
                DeviceServerCertificateLoader.LoadAndValidate(new DeviceServerOptions
                {
                    Enabled = true,
                    CertificatePath = expiredPath,
                }));
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private sealed class MutableGroupScopeResolver : IStaffScopeResolver
    {
        private HashSet<string> _groups = new(StringComparer.Ordinal);

        public void SetAllowedGroup(string groupId) =>
            _groups = new HashSet<string>([groupId], StringComparer.Ordinal);

        public Task<StaffAccessScope> ResolveScopeAsync(AuthenticatedUser user, CancellationToken ct) =>
            string.Equals(user.Role, CentralRoles.Admin, StringComparison.Ordinal)
                ? Task.FromResult(StaffAccessScope.AllDevices)
                : Task.FromResult(new StaffAccessScope(false, _groups));
    }

    private static async Task<JsonElement> WaitForSinglePendingAsync(HttpClient client, TimeSpan timeout)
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
                return pending[0].Clone();
            }

            await Task.Delay(50);
        }

        throw new TimeoutException("Timed out waiting for pending approval to appear on /api/dashboard.");
    }

    private static async Task<JsonElement> WaitForSessionWithComputerNameAsync(
        HttpClient client,
        string expectedComputerName,
        TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            var resp = await client.GetAsync("/api/dashboard");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var json = await resp.Content.ReadFromJsonAsync<JsonElement>();
            var sessions = json.GetProperty("sessions");
            if (sessions.GetArrayLength() == 1
                && string.Equals(sessions[0].GetProperty("computerName").GetString(), expectedComputerName, StringComparison.Ordinal))
            {
                return sessions[0].Clone();
            }

            await Task.Delay(50);
        }

        throw new TimeoutException($"Timed out waiting for session with computerName '{expectedComputerName}'.");
    }

    private static async Task WaitForOnlineCountAsync(HttpClient client, int expectedOnline, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            var resp = await client.GetAsync("/api/dashboard");
            var json = await resp.Content.ReadFromJsonAsync<JsonElement>();
            if (json.GetProperty("onlineCount").GetInt32() == expectedOnline)
            {
                return;
            }

            await Task.Delay(50);
        }

        throw new TimeoutException($"Timed out waiting for onlineCount == {expectedOnline}.");
    }

    private sealed class StubLdapProvider(IReadOnlyDictionary<string, AuthenticatedUser> users) : IAuthProvider
    {
        public string ProviderName => CentralAuthProviders.Ldap;

        public Task<AuthenticatedUser?> AuthenticateAsync(string username, string password, CancellationToken ct) =>
            Task.FromResult(users.TryGetValue(username, out var user) && !string.IsNullOrEmpty(password) ? user : null);
    }

    private sealed class CountingOverviewCollector(string computerName) : ISystemOverviewCollector
    {
        private int _count;
        public int InvocationCount => Volatile.Read(ref _count);

        public Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _count);
            var overview = new SystemOverview
            {
                DeviceId = deviceId,
                CollectedAtUtc = DateTimeOffset.UtcNow,
                ClientVersion = "0.2.0",
                ComputerName = OverviewField<string>.FromValue(computerName),
                WindowsVersion = OverviewField<string>.FromValue("Test OS"),
                WindowsBuild = OverviewField<string>.FromValue("26100.1"),
                OsArchitecture = OverviewField<string>.FromValue("X64"),
                Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(1)),
            };
            return Task.FromResult(overview);
        }
    }
}
