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
using DiagSpan.Core.Transport;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace DiagSpan.Central.Tests;

public sealed class SessionDiagnosticsApiTests
{
    private const string AdminUser = "m3-admin";
    private const string AdminPass = "M3-Admin-Pass-2026!";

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
                body is string raw ? raw : JsonSerializer.Serialize(body),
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
        IReadOnlyDictionary<string, AuthenticatedUser>? stubLdapUsers = null,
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
    public async Task RealMtlsV4_PassiveDiagnostics_SanitizedProjection_Refresh_AliasCheck_WorkAndIsolation()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"diagspan-m3-e2e-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var pfxPath = Path.Combine(tempDir, "server.pfx");

        using var serverCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("DiagSpan M3 Server");
        var expectedServerFp = SpkiFingerprint.ComputeHex(serverCert);
        await File.WriteAllBytesAsync(pfxPath, serverCert.Export(X509ContentType.Pfx));
        using var clientCert = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("DiagSpan M3 Client");
        var deviceKey = SpkiFingerprint.ComputeHex(clientCert);

        const string adAlpha = "CN=M3-Alpha,OU=Groups,DC=example,DC=com";
        const string adBeta = "CN=M3-Beta,OU=Groups,DC=example,DC=com";
        var logs = new LogCaptureProvider();

        var staffUsers = new Dictionary<string, AuthenticatedUser>(StringComparer.OrdinalIgnoreCase)
        {
            ["eng.one"] = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:m3-e1", "eng.one", CentralRoles.Engineer)
            {
                DirectoryGroupDns = [adAlpha],
            },
            ["eng.two"] = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:m3-e2", "eng.two", CentralRoles.Engineer)
            {
                DirectoryGroupDns = [adAlpha],
            },
            ["viewer.alpha"] = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:m3-v1", "viewer.alpha", CentralRoles.Viewer)
            {
                DirectoryGroupDns = [adAlpha],
            },
            ["eng.beta"] = new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:m3-eb", "eng.beta", CentralRoles.Engineer)
            {
                DirectoryGroupDns = [adBeta],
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
                stubLdapUsers: staffUsers,
                logCapture: logs);

            using var unauth = CreateHttpsClient(factory);
            using var admin = CreateHttpsClient(factory);
            using var eng1 = CreateHttpsClient(factory);
            using var eng2 = CreateHttpsClient(factory);
            using var viewer = CreateHttpsClient(factory);
            using var engBeta = CreateHttpsClient(factory);

            var adminCsrf = await LoginAsync(admin, AdminUser, AdminPass, "local");
            var eng1Csrf = await LoginAsync(eng1, "eng.one", "pass", "ldap");
            var eng2Csrf = await LoginAsync(eng2, "eng.two", "pass", "ldap");
            var viewerCsrf = await LoginAsync(viewer, "viewer.alpha", "pass", "ldap");
            var engBetaCsrf = await LoginAsync(engBeta, "eng.beta", "pass", "ldap");

            var alphaId = await CreateGroupAsync(admin, adminCsrf, "M3-Alpha", [adAlpha]);
            var betaId = await CreateGroupAsync(admin, adminCsrf, "M3-Beta", [adBeta]);

            var deviceServer = factory.Services.GetRequiredService<IDeviceServerAccessor>();
            var mtlsPort = deviceServer.BoundEndPoint!.Port;
            var pinStore = new InMemoryServerFingerprintPinStore();
            pinStore.SavePin("127.0.0.1", mtlsPort, expectedServerFp);

            var collector = new RichSyntheticCollector(
                computerName: "M3-WORKSTATION-01",
                grantedScopes: DiagnosticScopes.Identity
                    | DiagnosticScopes.SystemInfo
                    | DiagnosticScopes.Network
                    | DiagnosticScopes.Events
                    | DiagnosticScopes.Refresh
                    | DiagnosticScopes.Connectivity
                    | DiagnosticScopes.SecurityEvents
                    | DiagnosticScopes.ProcessArguments,
                probeAliases: ["gw-local", "dns-local"]);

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
            var reqId = await WaitForPendingIdAsync(admin, TimeSpan.FromSeconds(5));

            // Route to Alpha and approve as eng1
            using (var route = CreateJsonRequest(HttpMethod.Put, $"/api/approvals/{reqId}/group", new { groupId = alphaId }, csrfToken: adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(route)).StatusCode);
            using (var approve = CreateJsonRequest(HttpMethod.Post, $"/api/approvals/{reqId}/approve", "{}", csrfToken: eng1Csrf))
                Assert.Equal(HttpStatusCode.NoContent, (await eng1.SendAsync(approve)).StatusCode);

            var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(auth.Succeeded);
            var sessionId = await WaitForSessionIdAsync(eng1, "M3-WORKSTATION-01", TimeSpan.FromSeconds(5));

            // Wait for initial details chunk to land
            var viewerDiag = await WaitForDiagnosticsDetailsAsync(viewer, sessionId, TimeSpan.FromSeconds(5));
            Assert.Equal(1, collector.InvocationCount); // Passive GET must NEVER auto-refresh!

            // Unauthenticated -> 401
            Assert.Equal(HttpStatusCode.Unauthorized, (await unauth.GetAsync($"/api/sessions/{sessionId}/diagnostics")).StatusCode);

            // Cross-group engBeta -> 403 on GET and all mutations
            Assert.Equal(HttpStatusCode.Forbidden, (await engBeta.GetAsync($"/api/sessions/{sessionId}/diagnostics")).StatusCode);
            using (var crossRefresh = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/diagnostics/refresh", new { generation = 0 }, csrfToken: engBetaCsrf))
                Assert.Equal(HttpStatusCode.Forbidden, (await engBeta.SendAsync(crossRefresh)).StatusCode);

            // Verify exact passive GET contract for scoped viewer
            Assert.Equal(sessionId, viewerDiag.GetProperty("sessionId").GetString());
            Assert.Equal("M3-WORKSTATION-01", viewerDiag.GetProperty("computerName").GetString());
            Assert.Equal(alphaId, viewerDiag.GetProperty("groupId").GetString());
            Assert.Equal(JsonValueKind.Null, viewerDiag.GetProperty("owner").ValueKind);
            Assert.False(viewerDiag.GetProperty("isOwner").GetBoolean());
            Assert.Equal(0, viewerDiag.GetProperty("generation").GetInt64());
            Assert.False(viewerDiag.GetProperty("canEdit").GetBoolean());
            Assert.False(viewerDiag.GetProperty("canRefresh").GetBoolean());
            Assert.False(viewerDiag.GetProperty("canCheck").GetBoolean());

            // Scopes must be lower camel and MUST exclude securityEvents & processArguments!
            var scopes = viewerDiag.GetProperty("scopes").EnumerateArray().Select(s => s.GetString()!).ToArray();
            Assert.Equal(["identity", "systemInfo", "network", "events", "refresh", "connectivity"], scopes);
            var aliases = viewerDiag.GetProperty("probeAliases").EnumerateArray().Select(s => s.GetString()!).ToArray();
            Assert.Equal(["gw-local", "dns-local"], aliases);

            // Verify overview whitelist and available-only summary fields (unavailable field must be null!)
            var overview = viewerDiag.GetProperty("overview");
            Assert.Equal("Windows 11 Enterprise (Synthetic)", overview.GetProperty("windowsVersion").GetString());
            Assert.Equal(JsonValueKind.Null, overview.GetProperty("windowsBuild").ValueKind); // marked Unavailable by collector
            Assert.Equal("X64", overview.GetProperty("osArchitecture").GetString());
            Assert.Equal(3600, overview.GetProperty("uptimeSeconds").GetInt64());
            Assert.EndsWith("Z", overview.GetProperty("collectedAtUtc").GetString()!, StringComparison.Ordinal);
            Assert.False(overview.TryGetProperty("deviceId", out _));
            Assert.False(overview.TryGetProperty("remoteMcpConsent", out _));

            var summary = overview.GetProperty("summary");
            Assert.Equal(23.5, summary.GetProperty("cpuPercent").GetDouble());
            Assert.Equal(16_000_000_000L, summary.GetProperty("memoryTotalBytes").GetInt64());
            Assert.Equal(8_000_000_000L, summary.GetProperty("memoryAvailableBytes").GetInt64());
            Assert.Equal(500_000_000_000L, summary.GetProperty("systemDriveTotalBytes").GetInt64());
            Assert.Equal(200_000_000_000L, summary.GetProperty("systemDriveFreeBytes").GetInt64());
            Assert.Equal(85, summary.GetProperty("processCount").GetInt32());
            Assert.Equal(140, summary.GetProperty("serviceCount").GetInt32());
            Assert.Equal(92, summary.GetProperty("runningServiceCount").GetInt32());
            Assert.Equal(2, summary.GetProperty("adapterCount").GetInt32());
            Assert.Equal(1, summary.GetProperty("upAdapterCount").GetInt32());
            Assert.Equal(4, summary.GetProperty("systemErrorCount").GetInt32());
            Assert.Equal(JsonValueKind.Null, summary.GetProperty("applicationErrorCount").ValueKind); // unavailable!

            // Verify sanitized details: NO SecurityEvents, NO ProcessArguments, redacted event secrets!
            var details = viewerDiag.GetProperty("details");
            Assert.Equal("corp.example.invalid", details.GetProperty("domainName").GetString());
            Assert.EndsWith("Z", details.GetProperty("lastBootTime").GetString()!, StringComparison.Ordinal);
            Assert.False(details.TryGetProperty("securityEvents", out _));
            Assert.False(details.TryGetProperty("securityEventsTruncated", out _));
            var rawDetailsText = details.GetRawText();
            Assert.DoesNotContain("TOPSECRET-ARG-999", rawDetailsText, StringComparison.Ordinal);
            Assert.DoesNotContain("SuperSecretPassword123", rawDetailsText, StringComparison.Ordinal);
            Assert.DoesNotContain("Security", details.GetProperty("events")[0].GetProperty("logName").GetString()!, StringComparison.OrdinalIgnoreCase);

            // Empty work baseline
            var emptyWork = viewerDiag.GetProperty("work");
            Assert.Equal(string.Empty, emptyWork.GetProperty("ticket").GetString());
            Assert.Equal(string.Empty, emptyWork.GetProperty("notes").GetString());
            Assert.Equal(0, emptyWork.GetProperty("revision").GetInt32());
            Assert.Equal(JsonValueKind.Null, emptyWork.GetProperty("updatedAtUtc").ValueKind);
            Assert.Equal(JsonValueKind.Null, emptyWork.GetProperty("updatedBy").ValueKind);

            // Even ADMIN must claim before editing or running actions!
            var adminBeforeClaim = await (await admin.GetAsync($"/api/sessions/{sessionId}/diagnostics")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.False(adminBeforeClaim.GetProperty("isOwner").GetBoolean());
            Assert.False(adminBeforeClaim.GetProperty("canEdit").GetBoolean());
            using (var adminNoClaimRefresh = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/diagnostics/refresh", new { generation = 0 }, csrfToken: adminCsrf))
                Assert.Equal(HttpStatusCode.Forbidden, (await admin.SendAsync(adminNoClaimRefresh)).StatusCode);
            using (var adminNoClaimWork = CreateJsonRequest(HttpMethod.Put, $"/api/sessions/{sessionId}/diagnostics/work", new { generation = 0, ticket = "INC-1", notes = "n", revision = 0 }, csrfToken: adminCsrf))
                Assert.Equal(HttpStatusCode.Forbidden, (await admin.SendAsync(adminNoClaimWork)).StatusCode);

            // eng1 claims session -> becomes owner with canEdit/canRefresh/canCheck == true
            using (var claim = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/claim", "{}", csrfToken: eng1Csrf))
                Assert.Equal(HttpStatusCode.NoContent, (await eng1.SendAsync(claim)).StatusCode);

            var ownerDiag = await (await eng1.GetAsync($"/api/sessions/{sessionId}/diagnostics")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.True(ownerDiag.GetProperty("isOwner").GetBoolean());
            Assert.True(ownerDiag.GetProperty("canEdit").GetBoolean());
            Assert.True(ownerDiag.GetProperty("canRefresh").GetBoolean());
            Assert.True(ownerDiag.GetProperty("canCheck").GetBoolean());

            // Non-owner peer (eng2) and viewer get 403 on all active actions/work
            using (var peerRefresh = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/diagnostics/refresh", new { generation = 0 }, csrfToken: eng2Csrf))
                Assert.Equal(HttpStatusCode.Forbidden, (await eng2.SendAsync(peerRefresh)).StatusCode);
            using (var viewerCheck = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/diagnostics/connectivity", new { generation = 0, alias = "gw-local", method = "tcp" }, csrfToken: viewerCsrf))
                Assert.Equal(HttpStatusCode.Forbidden, (await viewer.SendAsync(viewerCheck)).StatusCode);
            using (var peerWork = CreateJsonRequest(HttpMethod.Put, $"/api/sessions/{sessionId}/diagnostics/work", new { generation = 0, ticket = "T", notes = "N", revision = 0 }, csrfToken: eng2Csrf))
                Assert.Equal(HttpStatusCode.Forbidden, (await eng2.SendAsync(peerWork)).StatusCode);

            // CSRF enforced on refresh, connectivity, and work
            using (var noCsrfRefresh = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/diagnostics/refresh", new { generation = 0 }))
                Assert.Equal(HttpStatusCode.Forbidden, (await eng1.SendAsync(noCsrfRefresh)).StatusCode);
            using (var noCsrfWork = CreateJsonRequest(HttpMethod.Put, $"/api/sessions/{sessionId}/diagnostics/work", new { generation = 0, ticket = "T", notes = "N", revision = 0 }))
                Assert.Equal(HttpStatusCode.Forbidden, (await eng1.SendAsync(noCsrfWork)).StatusCode);

            // Stale generation -> 409 Conflict
            using (var staleRefresh = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/diagnostics/refresh", new { generation = 99 }, csrfToken: eng1Csrf))
                Assert.Equal(HttpStatusCode.Conflict, (await eng1.SendAsync(staleRefresh)).StatusCode);

            // Owner runs real v4 mTLS Refresh -> 200 updated DTO and collector invocation increments!
            using (var okRefresh = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/diagnostics/refresh", new { generation = 0 }, csrfToken: eng1Csrf))
            {
                var refreshResp = await eng1.SendAsync(okRefresh);
                Assert.Equal(HttpStatusCode.OK, refreshResp.StatusCode);
                var refreshedDto = await refreshResp.Content.ReadFromJsonAsync<JsonElement>();
                Assert.Equal(sessionId, refreshedDto.GetProperty("sessionId").GetString());
                Assert.Equal(2, collector.InvocationCount);
            }

            // Invalid connectivity checks -> 400 BadRequest (never reach client collector!)
            foreach (var badPayload in new object[]
            {
                new { generation = 0, alias = "gw-local", method = "TCP" }, // must be lowercase
                new { generation = 0, alias = "gw-local", method = "http" }, // invalid method
                new { generation = 0, alias = "127.0.0.1", method = "icmp" }, // raw IP forbidden
                new { generation = 0, alias = "gw-local:443", method = "tcp" }, // host:port forbidden
                new { generation = 0, alias = "unapproved-alias", method = "dns" }, // not in allowlist
            })
            {
                using var badCheck = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/diagnostics/connectivity", badPayload, csrfToken: eng1Csrf);
                Assert.Equal(HttpStatusCode.BadRequest, (await eng1.SendAsync(badCheck)).StatusCode);
            }
            Assert.Equal(0, collector.ProbeInvocationCount);

            // Valid connectivity alias check -> 200 exact result DTO
            using (var okCheck = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/diagnostics/connectivity", new { generation = 0, alias = "gw-local", method = "tcp" }, csrfToken: eng1Csrf))
            {
                var checkResp = await eng1.SendAsync(okCheck);
                Assert.Equal(HttpStatusCode.OK, checkResp.StatusCode);
                var checkDto = await checkResp.Content.ReadFromJsonAsync<JsonElement>();
                Assert.Equal("gw-local", checkDto.GetProperty("alias").GetString());
                Assert.Equal("tcp", checkDto.GetProperty("method").GetString());
                Assert.True(checkDto.GetProperty("success").GetBoolean());
                Assert.Equal(7L, checkDto.GetProperty("latencyMs").GetInt64());
                Assert.Equal(JsonValueKind.Null, checkDto.GetProperty("errorCode").ValueKind);
                Assert.EndsWith("Z", checkDto.GetProperty("checkedAtUtc").GetString()!, StringComparison.Ordinal);
                Assert.Equal(1, collector.ProbeInvocationCount);
            }

            // Work validation: ticket > 80, multiline ticket, notes > 2000 -> 400
            using (var longTicket = CreateJsonRequest(HttpMethod.Put, $"/api/sessions/{sessionId}/diagnostics/work", new { generation = 0, ticket = new string('X', 81), notes = "", revision = 0 }, csrfToken: eng1Csrf))
                Assert.Equal(HttpStatusCode.BadRequest, (await eng1.SendAsync(longTicket)).StatusCode);
            using (var multilineTicket = CreateJsonRequest(HttpMethod.Put, $"/api/sessions/{sessionId}/diagnostics/work", new { generation = 0, ticket = "INC-1\nINC-2", notes = "", revision = 0 }, csrfToken: eng1Csrf))
                Assert.Equal(HttpStatusCode.BadRequest, (await eng1.SendAsync(multilineTicket)).StatusCode);
            using (var longNotes = CreateJsonRequest(HttpMethod.Put, $"/api/sessions/{sessionId}/diagnostics/work", new { generation = 0, ticket = "INC-1", notes = new string('N', 2001), revision = 0 }, csrfToken: eng1Csrf))
                Assert.Equal(HttpStatusCode.BadRequest, (await eng1.SendAsync(longNotes)).StatusCode);

            // Save work -> 200 revision 1; ensure notes are NEVER logged!
            const string sensitiveNote = "PrivateSyntheticNote-DoNotLog-774411";
            using (var save1 = CreateJsonRequest(HttpMethod.Put, $"/api/sessions/{sessionId}/diagnostics/work", new { generation = 0, ticket = "INC-4242", notes = $"Line 1\n{sensitiveNote}", revision = 0 }, csrfToken: eng1Csrf))
            {
                var saveResp = await eng1.SendAsync(save1);
                Assert.Equal(HttpStatusCode.OK, saveResp.StatusCode);
                var work1 = await saveResp.Content.ReadFromJsonAsync<JsonElement>();
                Assert.Equal("INC-4242", work1.GetProperty("ticket").GetString());
                Assert.Equal(1, work1.GetProperty("revision").GetInt32());
                Assert.Equal("eng.one", work1.GetProperty("updatedBy").GetString());
                Assert.EndsWith("Z", work1.GetProperty("updatedAtUtc").GetString()!, StringComparison.Ordinal);
            }
            Assert.DoesNotContain(logs.Messages, m => m.Contains(sensitiveNote, StringComparison.Ordinal));

            // Stale revision conflict -> 409
            using (var staleRev = CreateJsonRequest(HttpMethod.Put, $"/api/sessions/{sessionId}/diagnostics/work", new { generation = 0, ticket = "INC-4242", notes = "conflict", revision = 0 }, csrfToken: eng1Csrf))
                Assert.Equal(HttpStatusCode.Conflict, (await eng1.SendAsync(staleRev)).StatusCode);

            // Release & reclaim same session keeps work!
            using (var rel = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/release", "{}", csrfToken: eng1Csrf))
                Assert.Equal(HttpStatusCode.NoContent, (await eng1.SendAsync(rel)).StatusCode);
            using (var reclaim = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/claim", "{}", csrfToken: eng2Csrf))
                Assert.Equal(HttpStatusCode.NoContent, (await eng2.SendAsync(reclaim)).StatusCode);

            var afterReclaim = await (await eng2.GetAsync($"/api/sessions/{sessionId}/diagnostics")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal("INC-4242", afterReclaim.GetProperty("work").GetProperty("ticket").GetString());
            Assert.Equal(1, afterReclaim.GetProperty("work").GetProperty("revision").GetInt32());

            // Device move Alpha -> Beta clears session work so Beta never sees Alpha's notes!
            using (var moveBeta = CreateJsonRequest(HttpMethod.Put, $"/api/devices/{deviceKey}/group", new { groupId = betaId }, csrfToken: adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(moveBeta)).StatusCode);

            var betaAfterMove = await (await engBeta.GetAsync($"/api/sessions/{sessionId}/diagnostics")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(string.Empty, betaAfterMove.GetProperty("work").GetProperty("ticket").GetString());
            Assert.Equal(string.Empty, betaAfterMove.GetProperty("work").GetProperty("notes").GetString());
            Assert.Equal(0, betaAfterMove.GetProperty("work").GetProperty("revision").GetInt32());

            // Revoke device -> no access after revoke (403 non-admin, 409 admin)
            using (var revoke = CreateJsonRequest(HttpMethod.Post, $"/api/devices/{deviceKey}/revoke", new { confirm = true }, csrfToken: adminCsrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(revoke)).StatusCode);

            Assert.Equal(HttpStatusCode.Forbidden, (await engBeta.GetAsync($"/api/sessions/{sessionId}/diagnostics")).StatusCode);
            Assert.Equal(HttpStatusCode.Conflict, (await admin.GetAsync($"/api/sessions/{sessionId}/diagnostics")).StatusCode);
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
    public async Task DeniedClientScopes_Return403_AndTimeoutAndCooldownReturn504And429()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"diagspan-m3-limits-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var pfxPath = Path.Combine(tempDir, "server.pfx");

        using var serverCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("DiagSpan M3 Limits");
        var expectedServerFp = SpkiFingerprint.ComputeHex(serverCert);
        await File.WriteAllBytesAsync(pfxPath, serverCert.Export(X509ContentType.Pfx));
        using var clientCertA = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("NoGrant Client");
        using var clientCertB = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("Slow Client");

        try
        {
            await using var factory = CreateFactory(new Dictionary<string, string?>
            {
                ["Central:DeviceServer:Enabled"] = "true",
                ["Central:DeviceServer:BindAddress"] = "127.0.0.1",
                ["Central:DeviceServer:Port"] = "0",
                ["Central:DeviceServer:CertificatePath"] = pfxPath,
                ["Central:Diagnostics:ActionTimeoutSeconds"] = "1",
                ["Central:Diagnostics:ActionCooldownMs"] = "2000",
            });

            using var admin = CreateHttpsClient(factory);
            var csrf = await LoginAsync(admin, AdminUser, AdminPass, "local");

            var deviceServer = factory.Services.GetRequiredService<IDeviceServerAccessor>();
            var mtlsPort = deviceServer.BoundEndPoint!.Port;
            var pinStore = new InMemoryServerFingerprintPinStore();
            pinStore.SavePin("127.0.0.1", mtlsPort, expectedServerFp);

            // 1. Client A grants ONLY Identity + SystemInfo (NO Refresh, NO Connectivity)
            var noGrantCollector = new RichSyntheticCollector(
                computerName: "NO-GRANT-PC",
                grantedScopes: DiagnosticScopes.Identity | DiagnosticScopes.SystemInfo,
                probeAliases: []);
            await using (var clientA = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = "127.0.0.1",
                    Port = mtlsPort,
                    ClientCertificate = clientCertA,
                    ClientVersion = "0.2.0",
                    PinStore = pinStore,
                },
                noGrantCollector))
            {
                var connectA = clientA.ConnectAsync();
                var reqA = await WaitForPendingIdAsync(admin, TimeSpan.FromSeconds(5));
                using (var appA = CreateJsonRequest(HttpMethod.Post, $"/api/approvals/{reqA}/approve", "{}", csrfToken: csrf))
                    Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(appA)).StatusCode);
                Assert.True((await connectA.WaitAsync(TimeSpan.FromSeconds(5))).Succeeded);

                var sidA = await WaitForSessionIdAsync(admin, "NO-GRANT-PC", TimeSpan.FromSeconds(5));
                await WaitForDiagnosticsDetailsAsync(admin, sidA, TimeSpan.FromSeconds(5));

                using (var claimA = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sidA}/claim", "{}", csrfToken: csrf))
                    Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(claimA)).StatusCode);

                var diagA = await (await admin.GetAsync($"/api/sessions/{sidA}/diagnostics")).Content.ReadFromJsonAsync<JsonElement>();
                Assert.True(diagA.GetProperty("canEdit").GetBoolean());
                Assert.False(diagA.GetProperty("canRefresh").GetBoolean());
                Assert.False(diagA.GetProperty("canCheck").GetBoolean());

                // Refresh & connectivity denied with 403 without reaching client!
                using (var refA = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sidA}/diagnostics/refresh", new { generation = 0 }, csrfToken: csrf))
                    Assert.Equal(HttpStatusCode.Forbidden, (await admin.SendAsync(refA)).StatusCode);
                using (var chkA = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sidA}/diagnostics/connectivity", new { generation = 0, alias = "gw-local", method = "tcp" }, csrfToken: csrf))
                    Assert.Equal(HttpStatusCode.Forbidden, (await admin.SendAsync(chkA)).StatusCode);
                Assert.Equal(1, noGrantCollector.InvocationCount);
                Assert.Equal(0, noGrantCollector.ProbeInvocationCount);
            }

            // 2. Client B: fast check succeeds, immediate second check hits cooldown (429), slow probe hits timeout (504)
            var hangProbe = false;
            var slowCollector = new RichSyntheticCollector(
                computerName: "SLOW-PC",
                grantedScopes: DiagnosticScopes.Identity | DiagnosticScopes.Refresh | DiagnosticScopes.Connectivity,
                probeAliases: ["gw-local"],
                probeDelayPredicate: () => hangProbe);
            await using (var clientB = new DiagSpanTlsClient(
                new DiagSpanClientOptions
                {
                    TargetHost = "127.0.0.1",
                    Port = mtlsPort,
                    ClientCertificate = clientCertB,
                    ClientVersion = "0.2.0",
                    PinStore = pinStore,
                    ProbeTimeout = TimeSpan.FromSeconds(5),
                },
                slowCollector))
            {
                var connectB = clientB.ConnectAsync();
                var reqB = await WaitForPendingIdAsync(admin, TimeSpan.FromSeconds(5));
                using (var appB = CreateJsonRequest(HttpMethod.Post, $"/api/approvals/{reqB}/approve", "{}", csrfToken: csrf))
                    Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(appB)).StatusCode);
                Assert.True((await connectB.WaitAsync(TimeSpan.FromSeconds(5))).Succeeded);

                var sidB = await WaitForSessionIdAsync(admin, "SLOW-PC", TimeSpan.FromSeconds(5));
                await WaitForDiagnosticsDetailsAsync(admin, sidB, TimeSpan.FromSeconds(5));
                using (var claimB = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sidB}/claim", "{}", csrfToken: csrf))
                    Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(claimB)).StatusCode);

                // First refresh succeeds -> immediate second refresh hits 429 cooldown!
                using (var r1 = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sidB}/diagnostics/refresh", new { generation = 0 }, csrfToken: csrf))
                    Assert.Equal(HttpStatusCode.OK, (await admin.SendAsync(r1)).StatusCode);
                using (var r2 = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sidB}/diagnostics/refresh", new { generation = 0 }, csrfToken: csrf))
                    Assert.Equal(HttpStatusCode.TooManyRequests, (await admin.SendAsync(r2)).StatusCode);

                // Hanging connectivity check times out cleanly -> 504 GatewayTimeout!
                hangProbe = true;
                using (var cHang = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sidB}/diagnostics/connectivity", new { generation = 0, alias = "gw-local", method = "tcp" }, csrfToken: csrf))
                    Assert.Equal(HttpStatusCode.GatewayTimeout, (await admin.SendAsync(cHang)).StatusCode);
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

    private static async Task<string> CreateGroupAsync(HttpClient admin, string csrf, string name, string[] adDns)
    {
        using var req = CreateJsonRequest(HttpMethod.Post, "/api/device-groups", new { name, cidrs = Array.Empty<string>(), adGroupDns = adDns }, csrfToken: csrf);
        var resp = await admin.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return (await resp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString()!;
    }

    private static async Task<string> WaitForPendingIdAsync(HttpClient client, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            var resp = await client.GetAsync("/api/dashboard");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var pending = (await resp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("pending");
            if (pending.GetArrayLength() > 0)
            {
                return pending[0].GetProperty("requestId").GetString()!;
            }

            await Task.Delay(50);
        }

        throw new TimeoutException("Timed out waiting for pending approval.");
    }

    private static async Task<string> WaitForSessionIdAsync(HttpClient client, string computerName, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            var resp = await client.GetAsync("/api/dashboard");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            foreach (var s in (await resp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("sessions").EnumerateArray())
            {
                if (string.Equals(s.GetProperty("computerName").GetString(), computerName, StringComparison.Ordinal))
                {
                    return s.GetProperty("sessionId").GetString()!;
                }
            }

            await Task.Delay(50);
        }

        throw new TimeoutException($"Timed out waiting for session '{computerName}'.");
    }

    private static async Task<JsonElement> WaitForDiagnosticsDetailsAsync(HttpClient client, string sessionId, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            var resp = await client.GetAsync($"/api/sessions/{sessionId}/diagnostics");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var dto = await resp.Content.ReadFromJsonAsync<JsonElement>();
            if (dto.GetProperty("details").ValueKind == JsonValueKind.Object)
            {
                return dto.Clone();
            }

            await Task.Delay(50);
        }

        throw new TimeoutException("Timed out waiting for diagnostics details.");
    }

    private sealed class StubLdapProvider(IReadOnlyDictionary<string, AuthenticatedUser> users) : IAuthProvider
    {
        public string ProviderName => CentralAuthProviders.Ldap;

        public Task<AuthenticatedUser?> AuthenticateAsync(string username, string password, CancellationToken ct) =>
            Task.FromResult(users.TryGetValue(username, out var user) && !string.IsNullOrEmpty(password) ? user : null);
    }

    private sealed class RichSyntheticCollector(
        string computerName,
        DiagnosticScopes grantedScopes,
        string[] probeAliases,
        Func<bool>? probeDelayPredicate = null) : ISystemOverviewCollector, IEndpointChecks
    {
        private int _invocationCount;
        private int _probeCount;

        public int InvocationCount => Volatile.Read(ref _invocationCount);
        public int ProbeInvocationCount => Volatile.Read(ref _probeCount);

        public Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref _invocationCount);
            var now = DateTimeOffset.UtcNow;

            var summary = new SystemDiagnosticsSummary
            {
                CollectedAtUtc = now,
                CpuUsage = OverviewField<CpuUsageSummary?>.FromValue(new CpuUsageSummary(23.5, 250)),
                PhysicalMemory = OverviewField<PhysicalMemorySummary?>.FromValue(new PhysicalMemorySummary(16_000_000_000L, 8_000_000_000L)),
                SystemDrive = OverviewField<SystemDriveSummary?>.FromValue(new SystemDriveSummary(500_000_000_000L, 200_000_000_000L)),
                Processes = OverviewField<ProcessSummary?>.FromValue(new ProcessSummary(85, [], false)),
                Services = OverviewField<ServiceSummary?>.FromValue(new ServiceSummary(140, 92, 48, 0)),
                NetworkInterfaces = OverviewField<NetworkInterfaceSummary?>.FromValue(new NetworkInterfaceSummary(2, 1)),
                SystemEvents = OverviewField<EventLogChannelSummary?>.FromValue(new EventLogChannelSummary(24, 1, 4, 10, [], 15, false)),
                ApplicationEvents = OverviewField<EventLogChannelSummary?>.Unavailable(FieldAvailabilityStatus.Unavailable, "channel_unavailable"),
            };

            var details = new DiagnosticDetails
            {
                Scopes = grantedScopes,
                DomainName = "corp.example.invalid",
                LastBootTime = now.AddHours(-1),
                ProbeAliases = probeAliases,
                Events =
                [
                    new DiagnosticEvent(
                        "System",
                        101,
                        now.AddMinutes(-5),
                        "SyntheticProvider",
                        "Error",
                        7001,
                        "Service error with password=SuperSecretPassword123",
                        "Startup"),
                ],
                EventsTruncated = false,
                SecurityEvents =
                [
                    new DiagnosticEvent("Security", 201, now.AddMinutes(-3), "Microsoft-Windows-Security-Auditing", "Information", 4624, "Logon succeeded"),
                ],
                SecurityEventsTruncated = true,
                SystemInfo = new SystemDetails
                {
                    Processes =
                    [
                        new ProcessDetail
                        {
                            Pid = 1234,
                            Name = "worker.exe",
                            CpuPercent = 2.5,
                            WorkingSetBytes = 50_000_000,
                            StartTime = now.AddMinutes(-30),
                            SanitizedArguments = "--token=TOPSECRET-ARG-999",
                        },
                    ],
                },
                Network = new NetworkDetails
                {
                    Adapters =
                    [
                        new NetworkAdapterDetail
                        {
                            Name = "Ethernet0",
                            InterfaceIndex = 1,
                            Status = "Up",
                            Ipv4Address = "192.0.2.10",
                        },
                    ],
                },
            };

            return Task.FromResult(new SystemOverview
            {
                DeviceId = deviceId,
                CollectedAtUtc = now,
                ClientVersion = "0.2.0",
                ComputerName = OverviewField<string>.FromValue(computerName),
                WindowsVersion = OverviewField<string>.FromValue("Windows 11 Enterprise (Synthetic)"),
                WindowsBuild = OverviewField<string>.Unavailable(FieldAvailabilityStatus.RestrictedByPolicy, "hidden"),
                OsArchitecture = OverviewField<string>.FromValue("X64"),
                Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(1)),
                Diagnostics = summary,
                RemoteMcpConsent = true,
                Details = details,
            });
        }

        public async Task<ProbeResult[]> CheckAsync(string[] targets, string[] methods, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _probeCount);
            if (probeDelayPredicate?.Invoke() == true)
            {
                await Task.Delay(TimeSpan.FromSeconds(10), cancellationToken);
            }

            var results = new List<ProbeResult>();
            foreach (var t in targets)
            {
                foreach (var m in methods)
                {
                    results.Add(new ProbeResult(t, m, true, 7, null, DateTimeOffset.UtcNow));
                }
            }

            return results.ToArray();
        }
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
                Func<TState, Exception?, string> formatter)
            {
                owner.Add(formatter(state, exception));
            }
        }
    }
}
