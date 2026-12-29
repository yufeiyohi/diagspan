using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DiagSpan.Central.Devices;
using DiagSpan.Central.Diagnostics;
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
using Xunit;

namespace DiagSpan.Central.Tests;

public sealed class M3CorrectnessReviewTests
{
    private const string AdminUser = "m3-rev-admin";
    private const string AdminPass = "M3-Rev-Admin-Pass-2026!";

    private static string CreateHash(string username, string password)
        => new PasswordHasher<string>().HashPassword(username, password);

    private static HttpRequestMessage CreateRawJsonRequest(
        HttpMethod method,
        string path,
        string rawJson,
        string? csrfToken = null)
    {
        var req = new HttpRequestMessage(method, path);
        req.Headers.Add("X-DiagSpan", "1");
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
        => CreateRawJsonRequest(method, path, JsonSerializer.Serialize(body), csrfToken);

    private static HttpClient CreateHttpsClient(WebApplicationFactory<Program> factory) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false,
            HandleCookies = true,
        });

    private static async Task<string> LoginAsync(HttpClient client, string username, string password, string provider)
    {
        using var req = CreateJsonRequest(HttpMethod.Post, "/api/login", new { username, password, provider });
        var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return (await resp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("csrfToken").GetString()!;
    }

    private static WebApplicationFactory<Program> CreateFactory(Dictionary<string, string?>? overrides = null)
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
            });
    }

    [Fact]
    public async Task DuplicateJsonKeysRejected_NoOpAndInvalidMovesPreserveWork_AndPostIoGroupChangeReturns409EvenIfAdminReclaims()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"diagspan-m3-review-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var pfxPath = Path.Combine(tempDir, "server.pfx");

        using var serverCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("DiagSpan M3 Rev");
        var expectedServerFp = SpkiFingerprint.ComputeHex(serverCert);
        await File.WriteAllBytesAsync(pfxPath, serverCert.Export(X509ContentType.Pfx));
        using var clientCert = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("DiagSpan M3 Rev Client");
        var deviceKey = SpkiFingerprint.ComputeHex(clientCert);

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
            var csrf = await LoginAsync(admin, AdminUser, AdminPass, "local");

            var groupA = await CreateGroupAsync(admin, csrf, "Rev-Alpha");
            var groupB = await CreateGroupAsync(admin, csrf, "Rev-Beta");

            var deviceServer = factory.Services.GetRequiredService<IDeviceServerAccessor>();
            var mtlsPort = deviceServer.BoundEndPoint!.Port;
            var pinStore = new InMemoryServerFingerprintPinStore();
            pinStore.SavePin("127.0.0.1", mtlsPort, expectedServerFp);

            var refreshEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var allowRefreshFinish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var pauseNextRefresh = false;

            var collector = new GatedReviewCollector(
                computerName: "REV-PC-01",
                onCollectAsync: async ct =>
                {
                    if (pauseNextRefresh)
                    {
                        pauseNextRefresh = false;
                        refreshEntered.TrySetResult();
                        await allowRefreshFinish.Task.WaitAsync(ct);
                    }
                });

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
            using (var route = CreateJsonRequest(HttpMethod.Put, $"/api/approvals/{reqId}/group", new { groupId = groupA }, csrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(route)).StatusCode);
            using (var approve = CreateRawJsonRequest(HttpMethod.Post, $"/api/approvals/{reqId}/approve", "{}", csrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(approve)).StatusCode);
            Assert.True((await connectTask.WaitAsync(TimeSpan.FromSeconds(5))).Succeeded);

            var sessionId = await WaitForSessionIdAsync(admin, "REV-PC-01", TimeSpan.FromSeconds(5));
            await WaitForDetailsAsync(admin, sessionId, TimeSpan.FromSeconds(5));

            // Claim and save work
            using (var claim = CreateRawJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/claim", "{}", csrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(claim)).StatusCode);
            using (var saveWork = CreateJsonRequest(HttpMethod.Put, $"/api/sessions/{sessionId}/diagnostics/work", new { generation = 0, ticket = "INC-KEEP", notes = "keep me", revision = 0 }, csrf))
                Assert.Equal(HttpStatusCode.OK, (await admin.SendAsync(saveWork)).StatusCode);

            // 1. Duplicate JSON field names MUST be rejected with 400 on ALL THREE M3 endpoints!
            using (var dupRefresh = CreateRawJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/diagnostics/refresh", """{"generation":0,"generation":0}""", csrf))
                Assert.Equal(HttpStatusCode.BadRequest, (await admin.SendAsync(dupRefresh)).StatusCode);

            using (var dupCheck = CreateRawJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/diagnostics/connectivity", """{"generation":0,"alias":"gw-local","alias":"gw-local","method":"tcp"}""", csrf))
                Assert.Equal(HttpStatusCode.BadRequest, (await admin.SendAsync(dupCheck)).StatusCode);

            using (var dupWork = CreateRawJsonRequest(HttpMethod.Put, $"/api/sessions/{sessionId}/diagnostics/work", """{"generation":0,"ticket":"INC-1","ticket":"INC-2","notes":"","revision":1}""", csrf))
                Assert.Equal(HttpStatusCode.BadRequest, (await admin.SendAsync(dupWork)).StatusCode);

            // 2. No-op move (same groupA) and invalid move (missing group) MUST retain ownership and work!
            using (var noOpMove = CreateJsonRequest(HttpMethod.Put, $"/api/devices/{deviceKey}/group", new { groupId = groupA }, csrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(noOpMove)).StatusCode);

            using (var invalidMove = CreateJsonRequest(HttpMethod.Put, $"/api/devices/{deviceKey}/group", new { groupId = "grp-does-not-exist" }, csrf))
                Assert.Equal(HttpStatusCode.NotFound, (await admin.SendAsync(invalidMove)).StatusCode);

            var afterNoOpDiag = await (await admin.GetAsync($"/api/sessions/{sessionId}/diagnostics")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.True(afterNoOpDiag.GetProperty("isOwner").GetBoolean());
            Assert.Equal("INC-KEEP", afterNoOpDiag.GetProperty("work").GetProperty("ticket").GetString());
            Assert.Equal(1, afterNoOpDiag.GetProperty("work").GetProperty("revision").GetInt32());

            // 3. Post-I/O group-change guard (AND verifies global mutationGate is NOT held during remote I/O):
            // Start paused refresh -> while in-flight, move device to groupB AND reclaim as admin -> refresh MUST return 409!
            pauseNextRefresh = true;
            var inflightRefreshTask = Task.Run(async () =>
            {
                using var req = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/diagnostics/refresh", new { generation = 0 }, csrf);
                return await admin.SendAsync(req);
            });

            await refreshEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

            // Global gate is NOT held during remote wait -> move to groupB and reclaim succeed immediately!
            using (var moveB = CreateJsonRequest(HttpMethod.Put, $"/api/devices/{deviceKey}/group", new { groupId = groupB }, csrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(moveB)).StatusCode);

            // Move cleared previous work atomically
            var afterMoveDiag = await (await admin.GetAsync($"/api/sessions/{sessionId}/diagnostics")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.False(afterMoveDiag.GetProperty("isOwner").GetBoolean());
            Assert.Equal(0, afterMoveDiag.GetProperty("work").GetProperty("revision").GetInt32());

            // Admin reclaims in groupB before in-flight refresh returns!
            using (var reclaim = CreateRawJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/claim", "{}", csrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(reclaim)).StatusCode);

            allowRefreshFinish.TrySetResult();
            var refreshResp = await inflightRefreshTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(HttpStatusCode.Conflict, refreshResp.StatusCode);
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
    public async Task ConnectivityPostIo_RejectsMismatchedProbeResultWith502_AndDeniesWithdrawnAliasOrPermissionWith403()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"diagspan-m3-connrev-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var pfxPath = Path.Combine(tempDir, "server.pfx");

        using var serverCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("DiagSpan M3 ConnRev");
        var expectedServerFp = SpkiFingerprint.ComputeHex(serverCert);
        await File.WriteAllBytesAsync(pfxPath, serverCert.Export(X509ContentType.Pfx));
        using var clientCert = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("DiagSpan M3 ConnRev Client");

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
            var csrf = await LoginAsync(admin, AdminUser, AdminPass, "local");

            var deviceServer = factory.Services.GetRequiredService<IDeviceServerAccessor>();
            var mtlsPort = deviceServer.BoundEndPoint!.Port;
            var pinStore = new InMemoryServerFingerprintPinStore();
            pinStore.SavePin("127.0.0.1", mtlsPort, expectedServerFp);

            var returnMismatchedResult = false;
            var checkEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var allowCheckFinish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var pauseNextCheck = false;

            var collector = new GatedReviewCollector(
                computerName: "CONNREV-PC-01",
                onCheckAsync: async (targets, methods, ct) =>
                {
                    if (pauseNextCheck)
                    {
                        pauseNextCheck = false;
                        checkEntered.TrySetResult();
                        await allowCheckFinish.Task.WaitAsync(ct);
                    }

                    if (returnMismatchedResult)
                    {
                        return [new ProbeResult("different-alias", "DNS", true, 3, null, DateTimeOffset.UtcNow)];
                    }

                    return [new ProbeResult(targets[0], methods[0], true, 4, null, DateTimeOffset.UtcNow)];
                });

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
            using (var approve = CreateRawJsonRequest(HttpMethod.Post, $"/api/approvals/{reqId}/approve", "{}", csrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(approve)).StatusCode);
            Assert.True((await connectTask.WaitAsync(TimeSpan.FromSeconds(5))).Succeeded);

            var sessionId = await WaitForSessionIdAsync(admin, "CONNREV-PC-01", TimeSpan.FromSeconds(5));
            await WaitForDetailsAsync(admin, sessionId, TimeSpan.FromSeconds(5));
            using (var claim = CreateRawJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/claim", "{}", csrf))
                Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(claim)).StatusCode);

            // 1. Mismatched probe result from client (different alias/method) -> 502 BadGateway!
            returnMismatchedResult = true;
            using (var mismatchReq = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/diagnostics/connectivity", new { generation = 0, alias = "gw-local", method = "tcp" }, csrf))
                Assert.Equal(HttpStatusCode.BadGateway, (await admin.SendAsync(mismatchReq)).StatusCode);

            // 2. Client withdraws alias/connectivity grant while check is in-flight -> post-I/O check MUST deny with 403!
            returnMismatchedResult = false;
            pauseNextCheck = true;
            var inflightCheck = Task.Run(async () =>
            {
                using var req = CreateJsonRequest(HttpMethod.Post, $"/api/sessions/{sessionId}/diagnostics/connectivity", new { generation = 0, alias = "gw-local", method = "tcp" }, csrf);
                return await admin.SendAsync(req);
            });

            await checkEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

            // Simulate client updating overview without Connectivity/alias while check is in flight
            var liveSession = deviceServer.SessionManager!.GetSession(sessionId)!;
            var strippedOverview = liveSession.LatestOverview! with
            {
                Details = new DiagnosticDetails
                {
                    Scopes = DiagnosticScopes.Identity,
                    DomainName = "corp.example.invalid",
                    ProbeAliases = [],
                },
            };
            Assert.True(deviceServer.SessionManager.TryUpdateOverview(sessionId, liveSession.RefreshSequence + 1, strippedOverview));

            allowCheckFinish.TrySetResult();
            var withdrawnResp = await inflightCheck.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(HttpStatusCode.Forbidden, withdrawnResp.StatusCode);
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
    public void SessionActionGuard_HardBoundsTrackedSlotsWhenMaxReached()
    {
        var guard = new SessionActionGuard(TimeProvider.System, maxTrackedEntries: 2);
        var cooldown = TimeSpan.FromSeconds(30);

        Assert.True(guard.TryBegin("sess-1", SessionActionKind.Refresh, cooldown));
        Assert.True(guard.TryBegin("sess-2", SessionActionKind.Refresh, cooldown));

        // 3rd distinct session while 2/2 slots are active MUST be rejected (bounded -> 429), never grow unbounded!
        Assert.False(guard.TryBegin("sess-3", SessionActionKind.Refresh, cooldown));

        // Clearing one session frees capacity immediately
        guard.ClearForSessions(["sess-1"]);
        Assert.True(guard.TryBegin("sess-3", SessionActionKind.Refresh, cooldown));
    }

    private static async Task<string> CreateGroupAsync(HttpClient admin, string csrf, string name)
    {
        using var req = CreateJsonRequest(HttpMethod.Post, "/api/device-groups", new { name, cidrs = Array.Empty<string>(), adGroupDns = Array.Empty<string>() }, csrf);
        var resp = await admin.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return (await resp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString()!;
    }

    private static async Task<string> WaitForPendingIdAsync(HttpClient client, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            var pending = (await (await client.GetAsync("/api/dashboard")).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("pending");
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
            foreach (var s in (await (await client.GetAsync("/api/dashboard")).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("sessions").EnumerateArray())
            {
                if (string.Equals(s.GetProperty("computerName").GetString(), computerName, StringComparison.Ordinal))
                {
                    return s.GetProperty("sessionId").GetString()!;
                }
            }

            await Task.Delay(50);
        }

        throw new TimeoutException("Timed out waiting for session.");
    }

    private static async Task WaitForDetailsAsync(HttpClient client, string sessionId, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            var dto = await (await client.GetAsync($"/api/sessions/{sessionId}/diagnostics")).Content.ReadFromJsonAsync<JsonElement>();
            if (dto.GetProperty("details").ValueKind == JsonValueKind.Object)
            {
                return;
            }

            await Task.Delay(50);
        }

        throw new TimeoutException("Timed out waiting for details.");
    }

    private sealed class GatedReviewCollector(
        string computerName,
        Func<CancellationToken, Task>? onCollectAsync = null,
        Func<string[], string[], CancellationToken, Task<ProbeResult[]>>? onCheckAsync = null) : ISystemOverviewCollector, IEndpointChecks
    {
        public async Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken)
        {
            if (onCollectAsync is not null)
            {
                await onCollectAsync(cancellationToken);
            }

            var now = DateTimeOffset.UtcNow;
            return new SystemOverview
            {
                DeviceId = deviceId,
                CollectedAtUtc = now,
                ClientVersion = "0.2.0",
                ComputerName = OverviewField<string>.FromValue(computerName),
                WindowsVersion = OverviewField<string>.FromValue("Windows 11 Enterprise (Synthetic)"),
                WindowsBuild = OverviewField<string>.FromValue("26100.1"),
                OsArchitecture = OverviewField<string>.FromValue("X64"),
                Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(1)),
                Details = new DiagnosticDetails
                {
                    Scopes = DiagnosticScopes.Identity | DiagnosticScopes.Refresh | DiagnosticScopes.Connectivity,
                    DomainName = "corp.example.invalid",
                    LastBootTime = now.AddHours(-1),
                    ProbeAliases = ["gw-local"],
                },
            };
        }

        public async Task<ProbeResult[]> CheckAsync(string[] targets, string[] methods, CancellationToken cancellationToken)
        {
            if (onCheckAsync is not null)
            {
                return await onCheckAsync(targets, methods, cancellationToken);
            }

            return [new ProbeResult(targets[0], methods[0], true, 5, null, DateTimeOffset.UtcNow)];
        }
    }
}
