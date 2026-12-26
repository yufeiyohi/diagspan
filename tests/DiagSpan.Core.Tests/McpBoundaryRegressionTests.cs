using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Storage;
using DiagSpan.Core.Tests.TestSupport;
using DiagSpan.Mcp;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class McpBoundaryRegressionTests : IDisposable
{
    private const string KeyA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static readonly DateTimeOffset BaseTime = new(2026, 12, 22, 15, 0, 0, TimeSpan.Zero);

    private readonly List<string> _tempDirs = [];

    private string CreateTempDir()
    {
        var path = Path.Combine(Path.GetTempPath(), $"diagspan-mcp-boundary-{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        _tempDirs.Add(path);
        return path;
    }

    public void Dispose()
    {
        foreach (var dir in _tempDirs)
        {
            try
            {
                if (Directory.Exists(dir))
                {
                    Directory.Delete(dir, recursive: true);
                }
            }
            catch
            {
                // Best-effort cleanup of synthetic test directories.
            }
        }
    }

    [Fact]
    public async Task BoundaryRegression_UnauthenticatedMcpRequest_Returns401_AndPersistsDeniedAuditWithPeerIpv4WithoutSecrets()
    {
        var dir = CreateTempDir();
        var clock = new TestTimeProvider(BaseTime);
        var session = CreateSession(
            "sess-boundary-401",
            KeyA,
            "PC-BOUNDARY-401",
            BaseTime,
            BaseTime.AddHours(1),
            CreateOverview(KeyA, "PC-BOUNDARY-401", BaseTime, withDiagnostics: true, remoteMcpConsent: false));

        const string invalidToken = "INVALID_BOUNDARY_SECRET_TOKEN_9876543210";
        string validToken;
        IReadOnlyList<RequestTrace> memorySnapshot;
        long droppedCount;
        var smallLog = new McpRequestLog();

        await using (var journal = new RequestJournal(dir))
        {
            await using var host = new McpHost(
                () => [session],
                new McpHostOptions
                {
                    Port = 0,
                    ListenAddress = IPAddress.Loopback,
                    Journal = journal,
                    RequestLog = smallLog,
                    RateLimitPermitLimit = 2,
                    RateLimitWindow = TimeSpan.FromMinutes(1),
                },
                clock);

            await host.StartAsync();
            validToken = host.Token!;
            Assert.False(string.IsNullOrWhiteSpace(validToken));

            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
            var rpcBody = JsonSerializer.Serialize(new
            {
                jsonrpc = "2.0",
                id = 1,
                method = "tools/list",
                @params = new { },
            });

            // 1. Request missing Authorization header (plus spoofed X-Forwarded-For) -> 401 Unauthorized
            using (var missingAuthReq = new HttpRequestMessage(HttpMethod.Post, host.Endpoint))
            {
                missingAuthReq.Headers.Host = $"127.0.0.1:{host.Port}";
                missingAuthReq.Headers.TryAddWithoutValidation("X-Forwarded-For", "10.99.99.99");
                missingAuthReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                missingAuthReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
                missingAuthReq.Content = new StringContent(rpcBody, Encoding.UTF8, "application/json");

                using var missingAuthResp = await client.SendAsync(missingAuthReq);
                Assert.Equal(HttpStatusCode.Unauthorized, missingAuthResp.StatusCode);
            }

            // 2. Request carrying an invalid Bearer token -> 401 Unauthorized
            using (var invalidAuthReq = new HttpRequestMessage(HttpMethod.Post, host.Endpoint))
            {
                invalidAuthReq.Headers.Host = $"127.0.0.1:{host.Port}";
                invalidAuthReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", invalidToken);
                invalidAuthReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                invalidAuthReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
                invalidAuthReq.Content = new StringContent(rpcBody, Encoding.UTF8, "application/json");

                using var invalidAuthResp = await client.SendAsync(invalidAuthReq);
                Assert.Equal(HttpStatusCode.Unauthorized, invalidAuthResp.StatusCode);
            }

            // 3. Third request within the 2-permit window -> 429 Too Many Requests
            using (var rateLimitedReq = new HttpRequestMessage(HttpMethod.Post, host.Endpoint))
            {
                rateLimitedReq.Headers.Host = $"127.0.0.1:{host.Port}";
                rateLimitedReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", validToken);
                rateLimitedReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                rateLimitedReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
                rateLimitedReq.Content = new StringContent(rpcBody, Encoding.UTF8, "application/json");

                using var rateLimitedResp = await client.SendAsync(rateLimitedReq);
                Assert.Equal(HttpStatusCode.TooManyRequests, rateLimitedResp.StatusCode);
            }

            memorySnapshot = journal.Snapshot();
            await host.StopAsync();
            await journal.DisposeAsync();
            droppedCount = journal.DroppedCount;
        }

        Assert.Equal(0, droppedCount);

        // Small UI McpRequestLog preserved without duplicates.
        var smallEntries = smallLog.Snapshot();
        Assert.Equal(3, smallEntries.Count);
        Assert.Equal(401, smallEntries[0].StatusCode);
        Assert.Equal(McpRequestReasons.MissingToken, smallEntries[0].Reason);
        Assert.Equal(401, smallEntries[1].StatusCode);
        Assert.Equal(McpRequestReasons.InvalidToken, smallEntries[1].Reason);
        Assert.Equal(429, smallEntries[2].StatusCode);
        Assert.Equal(McpRequestReasons.RateLimited, smallEntries[2].Reason);

        var memoryDenied = memorySnapshot
            .Where(t => string.Equals(t.Direction, "mcp_inbound", StringComparison.Ordinal)
                && string.Equals(t.Result, "Denied", StringComparison.Ordinal))
            .ToList();
        Assert.Equal(3, memoryDenied.Count);
        var hostAuditSessionId = memoryDenied[0].SessionId;
        Assert.False(string.IsNullOrWhiteSpace(hostAuditSessionId));
        Assert.StartsWith("aud_", hostAuditSessionId!, StringComparison.Ordinal);
        Assert.All(memoryDenied, entry =>
        {
            Assert.Equal(hostAuditSessionId, entry.SessionId);
            Assert.Equal("127.0.0.1", entry.PeerIpv4);
            Assert.Equal("mcp_host", entry.Initiator);
            Assert.Null(entry.Parameters);
            Assert.False(string.IsNullOrWhiteSpace(entry.ErrorCode));
            Assert.DoesNotContain(validToken, entry.AuthIdentity, StringComparison.Ordinal);
            Assert.DoesNotContain(invalidToken, entry.AuthIdentity, StringComparison.Ordinal);
        });
        Assert.Contains(memoryDenied, e => e.ErrorCode == "MISSING_TOKEN");
        Assert.Contains(memoryDenied, e => e.ErrorCode == "INVALID_TOKEN");
        Assert.Contains(memoryDenied, e => e.ErrorCode == "RATE_LIMITED");

        // Verify persisted JSONL files contain both Denied entries with socket peerIpv4 and zero credential leakage.
        var jsonlFiles = Directory.GetFiles(dir, "diagspan-requests-*.jsonl");
        Assert.NotEmpty(jsonlFiles);

        var persistedTraces = new List<RequestTrace>();
        var rawBuilder = new StringBuilder();
        var jsonOptions = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };

        foreach (var file in jsonlFiles)
        {
            var content = await File.ReadAllTextAsync(file);
            rawBuilder.AppendLine(content);
            foreach (var line in content.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var parsed = JsonSerializer.Deserialize<RequestTrace>(line, jsonOptions);
                Assert.NotNull(parsed);
                persistedTraces.Add(parsed!);
            }
        }

        var rawPersisted = rawBuilder.ToString();
        Assert.DoesNotContain(validToken, rawPersisted, StringComparison.Ordinal);
        Assert.DoesNotContain(invalidToken, rawPersisted, StringComparison.Ordinal);
        Assert.DoesNotContain("Bearer ", rawPersisted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("10.99.99.99", rawPersisted, StringComparison.Ordinal);

        var persistedDenied = persistedTraces
            .Where(t => string.Equals(t.Direction, "mcp_inbound", StringComparison.Ordinal)
                && string.Equals(t.Result, "Denied", StringComparison.Ordinal)
                && string.Equals(t.PeerIpv4, "127.0.0.1", StringComparison.Ordinal))
            .ToList();
        Assert.Equal(3, persistedDenied.Count);
    }

    [Fact]
    public async Task BoundaryRegression_SecurityGate_PeerAllowlist403_AuditsRealSocketPeerWithFixedErrorCode_AndJournalFailureDoesNotBlockRejection()
    {
        var clock = new TestTimeProvider(BaseTime);
        var localLanIp = IPAddress.Parse("192.168.10.25");
        var auditSessionId = $"aud_{RequestJournal.NewId()}";
        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var tokenSha256 = SHA256.HashData(Encoding.UTF8.GetBytes(token));
        var smallLog = new McpRequestLog();

        using var cert = CreateInMemoryTestCertificate(localLanIp, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        var policy = McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = localLanIp,
                AllowedPeerIpv4 = "192.168.10.88, 192.168.10.128/25",
                ServerCertificate = cert,
                RequestLog = smallLog,
            },
            clock,
            () => [localLanIp]);

        using var limiter = new FixedWindowRateLimiter(new FixedWindowRateLimiterOptions
        {
            PermitLimit = 100,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
        });
        using var gateSem = new SemaphoreSlim(4, 4);

        await using var journal = new RequestJournal();
        var adapter = new RequestJournalAdapter(journal);

        var gate = new McpSecurityGate(
            tokenSha256,
            64 * 1024,
            TimeSpan.FromSeconds(5),
            clock,
            limiter,
            gateSem,
            policy,
            smallLog,
            adapter,
            auditSessionId);
        gate.SetBoundPort(8443);

        var ctx = new DefaultHttpContext();
        var responseBody = new MemoryStream();
        ctx.Response.Body = responseBody;
        ctx.Connection.RemoteIpAddress = IPAddress.Parse("192.168.10.99");
        ctx.Request.Method = HttpMethods.Post;
        ctx.Request.Path = "/mcp";
        ctx.Features.Get<IHttpRequestFeature>()!.RawTarget = "/mcp?secret=RAW_QUERY_LEAK";
        ctx.Request.Headers.Host = "192.168.10.25:8443";
        ctx.Request.Headers.Authorization = $"Bearer {token}";
        ctx.Request.Headers["X-Forwarded-For"] = "192.168.10.88";
        ctx.Request.Headers["Forwarded"] = "for=192.168.10.130";
        ctx.Request.Headers["X-Real-IP"] = "192.168.10.88";

        var reachedDownstream = false;
        await gate.InvokeAsync(ctx, _ =>
        {
            reachedDownstream = true;
            return Task.CompletedTask;
        });

        Assert.Equal(403, ctx.Response.StatusCode);
        Assert.False(reachedDownstream);
        var bodyText = Encoding.UTF8.GetString(responseBody.ToArray());
        Assert.Equal("""{"error":"PEER_IP_NOT_ALLOWED"}""", bodyText);

        // Small UI log has 1 entry (no duplicates).
        var smallEntry = Assert.Single(smallLog.Snapshot());
        Assert.Equal(403, smallEntry.StatusCode);
        Assert.Equal(McpRequestReasons.RemoteIpDenied, smallEntry.Reason);

        // Persistent audit journal has 1 exact entry with real socket peer and fixed PEER_IP_NOT_ALLOWED error code.
        var trace = Assert.Single(journal.Snapshot());
        Assert.Equal("mcp_inbound", trace.Direction);
        Assert.Equal(auditSessionId, trace.SessionId);
        Assert.Null(trace.DeviceId);
        Assert.Equal("192.168.10.99", trace.PeerIpv4);
        Assert.Equal("http_post", trace.Method);
        Assert.Equal("Denied", trace.Result);
        Assert.Equal("PEER_IP_NOT_ALLOWED", trace.ErrorCode);
        Assert.Equal("mcp_host", trace.Initiator);
        Assert.Equal("denied", trace.AuthIdentity);
        Assert.Null(trace.Parameters);
        Assert.Empty(trace.Fields);
        Assert.DoesNotContain(token, trace.AuthIdentity, StringComparison.Ordinal);

        // Throwing journal must never interfere with 403 rejection.
        var failingGate = new McpSecurityGate(
            tokenSha256,
            64 * 1024,
            TimeSpan.FromSeconds(5),
            clock,
            limiter,
            gateSem,
            policy,
            smallLog,
            new ThrowingTestJournal(),
            auditSessionId);
        failingGate.SetBoundPort(8443);

        var ctx2 = new DefaultHttpContext();
        var responseBody2 = new MemoryStream();
        ctx2.Response.Body = responseBody2;
        ctx2.Connection.RemoteIpAddress = IPAddress.Parse("192.168.10.99");
        ctx2.Request.Method = HttpMethods.Post;
        ctx2.Request.Path = "/mcp";
        ctx2.Features.Get<IHttpRequestFeature>()!.RawTarget = "/mcp";
        ctx2.Request.Headers.Host = "192.168.10.25:8443";

        var reached2 = false;
        await failingGate.InvokeAsync(ctx2, _ =>
        {
            reached2 = true;
            return Task.CompletedTask;
        });

        Assert.Equal(403, ctx2.Response.StatusCode);
        Assert.False(reached2);
        Assert.Equal("""{"error":"PEER_IP_NOT_ALLOWED"}""", Encoding.UTF8.GetString(responseBody2.ToArray()));
    }

    [Fact]
    public async Task BoundaryRegression_SameSessionIdResumeReauthorizedBeforeRegistryPoll_RotatesOpaqueDeviceIdAndRejectsOldId()
    {
        var clock = new TestTimeProvider(BaseTime);

        // Part A: Direct OpaqueDeviceSessionRegistry check when generation increments before next registry query.
        var directSnapshot = CreateSession(
            "sess-boundary-direct",
            KeyA,
            "PC-DIRECT",
            BaseTime,
            BaseTime.AddMinutes(30),
            CreateOverview(KeyA, "PC-DIRECT", BaseTime, withDiagnostics: true, remoteMcpConsent: true),
            connectionGeneration: 0);

        var registry = new OpaqueDeviceSessionRegistry(() => [directSnapshot], clock);
        var gen0Devices = registry.ListEligibleDevices();
        Assert.Single(gen0Devices);
        var directGen0Id = gen0Devices[0].DeviceId;

        // Same SessionId resumes and is reauthorized on ConnectionGeneration = 1 BEFORE any registry poll.
        directSnapshot = directSnapshot with
        {
            ConnectionGeneration = 1,
            RefreshSequence = 1,
            LatestOverview = CreateOverview(KeyA, "PC-DIRECT", BaseTime.AddSeconds(5), withDiagnostics: true, remoteMcpConsent: true),
            LastReceivedAtUtc = BaseTime.AddSeconds(5),
        };

        // First registry query must NOT resolve the stale gen-0 opaque deviceId.
        Assert.False(registry.TryResolveEligibleSession(directGen0Id, out _));
        Assert.False(registry.TryGetSessionId(directGen0Id, out _));

        var gen1Devices = registry.ListEligibleDevices();
        Assert.Single(gen1Devices);
        var directGen1Id = gen1Devices[0].DeviceId;
        Assert.NotEqual(directGen0Id, directGen1Id);
        Assert.True(registry.TryResolveEligibleSession(directGen1Id, out var resolvedDirect));
        Assert.NotNull(resolvedDirect);
        Assert.Equal(1L, resolvedDirect!.ConnectionGeneration);
        Assert.False(registry.TryResolveEligibleSession(directGen0Id, out _));

        // Part B: End-to-end SessionManager + McpSessionGrant + McpHost (no polling between drop, resume, and re-grant).
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        var sessionManager = new SessionManager(
            store,
            new SessionOptions { SessionLifetime = TimeSpan.FromMinutes(30), DisconnectGracePeriod = TimeSpan.FromSeconds(45) },
            timeProvider: clock);

        Assert.True(sessionManager.TryCreatePendingApproval(KeyA, "10.0.0.1", "0.2.0-beta.3", out var reqA, out _));
        var authA = sessionManager.TryApprovePending(reqA!.RequestId);
        Assert.True(authA.Succeeded);
        var sessionId = authA.SessionId!;
        var resumeToken1 = authA.ResumeToken!;
        Assert.True(sessionManager.TryUpdateOverview(
            sessionId,
            0,
            CreateOverview(KeyA, "PC-RESUME-ROTATE", BaseTime, withDiagnostics: true, remoteMcpConsent: true)));

        var grant = new McpSessionGrant(clock, requireRemoteConsent: true);
        Assert.True(grant.Activate([sessionId], sessionManager.GetVisibleSessions()).Succeeded);

        await using var host = new McpHost(
            sessionsProvider: () => grant.GetAuthorizedSessions(sessionManager),
            options: new McpHostOptions { Port = 0, ServerVersion = "0.2.0-beta.3" },
            timeProvider: clock);
        await host.StartAsync();

        Assert.True(host.TryGetDeviceId(sessionId, out var hostGen0DeviceId));
        Assert.True(host.TryGetSessionId(hostGen0DeviceId, out var mappedGen0Session));
        Assert.Equal(sessionId, mappedGen0Session);

        using var httpClient = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
        var (overviewGen0, _) = await CallToolSuccessAsync(httpClient, host, "get_overview", new { deviceId = hostGen0DeviceId });
        Assert.Equal(hostGen0DeviceId, overviewGen0.GetProperty("deviceId").GetString());

        // Drop -> same SessionId auto-resume (generation 0 -> 1) -> re-authorize BEFORE any McpHost/registry query!
        Assert.True(sessionManager.MarkTemporarilyOffline(sessionId));
        var resumed = sessionManager.TryResume(KeyA, sessionId, resumeToken1, "10.0.0.1");
        Assert.True(resumed.Succeeded);
        Assert.Equal(sessionId, resumed.SessionId);
        Assert.Equal(1L, sessionManager.GetSession(sessionId)!.ConnectionGeneration);
        Assert.True(sessionManager.TryUpdateOverview(
            sessionId,
            1,
            CreateOverview(KeyA, "PC-RESUME-ROTATE", BaseTime.AddSeconds(10), withDiagnostics: true, remoteMcpConsent: true)));

        grant.RevokeAll();
        Assert.True(grant.Activate([sessionId], sessionManager.GetVisibleSessions()).Succeeded);

        // Next registry / MCP query must reject old dev_ ID and expose a newly rotated dev_ ID.
        var (staleErrCode, _, _) = await CallToolErrorAsync(httpClient, host, "get_overview", new { deviceId = hostGen0DeviceId });
        Assert.Equal("DEVICE_NOT_FOUND", staleErrCode);
        Assert.False(host.TryGetSessionId(hostGen0DeviceId, out _));

        Assert.True(host.TryGetDeviceId(sessionId, out var hostGen1DeviceId));
        Assert.NotEqual(hostGen0DeviceId, hostGen1DeviceId);
        Assert.True(host.TryGetSessionId(hostGen1DeviceId, out var mappedGen1Session));
        Assert.Equal(sessionId, mappedGen1Session);

        var (listAfter, _) = await CallToolSuccessAsync(httpClient, host, "list_devices", new { });
        var listedDevices = listAfter.GetProperty("devices").EnumerateArray().ToList();
        Assert.Single(listedDevices);
        Assert.Equal(hostGen1DeviceId, listedDevices[0].GetProperty("deviceId").GetString());

        var (overviewGen1, _) = await CallToolSuccessAsync(httpClient, host, "get_overview", new { deviceId = hostGen1DeviceId });
        Assert.Equal(hostGen1DeviceId, overviewGen1.GetProperty("deviceId").GetString());
    }

    [Fact]
    public async Task BoundaryRegression_RequestTraceSanitizer_Preserves22CharBase64UrlDeviceIdsWithHyphenAndUnderscore_AndRejectsInvalidFormats()
    {
        var validDeviceIds = new[]
        {
            "dev_AbCdEf0123-4567_89XyZw",
            "dev_-AbC_dEf-012_345-678_9",
            "dev_0123456789abcdefghij-_",
            "dev_--__________________--",
        };

        await using var journal = new RequestJournal();

        foreach (var validId in validDeviceIds)
        {
            Assert.Equal(26, validId.Length);
            Assert.True(
                OpaqueDeviceSessionRegistry.IsValidOpaqueDeviceId(validId),
                $"Fixture '{validId}' must be a valid opaque 22-char base64url deviceId.");

            journal.Record(new RequestTrace
            {
                RequestId = RequestJournal.NewId(),
                TimestampUtc = BaseTime,
                Direction = "mcp_inbound",
                SessionId = "aud_0123456789abcdef",
                DeviceId = validId,
                PeerIpv4 = "127.0.0.1",
                Method = "get_overview",
                Fields = ["overview"],
                Parameters = new Dictionary<string, string>
                {
                    ["deviceId"] = validId,
                },
                Result = "Success",
                Initiator = "mcp_call",
                AuthIdentity = $"mtls:{validId}",
            });

            var sanitized = journal.Snapshot()[0];
            Assert.Equal(validId, sanitized.DeviceId);
            Assert.NotNull(sanitized.Parameters);
            Assert.Equal(validId, sanitized.Parameters!["deviceId"]);
            Assert.Equal($"mtls:{validId}", sanitized.AuthIdentity);
        }

        var invalidDeviceIds = new[]
        {
            "dev_",
            "dev_short",
            "dev_12345",
            "dev_bad-short",
            "dev_AbCdEf0123+4567/89Xy==",
            "dev_AbCdEf0123.4567!89XyZw",
            "dev_AbCdEf0123 4567_89XyZw",
            "dev_AbCdEf0123-4567_89XyZw\nforged",
            "dev_AbCdEf0123-4567_89XyZw\n",
            "dev_012345678901234567890123456789012",
            "DEV_AbCdEf0123-4567_89XyZw",
            "CORP-PC-01",
            "dev_../etc/passwd",
        };

        foreach (var invalidId in invalidDeviceIds)
        {
            journal.Record(new RequestTrace
            {
                RequestId = RequestJournal.NewId(),
                TimestampUtc = BaseTime,
                Direction = "mcp_inbound",
                SessionId = "aud_0123456789abcdef",
                DeviceId = invalidId,
                PeerIpv4 = "127.0.0.1",
                Method = "get_overview",
                Fields = ["overview"],
                Parameters = new Dictionary<string, string>
                {
                    ["deviceId"] = invalidId,
                },
                Result = "Success",
                Initiator = "mcp_call",
                AuthIdentity = $"mtls:{invalidId}",
            });

            var sanitized = journal.Snapshot()[0];
            Assert.Null(sanitized.DeviceId);
            Assert.True(
                sanitized.Parameters is null || !sanitized.Parameters.ContainsKey("deviceId"),
                $"Invalid deviceId '{invalidId}' must not be preserved in Parameters.");
            Assert.Equal("redacted", sanitized.AuthIdentity);
        }

        // Legacy alphanumeric dev_ IDs and real fixed safe enums (mcp_refresh, mcp_host, bearer_ephemeral, identity, systemInfo) remain preserved.
        journal.Record(new RequestTrace
        {
            RequestId = RequestJournal.NewId(),
            TimestampUtc = BaseTime,
            Direction = "host_to_client",
            SessionId = "aud_0123456789abcdef",
            DeviceId = "dev_a1b2c3d4e5f6",
            PeerIpv4 = "127.0.0.1",
            Method = "refresh_snapshot",
            Fields = ["overview", "identity", "systemInfo", "probeAliases"],
            Parameters = new Dictionary<string, string>
            {
                ["scopes"] = "Identity,Events,Network,SystemInfo,Refresh,Connectivity",
            },
            Result = "Success",
            Initiator = "mcp_refresh",
            AuthIdentity = "bearer_ephemeral",
        });

        var enumSanitized = journal.Snapshot()[0];
        Assert.Equal("dev_a1b2c3d4e5f6", enumSanitized.DeviceId);
        Assert.Equal("mcp_refresh", enumSanitized.Initiator);
        Assert.Equal("bearer_ephemeral", enumSanitized.AuthIdentity);
        Assert.Contains("identity", enumSanitized.Fields);
        Assert.Contains("systemInfo", enumSanitized.Fields);
        Assert.Contains("probeAliases", enumSanitized.Fields);
        Assert.NotNull(enumSanitized.Parameters);
        Assert.Equal("identity,events,network,systemInfo,refresh,connectivity", enumSanitized.Parameters!["scopes"]);
    }

    private static async Task<(JsonElement Payload, string RawResponse)> CallToolSuccessAsync(
        HttpClient client,
        McpHost host,
        string toolName,
        object arguments)
    {
        var (result, raw) = await CallToolRawAsync(client, host, toolName, arguments);
        Assert.False(result.TryGetProperty("isError", out var isErr) && isErr.GetBoolean(), $"Expected success for {toolName}, got: {raw}");

        if (result.TryGetProperty("structuredContent", out var structured) && structured.ValueKind == JsonValueKind.Object)
        {
            return (structured.Clone(), raw);
        }

        var text = result.GetProperty("content")[0].GetProperty("text").GetString()!;
        using var inner = JsonDocument.Parse(text);
        return (inner.RootElement.Clone(), raw);
    }

    private static async Task<(string? ErrorCode, string Message, string RawResponse)> CallToolErrorAsync(
        HttpClient client,
        McpHost host,
        string toolName,
        object arguments)
    {
        var (result, raw) = await CallToolRawAsync(client, host, toolName, arguments);
        Assert.True(result.TryGetProperty("isError", out var isErr) && isErr.GetBoolean(), $"Expected error for {toolName}, got: {raw}");

        var message = result.GetProperty("content")[0].GetProperty("text").GetString() ?? string.Empty;
        string? errorCode = null;
        if (result.TryGetProperty("structuredContent", out var structured)
            && structured.ValueKind == JsonValueKind.Object
            && structured.TryGetProperty("errorCode", out var codeProp)
            && codeProp.ValueKind == JsonValueKind.String)
        {
            errorCode = codeProp.GetString();
        }

        return (errorCode, message, raw);
    }

    private static async Task<(JsonElement Result, string RawResponse)> CallToolRawAsync(
        HttpClient client,
        McpHost host,
        string toolName,
        object arguments)
    {
        var body = JsonSerializer.Serialize(new
        {
            jsonrpc = "2.0",
            id = 1,
            method = "tools/call",
            @params = new
            {
                name = toolName,
                arguments,
            },
        });

        using var req = new HttpRequestMessage(HttpMethod.Post, host.Endpoint);
        req.Headers.Host = $"127.0.0.1:{host.Port}";
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", host.Token);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        req.Content = new StringContent(body, Encoding.UTF8, "application/json");

        using var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        var raw = await resp.Content.ReadAsStringAsync();
        var jsonText = ExtractJsonRpcBody(raw);
        using var doc = JsonDocument.Parse(jsonText);
        return (doc.RootElement.GetProperty("result").Clone(), raw);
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

    private static DeviceSessionSnapshot CreateSession(
        string sessionId,
        string clientKeyId,
        string computerName,
        DateTimeOffset now,
        DateTimeOffset expiresAtUtc,
        SystemOverview? overview,
        long connectionGeneration = 0)
    {
        return new DeviceSessionSnapshot(
            SessionId: sessionId,
            ClientKeyId: clientKeyId,
            ComputerName: computerName,
            FriendlyName: null,
            RemoteAddress: "127.0.0.1",
            ClientVersion: "0.2.0-beta.3",
            ReadOnlyScope: SessionManager.DefaultReadOnlyScope,
            FirstApprovedAtUtc: now.AddDays(-1),
            ConnectedAtUtc: now.AddMinutes(-5),
            LastSeenAtUtc: now,
            ExpiresAtUtc: expiresAtUtc,
            OfflineSinceUtc: null,
            State: SessionState.Connected,
            EndReason: SessionEndReason.None,
            LatestOverview: overview,
            LastReceivedAtUtc: overview is not null ? now : null,
            RefreshSequence: overview is not null ? 1 : 0,
            ConnectionGeneration: connectionGeneration);
    }

    private static SystemOverview CreateOverview(
        string deviceId,
        string computerName,
        DateTimeOffset collectedAtUtc,
        bool withDiagnostics = true,
        bool remoteMcpConsent = false) =>
        new()
        {
            DeviceId = deviceId,
            ComputerName = OverviewField<string>.FromValue(computerName),
            WindowsVersion = OverviewField<string>.FromValue("Windows 11 Pro"),
            WindowsBuild = OverviewField<string>.FromValue("26100"),
            OsArchitecture = OverviewField<string>.FromValue("X64"),
            Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(4)),
            ClientVersion = "0.2.0-beta.3",
            CollectedAtUtc = collectedAtUtc,
            Diagnostics = withDiagnostics ? CreateDiagnostics(collectedAtUtc) : null,
            RemoteMcpConsent = remoteMcpConsent,
        };

    private static SystemDiagnosticsSummary CreateDiagnostics(DateTimeOffset collectedAtUtc) =>
        new()
        {
            CollectedAtUtc = collectedAtUtc,
            CpuUsage = OverviewField<CpuUsageSummary?>.FromValue(new CpuUsageSummary(18.5, 250)),
            PhysicalMemory = OverviewField<PhysicalMemorySummary?>.FromValue(new PhysicalMemorySummary(16L * 1024 * 1024 * 1024, 8L * 1024 * 1024 * 1024)),
            SystemDrive = OverviewField<SystemDriveSummary?>.FromValue(new SystemDriveSummary(500L * 1024 * 1024 * 1024, 120L * 1024 * 1024 * 1024)),
            Processes = OverviewField<ProcessSummary?>.FromValue(new ProcessSummary(120, Array.Empty<RankedProcessMemoryEntry>(), false)),
            Services = OverviewField<ServiceSummary?>.FromValue(new ServiceSummary(200, 90, 105, 5)),
            NetworkInterfaces = OverviewField<NetworkInterfaceSummary?>.FromValue(new NetworkInterfaceSummary(3, 1)),
            SystemEvents = OverviewField<EventLogChannelSummary?>.FromValue(new EventLogChannelSummary(24, 0, 1, 3, Array.Empty<EventIdCount>(), 20, false)),
            ApplicationEvents = OverviewField<EventLogChannelSummary?>.FromValue(new EventLogChannelSummary(24, 0, 0, 2, Array.Empty<EventIdCount>(), 15, false)),
        };

    private static X509Certificate2 CreateInMemoryTestCertificate(
        IPAddress ipSan,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=DiagSpan Boundary Test",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));

        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddIpAddress(ipSan);
        request.CertificateExtensions.Add(sanBuilder.Build());

        using var created = request.CreateSelfSigned(notBefore, notAfter);
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), password: null);
    }

    private sealed class ThrowingTestJournal : IMcpRequestJournal
    {
        public void Record(RequestTrace entry) => throw new InvalidOperationException("Synthetic journal failure");
        public IReadOnlyList<RequestTrace> Snapshot() => [];
    }
}
