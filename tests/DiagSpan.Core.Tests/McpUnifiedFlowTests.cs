using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Tests.TestSupport;
using DiagSpan.Core.Transport;
using DiagSpan.Mcp;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class McpUnifiedFlowTests
{
    [Fact]
    public async Task LoopbackMtlsAndMcp_AuthorizedRefresh_CorrelatesJournalLogsAndDetails_HidesAfterRevocation_AndKeepsGetsReadOnly()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();
        await using var journal = new RequestJournal();

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
                Journal = journal,
            },
            timeProvider: clock);
        await server.StartAsync();

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint!.Port, pki.ServerFingerprintHex);

        var collector = new SyntheticUnifiedCollector(clock);

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.2.0-beta.3",
                PinStore = pinStore,
            },
            collector,
            clock);

        var pendingTask = EphemeralTestPki.WaitForPendingApprovalAsync(server, pki.ClientKeyIdA, TimeSpan.FromSeconds(5));
        var connectTask = client.ConnectAsync();

        var pending = await pendingTask;
        Assert.True(await server.ApprovePendingRequestAsync(pending.RequestId));

        var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(auth.Succeeded);
        var realSessionId = auth.SessionId!;
        Assert.Equal(1, collector.InvocationCount);

        var allowedScopes = DiagnosticScopes.Identity
            | DiagnosticScopes.Events
            | DiagnosticScopes.Network
            | DiagnosticScopes.SystemInfo
            | DiagnosticScopes.Refresh;

        var authSync = new object();
        var authorizedSessionIds = new HashSet<string>(StringComparer.Ordinal) { realSessionId };

        IReadOnlyList<DeviceSessionSnapshot> GetAuthorizedSessions()
        {
            lock (authSync)
            {
                return server.SessionManager
                    .GetVisibleSessions()
                    .Where(s => authorizedSessionIds.Contains(s.SessionId))
                    .ToList();
            }
        }

        await using var mcpHost = new McpHost(
            sessionsProvider: GetAuthorizedSessions,
            options: new McpHostOptions
            {
                Port = 0,
                AllowedScopes = allowedScopes,
                AllowAudit = true,
                AllowAuditDetail = true,
                Journal = journal,
                Refresh = (sessionId, generation, requestId, ct) =>
                {
                    lock (authSync)
                    {
                        if (!authorizedSessionIds.Contains(sessionId))
                        {
                            return Task.FromResult(false);
                        }
                    }

                    return server.RefreshForMcpAsync(sessionId, generation, requestId, ct);
                },
            },
            timeProvider: clock);

        await mcpHost.StartAsync();

        using var httpClient = new HttpClient();

        // 1. Discover opaque MCP deviceId and verify normal get_* calls are strictly read-only.
        var (listPayload, listRaw) = await CallToolSuccessAsync(httpClient, mcpHost, "list_devices", new { });
        var devices = listPayload.GetProperty("devices");
        Assert.Equal(1, devices.GetArrayLength());

        var deviceId = devices[0].GetProperty("deviceId").GetString()!;
        Assert.StartsWith("dev_", deviceId, StringComparison.Ordinal);
        Assert.True(mcpHost.TryGetDeviceId(realSessionId, out var mappedDeviceId));
        Assert.Equal(mappedDeviceId, deviceId);
        AssertNoSensitiveLeaks(listRaw, realSessionId, pki.ClientKeyIdA, mcpHost.Token!);

        var (overviewBefore, overviewBeforeRaw) = await CallToolSuccessAsync(httpClient, mcpHost, "get_overview", new { deviceId });
        Assert.Equal("SYNTH-UNIFIED-HOST", overviewBefore.GetProperty("hostname").GetProperty("value").GetString());
        Assert.Equal("gen-1.synth.local", overviewBefore.GetProperty("domainName").GetProperty("value").GetString());
        AssertNoSensitiveLeaks(overviewBeforeRaw, realSessionId, pki.ClientKeyIdA, mcpHost.Token!);

        var (networkPayload, networkRaw) = await CallToolSuccessAsync(httpClient, mcpHost, "get_network_diagnostics", new { deviceId });
        Assert.Equal("Available", networkPayload.GetProperty("status").GetString());
        Assert.Equal("Ethernet0", networkPayload.GetProperty("adapters").GetProperty("value")[0].GetProperty("name").GetString());
        AssertNoSensitiveLeaks(networkRaw, realSessionId, pki.ClientKeyIdA, mcpHost.Token!);

        var (systemPayload, systemRaw) = await CallToolSuccessAsync(httpClient, mcpHost, "get_system_diagnostics", new { deviceId, maxProcesses = 5 });
        Assert.Equal("Available", systemPayload.GetProperty("status").GetString());
        Assert.Equal("synth-proc", systemPayload.GetProperty("processes").GetProperty("value")[0].GetProperty("name").GetString());
        AssertNoSensitiveLeaks(systemRaw, realSessionId, pki.ClientKeyIdA, mcpHost.Token!);

        var (eventsPayload, eventsRaw) = await CallToolSuccessAsync(httpClient, mcpHost, "get_events", new { deviceId, logName = "System", maxResults = 10 });
        Assert.Equal("Available", eventsPayload.GetProperty("status").GetString());
        Assert.Equal(1, eventsPayload.GetProperty("events").GetArrayLength());
        AssertNoSensitiveLeaks(eventsRaw, realSessionId, pki.ClientKeyIdA, mcpHost.Token!);

        // Read-only get_* calls must never trigger remote collection or host_to_client refresh traffic.
        Assert.Equal(1, collector.InvocationCount);
        var (preRefreshOutboundLogs, _) = await CallToolSuccessAsync(
            httpClient,
            mcpHost,
            "get_request_logs",
            new { direction = "host_to_client" });
        Assert.Equal(0, preRefreshOutboundLogs.GetProperty("totalCount").GetInt32());

        // 2. Trigger remote refresh via MCP and poll get_refresh_status until Completed.
        var (refreshStart, refreshStartRaw) = await CallToolSuccessAsync(httpClient, mcpHost, "refresh_snapshot", new { deviceId });
        AssertNoSensitiveLeaks(refreshStartRaw, realSessionId, pki.ClientKeyIdA, mcpHost.Token!);
        var refreshRequestId = refreshStart.GetProperty("requestId").GetString()!;
        Assert.False(string.IsNullOrWhiteSpace(refreshRequestId));

        var refreshState = refreshStart.GetProperty("state").GetString()!;
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (string.Equals(refreshState, "Pending", StringComparison.Ordinal) && DateTime.UtcNow < deadline)
        {
            await Task.Delay(50);
            var (statusPayload, statusRaw) = await CallToolSuccessAsync(
                httpClient,
                mcpHost,
                "get_refresh_status",
                new { deviceId, requestId = refreshRequestId });
            AssertNoSensitiveLeaks(statusRaw, realSessionId, pki.ClientKeyIdA, mcpHost.Token!);
            refreshState = statusPayload.GetProperty("state").GetString()!;
        }

        Assert.Equal("Completed", refreshState);
        Assert.Equal(2, collector.InvocationCount);

        var (overviewAfter, _) = await CallToolSuccessAsync(httpClient, mcpHost, "get_overview", new { deviceId });
        Assert.Equal("gen-2.synth.local", overviewAfter.GetProperty("domainName").GetProperty("value").GetString());
        Assert.Equal(2, collector.InvocationCount);

        // 3. Verify get_request_logs(direction=host_to_client) and get_request_detail correlate by requestId and MCP dev_ ID.
        var (outboundLogs, outboundLogsRaw) = await CallToolSuccessAsync(
            httpClient,
            mcpHost,
            "get_request_logs",
            new { direction = "host_to_client" });
        AssertNoSensitiveLeaks(outboundLogsRaw, realSessionId, pki.ClientKeyIdA, mcpHost.Token!);

        var outboundItems = outboundLogs.GetProperty("logs").EnumerateArray().ToList();
        Assert.True(outboundLogs.GetProperty("totalCount").GetInt32() >= 1);

        var matchingOutbound = Assert.Single(
            outboundItems,
            item => string.Equals(item.GetProperty("requestId").GetString(), refreshRequestId, StringComparison.Ordinal)
                && string.Equals(item.GetProperty("method").GetString(), "refresh_snapshot", StringComparison.Ordinal));
        Assert.Equal("host_to_client", matchingOutbound.GetProperty("direction").GetString());
        Assert.Equal(deviceId, matchingOutbound.GetProperty("deviceId").GetString());
        Assert.StartsWith("aud_", matchingOutbound.GetProperty("sessionId").GetString()!, StringComparison.Ordinal);
        Assert.Equal("Success", matchingOutbound.GetProperty("result").GetString());
        var outboundFields = matchingOutbound
            .GetProperty("requestPayload")
            .GetProperty("fields")
            .EnumerateArray()
            .Select(static f => f.GetString())
            .ToList();
        Assert.Contains("overview", outboundFields);

        var (detailPayload, detailRaw) = await CallToolSuccessAsync(
            httpClient,
            mcpHost,
            "get_request_detail",
            new { requestId = refreshRequestId });
        AssertNoSensitiveLeaks(detailRaw, realSessionId, pki.ClientKeyIdA, mcpHost.Token!);

        Assert.Equal(refreshRequestId, detailPayload.GetProperty("requestId").GetString());
        Assert.Equal("host_to_client", detailPayload.GetProperty("direction").GetString());
        Assert.Equal("refresh_snapshot", detailPayload.GetProperty("method").GetString());
        Assert.Equal(deviceId, detailPayload.GetProperty("deviceId").GetString());
        Assert.StartsWith("aud_", detailPayload.GetProperty("sessionId").GetString()!, StringComparison.Ordinal);
        var detailFields = detailPayload
            .GetProperty("requestPayload")
            .GetProperty("fields")
            .EnumerateArray()
            .Select(static f => f.GetString())
            .ToList();
        Assert.Contains("overview", detailFields);

        var correlated = detailPayload.GetProperty("correlatedEntries").EnumerateArray().ToList();
        Assert.True(correlated.Count >= 3);
        Assert.All(correlated, e =>
        {
            Assert.Equal(refreshRequestId, e.GetProperty("requestId").GetString());
            Assert.Equal(deviceId, e.GetProperty("deviceId").GetString());
        });

        var correlatedHostToClient = Assert.Single(
            correlated,
            e => string.Equals(e.GetProperty("direction").GetString(), "host_to_client", StringComparison.Ordinal));
        var correlatedHostToClientFields = correlatedHostToClient
            .GetProperty("requestPayload")
            .GetProperty("fields")
            .EnumerateArray()
            .Select(static f => f.GetString())
            .ToList();
        Assert.Contains("overview", correlatedHostToClientFields);

        var correlatedInbound = Assert.Single(
            correlated,
            e => string.Equals(e.GetProperty("direction").GetString(), "mcp_inbound", StringComparison.Ordinal));
        Assert.Equal("refresh_snapshot", correlatedInbound.GetProperty("method").GetString());

        var correlatedClientToHost = Assert.Single(
            correlated,
            e => string.Equals(e.GetProperty("direction").GetString(), "client_to_host", StringComparison.Ordinal));
        Assert.Equal(refreshRequestId, correlatedClientToHost.GetProperty("requestId").GetString());
        Assert.Equal(deviceId, correlatedClientToHost.GetProperty("deviceId").GetString());

        // 4. Revoke device -> logs and details for the revoked device immediately become invisible.
        var revocation = await server.RevokeAndDeleteDeviceAsync(pki.ClientKeyIdA);
        Assert.True(revocation.DeletedFromStore);
        lock (authSync)
        {
            authorizedSessionIds.Remove(realSessionId);
        }

        var (listAfterRevoke, _) = await CallToolSuccessAsync(httpClient, mcpHost, "list_devices", new { });
        Assert.Equal(0, listAfterRevoke.GetProperty("devices").GetArrayLength());

        var (logsAfterRevoke, logsAfterRevokeRaw) = await CallToolSuccessAsync(httpClient, mcpHost, "get_request_logs", new { });
        Assert.DoesNotContain(refreshRequestId, logsAfterRevokeRaw, StringComparison.Ordinal);
        Assert.DoesNotContain(deviceId, logsAfterRevokeRaw, StringComparison.Ordinal);
        AssertNoSensitiveLeaks(logsAfterRevokeRaw, realSessionId, pki.ClientKeyIdA, mcpHost.Token!);

        var (outboundAfterRevoke, outboundAfterRevokeRaw) = await CallToolSuccessAsync(
            httpClient,
            mcpHost,
            "get_request_logs",
            new { direction = "host_to_client" });
        Assert.Equal(0, outboundAfterRevoke.GetProperty("totalCount").GetInt32());
        Assert.DoesNotContain(refreshRequestId, outboundAfterRevokeRaw, StringComparison.Ordinal);

        var (revokedFilterCode, _, _) = await CallToolErrorAsync(
            httpClient,
            mcpHost,
            "get_request_logs",
            new { deviceId });
        Assert.Equal("DEVICE_NOT_FOUND", revokedFilterCode);

        var (revokedDetailCode, _, _) = await CallToolErrorAsync(
            httpClient,
            mcpHost,
            "get_request_detail",
            new { requestId = refreshRequestId });
        Assert.Equal("LOG_ACCESS_DENIED", revokedDetailCode);
    }

    [Fact]
    public async Task GetRequestLogs_UnfilteredPagination_WithNextCursor_RemainsStableAndNonDuplicated()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();
        await using var journal = new RequestJournal();

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
                Journal = journal,
            },
            timeProvider: clock);
        await server.StartAsync();

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint!.Port, pki.ServerFingerprintHex);

        var collector = new SyntheticUnifiedCollector(clock);

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.2.0-beta.3",
                PinStore = pinStore,
            },
            collector,
            clock);

        var pendingTask = EphemeralTestPki.WaitForPendingApprovalAsync(server, pki.ClientKeyIdA, TimeSpan.FromSeconds(5));
        var connectTask = client.ConnectAsync();

        var pending = await pendingTask;
        Assert.True(await server.ApprovePendingRequestAsync(pending.RequestId));

        var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(auth.Succeeded);
        var realSessionId = auth.SessionId!;

        await using var mcpHost = new McpHost(
            sessionsProvider: () => server.SessionManager
                .GetVisibleSessions()
                .Where(s => string.Equals(s.SessionId, realSessionId, StringComparison.Ordinal))
                .ToList(),
            options: new McpHostOptions
            {
                Port = 0,
                AllowedScopes = DiagnosticScopes.Identity | DiagnosticScopes.Network,
                AllowAudit = true,
                AllowAuditDetail = true,
                Journal = journal,
            },
            timeProvider: clock);

        await mcpHost.StartAsync();

        using var httpClient = new HttpClient();

        var (listPayload, _) = await CallToolSuccessAsync(httpClient, mcpHost, "list_devices", new { });
        var deviceId = listPayload.GetProperty("devices")[0].GetProperty("deviceId").GetString()!;
        _ = await CallToolSuccessAsync(httpClient, mcpHost, "get_overview", new { deviceId });
        _ = await CallToolSuccessAsync(httpClient, mcpHost, "get_network_diagnostics", new { deviceId });

        // Page 1: unfiltered get_request_logs with maxResults = 1
        var (page1, _) = await CallToolSuccessAsync(httpClient, mcpHost, "get_request_logs", new { maxResults = 1 });
        var page1Total = page1.GetProperty("totalCount").GetInt32();
        Assert.True(page1Total >= 3);
        Assert.True(page1.GetProperty("truncated").GetBoolean());

        var page1Item = Assert.Single(page1.GetProperty("logs").EnumerateArray());
        var page1RequestId = page1Item.GetProperty("requestId").GetString()!;
        var page1Direction = page1Item.GetProperty("direction").GetString()!;
        var page1Cursor = page1.GetProperty("nextCursor").GetString();
        Assert.False(string.IsNullOrWhiteSpace(page1Cursor));

        // Page 2: follow nextCursor without filters -> must succeed, keep totalCount stable, and not duplicate page 1
        var (page2, _) = await CallToolSuccessAsync(
            httpClient,
            mcpHost,
            "get_request_logs",
            new { maxResults = 1, cursor = page1Cursor });

        var page2Total = page2.GetProperty("totalCount").GetInt32();
        Assert.Equal(page1Total, page2Total);

        var page2Item = Assert.Single(page2.GetProperty("logs").EnumerateArray());
        var page2RequestId = page2Item.GetProperty("requestId").GetString()!;
        var page2Direction = page2Item.GetProperty("direction").GetString()!;

        Assert.NotEqual((page1RequestId, page1Direction), (page2RequestId, page2Direction));
        Assert.NotEqual(page1RequestId, page2RequestId);

        // Changing filter parameters with an existing cursor MUST be rejected as INVALID_REQUEST.
        var (filterMismatchCode, _, _) = await CallToolErrorAsync(
            httpClient,
            mcpHost,
            "get_request_logs",
            new { maxResults = 1, method = "get_overview", cursor = page1Cursor });
        Assert.Equal("INVALID_REQUEST", filterMismatchCode);

        // Tampering with the cursor MUST be rejected as INVALID_REQUEST.
        var (tamperedCursorCode, _, _) = await CallToolErrorAsync(
            httpClient,
            mcpHost,
            "get_request_logs",
            new { maxResults = 1, cursor = page1Cursor + "A" });
        Assert.Equal("INVALID_REQUEST", tamperedCursorCode);
    }

    private static void AssertNoSensitiveLeaks(string rawPayload, string realSessionId, string clientKeyId, string bearerToken)
    {
        Assert.DoesNotContain(realSessionId, rawPayload, StringComparison.Ordinal);
        Assert.DoesNotContain(clientKeyId, rawPayload, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(bearerToken, rawPayload, StringComparison.Ordinal);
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

    private sealed class SyntheticUnifiedCollector : ISystemOverviewCollector
    {
        private readonly TimeProvider _timeProvider;
        private int _invocationCount;

        public SyntheticUnifiedCollector(TimeProvider timeProvider)
        {
            _timeProvider = timeProvider;
        }

        public int InvocationCount => Volatile.Read(ref _invocationCount);

        public Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var count = Interlocked.Increment(ref _invocationCount);
            var now = _timeProvider.GetUtcNow().AddSeconds(count);

            var overview = new SystemOverview
            {
                DeviceId = deviceId,
                ComputerName = OverviewField<string>.FromValue("SYNTH-UNIFIED-HOST"),
                WindowsVersion = OverviewField<string>.FromValue("Windows 11 Pro (24H2)"),
                WindowsBuild = OverviewField<string>.FromValue("26200.10251"),
                OsArchitecture = OverviewField<string>.FromValue("X64"),
                Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(4)),
                ClientVersion = "0.2.0-beta.3",
                CollectedAtUtc = now,
                Details = new DiagnosticDetails
                {
                    Scopes = DiagnosticScopes.Identity
                        | DiagnosticScopes.Events
                        | DiagnosticScopes.Network
                        | DiagnosticScopes.SystemInfo
                        | DiagnosticScopes.Refresh,
                    DomainName = $"gen-{count}.synth.local",
                    LastBootTime = now.AddHours(-4),
                    Events =
                    [
                        new DiagnosticEvent("System", 100 + count, now.AddMinutes(-1), "Tcpip", "Warning", 4227, $"Synthetic event gen-{count}"),
                    ],
                    Network = new NetworkDetails
                    {
                        Adapters =
                        [
                            new NetworkAdapterDetail
                            {
                                Name = "Ethernet0",
                                InterfaceIndex = 1,
                                Status = "Up",
                                LinkSpeedMbps = 1000,
                                Ipv4Address = "10.99.0.10",
                                SubnetMask = "255.255.255.0",
                                DefaultGateway = "10.99.0.1",
                                DnsServers = ["10.99.0.2"],
                                DhcpEnabled = true,
                                Mtu = 1500,
                            },
                        ],
                        FirewallProfiles =
                        [
                            new FirewallProfileDetail { Name = "Private", Enabled = true, DefaultInboundAction = "Block" },
                        ],
                    },
                    SystemInfo = new SystemDetails
                    {
                        Processes =
                        [
                            new ProcessDetail { Pid = 4242, Name = "synth-proc", CpuPercent = 4.2, WorkingSetBytes = 64_000_000, StartTime = now.AddHours(-2) },
                        ],
                        Services =
                        [
                            new ServiceDetail { Name = "synth-svc", DisplayName = "Synthetic Service", Status = "Running", StartType = "Automatic" },
                        ],
                        Cpu = new CpuDetails { UsagePercent = 18.5, LogicalProcessorCount = 4, PerCoreUsagePercent = [15.0, 22.0] },
                        Memory = new MemoryDetails { TotalBytes = 16_000_000_000, AvailableBytes = 10_000_000_000, CommittedBytes = 6_000_000_000, PagesPerSec = 5.0 },
                        Disks =
                        [
                            new DiskDetail { DriveLetter = "C:", TotalBytes = 256_000_000_000, FreeBytes = 128_000_000_000, ReadBytesPerSec = 100, WriteBytesPerSec = 200, AvgDiskSecPerTransfer = 0.001 },
                        ],
                        Os = new OsDetails
                        {
                            InstallDate = now.AddMonths(-3),
                            LastBootTime = now.AddHours(-4),
                            PendingReboot = false,
                        },
                        BugCheck = new BugCheckDetails
                        {
                            LastBugCheckCode = null,
                            LastBugCheckTime = null,
                            DumpFilePresent = false,
                        },
                    },
                },
            };

            return Task.FromResult(overview);
        }
    }
}
