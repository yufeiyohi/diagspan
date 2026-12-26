using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Tests.TestSupport;
using DiagSpan.Mcp;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class McpNetworkTests
{
    private static readonly DateTimeOffset BaseTime = new(2026, 12, 21, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void InternalLanHttp_RequiresExplicitModeAndPeers_UsesTemporaryTokenOnly()
    {
        var ip = IPAddress.Parse("10.20.30.8");
        var options = new McpHostOptions { ListenAddress = ip, AllowedPeerIpv4 = "10.20.30.9/32" };
        McpNetworkPolicy Validate(McpHostOptions o) => o.Validate(localAddressesProvider: () => [ip]);
        Assert.Throws<ArgumentException>(() => Validate(options));
        options = options with { AllowLanHttp = true };
        const string url = "http://10.20.30.8:18765/mcp";
        Assert.Contains(url, McpClientConfig.Build(url, true, allowLanHttp: true));
        Assert.False(McpEndpointValidator.TryValidateAndCanonicalize(url, out _, out _));
        Assert.False(McpEndpointValidator.TryValidateAndCanonicalize("http://203.0.113.8:18765/mcp", out _, out _, true));
        var policy = Validate(options);
        Assert.False(policy.UseTls);
        Assert.False(policy.IsLoopback);
        Assert.True(policy.IsRemoteAddressAllowed(IPAddress.Parse("10.20.30.9")));
        Assert.False(policy.IsRemoteAddressAllowed(IPAddress.Parse("10.20.30.10")));
        Assert.Throws<ArgumentException>(() => Validate(options with { AllowedPeerIpv4 = null }));
        Assert.Throws<ArgumentException>(() => Validate(options with { PersistentTokenProvider = () => throw new InvalidOperationException() }));
    }

    [Fact]
    public void RequestLog_RingBufferCapsAt100_IsThreadSafe_AndEnforcesWhitelist()
    {
        var log = new McpRequestLog();
        Assert.Equal(100, log.Capacity);
        Assert.Empty(log.Snapshot());

        // Write 135 entries sequentially -> latest 100 retained in chronological order
        for (var i = 0; i < 135; i++)
        {
            log.Record(
                BaseTime.AddSeconds(i),
                McpRequestOperations.ToolsList,
                200 + (i % 100),
                McpRequestReasons.Ok);
        }

        var snapshot = log.Snapshot();
        Assert.Equal(100, snapshot.Count);
        Assert.Equal(BaseTime.AddSeconds(35), snapshot[0].Time);
        Assert.Equal(BaseTime.AddSeconds(134), snapshot[^1].Time);

        // Non-whitelisted raw strings must be sanitized to fixed fallbacks
        log.Record(
            BaseTime.AddSeconds(200),
            "POST /secret/path?token=RAW_SECRET_TOKEN",
            403,
            "Host evil.internal 192.168.1.99 System.Exception: secret");

        var sanitized = log.Snapshot()[^1];
        Assert.Equal(McpRequestOperations.Unknown, sanitized.Operation);
        Assert.Equal(McpRequestReasons.Unspecified, sanitized.Reason);
        Assert.DoesNotContain("RAW_SECRET_TOKEN", sanitized.Operation, StringComparison.Ordinal);
        Assert.DoesNotContain("192.168.1.99", sanitized.Reason, StringComparison.Ordinal);
        Assert.DoesNotContain("evil.internal", sanitized.Reason, StringComparison.Ordinal);

        // Concurrent multi-threaded writes never corrupt or exceed capacity
        var concurrentLog = new McpRequestLog();
        Parallel.For(0, 500, i =>
        {
            concurrentLog.Record(
                BaseTime.AddMilliseconds(i),
                i % 2 == 0 ? McpRequestOperations.Initialize : McpRequestOperations.ToolsCall,
                200,
                McpRequestReasons.Ok);
            _ = concurrentLog.Snapshot();
        });

        var finalSnapshot = concurrentLog.Snapshot();
        Assert.Equal(100, finalSnapshot.Count);
        Assert.All(finalSnapshot, e =>
        {
            Assert.True(e.Operation is McpRequestOperations.Initialize or McpRequestOperations.ToolsCall);
            Assert.Equal(McpRequestReasons.Ok, e.Reason);
        });
    }

    [Fact]
    public async Task LoopbackIpv4_Default_AcceptsStrictIpAndLocalhost_AndRejectsEvilHosts()
    {
        var log = new McpRequestLog();
        var clock = new TestTimeProvider(BaseTime);

        await using var host = new McpHost(
            () => Array.Empty<DeviceSessionSnapshot>(),
            new McpHostOptions
            {
                Port = 0,
                RequestLog = log,
            },
            clock);

        Assert.Equal(IPAddress.Loopback, new McpHostOptions().ListenAddress);

        await host.StartAsync();
        Assert.True(host.Port > 0);
        Assert.Equal($"http://127.0.0.1:{host.Port}/mcp", host.Endpoint);

        using var client = new HttpClient();

        // 1. Strict 127.0.0.1:<port> succeeds
        var (statusIp, _) = await SendInitializeAsync(client, host.Endpoint!, $"127.0.0.1:{host.Port}", host.Token!);
        Assert.Equal(HttpStatusCode.OK, statusIp);

        // 2. localhost:<port> succeeds on 127.0.0.1 loopback
        var (statusLocalhost, _) = await SendInitializeAsync(client, host.Endpoint!, $"localhost:{host.Port}", host.Token!);
        Assert.Equal(HttpStatusCode.OK, statusLocalhost);

        // 3. LOCALHOST:<port> (case-insensitive) succeeds
        var (statusUpperLocalhost, _) = await SendInitializeAsync(client, host.Endpoint!, $"LOCALHOST:{host.Port}", host.Token!);
        Assert.Equal(HttpStatusCode.OK, statusUpperLocalhost);

        // 4. Reject localhost.evil, evil.localhost, [::1]:port, missing port, wrong port
        foreach (var badHost in new[]
        {
            $"localhost.evil:{host.Port}",
            $"evil.localhost:{host.Port}",
            $"[::1]:{host.Port}",
            "localhost",
            "127.0.0.1",
            $"localhost:{host.Port + 1}",
            $"127.0.0.1:{host.Port + 1}",
        })
        {
            var status = await SendRawHttpStatusAsync(
                IPAddress.Loopback,
                host.Port,
                $"POST /mcp HTTP/1.1\r\n" +
                $"Host: {badHost}\r\n" +
                $"Authorization: Bearer {host.Token}\r\n" +
                $"Content-Length: 0\r\n" +
                $"Connection: close\r\n\r\n");
            Assert.Equal(403, status);
        }
    }

    [Fact]
    public async Task LoopbackIpv6_Explicit_FormatsIpv6Endpoint_AcceptsStrictIpv6AndLocalhost_AndRunsMcp()
    {
        var clock = new TestTimeProvider(BaseTime);
        var log = new McpRequestLog();
        var session = CreateSampleSession(BaseTime);

        await using var host = new McpHost(
            () => [session],
            new McpHostOptions
            {
                ListenAddress = IPAddress.IPv6Loopback,
                Port = 0,
                RequestLog = log,
            },
            clock);

        await host.StartAsync();

        Assert.True(host.IsRunning);
        Assert.True(host.Port > 0);
        Assert.Equal($"http://[::1]:{host.Port}/mcp", host.Endpoint);

        using var client = new HttpClient();

        // 1. Strict [::1]:<port> initialize + tools/list + tools/call
        var (initStatus, _) = await SendInitializeAsync(client, host.Endpoint!, $"[::1]:{host.Port}", host.Token!);
        Assert.Equal(HttpStatusCode.OK, initStatus);

        var (listStatus, listBody) = await SendJsonRpcAsync(
            client,
            host.Endpoint!,
            $"[::1]:{host.Port}",
            host.Token!,
            new { jsonrpc = "2.0", id = 2, method = "tools/list", @params = new { } });
        Assert.Equal(HttpStatusCode.OK, listStatus);
        Assert.Contains("list_devices", listBody, StringComparison.Ordinal);

        // 2. localhost:<port> also accepted on ::1 loopback
        var (localhostStatus, _) = await SendJsonRpcAsync(
            client,
            host.Endpoint!,
            $"localhost:{host.Port}",
            host.Token!,
            new { jsonrpc = "2.0", id = 3, method = "tools/call", @params = new { name = "list_devices", arguments = new { } } });
        Assert.Equal(HttpStatusCode.OK, localhostStatus);

        // 3. Reject 127.0.0.1:<port> and localhost.evil:<port> on ::1 listener
        foreach (var badHost in new[] { $"127.0.0.1:{host.Port}", $"localhost.evil:{host.Port}", "[::1]:1" })
        {
            var status = await SendRawHttpStatusAsync(
                IPAddress.IPv6Loopback,
                host.Port,
                $"POST /mcp HTTP/1.1\r\n" +
                $"Host: {badHost}\r\n" +
                $"Authorization: Bearer {host.Token}\r\n" +
                $"Content-Length: 0\r\n" +
                $"Connection: close\r\n\r\n");
            Assert.Equal(403, status);
        }

        var entries = log.Snapshot();
        Assert.Contains(entries, e => e.Operation == McpRequestOperations.Initialize && e.StatusCode == 200 && e.Reason == McpRequestReasons.Ok);
        Assert.Contains(entries, e => e.Operation == McpRequestOperations.ToolsList && e.StatusCode == 200 && e.Reason == McpRequestReasons.Ok);
        Assert.Contains(entries, e => e.Operation == McpRequestOperations.ToolsCall && e.StatusCode == 200 && e.Reason == McpRequestReasons.Ok);
    }

    [Fact]
    public async Task LoopbackHttps_WithInMemoryCertificates_WorksForIpv4AndIpv6()
    {
        var now = DateTimeOffset.UtcNow;
        var clock = new TestTimeProvider(now);

        using var ipv4Cert = CreateInMemoryTestCertificate(IPAddress.Loopback, now.AddMinutes(-5), now.AddHours(1));
        using var ipv6Cert = CreateInMemoryTestCertificate(IPAddress.IPv6Loopback, now.AddMinutes(-5), now.AddHours(1));

        // 1. IPv4 Loopback HTTPS
        await using (var hostV4 = new McpHost(
            () => Array.Empty<DeviceSessionSnapshot>(),
            new McpHostOptions
            {
                ListenAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = ipv4Cert,
            },
            clock))
        {
            await hostV4.StartAsync();
            Assert.Equal($"https://127.0.0.1:{hostV4.Port}/mcp", hostV4.Endpoint);

            using var handler = CreatePinnedHttpsHandler(ipv4Cert);
            using var client = new HttpClient(handler);

            var (status, body) = await SendInitializeAsync(client, hostV4.Endpoint!, $"127.0.0.1:{hostV4.Port}", hostV4.Token!);
            Assert.Equal(HttpStatusCode.OK, status);
            Assert.Contains("DiagSpan", body, StringComparison.Ordinal);

            var (localhostStatus, _) = await SendInitializeAsync(client, hostV4.Endpoint!, $"localhost:{hostV4.Port}", hostV4.Token!);
            Assert.Equal(HttpStatusCode.OK, localhostStatus);
        }

        // 2. IPv6 Loopback HTTPS
        await using (var hostV6 = new McpHost(
            () => Array.Empty<DeviceSessionSnapshot>(),
            new McpHostOptions
            {
                ListenAddress = IPAddress.IPv6Loopback,
                Port = 0,
                ServerCertificate = ipv6Cert,
            },
            clock))
        {
            await hostV6.StartAsync();
            Assert.Equal($"https://[::1]:{hostV6.Port}/mcp", hostV6.Endpoint);

            using var handler = CreatePinnedHttpsHandler(ipv6Cert);
            using var client = new HttpClient(handler);

            var (status, body) = await SendInitializeAsync(client, hostV6.Endpoint!, $"[::1]:{hostV6.Port}", hostV6.Token!);
            Assert.Equal(HttpStatusCode.OK, status);
            Assert.Contains("DiagSpan", body, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void LoopbackHttps_RejectsInvalidCertificates_FailClosed()
    {
        var clock = new TestTimeProvider(BaseTime);

        using var validCert = CreateInMemoryTestCertificate(IPAddress.Loopback, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        using var publicOnlyCert = X509CertificateLoader.LoadCertificate(validCert.RawData);
        using var expiredCert = CreateInMemoryTestCertificate(IPAddress.Loopback, BaseTime.AddDays(-10), BaseTime.AddDays(-1));
        using var notYetValidCert = CreateInMemoryTestCertificate(IPAddress.Loopback, BaseTime.AddDays(1), BaseTime.AddDays(10));
        using var wrongIpCert = CreateInMemoryTestCertificate(IPAddress.IPv6Loopback, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        using var dnsOnlyCert = CreateInMemoryTestCertificate(ipSan: null, BaseTime.AddMinutes(-5), BaseTime.AddHours(1), dnsSan: "127.0.0.1");
        using var noSanCert = CreateInMemoryTestCertificate(ipSan: null, BaseTime.AddMinutes(-5), BaseTime.AddHours(1), dnsSan: null);
        using var wrongEkuCert = CreateInMemoryTestCertificate(IPAddress.Loopback, BaseTime.AddMinutes(-5), BaseTime.AddHours(1), ekuOid: "1.3.6.1.5.5.7.3.2");

        foreach (var badCert in new[] { publicOnlyCert, expiredCert, notYetValidCert, wrongIpCert, dnsOnlyCert, noSanCert, wrongEkuCert })
        {
            Assert.ThrowsAny<Exception>(() => new McpHost(
                () => Array.Empty<DeviceSessionSnapshot>(),
                new McpHostOptions
                {
                    ListenAddress = IPAddress.Loopback,
                    ServerCertificate = badCert,
                },
                clock));
        }

        // AllowedRemoteAddress on loopback must fail closed
        Assert.ThrowsAny<Exception>(() => new McpHost(
            () => Array.Empty<DeviceSessionSnapshot>(),
            new McpHostOptions
            {
                ListenAddress = IPAddress.Loopback,
                AllowedRemoteAddress = IPAddress.Parse("192.168.1.50"),
            },
            clock));
    }

    [Fact]
    public void CrossMachinePolicy_PureSimulation_EnforcesAssignedRfc1918_HttpsCert_AndSingleRfc1918Source()
    {
        var clock = new TestTimeProvider(BaseTime);
        var localLanIp = IPAddress.Parse("192.168.10.25");
        var remoteLanIp = IPAddress.Parse("192.168.10.88");
        var otherLocal10 = IPAddress.Parse("10.20.30.40");
        var otherLocal172 = IPAddress.Parse("172.16.5.9");
        IReadOnlyCollection<IPAddress> assignedLocalIps = [localLanIp, otherLocal10, otherLocal172];

        using var cert192 = CreateInMemoryTestCertificate(localLanIp, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        using var cert10 = CreateInMemoryTestCertificate(otherLocal10, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        using var cert172 = CreateInMemoryTestCertificate(otherLocal172, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        using var expiredCert = CreateInMemoryTestCertificate(localLanIp, BaseTime.AddDays(-5), BaseTime.AddDays(-1));
        using var publicOnlyCert = X509CertificateLoader.LoadCertificate(cert192.RawData);
        using var wrongSanCert = CreateInMemoryTestCertificate(IPAddress.Parse("192.168.10.26"), BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        using var dnsOnlyCert = CreateInMemoryTestCertificate(ipSan: null, BaseTime.AddMinutes(-5), BaseTime.AddHours(1), dnsSan: "192.168.10.25");

        // 1. Valid RFC1918 across all 3 RFC1918 ranges (192.168/16, 10/8, 172.16/12)
        var policy192 = McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = localLanIp,
                AllowedRemoteAddress = remoteLanIp,
                ServerCertificate = cert192,
            },
            clock,
            () => assignedLocalIps);

        Assert.False(policy192.IsLoopback);
        Assert.True(policy192.UseTls);
        Assert.Equal(localLanIp, policy192.ListenAddress);
        Assert.Equal(remoteLanIp, policy192.AllowedRemoteAddress);
        Assert.Equal("https://192.168.10.25:8443/mcp", policy192.FormatEndpoint(8443));

        var policy10 = McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions { ListenAddress = otherLocal10, AllowedRemoteAddress = IPAddress.Parse("10.0.0.2"), ServerCertificate = cert10 },
            clock,
            () => assignedLocalIps);
        Assert.Equal("https://10.20.30.40:9443/mcp", policy10.FormatEndpoint(9443));

        var policy172 = McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions { ListenAddress = otherLocal172, AllowedRemoteAddress = IPAddress.Parse("172.31.255.254"), ServerCertificate = cert172 },
            clock,
            () => assignedLocalIps);
        Assert.Equal("https://172.16.5.9:9443/mcp", policy172.FormatEndpoint(9443));

        // 2. Reject unassigned RFC1918 local IP
        var unassignedLan = IPAddress.Parse("192.168.99.99");
        using var unassignedCert = CreateInMemoryTestCertificate(unassignedLan, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        Assert.ThrowsAny<Exception>(() => McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions { ListenAddress = unassignedLan, AllowedRemoteAddress = remoteLanIp, ServerCertificate = unassignedCert },
            clock,
            () => assignedLocalIps));

        // 3. Reject missing ServerCertificate or missing AllowedRemoteAddress
        Assert.ThrowsAny<Exception>(() => McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions { ListenAddress = localLanIp, AllowedRemoteAddress = remoteLanIp, ServerCertificate = null },
            clock,
            () => assignedLocalIps));
        Assert.ThrowsAny<Exception>(() => McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions { ListenAddress = localLanIp, AllowedRemoteAddress = null, ServerCertificate = cert192 },
            clock,
            () => assignedLocalIps));

        // 3b. Reject AllowedRemoteAddress equal to ListenAddress
        Assert.ThrowsAny<Exception>(() => McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions { ListenAddress = localLanIp, AllowedRemoteAddress = localLanIp, ServerCertificate = cert192 },
            clock,
            () => assignedLocalIps));

        // 4. Reject invalid certificates (expired, no private key, wrong IP SAN, DNS-only SAN)
        foreach (var badCert in new[] { expiredCert, publicOnlyCert, wrongSanCert, dnsOnlyCert })
        {
            Assert.ThrowsAny<Exception>(() => McpNetworkPolicy.ValidateAndCreate(
                new McpHostOptions { ListenAddress = localLanIp, AllowedRemoteAddress = remoteLanIp, ServerCertificate = badCert },
                clock,
                () => assignedLocalIps));
        }

        // 5. Reject wildcards / public / CGNAT / link-local / IPv6 / IPv4-mapped IPv6 ListenAddress
        var invalidListenAddresses = new[]
        {
            IPAddress.Any,
            IPAddress.IPv6Any,
            IPAddress.Broadcast,
            IPAddress.Parse("127.0.0.2"),
            IPAddress.Parse("8.8.8.8"),
            IPAddress.Parse("172.15.255.255"),
            IPAddress.Parse("172.32.0.1"),
            IPAddress.Parse("192.167.1.1"),
            IPAddress.Parse("192.169.1.1"),
            IPAddress.Parse("100.64.0.1"),
            IPAddress.Parse("169.254.1.1"),
            IPAddress.Parse("224.0.0.1"),
            IPAddress.Parse("fd00::1"),
            IPAddress.Parse("fe80::1"),
            localLanIp.MapToIPv6(),
        };

        foreach (var badListen in invalidListenAddresses)
        {
            using var badListenCert = CreateInMemoryTestCertificate(badListen, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
            Assert.ThrowsAny<Exception>(() => McpNetworkPolicy.ValidateAndCreate(
                new McpHostOptions { ListenAddress = badListen, AllowedRemoteAddress = remoteLanIp, ServerCertificate = badListenCert },
                clock,
                () => [badListen, localLanIp]));
        }

        // 6. Reject non-RFC1918 AllowedRemoteAddress (wildcard, loopback, public, CGNAT, link-local, IPv6, IPv4-mapped)
        var invalidRemoteAddresses = new[]
        {
            IPAddress.Any,
            IPAddress.IPv6Any,
            IPAddress.Broadcast,
            IPAddress.Loopback,
            IPAddress.IPv6Loopback,
            IPAddress.Parse("8.8.8.8"),
            IPAddress.Parse("172.15.0.1"),
            IPAddress.Parse("172.32.0.1"),
            IPAddress.Parse("100.64.0.1"),
            IPAddress.Parse("169.254.1.1"),
            IPAddress.Parse("fd00::1"),
            remoteLanIp.MapToIPv6(),
        };

        foreach (var badRemote in invalidRemoteAddresses)
        {
            Assert.ThrowsAny<Exception>(() => McpNetworkPolicy.ValidateAndCreate(
                new McpHostOptions { ListenAddress = localLanIp, AllowedRemoteAddress = badRemote, ServerCertificate = cert192 },
                clock,
                () => assignedLocalIps));
        }

        // 7. Reject when local interface provider throws (fail closed)
        Assert.ThrowsAny<Exception>(() => McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions { ListenAddress = localLanIp, AllowedRemoteAddress = remoteLanIp, ServerCertificate = cert192 },
            clock,
            () => throw new InvalidOperationException("Simulated network interface enumeration failure")));
    }

    [Fact]
    public void IsHostHeaderAllowed_DefaultPort_PurePolicy_AllowsExactPortlessOnlyForSchemeDefaultPort()
    {
        var clock = new TestTimeProvider(BaseTime);
        var localLanIp = IPAddress.Parse("192.168.10.25");
        var remoteLanIp = IPAddress.Parse("192.168.10.88");

        using var certV4 = CreateInMemoryTestCertificate(IPAddress.Loopback, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        using var certV6 = CreateInMemoryTestCertificate(IPAddress.IPv6Loopback, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        using var certLan = CreateInMemoryTestCertificate(localLanIp, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));

        // 1. IPv4 loopback HTTP (default port 80)
        var v4Http = McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions { ListenAddress = IPAddress.Loopback },
            clock);

        Assert.True(v4Http.IsHostHeaderAllowed("127.0.0.1", 80));
        Assert.True(v4Http.IsHostHeaderAllowed("127.0.0.1:80", 80));
        Assert.True(v4Http.IsHostHeaderAllowed("localhost", 80));
        Assert.True(v4Http.IsHostHeaderAllowed("LOCALHOST", 80));
        Assert.True(v4Http.IsHostHeaderAllowed("localhost:80", 80));
        Assert.True(v4Http.IsHostHeaderAllowed("LOCALHOST:80", 80));

        Assert.False(v4Http.IsHostHeaderAllowed("127.0.0.1:443", 80));
        Assert.False(v4Http.IsHostHeaderAllowed("localhost:443", 80));
        Assert.False(v4Http.IsHostHeaderAllowed("localhost.evil", 80));
        Assert.False(v4Http.IsHostHeaderAllowed("evil.localhost", 80));
        Assert.False(v4Http.IsHostHeaderAllowed("[::1]", 80));
        Assert.False(v4Http.IsHostHeaderAllowed("::1", 80));
        Assert.False(v4Http.IsHostHeaderAllowed("127.0.0.2", 80));
        Assert.False(v4Http.IsHostHeaderAllowed("192.168.10.25", 80));

        // Non-default ports for HTTP (including 443 and 8080) must reject portless hosts
        Assert.False(v4Http.IsHostHeaderAllowed("127.0.0.1", 443));
        Assert.False(v4Http.IsHostHeaderAllowed("localhost", 443));
        Assert.True(v4Http.IsHostHeaderAllowed("127.0.0.1:443", 443));
        Assert.True(v4Http.IsHostHeaderAllowed("localhost:443", 443));
        Assert.False(v4Http.IsHostHeaderAllowed("127.0.0.1", 8080));
        Assert.False(v4Http.IsHostHeaderAllowed("localhost", 8080));
        Assert.True(v4Http.IsHostHeaderAllowed("127.0.0.1:8080", 8080));

        // 2. IPv4 loopback HTTPS (default port 443)
        var v4Https = McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions { ListenAddress = IPAddress.Loopback, ServerCertificate = certV4 },
            clock);

        Assert.True(v4Https.IsHostHeaderAllowed("127.0.0.1", 443));
        Assert.True(v4Https.IsHostHeaderAllowed("127.0.0.1:443", 443));
        Assert.True(v4Https.IsHostHeaderAllowed("localhost", 443));
        Assert.True(v4Https.IsHostHeaderAllowed("LOCALHOST", 443));
        Assert.True(v4Https.IsHostHeaderAllowed("localhost:443", 443));

        Assert.False(v4Https.IsHostHeaderAllowed("127.0.0.1:80", 443));
        Assert.False(v4Https.IsHostHeaderAllowed("localhost:80", 443));
        Assert.False(v4Https.IsHostHeaderAllowed("localhost.evil", 443));
        Assert.False(v4Https.IsHostHeaderAllowed("[::1]", 443));
        Assert.False(v4Https.IsHostHeaderAllowed("127.0.0.2", 443));

        // Non-default ports for HTTPS (including 80 and 8443) must reject portless hosts
        Assert.False(v4Https.IsHostHeaderAllowed("127.0.0.1", 80));
        Assert.False(v4Https.IsHostHeaderAllowed("localhost", 80));
        Assert.True(v4Https.IsHostHeaderAllowed("127.0.0.1:80", 80));
        Assert.True(v4Https.IsHostHeaderAllowed("localhost:80", 80));
        Assert.False(v4Https.IsHostHeaderAllowed("127.0.0.1", 8443));
        Assert.False(v4Https.IsHostHeaderAllowed("localhost", 8443));

        // 3. IPv6 loopback HTTP (80) & HTTPS (443) - brackets required for IPv6
        var v6Http = McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions { ListenAddress = IPAddress.IPv6Loopback },
            clock);

        Assert.True(v6Http.IsHostHeaderAllowed("[::1]", 80));
        Assert.True(v6Http.IsHostHeaderAllowed("[::1]:80", 80));
        Assert.True(v6Http.IsHostHeaderAllowed("localhost", 80));
        Assert.True(v6Http.IsHostHeaderAllowed("localhost:80", 80));
        Assert.False(v6Http.IsHostHeaderAllowed("::1", 80));
        Assert.False(v6Http.IsHostHeaderAllowed("127.0.0.1", 80));
        Assert.False(v6Http.IsHostHeaderAllowed("localhost.evil", 80));
        Assert.False(v6Http.IsHostHeaderAllowed("[::1]:443", 80));
        Assert.False(v6Http.IsHostHeaderAllowed("[::1]", 443));
        Assert.False(v6Http.IsHostHeaderAllowed("localhost", 443));
        Assert.True(v6Http.IsHostHeaderAllowed("[::1]:443", 443));

        var v6Https = McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions { ListenAddress = IPAddress.IPv6Loopback, ServerCertificate = certV6 },
            clock);

        Assert.True(v6Https.IsHostHeaderAllowed("[::1]", 443));
        Assert.True(v6Https.IsHostHeaderAllowed("[::1]:443", 443));
        Assert.True(v6Https.IsHostHeaderAllowed("localhost", 443));
        Assert.True(v6Https.IsHostHeaderAllowed("localhost:443", 443));
        Assert.False(v6Https.IsHostHeaderAllowed("::1", 443));
        Assert.False(v6Https.IsHostHeaderAllowed("127.0.0.1", 443));
        Assert.False(v6Https.IsHostHeaderAllowed("localhost.evil", 443));
        Assert.False(v6Https.IsHostHeaderAllowed("[::1]:80", 443));
        Assert.False(v6Https.IsHostHeaderAllowed("[::1]", 80));
        Assert.False(v6Https.IsHostHeaderAllowed("localhost", 80));
        Assert.True(v6Https.IsHostHeaderAllowed("[::1]:80", 80));

        // 4. LAN RFC1918 HTTPS (default port 443; localhost MUST NEVER be allowed)
        var lanHttps = McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = localLanIp,
                AllowedRemoteAddress = remoteLanIp,
                ServerCertificate = certLan,
            },
            clock,
            () => [localLanIp]);

        Assert.True(lanHttps.IsHostHeaderAllowed("192.168.10.25", 443));
        Assert.True(lanHttps.IsHostHeaderAllowed("192.168.10.25:443", 443));
        Assert.False(lanHttps.IsHostHeaderAllowed("localhost", 443));
        Assert.False(lanHttps.IsHostHeaderAllowed("localhost:443", 443));
        Assert.False(lanHttps.IsHostHeaderAllowed("127.0.0.1", 443));
        Assert.False(lanHttps.IsHostHeaderAllowed("192.168.10.88", 443));
        Assert.False(lanHttps.IsHostHeaderAllowed("192.168.10.25:80", 443));
        Assert.False(lanHttps.IsHostHeaderAllowed("192.168.10.25:8443", 443));
        Assert.False(lanHttps.IsHostHeaderAllowed("192.168.10.25.evil", 443));
        Assert.False(lanHttps.IsHostHeaderAllowed("[::1]", 443));

        // Non-default LAN HTTPS ports (80, 8443) must reject portless host and localhost
        Assert.False(lanHttps.IsHostHeaderAllowed("192.168.10.25", 80));
        Assert.True(lanHttps.IsHostHeaderAllowed("192.168.10.25:80", 80));
        Assert.False(lanHttps.IsHostHeaderAllowed("192.168.10.25", 8443));
        Assert.True(lanHttps.IsHostHeaderAllowed("192.168.10.25:8443", 8443));
        Assert.False(lanHttps.IsHostHeaderAllowed("localhost", 8443));
        Assert.False(lanHttps.IsHostHeaderAllowed("localhost:8443", 8443));
    }

    [Fact]
    public async Task CrossMachineSecurityGate_PureSimulation_AllowsOnlyWhitelistOrSelfCheck_AndIgnoresForwardedHeaders()
    {
        var clock = new TestTimeProvider(BaseTime);
        var localLanIp = IPAddress.Parse("192.168.10.25");
        var remoteLanIp = IPAddress.Parse("192.168.10.88");
        var otherLanIp = IPAddress.Parse("192.168.10.99");
        var log = new McpRequestLog();

        using var cert = CreateInMemoryTestCertificate(localLanIp, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        var policy = McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = localLanIp,
                AllowedRemoteAddress = remoteLanIp,
                ServerCertificate = cert,
                RequestLog = log,
            },
            clock,
            () => [localLanIp]);

        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var tokenSha256 = SHA256.HashData(Encoding.UTF8.GetBytes(token));
        using var limiter = new FixedWindowRateLimiter(new FixedWindowRateLimiterOptions
        {
            PermitLimit = 100,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
        });
        using var gateSemaphore = new SemaphoreSlim(8, 8);

        var gate = new McpSecurityGate(
            tokenSha256,
            64 * 1024,
            TimeSpan.FromSeconds(5),
            clock,
            limiter,
            gateSemaphore,
            policy,
            log);
        gate.SetBoundPort(8443);

        async Task<int> InvokeSimulatedAsync(
            IPAddress? remoteIp,
            string hostHeader,
            Dictionary<string, string>? extraHeaders = null)
        {
            var ctx = new DefaultHttpContext();
            ctx.Connection.RemoteIpAddress = remoteIp;
            ctx.Request.Method = HttpMethods.Post;
            ctx.Request.Path = "/mcp";
            ctx.Features.Get<IHttpRequestFeature>()!.RawTarget = "/mcp";
            ctx.Request.Headers.Host = hostHeader;
            ctx.Request.Headers.Authorization = $"Bearer {token}";
            if (extraHeaders is not null)
            {
                foreach (var kv in extraHeaders)
                {
                    ctx.Request.Headers[kv.Key] = kv.Value;
                }
            }

            await gate.InvokeAsync(ctx, inner =>
            {
                inner.Response.StatusCode = StatusCodes.Status200OK;
                return Task.CompletedTask;
            });

            return ctx.Response.StatusCode;
        }

        // 1. Allowed remote RFC1918 IP with strict Host -> 200
        Assert.Equal(200, await InvokeSimulatedAsync(remoteLanIp, "192.168.10.25:8443"));

        // 2. Local bound IP without exact self-test header MUST be rejected -> 403
        Assert.Equal(403, await InvokeSimulatedAsync(localLanIp, "192.168.10.25:8443"));

        // 3. Host: localhost:8443 must be REJECTED in cross-machine mode -> 403 host_rejected
        Assert.Equal(403, await InvokeSimulatedAsync(remoteLanIp, "localhost:8443"));

        // 4. Unauthorized RFC1918 IP, loopback, public IP, null IP -> 403 remote_ip_denied
        Assert.Equal(403, await InvokeSimulatedAsync(otherLanIp, "192.168.10.25:8443"));
        Assert.Equal(403, await InvokeSimulatedAsync(IPAddress.Loopback, "192.168.10.25:8443"));
        Assert.Equal(403, await InvokeSimulatedAsync(IPAddress.Parse("8.8.8.8"), "192.168.10.25:8443"));
        Assert.Equal(403, await InvokeSimulatedAsync(null, "192.168.10.25:8443"));

        // 5. Spoofed X-Forwarded-For / Forwarded / X-Real-IP from unauthorized IP MUST STILL BE REJECTED
        Assert.Equal(403, await InvokeSimulatedAsync(
            otherLanIp,
            "192.168.10.25:8443",
            new Dictionary<string, string>
            {
                ["X-Forwarded-For"] = remoteLanIp.ToString(),
                ["Forwarded"] = $"for={remoteLanIp}",
                ["X-Real-IP"] = remoteLanIp.ToString(),
            }));

        // 6. Authorized remote IP carrying spoofed forwarded headers still allowed (ignored) and never logged
        Assert.Equal(200, await InvokeSimulatedAsync(
            remoteLanIp,
            "192.168.10.25:8443",
            new Dictionary<string, string>
            {
                ["X-Forwarded-For"] = "203.0.113.77",
                ["Forwarded"] = "for=203.0.113.77",
            }));

        // 7. Self-test header from remote IP MUST NOT mark IsSelfTest=true (only source == ListenAddress)
        Assert.Equal(200, await InvokeSimulatedAsync(
            remoteLanIp,
            "192.168.10.25:8443",
            new Dictionary<string, string>
            {
                ["X-DiagSpan-Self-Test"] = "1",
            }));

        // 8. Self-test header from ListenAddress marks IsSelfTest=true without bypassing auth or rate limit
        var selfTestNoAuthCtx = new DefaultHttpContext();
        selfTestNoAuthCtx.Connection.RemoteIpAddress = localLanIp;
        selfTestNoAuthCtx.Request.Method = HttpMethods.Post;
        selfTestNoAuthCtx.Request.Path = "/mcp";
        selfTestNoAuthCtx.Features.Get<IHttpRequestFeature>()!.RawTarget = "/mcp";
        selfTestNoAuthCtx.Request.Headers.Host = "192.168.10.25:8443";
        selfTestNoAuthCtx.Request.Headers["X-DiagSpan-Self-Test"] = "1";
        await gate.InvokeAsync(selfTestNoAuthCtx, _ => Task.CompletedTask);
        Assert.Equal(401, selfTestNoAuthCtx.Response.StatusCode);

        // 9. Self-test header MUST NOT bypass rate limiting
        using var tightLimiter = new FixedWindowRateLimiter(new FixedWindowRateLimiterOptions
        {
            PermitLimit = 1,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
        });
        var tightLog = new McpRequestLog();
        var tightGate = new McpSecurityGate(
            tokenSha256,
            64 * 1024,
            TimeSpan.FromSeconds(5),
            clock,
            tightLimiter,
            gateSemaphore,
            policy,
            tightLog);
        tightGate.SetBoundPort(8443);

        for (var i = 0; i < 2; i++)
        {
            var ctx = new DefaultHttpContext();
            ctx.Connection.RemoteIpAddress = localLanIp;
            ctx.Request.Method = HttpMethods.Post;
            ctx.Request.Path = "/mcp";
            ctx.Features.Get<IHttpRequestFeature>()!.RawTarget = "/mcp";
            ctx.Request.Headers.Host = "192.168.10.25:8443";
            ctx.Request.Headers["X-DiagSpan-Self-Test"] = "1";
            await tightGate.InvokeAsync(ctx, _ => Task.CompletedTask);
            Assert.Equal(i == 0 ? 401 : 429, ctx.Response.StatusCode);
        }

        var tightEntries = tightLog.Snapshot();
        Assert.Equal(2, tightEntries.Count);
        Assert.True(tightEntries[0].IsSelfTest);
        Assert.Equal(McpRequestReasons.MissingToken, tightEntries[0].Reason);
        Assert.True(tightEntries[1].IsSelfTest);
        Assert.Equal(McpRequestReasons.RateLimited, tightEntries[1].Reason);

        var entries = log.Snapshot();
        Assert.Contains(entries, e => e.StatusCode == 403 && e.Reason == McpRequestReasons.HostRejected);
        Assert.Contains(entries, e => e.StatusCode == 403 && e.Reason == McpRequestReasons.RemoteIpDenied);
        Assert.False(entries[^2].IsSelfTest); // remote IP with X-DiagSpan-Self-Test: 1 must remain false
        Assert.True(entries[^1].IsSelfTest);  // ListenAddress with exact X-DiagSpan-Self-Test: 1 -> true
        Assert.Equal(401, entries[^1].StatusCode);
        Assert.Equal(McpRequestReasons.MissingToken, entries[^1].Reason);
        foreach (var entry in entries)
        {
            Assert.DoesNotContain("192.168", entry.Reason, StringComparison.Ordinal);
            Assert.DoesNotContain("203.0.113", entry.Reason, StringComparison.Ordinal);
            Assert.DoesNotContain("localhost", entry.Reason, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task CrossMachineLocalListenIp_RestrictedToExactSelfTestBodiesOnly_NeverReachesSdkForToolsCallOrMutations()
    {
        var clock = new TestTimeProvider(BaseTime);
        var localLanIp = IPAddress.Parse("192.168.10.25");
        var remoteLanIp = IPAddress.Parse("192.168.10.88");
        var log = new McpRequestLog();

        using var cert = CreateInMemoryTestCertificate(localLanIp, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        var policy = McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = localLanIp,
                AllowedRemoteAddress = remoteLanIp,
                ServerCertificate = cert,
                RequestLog = log,
            },
            clock,
            () => [localLanIp]);

        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var tokenSha256 = SHA256.HashData(Encoding.UTF8.GetBytes(token));
        using var limiter = new FixedWindowRateLimiter(new FixedWindowRateLimiterOptions
        {
            PermitLimit = 200,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
        });
        using var gateSemaphore = new SemaphoreSlim(8, 8);

        var gate = new McpSecurityGate(
            tokenSha256,
            64 * 1024,
            TimeSpan.FromMilliseconds(200),
            clock,
            limiter,
            gateSemaphore,
            policy,
            log);
        gate.SetBoundPort(8443);

        async Task<(int StatusCode, bool ReachedDownstream, byte[] DownstreamBytes)> SendLanAsync(
            IPAddress remoteIp,
            string? authHeader,
            string[]? selfTestValues,
            byte[]? bodyBytes,
            long? declaredContentLength = null,
            bool omitContentLength = false,
            bool addTransferEncoding = false,
            Stream? customBodyStream = null)
        {
            var ctx = new DefaultHttpContext();
            ctx.Connection.RemoteIpAddress = remoteIp;
            ctx.Request.Method = HttpMethods.Post;
            ctx.Request.Path = "/mcp";
            ctx.Features.Get<IHttpRequestFeature>()!.RawTarget = "/mcp";
            ctx.Request.Headers.Host = "192.168.10.25:8443";
            if (authHeader is not null)
            {
                ctx.Request.Headers.Authorization = authHeader;
            }

            if (selfTestValues is not null)
            {
                ctx.Request.Headers[McpSelfTest.SelfTestHeaderName] = selfTestValues;
            }

            if (addTransferEncoding)
            {
                ctx.Request.Headers.TransferEncoding = "chunked";
            }

            if (customBodyStream is not null)
            {
                ctx.Request.Body = customBodyStream;
                if (!omitContentLength)
                {
                    ctx.Request.ContentLength = declaredContentLength;
                }
            }
            else if (bodyBytes is not null)
            {
                ctx.Request.Body = new MemoryStream(bodyBytes, writable: false);
                if (!omitContentLength)
                {
                    ctx.Request.ContentLength = declaredContentLength ?? bodyBytes.Length;
                }
            }

            var reached = false;
            var received = Array.Empty<byte>();
            await gate.InvokeAsync(ctx, async inner =>
            {
                reached = true;
                using var ms = new MemoryStream();
                await inner.Request.Body.CopyToAsync(ms);
                received = ms.ToArray();
                inner.Response.StatusCode = StatusCodes.Status200OK;
            });

            return (ctx.Response.StatusCode, reached, received);
        }

        // 1. LAN ListenAddress without exact single self-test header -> 403 before downstream
        var initBytes = Encoding.UTF8.GetBytes(McpSelfTest.InitializeRequestBody);
        foreach (var badHeader in new[] { null, new[] { "0" }, new[] { "true" }, new[] { "1", "1" }, new[] { " 1 " } })
        {
            var (status, reached, _) = await SendLanAsync(localLanIp, $"Bearer {token}", badHeader, initBytes);
            Assert.Equal(403, status);
            Assert.False(reached);
        }

        // 2. Unauthenticated self-test probe still gets 401 first (auth not bypassed)
        {
            var (status, reached, _) = await SendLanAsync(localLanIp, authHeader: null, [McpSelfTest.SelfTestHeaderValue], initBytes);
            Assert.Equal(401, status);
            Assert.False(reached);
        }

        // 3. Wrong token self-test still gets 401 first
        {
            var (status, reached, _) = await SendLanAsync(localLanIp, "Bearer WRONG_TOKEN", [McpSelfTest.SelfTestHeaderValue], initBytes);
            Assert.Equal(401, status);
            Assert.False(reached);
        }

        // 4. Exact 3 fixed McpSelfTest request bodies pass downstream with identical raw bytes
        foreach (var allowedBody in new[]
        {
            McpSelfTest.InitializeRequestBody,
            McpSelfTest.InitializedNotificationBody,
            McpSelfTest.ToolsListRequestBody,
        })
        {
            var expectedBytes = Encoding.UTF8.GetBytes(allowedBody);
            var (status, reached, downstreamBytes) = await SendLanAsync(
                localLanIp,
                $"Bearer {token}",
                [McpSelfTest.SelfTestHeaderValue],
                expectedBytes);

            Assert.Equal(200, status);
            Assert.True(reached);
            Assert.Equal(expectedBytes, downstreamBytes);
        }

        // 5. tools/call, batch, extra field, duplicate method, altered id/whitespace -> REJECTED before SDK
        const string secretToolPayload = """{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_overview","arguments":{"deviceId":"dev_SECRET_DEVICE_999"}}}""";
        var disallowedBodies = new[]
        {
            """{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_devices","arguments":{}}}""",
            secretToolPayload,
            "[" + McpSelfTest.ToolsListRequestBody + "]",
            "[" + McpSelfTest.InitializeRequestBody + "," + secretToolPayload + "]",
            """{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{},"extra":true}""",
            """{"jsonrpc":"2.0","id":2,"method":"tools/list","method":"tools/call","params":{}}""",
            McpSelfTest.ToolsListRequestBody + " ",
            """{"jsonrpc":"2.0","id":99,"method":"tools/list","params":{}}""",
            string.Empty,
        };

        foreach (var badBody in disallowedBodies)
        {
            var badBytes = Encoding.UTF8.GetBytes(badBody);
            var (status, reached, _) = await SendLanAsync(
                localLanIp,
                $"Bearer {token}",
                [McpSelfTest.SelfTestHeaderValue],
                badBytes);
            Assert.Equal(403, status);
            Assert.False(reached);
        }

        // 6. Missing Content-Length (chunked / unknown length), Transfer-Encoding, or Content-Length mismatch -> REJECTED before SDK
        var toolsListBytes = Encoding.UTF8.GetBytes(McpSelfTest.ToolsListRequestBody);
        {
            var (noLenStatus, noLenReached, _) = await SendLanAsync(
                localLanIp,
                $"Bearer {token}",
                [McpSelfTest.SelfTestHeaderValue],
                toolsListBytes,
                omitContentLength: true);
            Assert.Equal(403, noLenStatus);
            Assert.False(noLenReached);

            var (teStatus, teReached, _) = await SendLanAsync(
                localLanIp,
                $"Bearer {token}",
                [McpSelfTest.SelfTestHeaderValue],
                toolsListBytes,
                addTransferEncoding: true);
            Assert.Equal(403, teStatus);
            Assert.False(teReached);

            var (mismatchStatus, mismatchReached, _) = await SendLanAsync(
                localLanIp,
                $"Bearer {token}",
                [McpSelfTest.SelfTestHeaderValue],
                toolsListBytes,
                declaredContentLength: toolsListBytes.Length + 5);
            Assert.Equal(403, mismatchStatus);
            Assert.False(mismatchReached);
        }

        // 7. Oversized body (> allowed self-test max) rejected without reaching SDK
        {
            var oversizedBytes = Encoding.UTF8.GetBytes(new string('A', 512));
            var (status, reached, _) = await SendLanAsync(
                localLanIp,
                $"Bearer {token}",
                [McpSelfTest.SelfTestHeaderValue],
                oversizedBytes);
            Assert.Equal(403, status);
            Assert.False(reached);
        }

        // 8. Stalled self-test body triggers bounded timeout (504) and never reaches SDK
        {
            await using var stalledStream = new StalledBodyStream();
            var (status, reached, _) = await SendLanAsync(
                localLanIp,
                $"Bearer {token}",
                [McpSelfTest.SelfTestHeaderValue],
                bodyBytes: null,
                declaredContentLength: toolsListBytes.Length,
                customBodyStream: stalledStream);
            Assert.Equal(504, status);
            Assert.False(reached);
        }

        // 9. Designated AllowedRemoteAddress can still call tools/call normally and cannot spoof IsSelfTest
        {
            var remoteCallBytes = Encoding.UTF8.GetBytes(secretToolPayload);
            var (status1, reached1, downstream1) = await SendLanAsync(remoteLanIp, $"Bearer {token}", null, remoteCallBytes);
            Assert.Equal(200, status1);
            Assert.True(reached1);
            Assert.Equal(remoteCallBytes, downstream1);
            Assert.False(log.Snapshot()[^1].IsSelfTest);

            var (status2, reached2, _) = await SendLanAsync(remoteLanIp, $"Bearer {token}", [McpSelfTest.SelfTestHeaderValue], remoteCallBytes);
            Assert.Equal(200, status2);
            Assert.True(reached2);
            Assert.False(log.Snapshot()[^1].IsSelfTest);
        }

        // 10. Request log never records any request body content or secrets
        foreach (var entry in log.Snapshot())
        {
            Assert.DoesNotContain("dev_SECRET_DEVICE_999", entry.Operation, StringComparison.Ordinal);
            Assert.DoesNotContain("dev_SECRET_DEVICE_999", entry.Reason, StringComparison.Ordinal);
            Assert.DoesNotContain("get_overview", entry.Reason, StringComparison.Ordinal);
            Assert.DoesNotContain("jsonrpc", entry.Reason, StringComparison.Ordinal);
        }

        // 11. Loopback mode remains unchanged: normal tools/call works without header AND McpSelfTest passes end-to-end
        await using var loopbackHost = new McpHost(
            () => [CreateSampleSession(BaseTime)],
            new McpHostOptions { Port = 0 },
            clock);
        await loopbackHost.StartAsync();

        var selfTestResult = await McpSelfTest.RunAsync(loopbackHost.Endpoint!, loopbackHost.Token!);
        Assert.True(selfTestResult.Success, $"Expected loopback McpSelfTest to succeed, got {selfTestResult}");

        using var client = new HttpClient();
        var (callStatus, callBody) = await SendJsonRpcAsync(
            client,
            loopbackHost.Endpoint!,
            $"127.0.0.1:{loopbackHost.Port}",
            loopbackHost.Token!,
            new { jsonrpc = "2.0", id = 10, method = "tools/call", @params = new { name = "list_devices", arguments = new { } } });
        Assert.Equal(HttpStatusCode.OK, callStatus);
        Assert.Contains("dev_", callBody, StringComparison.Ordinal);
    }

    private sealed class StalledBodyStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return 0;
        }

        public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return 0;
        }
    }

    [Fact]
    public async Task PersistentTokenProvider_Enforces64UppercaseHex_PreservesAcrossRestart_AndDefaultRotates()
    {
        var fixedToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)); // 64 uppercase hex
        Assert.Equal(64, fixedToken.Length);

        // 1. Explicit PersistentTokenProvider preserves fixed token across Stop/Start
        await using (var fixedHost = new McpHost(
            () => Array.Empty<DeviceSessionSnapshot>(),
            new McpHostOptions
            {
                Port = 0,
                PersistentTokenProvider = () => fixedToken,
            }))
        {
            await fixedHost.StartAsync();
            Assert.Equal(fixedToken, fixedHost.Token);

            using var client = new HttpClient();
            var (ok1, _) = await SendInitializeAsync(client, fixedHost.Endpoint!, $"127.0.0.1:{fixedHost.Port}", fixedToken);
            Assert.Equal(HttpStatusCode.OK, ok1);

            await fixedHost.StopAsync();
            Assert.Null(fixedHost.Token);

            await fixedHost.StartAsync();
            Assert.Equal(fixedToken, fixedHost.Token);

            var (ok2, _) = await SendInitializeAsync(client, fixedHost.Endpoint!, $"127.0.0.1:{fixedHost.Port}", fixedToken);
            Assert.Equal(HttpStatusCode.OK, ok2);

            var (badAuth, _) = await SendInitializeAsync(client, fixedHost.Endpoint!, $"127.0.0.1:{fixedHost.Port}", fixedToken.ToLowerInvariant());
            Assert.Equal(HttpStatusCode.Unauthorized, badAuth);
        }

        // 2. Default (PersistentTokenProvider == null) rotates ephemeral token across Stop/Start
        await using (var rotatingHost = new McpHost(
            () => Array.Empty<DeviceSessionSnapshot>(),
            new McpHostOptions { Port = 0 }))
        {
            await rotatingHost.StartAsync();
            var t1 = rotatingHost.Token!;
            await rotatingHost.StopAsync();
            await rotatingHost.StartAsync();
            var t2 = rotatingHost.Token!;
            Assert.NotEqual(t1, t2);
        }

        // 3. Invalid persistent tokens fail closed without echoing the token
        var invalidTokens = new[]
        {
            null!,
            string.Empty,
            "   ",
            fixedToken.ToLowerInvariant(), // lowercase rejected
            fixedToken[..63],              // too short
            fixedToken + "A",              // too long
            new string('G', 64),           // non-hex uppercase
            "SECRET_NON_HEX_TOKEN_" + new string('0', 43),
            " " + fixedToken[..63],        // leading space
        };

        foreach (var badToken in invalidTokens)
        {
            await using var badHost = new McpHost(
                () => Array.Empty<DeviceSessionSnapshot>(),
                new McpHostOptions
                {
                    Port = 0,
                    PersistentTokenProvider = () => badToken,
                });

            var ex = await Assert.ThrowsAnyAsync<Exception>(() => badHost.StartAsync());
            Assert.False(badHost.IsRunning);
            Assert.Null(badHost.Token);
            if (!string.IsNullOrWhiteSpace(badToken))
            {
                Assert.DoesNotContain(badToken, ex.Message, StringComparison.Ordinal);
            }
        }
    }

    [Fact]
    public async Task WorkBuddyDiagnostics_RequestLogDistinguishesStatusesAndOperations_WithoutLeakingSensitiveData()
    {
        var clock = new TestTimeProvider(BaseTime);
        var log = new McpRequestLog();
        var session = CreateSampleSession(BaseTime);

        await using var host = new McpHost(
            () => [session],
            new McpHostOptions
            {
                Port = 0,
                RequestLog = log,
            },
            clock);

        await host.StartAsync();
        using var client = new HttpClient();

        const string secretWrongToken = "SECRET_BAD_TOKEN_DO_NOT_LOG_987654";
        const string secretBadHost = "secret-evil-host.example";
        const string secretOrigin = "https://secret-origin.example";
        const string secretPath = "/secret-endpoint-xyz";
        const string secretQuery = "secret_key=top_secret_val";
        const string secretToolName = "secret_unknown_tool_abc";
        const string secretArgVal = "SECRET_ARG_PAYLOAD_444";
        const string secretMethod = "secret/probe_method_555";

        // 1. GET /mcp -> 405 (http_get, method_not_allowed)
        using (var req = new HttpRequestMessage(HttpMethod.Get, host.Endpoint!))
        {
            req.Headers.Host = $"localhost:{host.Port}";
            using var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.MethodNotAllowed, resp.StatusCode);
        }

        // 2. Host rejected -> 403 (host_rejected)
        Assert.Equal(403, await SendRawHttpStatusAsync(
            IPAddress.Loopback,
            host.Port,
            $"POST /mcp HTTP/1.1\r\nHost: {secretBadHost}:{host.Port}\r\nAuthorization: Bearer {host.Token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));

        // 3. Origin rejected -> 403 (origin_rejected)
        using (var req = new HttpRequestMessage(HttpMethod.Post, host.Endpoint!))
        {
            req.Headers.Host = $"localhost:{host.Port}";
            req.Headers.TryAddWithoutValidation("Origin", secretOrigin);
            req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {host.Token}");
            using var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
        }

        // 4. Query not allowed -> 400 (query_not_allowed)
        using (var req = new HttpRequestMessage(HttpMethod.Post, $"{host.Endpoint}?{secretQuery}"))
        {
            req.Headers.Host = $"localhost:{host.Port}";
            req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {host.Token}");
            using var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        }

        // 5. Path not found -> 404 (path_not_found)
        using (var req = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{host.Port}{secretPath}"))
        {
            req.Headers.Host = $"localhost:{host.Port}";
            req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {host.Token}");
            using var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.NotFound, resp.StatusCode);
        }

        // 6. Missing token -> 401 (missing_token, IsSelfTest = false)
        using (var req = new HttpRequestMessage(HttpMethod.Post, host.Endpoint!))
        {
            req.Headers.Host = $"localhost:{host.Port}";
            req.Content = new StringContent("{}", Encoding.UTF8, "application/json");
            using var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
        }

        // 6b. Self-test missing token (X-DiagSpan-Self-Test: 1 from ListenAddress) -> still 401, IsSelfTest = true
        using (var req = new HttpRequestMessage(HttpMethod.Post, host.Endpoint!))
        {
            req.Headers.Host = $"localhost:{host.Port}";
            req.Headers.TryAddWithoutValidation("X-DiagSpan-Self-Test", "1");
            req.Content = new StringContent("{}", Encoding.UTF8, "application/json");
            using var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
        }

        // 6c. Non-exact or duplicate X-DiagSpan-Self-Test header -> IsSelfTest = false
        Assert.Equal(401, await SendRawHttpStatusAsync(
            IPAddress.Loopback,
            host.Port,
            $"POST /mcp HTTP/1.1\r\nHost: localhost:{host.Port}\r\nX-DiagSpan-Self-Test: 1\r\nX-DiagSpan-Self-Test: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
        using (var req = new HttpRequestMessage(HttpMethod.Post, host.Endpoint!))
        {
            req.Headers.Host = $"localhost:{host.Port}";
            req.Headers.TryAddWithoutValidation("X-DiagSpan-Self-Test", "true");
            req.Content = new StringContent("{}", Encoding.UTF8, "application/json");
            using var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
        }

        // 7. Invalid token -> 401 (invalid_token)
        using (var req = new HttpRequestMessage(HttpMethod.Post, host.Endpoint!))
        {
            req.Headers.Host = $"localhost:{host.Port}";
            req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {secretWrongToken}");
            req.Content = new StringContent("{}", Encoding.UTF8, "application/json");
            using var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
        }

        // 8. Accept 406 (missing text/event-stream) -> 406 (not_acceptable), POST protocol unchanged
        using (var req = new HttpRequestMessage(HttpMethod.Post, host.Endpoint!))
        {
            req.Headers.Host = $"localhost:{host.Port}";
            req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {host.Token}");
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            req.Content = new StringContent(
                """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"wb","version":"1"}}}""",
                Encoding.UTF8,
                "application/json");
            using var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.NotAcceptable, resp.StatusCode);
        }

        clock.Advance(TimeSpan.FromSeconds(5));

        // 9. Valid initialize -> 200 (initialize, ok)
        var (initStatus, _) = await SendInitializeAsync(client, host.Endpoint!, $"localhost:{host.Port}", host.Token!);
        Assert.Equal(HttpStatusCode.OK, initStatus);

        // 10. Valid notifications/initialized -> 202 (notifications/initialized, ok)
        var (notifStatus, _) = await SendJsonRpcAsync(
            client,
            host.Endpoint!,
            $"localhost:{host.Port}",
            host.Token!,
            new { jsonrpc = "2.0", method = "notifications/initialized" });
        Assert.Equal(HttpStatusCode.Accepted, notifStatus);

        // 11. Valid tools/list -> 200 (tools/list, ok)
        var (listStatus, _) = await SendJsonRpcAsync(
            client,
            host.Endpoint!,
            $"localhost:{host.Port}",
            host.Token!,
            new { jsonrpc = "2.0", id = 2, method = "tools/list", @params = new { } });
        Assert.Equal(HttpStatusCode.OK, listStatus);

        // 12. Valid tools/call (list_devices) -> 200 (tools/call, ok)
        var (callOkStatus, _) = await SendJsonRpcAsync(
            client,
            host.Endpoint!,
            $"localhost:{host.Port}",
            host.Token!,
            new { jsonrpc = "2.0", id = 3, method = "tools/call", @params = new { name = "list_devices", arguments = new { } } });
        Assert.Equal(HttpStatusCode.OK, callOkStatus);

        // 13. tools/call unknown tool with secret arg -> 200 (tools/call, tool_error)
        var (callErrStatus, _) = await SendJsonRpcAsync(
            client,
            host.Endpoint!,
            $"localhost:{host.Port}",
            host.Token!,
            new { jsonrpc = "2.0", id = 4, method = "tools/call", @params = new { name = secretToolName, arguments = new { secret = secretArgVal } } });
        Assert.Equal(HttpStatusCode.OK, callErrStatus);

        // 14. Unknown JSON-RPC method -> mapped to "other" (never raw method name)
        _ = await SendJsonRpcAsync(
            client,
            host.Endpoint!,
            $"localhost:{host.Port}",
            host.Token!,
            new { jsonrpc = "2.0", id = 5, method = secretMethod, @params = new { } });

        var entries = log.Snapshot();
        Assert.Equal(17, entries.Count);

        Assert.Equal((McpRequestOperations.HttpGet, 405, McpRequestReasons.MethodNotAllowed, false), (entries[0].Operation, entries[0].StatusCode, entries[0].Reason, entries[0].IsSelfTest));
        Assert.Equal((McpRequestOperations.HttpPost, 403, McpRequestReasons.HostRejected, false), (entries[1].Operation, entries[1].StatusCode, entries[1].Reason, entries[1].IsSelfTest));
        Assert.Equal((McpRequestOperations.HttpPost, 403, McpRequestReasons.OriginRejected, false), (entries[2].Operation, entries[2].StatusCode, entries[2].Reason, entries[2].IsSelfTest));
        Assert.Equal((McpRequestOperations.HttpPost, 400, McpRequestReasons.QueryNotAllowed, false), (entries[3].Operation, entries[3].StatusCode, entries[3].Reason, entries[3].IsSelfTest));
        Assert.Equal((McpRequestOperations.HttpPost, 404, McpRequestReasons.PathNotFound, false), (entries[4].Operation, entries[4].StatusCode, entries[4].Reason, entries[4].IsSelfTest));
        Assert.Equal((McpRequestOperations.HttpPost, 401, McpRequestReasons.MissingToken, false), (entries[5].Operation, entries[5].StatusCode, entries[5].Reason, entries[5].IsSelfTest));
        Assert.Equal((McpRequestOperations.HttpPost, 401, McpRequestReasons.MissingToken, true), (entries[6].Operation, entries[6].StatusCode, entries[6].Reason, entries[6].IsSelfTest));
        Assert.Equal((McpRequestOperations.HttpPost, 401, McpRequestReasons.MissingToken, false), (entries[7].Operation, entries[7].StatusCode, entries[7].Reason, entries[7].IsSelfTest));
        Assert.Equal((McpRequestOperations.HttpPost, 401, McpRequestReasons.MissingToken, false), (entries[8].Operation, entries[8].StatusCode, entries[8].Reason, entries[8].IsSelfTest));
        Assert.Equal((McpRequestOperations.HttpPost, 401, McpRequestReasons.InvalidToken, false), (entries[9].Operation, entries[9].StatusCode, entries[9].Reason, entries[9].IsSelfTest));
        Assert.Equal((McpRequestOperations.HttpPost, 406, McpRequestReasons.NotAcceptable, false), (entries[10].Operation, entries[10].StatusCode, entries[10].Reason, entries[10].IsSelfTest));
        Assert.Equal(BaseTime, entries[10].Time);

        Assert.Equal((McpRequestOperations.Initialize, 200, McpRequestReasons.Ok, false), (entries[11].Operation, entries[11].StatusCode, entries[11].Reason, entries[11].IsSelfTest));
        Assert.Equal(BaseTime.AddSeconds(5), entries[11].Time);
        Assert.Equal((McpRequestOperations.NotificationsInitialized, 202, McpRequestReasons.Ok, false), (entries[12].Operation, entries[12].StatusCode, entries[12].Reason, entries[12].IsSelfTest));
        Assert.Equal((McpRequestOperations.ToolsList, 200, McpRequestReasons.Ok, false), (entries[13].Operation, entries[13].StatusCode, entries[13].Reason, entries[13].IsSelfTest));
        Assert.Equal((McpRequestOperations.ToolsCall, 200, McpRequestReasons.Ok, false), (entries[14].Operation, entries[14].StatusCode, entries[14].Reason, entries[14].IsSelfTest));
        Assert.Equal((McpRequestOperations.ToolsCall, 200, McpRequestReasons.ToolError, false), (entries[15].Operation, entries[15].StatusCode, entries[15].Reason, entries[15].IsSelfTest));
        Assert.Equal(McpRequestOperations.Other, entries[16].Operation);

        // Verify zero sensitive data leaked into any entry
        var forbiddenSubstrings = new[]
        {
            host.Token!,
            secretWrongToken,
            secretBadHost,
            secretOrigin,
            secretPath,
            secretQuery,
            secretToolName,
            secretArgVal,
            secretMethod,
            "127.0.0.1",
            "localhost",
            "sess-net-001",
            "NET-TEST-PC",
            "dev_",
        };

        foreach (var entry in entries)
        {
            foreach (var forbidden in forbiddenSubstrings)
            {
                Assert.DoesNotContain(forbidden, entry.Operation, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(forbidden, entry.Reason, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    private static X509Certificate2 CreateInMemoryTestCertificate(
        IPAddress? ipSan,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter,
        string? dnsSan = null,
        string? ekuOid = "1.3.6.1.5.5.7.3.1")
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=DiagSpan MCP Test",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));

        if (ekuOid is not null)
        {
            request.CertificateExtensions.Add(
                new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(ekuOid) }, false));
        }

        if (ipSan is not null || dnsSan is not null)
        {
            var sanBuilder = new SubjectAlternativeNameBuilder();
            if (ipSan is not null)
            {
                sanBuilder.AddIpAddress(ipSan);
            }

            if (dnsSan is not null)
            {
                sanBuilder.AddDnsName(dnsSan);
            }

            request.CertificateExtensions.Add(sanBuilder.Build());
        }

        using var created = request.CreateSelfSigned(notBefore, notAfter);
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), password: null);
    }

    private static HttpClientHandler CreatePinnedHttpsHandler(X509Certificate2 expectedCert)
    {
        var expectedThumbprint = expectedCert.Thumbprint;
        return new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
                cert is not null && string.Equals(cert.Thumbprint, expectedThumbprint, StringComparison.OrdinalIgnoreCase),
        };
    }

    private static Task<(HttpStatusCode Status, string Body)> SendInitializeAsync(
        HttpClient client,
        string endpoint,
        string hostHeader,
        string token)
    {
        return SendJsonRpcAsync(
            client,
            endpoint,
            hostHeader,
            token,
            new
            {
                jsonrpc = "2.0",
                id = 1,
                method = "initialize",
                @params = new
                {
                    protocolVersion = "2025-03-26",
                    capabilities = new { },
                    clientInfo = new { name = "diagspan-net-test", version = "1.0.0" },
                },
            });
    }

    private static async Task<(HttpStatusCode Status, string Body)> SendJsonRpcAsync(
        HttpClient client,
        string endpoint,
        string hostHeader,
        string token,
        object payload)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, endpoint);
        req.Headers.Host = hostHeader;
        req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {token}");
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        req.Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");

        using var resp = await client.SendAsync(req);
        var body = await resp.Content.ReadAsStringAsync();
        return (resp.StatusCode, body);
    }

    private static async Task<int> SendRawHttpStatusAsync(IPAddress connectIp, int port, string rawHttpRequest)
    {
        using var tcp = new TcpClient(connectIp.AddressFamily);
        await tcp.ConnectAsync(connectIp, port);
        await using var stream = tcp.GetStream();

        var requestBytes = Encoding.ASCII.GetBytes(rawHttpRequest);
        await stream.WriteAsync(requestBytes);
        await stream.FlushAsync();

        var buffer = new byte[4096];
        var read = await stream.ReadAsync(buffer);
        Assert.True(read > 0, "Expected HTTP status line from loopback server.");

        var responseText = Encoding.ASCII.GetString(buffer, 0, read);
        var firstLine = responseText.Split("\r\n", 2, StringSplitOptions.None)[0];
        var parts = firstLine.Split(' ');
        Assert.True(parts.Length >= 2, $"Malformed HTTP status line: {firstLine}");
        return int.Parse(parts[1]);
    }

    private static DeviceSessionSnapshot CreateSampleSession(DateTimeOffset now)
    {
        const string clientKeyId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        return new DeviceSessionSnapshot(
            SessionId: "sess-net-001",
            ClientKeyId: clientKeyId,
            ComputerName: "NET-TEST-PC",
            FriendlyName: "Secret Lab Box",
            RemoteAddress: "10.0.0.5",
            ClientVersion: "0.2.0",
            ReadOnlyScope: SessionManager.DefaultReadOnlyScope,
            FirstApprovedAtUtc: now.AddDays(-1),
            ConnectedAtUtc: now.AddMinutes(-5),
            LastSeenAtUtc: now,
            ExpiresAtUtc: now.AddHours(1),
            OfflineSinceUtc: null,
            State: SessionState.Connected,
            EndReason: SessionEndReason.None,
            LatestOverview: new SystemOverview
            {
                DeviceId = clientKeyId,
                ComputerName = OverviewField<string>.FromValue("NET-TEST-PC"),
                WindowsVersion = OverviewField<string>.FromValue("Windows 11 Enterprise (24H2)"),
                WindowsBuild = OverviewField<string>.FromValue("26100.1"),
                OsArchitecture = OverviewField<string>.FromValue("X64"),
                Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(4)),
                ClientVersion = "0.2.0",
                CollectedAtUtc = now,
            },
            LastReceivedAtUtc: now,
            RefreshSequence: 1);
    }
}
