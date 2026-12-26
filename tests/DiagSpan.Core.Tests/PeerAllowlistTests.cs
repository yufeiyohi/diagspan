using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using DiagSpan.Core.Tests.TestSupport;
using DiagSpan.Mcp;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class PeerAllowlistTests
{
    private static readonly DateTimeOffset BaseTime = new(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);
    private static readonly IPAddress LocalLanIp = IPAddress.Parse("192.168.10.25");

    [Theory]
    [InlineData("192.168.10.88")]
    [InlineData("192.168.10.88/32")]
    [InlineData("192.168.10.26/31")]
    [InlineData("192.168.10.28/30")]
    [InlineData("192.168.10.32/29")]
    [InlineData("192.168.10.48/28")]
    [InlineData("192.168.10.64/27")]
    [InlineData("192.168.10.64/26")]
    [InlineData("192.168.10.128/25")]
    [InlineData("192.168.20.0/24")]
    [InlineData("10.0.0.1")]
    [InlineData("10.20.30.0/24")]
    [InlineData("172.16.0.1")]
    [InlineData("172.31.255.0/24")]
    [InlineData(" 192.168.10.88 , 10.20.30.0/24 , 172.16.5.128/25 ")]
    [InlineData("192.168.10.88,192.168.10.89,192.168.10.128/25")]
    public void IsValid_AcceptsCanonicalRfc1918SingleIpv4AndCidr24To32(string allowlist)
    {
        Assert.True(PeerAllowlist.IsValid(allowlist, LocalLanIp));
    }

    [Fact]
    public void IsValid_AcceptsUpToMaxEntriesAndRejectsOversizedOrOverlongInputs()
    {
        var maxValid = string.Join(",", Enumerable.Range(100, PeerAllowlist.MaxEntries).Select(i => $"192.168.20.{i}"));
        Assert.True(PeerAllowlist.IsValid(maxValid, LocalLanIp));

        var tooManyDistinct = string.Join(",", Enumerable.Range(100, PeerAllowlist.MaxEntries + 1).Select(i => $"192.168.20.{i}"));
        Assert.False(PeerAllowlist.IsValid(tooManyDistinct, LocalLanIp));

        // Duplicate entries must not bypass the max entry count cap.
        var tooManyDuplicates = string.Join(",", Enumerable.Repeat("192.168.10.88", PeerAllowlist.MaxEntries + 1));
        Assert.False(PeerAllowlist.IsValid(tooManyDuplicates, LocalLanIp));

        // Overlong space-padded input must be rejected.
        var overlongPadded = new string(' ', PeerAllowlist.MaxInputLength) + "192.168.10.88";
        Assert.False(PeerAllowlist.IsValid(overlongPadded, LocalLanIp));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(",")]
    [InlineData(",,")]
    [InlineData(",192.168.10.88")]
    [InlineData("192.168.10.88,")]
    [InlineData("192.168.10.88, ")]
    [InlineData("192.168.10.88,,192.168.10.89")]
    [InlineData("192.168.10.88, ,192.168.10.89")]
    [InlineData("192.168.10.88;192.168.10.89")]
    [InlineData("192.168.10.88 192.168.10.89")]
    [InlineData("192.168.10.88\n")]
    [InlineData("192.168.10.88\r\n")]
    [InlineData("\t192.168.10.88")]
    [InlineData("192.168.10.88\0")]
    [InlineData("\u00A0192.168.10.88")]
    [InlineData("192.168.10.88\u200B")]
    [InlineData("１９２.168.10.88")]
    [InlineData("192.168.10.88，192.168.10.89")]
    [InlineData("192.168.10. 88")]
    [InlineData("192.168.20.0 /24")]
    [InlineData("192.168.20.0/ 24")]
    [InlineData("012.0.0.1")]
    [InlineData("192.168.010.88")]
    [InlineData("192.168.10.088")]
    [InlineData("192.168.10.00")]
    [InlineData("10.00.0.1")]
    [InlineData("192.168.20.0/024")]
    [InlineData("192.168.20.0/+24")]
    [InlineData("192.168.20.0/-24")]
    [InlineData("0x0a.0.0.1")]
    [InlineData("0xc0a80a58")]
    [InlineData("3232238168")]
    [InlineData("10.1")]
    [InlineData("192.168.1")]
    [InlineData("192.168.10.88.1")]
    [InlineData("192.168.10.")]
    [InlineData(".192.168.10.88")]
    [InlineData("192..168.10.88")]
    [InlineData("192.168.10.256")]
    [InlineData("192.168.10.88:443")]
    [InlineData("https://192.168.10.88")]
    [InlineData("192.168.10.*")]
    [InlineData("localhost")]
    [InlineData("peer.internal")]
    [InlineData("::1")]
    [InlineData("fd00::1")]
    [InlineData("::ffff:192.168.10.88")]
    [InlineData("192.168.20.0/255.255.255.0")]
    [InlineData("192.168.20.0/24/32")]
    [InlineData("192.168.20.0/")]
    [InlineData("/24")]
    public void IsValid_RejectsInvalidAndObfuscatedInputs(string? allowlist)
    {
        Assert.False(PeerAllowlist.IsValid(allowlist, LocalLanIp));
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("0.0.0.0/24")]
    [InlineData("9.255.255.0/24")]
    [InlineData("11.0.0.0/24")]
    [InlineData("127.0.0.1")]
    [InlineData("127.0.0.0/24")]
    [InlineData("100.64.0.1")]
    [InlineData("100.64.0.0/24")]
    [InlineData("169.254.1.1")]
    [InlineData("169.254.1.0/24")]
    [InlineData("172.15.255.254")]
    [InlineData("172.15.255.0/24")]
    [InlineData("172.32.0.1")]
    [InlineData("172.32.0.0/24")]
    [InlineData("192.167.1.1")]
    [InlineData("192.169.1.1")]
    [InlineData("8.8.8.8")]
    [InlineData("203.0.113.0/24")]
    [InlineData("224.0.0.0/24")]
    [InlineData("255.255.255.255")]
    [InlineData("192.168.10.88,8.8.8.8")]
    public void IsValid_RejectsNonRfc1918PeerAddresses(string allowlist)
    {
        Assert.False(PeerAllowlist.IsValid(allowlist, LocalLanIp));
    }

    [Fact]
    public void IsValid_RejectsNullOrNonRfc1918LocalAddress()
    {
        Assert.False(PeerAllowlist.IsValid("192.168.10.88", null!));

        var invalidLocalAddresses = new[]
        {
            IPAddress.Loopback,
            IPAddress.IPv6Loopback,
            IPAddress.Any,
            IPAddress.IPv6Any,
            IPAddress.Parse("8.8.8.8"),
            IPAddress.Parse("100.64.0.1"),
            IPAddress.Parse("169.254.1.1"),
            IPAddress.Parse("172.15.255.254"),
            IPAddress.Parse("172.32.0.1"),
            IPAddress.Parse("fd00::1"),
            LocalLanIp.MapToIPv6(),
        };

        foreach (var badLocal in invalidLocalAddresses)
        {
            Assert.False(PeerAllowlist.IsValid("192.168.10.88", badLocal));
        }
    }

    [Theory]
    [InlineData("10.0.0.0/0")]
    [InlineData("10.0.0.0/8")]
    [InlineData("172.16.0.0/12")]
    [InlineData("192.168.0.0/16")]
    [InlineData("192.168.16.0/20")]
    [InlineData("192.168.20.0/22")]
    [InlineData("192.168.20.0/23")]
    [InlineData("192.168.20.0/33")]
    [InlineData("192.168.20.0/64")]
    public void IsValid_RejectsTooBroadOrInvalidPrefixLength(string allowlist)
    {
        Assert.False(PeerAllowlist.IsValid(allowlist, LocalLanIp));
    }

    [Theory]
    [InlineData("192.168.20.1/24")]
    [InlineData("192.168.20.255/24")]
    [InlineData("192.168.20.64/25")]
    [InlineData("192.168.20.129/25")]
    [InlineData("10.1.2.32/26")]
    [InlineData("10.1.2.65/26")]
    [InlineData("172.16.5.241/28")]
    [InlineData("192.168.10.89/31")]
    [InlineData("192.168.10.88,192.168.20.1/24")]
    public void IsValid_RejectsNonCanonicalNetworkAddress(string allowlist)
    {
        Assert.False(PeerAllowlist.IsValid(allowlist, LocalLanIp));
    }

    [Theory]
    [InlineData("192.168.10.25")]
    [InlineData("192.168.10.25/32")]
    [InlineData("192.168.10.24/31")]
    [InlineData("192.168.10.24/30")]
    [InlineData("192.168.10.16/28")]
    [InlineData("192.168.10.0/25")]
    [InlineData("192.168.10.0/24")]
    [InlineData("192.168.10.88,192.168.10.0/24")]
    [InlineData("10.20.30.0/24,192.168.10.25")]
    public void IsValid_RejectsAllowlistContainingLocalListenAddress(string allowlist)
    {
        Assert.False(PeerAllowlist.IsValid(allowlist, LocalLanIp));
    }

    [Fact]
    public void McpNetworkPolicy_AllowedPeerIpv4_EnforcesMutualExclusionStrictLanHttpsAndFailClosed()
    {
        var clock = new TestTimeProvider(BaseTime);
        var remoteLanIp = IPAddress.Parse("192.168.10.88");
        IReadOnlyCollection<IPAddress> assignedLocalIps = [LocalLanIp];

        using var lanCert = CreateInMemoryTestCertificate(LocalLanIp, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        using var loopbackCert = CreateInMemoryTestCertificate(IPAddress.Loopback, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        using var expiredLanCert = CreateInMemoryTestCertificate(LocalLanIp, BaseTime.AddDays(-5), BaseTime.AddDays(-1));

        // 1. Valid LAN HTTPS with AllowedPeerIpv4
        var policy = McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = LocalLanIp,
                AllowedPeerIpv4 = "192.168.10.88, 192.168.10.128/25, 10.20.30.0/24",
                ServerCertificate = lanCert,
            },
            clock,
            () => assignedLocalIps);

        Assert.False(policy.IsLoopback);
        Assert.True(policy.UseTls);
        Assert.Equal(LocalLanIp, policy.ListenAddress);
        Assert.Null(policy.AllowedRemoteAddress);
        Assert.Equal("https://192.168.10.25:8443/mcp", policy.FormatEndpoint(8443));

        // 2. Mutual exclusion: setting both AllowedRemoteAddress and AllowedPeerIpv4 must fail closed
        Assert.Throws<ArgumentException>(() => McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = LocalLanIp,
                AllowedRemoteAddress = remoteLanIp,
                AllowedPeerIpv4 = "192.168.10.128/25",
                ServerCertificate = lanCert,
            },
            clock,
            () => assignedLocalIps));

        Assert.Throws<ArgumentException>(() => McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = LocalLanIp,
                AllowedRemoteAddress = remoteLanIp,
                AllowedPeerIpv4 = string.Empty,
                ServerCertificate = lanCert,
            },
            clock,
            () => assignedLocalIps));

        // 3. Loopback with AllowedPeerIpv4 must fail closed (both HTTP and HTTPS loopback, IPv4 and IPv6)
        Assert.Throws<ArgumentException>(() => McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = IPAddress.Loopback,
                AllowedPeerIpv4 = "192.168.10.88",
            },
            clock));

        Assert.Throws<ArgumentException>(() => McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = IPAddress.Loopback,
                AllowedPeerIpv4 = "192.168.10.88",
                ServerCertificate = loopbackCert,
            },
            clock));

        Assert.Throws<ArgumentException>(() => McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = IPAddress.IPv6Loopback,
                AllowedPeerIpv4 = "192.168.10.88",
            },
            clock));

        Assert.Throws<ArgumentException>(() => McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = IPAddress.Loopback,
                AllowedPeerIpv4 = string.Empty,
            },
            clock));

        // 4. No new plaintext mode: LAN with AllowedPeerIpv4 MUST require valid HTTPS ServerCertificate
        Assert.Throws<ArgumentException>(() => McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = LocalLanIp,
                AllowedPeerIpv4 = "192.168.10.88",
                ServerCertificate = null,
            },
            clock,
            () => assignedLocalIps));

        Assert.Throws<ArgumentException>(() => McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = LocalLanIp,
                AllowedPeerIpv4 = "192.168.10.88",
                ServerCertificate = expiredLanCert,
            },
            clock,
            () => assignedLocalIps));

        // 5. Unassigned or non-RFC1918 ListenAddress with AllowedPeerIpv4 must fail closed
        var unassignedLan = IPAddress.Parse("192.168.99.10");
        using var unassignedCert = CreateInMemoryTestCertificate(unassignedLan, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        Assert.Throws<ArgumentException>(() => McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = unassignedLan,
                AllowedPeerIpv4 = "192.168.10.88",
                ServerCertificate = unassignedCert,
            },
            clock,
            () => assignedLocalIps));

        using var anyCert = CreateInMemoryTestCertificate(IPAddress.Any, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        Assert.Throws<ArgumentException>(() => McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = IPAddress.Any,
                AllowedPeerIpv4 = "192.168.10.88",
                ServerCertificate = anyCert,
            },
            clock,
            () => [IPAddress.Any, LocalLanIp]));

        // 6. Invalid AllowedPeerIpv4 fails closed and does NOT echo untrusted input in exception message
        const string secretBadInput = "SECRET_OBFUSCATED_INPUT_192.168.10.0/24";
        var ex = Assert.Throws<ArgumentException>(() => McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = LocalLanIp,
                AllowedPeerIpv4 = secretBadInput,
                ServerCertificate = lanCert,
            },
            clock,
            () => assignedLocalIps));
        Assert.DoesNotContain(secretBadInput, ex.Message, StringComparison.Ordinal);

        // 7. Existing single AllowedRemoteAddress and default loopback behaviors remain unchanged
        var defaultLoopback = McpNetworkPolicy.ValidateAndCreate(new McpHostOptions(), clock);
        Assert.True(defaultLoopback.IsLoopback);
        Assert.False(defaultLoopback.UseTls);
        Assert.Equal(IPAddress.Loopback, defaultLoopback.ListenAddress);

        var singleRemote = McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = LocalLanIp,
                AllowedRemoteAddress = remoteLanIp,
                ServerCertificate = lanCert,
            },
            clock,
            () => assignedLocalIps);
        Assert.False(singleRemote.IsLoopback);
        Assert.True(singleRemote.UseTls);
        Assert.Equal(remoteLanIp, singleRemote.AllowedRemoteAddress);
        Assert.True(singleRemote.IsRemoteAddressAllowed(remoteLanIp));
        Assert.False(singleRemote.IsRemoteAddressAllowed(IPAddress.Parse("192.168.10.89")));
    }

    [Fact]
    public async Task SecurityGate_AllowedPeerIpv4_MatchesSocketPeer_IgnoresForwardedHeaders_PreservesSelfTest_AndReturnsSafeJson403()
    {
        var clock = new TestTimeProvider(BaseTime);
        var log = new McpRequestLog();

        using var cert = CreateInMemoryTestCertificate(LocalLanIp, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        var policy = McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = LocalLanIp,
                AllowedPeerIpv4 = "192.168.10.88, 192.168.10.128/25, 10.20.30.0/24",
                ServerCertificate = cert,
                RequestLog = log,
            },
            clock,
            () => [LocalLanIp]);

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
            TimeSpan.FromSeconds(5),
            clock,
            limiter,
            gateSemaphore,
            policy,
            log);
        gate.SetBoundPort(8443);

        async Task<(int StatusCode, string? ContentType, string Body, bool ReachedDownstream, IHeaderDictionary Headers)> InvokeAsync(
            IPAddress? remoteIp,
            string hostHeader = "192.168.10.25:8443",
            string[]? selfTestValues = null,
            Dictionary<string, string>? extraHeaders = null,
            byte[]? bodyBytes = null)
        {
            var ctx = new DefaultHttpContext();
            var responseBody = new MemoryStream();
            ctx.Response.Body = responseBody;
            ctx.Connection.RemoteIpAddress = remoteIp;
            ctx.Request.Method = HttpMethods.Post;
            ctx.Request.Path = "/mcp";
            ctx.Features.Get<IHttpRequestFeature>()!.RawTarget = "/mcp";
            ctx.Request.Headers.Host = hostHeader;
            ctx.Request.Headers.Authorization = $"Bearer {token}";

            if (selfTestValues is not null)
            {
                ctx.Request.Headers[McpSelfTest.SelfTestHeaderName] = selfTestValues;
            }

            if (extraHeaders is not null)
            {
                foreach (var kv in extraHeaders)
                {
                    ctx.Request.Headers[kv.Key] = kv.Value;
                }
            }

            if (bodyBytes is not null)
            {
                ctx.Request.Body = new MemoryStream(bodyBytes, writable: false);
                ctx.Request.ContentLength = bodyBytes.Length;
            }

            var reached = false;
            await gate.InvokeAsync(ctx, inner =>
            {
                reached = true;
                inner.Response.StatusCode = StatusCodes.Status200OK;
                return Task.CompletedTask;
            });

            var bodyText = Encoding.UTF8.GetString(responseBody.ToArray());
            return (ctx.Response.StatusCode, ctx.Response.ContentType, bodyText, reached, ctx.Response.Headers);
        }

        // 1. Exact single IP and CIDR boundaries pass
        foreach (var allowedIp in new[]
        {
            "192.168.10.88",
            "192.168.10.128",
            "192.168.10.200",
            "192.168.10.255",
            "10.20.30.0",
            "10.20.30.42",
            "10.20.30.255",
        })
        {
            var res = await InvokeAsync(IPAddress.Parse(allowedIp));
            Assert.Equal(200, res.StatusCode);
            Assert.True(res.ReachedDownstream);
        }

        // 2. Unauthorized IPs (including adjacent off-by-one, IPv4-mapped IPv6, loopback, public, null) -> 403 safe fixed JSON PEER_IP_NOT_ALLOWED
        var disallowedIps = new IPAddress?[]
        {
            IPAddress.Parse("192.168.10.87"),
            IPAddress.Parse("192.168.10.89"),
            IPAddress.Parse("192.168.10.127"),
            IPAddress.Parse("10.20.31.1"),
            IPAddress.Parse("192.168.10.88").MapToIPv6(),
            IPAddress.Loopback,
            IPAddress.IPv6Loopback,
            IPAddress.Parse("8.8.8.8"),
            null,
        };

        foreach (var deniedIp in disallowedIps)
        {
            var res = await InvokeAsync(deniedIp);
            AssertPeerIpNotAllowed403(res.StatusCode, res.ContentType, res.Body, res.ReachedDownstream, res.Headers, deniedIp?.ToString(), token);
            var lastLog = log.Snapshot()[^1];
            Assert.Equal(403, lastLog.StatusCode);
            Assert.Equal(McpRequestReasons.RemoteIpDenied, lastLog.Reason);
            Assert.False(lastLog.IsSelfTest);
        }

        // 3. Spoofed forwarded headers from unauthorized socket peer MUST NOT bypass allowlist
        var spoofedRes = await InvokeAsync(
            IPAddress.Parse("192.168.10.99"),
            extraHeaders: new Dictionary<string, string>
            {
                ["X-Forwarded-For"] = "192.168.10.88",
                ["Forwarded"] = "for=192.168.10.130",
                ["X-Real-IP"] = "10.20.30.42",
            });
        AssertPeerIpNotAllowed403(spoofedRes.StatusCode, spoofedRes.ContentType, spoofedRes.Body, spoofedRes.ReachedDownstream, spoofedRes.Headers, "192.168.10.99", token);
        Assert.DoesNotContain("192.168.10.88", spoofedRes.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("192.168.10.130", spoofedRes.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("10.20.30.42", spoofedRes.Body, StringComparison.Ordinal);
        Assert.Equal(McpRequestReasons.RemoteIpDenied, log.Snapshot()[^1].Reason);

        // 4. Local ListenAddress self-test restrictions remain strictly enforced under AllowedPeerIpv4
        var initBytes = Encoding.UTF8.GetBytes(McpSelfTest.InitializeRequestBody);
        var toolsCallBytes = Encoding.UTF8.GetBytes("""{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_devices","arguments":{}}}""");

        // 4a. ListenAddress without self-test header -> 403 PEER_IP_NOT_ALLOWED
        var localNoHeader = await InvokeAsync(LocalLanIp, bodyBytes: initBytes);
        AssertPeerIpNotAllowed403(localNoHeader.StatusCode, localNoHeader.ContentType, localNoHeader.Body, localNoHeader.ReachedDownstream, localNoHeader.Headers, LocalLanIp.ToString(), token);
        Assert.Equal(McpRequestReasons.RemoteIpDenied, log.Snapshot()[^1].Reason);
        Assert.False(log.Snapshot()[^1].IsSelfTest);

        // 4b. ListenAddress with exact self-test header + allowed self-test body -> 200 OK, IsSelfTest = true
        var localSelfTestOk = await InvokeAsync(LocalLanIp, selfTestValues: [McpSelfTest.SelfTestHeaderValue], bodyBytes: initBytes);
        Assert.Equal(200, localSelfTestOk.StatusCode);
        Assert.True(localSelfTestOk.ReachedDownstream);
        Assert.True(log.Snapshot()[^1].IsSelfTest);

        // 4c. ListenAddress with self-test header + tools/call body -> 403 PEER_IP_NOT_ALLOWED, never reaches downstream
        var localSelfTestCall = await InvokeAsync(LocalLanIp, selfTestValues: [McpSelfTest.SelfTestHeaderValue], bodyBytes: toolsCallBytes);
        AssertPeerIpNotAllowed403(localSelfTestCall.StatusCode, localSelfTestCall.ContentType, localSelfTestCall.Body, localSelfTestCall.ReachedDownstream, localSelfTestCall.Headers, LocalLanIp.ToString(), token);
        Assert.Equal(McpRequestReasons.RemoteIpDenied, log.Snapshot()[^1].Reason);
        Assert.True(log.Snapshot()[^1].IsSelfTest);

        // 4d. Allowed CIDR peer sending X-DiagSpan-Self-Test: 1 -> normal tools/call succeeds, IsSelfTest remains false
        var peerWithSelfTestHeader = await InvokeAsync(
            IPAddress.Parse("192.168.10.130"),
            selfTestValues: [McpSelfTest.SelfTestHeaderValue],
            bodyBytes: toolsCallBytes);
        Assert.Equal(200, peerWithSelfTestHeader.StatusCode);
        Assert.True(peerWithSelfTestHeader.ReachedDownstream);
        Assert.False(log.Snapshot()[^1].IsSelfTest);

        // 5. Host rejection is distinct from PEER_IP_NOT_ALLOWED and keeps host_rejected reason
        var badHostRes = await InvokeAsync(IPAddress.Parse("192.168.10.88"), hostHeader: "localhost:8443");
        Assert.Equal(403, badHostRes.StatusCode);
        Assert.False(badHostRes.ReachedDownstream);
        Assert.DoesNotContain("PEER_IP_NOT_ALLOWED", badHostRes.Body, StringComparison.Ordinal);
        Assert.Equal(McpRequestReasons.HostRejected, log.Snapshot()[^1].Reason);
    }

    [Fact]
    public async Task SecurityGate_SingleAllowedRemoteAddressAndLoopback_AlsoReturnSafeJsonPeerIpNotAllowedOn403()
    {
        var clock = new TestTimeProvider(BaseTime);
        var remoteLanIp = IPAddress.Parse("192.168.10.88");
        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var tokenSha256 = SHA256.HashData(Encoding.UTF8.GetBytes(token));

        using var cert = CreateInMemoryTestCertificate(LocalLanIp, BaseTime.AddMinutes(-5), BaseTime.AddHours(1));
        var singlePolicy = McpNetworkPolicy.ValidateAndCreate(
            new McpHostOptions
            {
                ListenAddress = LocalLanIp,
                AllowedRemoteAddress = remoteLanIp,
                ServerCertificate = cert,
            },
            clock,
            () => [LocalLanIp]);

        var singleLog = new McpRequestLog();
        using var limiter1 = new FixedWindowRateLimiter(new FixedWindowRateLimiterOptions { PermitLimit = 50, Window = TimeSpan.FromMinutes(1) });
        using var sem1 = new SemaphoreSlim(4, 4);
        var singleGate = new McpSecurityGate(tokenSha256, 64 * 1024, TimeSpan.FromSeconds(5), clock, limiter1, sem1, singlePolicy, singleLog);
        singleGate.SetBoundPort(8443);

        var ctx1 = new DefaultHttpContext();
        var body1 = new MemoryStream();
        ctx1.Response.Body = body1;
        ctx1.Connection.RemoteIpAddress = IPAddress.Parse("192.168.10.99");
        ctx1.Request.Method = HttpMethods.Post;
        ctx1.Request.Path = "/mcp";
        ctx1.Features.Get<IHttpRequestFeature>()!.RawTarget = "/mcp";
        ctx1.Request.Headers.Host = "192.168.10.25:8443";
        ctx1.Request.Headers.Authorization = $"Bearer {token}";

        var reached1 = false;
        await singleGate.InvokeAsync(ctx1, _ => { reached1 = true; return Task.CompletedTask; });
        var bodyText1 = Encoding.UTF8.GetString(body1.ToArray());
        AssertPeerIpNotAllowed403(ctx1.Response.StatusCode, ctx1.Response.ContentType, bodyText1, reached1, ctx1.Response.Headers, "192.168.10.99", token);
        Assert.Equal(McpRequestReasons.RemoteIpDenied, singleLog.Snapshot()[^1].Reason);

        // Loopback mode rejecting non-loopback peer
        var loopbackPolicy = McpNetworkPolicy.ValidateAndCreate(new McpHostOptions(), clock);
        var loopbackLog = new McpRequestLog();
        using var limiter2 = new FixedWindowRateLimiter(new FixedWindowRateLimiterOptions { PermitLimit = 50, Window = TimeSpan.FromMinutes(1) });
        using var sem2 = new SemaphoreSlim(4, 4);
        var loopbackGate = new McpSecurityGate(tokenSha256, 64 * 1024, TimeSpan.FromSeconds(5), clock, limiter2, sem2, loopbackPolicy, loopbackLog);
        loopbackGate.SetBoundPort(8080);

        var ctx2 = new DefaultHttpContext();
        var body2 = new MemoryStream();
        ctx2.Response.Body = body2;
        ctx2.Connection.RemoteIpAddress = IPAddress.Parse("192.168.10.99");
        ctx2.Request.Method = HttpMethods.Post;
        ctx2.Request.Path = "/mcp";
        ctx2.Features.Get<IHttpRequestFeature>()!.RawTarget = "/mcp";
        ctx2.Request.Headers.Host = "127.0.0.1:8080";
        ctx2.Request.Headers.Authorization = $"Bearer {token}";

        var reached2 = false;
        await loopbackGate.InvokeAsync(ctx2, _ => { reached2 = true; return Task.CompletedTask; });
        var bodyText2 = Encoding.UTF8.GetString(body2.ToArray());
        AssertPeerIpNotAllowed403(ctx2.Response.StatusCode, ctx2.Response.ContentType, bodyText2, reached2, ctx2.Response.Headers, "192.168.10.99", token);
        Assert.Equal(McpRequestReasons.RemoteIpDenied, loopbackLog.Snapshot()[^1].Reason);
    }

    private static void AssertPeerIpNotAllowed403(
        int statusCode,
        string? contentType,
        string body,
        bool reachedDownstream,
        IHeaderDictionary headers,
        string? deniedIp,
        string token)
    {
        Assert.Equal(403, statusCode);
        Assert.False(reachedDownstream);
        Assert.NotNull(contentType);
        Assert.StartsWith("application/json", contentType, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("no-store", headers.CacheControl.ToString());
        Assert.Equal("nosniff", headers.XContentTypeOptions.ToString());

        using var doc = JsonDocument.Parse(body);
        Assert.Equal(JsonValueKind.Object, doc.RootElement.ValueKind);
        Assert.True(doc.RootElement.TryGetProperty("error", out var errorProp));
        Assert.Equal("PEER_IP_NOT_ALLOWED", errorProp.GetString());

        // Safe fixed JSON must never reflect untrusted inputs, IPs, or secrets.
        Assert.DoesNotContain("192.168.10.25", body, StringComparison.Ordinal);
        Assert.DoesNotContain(token, body, StringComparison.Ordinal);
        if (!string.IsNullOrEmpty(deniedIp))
        {
            Assert.DoesNotContain(deniedIp, body, StringComparison.Ordinal);
        }
    }

    private static X509Certificate2 CreateInMemoryTestCertificate(
        IPAddress ipSan,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=DiagSpan PeerAllowlist Test",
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
}
