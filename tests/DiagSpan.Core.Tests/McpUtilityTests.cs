using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using DiagSpan.Core.Sessions;
using DiagSpan.Mcp;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class McpUtilityTests
{
    private static readonly Regex UpperHex64Regex = new("^[0-9A-F]{64}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    // =========================================================================
    // McpTokenStore
    // =========================================================================

    [Fact]
    public void TokenStore_RejectsInvalidDirectoryArguments()
    {
        var protector = new TestXorTokenProtector();
        Assert.ThrowsAny<ArgumentException>(() => new McpTokenStore(null!));
        Assert.ThrowsAny<ArgumentException>(() => new McpTokenStore(string.Empty));
        Assert.ThrowsAny<ArgumentException>(() => new McpTokenStore("   "));
        Assert.ThrowsAny<ArgumentException>(() => new McpTokenStore(null!, protector));
        Assert.ThrowsAny<ArgumentException>(() => new McpTokenStore(" ", protector));
        Assert.Throws<ArgumentNullException>(() => new McpTokenStore(Path.Combine(Path.GetTempPath(), "diagspan-null-prot"), null!));
    }

    [Fact]
    public void TokenStore_ExplicitOptIn_DoesNotCreateDirectoryOrFileUntilRequested()
    {
        using var dir = new TempTestDirectory(createNow: false);
        var store = new McpTokenStore(dir.Path, new TestXorTokenProtector());

        Assert.False(Directory.Exists(dir.Path));
        Assert.False(store.Exists);
        Assert.False(Directory.Exists(dir.Path));

        // Forget on absent store is idempotent and does not create directory.
        store.Forget();
        Assert.False(Directory.Exists(dir.Path));
        Assert.False(store.Exists);
    }

    [Fact]
    public void TokenStore_GetOrCreate_Generates64UpperHex_PersistsCiphertext_AndReloadsIdenticalToken()
    {
        using var dir = new TempTestDirectory(createNow: false);
        var protector = new TestXorTokenProtector();
        var store = new McpTokenStore(dir.Path, protector);

        var token1 = store.GetOrCreate();
        Assert.Matches(UpperHex64Regex, token1);
        Assert.True(store.Exists);

        var token2 = store.GetOrCreate();
        Assert.Equal(token1, token2);

        // Fresh store instance reloads same token from disk.
        var reloadedStore = new McpTokenStore(dir.Path, protector);
        Assert.True(reloadedStore.Exists);
        Assert.Equal(token1, reloadedStore.GetOrCreate());

        // Only the persisted ciphertext file exists; no stray temp files; no plaintext on disk.
        var files = Directory.GetFiles(dir.Path);
        Assert.Single(files);
        Assert.DoesNotContain(files, f => f.Contains(".tmp.", StringComparison.Ordinal));

        var rawBytes = File.ReadAllBytes(files[0]);
        var rawAscii = Encoding.Latin1.GetString(rawBytes);
        Assert.DoesNotContain(token1, rawAscii, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TokenStore_Reset_RotatesAtomically_AndForgetDeletesPersistedFile()
    {
        using var dir = new TempTestDirectory(createNow: true);
        var protector = new TestXorTokenProtector();
        var store = new McpTokenStore(dir.Path, protector);

        var token1 = store.GetOrCreate();
        Assert.True(store.Exists);

        store.Reset();
        Assert.True(store.Exists);

        var token2 = store.GetOrCreate();
        Assert.Matches(UpperHex64Regex, token2);
        Assert.NotEqual(token1, token2);
        Assert.Single(Directory.GetFiles(dir.Path));

        store.Forget();
        Assert.False(store.Exists);
        Assert.Empty(Directory.GetFiles(dir.Path));

        // Idempotent second Forget.
        store.Forget();
        Assert.False(store.Exists);

        // Recreate after Forget yields a fresh token.
        var token3 = store.GetOrCreate();
        Assert.Matches(UpperHex64Regex, token3);
        Assert.NotEqual(token2, token3);
        Assert.True(store.Exists);
    }

    [Fact]
    public void TokenStore_RejectsCorruptedTruncatedAndPlaintextFiles_WithoutSilentFallback()
    {
        using var dir = new TempTestDirectory(createNow: true);
        var protector = new TestXorTokenProtector();
        var store = new McpTokenStore(dir.Path, protector);

        var original = store.GetOrCreate();
        var tokenFile = Assert.Single(Directory.GetFiles(dir.Path));

        // 1. Empty file -> rejected, not overwritten.
        File.WriteAllBytes(tokenFile, Array.Empty<byte>());
        var emptyEx = Assert.Throws<InvalidDataException>(() => store.GetOrCreate());
        Assert.DoesNotContain(original, emptyEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(File.ReadAllBytes(tokenFile));

        // 2. Plaintext 64-char hex dropped directly on disk -> rejected, never silently accepted.
        var fakePlaintextToken = new string('A', 64);
        File.WriteAllText(tokenFile, fakePlaintextToken, Encoding.UTF8);
        var plainEx = Assert.Throws<InvalidDataException>(() => store.GetOrCreate());
        Assert.DoesNotContain(fakePlaintextToken, plainEx.Message, StringComparison.OrdinalIgnoreCase);

        // 3. Corrupted ciphertext with valid header -> decryption error, no secret leakage.
        var throwingProtector = new FailingUnprotectTokenProtector();
        var storeWithFailingUnprotect = new McpTokenStore(dir.Path, throwingProtector);
        storeWithFailingUnprotect.Reset();
        var cryptoEx = Assert.Throws<CryptographicException>(() => storeWithFailingUnprotect.GetOrCreate());
        Assert.DoesNotContain("SENSITIVE_INNER_SECRET", cryptoEx.Message, StringComparison.Ordinal);

        // 4. Decrypted payload is not valid 64 uppercase hex -> rejected without leaking payload.
        var badPayloadProtector = new FixedPayloadTokenProtector("lowercase_bad_secret_payload_0123456789abcdef");
        var storeWithBadPayload = new McpTokenStore(dir.Path, badPayloadProtector);
        storeWithBadPayload.Reset();
        var payloadEx = Assert.Throws<InvalidDataException>(() => storeWithBadPayload.GetOrCreate());
        Assert.DoesNotContain("lowercase_bad_secret_payload", payloadEx.Message, StringComparison.OrdinalIgnoreCase);

        // 5. Explicit Reset recovers from corruption; Forget removes corrupted file.
        store.Reset();
        var recovered = store.GetOrCreate();
        Assert.Matches(UpperHex64Regex, recovered);

        File.WriteAllBytes(tokenFile, [0x01, 0x02, 0x03]);
        store.Forget();
        Assert.False(store.Exists);
    }

    [Fact]
    public void TokenStore_RejectsPassthroughPlaintextProtector_NoSilentDowngrade()
    {
        using var dir = new TempTestDirectory(createNow: true);
        var store = new McpTokenStore(dir.Path, new PassthroughPlaintextProtector());

        Assert.Throws<CryptographicException>(() => store.GetOrCreate());
        Assert.False(store.Exists);
        Assert.Empty(Directory.GetFiles(dir.Path));

        Assert.Throws<CryptographicException>(() => store.Reset());
        Assert.False(store.Exists);
    }

    [Fact]
    public void TokenStore_DefaultConstructor_UsesWindowsDpapiOrFailsClosedOnNonWindows()
    {
        using var dir = new TempTestDirectory(createNow: false);
        var store = new McpTokenStore(dir.Path);

        Assert.False(store.Exists);

        if (OperatingSystem.IsWindows())
        {
            var token1 = store.GetOrCreate();
            Assert.Matches(UpperHex64Regex, token1);
            Assert.True(store.Exists);

            var reloaded = new McpTokenStore(dir.Path);
            Assert.Equal(token1, reloaded.GetOrCreate());

            var tokenFile = Assert.Single(Directory.GetFiles(dir.Path));
            var rawBytes = File.ReadAllBytes(tokenFile);
            Assert.DoesNotContain(token1, Encoding.Latin1.GetString(rawBytes), StringComparison.OrdinalIgnoreCase);

            // Corrupt DPAPI ciphertext -> fails closed.
            rawBytes[^1] ^= 0xFF;
            File.WriteAllBytes(tokenFile, rawBytes);
            Assert.Throws<CryptographicException>(() => reloaded.GetOrCreate());

            store.Reset();
            var token2 = store.GetOrCreate();
            Assert.Matches(UpperHex64Regex, token2);
            Assert.NotEqual(token1, token2);

            store.Forget();
            Assert.False(store.Exists);
        }
        else
        {
            Assert.Throws<PlatformNotSupportedException>(() => store.GetOrCreate());
            Assert.False(store.Exists);
            Assert.False(Directory.Exists(dir.Path));

            Assert.Throws<PlatformNotSupportedException>(() => store.Reset());
            Assert.False(store.Exists);

            store.Forget();
            Assert.False(store.Exists);
        }
    }

    // =========================================================================
    // McpClientConfig
    // =========================================================================

    [Fact]
    public void ClientConfig_Build_WorkBuddy_GeneratesExpectedSchemaAndLiteralTokenPlaceholder()
    {
        var json = McpClientConfig.Build("http://127.0.0.1:18765/mcp", workBuddy: true);

        Assert.Contains("\"Bearer <TOKEN>\"", json, StringComparison.Ordinal);
        Assert.DoesNotContain("\\u003C", json, StringComparison.OrdinalIgnoreCase);

        using var doc = JsonDocument.Parse(json);
        var server = doc.RootElement.GetProperty("mcpServers").GetProperty("DiagSpan");
        Assert.Equal("streamableHttp", server.GetProperty("type").GetString());
        Assert.Equal("http://127.0.0.1:18765/mcp", server.GetProperty("url").GetString());

        var headers = server.GetProperty("headers");
        Assert.Equal("Bearer <TOKEN>", headers.GetProperty("Authorization").GetString());
        Assert.Equal("application/json, text/event-stream", headers.GetProperty("Accept").GetString());
    }

    [Fact]
    public void ClientConfig_Build_Generic_GeneratesHttpTypeAndLiteralTokenPlaceholder()
    {
        var json = McpClientConfig.Build("http://127.0.0.1:18765/mcp", workBuddy: false);

        using var doc = JsonDocument.Parse(json);
        var server = doc.RootElement.GetProperty("mcpServers").GetProperty("DiagSpan");
        Assert.Equal("http", server.GetProperty("type").GetString());
        Assert.Equal("http://127.0.0.1:18765/mcp", server.GetProperty("url").GetString());

        var headers = server.GetProperty("headers");
        Assert.Equal("Bearer <TOKEN>", headers.GetProperty("Authorization").GetString());
        Assert.Equal("application/json, text/event-stream", headers.GetProperty("Accept").GetString());
    }

    [Theory]
    [InlineData("http://127.0.0.1:18765/mcp", "http://127.0.0.1:18765/mcp")]
    [InlineData("http://[::1]:18765/mcp", "http://[::1]:18765/mcp")]
    [InlineData("http://localhost:18765/mcp", "http://localhost:18765/mcp")]
    [InlineData("https://127.0.0.1:8443/mcp", "https://127.0.0.1:8443/mcp")]
    [InlineData("https://10.0.0.5:8443/mcp", "https://10.0.0.5:8443/mcp")]
    [InlineData("https://172.16.0.1:8443/mcp", "https://172.16.0.1:8443/mcp")]
    [InlineData("https://172.31.255.254/mcp", "https://172.31.255.254/mcp")]
    [InlineData("https://192.168.1.10:8443/mcp", "https://192.168.1.10:8443/mcp")]
    public void ClientConfig_Build_AcceptsSafeLoopbackHttpAndExplicitRfc1918Https(string input, string expectedUrl)
    {
        var json = McpClientConfig.Build(input, workBuddy: true);
        using var doc = JsonDocument.Parse(json);
        Assert.Equal(expectedUrl, doc.RootElement.GetProperty("mcpServers").GetProperty("DiagSpan").GetProperty("url").GetString());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("/mcp")]
    [InlineData("ftp://127.0.0.1:18765/mcp")]
    [InlineData("ws://127.0.0.1:18765/mcp")]
    [InlineData("http://192.168.1.10:18765/mcp")]
    [InlineData("http://10.0.0.5:18765/mcp")]
    [InlineData("http://172.16.0.1:18765/mcp")]
    [InlineData("http://example.com:18765/mcp")]
    [InlineData("http://0.0.0.0:18765/mcp")]
    [InlineData("https://example.com/mcp")]
    [InlineData("https://my-lan-host.local:8443/mcp")]
    [InlineData("https://8.8.8.8/mcp")]
    [InlineData("https://169.254.1.1/mcp")]
    [InlineData("https://100.64.0.1/mcp")]
    [InlineData("https://172.15.255.255/mcp")]
    [InlineData("https://172.32.0.0/mcp")]
    [InlineData("https://0.0.0.0/mcp")]
    [InlineData("https://[::ffff:192.168.1.1]/mcp")]
    [InlineData("http://[::ffff:127.0.0.1]:18765/mcp")]
    [InlineData("http://127.1:18765/mcp")]
    [InlineData("http://0177.0.0.1:18765/mcp")]
    [InlineData("http://2130706433:18765/mcp")]
    [InlineData("http://127.0.0.1:18765/")]
    [InlineData("http://127.0.0.1:18765/mcp/")]
    [InlineData("http://127.0.0.1:18765/MCP")]
    [InlineData("http://127.0.0.1:18765/sse")]
    [InlineData("http://127.0.0.1:18765/a/../mcp")]
    [InlineData("http://127.0.0.1:18765/%6dcp")]
    [InlineData("http://user:secretpass@127.0.0.1:18765/mcp")]
    [InlineData("http://@127.0.0.1:18765/mcp")]
    [InlineData("http://127.0.0.1:18765/mcp?token=secret")]
    [InlineData("http://127.0.0.1:18765/mcp?")]
    [InlineData("http://127.0.0.1:18765/mcp#frag")]
    [InlineData("http://127.0.0.1:18765/mcp#")]
    [InlineData("http://127.0.0.1:0/mcp")]
    [InlineData(" http://127.0.0.1:18765/mcp")]
    [InlineData("http://127.0.0.1:18765/mcp\r\n")]
    [InlineData("http://127.0.0.1:18765\\mcp")]
    public void ClientConfig_Build_RejectsUnsafeUrlsWithoutLeakingInput(string? badEndpoint)
    {
        var ex = Assert.ThrowsAny<ArgumentException>(() => McpClientConfig.Build(badEndpoint!, workBuddy: true));
        Assert.DoesNotContain("secretpass", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("token=secret", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    // =========================================================================
    // McpSelfTest (Real McpHost + Synthetic Loopback Servers)
    // =========================================================================

    [Fact]
    public async Task SelfTest_AgainstRealMcpHost_Succeeds_AndNeverReadsDevicesOrCallsTools()
    {
        var sessionsReadCount = 0;
        await using var host = new McpHost(
            () =>
            {
                Interlocked.Increment(ref sessionsReadCount);
                return Array.Empty<DeviceSessionSnapshot>();
            },
            new McpHostOptions { Port = 0 });

        await host.StartAsync();

        var result = await McpSelfTest.RunAsync(host.Endpoint!, host.Token!);

        Assert.True(result.Success, $"Expected success, got stage={result.Stage}, status={result.StatusCode}, reason={result.Reason}");
        Assert.Equal("completed", result.Stage);
        Assert.Equal(200, result.StatusCode);
        Assert.Equal("ok", result.Reason);
        Assert.Equal(0, Volatile.Read(ref sessionsReadCount));
    }

    [Fact]
    public async Task SelfTest_AgainstRealMcpHost_WrongToken_FailsAtInitializeWithSafeReason()
    {
        await using var host = new McpHost(
            () => Array.Empty<DeviceSessionSnapshot>(),
            new McpHostOptions { Port = 0 });

        await host.StartAsync();

        const string wrongToken = "WRONG_SECRET_TOKEN_0123456789ABCDEF0123456789ABCDEF0123456789ABCD";
        var result = await McpSelfTest.RunAsync(host.Endpoint!, wrongToken);

        Assert.False(result.Success);
        Assert.Equal("initialize", result.Stage);
        Assert.Equal(401, result.StatusCode);
        Assert.Equal("unauthorized", result.Reason);
        Assert.DoesNotContain(wrongToken, result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task SelfTest_RejectsInvalidEndpointAndToken_BeforeAnyNetworkCall()
    {
        var badUrl = await McpSelfTest.RunAsync("http://192.168.1.10:18765/mcp", "VALID_TOKEN_1234");
        Assert.False(badUrl.Success);
        Assert.Equal("validate", badUrl.Stage);
        Assert.Equal(0, badUrl.StatusCode);
        Assert.Equal("invalid_endpoint", badUrl.Reason);

        var badPath = await McpSelfTest.RunAsync("http://127.0.0.1:18765/other", "VALID_TOKEN_1234");
        Assert.False(badPath.Success);
        Assert.Equal("validate", badPath.Stage);
        Assert.Equal("invalid_endpoint", badPath.Reason);

        var badTokenEmpty = await McpSelfTest.RunAsync("http://127.0.0.1:18765/mcp", "   ");
        Assert.False(badTokenEmpty.Success);
        Assert.Equal("validate", badTokenEmpty.Stage);
        Assert.Equal(0, badTokenEmpty.StatusCode);
        Assert.Equal("invalid_token", badTokenEmpty.Reason);

        var badTokenHeaderInjection = await McpSelfTest.RunAsync("http://127.0.0.1:18765/mcp", "abc\r\nX-Injected: 1");
        Assert.False(badTokenHeaderInjection.Success);
        Assert.Equal("validate", badTokenHeaderInjection.Stage);
        Assert.Equal("invalid_token", badTokenHeaderInjection.Reason);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SelfTest_SyntheticLoopback_ValidatesExactSequence_ForBothJsonAndSse(bool useSse)
    {
        const string expectedToken = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
        var recordedCalls = new ConcurrentQueue<(bool HasAuth, string? Method, string?[] SelfTestHeaders)>();

        await using var server = await SyntheticLoopbackServer.StartHttpAsync(async context =>
        {
            var hasAuth = context.Request.Headers.TryGetValue("Authorization", out var authValues)
                && authValues.Count == 1
                && string.Equals(authValues[0], $"Bearer {expectedToken}", StringComparison.Ordinal);

            var selfTestHeaders = context.Request.Headers.TryGetValue("X-DiagSpan-Self-Test", out var markerValues)
                ? markerValues.ToArray()
                : Array.Empty<string?>();

            using var reader = new StreamReader(context.Request.Body, Encoding.UTF8);
            var body = await reader.ReadToEndAsync();
            string? method = null;
            if (!string.IsNullOrWhiteSpace(body))
            {
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.TryGetProperty("method", out var m))
                {
                    method = m.GetString();
                }
            }

            recordedCalls.Enqueue((hasAuth, method, selfTestHeaders));

            if (!hasAuth)
            {
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                return;
            }

            if (method == "initialize")
            {
                var payload = """{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"DiagSpan","version":"0.2.0"}}}""";
                await WriteJsonOrSseAsync(context.Response, payload, useSse);
                return;
            }

            if (method == "notifications/initialized")
            {
                context.Response.StatusCode = StatusCodes.Status202Accepted;
                return;
            }

            if (method == "tools/list")
            {
                var payload = """{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"list_devices","inputSchema":{"type":"object"}},{"name":"get_overview","inputSchema":{"type":"object"}},{"name":"get_network_diagnostics","inputSchema":{"type":"object"}},{"name":"get_system_diagnostics","inputSchema":{"type":"object"}},{"name":"get_events","inputSchema":{"type":"object"}},{"name":"refresh_snapshot","inputSchema":{"type":"object"}},{"name":"get_refresh_status","inputSchema":{"type":"object"}},{"name":"run_connectivity_test","inputSchema":{"type":"object"}},{"name":"get_request_logs","inputSchema":{"type":"object"}},{"name":"get_request_detail","inputSchema":{"type":"object"}}]}}""";
                await WriteJsonOrSseAsync(context.Response, payload, useSse);
                return;
            }

            context.Response.StatusCode = StatusCodes.Status400BadRequest;
        });

        var result = await McpSelfTest.RunAsync(server.Endpoint, expectedToken);

        Assert.True(result.Success, $"Expected success, got stage={result.Stage}, status={result.StatusCode}, reason={result.Reason}");
        Assert.Equal("completed", result.Stage);
        Assert.Equal(200, result.StatusCode);
        Assert.Equal("ok", result.Reason);

        var calls = recordedCalls.ToArray();
        Assert.Equal(4, calls.Length);
        Assert.All(calls, call => Assert.Equal("1", Assert.Single(call.SelfTestHeaders)));
        Assert.False(calls[0].HasAuth);
        Assert.True(calls[1].HasAuth);
        Assert.Equal("initialize", calls[1].Method);
        Assert.True(calls[2].HasAuth);
        Assert.Equal("notifications/initialized", calls[2].Method);
        Assert.True(calls[3].HasAuth);
        Assert.Equal("tools/list", calls[3].Method);
        Assert.DoesNotContain(calls, c => string.Equals(c.Method, "tools/call", StringComparison.Ordinal));
    }

    [Fact]
    public async Task SelfTest_MarkerHeader_IsPresentOnUnauthenticatedProbeAndNeverBypassesAuth()
    {
        var seenMarkers = new ConcurrentQueue<string?[]>();
        await using var server = await SyntheticLoopbackServer.StartHttpAsync(context =>
        {
            var marker = context.Request.Headers.TryGetValue("X-DiagSpan-Self-Test", out var values)
                ? values.ToArray()
                : Array.Empty<string?>();
            seenMarkers.Enqueue(marker);

            // Simulate a buggy server that bypasses auth whenever the self-test marker is present:
            // McpSelfTest MUST reject this at unauthenticated_probe (must still expect 401).
            if (marker.SequenceEqual(["1"]))
            {
                context.Response.StatusCode = StatusCodes.Status200OK;
                return Task.CompletedTask;
            }

            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return Task.CompletedTask;
        });

        var result = await McpSelfTest.RunAsync(server.Endpoint, "TEST_TOKEN_MARKER_CHECK");
        var recorded = seenMarkers.ToArray();
        Assert.Single(recorded);
        Assert.Equal("1", Assert.Single(recorded[0]));
        Assert.False(result.Success);
        Assert.Equal("unauthenticated_probe", result.Stage);
        Assert.Equal(200, result.StatusCode);
        Assert.Equal("expected_unauthorized", result.Reason);
    }

    [Fact]
    public async Task SelfTest_SyntheticLoopback_FailsWhenUnauthenticatedProbeDoesNotReturn401()
    {
        await using var server = await SyntheticLoopbackServer.StartHttpAsync(context =>
        {
            context.Response.StatusCode = StatusCodes.Status200OK;
            return Task.CompletedTask;
        });

        var result = await McpSelfTest.RunAsync(server.Endpoint, "TEST_TOKEN_123456");
        Assert.False(result.Success);
        Assert.Equal("unauthenticated_probe", result.Stage);
        Assert.Equal(200, result.StatusCode);
        Assert.Equal("expected_unauthorized", result.Reason);
    }

    [Fact]
    public async Task SelfTest_SyntheticLoopback_DoesNotFollowRedirects()
    {
        var redirectedHit = 0;
        await using var server = await SyntheticLoopbackServer.StartHttpAsync(context =>
        {
            if (context.Request.Path == "/redirected")
            {
                Interlocked.Increment(ref redirectedHit);
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                return Task.CompletedTask;
            }

            context.Response.StatusCode = StatusCodes.Status302Found;
            context.Response.Headers.Location = "/redirected";
            return Task.CompletedTask;
        });

        var result = await McpSelfTest.RunAsync(server.Endpoint, "TEST_TOKEN_123456");
        Assert.False(result.Success);
        Assert.Equal("unauthenticated_probe", result.Stage);
        Assert.Equal(302, result.StatusCode);
        Assert.Equal("redirect_not_allowed", result.Reason);
        Assert.Equal(0, Volatile.Read(ref redirectedHit));
    }

    [Fact]
    public async Task SelfTest_SyntheticLoopbackHttps_DoesNotSkipCertificateValidation()
    {
        using var cert = CreateEphemeralSelfSignedLoopbackCert();
        var expectedCertBytes = cert.RawData;

        await using var server = await SyntheticLoopbackServer.StartHttpsAsync(cert, context =>
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return Task.CompletedTask;
        });

        // Positive control: a test-only client strictly pinning this exact temporary certificate's
        // raw bytes must complete the TLS handshake and receive HTTP 401 from the same server,
        // ruling out server-side private-key / Schannel handshake failures causing a false positive.
        using (var pinnedHandler = new SocketsHttpHandler
        {
            UseProxy = false,
            Proxy = null,
            AllowAutoRedirect = false,
            UseCookies = false,
            SslOptions =
            {
                RemoteCertificateValidationCallback = (_, peerCert, _, _) =>
                    peerCert is not null && CryptographicOperations.FixedTimeEquals(peerCert.GetRawCertData(), expectedCertBytes),
            },
        })
        using (var pinnedClient = new HttpClient(pinnedHandler, disposeHandler: false))
        using (var probeReq = new HttpRequestMessage(HttpMethod.Post, server.Endpoint)
        {
            Content = new StringContent("{}", Encoding.UTF8, "application/json"),
        })
        using (var pinnedResponse = await pinnedClient.SendAsync(probeReq))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, pinnedResponse.StatusCode);
        }

        // Negative control: McpSelfTest uses default certificate validation and must fail with tls_error.
        var result = await McpSelfTest.RunAsync(server.Endpoint, "TEST_TOKEN_123456");
        Assert.False(result.Success);
        Assert.Equal("unauthenticated_probe", result.Stage);
        Assert.Equal(0, result.StatusCode);
        Assert.Equal("tls_error", result.Reason);
    }

    [Theory]
    [InlineData("""{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"list_devices"}]}}""")]
    [InlineData("""{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"list_devices"},{"name":"get_overview"}]}}""")]
    [InlineData("""{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"list_devices"},{"name":"get_overview"},{"name":"run_command"}]}}""")]
    [InlineData("""{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"list_devices"},{"name":"list_devices"}]}}""")]
    [InlineData("""{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"list_devices"},{"name":"wrong_tool"}]}}""")]
    [InlineData("""{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"list_devices"},{"name":"get_overview"},{"name":"get_network_diagnostics"},{"name":"get_system_diagnostics"},{"name":"get_events"},{"name":"refresh_snapshot"},{"name":"get_refresh_status"},{"name":"run_connectivity_test"},{"name":"get_request_logs"},{"name":"get_request_detail"},{"name":"run_command"}]}}""")]
    [InlineData("""{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"list_devices"},{"name":"get_overview"},{"name":"get_network_diagnostics"},{"name":"get_system_diagnostics"},{"name":"get_events"},{"name":"refresh_snapshot"},{"name":"get_refresh_status"},{"name":"run_connectivity_test"},{"name":"get_request_logs"},{"name":"list_devices"}]}}""")]
    public async Task SelfTest_SyntheticLoopback_RejectsNonMatchingBuiltInToolSet(string toolsListPayload)
    {
        const string token = "TEST_TOKEN_TOOLS_CHECK";
        await using var server = await SyntheticLoopbackServer.StartHttpAsync(async context =>
        {
            if (!context.Request.Headers.ContainsKey("Authorization"))
            {
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                return;
            }

            using var reader = new StreamReader(context.Request.Body, Encoding.UTF8);
            var body = await reader.ReadToEndAsync();
            using var doc = JsonDocument.Parse(body);
            var method = doc.RootElement.GetProperty("method").GetString();

            if (method == "initialize")
            {
                await WriteJsonOrSseAsync(
                    context.Response,
                    """{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"DiagSpan","version":"0.2.0"}}}""",
                    useSse: false);
            }
            else if (method == "notifications/initialized")
            {
                context.Response.StatusCode = StatusCodes.Status202Accepted;
            }
            else if (method == "tools/list")
            {
                await WriteJsonOrSseAsync(context.Response, toolsListPayload, useSse: false);
            }
        });

        var result = await McpSelfTest.RunAsync(server.Endpoint, token);
        Assert.False(result.Success);
        Assert.Equal("tools_list", result.Stage);
        Assert.Equal(200, result.StatusCode);
        Assert.Equal("unexpected_tools", result.Reason);
    }

    [Theory]
    [InlineData("text/plain", "not json", "unsupported_content_type")]
    [InlineData("application/json", "{not valid json", "invalid_json")]
    [InlineData("text/event-stream", "event: message\ndata: {broken\n\n", "invalid_sse")]
    [InlineData("text/event-stream", ": comment only\n\n", "invalid_sse")]
    [InlineData("application/json", """{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"SECRET_SERVER_INTERNAL_CANARY"}}""", "jsonrpc_error")]
    public async Task SelfTest_SyntheticLoopback_StrictlyValidatesResponseFormatAndWhitelistsReason(
        string contentType,
        string initResponseBody,
        string expectedReason)
    {
        const string token = "TEST_TOKEN_STRICT_PARSE";
        await using var server = await SyntheticLoopbackServer.StartHttpAsync(async context =>
        {
            if (!context.Request.Headers.ContainsKey("Authorization"))
            {
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                return;
            }

            context.Response.StatusCode = StatusCodes.Status200OK;
            context.Response.ContentType = contentType;
            await context.Response.WriteAsync(initResponseBody);
        });

        var result = await McpSelfTest.RunAsync(server.Endpoint, token);
        Assert.False(result.Success);
        Assert.Equal("initialize", result.Stage);
        Assert.Equal(200, result.StatusCode);
        Assert.Equal(expectedReason, result.Reason);
        Assert.DoesNotContain("SECRET_SERVER_INTERNAL_CANARY", result.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SelfTest_HonorsCancellationPromptly()
    {
        // 1. Pre-cancelled token returns immediately without network I/O.
        using var preCanceled = new CancellationTokenSource();
        preCanceled.Cancel();
        var preResult = await McpSelfTest.RunAsync("http://127.0.0.1:18765/mcp", "TEST_TOKEN", preCanceled.Token);
        Assert.False(preResult.Success);
        Assert.Equal("validate", preResult.Stage);
        Assert.Equal(0, preResult.StatusCode);
        Assert.Equal("cancelled", preResult.Reason);

        // 2. Hanging server is interrupted promptly by bounded CancellationToken.
        await using var hangingServer = await SyntheticLoopbackServer.StartHttpAsync(async context =>
        {
            await Task.Delay(TimeSpan.FromSeconds(30), context.RequestAborted);
        });

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var result = await McpSelfTest.RunAsync(hangingServer.Endpoint, "TEST_TOKEN", cts.Token);
        sw.Stop();

        Assert.False(result.Success);
        Assert.Equal("unauthenticated_probe", result.Stage);
        Assert.Equal(0, result.StatusCode);
        Assert.Equal("cancelled", result.Reason);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"Cancellation took too long: {sw.Elapsed}");
    }

    [Fact]
    public async Task SelfTest_SyntheticLoopback_RejectsOversizedResponse()
    {
        const string token = "TEST_TOKEN_OVERSIZED";
        await using var server = await SyntheticLoopbackServer.StartHttpAsync(async context =>
        {
            if (!context.Request.Headers.ContainsKey("Authorization"))
            {
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                return;
            }

            context.Response.StatusCode = StatusCodes.Status200OK;
            context.Response.ContentType = "application/json";
            var oversized = new string('a', 300 * 1024);
            await context.Response.WriteAsync($"{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"pad\":\"{oversized}\"}}}}");
        });

        var result = await McpSelfTest.RunAsync(server.Endpoint, token);
        Assert.False(result.Success);
        Assert.Equal("initialize", result.Stage);
        Assert.Equal(200, result.StatusCode);
        Assert.Equal("response_too_large", result.Reason);
    }

    [Fact]
    public async Task SelfTest_SyntheticLoopback_FailsAtInitializedStageOnUnexpectedStatus()
    {
        const string token = "TEST_TOKEN_INIT_NOTIF_FAIL";
        await using var server = await SyntheticLoopbackServer.StartHttpAsync(async context =>
        {
            if (!context.Request.Headers.ContainsKey("Authorization"))
            {
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                return;
            }

            using var reader = new StreamReader(context.Request.Body, Encoding.UTF8);
            var body = await reader.ReadToEndAsync();
            using var doc = JsonDocument.Parse(body);
            var method = doc.RootElement.GetProperty("method").GetString();

            if (method == "initialize")
            {
                await WriteJsonOrSseAsync(
                    context.Response,
                    """{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"DiagSpan","version":"0.2.0"}}}""",
                    useSse: false);
            }
            else if (method == "notifications/initialized")
            {
                context.Response.StatusCode = StatusCodes.Status500InternalServerError;
            }
        });

        var result = await McpSelfTest.RunAsync(server.Endpoint, token);
        Assert.False(result.Success);
        Assert.Equal("initialized", result.Stage);
        Assert.Equal(500, result.StatusCode);
        Assert.Equal("unexpected_status", result.Reason);
    }

    [Fact]
    public async Task SelfTest_SyntheticLoopback_SupportsMultiEventSseWithCommentsAndMultilineData()
    {
        const string token = "TEST_TOKEN_MULTILINE_SSE";
        await using var server = await SyntheticLoopbackServer.StartHttpAsync(async context =>
        {
            if (!context.Request.Headers.ContainsKey("Authorization"))
            {
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                return;
            }

            using var reader = new StreamReader(context.Request.Body, Encoding.UTF8);
            var body = await reader.ReadToEndAsync();
            using var doc = JsonDocument.Parse(body);
            var method = doc.RootElement.GetProperty("method").GetString();

            if (method == "initialize")
            {
                context.Response.StatusCode = StatusCodes.Status200OK;
                context.Response.ContentType = "text/event-stream; charset=utf-8";
                await context.Response.WriteAsync(
                    ": keepalive\r\n\r\n" +
                    "event: message\r\n" +
                    "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\r\n\r\n" +
                    "event: message\r\n" +
                    "data: {\"jsonrpc\":\"2.0\",\r\n" +
                    "data: \"id\":1,\"result\":{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{},\"serverInfo\":{\"name\":\"DiagSpan\",\"version\":\"0.2.0\"}}}\r\n\r\n");
            }
            else if (method == "notifications/initialized")
            {
                context.Response.StatusCode = StatusCodes.Status202Accepted;
            }
            else if (method == "tools/list")
            {
                await WriteJsonOrSseAsync(
                    context.Response,
                    """{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"get_overview"},{"name":"list_devices"},{"name":"get_network_diagnostics"},{"name":"get_system_diagnostics"},{"name":"get_events"},{"name":"refresh_snapshot"},{"name":"get_refresh_status"},{"name":"run_connectivity_test"},{"name":"get_request_logs"},{"name":"get_request_detail"}]}}""",
                    useSse: true);
            }
        });

        var result = await McpSelfTest.RunAsync(server.Endpoint, token);
        Assert.True(result.Success, $"Expected success, got stage={result.Stage}, status={result.StatusCode}, reason={result.Reason}");
        Assert.Equal("completed", result.Stage);
        Assert.Equal(200, result.StatusCode);
        Assert.Equal("ok", result.Reason);
    }

    [Fact]
    public async Task SelfTest_ClosedLoopbackPort_ReturnsSafeConnectionFailedReason()
    {
        // Reserve and immediately release an ephemeral loopback port to get a closed port.
        using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var closedPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();

        var result = await McpSelfTest.RunAsync($"http://127.0.0.1:{closedPort}/mcp", "TEST_TOKEN_CLOSED_PORT");
        Assert.False(result.Success);
        Assert.Equal("unauthenticated_probe", result.Stage);
        Assert.Equal(0, result.StatusCode);
        Assert.Equal("connection_failed", result.Reason);
    }

    // =========================================================================
    // Test Helpers
    // =========================================================================

    private static async Task WriteJsonOrSseAsync(HttpResponse response, string jsonPayload, bool useSse)
    {
        response.StatusCode = StatusCodes.Status200OK;
        if (useSse)
        {
            response.ContentType = "text/event-stream; charset=utf-8";
            await response.WriteAsync($"event: message\ndata: {jsonPayload}\n\n");
        }
        else
        {
            response.ContentType = "application/json; charset=utf-8";
            await response.WriteAsync(jsonPayload);
        }
    }

    private static X509Certificate2 CreateEphemeralSelfSignedLoopbackCert()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=127.0.0.1", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        using var created = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        var pfx = created.Export(X509ContentType.Pfx);
        return X509CertificateLoader.LoadPkcs12(pfx, null);
    }

    private sealed class TempTestDirectory : IDisposable
    {
        public TempTestDirectory(bool createNow)
        {
            Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"diagspan-mcp-util-test-{Guid.NewGuid():N}");
            if (createNow)
            {
                Directory.CreateDirectory(Path);
            }
        }

        public string Path { get; }

        public void Dispose()
        {
            try
            {
                if (Directory.Exists(Path))
                {
                    Directory.Delete(Path, recursive: true);
                }
            }
            catch
            {
            }
        }
    }

    private sealed class TestXorTokenProtector : IMcpTokenProtector
    {
        private static readonly byte[] Tag = "XOR1"u8.ToArray();

        public byte[] Protect(ReadOnlySpan<byte> plaintext)
        {
            var result = new byte[Tag.Length + plaintext.Length];
            Tag.CopyTo(result, 0);
            for (var i = 0; i < plaintext.Length; i++)
            {
                result[Tag.Length + i] = (byte)(plaintext[i] ^ 0x5A);
            }

            return result;
        }

        public byte[] Unprotect(ReadOnlySpan<byte> ciphertext)
        {
            if (ciphertext.Length <= Tag.Length || !ciphertext[..Tag.Length].SequenceEqual(Tag))
            {
                throw new CryptographicException("Invalid test ciphertext.");
            }

            var result = new byte[ciphertext.Length - Tag.Length];
            for (var i = 0; i < result.Length; i++)
            {
                result[i] = (byte)(ciphertext[Tag.Length + i] ^ 0x5A);
            }

            return result;
        }
    }

    private sealed class FailingUnprotectTokenProtector : IMcpTokenProtector
    {
        public byte[] Protect(ReadOnlySpan<byte> plaintext)
        {
            var copy = new byte[plaintext.Length];
            for (var i = 0; i < plaintext.Length; i++)
            {
                copy[i] = (byte)(plaintext[i] ^ 0xA5);
            }

            return copy;
        }

        public byte[] Unprotect(ReadOnlySpan<byte> ciphertext)
            => throw new CryptographicException("SENSITIVE_INNER_SECRET_DO_NOT_LEAK");
    }

    private sealed class FixedPayloadTokenProtector : IMcpTokenProtector
    {
        private readonly byte[] _returnedPlaintext;

        public FixedPayloadTokenProtector(string returnedPlaintext)
        {
            _returnedPlaintext = Encoding.UTF8.GetBytes(returnedPlaintext);
        }

        public byte[] Protect(ReadOnlySpan<byte> plaintext) => [0xDE, 0xAD, 0xBE, 0xEF];

        public byte[] Unprotect(ReadOnlySpan<byte> ciphertext) => (byte[])_returnedPlaintext.Clone();
    }

    private sealed class PassthroughPlaintextProtector : IMcpTokenProtector
    {
        public byte[] Protect(ReadOnlySpan<byte> plaintext) => plaintext.ToArray();
        public byte[] Unprotect(ReadOnlySpan<byte> ciphertext) => ciphertext.ToArray();
    }

    private sealed class SyntheticLoopbackServer : IAsyncDisposable
    {
        private readonly WebApplication _app;

        private SyntheticLoopbackServer(WebApplication app, string endpoint)
        {
            _app = app;
            Endpoint = endpoint;
        }

        public string Endpoint { get; }

        public static Task<SyntheticLoopbackServer> StartHttpAsync(RequestDelegate handler)
            => StartCoreAsync(cert: null, handler);

        public static Task<SyntheticLoopbackServer> StartHttpsAsync(X509Certificate2 cert, RequestDelegate handler)
            => StartCoreAsync(cert, handler);

        private static async Task<SyntheticLoopbackServer> StartCoreAsync(X509Certificate2? cert, RequestDelegate handler)
        {
            var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
            builder.Logging.ClearProviders();
            builder.Logging.SetMinimumLevel(LogLevel.None);
            builder.WebHost.UseKestrelCore();
            builder.WebHost.ConfigureKestrel(kestrel =>
            {
                kestrel.AddServerHeader = false;
                kestrel.Listen(IPAddress.Loopback, 0, listenOptions =>
                {
                    listenOptions.Protocols = HttpProtocols.Http1;
                    if (cert is not null)
                    {
                        listenOptions.UseHttps(cert);
                    }
                });
            });

            var app = builder.Build();
            app.Run(handler);
            await app.StartAsync();

            var server = app.Services.GetRequiredService<IServer>();
            var address = server.Features.Get<IServerAddressesFeature>()!.Addresses.First();
            var uri = new Uri(address);
            var scheme = cert is null ? "http" : "https";
            return new SyntheticLoopbackServer(app, $"{scheme}://127.0.0.1:{uri.Port}/mcp");
        }

        public async ValueTask DisposeAsync()
        {
            try
            {
                await _app.StopAsync();
            }
            catch
            {
            }

            await _app.DisposeAsync();
        }
    }
}
