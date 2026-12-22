using System.Diagnostics;
using System.Net;
using DiagSpan.Core.Sessions;
using DiagSpan.Mcp;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class McpSelfTestLogTests
{
    [Fact]
    public async Task SelfTest_ValidToken_LogsFourOrderedSelfTestEntriesWithoutReadingDevicesOrLeakingSecrets()
    {
        var deviceReads = 0;
        var requestLog = new McpRequestLog();

        await using var host = new McpHost(
            sessionsProvider: () =>
            {
                Interlocked.Increment(ref deviceReads);
                return Array.Empty<DeviceSessionSnapshot>();
            },
            options: new McpHostOptions
            {
                Port = 0,
                ListenAddress = IPAddress.Loopback,
                RequestLog = requestLog,
            });

        await host.StartAsync();
        Assert.NotNull(host.Endpoint);
        Assert.False(string.IsNullOrWhiteSpace(host.Token));

        var result = await McpSelfTest.RunAsync(host.Endpoint!, host.Token!);

        Assert.True(result.Success);
        Assert.Equal("completed", result.Stage);
        Assert.Equal(200, result.StatusCode);
        Assert.Equal("ok", result.Reason);

        var entries = await WaitForLogCountAsync(requestLog, expectedCount: 4);
        Assert.Equal(4, entries.Count);
        Assert.All(entries, entry => Assert.True(entry.IsSelfTest));

        Assert.Equal(401, entries[0].StatusCode);
        Assert.Equal(McpRequestReasons.MissingToken, entries[0].Reason);

        Assert.Equal(McpRequestOperations.Initialize, entries[1].Operation);
        Assert.Equal(200, entries[1].StatusCode);
        Assert.Equal(McpRequestReasons.Ok, entries[1].Reason);

        Assert.Equal(McpRequestOperations.NotificationsInitialized, entries[2].Operation);
        Assert.Equal(202, entries[2].StatusCode);
        Assert.Equal(McpRequestReasons.Ok, entries[2].Reason);

        Assert.Equal(McpRequestOperations.ToolsList, entries[3].Operation);
        Assert.Equal(200, entries[3].StatusCode);
        Assert.Equal(McpRequestReasons.Ok, entries[3].Reason);

        Assert.Equal(0, Volatile.Read(ref deviceReads));
        AssertNoSecretsInLog(entries, host.Token!);
    }

    [Fact]
    public async Task SelfTest_WrongTokenAndPlainGet_LogInvalidTokenSelfTestAndNonSelfTest405()
    {
        var deviceReads = 0;
        var requestLog = new McpRequestLog();

        await using var host = new McpHost(
            sessionsProvider: () =>
            {
                Interlocked.Increment(ref deviceReads);
                return Array.Empty<DeviceSessionSnapshot>();
            },
            options: new McpHostOptions
            {
                Port = 0,
                ListenAddress = IPAddress.Loopback,
                RequestLog = requestLog,
            });

        await host.StartAsync();
        Assert.NotNull(host.Endpoint);
        Assert.False(string.IsNullOrWhiteSpace(host.Token));

        var wrongToken = string.Equals(host.Token, new string('A', 64), StringComparison.Ordinal)
            ? new string('B', 64)
            : new string('A', 64);

        var badResult = await McpSelfTest.RunAsync(host.Endpoint!, wrongToken);
        Assert.False(badResult.Success);
        Assert.Equal("initialize", badResult.Stage);
        Assert.Equal(401, badResult.StatusCode);
        Assert.Equal("unauthorized", badResult.Reason);

        var afterBadSelfTest = await WaitForLogCountAsync(requestLog, expectedCount: 2);
        Assert.Equal(2, afterBadSelfTest.Count);

        Assert.True(afterBadSelfTest[0].IsSelfTest);
        Assert.Equal(401, afterBadSelfTest[0].StatusCode);
        Assert.Equal(McpRequestReasons.MissingToken, afterBadSelfTest[0].Reason);

        Assert.True(afterBadSelfTest[1].IsSelfTest);
        Assert.Equal(401, afterBadSelfTest[1].StatusCode);
        Assert.Equal(McpRequestReasons.InvalidToken, afterBadSelfTest[1].Reason);

        // Ordinary client GET probe must return 405 with IsSelfTest == false.
        using var handler = new SocketsHttpHandler { UseProxy = false, Proxy = null };
        using var client = new HttpClient(handler);
        using var getResponse = await client.GetAsync(host.Endpoint!);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, getResponse.StatusCode);

        var allEntries = await WaitForLogCountAsync(requestLog, expectedCount: 3);
        Assert.Equal(3, allEntries.Count);

        var getEntry = allEntries[2];
        Assert.False(getEntry.IsSelfTest);
        Assert.Equal(McpRequestOperations.HttpGet, getEntry.Operation);
        Assert.Equal(405, getEntry.StatusCode);
        Assert.Equal(McpRequestReasons.MethodNotAllowed, getEntry.Reason);

        Assert.Equal(0, Volatile.Read(ref deviceReads));
        AssertNoSecretsInLog(allEntries, host.Token!, wrongToken);
    }

    private static async Task<IReadOnlyList<McpRequestEntry>> WaitForLogCountAsync(
        McpRequestLog requestLog,
        int expectedCount)
    {
        var sw = Stopwatch.StartNew();
        IReadOnlyList<McpRequestEntry> snapshot = requestLog.Snapshot();
        while (snapshot.Count < expectedCount && sw.Elapsed < TimeSpan.FromSeconds(2))
        {
            await Task.Delay(10);
            snapshot = requestLog.Snapshot();
        }

        return snapshot;
    }

    private static void AssertNoSecretsInLog(
        IReadOnlyList<McpRequestEntry> entries,
        params string[] secrets)
    {
        foreach (var entry in entries)
        {
            var combined = $"{entry.Operation}|{entry.Reason}|{entry}";
            foreach (var secret in secrets)
            {
                Assert.DoesNotContain(secret, combined, StringComparison.Ordinal);
                if (secret.Length >= 8)
                {
                    Assert.DoesNotContain(secret[..8], combined, StringComparison.Ordinal);
                }
            }
        }
    }
}
