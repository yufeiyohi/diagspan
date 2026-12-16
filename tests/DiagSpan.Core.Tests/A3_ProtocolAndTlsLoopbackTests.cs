using System.Buffers.Binary;
using System.Net;
using System.Text;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Protocol;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Tests.TestSupport;
using DiagSpan.Core.Transport;
using Xunit;

namespace DiagSpan.Core.Tests;

/// <summary>
/// A3: Bounded framing (64 KiB cap before allocation, version/type validation, timeouts),
/// TLS verification before pairing, rejection of wrong-host/expired/untrusted certs,
/// and zero code/overview leakage on failed TLS or authentication.
/// </summary>
public sealed class A3_ProtocolAndTlsLoopbackTests
{
    [Fact]
    public async Task ReadEnvelopeAsync_RejectsOversizedFrameBeforeAllocation()
    {
        var headerOnly = new byte[ProtocolConstants.LengthPrefixBytes];
        BinaryPrimitives.WriteInt32BigEndian(headerOnly, ProtocolConstants.MaxMessageBytes + 1);

        await using var stream = new MemoryStream(headerOnly);

        var ex = await Assert.ThrowsAsync<ProtocolException>(
            () => BoundedMessageFramer.ReadEnvelopeAsync(stream, TimeSpan.FromSeconds(2), CancellationToken.None));

        Assert.Equal(SafeErrorCategory.MessageTooLarge, ex.ErrorCategory);
    }

    [Fact]
    public async Task ReadEnvelopeAsync_RejectsUnknownVersionAndUnknownMessageType()
    {
        const string badVersionJson = """{"Version":99,"Type":1,"Payload":{}}""";
        await using var badVersionStream = BuildRawFrameStream(badVersionJson);
        var badVersionEx = await Assert.ThrowsAsync<ProtocolException>(
            () => BoundedMessageFramer.ReadEnvelopeAsync(badVersionStream, TimeSpan.FromSeconds(2), CancellationToken.None));
        Assert.Equal(SafeErrorCategory.ProtocolViolation, badVersionEx.ErrorCategory);

        const string badTypeJson = """{"Version":1,"Type":999,"Payload":{}}""";
        await using var badTypeStream = BuildRawFrameStream(badTypeJson);
        var badTypeEx = await Assert.ThrowsAsync<ProtocolException>(
            () => BoundedMessageFramer.ReadEnvelopeAsync(badTypeStream, TimeSpan.FromSeconds(2), CancellationToken.None));
        Assert.Equal(SafeErrorCategory.ProtocolViolation, badTypeEx.ErrorCategory);
    }

    [Fact]
    public async Task ReadEnvelopeAsync_TimesOutSafelyOnStalledStream()
    {
        await using var stalledStream = new NeverCompletingReadStream();

        var ex = await Assert.ThrowsAsync<ProtocolException>(
            () => BoundedMessageFramer.ReadEnvelopeAsync(
                stalledStream,
                TimeSpan.FromMilliseconds(100),
                CancellationToken.None));

        Assert.Equal(SafeErrorCategory.Timeout, ex.ErrorCategory);
    }

    [Fact]
    public async Task LoopbackTls_ValidCertAndPairingCode_SucceedsAndDeliversOverview()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ValidLoopbackCert,
            },
            timeProvider: clock);

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var issued = server.PairingCodeStore.IssueCode();
        var collector = new SyntheticOverviewCollector(computerName: "LOOPBACK-PC-01", timeProvider: clock);

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                DeviceId = "dev-synthetic-01",
                ClientVersion = "0.1.0",
                TestCertificateValidationCallback = pki.CreateStrictValidationCallback("127.0.0.1"),
            },
            collector,
            clock);

        var auth = await client.ConnectAndPairAsync(issued.Code);

        Assert.True(auth.Succeeded);
        Assert.NotNull(auth.SessionId);
        Assert.Equal(SessionState.Connected, client.State);
        Assert.Equal(1, collector.InvocationCount);

        var session = server.SessionManager.GetSession(auth.SessionId);
        Assert.NotNull(session);
        Assert.NotNull(session.LatestOverview);
        Assert.Equal("LOOPBACK-PC-01", session.LatestOverview.ComputerName.Value);
    }

    [Theory]
    [InlineData("wrong-host")]
    [InlineData("expired")]
    [InlineData("untrusted")]
    public async Task LoopbackTls_InvalidCertificate_FailsBeforeSendingCodeOrCollectingOverview(string certScenario)
    {
        using var pki = EphemeralTestPki.Create();
        var badCert = certScenario switch
        {
            "wrong-host" => pki.WrongHostCert,
            "expired" => pki.ExpiredCert,
            "untrusted" => pki.UntrustedSelfSignedCert,
            _ => throw new ArgumentOutOfRangeException(nameof(certScenario)),
        };

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = badCert,
            });

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var issued = server.PairingCodeStore.IssueCode();
        var collector = new SyntheticOverviewCollector(computerName: "SHOULD-NOT-COLLECT");

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                DeviceId = "dev-synthetic-bad-tls",
                ClientVersion = "0.1.0",
                TestCertificateValidationCallback = pki.CreateStrictValidationCallback("127.0.0.1"),
            },
            collector);

        var auth = await client.ConnectAndPairAsync(issued.Code);

        Assert.False(auth.Succeeded);
        Assert.Equal(SessionState.Disconnected, client.State);
        Assert.Equal(0, collector.InvocationCount);
        Assert.Equal(0, server.SessionManager.GetOnlineCount());
        Assert.Equal(DiagSpan.Core.Auth.PairingCodeStatus.Active, server.PairingCodeStore.GetStatus(issued.CodeId));
        Assert.DoesNotContain(issued.Code, auth.SafeMessage, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LoopbackTls_InvalidPairingCode_DoesNotCollectOrUploadOverview()
    {
        using var pki = EphemeralTestPki.Create();

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ValidLoopbackCert,
            });

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var collector = new SyntheticOverviewCollector(computerName: "SHOULD-NOT-UPLOAD");
        const string rejectedCode = "INVALID-PAIRING-CODE-SECRET";

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                DeviceId = "dev-synthetic-bad-auth",
                ClientVersion = "0.1.0",
                TestCertificateValidationCallback = pki.CreateStrictValidationCallback("127.0.0.1"),
            },
            collector);

        var auth = await client.ConnectAndPairAsync(rejectedCode);

        Assert.False(auth.Succeeded);
        Assert.Equal(SafeErrorCategory.AuthenticationRejected, auth.ErrorCategory);
        Assert.Equal(0, collector.InvocationCount);
        Assert.Equal(0, server.SessionManager.GetOnlineCount());
        Assert.DoesNotContain(rejectedCode, auth.SafeMessage, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LoopbackTls_OutOfOrderOverviewBeforePairing_RejectedWithoutAffectingHealthySession()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ValidLoopbackCert,
            },
            timeProvider: clock);

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var healthyCode = server.PairingCodeStore.IssueCode();
        var healthyCollector = new SyntheticOverviewCollector(computerName: "HEALTHY-PC", timeProvider: clock);
        await using var healthyClient = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                DeviceId = "dev-healthy-01",
                ClientVersion = "0.1.0",
                TestCertificateValidationCallback = pki.CreateStrictValidationCallback("127.0.0.1"),
            },
            healthyCollector,
            clock);

        var healthyAuth = await healthyClient.ConnectAndPairAsync(healthyCode.Code);
        Assert.True(healthyAuth.Succeeded);

        // Rogue client opens TLS and immediately sends OverviewSnapshot before pairing
        using (var rogueTcp = new System.Net.Sockets.TcpClient())
        {
            await rogueTcp.ConnectAsync(IPAddress.Loopback, server.BoundEndPoint.Port);
            await using var rogueSsl = new System.Net.Security.SslStream(
                rogueTcp.GetStream(),
                leaveInnerStreamOpen: false,
                pki.CreateStrictValidationCallback("127.0.0.1"));
            await rogueSsl.AuthenticateAsClientAsync("127.0.0.1");

            var fakeOverview = await new SyntheticOverviewCollector("ROGUE-PC").CollectAsync("dev-rogue", CancellationToken.None);
            var outOfOrder = BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.OverviewSnapshot,
                new OverviewSnapshotPayload(0, fakeOverview));
            await BoundedMessageFramer.WriteEnvelopeAsync(rogueSsl, outOfOrder, TimeSpan.FromSeconds(5), CancellationToken.None);

            var reply = await BoundedMessageFramer.ReadEnvelopeAsync(rogueSsl, TimeSpan.FromSeconds(5), CancellationToken.None);
            Assert.NotNull(reply);
            Assert.Equal(ProtocolMessageType.ErrorNotice, reply.Type);
            var err = BoundedMessageFramer.DeserializePayload<ErrorNoticePayload>(reply);
            Assert.Equal(SafeErrorCategory.ProtocolViolation, err.ErrorCategory);
        }

        // Healthy session remains unaffected and can still refresh
        Assert.Equal(1, server.SessionManager.GetOnlineCount());
        Assert.True(await server.RequestOverviewRefreshAsync(healthyAuth.SessionId!));
        Assert.Equal(2, healthyCollector.InvocationCount);
    }

    private static MemoryStream BuildRawFrameStream(string json)
    {
        var payload = Encoding.UTF8.GetBytes(json);
        var buffer = new byte[ProtocolConstants.LengthPrefixBytes + payload.Length];
        BinaryPrimitives.WriteInt32BigEndian(buffer, payload.Length);
        Buffer.BlockCopy(payload, 0, buffer, ProtocolConstants.LengthPrefixBytes, payload.Length);
        return new MemoryStream(buffer);
    }

    private sealed class NeverCompletingReadStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override Task<int> ReadAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken)
            => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return 0;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
