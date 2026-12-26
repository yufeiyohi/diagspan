using System.Buffers.Binary;
using System.Text;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Protocol;
using Xunit;

namespace DiagSpan.Core.Tests;

/// <summary>
/// v0.1.2 Protocol v2 TDD RED tests:
/// - Protocol version must be 2
/// - Legacy protocol v1 frames must be strictly rejected as ProtocolViolation
/// </summary>
public sealed class V2_ProtocolAndMigrationTests
{
    [Fact]
    public void ProtocolConstants_CurrentVersion_MustBeV3()
    {
        Assert.Equal(4, ProtocolConstants.CurrentVersion);
    }

    [Fact]
    public async Task ReadEnvelopeAsync_RejectsLegacyV1AndV2Frames()
    {
        foreach (var legacyVersion in new[] { 1, 2, 3 })
        {
            var legacyJson = $$$"""{"Version":{{{legacyVersion}}},"Type":1,"Payload":{}}""";
            var payload = Encoding.UTF8.GetBytes(legacyJson);
            var buffer = new byte[ProtocolConstants.LengthPrefixBytes + payload.Length];
            BinaryPrimitives.WriteInt32BigEndian(buffer, payload.Length);
            Buffer.BlockCopy(payload, 0, buffer, ProtocolConstants.LengthPrefixBytes, payload.Length);

            await using var stream = new MemoryStream(buffer);

            var ex = await Assert.ThrowsAsync<ProtocolException>(
                () => BoundedMessageFramer.ReadEnvelopeAsync(stream, TimeSpan.FromSeconds(2), CancellationToken.None));

            Assert.Equal(SafeErrorCategory.ProtocolViolation, ex.ErrorCategory);
        }
    }
}
