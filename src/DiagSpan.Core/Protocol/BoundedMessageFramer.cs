using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Transport;

namespace DiagSpan.Core.Protocol;

public static class ProtocolConstants
{
    public const int CurrentVersion = 4;
    public const int LengthPrefixBytes = 4;
    public const int MaxMessageBytes = 64 * 1024;
    public const int MaxDetailsTotalBytes = 2 * 1024 * 1024;
    public const int MaxDetailsChunkRawBytes = 36 * 1024;
    public const int MaxDetailsChunkCount = 2048;
}

public enum ProtocolMessageType
{
    ConnectRequest = 1,
    ConnectPending = 2,
    ConnectResponse = 3,
    ResumeRequest = 4,
    ResumeResponse = 5,
    OverviewSnapshot = 6,
    RefreshOverviewRequest = 7,
    EndSessionNotice = 8,
    ErrorNotice = 9,
    OverviewAck = 10,
    ConnectConfirm = 11,
    ConnectReady = 12,
    DetailsChunk = 13,
    McpRefreshRequest = 14,
    McpRefreshResponse = 15,
    EndpointCheckRequest = 16,
    EndpointCheckResponse = 17,
}

public sealed class ProtocolException : Exception
{
    public ProtocolException(SafeErrorCategory errorCategory, string safeMessage)
        : base(safeMessage)
    {
        ErrorCategory = errorCategory;
    }

    public SafeErrorCategory ErrorCategory { get; }
}

public sealed record ProtocolEnvelope(
    int Version,
    ProtocolMessageType Type,
    JsonElement Payload);

public sealed record ConnectRequestPayload(
    string ClientVersion);

public sealed record ConnectPendingPayload(
    string RequestId,
    DateTimeOffset ExpiresAtUtc);

public sealed record ConnectResponsePayload(
    bool Approved,
    string? SessionId,
    string? ResumeToken,
    DateTimeOffset? SessionExpiresAtUtc,
    SafeErrorCategory ErrorCategory,
    string SafeMessage);

public sealed record ConnectConfirmPayload(
    string SessionId);

public sealed record ConnectReadyPayload(
    string SessionId);

public sealed record ResumeRequestPayload(
    string SessionId,
    string ResumeToken);

public sealed record ResumeResponsePayload(
    bool Succeeded,
    string? SessionId,
    string? RotatedResumeToken,
    DateTimeOffset? SessionExpiresAtUtc,
    SafeErrorCategory ErrorCategory,
    string SafeMessage);

public sealed record OverviewSnapshotPayload(
    long RefreshSequence,
    SystemOverview Overview,
    bool HasDetails = false,
    string? RequestId = null);

public sealed record OverviewAckPayload(
    long RefreshSequence,
    bool Accepted);

public sealed record RefreshOverviewRequestPayload(
    long RefreshSequence,
    string? RequestId = null);

public sealed record DetailsChunkPayload(
    string SessionId,
    long RefreshSequence,
    int ChunkIndex,
    int TotalChunks,
    int TotalBytes,
    string DataBase64);

public sealed record McpRefreshRequestPayload(
    long RefreshSequence,
    string RequestId);

public sealed record McpRefreshResponsePayload(
    long RefreshSequence,
    string RequestId,
    bool Accepted,
    string? ErrorCode = null);

public sealed record EndpointCheckRequestPayload(
    string RequestId,
    string[] Targets,
    string[] Methods);

public sealed record EndpointCheckResponsePayload(
    string RequestId,
    bool Accepted,
    ProbeResult[]? Results = null,
    string? ErrorCode = null);

public sealed record EndSessionPayload(
    SessionEndReason Reason);

public sealed record ErrorNoticePayload(
    SafeErrorCategory ErrorCategory,
    string SafeMessage);

public static class BoundedMessageFramer
{
    private static readonly JsonSerializerOptions WireJsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 16,
    };

    public static ProtocolEnvelope CreateEnvelope<TPayload>(ProtocolMessageType type, TPayload payload)
    {
        if (!Enum.IsDefined(type))
        {
            throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Unknown protocol message type.");
        }

        var element = JsonSerializer.SerializeToElement(payload, WireJsonOptions);
        return new ProtocolEnvelope(ProtocolConstants.CurrentVersion, type, element);
    }

    public static TPayload DeserializePayload<TPayload>(ProtocolEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ValidateEnvelopeHeader(envelope);

        try
        {
            var payload = envelope.Payload.Deserialize<TPayload>(WireJsonOptions);
            if (payload is null)
            {
                throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Protocol payload cannot be null.");
            }

            return payload;
        }
        catch (JsonException)
        {
            throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Malformed protocol payload.");
        }
    }

    public static async Task WriteEnvelopeAsync(
        Stream stream,
        ProtocolEnvelope envelope,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(envelope);
        ValidateEnvelopeHeader(envelope);

        var bodyBytes = JsonSerializer.SerializeToUtf8Bytes(envelope, WireJsonOptions);
        if (bodyBytes.Length <= 0 || bodyBytes.Length > ProtocolConstants.MaxMessageBytes)
        {
            throw new ProtocolException(SafeErrorCategory.MessageTooLarge, "Message exceeds maximum allowed size.");
        }

        var frame = new byte[ProtocolConstants.LengthPrefixBytes + bodyBytes.Length];
        BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(0, ProtocolConstants.LengthPrefixBytes), bodyBytes.Length);
        Buffer.BlockCopy(bodyBytes, 0, frame, ProtocolConstants.LengthPrefixBytes, bodyBytes.Length);

        using var timeoutCts = CreateTimeoutCts(timeout, cancellationToken);
        try
        {
            await stream.WriteAsync(frame, timeoutCts.Token).ConfigureAwait(false);
            await stream.FlushAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && timeoutCts.IsCancellationRequested)
        {
            throw new ProtocolException(SafeErrorCategory.Timeout, "Protocol write timed out.");
        }
    }

    public static Task<ProtocolEnvelope?> ReadEnvelopeAsync(
        Stream stream,
        TimeSpan timeout,
        CancellationToken cancellationToken)
        => ReadEnvelopeAsync(stream, timeout, timeout, cancellationToken);

    public static async Task<ProtocolEnvelope?> ReadEnvelopeAsync(
        Stream stream,
        TimeSpan firstByteTimeout,
        TimeSpan frameTimeout,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);

        var header = new byte[ProtocolConstants.LengthPrefixBytes];
        int firstRead;

        using (var firstByteCts = CreateTimeoutCts(firstByteTimeout, cancellationToken))
        {
            try
            {
                firstRead = await stream.ReadAsync(header.AsMemory(0, ProtocolConstants.LengthPrefixBytes), firstByteCts.Token)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && firstByteCts.IsCancellationRequested)
            {
                throw new ProtocolException(SafeErrorCategory.Timeout, "Protocol read timed out.");
            }
        }

        if (firstRead == 0)
        {
            return null;
        }

        using var frameCts = CreateTimeoutCts(frameTimeout, cancellationToken);
        try
        {
            await ReadExactRemainingAsync(stream, header, firstRead, ProtocolConstants.LengthPrefixBytes, frameCts.Token)
                .ConfigureAwait(false);

            var length = BinaryPrimitives.ReadInt32BigEndian(header);
            if (length <= 0)
            {
                throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Invalid protocol frame length.");
            }

            if (length > ProtocolConstants.MaxMessageBytes)
            {
                throw new ProtocolException(SafeErrorCategory.MessageTooLarge, "Message exceeds maximum allowed size.");
            }

            var body = new byte[length];
            await ReadExactRemainingAsync(stream, body, 0, length, frameCts.Token).ConfigureAwait(false);

            ProtocolEnvelope? envelope;
            try
            {
                envelope = JsonSerializer.Deserialize<ProtocolEnvelope>(body, WireJsonOptions);
            }
            catch (JsonException)
            {
                throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Malformed protocol envelope.");
            }

            if (envelope is null)
            {
                throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Empty protocol envelope.");
            }

            ValidateEnvelopeHeader(envelope);
            return envelope;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && frameCts.IsCancellationRequested)
        {
            throw new ProtocolException(SafeErrorCategory.Timeout, "Protocol read timed out.");
        }
    }

    private static async Task ReadExactRemainingAsync(
        Stream stream,
        byte[] buffer,
        int offset,
        int totalLength,
        CancellationToken cancellationToken)
    {
        var readSoFar = offset;
        while (readSoFar < totalLength)
        {
            var bytesRead = await stream.ReadAsync(
                    buffer.AsMemory(readSoFar, totalLength - readSoFar),
                    cancellationToken)
                .ConfigureAwait(false);

            if (bytesRead == 0)
            {
                throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Unexpected end of stream.");
            }

            readSoFar += bytesRead;
        }
    }

    private static void ValidateEnvelopeHeader(ProtocolEnvelope envelope)
    {
        if (envelope.Version != ProtocolConstants.CurrentVersion)
        {
            throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Unsupported protocol version.");
        }

        if (!Enum.IsDefined(envelope.Type))
        {
            throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Unknown protocol message type.");
        }
    }

    private static CancellationTokenSource CreateTimeoutCts(TimeSpan timeout, CancellationToken cancellationToken)
    {
        var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (timeout != Timeout.InfiniteTimeSpan)
        {
            linked.CancelAfter(timeout);
        }

        return linked;
    }
}
