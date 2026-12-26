using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Overview;

namespace DiagSpan.Core.Protocol;

public static class DetailsChunkCodec
{
    public const int MaxProbeAliases = 3;
    public const int MaxProbeMethods = 3;
    public const int MaxAliasLength = 64;

    private static readonly JsonSerializerOptions DetailsJsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        MaxDepth = 16,
    };

    public static (DiagnosticDetails BoundedDetails, byte[] Utf8Bytes, bool LocallyTruncated) PrepareForWire(
        DiagnosticDetails details,
        int maxTotalBytes = ProtocolConstants.MaxDetailsTotalBytes)
    {
        ArgumentNullException.ThrowIfNull(details);
        if (maxTotalBytes <= 0 || maxTotalBytes > ProtocolConstants.MaxDetailsTotalBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(maxTotalBytes));
        }

        var current = details;
        var bytes = JsonSerializer.SerializeToUtf8Bytes(current, DetailsJsonOptions);
        if (bytes.Length <= maxTotalBytes)
        {
            return (current, bytes, false);
        }

        // Progressive local truncation with explicit truncation markers so wire size stays <= maxTotalBytes.
        // 1. Trim event message sizes and then event count.
        if (current.Events is { Length: > 0 })
        {
            var trimmedMessages = current.Events
                .Select(e => e.Message is { Length: > 512 }
                    ? e with { Message = e.Message[..512] }
                    : e)
                .ToArray();
            current = current with { Events = trimmedMessages, EventsTruncated = true };
            bytes = JsonSerializer.SerializeToUtf8Bytes(current, DetailsJsonOptions);
            if (bytes.Length <= maxTotalBytes)
            {
                return (current, bytes, true);
            }

            var count = trimmedMessages.Length;
            while (count > 0 && bytes.Length > maxTotalBytes)
            {
                count /= 2;
                current = current with
                {
                    Events = count == 0 ? Array.Empty<DiagnosticEvent>() : trimmedMessages[..count],
                    EventsTruncated = true,
                };
                bytes = JsonSerializer.SerializeToUtf8Bytes(current, DetailsJsonOptions);
            }

            if (bytes.Length <= maxTotalBytes)
            {
                return (current, bytes, true);
            }
        }

        // 2. Trim Network arrays progressively.
        if (current.Network is not null && bytes.Length > maxTotalBytes)
        {
            var net = current.Network;
            net = TrimNetworkToFit(current, net, maxTotalBytes, out bytes);
            current = current with { Network = net };
            if (bytes.Length <= maxTotalBytes)
            {
                return (current, bytes, true);
            }
        }

        // 3. Trim SystemInfo arrays progressively.
        if (current.SystemInfo is not null && bytes.Length > maxTotalBytes)
        {
            var sys = current.SystemInfo;
            sys = TrimSystemToFit(current, sys, maxTotalBytes, out bytes);
            current = current with { SystemInfo = sys };
            if (bytes.Length <= maxTotalBytes)
            {
                return (current, bytes, true);
            }
        }

        // 4. Cap remaining scalar/alias fields if still oversized.
        if (bytes.Length > maxTotalBytes)
        {
            var safeDomain = current.DomainName is { Length: > 255 }
                ? current.DomainName[..255]
                : current.DomainName;
            var safeAliases = NormalizeApprovedAliases(current.ProbeAliases);
            current = current with
            {
                DomainName = safeDomain,
                ProbeAliases = safeAliases.Length > 0 ? safeAliases : null,
                SecurityEvents = current.SecurityEvents is not null ? Array.Empty<DiagnosticEvent>() : null,
                SecurityEventsTruncated = current.SecurityEvents is not null || current.SecurityEventsTruncated,
                Events = current.Events is not null ? Array.Empty<DiagnosticEvent>() : null,
                EventsTruncated = current.Events is not null || current.EventsTruncated,
                Network = current.Network is not null ? new NetworkDetails { Truncated = true } : null,
                SystemInfo = current.SystemInfo is not null ? new SystemDetails { Truncated = true } : null,
            };
            bytes = JsonSerializer.SerializeToUtf8Bytes(current, DetailsJsonOptions);
        }

        if (bytes.Length > maxTotalBytes)
        {
            throw new ProtocolException(SafeErrorCategory.MessageTooLarge, "Diagnostic details exceed maximum allowed size even after truncation.");
        }

        return (current, bytes, true);
    }

    public static IReadOnlyList<ProtocolEnvelope> CreateChunkEnvelopes(
        string sessionId,
        long refreshSequence,
        byte[] utf8Bytes,
        int maxChunkRawBytes = ProtocolConstants.MaxDetailsChunkRawBytes)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Session ID is required for details chunks.");
        }

        if (refreshSequence < 0)
        {
            throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Invalid refresh sequence for details chunks.");
        }

        if (utf8Bytes is null || utf8Bytes.Length <= 0 || utf8Bytes.Length > ProtocolConstants.MaxDetailsTotalBytes)
        {
            throw new ProtocolException(SafeErrorCategory.MessageTooLarge, "Details payload exceeds maximum allowed size.");
        }

        if (maxChunkRawBytes <= 0 || maxChunkRawBytes > ProtocolConstants.MaxDetailsChunkRawBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(maxChunkRawBytes));
        }

        var totalChunks = (utf8Bytes.Length + maxChunkRawBytes - 1) / maxChunkRawBytes;
        if (totalChunks > ProtocolConstants.MaxDetailsChunkCount)
        {
            throw new ProtocolException(SafeErrorCategory.MessageTooLarge, "Details transfer exceeds maximum chunk count.");
        }

        var envelopes = new List<ProtocolEnvelope>(totalChunks);
        var offset = 0;
        for (var i = 0; i < totalChunks; i++)
        {
            var len = Math.Min(maxChunkRawBytes, utf8Bytes.Length - offset);
            var base64 = Convert.ToBase64String(utf8Bytes, offset, len);
            var payload = new DetailsChunkPayload(
                SessionId: sessionId,
                RefreshSequence: refreshSequence,
                ChunkIndex: i,
                TotalChunks: totalChunks,
                TotalBytes: utf8Bytes.Length,
                DataBase64: base64);

            envelopes.Add(BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.DetailsChunk, payload));
            offset += len;
        }

        return envelopes;
    }

    public static DiagnosticDetails DeserializeDetails(byte[] utf8Bytes)
    {
        try
        {
            var details = JsonSerializer.Deserialize<DiagnosticDetails>(utf8Bytes, DetailsJsonOptions);
            if (details is null)
            {
                throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Details payload cannot be null.");
            }

            return details;
        }
        catch (JsonException)
        {
            throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Malformed diagnostic details payload.");
        }
    }

    public static bool IsSafeProbeAlias(string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate))
        {
            return false;
        }

        var trimmed = candidate.Trim();
        if (trimmed.Length == 0 || trimmed.Length > MaxAliasLength)
        {
            return false;
        }

        // Reject any port syntax, CIDR, path, URL, wildcard, whitespace, or IP literal.
        if (trimmed.Contains("..", StringComparison.Ordinal) || trimmed.EndsWith('.'))
        {
            return false;
        }

        var allDigitsOrDots = true;
        for (var i = 0; i < trimmed.Length; i++)
        {
            var ch = trimmed[i];
            var isAlnum = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9');
            var isAllowedPunct = ch is '.' or '_' or '-';
            if (i == 0 && !isAlnum)
            {
                return false;
            }

            if (!isAlnum && !isAllowedPunct)
            {
                return false;
            }

            if (!(ch is >= '0' and <= '9' or '.'))
            {
                allDigitsOrDots = false;
            }
        }

        if (allDigitsOrDots || IPAddress.TryParse(trimmed, out _))
        {
            return false;
        }

        // Reject hex/octal-style single-token IP representations like 0x7f000001.
        if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            var allHex = true;
            for (var i = 2; i < trimmed.Length; i++)
            {
                if (!Uri.IsHexDigit(trimmed[i]))
                {
                    allHex = false;
                    break;
                }
            }

            if (allHex && trimmed.Length > 2)
            {
                return false;
            }
        }

        return true;
    }

    public static string[] NormalizeApprovedAliases(string[]? aliases)
    {
        if (aliases is null || aliases.Length == 0)
        {
            return Array.Empty<string>();
        }

        var result = new List<string>(MaxProbeAliases);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var raw in aliases)
        {
            if (!IsSafeProbeAlias(raw))
            {
                continue;
            }

            var trimmed = raw.Trim();
            if (seen.Add(trimmed))
            {
                result.Add(trimmed);
                if (result.Count >= MaxProbeAliases)
                {
                    break;
                }
            }
        }

        return result.ToArray();
    }

    public static bool TryValidateProbeRequest(
        string[]? requestedTargets,
        string[]? requestedMethods,
        string[]? approvedAliases,
        out string[] validatedTargets,
        out string[] validatedMethods,
        out string errorCode)
    {
        validatedTargets = Array.Empty<string>();
        validatedMethods = Array.Empty<string>();
        errorCode = string.Empty;

        var normalizedApproved = NormalizeApprovedAliases(approvedAliases);
        if (normalizedApproved.Length == 0)
        {
            errorCode = "PROBE_NOT_AUTHORIZED";
            return false;
        }

        if (requestedTargets is null || requestedTargets.Length == 0 || requestedTargets.Length > MaxProbeAliases)
        {
            errorCode = "PROBE_NOT_AUTHORIZED";
            return false;
        }

        if (requestedMethods is null || requestedMethods.Length == 0 || requestedMethods.Length > MaxProbeMethods)
        {
            errorCode = "PROBE_NOT_AUTHORIZED";
            return false;
        }

        var approvedMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var alias in normalizedApproved)
        {
            approvedMap[alias] = alias;
        }

        var targetList = new List<string>(requestedTargets.Length);
        var seenTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawTarget in requestedTargets)
        {
            if (!IsSafeProbeAlias(rawTarget))
            {
                errorCode = "PROBE_NOT_AUTHORIZED";
                return false;
            }

            var trimmed = rawTarget.Trim();
            if (!approvedMap.TryGetValue(trimmed, out var canonicalAlias))
            {
                errorCode = "PROBE_NOT_AUTHORIZED";
                return false;
            }

            if (seenTargets.Add(canonicalAlias))
            {
                targetList.Add(canonicalAlias);
            }
        }

        if (targetList.Count == 0 || targetList.Count > MaxProbeAliases)
        {
            errorCode = "PROBE_NOT_AUTHORIZED";
            return false;
        }

        var methodList = new List<string>(requestedMethods.Length);
        var seenMethods = new HashSet<string>(StringComparer.Ordinal);
        foreach (var rawMethod in requestedMethods)
        {
            if (string.IsNullOrWhiteSpace(rawMethod))
            {
                errorCode = "PROBE_NOT_AUTHORIZED";
                return false;
            }

            var normalizedMethod = rawMethod.Trim().ToUpperInvariant();
            if (normalizedMethod is not ("ICMP" or "DNS" or "TCP"))
            {
                errorCode = "PROBE_NOT_AUTHORIZED";
                return false;
            }

            if (seenMethods.Add(normalizedMethod))
            {
                methodList.Add(normalizedMethod);
            }
        }

        if (methodList.Count == 0)
        {
            errorCode = "PROBE_NOT_AUTHORIZED";
            return false;
        }

        validatedTargets = targetList.ToArray();
        validatedMethods = methodList.ToArray();
        return true;
    }

    private static NetworkDetails TrimNetworkToFit(
        DiagnosticDetails owner,
        NetworkDetails net,
        int maxTotalBytes,
        out byte[] bytes)
    {
        net = net with { Truncated = true };
        bytes = JsonSerializer.SerializeToUtf8Bytes(owner with { Network = net }, DetailsJsonOptions);
        if (bytes.Length <= maxTotalBytes)
        {
            return net;
        }

        net = ShrinkArray(owner, net, maxTotalBytes, n => n.TcpConnections, (n, a) => n with { TcpConnections = a, Truncated = true }, out bytes);
        if (bytes.Length <= maxTotalBytes) return net;

        net = ShrinkArray(owner, net, maxTotalBytes, n => n.Routes, (n, a) => n with { Routes = a, Truncated = true }, out bytes);
        if (bytes.Length <= maxTotalBytes) return net;

        net = ShrinkArray(owner, net, maxTotalBytes, n => n.Listeners, (n, a) => n with { Listeners = a, Truncated = true }, out bytes);
        if (bytes.Length <= maxTotalBytes) return net;

        net = ShrinkArray(owner, net, maxTotalBytes, n => n.AdapterStatistics, (n, a) => n with { AdapterStatistics = a, Truncated = true }, out bytes);
        if (bytes.Length <= maxTotalBytes) return net;

        net = ShrinkArray(owner, net, maxTotalBytes, n => n.Adapters, (n, a) => n with { Adapters = a, Truncated = true }, out bytes);
        if (bytes.Length <= maxTotalBytes) return net;

        net = ShrinkArray(owner, net, maxTotalBytes, n => n.FirewallProfiles, (n, a) => n with { FirewallProfiles = a, Truncated = true }, out bytes);
        if (bytes.Length <= maxTotalBytes) return net;

        net = new NetworkDetails { Truncated = true };
        bytes = JsonSerializer.SerializeToUtf8Bytes(owner with { Network = net }, DetailsJsonOptions);
        return net;
    }

    private static SystemDetails TrimSystemToFit(
        DiagnosticDetails owner,
        SystemDetails sys,
        int maxTotalBytes,
        out byte[] bytes)
    {
        sys = sys with { Truncated = true };
        bytes = JsonSerializer.SerializeToUtf8Bytes(owner with { SystemInfo = sys }, DetailsJsonOptions);
        if (bytes.Length <= maxTotalBytes)
        {
            return sys;
        }

        sys = ShrinkSystemArray(owner, sys, maxTotalBytes, s => s.Processes, (s, a) => s with { Processes = a, Truncated = true }, out bytes);
        if (bytes.Length <= maxTotalBytes) return sys;

        sys = ShrinkSystemArray(owner, sys, maxTotalBytes, s => s.Services, (s, a) => s with { Services = a, Truncated = true }, out bytes);
        if (bytes.Length <= maxTotalBytes) return sys;

        sys = ShrinkSystemArray(owner, sys, maxTotalBytes, s => s.Disks, (s, a) => s with { Disks = a, Truncated = true }, out bytes);
        if (bytes.Length <= maxTotalBytes) return sys;

        if (sys.Os?.RecentHotfixes is { Length: > 0 })
        {
            sys = sys with { Os = sys.Os with { RecentHotfixes = Array.Empty<HotfixDetail>() }, Truncated = true };
            bytes = JsonSerializer.SerializeToUtf8Bytes(owner with { SystemInfo = sys }, DetailsJsonOptions);
            if (bytes.Length <= maxTotalBytes) return sys;
        }

        sys = new SystemDetails { Truncated = true };
        bytes = JsonSerializer.SerializeToUtf8Bytes(owner with { SystemInfo = sys }, DetailsJsonOptions);
        return sys;
    }

    private static NetworkDetails ShrinkArray<T>(
        DiagnosticDetails owner,
        NetworkDetails net,
        int maxTotalBytes,
        Func<NetworkDetails, T[]?> getter,
        Func<NetworkDetails, T[]?, NetworkDetails> setter,
        out byte[] bytes)
    {
        var arr = getter(net);
        bytes = JsonSerializer.SerializeToUtf8Bytes(owner with { Network = net }, DetailsJsonOptions);
        if (arr is null || arr.Length == 0)
        {
            return net;
        }

        var count = arr.Length;
        while (count > 0 && bytes.Length > maxTotalBytes)
        {
            count /= 2;
            net = setter(net, count == 0 ? Array.Empty<T>() : arr[..count]);
            bytes = JsonSerializer.SerializeToUtf8Bytes(owner with { Network = net }, DetailsJsonOptions);
        }

        return net;
    }

    private static SystemDetails ShrinkSystemArray<T>(
        DiagnosticDetails owner,
        SystemDetails sys,
        int maxTotalBytes,
        Func<SystemDetails, T[]?> getter,
        Func<SystemDetails, T[]?, SystemDetails> setter,
        out byte[] bytes)
    {
        var arr = getter(sys);
        bytes = JsonSerializer.SerializeToUtf8Bytes(owner with { SystemInfo = sys }, DetailsJsonOptions);
        if (arr is null || arr.Length == 0)
        {
            return sys;
        }

        var count = arr.Length;
        while (count > 0 && bytes.Length > maxTotalBytes)
        {
            count /= 2;
            sys = setter(sys, count == 0 ? Array.Empty<T>() : arr[..count]);
            bytes = JsonSerializer.SerializeToUtf8Bytes(owner with { SystemInfo = sys }, DetailsJsonOptions);
        }

        return sys;
    }
}

public sealed class DetailsChunkAssembler
{
    private readonly string _expectedSessionId;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _assemblyTimeout;
    private readonly int _maxTotalBytes;

    private InFlightTransfer? _inFlight;
    private CompletedTransfer? _completed;

    public DetailsChunkAssembler(
        string expectedSessionId,
        TimeProvider? timeProvider = null,
        TimeSpan? assemblyTimeout = null,
        int maxTotalBytes = ProtocolConstants.MaxDetailsTotalBytes)
    {
        if (string.IsNullOrWhiteSpace(expectedSessionId))
        {
            throw new ArgumentException("Expected session ID is required.", nameof(expectedSessionId));
        }

        if (maxTotalBytes <= 0 || maxTotalBytes > ProtocolConstants.MaxDetailsTotalBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(maxTotalBytes));
        }

        _expectedSessionId = expectedSessionId;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _assemblyTimeout = assemblyTimeout ?? TimeSpan.FromSeconds(15);
        _maxTotalBytes = maxTotalBytes;
    }

    public bool AcceptChunk(DetailsChunkPayload chunk)
    {
        ArgumentNullException.ThrowIfNull(chunk);

        if (!string.Equals(chunk.SessionId, _expectedSessionId, StringComparison.Ordinal))
        {
            ResetInFlight();
            throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Details chunk belongs to a different session.");
        }

        if (chunk.RefreshSequence < 0)
        {
            ResetInFlight();
            throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Invalid details chunk refresh sequence.");
        }

        if (chunk.TotalBytes <= 0 || chunk.TotalBytes > _maxTotalBytes)
        {
            ResetInFlight();
            throw new ProtocolException(SafeErrorCategory.MessageTooLarge, "Details transfer exceeds maximum allowed byte size.");
        }

        if (chunk.TotalChunks <= 0 || chunk.TotalChunks > ProtocolConstants.MaxDetailsChunkCount)
        {
            ResetInFlight();
            throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Invalid details chunk count.");
        }

        if (chunk.ChunkIndex < 0 || chunk.ChunkIndex >= chunk.TotalChunks)
        {
            ResetInFlight();
            throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Details chunk index is out of range.");
        }

        if (string.IsNullOrEmpty(chunk.DataBase64))
        {
            ResetInFlight();
            throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Details chunk payload is empty.");
        }

        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(chunk.DataBase64);
        }
        catch (FormatException)
        {
            ResetInFlight();
            throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Details chunk contains invalid base64 data.");
        }

        if (decoded.Length == 0 || decoded.Length > ProtocolConstants.MaxMessageBytes)
        {
            ResetInFlight();
            throw new ProtocolException(SafeErrorCategory.MessageTooLarge, "Details chunk size is invalid.");
        }

        var now = _timeProvider.GetUtcNow();

        if (_inFlight is null)
        {
            if (chunk.ChunkIndex != 0)
            {
                throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Out-of-order details chunk received.");
            }

            _completed = null;
            _inFlight = new InFlightTransfer(chunk.RefreshSequence, chunk.TotalChunks, chunk.TotalBytes, now);
        }
        else
        {
            if (now - _inFlight.StartedAtUtc > _assemblyTimeout)
            {
                ResetInFlight();
                throw new ProtocolException(SafeErrorCategory.Timeout, "Details chunk assembly timed out.");
            }

            if (chunk.RefreshSequence != _inFlight.RefreshSequence
                || chunk.TotalChunks != _inFlight.TotalChunks
                || chunk.TotalBytes != _inFlight.ExpectedTotalBytes
                || chunk.ChunkIndex != _inFlight.NextChunkIndex)
            {
                ResetInFlight();
                throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Out-of-order or mismatched details chunk received.");
            }
        }

        if (_inFlight.BytesWritten + decoded.Length > _inFlight.ExpectedTotalBytes
            || _inFlight.BytesWritten + decoded.Length > _maxTotalBytes)
        {
            ResetInFlight();
            throw new ProtocolException(SafeErrorCategory.MessageTooLarge, "Details transfer exceeded allowed byte limit.");
        }

        _inFlight.Buffer.Write(decoded, 0, decoded.Length);
        _inFlight.NextChunkIndex++;

        if (_inFlight.NextChunkIndex < _inFlight.TotalChunks)
        {
            return false;
        }

        if (_inFlight.BytesWritten != _inFlight.ExpectedTotalBytes)
        {
            ResetInFlight();
            throw new ProtocolException(SafeErrorCategory.ProtocolViolation, "Details transfer total byte count mismatch.");
        }

        var assembledBytes = _inFlight.Buffer.ToArray();
        var seq = _inFlight.RefreshSequence;
        ResetInFlight();

        var details = DetailsChunkCodec.DeserializeDetails(assembledBytes);
        _completed = new CompletedTransfer(seq, details, assembledBytes.Length, now);
        return true;
    }

    public bool TryTakeCompleted(
        long refreshSequence,
        out DiagnosticDetails? details,
        out int totalBytes,
        out SafeErrorCategory failureCategory)
    {
        details = null;
        totalBytes = 0;
        var now = _timeProvider.GetUtcNow();

        if (_inFlight is not null)
        {
            var timedOut = now - _inFlight.StartedAtUtc > _assemblyTimeout;
            ResetInFlight();
            _completed = null;
            failureCategory = timedOut ? SafeErrorCategory.Timeout : SafeErrorCategory.ProtocolViolation;
            return false;
        }

        if (_completed is not null && _completed.RefreshSequence == refreshSequence)
        {
            var completed = _completed;
            _completed = null;
            if (now - completed.CompletedAtUtc > _assemblyTimeout)
            {
                failureCategory = SafeErrorCategory.Timeout;
                return false;
            }

            details = completed.Details;
            totalBytes = completed.TotalBytes;
            failureCategory = SafeErrorCategory.None;
            return true;
        }

        _completed = null;
        failureCategory = SafeErrorCategory.ProtocolViolation;
        return false;
    }

    public void DiscardPending()
    {
        ResetInFlight();
        _completed = null;
    }

    private void ResetInFlight()
    {
        if (_inFlight is not null)
        {
            _inFlight.Buffer.Dispose();
            _inFlight = null;
        }
    }

    private sealed class InFlightTransfer
    {
        public InFlightTransfer(long refreshSequence, int totalChunks, int expectedTotalBytes, DateTimeOffset startedAtUtc)
        {
            RefreshSequence = refreshSequence;
            TotalChunks = totalChunks;
            ExpectedTotalBytes = expectedTotalBytes;
            StartedAtUtc = startedAtUtc;
            Buffer = new MemoryStream(Math.Min(expectedTotalBytes, 64 * 1024));
        }

        public long RefreshSequence { get; }
        public int TotalChunks { get; }
        public int ExpectedTotalBytes { get; }
        public DateTimeOffset StartedAtUtc { get; }
        public MemoryStream Buffer { get; }
        public int NextChunkIndex { get; set; }
        public int BytesWritten => (int)Buffer.Length;
    }

    private sealed record CompletedTransfer(
        long RefreshSequence,
        DiagnosticDetails Details,
        int TotalBytes,
        DateTimeOffset CompletedAtUtc);
}
