using System.Diagnostics.Eventing.Reader;
using System.Text;
using DiagSpan.Core.Overview;

namespace DiagSpan.Client.Services;

/// <summary>
/// Windows native read-only event detail collector using <see cref="EventLogReader"/>.
/// System/Application details and separately authorized Security metadata within the last 24 hours, newest-to-oldest,
/// capped at 200 records per channel, redacted via <see cref="DetailPolicy.Redact"/>, UTF-8 capped
/// at 2 KiB per message, never formatting Security payloads or reading raw XML.
/// </summary>
public static class WindowsEventDetails
{
    public const int LookbackHours = 24;
    public const int MaxEventsPerChannel = 200;
    public const int MaxMessageUtf8Bytes = 2048;

    private const string TruncatedSuffix = "... [truncated]";
    private const int MaxTaskCategoryChars = 128;

    private static readonly string[] AllowedChannels = ["System", "Application"];

    public static Task<(DiagnosticEvent[]? Events, bool Truncated)> CollectAsync(CancellationToken cancellationToken, EventRedactionRules rules, bool securityOnly = false)
    {
        return Task.Run(() => CollectInternal(cancellationToken, rules, securityOnly), cancellationToken);
    }

    private static (DiagnosticEvent[]? Events, bool Truncated) CollectInternal(CancellationToken cancellationToken, EventRedactionRules rules, bool securityOnly)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var combined = new List<DiagnosticEvent>(MaxEventsPerChannel);
        var truncated = false;
        var succeededChannels = 0;

        foreach (var channel in securityOnly ? new[] { "Security" } : AllowedChannels)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (!securityOnly && !IsAllowedChannel(channel))
            {
                continue;
            }

            if (TryReadChannel(channel, combined, out var channelTruncated, cancellationToken, rules, securityOnly))
            {
                succeededChannels++;
                if (channelTruncated)
                {
                    truncated = true;
                }
            }
            else
            {
                // Mark partial if one allowed channel is inaccessible while another succeeds.
                truncated = true;
            }
        }

        if (succeededChannels == 0)
        {
            return (null, false);
        }

        combined.Sort(static (left, right) =>
        {
            var timeCompare = right.TimeCreated.CompareTo(left.TimeCreated);
            if (timeCompare != 0)
            {
                return timeCompare;
            }

            var channelCompare = StringComparer.Ordinal.Compare(left.LogName, right.LogName);
            return channelCompare != 0
                ? channelCompare
                : right.EventRecordId.CompareTo(left.EventRecordId);
        });

        return (combined.ToArray(), truncated);
    }

    private static bool IsAllowedChannel(string channelName)
        => string.Equals(channelName, "System", StringComparison.Ordinal)
            || string.Equals(channelName, "Application", StringComparison.Ordinal);

    private static bool TryReadChannel(
        string channelName,
        List<DiagnosticEvent> destination,
        out bool channelTruncated,
        CancellationToken cancellationToken, EventRedactionRules rules, bool securityOnly)
    {
        channelTruncated = false;

        if (securityOnly ? channelName != "Security" : !IsAllowedChannel(channelName))
        {
            return false;
        }

        var lookbackMs = (long)LookbackHours * 3_600_000L;
        var xpath = $"*[System[TimeCreated[timediff(@SystemTime) <= {lookbackMs}]]]";

        try
        {
            var query = new EventLogQuery(channelName, PathType.LogName, xpath)
            {
                ReverseDirection = true,
                TolerateQueryErrors = !securityOnly,
            };

            using var reader = new EventLogReader(query);
            var readCount = 0;

            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();

                using var record = reader.ReadEvent();
                if (record is null)
                {
                    break;
                }

                if (readCount >= MaxEventsPerChannel)
                {
                    channelTruncated = true;
                    break;
                }

                var recordId = record.RecordId ?? 0L;
                var timeCreatedUtc = NormalizeToUtc(record.TimeCreated);
                var providerName = string.IsNullOrWhiteSpace(record.ProviderName)
                    ? "Unknown"
                    : record.ProviderName.Trim();
                var level = MapLevel(record.Level);
                var eventId = record.Id;

                var rawMessage = securityOnly ? SensitiveDiagnostics.SecuritySummary(eventId) : TryFormatMessageWithoutXml(record);
                var redactedMessage = rules.Apply(rawMessage);
                var boundedMessage = TruncateUtf8(redactedMessage, MaxMessageUtf8Bytes, out var messageWasTruncated);
                if (messageWasTruncated)
                {
                    channelTruncated = true;
                }

                var rawTask = securityOnly ? null : TryGetTaskCategoryWithoutXml(record);
                var redactedTask = rules.Apply(rawTask);
                if (!string.IsNullOrEmpty(redactedTask) && redactedTask.Length > MaxTaskCategoryChars)
                {
                    redactedTask = redactedTask[..MaxTaskCategoryChars];
                }

                destination.Add(new DiagnosticEvent(
                    LogName: channelName,
                    EventRecordId: recordId,
                    TimeCreated: timeCreatedUtc,
                    ProviderName: providerName,
                    Level: level,
                    EventId: eventId,
                    Message: boundedMessage,
                    TaskCategory: string.IsNullOrWhiteSpace(redactedTask) ? null : redactedTask));

                readCount++;
            }

            return true;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return false;
        }
    }

    private static DateTimeOffset NormalizeToUtc(DateTime? timeCreated)
    {
        if (timeCreated is not DateTime dt)
        {
            return DateTimeOffset.MinValue;
        }

        var utc = dt.Kind == DateTimeKind.Utc
            ? dt
            : dt.ToUniversalTime();
        return new DateTimeOffset(utc, TimeSpan.Zero);
    }

    private static string MapLevel(byte? level) => level switch
    {
        1 => "Critical",
        2 => "Error",
        3 => "Warning",
        4 or 0 => "Information",
        5 => "Verbose",
        _ => "Unknown",
    };

    private static string? TryFormatMessageWithoutXml(EventRecord record)
    {
        try
        {
            // Never fall back to record.ToXml().
            var formatted = record.FormatDescription();
            return string.IsNullOrWhiteSpace(formatted) ? null : formatted;
        }
        catch
        {
            return null;
        }
    }

    private static string? TryGetTaskCategoryWithoutXml(EventRecord record)
    {
        try
        {
            var taskName = record.TaskDisplayName;
            return string.IsNullOrWhiteSpace(taskName) ? null : taskName.Trim();
        }
        catch
        {
            return null;
        }
    }

    internal static string? TruncateUtf8(string? text, int maxUtf8Bytes, out bool truncated)
    {
        truncated = false;
        if (string.IsNullOrEmpty(text))
        {
            return text;
        }

        if (Encoding.UTF8.GetByteCount(text) <= maxUtf8Bytes)
        {
            return text;
        }

        truncated = true;
        var suffixBytes = Encoding.UTF8.GetByteCount(TruncatedSuffix);
        var budget = Math.Max(0, maxUtf8Bytes - suffixBytes);
        if (budget == 0)
        {
            return TruncatedSuffix;
        }

        var bytesUsed = 0;
        var charEnd = 0;
        var i = 0;
        while (i < text.Length)
        {
            var step = char.IsHighSurrogate(text[i]) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1])
                ? 2
                : 1;
            var runeBytes = Encoding.UTF8.GetByteCount(text.AsSpan(i, step));
            if (bytesUsed + runeBytes > budget)
            {
                break;
            }

            bytesUsed += runeBytes;
            i += step;
            charEnd = i;
        }

        return string.Concat(text.AsSpan(0, charEnd), TruncatedSuffix);
    }
}
