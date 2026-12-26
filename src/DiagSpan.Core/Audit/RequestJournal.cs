using System.Threading.Channels;

namespace DiagSpan.Core.Audit;

public sealed class RequestJournal : IAsyncDisposable
{
    private const int MaxMemoryEntries = 1000;
    private const int AsyncQueueCapacity = 4096;

    private readonly Lock _memoryLock = new();
    private readonly RequestTrace[] _ring = new RequestTrace[MaxMemoryEntries];
    private int _ringHead;
    private int _ringCount;

    private readonly Channel<RequestTrace>? _channel;
    private readonly RequestJournalFileStore? _fileStore;
    private readonly Task? _writerTask;

    private long _droppedCount;
    private int _disposed;

    public RequestJournal(string? directory = null, int retentionDays = 7, long maxBytes = 104857600)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(retentionDays, 0);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(maxBytes, 0);

        if (!string.IsNullOrWhiteSpace(directory))
        {
            _fileStore = new RequestJournalFileStore(directory, retentionDays, maxBytes);
            _channel = Channel.CreateBounded<RequestTrace>(new BoundedChannelOptions(AsyncQueueCapacity)
            {
                SingleReader = true,
                SingleWriter = false,
                FullMode = BoundedChannelFullMode.Wait,
            });
            _writerTask = Task.Run(ProcessQueueAsync);
        }
    }

    public long DroppedCount => Interlocked.Read(ref _droppedCount);

    public static string NewId() => Guid.NewGuid().ToString("N");

    public void Record(RequestTrace entry)
    {
        if (entry is null || Volatile.Read(ref _disposed) != 0)
        {
            Interlocked.Increment(ref _droppedCount);
            return;
        }

        RequestTrace sanitized;
        try
        {
            sanitized = RequestTraceSanitizer.Sanitize(entry);
        }
        catch
        {
            Interlocked.Increment(ref _droppedCount);
            return;
        }

        lock (_memoryLock)
        {
            _ring[_ringHead] = sanitized;
            _ringHead = (_ringHead + 1) % MaxMemoryEntries;
            if (_ringCount < MaxMemoryEntries)
            {
                _ringCount++;
            }
        }

        if (_channel is not null)
        {
            if (!_channel.Writer.TryWrite(sanitized))
            {
                Interlocked.Increment(ref _droppedCount);
            }
        }
    }

    public IReadOnlyList<RequestTrace> Snapshot()
    {
        lock (_memoryLock)
        {
            if (_ringCount == 0)
            {
                return [];
            }

            var result = new RequestTrace[_ringCount];
            for (var i = 0; i < _ringCount; i++)
            {
                var index = (_ringHead - 1 - i + MaxMemoryEntries) % MaxMemoryEntries;
                result[i] = RequestTraceSanitizer.CloneForSnapshot(_ring[index]);
            }

            return result;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (_channel is not null)
        {
            _channel.Writer.TryComplete();
        }

        if (_writerTask is not null)
        {
            try
            {
                await _writerTask.ConfigureAwait(false);
            }
            catch
            {
                // Never propagate background persistence failures during disposal.
            }
        }

        if (_fileStore is not null)
        {
            await _fileStore.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task ProcessQueueAsync()
    {
        if (_channel is null || _fileStore is null)
        {
            return;
        }

        var reader = _channel.Reader;
        try
        {
            while (await reader.WaitToReadAsync(CancellationToken.None).ConfigureAwait(false))
            {
                var wroteAny = false;
                while (reader.TryRead(out var trace))
                {
                    var ok = await _fileStore.TryWriteAsync(trace, CancellationToken.None).ConfigureAwait(false);
                    if (ok)
                    {
                        wroteAny = true;
                    }
                    else
                    {
                        Interlocked.Increment(ref _droppedCount);
                    }
                }

                if (wroteAny)
                {
                    await _fileStore.FlushAsync(CancellationToken.None).ConfigureAwait(false);
                }
            }
        }
        catch
        {
            // Drain any unread items as dropped if the reader fails unexpectedly.
            while (reader.TryRead(out _))
            {
                Interlocked.Increment(ref _droppedCount);
            }
        }
    }
}
