using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace DiagSpan.Core.Audit;

internal sealed partial class RequestJournalFileStore : IAsyncDisposable
{
    private const string FilePrefix = "diagspan-requests-";
    private const string FileSuffix = ".jsonl";
    private const long DefaultMaxFileBytes = 10L * 1024 * 1024;
    private const long MinRotationFileBytes = 1024L;

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false,
    };

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly string? _fullDirectory;
    private readonly int _retentionDays;
    private readonly long _maxBytes;
    private readonly long _maxFileBytes;
    private readonly bool _pathSyntaxValid;

    private FileStream? _activeStream;
    private string? _activePath;
    private DateOnly _activeDate;
    private int _activePart;
    private long _activeFileLength;
    private DateOnly _lastCleanupDate;

    public RequestJournalFileStore(string directory, int retentionDays, long maxBytes)
    {
        _retentionDays = retentionDays;
        _maxBytes = maxBytes;
        _maxFileBytes = Math.Min(maxBytes, Math.Min(DefaultMaxFileBytes, Math.Max(MinRotationFileBytes, maxBytes / 4)));

        if (IsSafeRawPath(directory))
        {
            try
            {
                var full = Path.GetFullPath(directory);
                _fullDirectory = TrimTrailingSeparators(full);
                _pathSyntaxValid = true;
            }
            catch
            {
                _pathSyntaxValid = false;
            }
        }
        else
        {
            _pathSyntaxValid = false;
        }

        // Best-effort eager secure directory initialization without ever throwing to caller.
        if (_pathSyntaxValid)
        {
            try
            {
                EnsureSafeDirectory();
            }
            catch
            {
                // Deferred failures are tracked via DroppedCount on writes.
            }
        }
    }

    public async Task<bool> TryWriteAsync(RequestTrace trace, CancellationToken cancellationToken)
    {
        if (!_pathSyntaxValid || _fullDirectory is null)
        {
            return false;
        }

        try
        {
            if (!EnsureSafeDirectory())
            {
                await CloseActiveStreamAsync().ConfigureAwait(false);
                return false;
            }

            var json = JsonSerializer.Serialize(trace, SerializerOptions);
            var lineBytes = Utf8NoBom.GetBytes(json + "\n");
            if (lineBytes.Length > _maxBytes)
            {
                return false;
            }

            var todayUtc = DateOnly.FromDateTime(DateTimeOffset.UtcNow.UtcDateTime);
            var entryDate = DateOnly.FromDateTime(trace.TimestampUtc.UtcDateTime);

            if (_lastCleanupDate != todayUtc)
            {
                PruneExpiredFiles(todayUtc);
                _lastCleanupDate = todayUtc;
            }

            if (!await EnsureActiveStreamAsync(entryDate, lineBytes.Length).ConfigureAwait(false))
            {
                return false;
            }

            await EnforceMaxBytesBeforeWriteAsync(entryDate, lineBytes.Length).ConfigureAwait(false);

            if (_activeStream is null)
            {
                if (!await EnsureActiveStreamAsync(entryDate, lineBytes.Length).ConfigureAwait(false))
                {
                    return false;
                }
            }

            await _activeStream!.WriteAsync(lineBytes, cancellationToken).ConfigureAwait(false);
            _activeFileLength += lineBytes.Length;
            return true;
        }
        catch
        {
            await CloseActiveStreamAsync().ConfigureAwait(false);
            return false;
        }
    }

    public async Task FlushAsync(CancellationToken cancellationToken)
    {
        if (_activeStream is null)
        {
            return;
        }

        try
        {
            await _activeStream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await CloseActiveStreamAsync().ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await CloseActiveStreamAsync().ConfigureAwait(false);
    }

    private async Task<bool> EnsureActiveStreamAsync(DateOnly targetDate, int incomingLineBytes)
    {
        if (_activeStream is not null)
        {
            var sameDate = _activeDate == targetDate;
            var fitsCurrentFile = _activeFileLength == 0 || _activeFileLength + incomingLineBytes <= _maxFileBytes;
            if (sameDate && fitsCurrentFile && _activePath is not null && !IsSymbolicLink(_activePath))
            {
                return true;
            }

            await CloseActiveStreamAsync().ConfigureAwait(false);
        }

        var existingForDate = EnumerateModuleFiles()
            .Where(f => f.Date == targetDate)
            .OrderBy(f => f.Part)
            .ToList();

        int partToOpen;
        if (existingForDate.Count == 0)
        {
            partToOpen = 0;
        }
        else
        {
            var latest = existingForDate[^1];
            partToOpen = latest.Length == 0 || latest.Length + incomingLineBytes <= _maxFileBytes
                ? latest.Part
                : latest.Part + 1;
        }

        var candidatePath = BuildFilePath(targetDate, partToOpen);
        if (!IsDirectChildRegularTarget(candidatePath))
        {
            return false;
        }

        var options = new FileStreamOptions
        {
            Mode = FileMode.Append,
            Access = FileAccess.Write,
            Share = FileShare.Read,
            BufferSize = 4096,
            Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
        };

        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        var stream = new FileStream(candidatePath, options);

        if (!OperatingSystem.IsWindows())
        {
            try
            {
                File.SetUnixFileMode(candidatePath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            catch
            {
                // Best-effort tightening if file already existed.
            }
        }

        _activeStream = stream;
        _activePath = candidatePath;
        _activeDate = targetDate;
        _activePart = partToOpen;
        _activeFileLength = stream.Length;
        return true;
    }

    private async Task EnforceMaxBytesBeforeWriteAsync(DateOnly targetDate, int incomingLineBytes)
    {
        var files = EnumerateModuleFiles()
            .OrderBy(f => f.Date)
            .ThenBy(f => f.Part)
            .ToList();

        long totalBytes = 0;
        foreach (var f in files)
        {
            totalBytes += f.Length;
        }

        if (totalBytes + incomingLineBytes <= _maxBytes)
        {
            return;
        }

        // First delete oldest inactive module-owned files until budget fits.
        foreach (var file in files)
        {
            if (totalBytes + incomingLineBytes <= _maxBytes)
            {
                return;
            }

            if (_activePath is not null &&
                string.Equals(file.FullPath, _activePath, StringComparison.Ordinal))
            {
                continue;
            }

            if (TrySafeDeleteModuleFile(file.FullPath))
            {
                totalBytes -= file.Length;
            }
        }

        // If only the active file remains and appending would exceed maxBytes, close & rotate/replace it.
        if (totalBytes + incomingLineBytes > _maxBytes && _activePath is not null)
        {
            var oldActivePath = _activePath;
            var oldActiveDate = _activeDate;
            var oldActivePart = _activePart;
            await CloseActiveStreamAsync().ConfigureAwait(false);

            TrySafeDeleteModuleFile(oldActivePath);

            var nextPart = oldActiveDate == targetDate ? oldActivePart + 1 : 0;
            var nextPath = BuildFilePath(targetDate, nextPart);
            if (IsDirectChildRegularTarget(nextPath))
            {
                var options = new FileStreamOptions
                {
                    Mode = FileMode.Append,
                    Access = FileAccess.Write,
                    Share = FileShare.Read,
                    BufferSize = 4096,
                    Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
                };

                if (!OperatingSystem.IsWindows())
                {
                    options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                }

                _activeStream = new FileStream(nextPath, options);
                _activePath = nextPath;
                _activeDate = targetDate;
                _activePart = nextPart;
                _activeFileLength = _activeStream.Length;
            }
        }
    }

    private void PruneExpiredFiles(DateOnly todayUtc)
    {
        var cutoffDate = todayUtc.AddDays(-_retentionDays);
        foreach (var file in EnumerateModuleFiles())
        {
            if (file.Date < cutoffDate)
            {
                if (_activePath is not null &&
                    string.Equals(file.FullPath, _activePath, StringComparison.Ordinal))
                {
                    continue;
                }

                TrySafeDeleteModuleFile(file.FullPath);
            }
        }
    }

    private List<ModuleLogFile> EnumerateModuleFiles()
    {
        var result = new List<ModuleLogFile>();
        if (_fullDirectory is null || !Directory.Exists(_fullDirectory) || IsSymbolicLink(_fullDirectory))
        {
            return result;
        }

        foreach (var path in Directory.EnumerateFiles(_fullDirectory, FilePrefix + "*" + FileSuffix, SearchOption.TopDirectoryOnly))
        {
            if (IsSymbolicLink(path))
            {
                continue;
            }

            var fileName = Path.GetFileName(path);
            var match = ModuleFileNameRegex().Match(fileName);
            if (!match.Success)
            {
                continue;
            }

            if (!DateOnly.TryParseExact(
                    match.Groups[1].Value,
                    "yyyy-MM-dd",
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.None,
                    out var date))
            {
                continue;
            }

            var part = 0;
            if (match.Groups[2].Success &&
                !int.TryParse(match.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out part))
            {
                continue;
            }

            try
            {
                var info = new FileInfo(path);
                if ((info.Attributes & FileAttributes.ReparsePoint) != 0 || info.LinkTarget is not null)
                {
                    continue;
                }

                var effectiveLength = _activePath is not null &&
                                      string.Equals(path, _activePath, StringComparison.Ordinal)
                    ? Math.Max(info.Length, _activeFileLength)
                    : info.Length;
                result.Add(new ModuleLogFile(path, date, part, effectiveLength));
            }
            catch
            {
                // Ignore files that disappeared or became inaccessible mid-enumeration.
            }
        }

        return result;
    }

    private string BuildFilePath(DateOnly date, int part)
    {
        var dateText = date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        var fileName = part == 0
            ? $"{FilePrefix}{dateText}{FileSuffix}"
            : $"{FilePrefix}{dateText}.{part:D3}{FileSuffix}";
        return Path.Combine(_fullDirectory!, fileName);
    }

    private bool EnsureSafeDirectory()
    {
        if (_fullDirectory is null)
        {
            return false;
        }

        if (IsSymbolicLink(_fullDirectory))
        {
            return false;
        }

        if (File.Exists(_fullDirectory))
        {
            return false;
        }

        if (!Directory.Exists(_fullDirectory))
        {
            if (HasSymlinkDeepestExistingAncestor(_fullDirectory))
            {
                return false;
            }

            if (!OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(
                    _fullDirectory,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
            else
            {
                Directory.CreateDirectory(_fullDirectory);
            }
        }

        if (IsSymbolicLink(_fullDirectory) || !Directory.Exists(_fullDirectory))
        {
            return false;
        }

        if (!OperatingSystem.IsWindows())
        {
            try
            {
                File.SetUnixFileMode(
                    _fullDirectory,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
            catch
            {
                // Best-effort tightening for existing directories.
            }
        }

        return true;
    }

    private bool IsDirectChildRegularTarget(string filePath)
    {
        if (_fullDirectory is null)
        {
            return false;
        }

        var fullFile = Path.GetFullPath(filePath);
        var parent = TrimTrailingSeparators(Path.GetDirectoryName(fullFile) ?? string.Empty);
        if (!string.Equals(parent, _fullDirectory, StringComparison.Ordinal))
        {
            return false;
        }

        if (Directory.Exists(fullFile) || IsSymbolicLink(fullFile))
        {
            return false;
        }

        return true;
    }

    private bool TrySafeDeleteModuleFile(string filePath)
    {
        try
        {
            if (!IsDirectChildRegularTarget(filePath))
            {
                return false;
            }

            var fileName = Path.GetFileName(filePath);
            if (!ModuleFileNameRegex().IsMatch(fileName))
            {
                return false;
            }

            File.Delete(filePath);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private async Task CloseActiveStreamAsync()
    {
        var stream = _activeStream;
        _activeStream = null;
        _activePath = null;
        _activeFileLength = 0;

        if (stream is not null)
        {
            try
            {
                await stream.FlushAsync().ConfigureAwait(false);
            }
            catch
            {
                // Ignore flush failures during close.
            }

            try
            {
                await stream.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
                // Ignore dispose failures during close.
            }
        }
    }

    private static bool IsSafeRawPath(string directory)
    {
        if (string.IsNullOrWhiteSpace(directory) || directory.IndexOf('\0') >= 0)
        {
            return false;
        }

        if (directory.StartsWith(@"\\", StringComparison.Ordinal) ||
            directory.StartsWith("//", StringComparison.Ordinal))
        {
            return false;
        }

        return true;
    }

    private static bool HasSymlinkDeepestExistingAncestor(string fullPath)
    {
        var current = Path.GetDirectoryName(fullPath);
        while (!string.IsNullOrEmpty(current))
        {
            if (IsSymbolicLink(current))
            {
                return true;
            }

            if (Directory.Exists(current) || File.Exists(current))
            {
                return false;
            }

            var next = Path.GetDirectoryName(current);
            if (string.Equals(next, current, StringComparison.Ordinal))
            {
                break;
            }

            current = next;
        }

        return false;
    }

    private static bool IsSymbolicLink(string path)
    {
        try
        {
            var dirInfo = new DirectoryInfo(path);
            if (dirInfo.LinkTarget is not null)
            {
                return true;
            }

            if (dirInfo.Exists && (dirInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return true;
            }

            var fileInfo = new FileInfo(path);
            if (fileInfo.LinkTarget is not null)
            {
                return true;
            }

            if (fileInfo.Exists && (fileInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return true;
            }

            return false;
        }
        catch
        {
            return true;
        }
    }

    private static string TrimTrailingSeparators(string path)
    {
        var root = Path.GetPathRoot(path);
        if (string.Equals(path, root, StringComparison.Ordinal))
        {
            return path;
        }

        return path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    }

    [GeneratedRegex(@"^diagspan-requests-(\d{4}-\d{2}-\d{2})(?:\.(\d{3,6}))?\.jsonl$", RegexOptions.CultureInvariant)]
    private static partial Regex ModuleFileNameRegex();

    private readonly record struct ModuleLogFile(string FullPath, DateOnly Date, int Part, long Length);
}
