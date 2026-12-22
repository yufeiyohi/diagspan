using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace DiagSpan.Mcp;

public interface IMcpTokenProtector
{
    byte[] Protect(ReadOnlySpan<byte> plaintext);
    byte[] Unprotect(ReadOnlySpan<byte> ciphertext);
}

public sealed class McpTokenStore
{
    private const string TokenFileName = "mcp-token.dat";
    private const int TokenByteLength = 32;
    private const int TokenHexLength = TokenByteLength * 2;
    private const int MaxTokenFileBytes = 64 * 1024;

    private static readonly byte[] EnvelopeMagic = "DSMCPT01"u8.ToArray();
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private static readonly ConcurrentDictionary<string, object> PathLocks = new(StringComparer.Ordinal);

    private readonly string _directory;
    private readonly string _tokenFilePath;
    private readonly IMcpTokenProtector _protector;
    private readonly object _sync;

    public McpTokenStore(string directory)
        : this(directory, WindowsDpapiTokenProtector.Instance)
    {
    }

    public McpTokenStore(string directory, IMcpTokenProtector protector)
    {
        if (string.IsNullOrWhiteSpace(directory))
        {
            throw new ArgumentException("Token store directory is required.", nameof(directory));
        }

        _protector = protector ?? throw new ArgumentNullException(nameof(protector));
        _directory = Path.GetFullPath(directory.Trim());
        _tokenFilePath = Path.Combine(_directory, TokenFileName);

        var lockKey = OperatingSystem.IsWindows()
            ? _tokenFilePath.ToUpperInvariant()
            : _tokenFilePath;
        _sync = PathLocks.GetOrAdd(lockKey, static _ => new object());
    }

    public bool Exists
    {
        get
        {
            lock (_sync)
            {
                return !Directory.Exists(_tokenFilePath) && File.Exists(_tokenFilePath);
            }
        }
    }

    public string GetOrCreate()
    {
        lock (_sync)
        {
            ThrowIfTargetIsDirectory();
            return File.Exists(_tokenFilePath)
                ? ReadAndUnprotectStrict()
                : GenerateProtectAndPersistAtomic();
        }
    }

    public void Reset()
    {
        lock (_sync)
        {
            ThrowIfTargetIsDirectory();
            _ = GenerateProtectAndPersistAtomic();
        }
    }

    public void Forget()
    {
        lock (_sync)
        {
            ThrowIfTargetIsDirectory();

            if (!File.Exists(_tokenFilePath))
            {
                return;
            }

            try
            {
                File.Delete(_tokenFilePath);
            }
            catch (FileNotFoundException)
            {
            }
            catch (DirectoryNotFoundException)
            {
            }
        }
    }

    private string ReadAndUnprotectStrict()
    {
        ThrowIfReparsePoint(_tokenFilePath);

        var fileInfo = new FileInfo(_tokenFilePath);
        if (!fileInfo.Exists)
        {
            throw new FileNotFoundException("Stored MCP token file was not found.");
        }

        if (fileInfo.Length <= EnvelopeMagic.Length || fileInfo.Length > MaxTokenFileBytes)
        {
            throw new InvalidDataException("Stored MCP token data is corrupted.");
        }

        var envelope = File.ReadAllBytes(_tokenFilePath);
        if (envelope.Length <= EnvelopeMagic.Length
            || !envelope.AsSpan(0, EnvelopeMagic.Length).SequenceEqual(EnvelopeMagic))
        {
            throw new InvalidDataException("Stored MCP token data is corrupted.");
        }

        byte[]? plaintext = null;
        try
        {
            try
            {
                plaintext = _protector.Unprotect(envelope.AsSpan(EnvelopeMagic.Length));
            }
            catch (PlatformNotSupportedException)
            {
                throw;
            }
            catch (Exception)
            {
                throw new CryptographicException("Stored MCP token could not be decrypted.");
            }

            if (plaintext is null || plaintext.Length != TokenHexLength)
            {
                throw new InvalidDataException("Stored MCP token payload is invalid.");
            }

            string decoded;
            try
            {
                decoded = StrictUtf8.GetString(plaintext);
            }
            catch (DecoderFallbackException)
            {
                throw new InvalidDataException("Stored MCP token payload is invalid.");
            }

            if (!IsValidFixedToken(decoded))
            {
                throw new InvalidDataException("Stored MCP token payload is invalid.");
            }

            return decoded;
        }
        finally
        {
            if (plaintext is not null)
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    private string GenerateProtectAndPersistAtomic()
    {
        var randomBytes = new byte[TokenByteLength];
        byte[]? plaintextBytes = null;

        try
        {
            RandomNumberGenerator.Fill(randomBytes);
            var token = Convert.ToHexString(randomBytes);
            plaintextBytes = StrictUtf8.GetBytes(token);

            byte[] protectedBytes;
            try
            {
                protectedBytes = _protector.Protect(plaintextBytes);
            }
            catch (PlatformNotSupportedException)
            {
                throw;
            }
            catch (Exception)
            {
                throw new CryptographicException("Failed to protect MCP token.");
            }

            if (protectedBytes is null
                || protectedBytes.Length == 0
                || protectedBytes.Length > MaxTokenFileBytes - EnvelopeMagic.Length
                || protectedBytes.AsSpan().SequenceEqual(plaintextBytes))
            {
                throw new CryptographicException("Token protector failed to produce valid ciphertext.");
            }

            var envelope = new byte[EnvelopeMagic.Length + protectedBytes.Length];
            Buffer.BlockCopy(EnvelopeMagic, 0, envelope, 0, EnvelopeMagic.Length);
            Buffer.BlockCopy(protectedBytes, 0, envelope, EnvelopeMagic.Length, protectedBytes.Length);

            PersistAtomic(envelope);
            return token;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(randomBytes);
            if (plaintextBytes is not null)
            {
                CryptographicOperations.ZeroMemory(plaintextBytes);
            }
        }
    }

    private void PersistAtomic(byte[] envelope)
    {
        ThrowIfTargetIsDirectory();
        if (File.Exists(_tokenFilePath))
        {
            ThrowIfReparsePoint(_tokenFilePath);
        }

        Directory.CreateDirectory(_directory);

        var tempPath = Path.Combine(_directory, $"{TokenFileName}.tmp.{Guid.NewGuid():N}");
        try
        {
            var streamOptions = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
            };

            if (!OperatingSystem.IsWindows())
            {
                streamOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            using (var fs = new FileStream(tempPath, streamOptions))
            {
                fs.Write(envelope, 0, envelope.Length);
                fs.Flush(flushToDisk: true);
            }

            File.Move(tempPath, _tokenFilePath, overwrite: true);
        }
        catch
        {
            try
            {
                if (File.Exists(tempPath))
                {
                    File.Delete(tempPath);
                }
            }
            catch
            {
            }

            throw;
        }
    }

    private void ThrowIfTargetIsDirectory()
    {
        if (Directory.Exists(_tokenFilePath))
        {
            throw new IOException("MCP token store target path is a directory.");
        }
    }

    private static void ThrowIfReparsePoint(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException("MCP token store refuses symbolic links or reparse points.");
        }
    }

    private static bool IsValidFixedToken(string value)
    {
        if (value.Length != TokenHexLength)
        {
            return false;
        }

        foreach (var ch in value)
        {
            if (ch is not ((>= '0' and <= '9') or (>= 'A' and <= 'F')))
            {
                return false;
            }
        }

        return true;
    }

    private sealed class WindowsDpapiTokenProtector : IMcpTokenProtector
    {
        private const uint CryptProtectUiForbidden = 0x1;
        private const int MaxNativeBufferBytes = 64 * 1024;
        private static readonly byte[] DomainEntropy = "DiagSpan.Mcp.FixedToken.v1"u8.ToArray();

        public static WindowsDpapiTokenProtector Instance { get; } = new();

        public byte[] Protect(ReadOnlySpan<byte> plaintext) => Transform(plaintext, protect: true);

        public byte[] Unprotect(ReadOnlySpan<byte> ciphertext) => Transform(ciphertext, protect: false);

        private static byte[] Transform(ReadOnlySpan<byte> input, bool protect)
        {
            if (!OperatingSystem.IsWindows())
            {
                throw new PlatformNotSupportedException("Fixed MCP token protection requires Windows DPAPI (CurrentUser).");
            }

            if (input.IsEmpty || input.Length > MaxNativeBufferBytes)
            {
                throw new CryptographicException("Invalid MCP token buffer length.");
            }

            var managedInput = input.ToArray();
            var inputPtr = nint.Zero;
            var entropyPtr = nint.Zero;
            var dataOut = default(DataBlob);

            try
            {
                inputPtr = Marshal.AllocHGlobal(managedInput.Length);
                Marshal.Copy(managedInput, 0, inputPtr, managedInput.Length);

                entropyPtr = Marshal.AllocHGlobal(DomainEntropy.Length);
                Marshal.Copy(DomainEntropy, 0, entropyPtr, DomainEntropy.Length);

                var dataIn = new DataBlob { CbData = (uint)managedInput.Length, PbData = inputPtr };
                var entropy = new DataBlob { CbData = (uint)DomainEntropy.Length, PbData = entropyPtr };

                // CurrentUser scope: CRYPTPROTECT_LOCAL_MACHINE is intentionally NOT set.
                var succeeded = protect
                    ? CryptProtectData(ref dataIn, null, ref entropy, nint.Zero, nint.Zero, CryptProtectUiForbidden, out dataOut)
                    : CryptUnprotectData(ref dataIn, nint.Zero, ref entropy, nint.Zero, nint.Zero, CryptProtectUiForbidden, out dataOut);

                if (!succeeded || dataOut.PbData == nint.Zero || dataOut.CbData == 0 || dataOut.CbData > MaxNativeBufferBytes)
                {
                    throw new CryptographicException(
                        protect
                            ? "Failed to protect MCP token using Windows DPAPI."
                            : "Failed to unprotect MCP token using Windows DPAPI.");
                }

                var result = new byte[dataOut.CbData];
                Marshal.Copy(dataOut.PbData, result, 0, (int)dataOut.CbData);
                return result;
            }
            finally
            {
                if (protect)
                {
                    CryptographicOperations.ZeroMemory(managedInput);
                }

                ZeroAndFreeHGlobal(inputPtr, managedInput.Length);
                ZeroAndFreeHGlobal(entropyPtr, DomainEntropy.Length);
                FreeLocalAlloc(ref dataOut, zeroBeforeFree: !protect);
            }
        }

        private static void ZeroAndFreeHGlobal(nint ptr, int length)
        {
            if (ptr == nint.Zero)
            {
                return;
            }

            if (length > 0 && length <= MaxNativeBufferBytes)
            {
                Marshal.Copy(new byte[length], 0, ptr, length);
            }

            Marshal.FreeHGlobal(ptr);
        }

        private static void FreeLocalAlloc(ref DataBlob blob, bool zeroBeforeFree)
        {
            if (blob.PbData == nint.Zero)
            {
                return;
            }

            if (zeroBeforeFree && blob.CbData > 0 && blob.CbData <= MaxNativeBufferBytes)
            {
                Marshal.Copy(new byte[blob.CbData], 0, blob.PbData, (int)blob.CbData);
            }

            _ = LocalFree(blob.PbData);
            blob = default;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DataBlob
        {
            public uint CbData;
            public nint PbData;
        }

        [DllImport("crypt32.dll", SetLastError = true, ExactSpelling = true, CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptProtectData(
            ref DataBlob pDataIn,
            string? szDataDescr,
            ref DataBlob pOptionalEntropy,
            nint pvReserved,
            nint pPromptStruct,
            uint dwFlags,
            out DataBlob pDataOut);

        [DllImport("crypt32.dll", SetLastError = true, ExactSpelling = true, CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptUnprotectData(
            ref DataBlob pDataIn,
            nint ppszDataDescr,
            ref DataBlob pOptionalEntropy,
            nint pvReserved,
            nint pPromptStruct,
            uint dwFlags,
            out DataBlob pDataOut);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern nint LocalFree(nint hMem);
    }
}
