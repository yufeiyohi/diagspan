using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using DiagSpan.Core.Configuration;
using DiagSpan.Core.Transport;

namespace DiagSpan.Core.Overview;

public enum ApprovedEndpointValidationError
{
    None = 0,
    NoMethodEnabled = 1,
    InvalidDomainName = 2,
    InvalidPrivateIpv4 = 3,
    InvalidTcpPort = 4,
}

public sealed record ApprovedEndpointValidationResult(
    bool IsValid,
    ApprovedEndpoint? Endpoint,
    ApprovedEndpointValidationError Error);

/// <summary>
/// Device-local, user-specified single health-check destination exposed to remote requests solely
/// under the fixed alias <see cref="ServiceAlias"/>. Remote callers can never specify arbitrary
/// addresses, domains, ports, CIDR ranges, or batch targets.
/// </summary>
public sealed record ApprovedEndpoint
{
    public const string ServiceAlias = "service";

    public bool AllowDns { get; init; }
    public bool AllowTcp { get; init; }
    public bool AllowIcmp { get; init; }
    public string? ExactDomainName { get; init; }
    public IPAddress? PrivateUnicastIpv4 { get; init; }
    public int? TcpPort { get; init; }

    public static ApprovedEndpointValidationResult TryCreate(
        bool allowDns,
        string? rawDomainName,
        bool allowTcp,
        bool allowIcmp,
        string? rawPrivateIpv4,
        string? rawTcpPort)
    {
        if (!allowDns && !allowTcp && !allowIcmp)
        {
            return new ApprovedEndpointValidationResult(
                IsValid: false,
                Endpoint: null,
                Error: ApprovedEndpointValidationError.NoMethodEnabled);
        }

        string? validatedDomain = null;
        if (allowDns)
        {
            if (!TryValidateExactDomainName(rawDomainName, out validatedDomain))
            {
                return new ApprovedEndpointValidationResult(
                    IsValid: false,
                    Endpoint: null,
                    Error: ApprovedEndpointValidationError.InvalidDomainName);
            }
        }

        IPAddress? validatedIp = null;
        if (allowTcp || allowIcmp)
        {
            if (!TryParsePrivateUnicastIpv4(rawPrivateIpv4, out validatedIp))
            {
                return new ApprovedEndpointValidationResult(
                    IsValid: false,
                    Endpoint: null,
                    Error: ApprovedEndpointValidationError.InvalidPrivateIpv4);
            }
        }

        int? validatedPort = null;
        if (allowTcp)
        {
            if (!PortValidator.TryParsePort(rawTcpPort, out var parsedPort))
            {
                return new ApprovedEndpointValidationResult(
                    IsValid: false,
                    Endpoint: null,
                    Error: ApprovedEndpointValidationError.InvalidTcpPort);
            }

            validatedPort = parsedPort;
        }

        return new ApprovedEndpointValidationResult(
            IsValid: true,
            Endpoint: new ApprovedEndpoint
            {
                AllowDns = allowDns,
                AllowTcp = allowTcp,
                AllowIcmp = allowIcmp,
                ExactDomainName = validatedDomain,
                PrivateUnicastIpv4 = validatedIp,
                TcpPort = validatedPort,
            },
            Error: ApprovedEndpointValidationError.None);
    }

    public static bool TryValidateExactDomainName(string? rawDomainName, out string? normalizedDomain)
    {
        normalizedDomain = null;
        if (string.IsNullOrWhiteSpace(rawDomainName))
        {
            return false;
        }

        var trimmed = rawDomainName.Trim();
        if (trimmed.Length is < 3 or > 253)
        {
            return false;
        }

        // Reject schemes, paths, ports, wildcards, whitespace, leading/trailing dots, or IP literals.
        if (trimmed.StartsWith('.') || trimmed.EndsWith('.') || IPAddress.TryParse(trimmed, out _))
        {
            return false;
        }

        var labels = trimmed.Split('.');
        if (labels.Length < 2)
        {
            return false;
        }

        foreach (var label in labels)
        {
            if (label.Length is < 1 or > 63 || label[0] == '-' || label[^1] == '-')
            {
                return false;
            }

            foreach (var ch in label)
            {
                var isAsciiAlphaNum = (ch >= 'a' && ch <= 'z')
                    || (ch >= 'A' && ch <= 'Z')
                    || (ch >= '0' && ch <= '9');
                if (!isAsciiAlphaNum && ch != '-')
                {
                    return false;
                }
            }
        }

        // Reject all-numeric top-level label (prevents disguised IPv4 / octal / shorthand forms).
        var tld = labels[^1];
        var tldAllDigits = true;
        foreach (var ch in tld)
        {
            if (ch is < '0' or > '9')
            {
                tldAllDigits = false;
                break;
            }
        }

        if (tldAllDigits)
        {
            return false;
        }

        normalizedDomain = trimmed.ToLowerInvariant();
        return true;
    }

    public static bool TryParsePrivateUnicastIpv4(string? rawIpv4, out IPAddress? address)
    {
        address = null;
        if (string.IsNullOrWhiteSpace(rawIpv4))
        {
            return false;
        }

        var trimmed = rawIpv4.Trim();
        if (!IPAddress.TryParse(trimmed, out var parsed)
            || parsed.AddressFamily != AddressFamily.InterNetwork
            || parsed.IsIPv4MappedToIPv6
            || !string.Equals(parsed.ToString(), trimmed, StringComparison.Ordinal))
        {
            return false;
        }

        Span<byte> b = stackalloc byte[4];
        if (!parsed.TryWriteBytes(b, out var written) || written != 4)
        {
            return false;
        }

        var is10 = b[0] == 10;
        var is172 = b[0] == 172 && b[1] is >= 16 and <= 31;
        var is192 = b[0] == 192 && b[1] == 168;
        if (!is10 && !is172 && !is192)
        {
            return false;
        }

        // Reject RFC1918 block network and broadcast boundaries.
        var isBlockBoundary =
            (is10 && ((b[1] == 0 && b[2] == 0 && b[3] == 0) || (b[1] == 255 && b[2] == 255 && b[3] == 255)))
            || (is172 && ((b[1] == 16 && b[2] == 0 && b[3] == 0) || (b[1] == 31 && b[2] == 255 && b[3] == 255)))
            || (is192 && ((b[2] == 0 && b[3] == 0) || (b[2] == 255 && b[3] == 255)));
        if (isBlockBoundary)
        {
            return false;
        }

        address = parsed;
        return true;
    }
}

public sealed record EndpointProbeOutcome(
    bool Success,
    long? LatencyMs,
    string? ErrorCode);

public interface IEndpointProbeExecutor
{
    Task<EndpointProbeOutcome> CheckDnsAsync(string exactDomainName, CancellationToken cancellationToken);
    Task<EndpointProbeOutcome> CheckTcpAsync(IPAddress privateIpv4, int port, CancellationToken cancellationToken);
    Task<EndpointProbeOutcome> CheckIcmpAsync(IPAddress privateIpv4, CancellationToken cancellationToken);
}

public sealed record ApprovedEndpointCheckOptions
{
    public TimeSpan ProbeTimeout { get; init; } = TimeSpan.FromSeconds(2);
    public int MaxChecksPerWindow { get; init; } = 6;
    public TimeSpan RateLimitWindow { get; init; } = TimeSpan.FromSeconds(60);
}

public sealed class ApprovedEndpointChecker : IEndpointChecks, IDisposable
{
    public const string MethodDns = "dns";
    public const string MethodTcp = "tcp";
    public const string MethodIcmp = "icmp";

    private const int MaxRequestedMethods = 4;

    private readonly ApprovedServices? _services;
    private readonly IEndpointProbeExecutor _executor;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _probeTimeout;
    private readonly int _maxChecksPerWindow;
    private readonly TimeSpan _rateLimitWindow;
    private readonly SemaphoreSlim _concurrencyGate = new(1, 1);
    private readonly object _rateSync = new();
    private readonly Queue<DateTimeOffset> _recentCheckTimes = new();
    private int _disposed;

    public ApprovedEndpointChecker(
        ApprovedEndpoint? endpoint,
        IEndpointProbeExecutor? executor = null,
        ApprovedEndpointCheckOptions? options = null,
        TimeProvider? timeProvider = null,
        ApprovedServices? services = null)
    {
        var opt = options ?? new ApprovedEndpointCheckOptions();
        _probeTimeout = ClampDuration(opt.ProbeTimeout, TimeSpan.FromMilliseconds(200), TimeSpan.FromSeconds(5));
        _maxChecksPerWindow = Math.Clamp(opt.MaxChecksPerWindow, 1, 30);
        _rateLimitWindow = ClampDuration(opt.RateLimitWindow, TimeSpan.FromSeconds(5), TimeSpan.FromMinutes(10));

        _services = endpoint is null ? null : services ?? ApprovedServices.Parse(endpoint, null);
        _executor = executor ?? new LocalEndpointProbeExecutor(_probeTimeout);
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public async Task<ProbeResult[]> CheckAsync(
        string[] targets,
        string[] methods,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();

        var now = _timeProvider.GetUtcNow();

        if (_services is null)
        {
            return [new ProbeResult(ApprovedEndpoint.ServiceAlias, "none", false, null, "ConnectivityNotAuthorized", now)];
        }

        // Resolve a single local alias only. All aliases share one concurrency gate and rate budget.
        if (targets is not [string alias] || _services.Resolve(alias) is not { } endpoint)
        {
            return [new ProbeResult(ApprovedEndpoint.ServiceAlias, "none", false, null, "TargetNotAllowed", now)];
        }

        if (methods is null || methods.Length == 0 || methods.Length > MaxRequestedMethods)
        {
            return [new ProbeResult(alias, "none", false, null, "MethodNotAllowed", now)];
        }

        if (!TryAcquireRateLimitSlot(now))
        {
            var limited = new ProbeResult[methods.Length];
            for (var i = 0; i < methods.Length; i++)
            {
                limited[i] = new ProbeResult(
                    alias,
                    NormalizeMethodLabel(methods[i]),
                    false,
                    null,
                    "RateLimited",
                    now);
            }

            return limited;
        }

        await _concurrencyGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var seenMethods = new HashSet<string>(StringComparer.Ordinal);
            var results = new List<ProbeResult>(methods.Length);

            foreach (var rawMethod in methods)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var checkedAt = _timeProvider.GetUtcNow();
                var normalized = NormalizeWhitelistedMethod(rawMethod);

                if (normalized is null)
                {
                    results.Add(new ProbeResult(
                        alias,
                        "unknown",
                        false,
                        null,
                        "MethodNotAllowed",
                        checkedAt));
                    continue;
                }

                if (!seenMethods.Add(normalized))
                {
                    results.Add(new ProbeResult(
                        alias,
                        normalized,
                        false,
                        null,
                        "DuplicateMethod",
                        checkedAt));
                    continue;
                }

                var outcome = await ExecuteAuthorizedProbeAsync(endpoint, normalized, cancellationToken).ConfigureAwait(false);
                results.Add(new ProbeResult(
                    alias,
                    normalized,
                    outcome.Success,
                    outcome.Success ? outcome.LatencyMs : null,
                    outcome.Success ? null : (outcome.ErrorCode ?? "ProbeFailed"),
                    _timeProvider.GetUtcNow()));
            }

            return results.ToArray();
        }
        finally
        {
            _concurrencyGate.Release();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _concurrencyGate.Dispose();
        }
    }

    private async Task<EndpointProbeOutcome> ExecuteAuthorizedProbeAsync(
        ApprovedEndpoint endpoint,
        string method,
        CancellationToken callerToken)
    {
        switch (method)
        {
            case MethodDns:
                if (!endpoint.AllowDns || string.IsNullOrWhiteSpace(endpoint.ExactDomainName))
                {
                    return new EndpointProbeOutcome(false, null, "MethodNotAuthorized");
                }

                return await RunBoundedProbeAsync(
                    ct => _executor.CheckDnsAsync(endpoint.ExactDomainName, ct),
                    callerToken).ConfigureAwait(false);

            case MethodTcp:
                if (!endpoint.AllowTcp || endpoint.PrivateUnicastIpv4 is null || endpoint.TcpPort is null)
                {
                    return new EndpointProbeOutcome(false, null, "MethodNotAuthorized");
                }

                return await RunBoundedProbeAsync(
                    ct => _executor.CheckTcpAsync(endpoint.PrivateUnicastIpv4, endpoint.TcpPort.Value, ct),
                    callerToken).ConfigureAwait(false);

            case MethodIcmp:
                if (!endpoint.AllowIcmp || endpoint.PrivateUnicastIpv4 is null)
                {
                    return new EndpointProbeOutcome(false, null, "MethodNotAuthorized");
                }

                return await RunBoundedProbeAsync(
                    ct => _executor.CheckIcmpAsync(endpoint.PrivateUnicastIpv4, ct),
                    callerToken).ConfigureAwait(false);

            default:
                return new EndpointProbeOutcome(false, null, "MethodNotAllowed");
        }
    }

    private async Task<EndpointProbeOutcome> RunBoundedProbeAsync(
        Func<CancellationToken, Task<EndpointProbeOutcome>> probe,
        CancellationToken callerToken)
    {
        using var timeoutCts = new CancellationTokenSource(_probeTimeout);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(callerToken, timeoutCts.Token);

        try
        {
            var outcome = await probe(linkedCts.Token).WaitAsync(linkedCts.Token).ConfigureAwait(false);
            return outcome ?? new EndpointProbeOutcome(false, null, "ProbeFailed");
        }
        catch (OperationCanceledException) when (callerToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return new EndpointProbeOutcome(false, null, "TimedOut");
        }
        catch (TimeoutException)
        {
            return new EndpointProbeOutcome(false, null, "TimedOut");
        }
        catch
        {
            return new EndpointProbeOutcome(false, null, "ProbeFailed");
        }
    }

    private bool TryAcquireRateLimitSlot(DateTimeOffset nowUtc)
    {
        lock (_rateSync)
        {
            var cutoff = nowUtc - _rateLimitWindow;
            while (_recentCheckTimes.Count > 0 && _recentCheckTimes.Peek() <= cutoff)
            {
                _recentCheckTimes.Dequeue();
            }

            if (_recentCheckTimes.Count >= _maxChecksPerWindow)
            {
                return false;
            }

            _recentCheckTimes.Enqueue(nowUtc);
            return true;
        }
    }

    private static string? NormalizeWhitelistedMethod(string? rawMethod)
    {
        if (string.IsNullOrWhiteSpace(rawMethod))
        {
            return null;
        }

        return rawMethod.Trim().ToLowerInvariant() switch
        {
            MethodDns => MethodDns,
            MethodTcp => MethodTcp,
            MethodIcmp => MethodIcmp,
            _ => null,
        };
    }

    private static string NormalizeMethodLabel(string? rawMethod)
        => NormalizeWhitelistedMethod(rawMethod) ?? "unknown";

    private static TimeSpan ClampDuration(TimeSpan value, TimeSpan min, TimeSpan max)
    {
        if (value < min)
        {
            return min;
        }

        return value > max ? max : value;
    }

    /// <summary>
    /// Minimal local-only probe executor. Never sends application-layer payloads and only executes
    /// against the device-user-approved destination when explicitly triggered by an authorized check.
    /// </summary>
    private sealed class LocalEndpointProbeExecutor(TimeSpan icmpTimeout) : IEndpointProbeExecutor
    {
        public async Task<EndpointProbeOutcome> CheckDnsAsync(string exactDomainName, CancellationToken cancellationToken)
        {
            var sw = Stopwatch.StartNew();
            try
            {
                var addresses = await Dns.GetHostAddressesAsync(exactDomainName, cancellationToken).ConfigureAwait(false);
                sw.Stop();
                return addresses.Length > 0
                    ? new EndpointProbeOutcome(true, Math.Max(0L, sw.ElapsedMilliseconds), null)
                    : new EndpointProbeOutcome(false, null, "DnsNoRecords");
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (SocketException)
            {
                return new EndpointProbeOutcome(false, null, "DnsResolutionFailed");
            }
            catch
            {
                return new EndpointProbeOutcome(false, null, "DnsError");
            }
        }

        public async Task<EndpointProbeOutcome> CheckTcpAsync(IPAddress privateIpv4, int port, CancellationToken cancellationToken)
        {
            var sw = Stopwatch.StartNew();
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
            {
                LingerState = new LingerOption(true, 0),
            };

            try
            {
                // Handshake only; immediately close without sending or reading any application-layer data.
                await socket.ConnectAsync(new IPEndPoint(privateIpv4, port), cancellationToken).ConfigureAwait(false);
                sw.Stop();
                return new EndpointProbeOutcome(true, Math.Max(0L, sw.ElapsedMilliseconds), null);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (SocketException ex)
            {
                var code = ex.SocketErrorCode switch
                {
                    SocketError.ConnectionRefused => "TcpConnectionRefused",
                    SocketError.TimedOut => "TimedOut",
                    SocketError.HostUnreachable or SocketError.NetworkUnreachable => "TcpUnreachable",
                    _ => "TcpConnectFailed",
                };
                return new EndpointProbeOutcome(false, null, code);
            }
            catch
            {
                return new EndpointProbeOutcome(false, null, "TcpError");
            }
        }

        public async Task<EndpointProbeOutcome> CheckIcmpAsync(IPAddress privateIpv4, CancellationToken cancellationToken)
        {
            using var ping = new Ping();
            try
            {
                // Minimal single echo with empty payload buffer.
                var reply = await ping.SendPingAsync(
                    privateIpv4,
                    icmpTimeout,
                    Array.Empty<byte>(),
                    new PingOptions(64, false),
                    cancellationToken).ConfigureAwait(false);

                return reply.Status == IPStatus.Success
                    ? new EndpointProbeOutcome(true, Math.Max(0L, reply.RoundtripTime), null)
                    : new EndpointProbeOutcome(false, null, reply.Status == IPStatus.TimedOut ? "TimedOut" : "IcmpFailed");
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch
            {
                return new EndpointProbeOutcome(false, null, "IcmpError");
            }
        }
    }
}
