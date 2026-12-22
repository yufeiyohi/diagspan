using System.Net;
using System.Security.Cryptography.X509Certificates;

namespace DiagSpan.Mcp;

public sealed record McpHostOptions
{
    public int Port { get; init; }
    public IPAddress ListenAddress { get; init; } = IPAddress.Loopback;
    public IPAddress? AllowedRemoteAddress { get; init; }
    public X509Certificate2? ServerCertificate { get; init; }
    public Func<string>? PersistentTokenProvider { get; init; }
    public McpRequestLog? RequestLog { get; init; }
    public long MaxRequestBodyBytes { get; init; } = 64 * 1024;
    public int MaxConcurrentRequests { get; init; } = 8;
    public int MaxConcurrentConnections { get; init; } = 32;
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public int RateLimitPermitLimit { get; init; } = 120;
    public TimeSpan RateLimitWindow { get; init; } = TimeSpan.FromMinutes(1);
    public string ServerName { get; init; } = "DiagSpan";
    public string ServerVersion { get; init; } = "0.2.0";

    internal McpNetworkPolicy Validate(
        TimeProvider? timeProvider = null,
        Func<IReadOnlyCollection<IPAddress>>? localAddressesProvider = null)
    {
        if (Port is < 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(Port), "Port must be between 0 and 65535.");
        }

        if (MaxRequestBodyBytes <= 0 || MaxRequestBodyBytes > 1024 * 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxRequestBodyBytes), "MaxRequestBodyBytes must be between 1 and 1048576.");
        }

        if (MaxConcurrentRequests <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentRequests), "MaxConcurrentRequests must be positive.");
        }

        if (MaxConcurrentConnections <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentConnections), "MaxConcurrentConnections must be positive.");
        }

        if (RequestTimeout <= TimeSpan.Zero || RequestTimeout > TimeSpan.FromMinutes(5))
        {
            throw new ArgumentOutOfRangeException(nameof(RequestTimeout), "RequestTimeout must be between 1ms and 5 minutes.");
        }

        if (RateLimitPermitLimit <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(RateLimitPermitLimit), "RateLimitPermitLimit must be positive.");
        }

        if (RateLimitWindow <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(RateLimitWindow), "RateLimitWindow must be positive.");
        }

        if (string.IsNullOrWhiteSpace(ServerName))
        {
            throw new ArgumentException("ServerName is required.", nameof(ServerName));
        }

        if (string.IsNullOrWhiteSpace(ServerVersion))
        {
            throw new ArgumentException("ServerVersion is required.", nameof(ServerVersion));
        }

        return McpNetworkPolicy.ValidateAndCreate(this, timeProvider, localAddressesProvider);
    }
}
