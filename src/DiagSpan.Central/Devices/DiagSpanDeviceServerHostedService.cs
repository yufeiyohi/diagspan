using System.Net;
using System.Security.Cryptography.X509Certificates;
using DiagSpan.Central.Configuration;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Storage;
using DiagSpan.Core.Transport;
using Microsoft.Extensions.Options;

namespace DiagSpan.Central.Devices;

public sealed class DiagSpanDeviceServerHostedService : IHostedService, IDeviceServerAccessor, IAsyncDisposable
{
    private readonly Func<DeviceServerOptions> _getDeviceOptions;
    private readonly ITrustedDeviceStore _trustedDeviceStore;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<DiagSpanDeviceServerHostedService> _logger;

    private DiagSpanTlsServer? _server;
    private X509Certificate2? _certificate;

    [ActivatorUtilitiesConstructor]
    public DiagSpanDeviceServerHostedService(
        IOptionsMonitor<CentralOptions> optionsMonitor,
        ITrustedDeviceStore trustedDeviceStore,
        TimeProvider timeProvider,
        ILogger<DiagSpanDeviceServerHostedService> logger)
    {
        _getDeviceOptions = () => optionsMonitor.CurrentValue.DeviceServer;
        _trustedDeviceStore = trustedDeviceStore;
        _timeProvider = timeProvider;
        _logger = logger;
    }

    public DiagSpanDeviceServerHostedService(
        IOptions<CentralOptions> options,
        ITrustedDeviceStore trustedDeviceStore,
        TimeProvider timeProvider,
        ILogger<DiagSpanDeviceServerHostedService> logger)
    {
        _getDeviceOptions = () => options.Value.DeviceServer;
        _trustedDeviceStore = trustedDeviceStore;
        _timeProvider = timeProvider;
        _logger = logger;
    }

    public bool IsRunning => _server?.IsRunning == true;
    public IPEndPoint? BoundEndPoint => _server?.BoundEndPoint;
    public string? ServerFingerprintDisplay => _server?.ServerFingerprintDisplay;
    public SessionManager? SessionManager => _server?.SessionManager;

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        var cfg = _getDeviceOptions();
        if (!cfg.Enabled)
        {
            _logger.LogInformation("DiagSpan mTLS device server is disabled.");
            return;
        }

        if (!IPAddress.TryParse(cfg.BindAddress, out var bindAddress))
        {
            throw new InvalidOperationException("Central:DeviceServer:BindAddress is not a valid IP address.");
        }

        if (cfg.Port < 0 || cfg.Port > 65535)
        {
            throw new InvalidOperationException("Central:DeviceServer:Port must be between 0 and 65535.");
        }

        var cert = DeviceServerCertificateLoader.LoadAndValidate(cfg, _timeProvider);
        try
        {
            var serverOptions = new DiagSpanServerOptions
            {
                BindAddress = bindAddress,
                Port = cfg.Port,
                ServerCertificate = cert,
                TrustedDeviceStore = _trustedDeviceStore,
                ApprovalOptions = new ApprovalOptions
                {
                    ApprovalTimeout = TimeSpan.FromSeconds(Math.Clamp(cfg.ApprovalTimeoutSeconds, 5, 300)),
                },
                SessionOptions = new DiagSpan.Core.Sessions.SessionOptions
                {
                    SessionLifetime = TimeSpan.FromMinutes(Math.Clamp(cfg.SessionLifetimeMinutes, 5, 1440)),
                    DisconnectGracePeriod = TimeSpan.FromSeconds(Math.Clamp(cfg.DisconnectGraceSeconds, 5, 300)),
                },
            };

            var server = new DiagSpanTlsServer(serverOptions, _timeProvider);
            await server.StartAsync(cancellationToken).ConfigureAwait(false);

            _certificate = cert;
            _server = server;

            _logger.LogInformation(
                "DiagSpan v4 mTLS device server started on port {Port} with SPKI fingerprint {Fingerprint}.",
                server.BoundEndPoint?.Port,
                server.ServerFingerprintDisplay);
        }
        catch
        {
            cert.Dispose();
            throw;
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        var server = Interlocked.Exchange(ref _server, null);
        if (server is not null)
        {
            await server.StopAsync(cancellationToken).ConfigureAwait(false);
            await server.DisposeAsync().ConfigureAwait(false);
        }

        var cert = Interlocked.Exchange(ref _certificate, null);
        cert?.Dispose();
    }

    public Task<bool> ApprovePendingRequestAsync(string requestId, CancellationToken ct)
    {
        var server = _server;
        if (server is null || !server.IsRunning)
        {
            return Task.FromResult(false);
        }

        return server.ApprovePendingRequestAsync(requestId, ct);
    }

    public Task<bool> RejectPendingRequestAsync(string requestId, CancellationToken ct)
    {
        var server = _server;
        if (server is null || !server.IsRunning)
        {
            return Task.FromResult(false);
        }

        return server.RejectPendingRequestAsync(requestId, ct);
    }

    public Task<RevocationResult> RevokeAndDeleteDeviceAsync(string clientKeyId, CancellationToken ct)
    {
        var server = _server;
        if (server is not null && server.IsRunning)
        {
            return server.RevokeAndDeleteDeviceAsync(clientKeyId, ct);
        }

        var deleted = _trustedDeviceStore.Delete(clientKeyId);
        return Task.FromResult(new RevocationResult(deleted, Array.Empty<string>(), Array.Empty<string>()));
    }

    public Task<bool> RefreshForMcpAsync(string sessionId, long generation, string requestId, CancellationToken ct)
    {
        var server = _server;
        if (server is null || !server.IsRunning)
        {
            return Task.FromResult(false);
        }

        return server.RefreshForMcpAsync(sessionId, generation, requestId, ct);
    }

    public Task<ProbeResult[]?> CheckForMcpAsync(
        string sessionId,
        long generation,
        string requestId,
        string[] targets,
        string[] methods,
        CancellationToken ct)
    {
        var server = _server;
        if (server is null || !server.IsRunning)
        {
            return Task.FromResult<ProbeResult[]?>(null);
        }

        return server.CheckForMcpAsync(sessionId, generation, requestId, targets, methods, ct);
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync(CancellationToken.None).ConfigureAwait(false);
    }
}
