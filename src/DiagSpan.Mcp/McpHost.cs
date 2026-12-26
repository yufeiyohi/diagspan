using System.Buffers.Text;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Sessions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModelContextProtocol;
using ModelContextProtocol.AspNetCore;
using ModelContextProtocol.Protocol;

namespace DiagSpan.Mcp;

public sealed class McpHost : IAsyncDisposable
{
    private const int TokenByteLength = 32;

    private readonly Func<IReadOnlyList<DeviceSessionSnapshot>> _sessionsProvider;
    private readonly McpHostOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly SemaphoreSlim _lifecycleLock = new(1, 1);

    private RunningHostState? _state;
    private bool _disposed;

    public McpHost(
        Func<IReadOnlyList<DeviceSessionSnapshot>> sessionsProvider,
        McpHostOptions? options = null,
        TimeProvider? timeProvider = null)
    {
        _sessionsProvider = sessionsProvider ?? throw new ArgumentNullException(nameof(sessionsProvider));
        _options = options ?? new McpHostOptions();
        _timeProvider = timeProvider ?? TimeProvider.System;
        _options.Validate(_timeProvider);
    }

    public bool IsRunning => Volatile.Read(ref _state) is not null;

    public int Port => Volatile.Read(ref _state)?.Port ?? 0;

    public string? Endpoint => Volatile.Read(ref _state)?.Endpoint;

    public string? Token => Volatile.Read(ref _state)?.Token;

    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        cancellationToken.ThrowIfCancellationRequested();

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (_state is not null)
            {
                throw new InvalidOperationException("McpHost is already running.");
            }

            RunningHostState? candidate = null;
            try
            {
                candidate = CreateHostState();
                await candidate.App.StartAsync(cancellationToken).ConfigureAwait(false);

                var boundPort = ExtractBoundPort(candidate.App, candidate.Policy);
                candidate.SetBoundPort(boundPort);
                candidate.SecurityGate.SetBoundPort(boundPort);

                Volatile.Write(ref _state, candidate);
                candidate = null;
            }
            catch
            {
                if (candidate is not null)
                {
                    await CleanupStateAsync(candidate).ConfigureAwait(false);
                }

                throw;
            }
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        if (_disposed)
        {
            return;
        }

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var current = Interlocked.Exchange(ref _state, null);
            if (current is not null)
            {
                await CleanupStateAsync(current, cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public bool TryGetDeviceId(string sessionId, out string deviceId)
    {
        var current = Volatile.Read(ref _state);
        if (current is null)
        {
            deviceId = string.Empty;
            return false;
        }

        return current.Registry.TryGetDeviceId(sessionId, out deviceId);
    }

    public bool TryGetSessionId(string deviceId, out string sessionId)
    {
        var current = Volatile.Read(ref _state);
        if (current is null)
        {
            sessionId = string.Empty;
            return false;
        }

        return current.Registry.TryGetSessionId(deviceId, out sessionId);
    }

    public IReadOnlyDictionary<string, string> GetActiveDeviceIdMap()
    {
        var current = Volatile.Read(ref _state);
        if (current is null)
        {
            return new Dictionary<string, string>(StringComparer.Ordinal);
        }

        return current.Registry.GetActiveDeviceIdMap();
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        await _lifecycleLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            var current = Interlocked.Exchange(ref _state, null);
            if (current is not null)
            {
                await CleanupStateAsync(current).ConfigureAwait(false);
            }
        }
        finally
        {
            _lifecycleLock.Release();
            _lifecycleLock.Dispose();
        }
    }

    private RunningHostState CreateHostState()
    {
        var policy = _options.Validate(_timeProvider);
        var (token, tokenSha256) = ResolveToken();
        IReadOnlyList<DeviceSessionSnapshot> EligibleSessions() => !_options.AllowLanHttp
            ? _sessionsProvider()
            : _sessionsProvider().Where(s => s.LatestOverview is { RemoteMcpConsent: true, LanHttpConsent: true, Diagnostics: not null }).ToArray();
        var registry = new OpaqueDeviceSessionRegistry(EligibleSessions, _timeProvider);
        var rateLimiter = new FixedWindowRateLimiter(new FixedWindowRateLimiterOptions
        {
            PermitLimit = _options.RateLimitPermitLimit,
            Window = _options.RateLimitWindow,
            QueueLimit = 0,
            QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
            AutoReplenishment = true,
        });
        var concurrencyGate = new SemaphoreSlim(_options.MaxConcurrentRequests, _options.MaxConcurrentRequests);
        var hostShutdownCts = new CancellationTokenSource();
        var cursorCodec = new McpCursorCodec();
        var auditSessionId = $"aud_{RequestJournal.NewId()}";
        var runStartedAtUtc = _timeProvider.GetUtcNow();
        var authIdentity = _options.PersistentTokenProvider is not null ? "bearer_persistent" : "bearer_ephemeral";
        var httpContextAccessor = new HttpContextAccessor();
        var journal = _options.AuditJournalOverride
            ?? (_options.Journal is not null ? new RequestJournalAdapter(_options.Journal) : null);
        McpRefreshCoordinator? refreshCoordinator = null;
        var securityGate = new McpSecurityGate(
            tokenSha256,
            _options.MaxRequestBodyBytes,
            _options.RequestTimeout,
            _timeProvider,
            rateLimiter,
            concurrencyGate,
            policy,
            _options.RequestLog,
            journal,
            auditSessionId);

        WebApplication? app = null;
        try
        {
            // CreateEmptyBuilder ensures appsettings.json, ASPNETCORE_URLS, Kestrel env config,
            // default logging providers, and CORS are never automatically loaded.
            var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());

            builder.Logging.ClearProviders();
            builder.Logging.SetMinimumLevel(LogLevel.None);

            builder.WebHost.UseKestrelCore();
            builder.WebHost.ConfigureKestrel(kestrel =>
            {
                kestrel.AddServerHeader = false;
                kestrel.Limits.MaxRequestBodySize = _options.MaxRequestBodyBytes;
                kestrel.Limits.MaxRequestHeadersTotalSize = 8 * 1024;
                kestrel.Limits.MaxRequestHeaderCount = 32;
                kestrel.Limits.MaxRequestLineSize = 1024;
                kestrel.Limits.MaxConcurrentConnections = _options.MaxConcurrentConnections;
                kestrel.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(5);
                kestrel.Limits.KeepAliveTimeout = TimeSpan.FromSeconds(30);

                kestrel.Listen(policy.ListenAddress, _options.Port, listenOptions =>
                {
                    listenOptions.Protocols = HttpProtocols.Http1;
                    if (policy.UseTls)
                    {
                        listenOptions.UseHttps(httpsOptions =>
                        {
                            httpsOptions.ServerCertificate = _options.ServerCertificate!;
                            httpsOptions.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
                        });
                    }
                });
            });

            builder.Services.AddRouting();
            builder.Services.AddSingleton<IHttpContextAccessor>(httpContextAccessor);
            builder.Services.AddSingleton(registry);

            DiagSpanMcpTools? toolsRef = null;
            refreshCoordinator = new McpRefreshCoordinator(
                registry,
                _options.Refresh,
                journal,
                _timeProvider,
                auditSessionId,
                authIdentity,
                (reqId, devId) => toolsRef?.TrackIssuedRequest(reqId, devId));

            var tools = new DiagSpanMcpTools(
                registry,
                _options,
                _timeProvider,
                httpContextAccessor,
                auditSessionId,
                runStartedAtUtc,
                cursorCodec,
                refreshCoordinator,
                hostShutdownCts.Token);
            toolsRef = tools;

            builder.Services
                .AddMcpServer(serverOptions =>
                {
                    serverOptions.ServerInfo = new Implementation
                    {
                        Name = _options.ServerName,
                        Version = _options.ServerVersion,
                    };
                })
                .WithHttpTransport(httpOptions =>
                {
                    httpOptions.SessionMode = HttpServerSessionMode.Stateless;
#pragma warning disable MCP9004 // Explicitly keep legacy SSE disabled.
                    httpOptions.EnableLegacySse = false;
#pragma warning restore MCP9004
                    httpOptions.TimeProvider = _timeProvider;
                })
                .WithTools(tools, McpJsonSerializerDefaults.Options)
                .WithMessageFilters(filters =>
                {
                    filters.AddIncomingFilter(next => async (messageContext, ct) =>
                    {
                        var method = messageContext.JsonRpcMessage switch
                        {
                            JsonRpcRequest req => req.Method,
                            JsonRpcNotification notif => notif.Method,
                            _ => null,
                        };
                        McpRequestObservationContext.RecordMcpMethod(method);
                        await next(messageContext, ct).ConfigureAwait(false);
                    });
                })
                .WithRequestFilters(filters =>
                {
                    filters.AddListToolsFilter(next => async (request, ct) =>
                    {
                        McpRequestObservationContext.RecordMcpMethod(McpRequestOperations.ToolsList);
                        return await next(request, ct).ConfigureAwait(false);
                    });

                    filters.AddCallToolFilter(next => async (request, ct) =>
                    {
                        McpRequestObservationContext.RecordMcpMethod(McpRequestOperations.ToolsCall);
                        DiagSpanToolErrorContext.BeginScope();
                        try
                        {
                            var result = await next(request, ct).ConfigureAwait(false);
                            var sanitized = SanitizeCallToolResult(result);
                            if (sanitized.IsError == true)
                            {
                                McpRequestObservationContext.MarkToolError();
                            }

                            return sanitized;
                        }
                        catch
                        {
                            McpRequestObservationContext.MarkToolError();
                            var kind = DiagSpanToolErrorContext.TryTake(out var recorded)
                                ? recorded
                                : DiagSpanToolErrorKind.InvalidToolRequest;
                            return CreateSafeToolErrorResult(kind);
                        }
                        finally
                        {
                            DiagSpanToolErrorContext.EndScope();
                        }
                    });
                });

            app = builder.Build();
            app.Use(securityGate.InvokeAsync);
            app.UseRouting();
            app.MapMcp("/mcp");

            return new RunningHostState(
                app,
                registry,
                securityGate,
                policy,
                rateLimiter,
                concurrencyGate,
                refreshCoordinator,
                cursorCodec,
                hostShutdownCts,
                token,
                tokenSha256);
        }
        catch
        {
            if (app is not null)
            {
                try
                {
                    app.DisposeAsync().AsTask().GetAwaiter().GetResult();
                }
                catch
                {
                    // Best-effort cleanup on construction failure.
                }
            }

            refreshCoordinator?.Dispose();
            cursorCodec.Dispose();
            hostShutdownCts.Dispose();
            rateLimiter.Dispose();
            concurrencyGate.Dispose();
            CryptographicOperations.ZeroMemory(tokenSha256);
            throw;
        }
    }

    private (string Token, byte[] TokenSha256) ResolveToken()
    {
        if (_options.PersistentTokenProvider is null)
        {
            return GenerateToken();
        }

        var token = _options.PersistentTokenProvider();
        if (!McpNetworkPolicy.IsValidPersistentToken(token))
        {
            throw new InvalidOperationException(
                "Persistent MCP token must be a 64-character uppercase hexadecimal string representing 32 random bytes.");
        }

        var tokenUtf8 = Encoding.UTF8.GetBytes(token);
        var tokenSha256 = SHA256.HashData(tokenUtf8);
        CryptographicOperations.ZeroMemory(tokenUtf8);
        return (token, tokenSha256);
    }

    private static CallToolResult SanitizeCallToolResult(CallToolResult result)
    {
        if (result.IsError != true)
        {
            return result;
        }

        var kind = DiagSpanToolErrorContext.TryTake(out var recorded)
            ? recorded
            : DiagSpanToolErrorKind.InvalidToolRequest;

        return CreateSafeToolErrorResult(kind);
    }

    private static CallToolResult CreateSafeToolErrorResult(DiagSpanToolErrorKind kind)
    {
        var constantSafeMessage = McpToolErrorMessages.FromKind(kind);
        var safeErrorCode = McpToolErrorMessages.CodeFromKind(kind);

        return new CallToolResult
        {
            IsError = true,
            Content =
            [
                new TextContentBlock { Text = constantSafeMessage },
            ],
            StructuredContent = JsonSerializer.SerializeToElement(
                new McpToolErrorPayload(safeErrorCode, constantSafeMessage),
                McpJsonSerializerDefaults.Options),
        };
    }

    private static int ExtractBoundPort(WebApplication app, McpNetworkPolicy policy)
    {
        var server = app.Services.GetRequiredService<IServer>();
        var addressesFeature = server.Features.Get<IServerAddressesFeature>();
        var addresses = addressesFeature?.Addresses;

        if (addresses is null || addresses.Count != 1)
        {
            throw new InvalidOperationException("MCP host failed to bind to a single address.");
        }

        var boundAddress = addresses.First();
        var expectedScheme = policy.UseTls ? Uri.UriSchemeHttps : Uri.UriSchemeHttp;

        if (!Uri.TryCreate(boundAddress, UriKind.Absolute, out var uri)
            || !string.Equals(uri.Scheme, expectedScheme, StringComparison.OrdinalIgnoreCase)
            || !IPAddress.TryParse(uri.DnsSafeHost, out var ip)
            || ip.AddressFamily != policy.ListenAddress.AddressFamily
            || !ip.Equals(policy.ListenAddress)
            || uri.Port <= 0)
        {
            throw new InvalidOperationException("MCP host bound address violated configured network policy.");
        }

        return uri.Port;
    }

    private static (string Token, byte[] TokenSha256) GenerateToken()
    {
        Span<byte> randomBytes = stackalloc byte[TokenByteLength];
        RandomNumberGenerator.Fill(randomBytes);

        var token = Base64Url.EncodeToString(randomBytes);
        var tokenUtf8 = Encoding.UTF8.GetBytes(token);
        var tokenSha256 = SHA256.HashData(tokenUtf8);

        CryptographicOperations.ZeroMemory(randomBytes);
        CryptographicOperations.ZeroMemory(tokenUtf8);
        return (token, tokenSha256);
    }

    private static async Task CleanupStateAsync(RunningHostState state, CancellationToken cancellationToken = default)
    {
        try
        {
            state.HostShutdownCts.Cancel();
        }
        catch
        {
            // Best-effort shutdown cancellation.
        }

        state.RefreshCoordinator.Dispose();
        state.CursorCodec.Dispose();
        state.Registry.Clear();
        CryptographicOperations.ZeroMemory(state.TokenSha256);

        try
        {
            await state.App.StopAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            // Ignore stop errors during cleanup/teardown.
        }

        try
        {
            await state.App.DisposeAsync().ConfigureAwait(false);
        }
        catch
        {
            // Ignore dispose errors during cleanup/teardown.
        }

        state.HostShutdownCts.Dispose();
        state.RateLimiter.Dispose();
        state.ConcurrencyGate.Dispose();
    }

    private sealed class RunningHostState
    {
        public RunningHostState(
            WebApplication app,
            OpaqueDeviceSessionRegistry registry,
            McpSecurityGate securityGate,
            McpNetworkPolicy policy,
            RateLimiter rateLimiter,
            SemaphoreSlim concurrencyGate,
            McpRefreshCoordinator refreshCoordinator,
            McpCursorCodec cursorCodec,
            CancellationTokenSource hostShutdownCts,
            string token,
            byte[] tokenSha256)
        {
            App = app;
            Registry = registry;
            SecurityGate = securityGate;
            Policy = policy;
            RateLimiter = rateLimiter;
            ConcurrencyGate = concurrencyGate;
            RefreshCoordinator = refreshCoordinator;
            CursorCodec = cursorCodec;
            HostShutdownCts = hostShutdownCts;
            Token = token;
            TokenSha256 = tokenSha256;
        }

        public WebApplication App { get; }
        public OpaqueDeviceSessionRegistry Registry { get; }
        public McpSecurityGate SecurityGate { get; }
        public McpNetworkPolicy Policy { get; }
        public RateLimiter RateLimiter { get; }
        public SemaphoreSlim ConcurrencyGate { get; }
        public McpRefreshCoordinator RefreshCoordinator { get; }
        public McpCursorCodec CursorCodec { get; }
        public CancellationTokenSource HostShutdownCts { get; }
        public string Token { get; }
        public byte[] TokenSha256 { get; }
        public int Port { get; private set; }
        public string? Endpoint { get; private set; }

        public void SetBoundPort(int port)
        {
            Port = port;
            Endpoint = Policy.FormatEndpoint(port);
        }
    }
}
