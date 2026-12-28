using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.RateLimiting;
using DiagSpan.Central.Configuration;
using DiagSpan.Central.Devices;
using DiagSpan.Central.Diagnostics;
using DiagSpan.Central.Groups;
using DiagSpan.Central.History;
using DiagSpan.Central.Mcp;
using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;
using DiagSpan.Central.Security;
using DiagSpan.Central.SystemSettings;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Storage;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Options;
using ModelContextProtocol.AspNetCore;
using ModelContextProtocol.Protocol;

if (args.Length > 0
    && (string.Equals(args[0], "hash-password", StringComparison.OrdinalIgnoreCase)
        || string.Equals(args[0], "--hash-password", StringComparison.OrdinalIgnoreCase)))
{
    var exitCode = PasswordHashCli.Run(Console.In, Console.Out, Console.Error);
    Environment.Exit(exitCode);
    return;
}

var builder = WebApplication.CreateBuilder(args);

// Never log MCP SDK JSON-RPC request/response payloads or arguments.
builder.Logging.AddFilter("ModelContextProtocol", LogLevel.None);

builder.Services.Configure<CentralOptions>(builder.Configuration.GetSection(CentralOptions.SectionName));
builder.Services.AddSingleton<SystemSettingsOverlayState>();
builder.Services.AddSingleton<IPostConfigureOptions<CentralOptions>, SystemSettingsPostConfigureOptions>();
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddHttpContextAccessor();

var dpKeysPath = builder.Configuration["Central:Storage:DataProtectionKeysPath"];
if (!string.IsNullOrWhiteSpace(dpKeysPath))
{
    var dir = Directory.CreateDirectory(dpKeysPath.Trim());
    builder.Services.AddDataProtection()
        .SetApplicationName("DiagSpan.Central")
        .PersistKeysToFileSystem(dir);
}

builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
    options.SerializerOptions.Converters.Add(new UtcIsoDateTimeOffsetConverter());
});

static bool IsInMemoryTestingEnabled(IServiceProvider sp)
{
    var env = sp.GetRequiredService<IHostEnvironment>();
    var opts = sp.GetRequiredService<IOptions<CentralOptions>>().Value;
    return env.IsEnvironment("Testing") && opts.Storage.UseInMemoryForTesting;
}

builder.Services.AddSingleton<InMemoryHealthProbe>();
builder.Services.AddSingleton<InMemoryUserPreferenceStore>();
builder.Services.AddSingleton<InMemoryTrustedDeviceStore>();
builder.Services.AddSingleton<InMemorySessionOwnershipStore>();
builder.Services.AddSingleton<InMemorySessionWorkStore>();
builder.Services.AddSingleton<InMemoryMcpStore>();
builder.Services.AddSingleton<InMemoryHistoryStore>(sp => new InMemoryHistoryStore(
    sp.GetRequiredService<InMemoryTrustedDeviceStore>(),
    () => sp.GetRequiredService<InMemoryDeviceGroupStore>().GetDeviceMembershipsSnapshot()));
builder.Services.AddSingleton<InMemoryAuditStore>();
builder.Services.AddSingleton<InMemorySystemSettingsStore>();
builder.Services.AddSingleton<InMemoryDeviceGroupStore>(sp => new InMemoryDeviceGroupStore(
    sp.GetRequiredService<InMemorySessionOwnershipStore>(),
    sp.GetRequiredService<InMemorySessionWorkStore>(),
    sp.GetRequiredService<InMemoryHistoryStore>()));

builder.Services.AddSingleton<MySqlConnectionFactory>(sp =>
{
    var opts = sp.GetRequiredService<IOptions<CentralOptions>>().Value;
    return new MySqlConnectionFactory(opts.Storage.ConnectionString);
});

builder.Services.AddSingleton<IDbConnectionFactory>(sp => sp.GetRequiredService<MySqlConnectionFactory>());

builder.Services.AddSingleton<ICentralHealthProbe>(sp =>
    IsInMemoryTestingEnabled(sp)
        ? sp.GetRequiredService<InMemoryHealthProbe>()
        : sp.GetRequiredService<MySqlConnectionFactory>());

builder.Services.AddSingleton<ICentralSchemaInitializer>(sp =>
    IsInMemoryTestingEnabled(sp)
        ? new NoOpSchemaInitializer()
        : new MySqlSchemaInitializer(sp.GetRequiredService<IDbConnectionFactory>()));

builder.Services.AddHostedService<CentralStartupSecurityService>();
builder.Services.AddHostedService<CentralStartupStorageService>();

builder.Services.AddSingleton<IUserPreferenceStore>(sp =>
    IsInMemoryTestingEnabled(sp)
        ? sp.GetRequiredService<InMemoryUserPreferenceStore>()
        : new MySqlUserPreferenceStore(sp.GetRequiredService<IDbConnectionFactory>()));

builder.Services.AddSingleton<ITrustedDeviceStore>(sp =>
    IsInMemoryTestingEnabled(sp)
        ? sp.GetRequiredService<InMemoryTrustedDeviceStore>()
        : new MySqlTrustedDeviceStore(sp.GetRequiredService<IDbConnectionFactory>()));

builder.Services.AddSingleton<ISessionOwnershipStore>(sp =>
    IsInMemoryTestingEnabled(sp)
        ? sp.GetRequiredService<InMemorySessionOwnershipStore>()
        : new MySqlSessionOwnershipStore(sp.GetRequiredService<IDbConnectionFactory>()));

builder.Services.AddSingleton<IDeviceGroupStore>(sp =>
    IsInMemoryTestingEnabled(sp)
        ? sp.GetRequiredService<InMemoryDeviceGroupStore>()
        : new MySqlDeviceGroupStore(sp.GetRequiredService<IDbConnectionFactory>()));

builder.Services.AddSingleton<ISessionWorkStore>(sp =>
    IsInMemoryTestingEnabled(sp)
        ? sp.GetRequiredService<InMemorySessionWorkStore>()
        : new MySqlSessionWorkStore(sp.GetRequiredService<IDbConnectionFactory>()));

builder.Services.AddSingleton<IMcpStore>(sp =>
    IsInMemoryTestingEnabled(sp)
        ? sp.GetRequiredService<InMemoryMcpStore>()
        : new MySqlMcpStore(sp.GetRequiredService<IDbConnectionFactory>()));

builder.Services.AddSingleton<IHistoryStore>(sp =>
    IsInMemoryTestingEnabled(sp)
        ? sp.GetRequiredService<InMemoryHistoryStore>()
        : new MySqlHistoryStore(sp.GetRequiredService<IDbConnectionFactory>()));

builder.Services.AddSingleton<IAuditStore>(sp =>
    IsInMemoryTestingEnabled(sp)
        ? sp.GetRequiredService<InMemoryAuditStore>()
        : new MySqlAuditStore(sp.GetRequiredService<IDbConnectionFactory>()));

builder.Services.AddSingleton<ISystemSettingsStore>(sp =>
    IsInMemoryTestingEnabled(sp)
        ? sp.GetRequiredService<InMemorySystemSettingsStore>()
        : new MySqlSystemSettingsStore(sp.GetRequiredService<IDbConnectionFactory>()));

builder.Services.AddSingleton<CentralAuditLogger>();
builder.Services.AddSingleton<SystemSettingsService>();
builder.Services.AddSingleton<DiagnosticHistoryService>();
builder.Services.AddSingleton<HistoryRetentionCleanupHostedService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<HistoryRetentionCleanupHostedService>());

builder.Services.AddSingleton<SessionActionGuard>();
builder.Services.AddSingleton<McpTokenRateLimiter>();

builder.Services.AddSingleton<IAuthProvider, LocalAdminAuthProvider>();
builder.Services.AddSingleton<IAuthProvider, LdapAuthProvider>();
builder.Services.AddSingleton<LdapAuthProvider>(sp => new LdapAuthProvider(
    sp.GetRequiredService<IOptionsMonitor<CentralOptions>>(),
    sp.GetRequiredService<ILogger<LdapAuthProvider>>()));
builder.Services.AddSingleton<ICentralAuthenticator, CentralAuthenticator>();
builder.Services.AddSingleton<ILiveMcpIdentityResolver, LiveMcpIdentityResolver>();
builder.Services.AddSingleton<McpBearerAuthenticator>();

builder.Services.AddSingleton<IStaffScopeResolver, DefaultStaffScopeResolver>();
builder.Services.AddSingleton<ILdapSessionScopeSnapshotStore, InMemoryLdapSessionScopeSnapshotStore>();
builder.Services.AddSingleton<CentralAccessAuthorizer>();
builder.Services.AddSingleton<CentralMutationGate>();
builder.Services.AddSingleton<SessionDiagnosticsService>();
builder.Services.AddSingleton<CentralMcpTools>();

builder.Services
    .AddMcpServer(serverOptions =>
    {
        serverOptions.ServerInfo = new Implementation
        {
            Name = "DiagSpan Central",
            Version = "0.3.1",
        };
    })
    .WithHttpTransport(httpOptions =>
    {
        httpOptions.SessionMode = HttpServerSessionMode.Stateless;
#pragma warning disable MCP9004 // Explicitly keep legacy SSE disabled.
        httpOptions.EnableLegacySse = false;
#pragma warning restore MCP9004
    })
    .WithTools<CentralMcpTools>(CentralMcpTools.SerializerOptions)
    .WithRequestFilters(filters =>
    {
        filters.AddCallToolFilter(next => async (request, ct) =>
        {
            try
            {
                return await next(request, ct).ConfigureAwait(false);
            }
            catch (CentralMcpToolException ex)
            {
                return new CallToolResult
                {
                    IsError = true,
                    Content = [new TextContentBlock { Text = ex.SafeMessage }],
                };
            }
            catch
            {
                return new CallToolResult
                {
                    IsError = true,
                    Content = [new TextContentBlock { Text = "Tool request could not be completed." }],
                };
            }
        });
    });

builder.Services.AddOptions<HttpServerTransportOptions>()
    .Configure<TimeProvider>((options, timeProvider) => options.TimeProvider = timeProvider);

builder.Services.AddSingleton<DiagSpanDeviceServerHostedService>(sp => new DiagSpanDeviceServerHostedService(
    sp.GetRequiredService<IOptionsMonitor<CentralOptions>>(),
    sp.GetRequiredService<ITrustedDeviceStore>(),
    sp.GetRequiredService<TimeProvider>(),
    sp.GetRequiredService<ILogger<DiagSpanDeviceServerHostedService>>()));
builder.Services.AddSingleton<IDeviceServerAccessor>(sp => sp.GetRequiredService<DiagSpanDeviceServerHostedService>());
builder.Services.AddHostedService(sp => sp.GetRequiredService<DiagSpanDeviceServerHostedService>());

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie();

builder.Services.AddOptions<CookieAuthenticationOptions>(CookieAuthenticationDefaults.AuthenticationScheme)
    .Configure<IOptions<CentralOptions>, TimeProvider>((options, centralOptionsAccessor, timeProvider) =>
    {
        var timeoutMinutes = Math.Clamp(centralOptionsAccessor.Value.SessionTimeoutMinutes, 5, 1440);
        options.TimeProvider = timeProvider;
        options.Cookie.Name = CentralAuthSession.CookieName;
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.Path = "/";
        options.Cookie.IsEssential = true;
        options.SlidingExpiration = false;
        options.ExpireTimeSpan = TimeSpan.FromMinutes(timeoutMinutes);
        options.Events = new CookieAuthenticationEvents
        {
            OnRedirectToLogin = ctx =>
            {
                ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                return ctx.Response.WriteAsJsonAsync(new ErrorResponse("Authentication required."));
            },
            OnRedirectToAccessDenied = ctx =>
            {
                ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                return ctx.Response.WriteAsJsonAsync(new ErrorResponse("Access denied."));
            },
        };
    });

builder.Services.AddAuthorization();

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.OnRejected = async (ctx, ct) =>
    {
        ctx.HttpContext.Response.StatusCode = StatusCodes.Status429TooManyRequests;
        await ctx.HttpContext.Response.WriteAsJsonAsync(
            new ErrorResponse("Too many authentication attempts. Please try again later."),
            ct);
    };

    options.AddPolicy("login", httpContext =>
    {
        var rateOpts = httpContext.RequestServices
            .GetRequiredService<IOptionsMonitor<CentralOptions>>().CurrentValue.RateLimit;
        var permitLimit = Math.Clamp(rateOpts.LoginPermitLimit, SystemSettingsLimits.MinLoginPermitLimit, SystemSettingsLimits.MaxLoginPermitLimit);
        var windowSeconds = Math.Clamp(rateOpts.LoginWindowSeconds, SystemSettingsLimits.MinLoginWindowSeconds, SystemSettingsLimits.MaxLoginWindowSeconds);
        var window = TimeSpan.FromSeconds(windowSeconds);
        var remoteKey = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var partitionKey = $"{remoteKey}|{permitLimit}|{windowSeconds}";

        return RateLimitPartition.GetFixedWindowLimiter(
            partitionKey,
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = permitLimit,
                Window = window,
                QueueLimit = 0,
                AutoReplenishment = true,
            });
    });
});

builder.Services.AddOptions<ForwardedHeadersOptions>()
    .Configure<IOptions<CentralOptions>>((options, centralOptionsAccessor) =>
    {
        ForwardedHeadersConfigValidator.Configure(options, centralOptionsAccessor.Value.Proxy);
    });

var app = builder.Build();

// Validate process-start Linux OpenLDAP TLS policy (when LDAP is enabled) and trusted proxy
// configuration eagerly on startup, failing closed without mutating process environment.
var startupOptions = app.Services.GetRequiredService<IOptions<CentralOptions>>().Value;
LinuxLdapTlsPolicy.ValidateForStartup(startupOptions.Ldap);
ForwardedHeadersConfigValidator.Validate(startupOptions.Proxy);

app.UseForwardedHeaders();
app.UseDefaultFiles();
app.UseStaticFiles();

app.UseRouting();
app.UseMiddleware<ApiNoStoreCacheMiddleware>();
app.UseMiddleware<CentralMcpGateMiddleware>();

app.UseWhen(
    ctx => !ctx.Request.Path.StartsWithSegments("/mcp", StringComparison.OrdinalIgnoreCase),
    branch =>
    {
        branch.UseRateLimiter();
        branch.UseAuthentication();
        branch.UseAuthorization();
        branch.UseMiddleware<ApiSecurityGuardMiddleware>();
    });

app.MapGet("/health/live", () => Results.Ok(new HealthResponse("healthy")));

app.MapGet("/health", async (ICentralHealthProbe probe, CancellationToken ct) =>
{
    var healthy = await probe.IsHealthyAsync(ct);
    return healthy
        ? Results.Ok(new HealthResponse("healthy"))
        : Results.Json(new HealthResponse("unhealthy"), statusCode: StatusCodes.Status503ServiceUnavailable);
});

app.MapGet("/api/me", async (
    HttpContext httpContext,
    IUserPreferenceStore preferenceStore,
    CancellationToken ct) =>
{
    if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out var csrfToken))
    {
        return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
    }

    var savedLayout = await preferenceStore.GetLayoutAsync(user!.Provider, user.UserKey, ct);
    var effectiveLayout = savedLayout ?? CentralRoles.DefaultLayoutFor(user.Role);
    return Results.Ok(new MeResponse(user.Username, user.Role, effectiveLayout, csrfToken!));
});

app.MapPost("/api/login", async (
    HttpContext httpContext,
    LoginRequest? request,
    ICentralAuthenticator authenticator,
    IUserPreferenceStore preferenceStore,
    IMcpStore mcpStore,
    ILdapSessionScopeSnapshotStore scopeSnapshotStore,
    CentralAuditLogger auditLogger,
    IOptionsMonitor<CentralOptions> centralOptionsMonitor,
    TimeProvider timeProvider,
    CancellationToken ct) =>
{
    if (request is null)
    {
        return Results.Json(new ErrorResponse("Authentication failed."), statusCode: StatusCodes.Status401Unauthorized);
    }

    var user = await authenticator.AuthenticateAsync(request.Provider, request.Username, request.Password, ct);
    if (user is null)
    {
        // Never record untrusted client-submitted login usernames in central audit.
        await auditLogger.RecordAsync(AuditSources.Web, "anonymous", AuditActions.AuthLogin, null, "denied");
        return Results.Json(new ErrorResponse("Authentication failed."), statusCode: StatusCodes.Status401Unauthorized);
    }

    var nowUtc = timeProvider.GetUtcNow();
    var ensuredUser = await mcpStore.EnsureUserAsync(user.Provider, user.UserKey, user.Username, nowUtc, ct);
    await auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.AuthLogin, ensuredUser.UserId, "ok");

    var timeoutMinutes = Math.Clamp(
        centralOptionsMonitor.CurrentValue.SessionTimeoutMinutes,
        SystemSettingsLimits.MinSessionTimeoutMinutes,
        SystemSettingsLimits.MaxSessionTimeoutMinutes);
    var expiresAtUtc = nowUtc.AddMinutes(timeoutMinutes);

    var sessionUser = user;
    if (string.Equals(user.Provider, CentralAuthProviders.Ldap, StringComparison.Ordinal)
        && !string.Equals(user.Role, CentralRoles.Admin, StringComparison.Ordinal))
    {
        if (!scopeSnapshotStore.TryCreateSnapshot(
            user.Provider,
            user.UserKey,
            user.DirectoryGroupDns,
            expiresAtUtc,
            out var handle))
        {
            return Results.Json(new ErrorResponse("Authentication failed."), statusCode: StatusCodes.Status401Unauthorized);
        }

        sessionUser = user with { ScopeSnapshotHandle = handle };
    }

    var (principal, csrfToken) = CentralAuthSession.CreatePrincipal(sessionUser);
    await httpContext.SignInAsync(
        CookieAuthenticationDefaults.AuthenticationScheme,
        principal,
        new AuthenticationProperties
        {
            IsPersistent = false,
            AllowRefresh = false,
            IssuedUtc = nowUtc,
            ExpiresUtc = expiresAtUtc,
        });

    var savedLayout = await preferenceStore.GetLayoutAsync(user.Provider, user.UserKey, ct);
    var effectiveLayout = savedLayout ?? CentralRoles.DefaultLayoutFor(user.Role);
    return Results.Ok(new MeResponse(user.Username, user.Role, effectiveLayout, csrfToken));
}).RequireRateLimiting("login");

app.MapPut("/api/me/layout", async (
    HttpContext httpContext,
    UpdateLayoutRequest? request,
    IUserPreferenceStore preferenceStore,
    TimeProvider timeProvider,
    CancellationToken ct) =>
{
    if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
    {
        return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
    }

    var layout = request?.Layout?.Trim().ToLowerInvariant();
    if (!CentralLayouts.IsValid(layout))
    {
        return Results.Json(new ErrorResponse("Layout must be 'table' or 'board'."), statusCode: StatusCodes.Status400BadRequest);
    }

    await preferenceStore.SaveLayoutAsync(user!.Provider, user.UserKey, layout!, timeProvider.GetUtcNow(), ct);
    return Results.Ok(new UpdateLayoutResponse(layout!));
});

app.MapPost("/api/logout", async (
    HttpContext httpContext,
    ILdapSessionScopeSnapshotStore scopeSnapshotStore,
    CentralAuditLogger auditLogger) =>
{
    if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
    {
        return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
    }

    scopeSnapshotStore.Remove(user!.ScopeSnapshotHandle);
    await httpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    await auditLogger.RecordAsync(AuditSources.Web, user.Username, AuditActions.AuthLogout, null, "ok");
    return Results.NoContent();
});

app.MapGet("/api/device-groups", async (
    HttpContext httpContext,
    CentralAccessAuthorizer authorizer,
    IDeviceGroupStore deviceGroupStore,
    CancellationToken ct) =>
{
    if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
    {
        return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
    }

    var scope = await authorizer.ResolveScopeAsync(user!, ct);
    if (!CentralAccessAuthorizer.CanViewScopedResources(user!, scope))
    {
        return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
    }

    var allGroups = await deviceGroupStore.GetAllGroupsAsync(ct);
    var dtos = scope.HasAllDevicesScope
        ? allGroups.Select(static g => new DeviceGroupDto(g.Id, g.Name, g.Cidrs, g.AdGroupDns)).ToList()
        : allGroups
            .Where(g => scope.AllowedGroupIds.Contains(g.Id))
            .Select(static g => new DeviceGroupDto(g.Id, g.Name, [], []))
            .ToList();

    return Results.Ok(dtos);
});

app.MapPost("/api/device-groups", async (
    HttpContext httpContext,
    UpsertDeviceGroupRequest? request,
    IDeviceGroupStore deviceGroupStore,
    CentralMutationGate mutationGate,
    CentralAuditLogger auditLogger,
    TimeProvider timeProvider,
    CancellationToken ct) =>
{
    if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
    {
        return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
    }

    if (!CentralAccessAuthorizer.CanManageGroupsAndDevices(user!))
    {
        return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
    }

    if (request is null)
    {
        return Results.Json(new ErrorResponse("Invalid request body."), statusCode: StatusCodes.Status400BadRequest);
    }

    if (!DeviceGroupValidator.TryValidateName(request.Name, out var name, out var normName, out var nameErr))
    {
        return Results.Json(new ErrorResponse(nameErr), statusCode: StatusCodes.Status400BadRequest);
    }

    if (!DeviceGroupValidator.TryValidateCidrs(request.Cidrs, out var cidrs, out var cidrErr))
    {
        return Results.Json(new ErrorResponse(cidrErr), statusCode: StatusCodes.Status400BadRequest);
    }

    if (!DeviceGroupValidator.TryValidateAdGroupDns(request.AdGroupDns, out var adDns, out var dnErr))
    {
        return Results.Json(new ErrorResponse(dnErr), statusCode: StatusCodes.Status400BadRequest);
    }

    using var mutationLock = await mutationGate.AcquireAsync(ct);
    var result = await deviceGroupStore.CreateGroupAsync(name, normName, cidrs, adDns, timeProvider.GetUtcNow(), ct);
    if (result.Status == DeviceGroupMutationStatus.Succeeded && result.Group is not null)
    {
        await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.DeviceGroupCreate, result.Group.Id, "ok");
    }

    return result.Status switch
    {
        DeviceGroupMutationStatus.Succeeded when result.Group is not null =>
            Results.Ok(new DeviceGroupDto(result.Group.Id, result.Group.Name, result.Group.Cidrs, result.Group.AdGroupDns)),
        DeviceGroupMutationStatus.DuplicateName =>
            Results.Json(new ErrorResponse("A device group with this name already exists."), statusCode: StatusCodes.Status409Conflict),
        DeviceGroupMutationStatus.DuplicateCidr =>
            Results.Json(new ErrorResponse("One or more CIDRs are already assigned to another device group."), statusCode: StatusCodes.Status409Conflict),
        _ => Results.Json(new ErrorResponse("Failed to create device group."), statusCode: StatusCodes.Status409Conflict),
    };
});

app.MapPut("/api/device-groups/{id}", async (
    string id,
    HttpContext httpContext,
    UpsertDeviceGroupRequest? request,
    IDeviceGroupStore deviceGroupStore,
    CentralMutationGate mutationGate,
    CentralAuditLogger auditLogger,
    TimeProvider timeProvider,
    CancellationToken ct) =>
{
    if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
    {
        return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
    }

    if (!CentralAccessAuthorizer.CanManageGroupsAndDevices(user!))
    {
        return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
    }

    if (request is null)
    {
        return Results.Json(new ErrorResponse("Invalid request body."), statusCode: StatusCodes.Status400BadRequest);
    }

    if (!DeviceGroupValidator.TryValidateName(request.Name, out var name, out var normName, out var nameErr))
    {
        return Results.Json(new ErrorResponse(nameErr), statusCode: StatusCodes.Status400BadRequest);
    }

    if (!DeviceGroupValidator.TryValidateCidrs(request.Cidrs, out var cidrs, out var cidrErr))
    {
        return Results.Json(new ErrorResponse(cidrErr), statusCode: StatusCodes.Status400BadRequest);
    }

    if (!DeviceGroupValidator.TryValidateAdGroupDns(request.AdGroupDns, out var adDns, out var dnErr))
    {
        return Results.Json(new ErrorResponse(dnErr), statusCode: StatusCodes.Status400BadRequest);
    }

    using var mutationLock = await mutationGate.AcquireAsync(ct);
    var result = await deviceGroupStore.UpdateGroupAsync(id, name, normName, cidrs, adDns, timeProvider.GetUtcNow(), ct);
    if (result.Status == DeviceGroupMutationStatus.Succeeded && result.Group is not null)
    {
        await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.DeviceGroupUpdate, result.Group.Id, "ok");
    }

    return result.Status switch
    {
        DeviceGroupMutationStatus.Succeeded when result.Group is not null =>
            Results.Ok(new DeviceGroupDto(result.Group.Id, result.Group.Name, result.Group.Cidrs, result.Group.AdGroupDns)),
        DeviceGroupMutationStatus.NotFound =>
            Results.Json(new ErrorResponse("Device group was not found."), statusCode: StatusCodes.Status404NotFound),
        DeviceGroupMutationStatus.DuplicateName =>
            Results.Json(new ErrorResponse("A device group with this name already exists."), statusCode: StatusCodes.Status409Conflict),
        DeviceGroupMutationStatus.DuplicateCidr =>
            Results.Json(new ErrorResponse("One or more CIDRs are already assigned to another device group."), statusCode: StatusCodes.Status409Conflict),
        _ => Results.Json(new ErrorResponse("Failed to update device group."), statusCode: StatusCodes.Status409Conflict),
    };
});

app.MapDelete("/api/device-groups/{id}", async (
    string id,
    HttpContext httpContext,
    IDeviceGroupStore deviceGroupStore,
    IDeviceServerAccessor deviceServer,
    CentralMutationGate mutationGate,
    CentralAuditLogger auditLogger,
    CancellationToken ct) =>
{
    if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
    {
        return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
    }

    if (!CentralAccessAuthorizer.CanManageGroupsAndDevices(user!))
    {
        return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
    }

    if (!await TryReadJsonObjectBodyAsync(httpContext.Request, ct))
    {
        return Results.Json(new ErrorResponse("Request body must be a JSON object."), statusCode: StatusCodes.Status400BadRequest);
    }

    using var mutationLock = await mutationGate.AcquireAsync(ct);
    var activePendingIds = new HashSet<string>(
        deviceServer.SessionManager?.GetPendingApprovals().Select(static p => p.RequestId) ?? [],
        StringComparer.Ordinal);

    var status = await deviceGroupStore.DeleteGroupAsync(id, activePendingIds, ct);
    if (status == DeviceGroupMutationStatus.Succeeded)
    {
        await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.DeviceGroupDelete, id, "ok");
    }

    return status switch
    {
        DeviceGroupMutationStatus.Succeeded => Results.NoContent(),
        DeviceGroupMutationStatus.NotFound =>
            Results.Json(new ErrorResponse("Device group was not found."), statusCode: StatusCodes.Status404NotFound),
        DeviceGroupMutationStatus.GroupNotEmpty =>
            Results.Json(new ErrorResponse("Device group is not empty."), statusCode: StatusCodes.Status409Conflict),
        _ => Results.Json(new ErrorResponse("Failed to delete device group."), statusCode: StatusCodes.Status409Conflict),
    };
});

app.MapGet("/api/devices", async (
    HttpContext httpContext,
    CentralAccessAuthorizer authorizer,
    IDeviceServerAccessor deviceServer,
    ITrustedDeviceStore trustedDeviceStore,
    IDeviceGroupStore deviceGroupStore,
    CancellationToken ct) =>
{
    if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
    {
        return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
    }

    var scope = await authorizer.ResolveScopeAsync(user!, ct);
    if (!CentralAccessAuthorizer.CanViewScopedResources(user!, scope))
    {
        return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
    }

    var allGroups = await deviceGroupStore.GetAllGroupsAsync(ct);
    var memberships = await deviceGroupStore.GetAllDeviceMembershipsAsync(ct);
    var cidrIndex = CidrRecommendationIndex.Build(
        allGroups,
        scope.HasAllDevicesScope ? null : scope.AllowedGroupIds);

    var sessionManager = deviceServer.SessionManager;
    var dtos = new List<ManagedDeviceDto>();

    if (sessionManager is not null)
    {
        foreach (var d in sessionManager.GetAllManagedDevices())
        {
            var groupId = memberships.TryGetValue(d.ClientKeyId, out var gid) ? gid : null;
            if (!scope.AllowsGroup(groupId))
            {
                continue;
            }

            dtos.Add(new ManagedDeviceDto(
                DeviceId: d.ClientKeyId,
                ComputerName: d.ComputerName,
                LastIp: d.LastIp,
                ClientVersion: d.ClientVersion,
                LastSeenAtUtc: d.LastSeenAtUtc.ToUniversalTime(),
                Online: d.IsOnline,
                GroupId: groupId,
                SuggestedGroupId: cidrIndex.MatchLongestPrefix(d.LastIp),
                SessionId: d.IsOnline ? d.ActiveSessionId : null));
        }
    }
    else
    {
        foreach (var d in trustedDeviceStore.GetAll())
        {
            var groupId = memberships.TryGetValue(d.ClientKeyId, out var gid) ? gid : null;
            if (!scope.AllowsGroup(groupId))
            {
                continue;
            }

            dtos.Add(new ManagedDeviceDto(
                DeviceId: d.ClientKeyId,
                ComputerName: d.ComputerName,
                LastIp: d.LastIp,
                ClientVersion: d.ClientVersion,
                LastSeenAtUtc: d.LastSeenAtUtc.ToUniversalTime(),
                Online: false,
                GroupId: groupId,
                SuggestedGroupId: cidrIndex.MatchLongestPrefix(d.LastIp),
                SessionId: null));
        }
    }

    return Results.Ok(dtos);
});

app.MapPut("/api/devices/{deviceId}/group", async (
    string deviceId,
    HttpContext httpContext,
    ITrustedDeviceStore trustedDeviceStore,
    IDeviceServerAccessor deviceServer,
    IDeviceGroupStore deviceGroupStore,
    SessionActionGuard actionGuard,
    CentralMutationGate mutationGate,
    TimeProvider timeProvider,
    CancellationToken ct) =>
{
    if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
    {
        return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
    }

    if (!CentralAccessAuthorizer.CanManageGroupsAndDevices(user!))
    {
        return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
    }

    var (parsedOk, targetGroupId) = await TryReadExplicitGroupIdAsync(httpContext.Request, ct);
    if (!parsedOk)
    {
        return Results.Json(
            new ErrorResponse("Request body must explicitly provide {\"groupId\": \"<id>\" | null}."),
            statusCode: StatusCodes.Status400BadRequest);
    }

    var normDevice = deviceId.Trim().ToLowerInvariant();

    using var mutationLock = await mutationGate.AcquireAsync(ct);

    if (trustedDeviceStore.GetByKeyId(normDevice) is null)
    {
        return Results.Json(new ErrorResponse("Device was not found."), statusCode: StatusCodes.Status404NotFound);
    }

    // Include both active Connected and TemporarilyOffline grace sessions so move cleanup is atomic with membership.
    var affectedSessions = deviceServer.SessionManager?.GetVisibleSessions()
        .Where(s => string.Equals(s.ClientKeyId, normDevice, StringComparison.Ordinal))
        .Select(static s => s.SessionId)
        .ToList() ?? [];

    var (status, changed) = await deviceGroupStore.MoveDeviceGroupAtomicallyAsync(
        normDevice,
        targetGroupId,
        affectedSessions,
        timeProvider.GetUtcNow(),
        ct);

    if (status == DeviceGroupMutationStatus.NotFound)
    {
        return Results.Json(new ErrorResponse("Device group was not found."), statusCode: StatusCodes.Status404NotFound);
    }

    if (changed && affectedSessions.Count > 0)
    {
        actionGuard.ClearForSessions(affectedSessions);
    }

    if (changed)
    {
        var auditLogger = httpContext.RequestServices.GetRequiredService<CentralAuditLogger>();
        await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.DeviceMove, normDevice, "ok");
    }

    return Results.NoContent();
});

app.MapPut("/api/approvals/{requestId}/group", async (
    string requestId,
    HttpContext httpContext,
    IDeviceServerAccessor deviceServer,
    IDeviceGroupStore deviceGroupStore,
    CentralMutationGate mutationGate,
    TimeProvider timeProvider,
    CancellationToken ct) =>
{
    if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
    {
        return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
    }

    if (!CentralAccessAuthorizer.CanManageGroupsAndDevices(user!))
    {
        return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
    }

    var (parsedOk, targetGroupId) = await TryReadExplicitGroupIdAsync(httpContext.Request, ct);
    if (!parsedOk)
    {
        return Results.Json(
            new ErrorResponse("Request body must explicitly provide {\"groupId\": \"<id>\" | null}."),
            statusCode: StatusCodes.Status400BadRequest);
    }

    using var mutationLock = await mutationGate.AcquireAsync(ct);

    var livePending = deviceServer.SessionManager?.GetPendingApprovals() ?? [];
    var activePendingIds = new HashSet<string>(livePending.Select(static p => p.RequestId), StringComparer.Ordinal);
    await deviceGroupStore.PruneObsoletePendingRoutesAsync(activePendingIds, CancellationToken.None);

    var pending = livePending.FirstOrDefault(p => string.Equals(p.RequestId, requestId, StringComparison.Ordinal));
    if (pending is null)
    {
        return Results.Json(new ErrorResponse("Pending approval request is no longer active."), statusCode: StatusCodes.Status409Conflict);
    }

    var status = await deviceGroupStore.SetPendingRouteAsync(
        pending.RequestId,
        pending.ClientKeyId,
        targetGroupId,
        timeProvider.GetUtcNow(),
        ct);

    if (status == DeviceGroupMutationStatus.Succeeded)
    {
        var auditLogger = httpContext.RequestServices.GetRequiredService<CentralAuditLogger>();
        await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.ApprovalRoute, pending.RequestId, "ok");
    }

    return status == DeviceGroupMutationStatus.NotFound
        ? Results.Json(new ErrorResponse("Device group was not found."), statusCode: StatusCodes.Status404NotFound)
        : Results.NoContent();
});

app.MapPost("/api/devices/{deviceId}/revoke", async (
    string deviceId,
    HttpContext httpContext,
    RevokeDeviceRequest? request,
    ITrustedDeviceStore trustedDeviceStore,
    IDeviceServerAccessor deviceServer,
    IDeviceGroupStore deviceGroupStore,
    ISessionOwnershipStore ownershipStore,
    ISessionWorkStore workStore,
    SessionActionGuard actionGuard,
    CentralMutationGate mutationGate,
    CancellationToken ct) =>
{
    if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
    {
        return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
    }

    if (!CentralAccessAuthorizer.CanManageGroupsAndDevices(user!))
    {
        return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
    }

    if (request?.Confirm != true)
    {
        return Results.Json(new ErrorResponse("Revocation requires {\"confirm\":true}."), statusCode: StatusCodes.Status400BadRequest);
    }

    var normDevice = deviceId.Trim().ToLowerInvariant();

    using var mutationLock = await mutationGate.AcquireAsync(ct);

    var visibleSessionsBefore = deviceServer.SessionManager?.GetVisibleSessions()
        .Where(s => string.Equals(s.ClientKeyId, normDevice, StringComparison.Ordinal))
        .Select(static s => s.SessionId)
        .ToList() ?? [];

    var exists = trustedDeviceStore.IsTrusted(normDevice) || visibleSessionsBefore.Count > 0;
    if (!exists)
    {
        return Results.Json(new ErrorResponse("Device was not found."), statusCode: StatusCodes.Status404NotFound);
    }

    var revocation = await deviceServer.RevokeAndDeleteDeviceAsync(normDevice, ct);

    // Post-transport revocation cleanup must not be skipped on HTTP cancellation.
    await deviceGroupStore.RemoveDeviceMembershipAsync(normDevice, CancellationToken.None);
    await deviceGroupStore.RemovePendingRoutesForDeviceAsync(normDevice, CancellationToken.None);
    var historyStore = httpContext.RequestServices.GetRequiredService<IHistoryStore>();
    var timeProvider = httpContext.RequestServices.GetRequiredService<TimeProvider>();
    await historyStore.InvalidateForDeviceAsync(normDevice, timeProvider.GetUtcNow(), CancellationToken.None);

    var sessionsToClean = visibleSessionsBefore
        .Concat(revocation.EndedSessionIds)
        .Distinct(StringComparer.Ordinal)
        .ToList();
    if (sessionsToClean.Count > 0)
    {
        await ownershipStore.RemoveForSessionsAsync(sessionsToClean, CancellationToken.None);
        await workStore.RemoveForSessionsAsync(sessionsToClean, CancellationToken.None);
        actionGuard.ClearForSessions(sessionsToClean);
    }

    var auditLogger = httpContext.RequestServices.GetRequiredService<CentralAuditLogger>();
    await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.DeviceRevoke, normDevice, "ok");

    return Results.NoContent();
});

app.MapGet("/api/dashboard", async (
    HttpContext httpContext,
    CentralAccessAuthorizer authorizer,
    IDeviceServerAccessor deviceServer,
    ITrustedDeviceStore trustedDeviceStore,
    IDeviceGroupStore deviceGroupStore,
    ISessionOwnershipStore ownershipStore,
    CancellationToken ct) =>
{
    if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
    {
        return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
    }

    var scope = await authorizer.ResolveScopeAsync(user!, ct);
    if (!CentralAccessAuthorizer.CanViewScopedResources(user!, scope))
    {
        return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
    }

    var allGroups = await deviceGroupStore.GetAllGroupsAsync(ct);
    var memberships = await deviceGroupStore.GetAllDeviceMembershipsAsync(ct);
    var pendingRoutes = await deviceGroupStore.GetAllPendingRoutesAsync(ct);
    var cidrIndex = CidrRecommendationIndex.Build(
        allGroups,
        scope.HasAllDevicesScope ? null : scope.AllowedGroupIds);

    var sessionManager = deviceServer.SessionManager;

    int managedCount;
    if (scope.HasAllDevicesScope)
    {
        managedCount = sessionManager is not null
            ? sessionManager.GetAllManagedDevices().Count
            : trustedDeviceStore.GetAll().Count;
    }
    else
    {
        var allDeviceKeys = sessionManager is not null
            ? sessionManager.GetAllManagedDevices().Select(static d => d.ClientKeyId)
            : trustedDeviceStore.GetAll().Select(static d => d.ClientKeyId);
        managedCount = allDeviceKeys.Count(k =>
            memberships.TryGetValue(k, out var gid) && scope.AllowedGroupIds.Contains(gid));
    }

    var pendingDtos = new List<PendingApprovalDto>();
    if (sessionManager is not null)
    {
        foreach (var p in sessionManager.GetPendingApprovals())
        {
            var route = pendingRoutes.TryGetValue(p.RequestId, out var r)
                && string.Equals(r.DeviceId, p.ClientKeyId, StringComparison.Ordinal)
                ? r
                : null;
            var routedGroupId = route?.GroupId;
            if (!scope.AllowsGroup(routedGroupId))
            {
                continue;
            }

            pendingDtos.Add(new PendingApprovalDto(
                RequestId: p.RequestId,
                RemoteAddress: p.RemoteAddress,
                ClientVersion: p.ClientVersion,
                Fingerprint: SpkiFingerprint.FormatForDisplay(p.ClientKeyId),
                ExpiresAtUtc: p.ExpiresAtUtc.ToUniversalTime(),
                GroupId: routedGroupId,
                SuggestedGroupId: cidrIndex.MatchLongestPrefix(p.RemoteAddress)));
        }
    }

    var scopedConnectedSessions = new List<(DeviceSessionSnapshot Session, string? GroupId)>();
    if (sessionManager is not null)
    {
        foreach (var s in sessionManager.GetVisibleSessions()
            .Where(static s => s.State == SessionState.Connected)
            .OrderByDescending(static s => s.ConnectedAtUtc))
        {
            var groupId = memberships.TryGetValue(s.ClientKeyId, out var gid) ? gid : null;
            if (!scope.AllowsGroup(groupId))
            {
                continue;
            }

            scopedConnectedSessions.Add((s, groupId));
        }
    }

    var owners = scopedConnectedSessions.Count > 0
        ? await ownershipStore.GetOwnersAsync(scopedConnectedSessions.Select(static x => x.Session.SessionId), ct)
        : new Dictionary<string, SessionOwnershipRecord>(StringComparer.Ordinal);

    var sessionDtos = scopedConnectedSessions
        .Select(x => new ActiveSessionDto(
            SessionId: x.Session.SessionId,
            ComputerName: x.Session.ComputerName,
            RemoteAddress: x.Session.RemoteAddress,
            ClientVersion: x.Session.ClientVersion,
            Owner: owners.TryGetValue(x.Session.SessionId, out var ownerRec) ? ownerRec.OwnerUsername : null,
            ConnectedAtUtc: x.Session.ConnectedAtUtc.ToUniversalTime(),
            GroupId: x.GroupId))
        .ToList();

    return Results.Ok(new DashboardResponse(managedCount, sessionDtos.Count, pendingDtos, sessionDtos));
});

static async Task<bool> TryReadJsonObjectBodyAsync(HttpRequest request, CancellationToken ct)
{
    try
    {
        using var doc = await JsonDocument.ParseAsync(request.Body, cancellationToken: ct);
        return doc.RootElement.ValueKind == JsonValueKind.Object;
    }
    catch (JsonException)
    {
        return false;
    }
}

static async Task<(bool Ok, string? GroupId)> TryReadExplicitGroupIdAsync(HttpRequest request, CancellationToken ct)
{
    try
    {
        using var doc = await JsonDocument.ParseAsync(request.Body, cancellationToken: ct);
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            return (false, null);
        }

        var propertyCount = 0;
        var hasGroupId = false;
        JsonElement groupIdElement = default;

        foreach (var prop in doc.RootElement.EnumerateObject())
        {
            propertyCount++;
            if (string.Equals(prop.Name, "groupId", StringComparison.Ordinal))
            {
                hasGroupId = true;
                groupIdElement = prop.Value;
            }
            else
            {
                return (false, null);
            }
        }

        if (!hasGroupId || propertyCount != 1)
        {
            return (false, null);
        }

        if (groupIdElement.ValueKind == JsonValueKind.Null)
        {
            return (true, null);
        }

        if (groupIdElement.ValueKind == JsonValueKind.String)
        {
            var raw = groupIdElement.GetString();
            if (string.IsNullOrWhiteSpace(raw))
            {
                return (false, null);
            }

            return (true, raw.Trim());
        }

        return (false, null);
    }
    catch (JsonException)
    {
        return (false, null);
    }
}

app.MapPost("/api/approvals/{requestId}/approve", async (
    string requestId,
    HttpContext httpContext,
    CentralAccessAuthorizer authorizer,
    IDeviceServerAccessor deviceServer,
    IDeviceGroupStore deviceGroupStore,
    CentralMutationGate mutationGate,
    TimeProvider timeProvider,
    CancellationToken ct) =>
{
    if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
    {
        return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
    }

    if (!await TryReadJsonObjectBodyAsync(httpContext.Request, ct))
    {
        return Results.Json(new ErrorResponse("Request body must be a JSON object."), statusCode: StatusCodes.Status400BadRequest);
    }

    using var mutationLock = await mutationGate.AcquireAsync(ct);

    // Resolve scope INSIDE the mutation gate so queued requests cannot act on revoked/remapped grants.
    var scope = await authorizer.ResolveScopeAsync(user!, ct);
    if (!scope.HasAnyScope || string.Equals(user!.Role, CentralRoles.Viewer, StringComparison.Ordinal))
    {
        return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
    }

    var livePending = deviceServer.SessionManager?.GetPendingApprovals() ?? [];
    var activePendingIds = new HashSet<string>(livePending.Select(static p => p.RequestId), StringComparer.Ordinal);
    await deviceGroupStore.PruneObsoletePendingRoutesAsync(activePendingIds, CancellationToken.None);

    var pending = livePending.FirstOrDefault(p => string.Equals(p.RequestId, requestId, StringComparison.Ordinal));
    var route = await deviceGroupStore.GetPendingRouteAsync(requestId, ct);

    if (route is not null
        && (pending is null || !string.Equals(route.DeviceId, pending.ClientKeyId, StringComparison.Ordinal)))
    {
        await deviceGroupStore.RemovePendingRouteAsync(requestId, CancellationToken.None);
        route = null;
    }

    if (!scope.HasAllDevicesScope)
    {
        if (pending is null
            || route is null
            || !CentralAccessAuthorizer.CanOperateOnTarget(user!, scope, route.GroupId))
        {
            return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
        }
    }
    else if (pending is null)
    {
        return Results.Json(new ErrorResponse("Pending approval request is no longer active."), statusCode: StatusCodes.Status409Conflict);
    }

    var approved = await deviceServer.ApprovePendingRequestAsync(requestId, ct);

    // Post-transport route cleanup and membership persistence must not be skipped on HTTP cancellation.
    await deviceGroupStore.RemovePendingRouteAsync(requestId, CancellationToken.None);

    if (!approved)
    {
        return Results.Json(new ErrorResponse("Pending approval request is no longer active."), statusCode: StatusCodes.Status409Conflict);
    }

    if (route is not null)
    {
        await deviceGroupStore.SetDeviceGroupAsync(pending!.ClientKeyId, route.GroupId, timeProvider.GetUtcNow(), CancellationToken.None);
    }
    else
    {
        // Clear any stale pre-existing membership and permanently invalidate prior snapshots for this key so an unassigned approval stays clean.
        await deviceGroupStore.RemoveDeviceMembershipAsync(pending!.ClientKeyId, CancellationToken.None);
        var historyStore = httpContext.RequestServices.GetRequiredService<IHistoryStore>();
        await historyStore.InvalidateForDeviceAsync(pending!.ClientKeyId, timeProvider.GetUtcNow(), CancellationToken.None);
    }

    var auditLogger = httpContext.RequestServices.GetRequiredService<CentralAuditLogger>();
    await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.ApprovalApprove, requestId, "ok");

    return Results.NoContent();
});

app.MapPost("/api/approvals/{requestId}/reject", async (
    string requestId,
    HttpContext httpContext,
    CentralAccessAuthorizer authorizer,
    IDeviceServerAccessor deviceServer,
    IDeviceGroupStore deviceGroupStore,
    CentralMutationGate mutationGate,
    CancellationToken ct) =>
{
    if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
    {
        return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
    }

    if (!await TryReadJsonObjectBodyAsync(httpContext.Request, ct))
    {
        return Results.Json(new ErrorResponse("Request body must be a JSON object."), statusCode: StatusCodes.Status400BadRequest);
    }

    using var mutationLock = await mutationGate.AcquireAsync(ct);

    // Resolve scope INSIDE the mutation gate so queued requests cannot act on revoked/remapped grants.
    var scope = await authorizer.ResolveScopeAsync(user!, ct);
    if (!scope.HasAnyScope || string.Equals(user!.Role, CentralRoles.Viewer, StringComparison.Ordinal))
    {
        return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
    }

    var livePending = deviceServer.SessionManager?.GetPendingApprovals() ?? [];
    var activePendingIds = new HashSet<string>(livePending.Select(static p => p.RequestId), StringComparer.Ordinal);
    await deviceGroupStore.PruneObsoletePendingRoutesAsync(activePendingIds, CancellationToken.None);

    var pending = livePending.FirstOrDefault(p => string.Equals(p.RequestId, requestId, StringComparison.Ordinal));
    var route = await deviceGroupStore.GetPendingRouteAsync(requestId, ct);

    if (route is not null
        && (pending is null || !string.Equals(route.DeviceId, pending.ClientKeyId, StringComparison.Ordinal)))
    {
        await deviceGroupStore.RemovePendingRouteAsync(requestId, CancellationToken.None);
        route = null;
    }

    if (!scope.HasAllDevicesScope)
    {
        if (pending is null
            || route is null
            || !CentralAccessAuthorizer.CanOperateOnTarget(user!, scope, route.GroupId))
        {
            return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
        }
    }
    else if (pending is null)
    {
        return Results.Json(new ErrorResponse("Pending approval request is no longer active."), statusCode: StatusCodes.Status409Conflict);
    }

    var rejected = await deviceServer.RejectPendingRequestAsync(requestId, ct);
    await deviceGroupStore.RemovePendingRouteAsync(requestId, CancellationToken.None);
    if (rejected)
    {
        var auditLogger = httpContext.RequestServices.GetRequiredService<CentralAuditLogger>();
        await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.ApprovalReject, requestId, "ok");
    }

    return rejected
        ? Results.NoContent()
        : Results.Json(new ErrorResponse("Pending approval request is no longer active."), statusCode: StatusCodes.Status409Conflict);
});

app.MapPost("/api/sessions/{sessionId}/claim", async (
    string sessionId,
    HttpContext httpContext,
    CentralAccessAuthorizer authorizer,
    IDeviceServerAccessor deviceServer,
    IDeviceGroupStore deviceGroupStore,
    ISessionOwnershipStore ownershipStore,
    CentralMutationGate mutationGate,
    TimeProvider timeProvider,
    CancellationToken ct) =>
{
    if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
    {
        return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
    }

    if (!await TryReadJsonObjectBodyAsync(httpContext.Request, ct))
    {
        return Results.Json(new ErrorResponse("Request body must be a JSON object."), statusCode: StatusCodes.Status400BadRequest);
    }

    using var mutationLock = await mutationGate.AcquireAsync(ct);

    // Resolve scope INSIDE the mutation gate so queued requests cannot act on revoked/remapped grants.
    var scope = await authorizer.ResolveScopeAsync(user!, ct);
    if (!scope.HasAnyScope || string.Equals(user!.Role, CentralRoles.Viewer, StringComparison.Ordinal))
    {
        return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
    }

    var liveSession = deviceServer.SessionManager?.GetSession(sessionId);
    if (!scope.HasAllDevicesScope)
    {
        if (liveSession is null || liveSession.State != SessionState.Connected)
        {
            return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
        }

        var deviceGroupId = await deviceGroupStore.GetDeviceGroupIdAsync(liveSession.ClientKeyId, ct);
        if (!CentralAccessAuthorizer.CanOperateOnTarget(user!, scope, deviceGroupId))
        {
            return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
        }
    }
    else if (liveSession is null || liveSession.State != SessionState.Connected)
    {
        await ownershipStore.RemoveForSessionAsync(sessionId, CancellationToken.None);
        return Results.Json(new ErrorResponse("Session is not active."), statusCode: StatusCodes.Status409Conflict);
    }

    var claimResult = await ownershipStore.TryClaimAsync(sessionId, user!, timeProvider.GetUtcNow(), ct);
    if (claimResult == ClaimSessionResult.OwnedByAnother)
    {
        return Results.Json(new ErrorResponse("Session is already claimed by another operator."), statusCode: StatusCodes.Status409Conflict);
    }

    var rechecked = deviceServer.SessionManager?.GetSession(sessionId);
    if (rechecked is null || rechecked.State != SessionState.Connected)
    {
        await ownershipStore.RemoveForSessionAsync(sessionId, CancellationToken.None);
        return Results.Json(new ErrorResponse("Session is no longer active."), statusCode: StatusCodes.Status409Conflict);
    }

    var auditLogger = httpContext.RequestServices.GetRequiredService<CentralAuditLogger>();
    await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.SessionClaim, sessionId, "ok");

    return Results.NoContent();
});

app.MapPost("/api/sessions/{sessionId}/release", async (
    string sessionId,
    HttpContext httpContext,
    CentralAccessAuthorizer authorizer,
    IDeviceServerAccessor deviceServer,
    IDeviceGroupStore deviceGroupStore,
    ISessionOwnershipStore ownershipStore,
    CentralMutationGate mutationGate,
    CancellationToken ct) =>
{
    if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
    {
        return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
    }

    if (!await TryReadJsonObjectBodyAsync(httpContext.Request, ct))
    {
        return Results.Json(new ErrorResponse("Request body must be a JSON object."), statusCode: StatusCodes.Status400BadRequest);
    }

    using var mutationLock = await mutationGate.AcquireAsync(ct);

    // Resolve scope INSIDE the mutation gate so queued requests cannot act on revoked/remapped grants.
    var scope = await authorizer.ResolveScopeAsync(user!, ct);
    if (!scope.HasAnyScope || string.Equals(user!.Role, CentralRoles.Viewer, StringComparison.Ordinal))
    {
        return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
    }

    var liveSession = deviceServer.SessionManager?.GetSession(sessionId);
    if (!scope.HasAllDevicesScope)
    {
        if (liveSession is null || liveSession.State != SessionState.Connected)
        {
            return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
        }

        var deviceGroupId = await deviceGroupStore.GetDeviceGroupIdAsync(liveSession.ClientKeyId, ct);
        if (!CentralAccessAuthorizer.CanOperateOnTarget(user!, scope, deviceGroupId))
        {
            return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
        }
    }
    else if (liveSession is null || liveSession.State != SessionState.Connected)
    {
        await ownershipStore.RemoveForSessionAsync(sessionId, CancellationToken.None);
        return Results.Json(new ErrorResponse("Session is not active."), statusCode: StatusCodes.Status409Conflict);
    }

    var allowForce = CentralAccessAuthorizer.CanForceReleaseSession(user!);
    var releaseResult = await ownershipStore.TryReleaseAsync(sessionId, user!, allowForce, ct);
    if (releaseResult == ReleaseSessionResult.Released)
    {
        var auditLogger = httpContext.RequestServices.GetRequiredService<CentralAuditLogger>();
        await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.SessionRelease, sessionId, "ok");
    }

    return releaseResult switch
    {
        ReleaseSessionResult.Released => Results.NoContent(),
        ReleaseSessionResult.ForbiddenNotOwner => Results.Json(
            new ErrorResponse("Only the session owner or an administrator may release this session."),
            statusCode: StatusCodes.Status403Forbidden),
        _ => Results.Json(new ErrorResponse("Session is not currently claimed."), statusCode: StatusCodes.Status409Conflict),
    };
});

app.MapSessionDiagnosticsEndpoints();
app.MapMcpManagementEndpoints();
app.MapHistoryAndAuditEndpoints();
app.MapSystemSettingsEndpoints();
app.MapMcp("/mcp");

app.MapFallback(async context =>
{
    if (!HttpMethods.IsGet(context.Request.Method)
        || context.Request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase)
        || context.Request.Path.StartsWithSegments("/health", StringComparison.OrdinalIgnoreCase)
        || context.Request.Path.StartsWithSegments("/mcp", StringComparison.OrdinalIgnoreCase))
    {
        context.Response.StatusCode = StatusCodes.Status404NotFound;
        return;
    }

    var webRoot = app.Environment.WebRootPath;
    if (string.IsNullOrWhiteSpace(webRoot))
    {
        context.Response.StatusCode = StatusCodes.Status404NotFound;
        return;
    }

    var indexPath = Path.Combine(webRoot, "index.html");
    if (!File.Exists(indexPath))
    {
        context.Response.StatusCode = StatusCodes.Status404NotFound;
        return;
    }

    context.Response.ContentType = "text/html; charset=utf-8";
    await context.Response.SendFileAsync(indexPath, context.RequestAborted);
});

app.Run();

public partial class Program;

internal sealed class UtcIsoDateTimeOffsetConverter : JsonConverter<DateTimeOffset>
{
    public override DateTimeOffset Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        => DateTimeOffset.Parse(reader.GetString()!, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);

    public override void Write(Utf8JsonWriter writer, DateTimeOffset value, JsonSerializerOptions options)
        => writer.WriteStringValue(value.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
}

internal static class ForwardedHeadersConfigValidator
{
    public static void Validate(ProxyOptions proxy)
    {
        var temp = new ForwardedHeadersOptions();
        Configure(temp, proxy);
    }

    public static void Configure(ForwardedHeadersOptions options, ProxyOptions proxy)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(proxy);

        options.ForwardedHeaders = proxy.TrustForwardedHeaders
            ? ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto
            : ForwardedHeaders.None;
        options.KnownProxies.Clear();
        options.KnownIPNetworks.Clear();

        if (!proxy.TrustForwardedHeaders)
        {
            return;
        }

        foreach (var rawProxy in proxy.KnownProxies)
        {
            if (string.IsNullOrWhiteSpace(rawProxy))
            {
                continue;
            }

            if (!IPAddress.TryParse(rawProxy.Trim(), out var parsed))
            {
                throw new InvalidOperationException(
                    "Invalid IP address in Central:Proxy:KnownProxies; refusing to start with misconfigured proxy trust.");
            }

            options.KnownProxies.Add(parsed);
        }

        foreach (var rawCidr in proxy.KnownNetworks)
        {
            if (string.IsNullOrWhiteSpace(rawCidr))
            {
                continue;
            }

            if (!System.Net.IPNetwork.TryParse(rawCidr.Trim(), out var network) || network.PrefixLength <= 0)
            {
                throw new InvalidOperationException(
                    "Invalid or overly broad wildcard CIDR in Central:Proxy:KnownNetworks; opt in with an exact proxy IP or narrow CIDR.");
            }

            options.KnownIPNetworks.Add(network);
        }
    }
}

internal sealed class CentralStartupSecurityService(IOptions<CentralOptions> options) : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken)
    {
        var opts = options.Value;
        LinuxLdapTlsPolicy.ValidateForStartup(opts.Ldap);
        ForwardedHeadersConfigValidator.Validate(opts.Proxy);
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
