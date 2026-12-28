using System.Text.Json;
using DiagSpan.Central.History;
using DiagSpan.Central.Models;
using DiagSpan.Central.Security;

namespace DiagSpan.Central.SystemSettings;

public static class SystemSettingsEndpoints
{
    public static void MapSystemSettingsEndpoints(this WebApplication app)
    {
        app.MapGet("/api/admin/system-settings", HandleGetAsync);
        app.MapPut("/api/admin/system-settings", HandlePutAsync);
    }

    private static async Task<IResult> HandleGetAsync(
        HttpContext httpContext,
        SystemSettingsService settingsService,
        CentralMutationGate mutationGate,
        CancellationToken ct)
    {
        if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
        {
            return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
        }

        if (!CentralAccessAuthorizer.CanManageGroupsAndDevices(user!))
        {
            return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
        }

        using var mutationLock = await mutationGate.AcquireAsync(ct);
        return Results.Ok(settingsService.GetResponse(user!));
    }

    private static async Task<IResult> HandlePutAsync(
        HttpContext httpContext,
        SystemSettingsService settingsService,
        CentralAuditLogger auditLogger,
        CancellationToken ct)
    {
        if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
        {
            return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
        }

        if (!CentralAccessAuthorizer.CanManageGroupsAndDevices(user!))
        {
            return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
        }

        var canEditLdap = SystemSettingsService.CanEditLdap(user!);
        var (statusCode, input, error) = await TryReadUpdateRequestAsync(httpContext.Request, canEditLdap, ct);
        if (statusCode != StatusCodes.Status200OK || input is null)
        {
            if (statusCode == StatusCodes.Status403Forbidden)
            {
                await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.SystemSettingsUpdate, "ldap", "denied");
            }

            return Results.Json(new ErrorResponse(error), statusCode: statusCode);
        }

        var result = await settingsService.UpdateAsync(user!, input, ct);
        if (result.StatusCode != StatusCodes.Status200OK || result.Response is null)
        {
            return Results.Json(
                new ErrorResponse(result.ErrorMessage ?? "Failed to update system settings."),
                statusCode: result.StatusCode);
        }

        return Results.Ok(result.Response);
    }

    private static async Task<(int StatusCode, UpdateSystemSettingsInput? Input, string Error)>
        TryReadUpdateRequestAsync(HttpRequest request, bool canEditLdap, CancellationToken ct)
    {
        try
        {
            using var doc = await JsonDocument.ParseAsync(request.Body, cancellationToken: ct);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return (StatusCodes.Status400BadRequest, null, "Request body must be a JSON object.");
            }

            // Enforce local-emergency-admin check before section validation so non-local admins
            // attempting to touch ldap or reset always receive 403 Forbidden.
            if (!canEditLdap)
            {
                foreach (var prop in doc.RootElement.EnumerateObject())
                {
                    if (string.Equals(prop.Name, "ldap", StringComparison.Ordinal)
                        || string.Equals(prop.Name, "reset", StringComparison.Ordinal))
                    {
                        return (
                            StatusCodes.Status403Forbidden,
                            null,
                            "Only the local emergency administrator may modify LDAP settings or reset system settings.");
                    }
                }
            }

            bool hasRevision = false, hasReset = false, hasRuntime = false, hasDevice = false, hasLdap = false;
            int revision = -1;
            bool reset = false;
            RuntimeSettingsDto? runtime = null;
            DeviceSettingsDto? device = null;
            UpdateLdapSettingsInput? ldap = null;

            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                switch (prop.Name)
                {
                    case "revision" when !hasRevision:
                        if (!TryGetStrictInt32(prop.Value, out revision) || revision < 0)
                        {
                            return (StatusCodes.Status400BadRequest, null, "revision must be a non-negative integer.");
                        }

                        hasRevision = true;
                        break;

                    case "reset" when !hasReset:
                        if (prop.Value.ValueKind != JsonValueKind.True)
                        {
                            return (StatusCodes.Status400BadRequest, null, "reset must be boolean true when provided.");
                        }

                        reset = true;
                        hasReset = true;
                        break;

                    case "runtime" when !hasRuntime:
                        if (!TryParseRuntime(prop.Value, out runtime, out var runtimeErr))
                        {
                            return (StatusCodes.Status400BadRequest, null, runtimeErr);
                        }

                        hasRuntime = true;
                        break;

                    case "device" when !hasDevice:
                        if (!TryParseDevice(prop.Value, out device, out var deviceErr))
                        {
                            return (StatusCodes.Status400BadRequest, null, deviceErr);
                        }

                        hasDevice = true;
                        break;

                    case "ldap" when !hasLdap:
                        if (!TryParseLdap(prop.Value, out ldap, out var ldapErr))
                        {
                            return (StatusCodes.Status400BadRequest, null, ldapErr);
                        }

                        hasLdap = true;
                        break;

                    default:
                        return (StatusCodes.Status400BadRequest, null, "Request contains an unknown or duplicate field.");
                }
            }

            if (!hasRevision)
            {
                return (StatusCodes.Status400BadRequest, null, "revision is required.");
            }

            if (reset)
            {
                if (hasRuntime || hasDevice || hasLdap)
                {
                    return (StatusCodes.Status400BadRequest, null, "reset cannot be combined with settings sections.");
                }

                return (StatusCodes.Status200OK, new UpdateSystemSettingsInput(revision, true, null, null, null), string.Empty);
            }

            if (!hasRuntime && !hasDevice && !hasLdap)
            {
                return (StatusCodes.Status400BadRequest, null, "At least one settings section (runtime, device, ldap) or reset: true is required.");
            }

            return (StatusCodes.Status200OK, new UpdateSystemSettingsInput(revision, false, runtime, device, ldap), string.Empty);
        }
        catch (JsonException)
        {
            return (StatusCodes.Status400BadRequest, null, "Invalid JSON request body.");
        }
    }

    private static bool TryParseRuntime(JsonElement element, out RuntimeSettingsDto? dto, out string error)
    {
        dto = null;
        if (element.ValueKind != JsonValueKind.Object)
        {
            error = "runtime must be a JSON object.";
            return false;
        }

        bool hasSession = false, hasLimit = false, hasWindow = false, hasTimeout = false, hasCooldown = false;
        int sessionTimeout = 0, permitLimit = 0, windowSeconds = 0, actionTimeout = 0, actionCooldown = 0;

        foreach (var prop in element.EnumerateObject())
        {
            switch (prop.Name)
            {
                case "sessionTimeoutMinutes" when !hasSession && TryGetStrictInt32(prop.Value, out sessionTimeout):
                    hasSession = true;
                    break;
                case "loginPermitLimit" when !hasLimit && TryGetStrictInt32(prop.Value, out permitLimit):
                    hasLimit = true;
                    break;
                case "loginWindowSeconds" when !hasWindow && TryGetStrictInt32(prop.Value, out windowSeconds):
                    hasWindow = true;
                    break;
                case "actionTimeoutSeconds" when !hasTimeout && TryGetStrictInt32(prop.Value, out actionTimeout):
                    hasTimeout = true;
                    break;
                case "actionCooldownMs" when !hasCooldown && TryGetStrictInt32(prop.Value, out actionCooldown):
                    hasCooldown = true;
                    break;
                default:
                    error = "runtime contains an invalid, duplicate, or unknown field.";
                    return false;
            }
        }

        if (!hasSession || !hasLimit || !hasWindow || !hasTimeout || !hasCooldown)
        {
            error = "runtime must include all required fields.";
            return false;
        }

        dto = new RuntimeSettingsDto(sessionTimeout, permitLimit, windowSeconds, actionTimeout, actionCooldown);
        error = string.Empty;
        return true;
    }

    private static bool TryParseDevice(JsonElement element, out DeviceSettingsDto? dto, out string error)
    {
        dto = null;
        if (element.ValueKind != JsonValueKind.Object)
        {
            error = "device must be a JSON object.";
            return false;
        }

        bool hasEnabled = false, hasApproval = false, hasLifetime = false, hasGrace = false;
        bool enabled = false;
        int approval = 0, lifetime = 0, grace = 0;

        foreach (var prop in element.EnumerateObject())
        {
            switch (prop.Name)
            {
                case "enabled" when !hasEnabled && TryGetStrictBool(prop.Value, out enabled):
                    hasEnabled = true;
                    break;
                case "approvalTimeoutSeconds" when !hasApproval && TryGetStrictInt32(prop.Value, out approval):
                    hasApproval = true;
                    break;
                case "sessionLifetimeMinutes" when !hasLifetime && TryGetStrictInt32(prop.Value, out lifetime):
                    hasLifetime = true;
                    break;
                case "disconnectGraceSeconds" when !hasGrace && TryGetStrictInt32(prop.Value, out grace):
                    hasGrace = true;
                    break;
                default:
                    error = "device contains an invalid, duplicate, or unknown field.";
                    return false;
            }
        }

        if (!hasEnabled || !hasApproval || !hasLifetime || !hasGrace)
        {
            error = "device must include all required fields.";
            return false;
        }

        dto = new DeviceSettingsDto(enabled, approval, lifetime, grace);
        error = string.Empty;
        return true;
    }

    private static bool TryParseLdap(JsonElement element, out UpdateLdapSettingsInput? dto, out string error)
    {
        dto = null;
        if (element.ValueKind != JsonValueKind.Object)
        {
            error = "ldap must be a JSON object.";
            return false;
        }

        bool hasEnabled = false, hasUrl = false, hasBaseDn = false, hasBindDn = false;
        bool hasUpn = false, hasAttr = false, hasTimeout = false;
        bool hasAdmin = false, hasLead = false, hasEng = false, hasViewer = false;
        bool hasPassword = false, hasClear = false;

        bool enabled = false, clearPassword = false;
        string serverUrl = string.Empty, searchBaseDn = string.Empty, bindDn = string.Empty;
        string upn = string.Empty, filterAttr = string.Empty;
        string? bindPassword = null;
        int timeoutSeconds = 0;
        List<string>? adminGroups = null, leadGroups = null, engineerGroups = null, viewerGroups = null;

        foreach (var prop in element.EnumerateObject())
        {
            switch (prop.Name)
            {
                case "enabled" when !hasEnabled && TryGetStrictBool(prop.Value, out enabled):
                    hasEnabled = true;
                    break;
                case "serverUrl" when !hasUrl && prop.Value.ValueKind == JsonValueKind.String:
                    serverUrl = prop.Value.GetString()!;
                    hasUrl = true;
                    break;
                case "searchBaseDn" when !hasBaseDn && prop.Value.ValueKind == JsonValueKind.String:
                    searchBaseDn = prop.Value.GetString()!;
                    hasBaseDn = true;
                    break;
                case "bindDn" when !hasBindDn && prop.Value.ValueKind == JsonValueKind.String:
                    bindDn = prop.Value.GetString()!;
                    hasBindDn = true;
                    break;
                case "userPrincipalDomain" when !hasUpn && prop.Value.ValueKind == JsonValueKind.String:
                    upn = prop.Value.GetString()!;
                    hasUpn = true;
                    break;
                case "userFilterAttribute" when !hasAttr && prop.Value.ValueKind == JsonValueKind.String:
                    filterAttr = prop.Value.GetString()!;
                    hasAttr = true;
                    break;
                case "timeoutSeconds" when !hasTimeout && TryGetStrictInt32(prop.Value, out timeoutSeconds):
                    hasTimeout = true;
                    break;
                case "adminGroups" when !hasAdmin && TryGetStrictStringArray(prop.Value, out adminGroups):
                    hasAdmin = true;
                    break;
                case "leadGroups" when !hasLead && TryGetStrictStringArray(prop.Value, out leadGroups):
                    hasLead = true;
                    break;
                case "engineerGroups" when !hasEng && TryGetStrictStringArray(prop.Value, out engineerGroups):
                    hasEng = true;
                    break;
                case "viewerGroups" when !hasViewer && TryGetStrictStringArray(prop.Value, out viewerGroups):
                    hasViewer = true;
                    break;
                case "bindPassword" when !hasPassword && prop.Value.ValueKind == JsonValueKind.String:
                    bindPassword = prop.Value.GetString()!;
                    hasPassword = true;
                    break;
                case "clearBindPassword" when !hasClear && TryGetStrictBool(prop.Value, out clearPassword):
                    hasClear = true;
                    break;
                default:
                    error = "ldap contains an invalid, duplicate, or unknown field.";
                    return false;
            }
        }

        if (!hasEnabled || !hasUrl || !hasBaseDn || !hasBindDn || !hasUpn || !hasAttr || !hasTimeout
            || !hasAdmin || !hasLead || !hasEng || !hasViewer
            || adminGroups is null || leadGroups is null || engineerGroups is null || viewerGroups is null)
        {
            error = "ldap must include all required fields.";
            return false;
        }

        dto = new UpdateLdapSettingsInput(
            Enabled: enabled,
            ServerUrl: serverUrl,
            SearchBaseDn: searchBaseDn,
            BindDn: bindDn,
            UserPrincipalDomain: upn,
            UserFilterAttribute: filterAttr,
            TimeoutSeconds: timeoutSeconds,
            AdminGroups: adminGroups,
            LeadGroups: leadGroups,
            EngineerGroups: engineerGroups,
            ViewerGroups: viewerGroups,
            BindPassword: bindPassword,
            ClearBindPassword: clearPassword);
        error = string.Empty;
        return true;
    }

    private static bool TryGetStrictInt32(JsonElement value, out int result)
    {
        result = 0;
        return value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out result);
    }

    private static bool TryGetStrictBool(JsonElement value, out bool result)
    {
        if (value.ValueKind == JsonValueKind.True)
        {
            result = true;
            return true;
        }

        if (value.ValueKind == JsonValueKind.False)
        {
            result = false;
            return true;
        }

        result = false;
        return false;
    }

    private static bool TryGetStrictStringArray(JsonElement value, out List<string>? result)
    {
        result = null;
        if (value.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        var list = new List<string>();
        foreach (var item in value.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            var s = item.GetString();
            if (s is null)
            {
                return false;
            }

            list.Add(s);
        }

        result = list;
        return true;
    }
}
