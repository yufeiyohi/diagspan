using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DiagSpan.Central.Configuration;
using DiagSpan.Central.Devices;
using DiagSpan.Central.History;
using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;
using DiagSpan.Central.Security;
using DiagSpan.Central.SystemSettings;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Xunit;

namespace DiagSpan.Central.Tests;

public sealed class SystemSettingsTests
{
    private const string LocalAdminUser = "admin";
    private const string LocalAdminPass = "LocalAdmin!Pass123";
    private const string LdapAdminUser = "ldap.admin";
    private const string LdapEngineerUser = "ldap.eng";
    private const string LdapViewerUser = "ldap.view";
    private const string LdapLeadUser = "ldap.lead";
    private const string LdapPass = "LdapUser!Pass123";

    [Fact]
    public async Task GetSystemSettings_ReturnsExactContractShape_EmptyStringsNotNull_AndZeroSecrets()
    {
        await using var app = new SystemSettingsTestApp(
            configureOptions: opts =>
            {
                opts.Ldap.Enabled = false;
                opts.Ldap.ServerUrl = null;
                opts.Ldap.SearchBaseDn = null;
                opts.Ldap.BindDn = null;
                opts.Ldap.BindPassword = "super-secret-env-password";
                opts.Ldap.UserPrincipalDomain = null;
                opts.Ldap.TrustedCaCertificatePath = "/etc/ssl/private-ca.pem";
                opts.DeviceServer.CertificatePath = "/var/lib/certs/server.pem";
                opts.DeviceServer.CertificateKeyPath = "/var/lib/certs/server.key";
                opts.DeviceServer.CertificatePassword = "cert-secret-password";
                opts.Storage.ConnectionString = "Server=db.internal;Password=mysql-secret;";
            });

        var client = app.CreateHttpsClient();
        _ = await LoginAsync(client, CentralAuthProviders.Local, LocalAdminUser, LocalAdminPass);

        var resp = await client.GetAsync("/api/admin/system-settings");
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        var raw = await resp.Content.ReadAsStringAsync();
        Assert.DoesNotContain("super-secret-env-password", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("cert-secret-password", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("mysql-secret", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("/etc/ssl/private-ca.pem", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("/var/lib/certs/server.pem", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("passwordHash", raw, StringComparison.OrdinalIgnoreCase);

        using var doc = JsonDocument.Parse(raw);
        var root = doc.RootElement;
        Assert.Equal(0, root.GetProperty("revision").GetInt32());
        Assert.True(root.GetProperty("canEditLdap").GetBoolean());
        Assert.False(root.GetProperty("deviceRunning").GetBoolean());
        Assert.False(root.GetProperty("deviceRestartRequired").GetBoolean());

        var runtime = root.GetProperty("runtime");
        Assert.Equal(480, runtime.GetProperty("sessionTimeoutMinutes").GetInt32());
        Assert.Equal(10, runtime.GetProperty("loginPermitLimit").GetInt32());
        Assert.Equal(60, runtime.GetProperty("loginWindowSeconds").GetInt32());
        Assert.Equal(10, runtime.GetProperty("actionTimeoutSeconds").GetInt32());
        Assert.Equal(1500, runtime.GetProperty("actionCooldownMs").GetInt32());

        var device = root.GetProperty("device");
        Assert.False(device.GetProperty("enabled").GetBoolean());
        Assert.Equal(60, device.GetProperty("approvalTimeoutSeconds").GetInt32());
        Assert.Equal(120, device.GetProperty("sessionLifetimeMinutes").GetInt32());
        Assert.Equal(45, device.GetProperty("disconnectGraceSeconds").GetInt32());

        var ldap = root.GetProperty("ldap");
        Assert.False(ldap.GetProperty("enabled").GetBoolean());
        Assert.Equal(JsonValueKind.String, ldap.GetProperty("serverUrl").ValueKind);
        Assert.Equal(string.Empty, ldap.GetProperty("serverUrl").GetString());
        Assert.Equal(string.Empty, ldap.GetProperty("searchBaseDn").GetString());
        Assert.Equal(string.Empty, ldap.GetProperty("bindDn").GetString());
        Assert.Equal(string.Empty, ldap.GetProperty("userPrincipalDomain").GetString());
        Assert.Equal("sAMAccountName", ldap.GetProperty("userFilterAttribute").GetString());
        Assert.Equal(10, ldap.GetProperty("timeoutSeconds").GetInt32());
        Assert.Equal(JsonValueKind.Array, ldap.GetProperty("adminGroups").ValueKind);
        Assert.Empty(ldap.GetProperty("adminGroups").EnumerateArray());
        Assert.Equal(JsonValueKind.Array, ldap.GetProperty("leadGroups").ValueKind);
        Assert.Equal(JsonValueKind.Array, ldap.GetProperty("engineerGroups").ValueKind);
        Assert.Equal(JsonValueKind.Array, ldap.GetProperty("viewerGroups").ValueKind);
        Assert.True(ldap.GetProperty("hasBindPassword").GetBoolean());
        Assert.False(ldap.TryGetProperty("bindPassword", out _));
        Assert.False(ldap.TryGetProperty("trustedCaCertificatePath", out _));
    }

    [Fact]
    public async Task AuthorizationAndCsrf_EnforceRoleLocalEmergencyAdminAndCsrfGuards()
    {
        await using var app = new SystemSettingsTestApp();

        // 1. Unauthenticated -> 401
        var anonClient = app.CreateHttpsClient();
        var unauthGet = await anonClient.GetAsync("/api/admin/system-settings");
        Assert.Equal(HttpStatusCode.Unauthorized, unauthGet.StatusCode);

        // 2. Non-admin roles (viewer, engineer, lead) -> 403 on GET and PUT
        foreach (var nonAdmin in new[] { LdapViewerUser, LdapEngineerUser, LdapLeadUser })
        {
            var c = app.CreateHttpsClient();
            var csrf = await LoginAsync(c, CentralAuthProviders.Ldap, nonAdmin, LdapPass);

            var g = await c.GetAsync("/api/admin/system-settings");
            Assert.Equal(HttpStatusCode.Forbidden, g.StatusCode);

            var p = await PutJsonAsync(c, "/api/admin/system-settings", new
            {
                revision = 0,
                runtime = ValidRuntimePayload(),
            }, csrf);
            Assert.Equal(HttpStatusCode.Forbidden, p.StatusCode);
        }

        // 3. LDAP Admin -> can GET (canEditLdap=false), can PUT runtime/device, FORBIDDEN on ldap and reset
        var ldapAdminClient = app.CreateHttpsClient();
        var ldapAdminCsrf = await LoginAsync(ldapAdminClient, CentralAuthProviders.Ldap, LdapAdminUser, LdapPass);

        var ldapGet = await ldapAdminClient.GetAsync("/api/admin/system-settings");
        Assert.Equal(HttpStatusCode.OK, ldapGet.StatusCode);
        using (var doc = JsonDocument.Parse(await ldapGet.Content.ReadAsStringAsync()))
        {
            Assert.False(doc.RootElement.GetProperty("canEditLdap").GetBoolean());
        }

        // Missing CSRF -> 403
        var noCsrfResp = await PutJsonAsync(ldapAdminClient, "/api/admin/system-settings", new
        {
            revision = 0,
            runtime = ValidRuntimePayload(sessionTimeoutMinutes: 60),
        }, csrfToken: null);
        Assert.Equal(HttpStatusCode.Forbidden, noCsrfResp.StatusCode);

        // LDAP Admin modifying runtime -> 200 OK
        var ldapRuntimePut = await PutJsonAsync(ldapAdminClient, "/api/admin/system-settings", new
        {
            revision = 0,
            runtime = ValidRuntimePayload(sessionTimeoutMinutes: 60),
        }, ldapAdminCsrf);
        Assert.Equal(HttpStatusCode.OK, ldapRuntimePut.StatusCode);

        // LDAP Admin modifying ldap -> 403 Forbidden
        var ldapEditLdap = await PutJsonAsync(ldapAdminClient, "/api/admin/system-settings", new
        {
            revision = 1,
            ldap = ValidDisabledLdapPayload(),
        }, ldapAdminCsrf);
        Assert.Equal(HttpStatusCode.Forbidden, ldapEditLdap.StatusCode);

        // LDAP Admin attempting full reset -> 403 Forbidden
        var ldapReset = await PutJsonAsync(ldapAdminClient, "/api/admin/system-settings", new
        {
            revision = 1,
            reset = true,
        }, ldapAdminCsrf);
        Assert.Equal(HttpStatusCode.Forbidden, ldapReset.StatusCode);

        // 4. Local emergency Admin -> can edit ldap and perform full reset
        var localClient = app.CreateHttpsClient();
        var localCsrf = await LoginAsync(localClient, CentralAuthProviders.Local, LocalAdminUser, LocalAdminPass);

        var localLdapPut = await PutJsonAsync(localClient, "/api/admin/system-settings", new
        {
            revision = 1,
            ldap = ValidEnabledUpnLdapPayload(),
        }, localCsrf);
        Assert.Equal(HttpStatusCode.OK, localLdapPut.StatusCode);

        var localReset = await PutJsonAsync(localClient, "/api/admin/system-settings", new
        {
            revision = 2,
            reset = true,
        }, localCsrf);
        Assert.Equal(HttpStatusCode.OK, localReset.StatusCode);
    }

    [Fact]
    public async Task PutSystemSettings_RejectsInvalidStrictDtos_Ranges_UnknownFields_AndDeploymentSecrets()
    {
        await using var app = new SystemSettingsTestApp();
        var client = app.CreateHttpsClient();
        var csrf = await LoginAsync(client, CentralAuthProviders.Local, LocalAdminUser, LocalAdminPass);

        string[] invalidPayloads =
        [
            // Missing revision
            """{"runtime":{"sessionTimeoutMinutes":60,"loginPermitLimit":10,"loginWindowSeconds":60,"actionTimeoutSeconds":10,"actionCooldownMs":1000}}""",
            // Unknown top-level field
            """{"revision":0,"unknownField":123,"runtime":{"sessionTimeoutMinutes":60,"loginPermitLimit":10,"loginWindowSeconds":60,"actionTimeoutSeconds":10,"actionCooldownMs":1000}}""",
            // No sections and no reset
            """{"revision":0}""",
            // reset combined with section
            """{"revision":0,"reset":true,"runtime":{"sessionTimeoutMinutes":60,"loginPermitLimit":10,"loginWindowSeconds":60,"actionTimeoutSeconds":10,"actionCooldownMs":1000}}""",
            // null section
            """{"revision":0,"runtime":null}""",
            // Partial runtime section (missing actionCooldownMs)
            """{"revision":0,"runtime":{"sessionTimeoutMinutes":60,"loginPermitLimit":10,"loginWindowSeconds":60,"actionTimeoutSeconds":10}}""",
            // Out-of-range runtime values
            """{"revision":0,"runtime":{"sessionTimeoutMinutes":4,"loginPermitLimit":10,"loginWindowSeconds":60,"actionTimeoutSeconds":10,"actionCooldownMs":1000}}""",
            """{"revision":0,"runtime":{"sessionTimeoutMinutes":1441,"loginPermitLimit":10,"loginWindowSeconds":60,"actionTimeoutSeconds":10,"actionCooldownMs":1000}}""",
            """{"revision":0,"runtime":{"sessionTimeoutMinutes":60,"loginPermitLimit":0,"loginWindowSeconds":60,"actionTimeoutSeconds":10,"actionCooldownMs":1000}}""",
            """{"revision":0,"runtime":{"sessionTimeoutMinutes":60,"loginPermitLimit":101,"loginWindowSeconds":60,"actionTimeoutSeconds":10,"actionCooldownMs":1000}}""",
            """{"revision":0,"runtime":{"sessionTimeoutMinutes":60,"loginPermitLimit":10,"loginWindowSeconds":3601,"actionTimeoutSeconds":10,"actionCooldownMs":1000}}""",
            """{"revision":0,"runtime":{"sessionTimeoutMinutes":60,"loginPermitLimit":10,"loginWindowSeconds":60,"actionTimeoutSeconds":61,"actionCooldownMs":1000}}""",
            """{"revision":0,"runtime":{"sessionTimeoutMinutes":60,"loginPermitLimit":10,"loginWindowSeconds":60,"actionTimeoutSeconds":10,"actionCooldownMs":60001}}""",
            // Out-of-range device values
            """{"revision":0,"device":{"enabled":false,"approvalTimeoutSeconds":4,"sessionLifetimeMinutes":120,"disconnectGraceSeconds":45}}""",
            """{"revision":0,"device":{"enabled":false,"approvalTimeoutSeconds":60,"sessionLifetimeMinutes":1441,"disconnectGraceSeconds":45}}""",
            """{"revision":0,"device":{"enabled":false,"approvalTimeoutSeconds":60,"sessionLifetimeMinutes":120,"disconnectGraceSeconds":301}}""",
            // Enabling device without provisioned valid cert
            """{"revision":0,"device":{"enabled":true,"approvalTimeoutSeconds":60,"sessionLifetimeMinutes":120,"disconnectGraceSeconds":45}}""",
            // ldap PUT with forbidden hasBindPassword field
            """{"revision":0,"ldap":{"enabled":false,"serverUrl":"","searchBaseDn":"","bindDn":"","userPrincipalDomain":"","userFilterAttribute":"sAMAccountName","timeoutSeconds":10,"adminGroups":[],"leadGroups":[],"engineerGroups":[],"viewerGroups":[],"hasBindPassword":false}}""",
            // ldap PUT with deployment-only trustedCaCertificatePath
            """{"revision":0,"ldap":{"enabled":false,"serverUrl":"","searchBaseDn":"","bindDn":"","userPrincipalDomain":"","userFilterAttribute":"sAMAccountName","timeoutSeconds":10,"adminGroups":[],"leadGroups":[],"engineerGroups":[],"viewerGroups":[],"trustedCaCertificatePath":"/tmp/ca.pem"}}""",
            // Non-LDAPS URL
            """{"revision":0,"ldap":{"enabled":true,"serverUrl":"ldap://ad.example.test:389","searchBaseDn":"DC=example,DC=test","bindDn":"","userPrincipalDomain":"example.test","userFilterAttribute":"sAMAccountName","timeoutSeconds":10,"adminGroups":["CN=Admins,DC=example,DC=test"],"leadGroups":[],"engineerGroups":[],"viewerGroups":[]}}""",
            // LDAPS URL with userinfo
            """{"revision":0,"ldap":{"enabled":true,"serverUrl":"ldaps://user:pass@ad.example.test:636","searchBaseDn":"DC=example,DC=test","bindDn":"","userPrincipalDomain":"example.test","userFilterAttribute":"sAMAccountName","timeoutSeconds":10,"adminGroups":["CN=Admins,DC=example,DC=test"],"leadGroups":[],"engineerGroups":[],"viewerGroups":[]}}""",
            // LDAPS URL with path
            """{"revision":0,"ldap":{"enabled":true,"serverUrl":"ldaps://ad.example.test:636/dc=example","searchBaseDn":"DC=example,DC=test","bindDn":"","userPrincipalDomain":"example.test","userFilterAttribute":"sAMAccountName","timeoutSeconds":10,"adminGroups":["CN=Admins,DC=example,DC=test"],"leadGroups":[],"engineerGroups":[],"viewerGroups":[]}}""",
            // LDAPS URL with query
            """{"revision":0,"ldap":{"enabled":true,"serverUrl":"ldaps://ad.example.test:636?sub","searchBaseDn":"DC=example,DC=test","bindDn":"","userPrincipalDomain":"example.test","userFilterAttribute":"sAMAccountName","timeoutSeconds":10,"adminGroups":["CN=Admins,DC=example,DC=test"],"leadGroups":[],"engineerGroups":[],"viewerGroups":[]}}""",
            // Invalid userFilterAttribute
            """{"revision":0,"ldap":{"enabled":true,"serverUrl":"ldaps://ad.example.test:636","searchBaseDn":"DC=example,DC=test","bindDn":"","userPrincipalDomain":"example.test","userFilterAttribute":"bad)(attr","timeoutSeconds":10,"adminGroups":["CN=Admins,DC=example,DC=test"],"leadGroups":[],"engineerGroups":[],"viewerGroups":[]}}""",
            // Enabled LDAP without any group mappings
            """{"revision":0,"ldap":{"enabled":true,"serverUrl":"ldaps://ad.example.test:636","searchBaseDn":"DC=example,DC=test","bindDn":"","userPrincipalDomain":"example.test","userFilterAttribute":"sAMAccountName","timeoutSeconds":10,"adminGroups":[],"leadGroups":[],"engineerGroups":[],"viewerGroups":[]}}""",
            // Enabled LDAP without bind pair or UPN
            """{"revision":0,"ldap":{"enabled":true,"serverUrl":"ldaps://ad.example.test:636","searchBaseDn":"DC=example,DC=test","bindDn":"","userPrincipalDomain":"","userFilterAttribute":"sAMAccountName","timeoutSeconds":10,"adminGroups":["CN=Admins,DC=example,DC=test"],"leadGroups":[],"engineerGroups":[],"viewerGroups":[]}}""",
            // Enabled LDAP with bindDn but no bindPassword
            """{"revision":0,"ldap":{"enabled":true,"serverUrl":"ldaps://ad.example.test:636","searchBaseDn":"DC=example,DC=test","bindDn":"CN=svc,DC=example,DC=test","userPrincipalDomain":"example.test","userFilterAttribute":"sAMAccountName","timeoutSeconds":10,"adminGroups":["CN=Admins,DC=example,DC=test"],"leadGroups":[],"engineerGroups":[],"viewerGroups":[]}}""",
            // Contradictory bindPassword + clearBindPassword:true
            """{"revision":0,"ldap":{"enabled":false,"serverUrl":"ldaps://ad.example.test:636","searchBaseDn":"DC=example,DC=test","bindDn":"CN=svc,DC=example,DC=test","userPrincipalDomain":"","userFilterAttribute":"sAMAccountName","timeoutSeconds":10,"adminGroups":[],"leadGroups":[],"engineerGroups":[],"viewerGroups":[],"bindPassword":"secret","clearBindPassword":true}}""",
            // Null item in group array
            """{"revision":0,"ldap":{"enabled":false,"serverUrl":"","searchBaseDn":"","bindDn":"","userPrincipalDomain":"","userFilterAttribute":"sAMAccountName","timeoutSeconds":10,"adminGroups":[null],"leadGroups":[],"engineerGroups":[],"viewerGroups":[]}}""",
        ];

        foreach (var rawJson in invalidPayloads)
        {
            var resp = await PutRawJsonAsync(client, "/api/admin/system-settings", rawJson, csrf);
            Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        }
    }

    [Fact]
    public async Task RevisionCas_PreservesUnchangedSections_AndMonotonicResetRestoresStartupEnvironment()
    {
        await using var app = new SystemSettingsTestApp(
            configureOptions: opts =>
            {
                opts.SessionTimeoutMinutes = 300;
                opts.RateLimit.LoginPermitLimit = 12;
                opts.DeviceServer.ApprovalTimeoutSeconds = 75;
            });

        var client = app.CreateHttpsClient();
        var csrf = await LoginAsync(client, CentralAuthProviders.Local, LocalAdminUser, LocalAdminPass);

        // Save runtime (rev 0 -> 1)
        var r1 = await PutJsonAsync(client, "/api/admin/system-settings", new
        {
            revision = 0,
            runtime = ValidRuntimePayload(sessionTimeoutMinutes: 90, loginPermitLimit: 5),
        }, csrf);
        Assert.Equal(HttpStatusCode.OK, r1.StatusCode);
        using (var d1 = JsonDocument.Parse(await r1.Content.ReadAsStringAsync()))
        {
            Assert.Equal(1, d1.RootElement.GetProperty("revision").GetInt32());
            Assert.Equal(90, d1.RootElement.GetProperty("runtime").GetProperty("sessionTimeoutMinutes").GetInt32());
            Assert.Equal(75, d1.RootElement.GetProperty("device").GetProperty("approvalTimeoutSeconds").GetInt32());
            Assert.False(d1.RootElement.GetProperty("deviceRestartRequired").GetBoolean());
        }

        // Stale save with rev 0 -> 409 Conflict, and must NOT mutate options
        var stale = await PutJsonAsync(client, "/api/admin/system-settings", new
        {
            revision = 0,
            runtime = ValidRuntimePayload(sessionTimeoutMinutes: 15),
        }, csrf);
        Assert.Equal(HttpStatusCode.Conflict, stale.StatusCode);
        Assert.Equal(90, app.Services.GetRequiredService<IOptionsMonitor<CentralOptions>>().CurrentValue.SessionTimeoutMinutes);

        // Save device only (rev 1 -> 2), must preserve runtime override (90)
        var r2 = await PutJsonAsync(client, "/api/admin/system-settings", new
        {
            revision = 1,
            device = new
            {
                enabled = false,
                approvalTimeoutSeconds = 95,
                sessionLifetimeMinutes = 180,
                disconnectGraceSeconds = 60,
            },
        }, csrf);
        Assert.Equal(HttpStatusCode.OK, r2.StatusCode);
        using (var d2 = JsonDocument.Parse(await r2.Content.ReadAsStringAsync()))
        {
            Assert.Equal(2, d2.RootElement.GetProperty("revision").GetInt32());
            Assert.Equal(90, d2.RootElement.GetProperty("runtime").GetProperty("sessionTimeoutMinutes").GetInt32());
            Assert.Equal(95, d2.RootElement.GetProperty("device").GetProperty("approvalTimeoutSeconds").GetInt32());
            Assert.True(d2.RootElement.GetProperty("deviceRestartRequired").GetBoolean());
        }

        // Reset to startup environment (rev 2 -> 3 monotonic!)
        var reset = await PutJsonAsync(client, "/api/admin/system-settings", new
        {
            revision = 2,
            reset = true,
        }, csrf);
        Assert.Equal(HttpStatusCode.OK, reset.StatusCode);
        using (var d3 = JsonDocument.Parse(await reset.Content.ReadAsStringAsync()))
        {
            Assert.Equal(3, d3.RootElement.GetProperty("revision").GetInt32());
            Assert.Equal(300, d3.RootElement.GetProperty("runtime").GetProperty("sessionTimeoutMinutes").GetInt32());
            Assert.Equal(12, d3.RootElement.GetProperty("runtime").GetProperty("loginPermitLimit").GetInt32());
            Assert.Equal(75, d3.RootElement.GetProperty("device").GetProperty("approvalTimeoutSeconds").GetInt32());
            Assert.False(d3.RootElement.GetProperty("deviceRestartRequired").GetBoolean());
        }

        // Audit trail contains sanitized actions and zero setting values
        var auditStore = app.Services.GetRequiredService<IAuditStore>();
        var (audits, _) = await auditStore.QueryAsync(
            AuditSources.Web,
            null,
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(-1),
            0,
            50,
            CancellationToken.None);
        Assert.Contains(audits, a => a.Action == "system_settings.update" && a.Outcome == "ok");
        Assert.Contains(audits, a => a.Action == "system_settings.reset" && a.Outcome == "ok");
        var settingsAudits = audits
            .Where(a => a.Action is "system_settings.update" or "system_settings.reset")
            .ToList();
        Assert.Equal(
            ["device", "runtime"],
            settingsAudits
                .Where(a => a.Action == "system_settings.update" && a.Outcome == "ok")
                .Select(a => a.Target ?? string.Empty)
                .OrderBy(static t => t, StringComparer.Ordinal)
                .ToArray());
        Assert.Equal(
            ["all"],
            settingsAudits
                .Where(a => a.Action == "system_settings.reset" && a.Outcome == "ok")
                .Select(a => a.Target ?? string.Empty)
                .ToArray());
        Assert.All(settingsAudits, a =>
        {
            Assert.DoesNotContain("90", a.Target ?? string.Empty, StringComparison.Ordinal);
            Assert.DoesNotContain("95", a.Target ?? string.Empty, StringComparison.Ordinal);
        });
    }

    [Fact]
    public async Task LdapBindPassword_RequiresReplacementOrClearOnDestinationChangeEvenWhenDisabled_AndKeepsWhenUnchanged()
    {
        await using var app = new SystemSettingsTestApp();
        var client = app.CreateHttpsClient();
        var csrf = await LoginAsync(client, CentralAuthProviders.Local, LocalAdminUser, LocalAdminPass);

        // 1. Set LDAP with bind password (rev 0 -> 1)
        var r1 = await PutJsonAsync(client, "/api/admin/system-settings", new
        {
            revision = 0,
            ldap = new
            {
                enabled = true,
                serverUrl = "ldaps://dc1.example.test:636",
                searchBaseDn = "DC=example,DC=test",
                bindDn = "CN=svc-diag,DC=example,DC=test",
                userPrincipalDomain = "",
                userFilterAttribute = "sAMAccountName",
                timeoutSeconds = 10,
                adminGroups = new[] { "CN=Admins,DC=example,DC=test" },
                leadGroups = Array.Empty<string>(),
                engineerGroups = Array.Empty<string>(),
                viewerGroups = Array.Empty<string>(),
                bindPassword = "InitialBindSecret!99",
            },
        }, csrf);
        Assert.Equal(HttpStatusCode.OK, r1.StatusCode);
        var body1 = await r1.Content.ReadAsStringAsync();
        Assert.DoesNotContain("InitialBindSecret!99", body1, StringComparison.Ordinal);
        using (var d1 = JsonDocument.Parse(body1))
        {
            Assert.True(d1.RootElement.GetProperty("ldap").GetProperty("hasBindPassword").GetBoolean());
        }

        // Verify live IOptionsMonitor reflects new LDAP config & password
        var liveLdap = app.Services.GetRequiredService<IOptionsMonitor<CentralOptions>>().CurrentValue.Ldap;
        Assert.True(liveLdap.Enabled);
        Assert.Equal("ldaps://dc1.example.test:636", liveLdap.ServerUrl);
        Assert.Equal("InitialBindSecret!99", liveLdap.BindPassword);

        // 2. Omit/blank bindPassword with SAME serverUrl & bindDn -> keeps password (rev 1 -> 2)
        var r2 = await PutJsonAsync(client, "/api/admin/system-settings", new
        {
            revision = 1,
            ldap = new
            {
                enabled = true,
                serverUrl = "ldaps://dc1.example.test:636",
                searchBaseDn = "DC=example,DC=test",
                bindDn = "CN=svc-diag,DC=example,DC=test",
                userPrincipalDomain = "",
                userFilterAttribute = "sAMAccountName",
                timeoutSeconds = 25,
                adminGroups = new[] { "CN=Admins,DC=example,DC=test" },
                leadGroups = Array.Empty<string>(),
                engineerGroups = Array.Empty<string>(),
                viewerGroups = Array.Empty<string>(),
                bindPassword = "",
            },
        }, csrf);
        Assert.Equal(HttpStatusCode.OK, r2.StatusCode);
        Assert.Equal("InitialBindSecret!99", app.Services.GetRequiredService<IOptionsMonitor<CentralOptions>>().CurrentValue.Ldap.BindPassword);
        Assert.Equal(25, app.Services.GetRequiredService<IOptionsMonitor<CentralOptions>>().CurrentValue.Ldap.TimeoutSeconds);

        // 3. Change serverUrl WITHOUT replacing or clearing password -> 400 EVEN WHEN enabled=false!
        var badServerChange = await PutJsonAsync(client, "/api/admin/system-settings", new
        {
            revision = 2,
            ldap = new
            {
                enabled = false,
                serverUrl = "ldaps://attacker.example.test:636",
                searchBaseDn = "DC=example,DC=test",
                bindDn = "CN=svc-diag,DC=example,DC=test",
                userPrincipalDomain = "",
                userFilterAttribute = "sAMAccountName",
                timeoutSeconds = 10,
                adminGroups = Array.Empty<string>(),
                leadGroups = Array.Empty<string>(),
                engineerGroups = Array.Empty<string>(),
                viewerGroups = Array.Empty<string>(),
            },
        }, csrf);
        Assert.Equal(HttpStatusCode.BadRequest, badServerChange.StatusCode);

        // 4. Change bindDn WITHOUT replacing or clearing password -> 400 EVEN WHEN enabled=false!
        var badBindDnChange = await PutJsonAsync(client, "/api/admin/system-settings", new
        {
            revision = 2,
            ldap = new
            {
                enabled = false,
                serverUrl = "ldaps://dc1.example.test:636",
                searchBaseDn = "DC=example,DC=test",
                bindDn = "CN=other-svc,DC=example,DC=test",
                userPrincipalDomain = "",
                userFilterAttribute = "sAMAccountName",
                timeoutSeconds = 10,
                adminGroups = Array.Empty<string>(),
                leadGroups = Array.Empty<string>(),
                engineerGroups = Array.Empty<string>(),
                viewerGroups = Array.Empty<string>(),
            },
        }, csrf);
        Assert.Equal(HttpStatusCode.BadRequest, badBindDnChange.StatusCode);

        // 5. Change serverUrl WITH clearBindPassword:true -> succeeds, hasBindPassword=false (rev 2 -> 3)
        var cleared = await PutJsonAsync(client, "/api/admin/system-settings", new
        {
            revision = 2,
            ldap = new
            {
                enabled = false,
                serverUrl = "ldaps://dc2.example.test:636",
                searchBaseDn = "DC=example,DC=test",
                bindDn = "CN=svc-diag,DC=example,DC=test",
                userPrincipalDomain = "",
                userFilterAttribute = "sAMAccountName",
                timeoutSeconds = 10,
                adminGroups = Array.Empty<string>(),
                leadGroups = Array.Empty<string>(),
                engineerGroups = Array.Empty<string>(),
                viewerGroups = Array.Empty<string>(),
                clearBindPassword = true,
            },
        }, csrf);
        Assert.Equal(HttpStatusCode.OK, cleared.StatusCode);
        using (var d3 = JsonDocument.Parse(await cleared.Content.ReadAsStringAsync()))
        {
            Assert.False(d3.RootElement.GetProperty("ldap").GetProperty("hasBindPassword").GetBoolean());
        }

        Assert.Equal(string.Empty, app.Services.GetRequiredService<IOptionsMonitor<CentralOptions>>().CurrentValue.Ldap.BindPassword ?? string.Empty);
    }

    [Fact]
    public async Task RuntimeEdits_HotApplyToNewLoginCookieExpiry_LdapScopeSnapshot_RateLimiter_AndDiagnostics()
    {
        var clock = new MutableTimeProvider(DateTimeOffset.Parse("2026-12-28T10:00:00Z"));
        await using var app = new SystemSettingsTestApp(timeProvider: clock);

        var adminClient = app.CreateHttpsClient();
        var adminCsrf = await LoginAsync(adminClient, CentralAuthProviders.Local, LocalAdminUser, LocalAdminPass);

        // Update sessionTimeoutMinutes to 5, loginPermitLimit to 2, loginWindowSeconds to 120, diagnostics timeout/cooldown
        var putResp = await PutJsonAsync(adminClient, "/api/admin/system-settings", new
        {
            revision = 0,
            runtime = new
            {
                sessionTimeoutMinutes = 5,
                loginPermitLimit = 2,
                loginWindowSeconds = 120,
                actionTimeoutSeconds = 3,
                actionCooldownMs = 250,
            },
        }, adminCsrf);
        Assert.Equal(HttpStatusCode.OK, putResp.StatusCode);

        // Verify diagnostics options hot-applied
        var diagOpts = app.Services.GetRequiredService<IOptionsMonitor<CentralOptions>>().CurrentValue.Diagnostics;
        Assert.Equal(3, diagOpts.ActionTimeoutSeconds);
        Assert.Equal(250, diagOpts.ActionCooldownMs);

        // New LDAP engineer login gets 5-minute cookie expiry AND 5-minute group snapshot expiry
        var engClient = app.CreateHttpsClient();
        _ = await LoginAsync(engClient, CentralAuthProviders.Ldap, LdapEngineerUser, LdapPass);

        // Still valid at +4 minutes
        clock.Advance(TimeSpan.FromMinutes(4));
        var meValid = await engClient.GetAsync("/api/me");
        Assert.Equal(HttpStatusCode.OK, meValid.StatusCode);

        // Expired at +6 minutes (original default was 480 minutes!)
        clock.Advance(TimeSpan.FromMinutes(2));
        var meExpired = await engClient.GetAsync("/api/me");
        Assert.Equal(HttpStatusCode.Unauthorized, meExpired.StatusCode);

        // Login rate limiter partition reflects new permitLimit=2 immediately
        // (engClient login above consumed permit #1 in the new (ip|2|120) partition).
        var rlClient = app.CreateHttpsClient();
        var a1 = await PostLoginRawAsync(rlClient, CentralAuthProviders.Local, LocalAdminUser, "wrong1");
        var a2 = await PostLoginRawAsync(rlClient, CentralAuthProviders.Local, LocalAdminUser, "wrong2");
        Assert.Equal(HttpStatusCode.Unauthorized, a1.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, a2.StatusCode);

        // Changing loginPermitLimit to 3 immediately switches to a fresh partition allowing 3 attempts before 429
        var putResp2 = await PutJsonAsync(adminClient, "/api/admin/system-settings", new
        {
            revision = 1,
            runtime = new
            {
                sessionTimeoutMinutes = 5,
                loginPermitLimit = 3,
                loginWindowSeconds = 120,
                actionTimeoutSeconds = 3,
                actionCooldownMs = 250,
            },
        }, adminCsrf);
        Assert.Equal(HttpStatusCode.OK, putResp2.StatusCode);

        var b1 = await PostLoginRawAsync(rlClient, CentralAuthProviders.Local, LocalAdminUser, "wrong1");
        var b2 = await PostLoginRawAsync(rlClient, CentralAuthProviders.Local, LocalAdminUser, "wrong2");
        var b3 = await PostLoginRawAsync(rlClient, CentralAuthProviders.Local, LocalAdminUser, "wrong3");
        var b4 = await PostLoginRawAsync(rlClient, CentralAuthProviders.Local, LocalAdminUser, "wrong4");
        Assert.Equal(HttpStatusCode.Unauthorized, b1.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, b2.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, b3.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, b4.StatusCode);
    }

    [Fact]
    public async Task DeviceEnable_RequiresValidProvisionedCert_AndDoesNotLiveStopRunningServer()
    {
        using var certDir = new TempDeviceCertFixture();
        await using var app = new SystemSettingsTestApp(
            configureOptions: opts =>
            {
                opts.DeviceServer.Enabled = true;
                opts.DeviceServer.BindAddress = "127.0.0.1";
                opts.DeviceServer.Port = 0; // ephemeral port for test
                opts.DeviceServer.CertificatePath = certDir.CertPemPath;
                opts.DeviceServer.CertificateKeyPath = certDir.KeyPemPath;
                opts.DeviceServer.ApprovalTimeoutSeconds = 60;
            });

        var client = app.CreateHttpsClient();
        var csrf = await LoginAsync(client, CentralAuthProviders.Local, LocalAdminUser, LocalAdminPass);

        var initialGet = await client.GetAsync("/api/admin/system-settings");
        Assert.Equal(HttpStatusCode.OK, initialGet.StatusCode);
        using (var d0 = JsonDocument.Parse(await initialGet.Content.ReadAsStringAsync()))
        {
            Assert.True(d0.RootElement.GetProperty("deviceRunning").GetBoolean());
            Assert.False(d0.RootElement.GetProperty("deviceRestartRequired").GetBoolean());
        }

        // Disable device server in settings -> takes effect on next restart only, NO live disconnect!
        var putResp = await PutJsonAsync(client, "/api/admin/system-settings", new
        {
            revision = 0,
            device = new
            {
                enabled = false,
                approvalTimeoutSeconds = 30,
                sessionLifetimeMinutes = 90,
                disconnectGraceSeconds = 20,
            },
        }, csrf);
        Assert.Equal(HttpStatusCode.OK, putResp.StatusCode);
        using (var d1 = JsonDocument.Parse(await putResp.Content.ReadAsStringAsync()))
        {
            Assert.True(d1.RootElement.GetProperty("deviceRunning").GetBoolean());
            Assert.True(d1.RootElement.GetProperty("deviceRestartRequired").GetBoolean());
            Assert.False(d1.RootElement.GetProperty("device").GetProperty("enabled").GetBoolean());
        }

        Assert.True(app.Services.GetRequiredService<IDeviceServerAccessor>().IsRunning);
    }

    [Fact]
    public async Task DeviceSettings_PersistedBeforeRestart_StartDeviceServerOnNextBootWithRestartRequiredFalse()
    {
        using var certDir = new TempDeviceCertFixture();
        var sharedStore = new InMemorySystemSettingsStore();

        // Boot 1: device server initially disabled in startup env, valid cert provisioned
        await using (var boot1 = new SystemSettingsTestApp(
            configureOptions: opts =>
            {
                opts.DeviceServer.Enabled = false;
                opts.DeviceServer.BindAddress = "127.0.0.1";
                opts.DeviceServer.Port = 0;
                opts.DeviceServer.CertificatePath = certDir.CertPemPath;
                opts.DeviceServer.CertificateKeyPath = certDir.KeyPemPath;
            },
            sharedSettingsStore: sharedStore))
        {
            var client1 = boot1.CreateHttpsClient();
            var csrf1 = await LoginAsync(client1, CentralAuthProviders.Local, LocalAdminUser, LocalAdminPass);

            Assert.False(boot1.Services.GetRequiredService<IDeviceServerAccessor>().IsRunning);

            var enableResp = await PutJsonAsync(client1, "/api/admin/system-settings", new
            {
                revision = 0,
                device = new
                {
                    enabled = true,
                    approvalTimeoutSeconds = 40,
                    sessionLifetimeMinutes = 90,
                    disconnectGraceSeconds = 25,
                },
            }, csrf1);
            Assert.Equal(HttpStatusCode.OK, enableResp.StatusCode);
            using var d1 = JsonDocument.Parse(await enableResp.Content.ReadAsStringAsync());
            Assert.False(d1.RootElement.GetProperty("deviceRunning").GetBoolean());
            Assert.True(d1.RootElement.GetProperty("deviceRestartRequired").GetBoolean());
        }

        // Boot 2: simulated restart with same startup env (Enabled=false) + same persisted store
        await using (var boot2 = new SystemSettingsTestApp(
            configureOptions: opts =>
            {
                opts.DeviceServer.Enabled = false;
                opts.DeviceServer.BindAddress = "127.0.0.1";
                opts.DeviceServer.Port = 0;
                opts.DeviceServer.CertificatePath = certDir.CertPemPath;
                opts.DeviceServer.CertificateKeyPath = certDir.KeyPemPath;
            },
            sharedSettingsStore: sharedStore))
        {
            var client2 = boot2.CreateHttpsClient();
            _ = await LoginAsync(client2, CentralAuthProviders.Local, LocalAdminUser, LocalAdminPass);

            Assert.True(boot2.Services.GetRequiredService<IDeviceServerAccessor>().IsRunning);

            var get2 = await client2.GetAsync("/api/admin/system-settings");
            Assert.Equal(HttpStatusCode.OK, get2.StatusCode);
            using var d2 = JsonDocument.Parse(await get2.Content.ReadAsStringAsync());
            Assert.Equal(1, d2.RootElement.GetProperty("revision").GetInt32());
            Assert.True(d2.RootElement.GetProperty("deviceRunning").GetBoolean());
            Assert.False(d2.RootElement.GetProperty("deviceRestartRequired").GetBoolean());
            Assert.True(d2.RootElement.GetProperty("device").GetProperty("enabled").GetBoolean());
            Assert.Equal(40, d2.RootElement.GetProperty("device").GetProperty("approvalTimeoutSeconds").GetInt32());
        }
    }

    [Fact]
    public async Task LdapPassword_ProtectedAtRest_NeverForwardsEnvToChangedDestination_AndFailsClosedOnDecryptErrorWithLocalRecovery()
    {
        var sharedStore = new InMemorySystemSettingsStore();
        const string envPassword = "EnvBindSecret!Original";
        const string newPassword = "WebProtectedSecret!987";

        // 1. Save protected password via Web, verify store contains ciphertext and zero plaintext
        await using (var app1 = new SystemSettingsTestApp(
            configureOptions: opts =>
            {
                opts.Ldap.Enabled = false;
                opts.Ldap.ServerUrl = "ldaps://env-dc.example.test:636";
                opts.Ldap.BindDn = "CN=env-svc,DC=example,DC=test";
                opts.Ldap.BindPassword = envPassword;
            },
            sharedSettingsStore: sharedStore))
        {
            var client = app1.CreateHttpsClient();
            var csrf = await LoginAsync(client, CentralAuthProviders.Local, LocalAdminUser, LocalAdminPass);

            var resp = await PutJsonAsync(client, "/api/admin/system-settings", new
            {
                revision = 0,
                ldap = new
                {
                    enabled = true,
                    serverUrl = "ldaps://new-dc.example.test:636",
                    searchBaseDn = "DC=example,DC=test",
                    bindDn = "CN=new-svc,DC=example,DC=test",
                    userPrincipalDomain = "",
                    userFilterAttribute = "sAMAccountName",
                    timeoutSeconds = 12,
                    adminGroups = new[] { "CN=Admins,DC=example,DC=test" },
                    leadGroups = Array.Empty<string>(),
                    engineerGroups = Array.Empty<string>(),
                    viewerGroups = Array.Empty<string>(),
                    bindPassword = newPassword,
                },
            }, csrf);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

            var stored = await sharedStore.GetAsync(CancellationToken.None);
            Assert.NotNull(stored);
            Assert.Equal(LdapBindPasswordModes.Protected, stored!.LdapBindPasswordMode);
            Assert.False(string.IsNullOrWhiteSpace(stored.LdapBindPasswordProtected));
            Assert.DoesNotContain(newPassword, stored.LdapBindPasswordProtected!, StringComparison.Ordinal);
            Assert.DoesNotContain(newPassword, stored.LdapJson ?? string.Empty, StringComparison.Ordinal);
            Assert.DoesNotContain(envPassword, stored.LdapBindPasswordProtected!, StringComparison.Ordinal);
        }

        // 2. Restart with mismatched/ephemeral DataProtection keys -> decrypt fails closed, NEVER falls back to env password, local admin can still log in & recover!
        await using (var appDecryptFail = new SystemSettingsTestApp(
            configureOptions: opts =>
            {
                opts.Ldap.Enabled = false;
                opts.Ldap.ServerUrl = "ldaps://env-dc.example.test:636";
                opts.Ldap.BindDn = "CN=env-svc,DC=example,DC=test";
                opts.Ldap.BindPassword = envPassword;
            },
            sharedSettingsStore: sharedStore,
            dataProtectionProvider: new EphemeralDataProtectionProvider()))
        {
            // Effective LDAP must fail closed and NEVER fall back to envPassword
            var effLdap = appDecryptFail.Services.GetRequiredService<IOptionsMonitor<CentralOptions>>().CurrentValue.Ldap;
            Assert.False(effLdap.Enabled);
            Assert.Equal(string.Empty, effLdap.BindPassword ?? string.Empty);

            // Local emergency Admin can still log in and view/recover settings
            var client = appDecryptFail.CreateHttpsClient();
            var csrf = await LoginAsync(client, CentralAuthProviders.Local, LocalAdminUser, LocalAdminPass);

            var getResp = await client.GetAsync("/api/admin/system-settings");
            Assert.Equal(HttpStatusCode.OK, getResp.StatusCode);
            using (var doc = JsonDocument.Parse(await getResp.Content.ReadAsStringAsync()))
            {
                Assert.False(doc.RootElement.GetProperty("ldap").GetProperty("enabled").GetBoolean());
                Assert.False(doc.RootElement.GetProperty("ldap").GetProperty("hasBindPassword").GetBoolean());
            }

            // Keeping corrupted password without replacement or clear is rejected
            var keepBroken = await PutJsonAsync(client, "/api/admin/system-settings", new
            {
                revision = 1,
                ldap = new
                {
                    enabled = true,
                    serverUrl = "ldaps://new-dc.example.test:636",
                    searchBaseDn = "DC=example,DC=test",
                    bindDn = "CN=new-svc,DC=example,DC=test",
                    userPrincipalDomain = "",
                    userFilterAttribute = "sAMAccountName",
                    timeoutSeconds = 12,
                    adminGroups = new[] { "CN=Admins,DC=example,DC=test" },
                    leadGroups = Array.Empty<string>(),
                    engineerGroups = Array.Empty<string>(),
                    viewerGroups = Array.Empty<string>(),
                },
            }, csrf);
            Assert.Equal(HttpStatusCode.BadRequest, keepBroken.StatusCode);

            // Local recovery via replacement password succeeds (rev 1 -> 2)
            var recovered = await PutJsonAsync(client, "/api/admin/system-settings", new
            {
                revision = 1,
                ldap = new
                {
                    enabled = true,
                    serverUrl = "ldaps://new-dc.example.test:636",
                    searchBaseDn = "DC=example,DC=test",
                    bindDn = "CN=new-svc,DC=example,DC=test",
                    userPrincipalDomain = "",
                    userFilterAttribute = "sAMAccountName",
                    timeoutSeconds = 12,
                    adminGroups = new[] { "CN=Admins,DC=example,DC=test" },
                    leadGroups = Array.Empty<string>(),
                    engineerGroups = Array.Empty<string>(),
                    viewerGroups = Array.Empty<string>(),
                    bindPassword = "RecoveredSecret!321",
                },
            }, csrf);
            Assert.Equal(HttpStatusCode.OK, recovered.StatusCode);
            Assert.Equal("RecoveredSecret!321", appDecryptFail.Services.GetRequiredService<IOptionsMonitor<CentralOptions>>().CurrentValue.Ldap.BindPassword);
        }

        // 3. Restart where DB has inherit_env for dc-A, while startup env changed to dc-B with envPassword -> NEVER forward envPassword to dc-A!
        var mismatchedStore = new InMemorySystemSettingsStore();
        mismatchedStore.SeedForTesting(new PersistedSystemSettingsRecord(
            Revision: 5,
            RuntimeJson: null,
            DeviceJson: null,
            LdapJson: JsonSerializer.Serialize(new StoredLdapSettingsRecord(
                Enabled: true,
                ServerUrl: "ldaps://dc-a.example.test:636",
                SearchBaseDn: "DC=example,DC=test",
                BindDn: "CN=env-svc,DC=example,DC=test",
                UserPrincipalDomain: "",
                UserFilterAttribute: "sAMAccountName",
                TimeoutSeconds: 10,
                AdminGroups: ["CN=Admins,DC=example,DC=test"],
                LeadGroups: [],
                EngineerGroups: [],
                ViewerGroups: []), new JsonSerializerOptions(JsonSerializerDefaults.Web)),
            LdapBindPasswordMode: LdapBindPasswordModes.InheritEnv,
            LdapBindPasswordProtected: null,
            UpdatedAtUtc: DateTimeOffset.UtcNow,
            UpdatedBy: "admin"));

        await using (var appMismatch = new SystemSettingsTestApp(
            configureOptions: opts =>
            {
                opts.Ldap.Enabled = false;
                opts.Ldap.ServerUrl = "ldaps://dc-b.example.test:636";
                opts.Ldap.BindDn = "CN=env-svc,DC=example,DC=test";
                opts.Ldap.BindPassword = envPassword;
            },
            sharedSettingsStore: mismatchedStore))
        {
            var eff = appMismatch.Services.GetRequiredService<IOptionsMonitor<CentralOptions>>().CurrentValue.Ldap;
            Assert.Equal("ldaps://dc-a.example.test:636", eff.ServerUrl);
            Assert.Equal(string.Empty, eff.BindPassword ?? string.Empty);
        }
    }

    [Fact]
    public async Task LdapScopeSnapshot_FollowsUpdatedSessionTimeout_AndPersistenceFailureDoesNotApplyInMemory()
    {
        var clock = new MutableTimeProvider(DateTimeOffset.Parse("2026-12-28T12:00:00Z"));
        await using var app = new SystemSettingsTestApp(timeProvider: clock);

        var adminClient = app.CreateHttpsClient();
        var adminCsrf = await LoginAsync(adminClient, CentralAuthProviders.Local, LocalAdminUser, LocalAdminPass);

        // Create a device group mapped to CN=EngGroup,DC=example,DC=test so LDAP engineer has scope
        var grpResp = await PostJsonAsync(adminClient, "/api/device-groups", new
        {
            name = "EngScopeGroup",
            cidrs = Array.Empty<string>(),
            adGroupDns = new[] { "CN=EngGroup,DC=example,DC=test" },
        }, adminCsrf);
        Assert.Equal(HttpStatusCode.OK, grpResp.StatusCode);

        // Set sessionTimeoutMinutes to 7 minutes
        var putResp = await PutJsonAsync(adminClient, "/api/admin/system-settings", new
        {
            revision = 0,
            runtime = ValidRuntimePayload(sessionTimeoutMinutes: 7),
        }, adminCsrf);
        Assert.Equal(HttpStatusCode.OK, putResp.StatusCode);

        // Login as LDAP engineer -> both cookie and scope snapshot should live for 7 minutes
        var engClient = app.CreateHttpsClient();
        _ = await LoginAsync(engClient, CentralAuthProviders.Ldap, LdapEngineerUser, LdapPass);

        clock.Advance(TimeSpan.FromMinutes(6));
        Assert.Equal(HttpStatusCode.OK, (await engClient.GetAsync("/api/device-groups")).StatusCode);

        clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(HttpStatusCode.Unauthorized, (await engClient.GetAsync("/api/device-groups")).StatusCode);

        // Verify persistence failure never mutates live options
        var failingStore = new FailingSystemSettingsStore();
        await using var failApp = new SystemSettingsTestApp(customStore: failingStore);
        var failClient = failApp.CreateHttpsClient();
        var failCsrf = await LoginAsync(failClient, CentralAuthProviders.Local, LocalAdminUser, LocalAdminPass);

        await Assert.ThrowsAnyAsync<Exception>(() => PutJsonAsync(failClient, "/api/admin/system-settings", new
        {
            revision = 0,
            runtime = ValidRuntimePayload(sessionTimeoutMinutes: 15),
        }, failCsrf));
        Assert.Equal(480, failApp.Services.GetRequiredService<IOptionsMonitor<CentralOptions>>().CurrentValue.SessionTimeoutMinutes);
    }

    [Fact]
    public async Task MySqlSystemSettingsStore_UsesParameterizedCasSql_AndMonotonicRevisions()
    {
        var executedSql = new List<string>();
        var row = (object?[]?)null;

        var factory = new FakeSqlConnectionFactory(
            onNonQuery: cmd =>
            {
                executedSql.Add(cmd.CommandText);
                var p = new Dictionary<string, object?>(StringComparer.Ordinal);
                foreach (System.Data.Common.DbParameter param in cmd.Parameters)
                {
                    p[param.ParameterName] = param.Value;
                }

                if (cmd.CommandText.Contains("INSERT IGNORE INTO central_system_settings", StringComparison.Ordinal))
                {
                    if (row is not null)
                    {
                        return 0;
                    }

                    row = [1, p["@runtimeJson"], p["@deviceJson"], p["@ldapJson"], p["@ldapBindPasswordMode"], p["@ldapBindPasswordProtected"], p["@updatedAtUtc"], p["@updatedBy"]];
                    return 1;
                }

                if (cmd.CommandText.Contains("UPDATE central_system_settings", StringComparison.Ordinal))
                {
                    var expectedRev = Convert.ToInt32(p["@expectedRevision"]);
                    if (row is null || Convert.ToInt32(row[0]) != expectedRev)
                    {
                        return 0;
                    }

                    row = [expectedRev + 1, p["@runtimeJson"], p["@deviceJson"], p["@ldapJson"], p["@ldapBindPasswordMode"], p["@ldapBindPasswordProtected"], p["@updatedAtUtc"], p["@updatedBy"]];
                    return 1;
                }

                return 0;
            },
            onReader: cmd =>
            {
                executedSql.Add(cmd.CommandText);
                return row is null ? new FakeSqlDataReader([]) : new FakeSqlDataReader([row]);
            });

        var store = new MySqlSystemSettingsStore(factory);
        var now = DateTimeOffset.Parse("2026-12-28T13:00:00Z");

        Assert.Null(await store.GetAsync(CancellationToken.None));

        var w1 = new PersistedSystemSettingsWrite(
            RuntimeJson: """{"sessionTimeoutMinutes":30}""",
            DeviceJson: null,
            LdapJson: null,
            LdapBindPasswordMode: LdapBindPasswordModes.InheritEnv,
            LdapBindPasswordProtected: null,
            UpdatedAtUtc: now,
            UpdatedBy: "admin'; DROP TABLE central_system_settings; --");

        var s1 = await store.TrySaveAsync(0, w1, CancellationToken.None);
        Assert.True(s1.Succeeded);
        Assert.Equal(1, s1.NewRevision);

        // Stale revision 0 -> rejected
        var stale = await store.TrySaveAsync(0, w1, CancellationToken.None);
        Assert.False(stale.Succeeded);

        // Update rev 1 -> 2 succeeds
        var s2 = await store.TrySaveAsync(1, w1 with { RuntimeJson = null }, CancellationToken.None);
        Assert.True(s2.Succeeded);
        Assert.Equal(2, s2.NewRevision);

        var loaded = await store.GetAsync(CancellationToken.None);
        Assert.NotNull(loaded);
        Assert.Equal(2, loaded!.Revision);
        Assert.Null(loaded.RuntimeJson);
        Assert.All(executedSql, sql => Assert.DoesNotContain("DROP TABLE", sql, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task GetSystemSettings_WaitsForMutationGate()
    {
        await using var app = new SystemSettingsTestApp();
        var client = app.CreateHttpsClient();
        _ = await LoginAsync(client, CentralAuthProviders.Local, LocalAdminUser, LocalAdminPass);

        var mutationGate = app.Services.GetRequiredService<CentralMutationGate>();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        Task<HttpResponseMessage> getTask;
        using (await mutationGate.AcquireAsync(cts.Token))
        {
            getTask = client.GetAsync("/api/admin/system-settings", cts.Token);

            var completed = await Task.WhenAny(getTask, Task.Delay(TimeSpan.FromMilliseconds(250), cts.Token));
            Assert.NotSame(getTask, completed);
            Assert.False(getTask.IsCompleted);
        }

        using var response = await getTask.WaitAsync(TimeSpan.FromSeconds(5), cts.Token);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cts.Token));
        Assert.Equal(0, doc.RootElement.GetProperty("revision").GetInt32());
    }

    private static object ValidRuntimePayload(
        int sessionTimeoutMinutes = 480,
        int loginPermitLimit = 10,
        int loginWindowSeconds = 60,
        int actionTimeoutSeconds = 10,
        int actionCooldownMs = 1500) => new
        {
            sessionTimeoutMinutes,
            loginPermitLimit,
            loginWindowSeconds,
            actionTimeoutSeconds,
            actionCooldownMs,
        };

    private static object ValidDisabledLdapPayload() => new
    {
        enabled = false,
        serverUrl = "",
        searchBaseDn = "",
        bindDn = "",
        userPrincipalDomain = "",
        userFilterAttribute = "sAMAccountName",
        timeoutSeconds = 10,
        adminGroups = Array.Empty<string>(),
        leadGroups = Array.Empty<string>(),
        engineerGroups = Array.Empty<string>(),
        viewerGroups = Array.Empty<string>(),
    };

    private static object ValidEnabledUpnLdapPayload() => new
    {
        enabled = true,
        serverUrl = "ldaps://ad.example.test:636",
        searchBaseDn = "DC=example,DC=test",
        bindDn = "",
        userPrincipalDomain = "example.test",
        userFilterAttribute = "sAMAccountName",
        timeoutSeconds = 15,
        adminGroups = new[] { "CN=Admins,DC=example,DC=test" },
        leadGroups = Array.Empty<string>(),
        engineerGroups = Array.Empty<string>(),
        viewerGroups = Array.Empty<string>(),
    };

    private static async Task<string> LoginAsync(HttpClient client, string provider, string username, string password)
    {
        var resp = await PostLoginRawAsync(client, provider, username, password);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        return doc.RootElement.GetProperty("csrfToken").GetString()!;
    }

    private static Task<HttpResponseMessage> PostLoginRawAsync(HttpClient client, string provider, string username, string password)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, "/api/login")
        {
            Content = JsonContent.Create(new { provider, username, password }),
        };
        req.Headers.Add("X-DiagSpan", "1");
        return client.SendAsync(req);
    }

    private static Task<HttpResponseMessage> PostJsonAsync(HttpClient client, string path, object payload, string? csrfToken)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json"),
        };
        req.Headers.Add("X-DiagSpan", "1");
        if (csrfToken is not null)
        {
            req.Headers.Add("X-CSRF-Token", csrfToken);
        }

        return client.SendAsync(req);
    }

    private static Task<HttpResponseMessage> PutJsonAsync(HttpClient client, string path, object payload, string? csrfToken)
    {
        var json = JsonSerializer.Serialize(payload);
        return PutRawJsonAsync(client, path, json, csrfToken);
    }

    private static Task<HttpResponseMessage> PutRawJsonAsync(HttpClient client, string path, string rawJson, string? csrfToken)
    {
        var req = new HttpRequestMessage(HttpMethod.Put, path)
        {
            Content = new StringContent(rawJson, Encoding.UTF8, "application/json"),
        };
        req.Headers.Add("X-DiagSpan", "1");
        if (csrfToken is not null)
        {
            req.Headers.Add("X-CSRF-Token", csrfToken);
        }

        return client.SendAsync(req);
    }

    private sealed class SystemSettingsTestApp : WebApplicationFactory<Program>
    {
        private readonly Action<CentralOptions>? _configureOptions;
        private readonly TimeProvider? _timeProvider;
        private readonly InMemorySystemSettingsStore? _sharedSettingsStore;
        private readonly ISystemSettingsStore? _customStore;
        private readonly IDataProtectionProvider? _dataProtectionProvider;
        private readonly string _localHash = LocalAdminPasswordHasher.HashPassword(LocalAdminPass);

        public SystemSettingsTestApp(
            Action<CentralOptions>? configureOptions = null,
            TimeProvider? timeProvider = null,
            InMemorySystemSettingsStore? sharedSettingsStore = null,
            ISystemSettingsStore? customStore = null,
            IDataProtectionProvider? dataProtectionProvider = null)
        {
            _configureOptions = configureOptions;
            _timeProvider = timeProvider;
            _sharedSettingsStore = sharedSettingsStore;
            _customStore = customStore;
            _dataProtectionProvider = dataProtectionProvider;
        }

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureServices(services =>
            {
                if (_timeProvider is not null)
                {
                    services.RemoveAll<TimeProvider>();
                    services.AddSingleton(_timeProvider);
                }

                if (_sharedSettingsStore is not null)
                {
                    services.RemoveAll<InMemorySystemSettingsStore>();
                    services.AddSingleton(_sharedSettingsStore);
                }

                if (_customStore is not null)
                {
                    services.RemoveAll<ISystemSettingsStore>();
                    services.AddSingleton(_customStore);
                }

                if (_dataProtectionProvider is not null)
                {
                    services.RemoveAll<IDataProtectionProvider>();
                    services.AddSingleton(_dataProtectionProvider);
                }

                services.Configure<CentralOptions>(opts =>
                {
                    opts.Storage.UseInMemoryForTesting = true;
                    opts.Storage.InitializeSchemaOnStartup = false;
                    opts.LocalAdmin.Username = LocalAdminUser;
                    opts.LocalAdmin.PasswordHash = _localHash;
                    opts.Proxy.TrustForwardedHeaders = false;
                    _configureOptions?.Invoke(opts);
                });

                // Replace LdapAuthProvider IAuthProvider registration with stub for RBAC testing
                var existingLdap = services.Where(d =>
                    d.ServiceType == typeof(IAuthProvider)
                    && d.ImplementationType == typeof(LdapAuthProvider)).ToList();
                foreach (var d in existingLdap)
                {
                    services.Remove(d);
                }

                services.AddSingleton<IAuthProvider>(new StubLdapAuthProvider());
            });
        }

        public HttpClient CreateHttpsClient()
        {
            return CreateClient(new WebApplicationFactoryClientOptions
            {
                BaseAddress = new Uri("https://localhost"),
                AllowAutoRedirect = false,
                HandleCookies = true,
            });
        }
    }

    private sealed class StubLdapAuthProvider : IAuthProvider
    {
        public string ProviderName => CentralAuthProviders.Ldap;

        public Task<AuthenticatedUser?> AuthenticateAsync(string username, string password, CancellationToken ct)
        {
            if (!string.Equals(password, LdapPass, StringComparison.Ordinal))
            {
                return Task.FromResult<AuthenticatedUser?>(null);
            }

            return username switch
            {
                LdapAdminUser => Task.FromResult<AuthenticatedUser?>(
                    new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:admin", LdapAdminUser, CentralRoles.Admin)),
                LdapLeadUser => Task.FromResult<AuthenticatedUser?>(
                    new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:lead", LdapLeadUser, CentralRoles.Lead)
                    {
                        DirectoryGroupDns = ["CN=LeadGroup,DC=example,DC=test"],
                    }),
                LdapEngineerUser => Task.FromResult<AuthenticatedUser?>(
                    new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:eng", LdapEngineerUser, CentralRoles.Engineer)
                    {
                        DirectoryGroupDns = ["CN=EngGroup,DC=example,DC=test"],
                    }),
                LdapViewerUser => Task.FromResult<AuthenticatedUser?>(
                    new AuthenticatedUser(CentralAuthProviders.Ldap, "guid:view", LdapViewerUser, CentralRoles.Viewer)
                    {
                        DirectoryGroupDns = ["CN=ViewGroup,DC=example,DC=test"],
                    }),
                _ => Task.FromResult<AuthenticatedUser?>(null),
            };
        }
    }

    private sealed class MutableTimeProvider(DateTimeOffset initialUtc) : TimeProvider
    {
        private DateTimeOffset _utc = initialUtc.ToUniversalTime();
        public override DateTimeOffset GetUtcNow() => _utc;
        public void Advance(TimeSpan delta) => _utc = _utc.Add(delta);
    }

    private sealed class TempDeviceCertFixture : IDisposable
    {
        private readonly string _dir;
        public string CertPemPath { get; }
        public string KeyPemPath { get; }

        public TempDeviceCertFixture()
        {
            _dir = Path.Combine(Path.GetTempPath(), $"diagspan-sysset-cert-{Guid.NewGuid():N}");
            Directory.CreateDirectory(_dir);
            CertPemPath = Path.Combine(_dir, "server.pem");
            KeyPemPath = Path.Combine(_dir, "server.key");

            using var rsa = RSA.Create(2048);
            var req = new CertificateRequest("CN=central.test.local", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName("central.test.local");
            req.CertificateExtensions.Add(san.Build());

            var now = DateTimeOffset.UtcNow;
            using var cert = req.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
            File.WriteAllText(CertPemPath, cert.ExportCertificatePem());
            File.WriteAllText(KeyPemPath, rsa.ExportPkcs8PrivateKeyPem());
        }

        public void Dispose()
        {
            try
            {
                if (Directory.Exists(_dir))
                {
                    Directory.Delete(_dir, recursive: true);
                }
            }
            catch
            {
                // Best-effort cleanup
            }
        }
    }

    private sealed class FailingSystemSettingsStore : ISystemSettingsStore
    {
        public Task<PersistedSystemSettingsRecord?> GetAsync(CancellationToken ct) =>
            Task.FromResult<PersistedSystemSettingsRecord?>(null);

        public Task<SystemSettingsSaveResult> TrySaveAsync(
            int expectedRevision,
            PersistedSystemSettingsWrite write,
            CancellationToken ct) =>
            throw new IOException("Simulated database write failure.");
    }

    private sealed class FakeSqlConnectionFactory(
        Func<System.Data.Common.DbCommand, int>? onNonQuery = null,
        Func<System.Data.Common.DbCommand, System.Data.Common.DbDataReader>? onReader = null) : IDbConnectionFactory
    {
        public System.Data.Common.DbConnection CreateConnection() => new FakeSqlConnection(onNonQuery, onReader);
        public Task<bool> CanConnectAsync(CancellationToken ct) => Task.FromResult(true);
    }

    private sealed class FakeSqlConnection(
        Func<System.Data.Common.DbCommand, int>? onNonQuery,
        Func<System.Data.Common.DbCommand, System.Data.Common.DbDataReader>? onReader) : System.Data.Common.DbConnection
    {
        private System.Data.ConnectionState _state = System.Data.ConnectionState.Closed;

        [System.Diagnostics.CodeAnalysis.AllowNull]
        public override string ConnectionString { get; set; } = string.Empty;
        public override string Database => "fake";
        public override string DataSource => "fake";
        public override string ServerVersion => "5.7.24";
        public override System.Data.ConnectionState State => _state;
        public override void ChangeDatabase(string databaseName) { }
        public override void Close() => _state = System.Data.ConnectionState.Closed;
        public override void Open() => _state = System.Data.ConnectionState.Open;
        protected override System.Data.Common.DbTransaction BeginDbTransaction(System.Data.IsolationLevel isolationLevel) => throw new NotSupportedException();
        protected override System.Data.Common.DbCommand CreateDbCommand() => new FakeSqlCommand(this, onNonQuery, onReader);
    }

    private sealed class FakeSqlCommand(
        System.Data.Common.DbConnection connection,
        Func<System.Data.Common.DbCommand, int>? onNonQuery,
        Func<System.Data.Common.DbCommand, System.Data.Common.DbDataReader>? onReader) : System.Data.Common.DbCommand
    {
        private readonly FakeSqlParameterCollection _parameters = new();

        [System.Diagnostics.CodeAnalysis.AllowNull]
        public override string CommandText { get; set; } = string.Empty;
        public override int CommandTimeout { get; set; } = 30;
        public override System.Data.CommandType CommandType { get; set; } = System.Data.CommandType.Text;
        public override bool DesignTimeVisible { get; set; }
        public override System.Data.UpdateRowSource UpdatedRowSource { get; set; }
        protected override System.Data.Common.DbConnection? DbConnection { get; set; } = connection;
        protected override System.Data.Common.DbParameterCollection DbParameterCollection => _parameters;
        protected override System.Data.Common.DbTransaction? DbTransaction { get; set; }
        public override void Cancel() { }
        public override int ExecuteNonQuery() => onNonQuery?.Invoke(this) ?? 0;
        public override object? ExecuteScalar() => null;
        public override void Prepare() { }
        protected override System.Data.Common.DbParameter CreateDbParameter() => new FakeSqlParameter();
        protected override System.Data.Common.DbDataReader ExecuteDbDataReader(System.Data.CommandBehavior behavior)
            => onReader?.Invoke(this) ?? new FakeSqlDataReader([]);
    }

    private sealed class FakeSqlParameter : System.Data.Common.DbParameter
    {
        public override System.Data.DbType DbType { get; set; }
        public override System.Data.ParameterDirection Direction { get; set; } = System.Data.ParameterDirection.Input;
        public override bool IsNullable { get; set; }
        [System.Diagnostics.CodeAnalysis.AllowNull]
        public override string ParameterName { get; set; } = string.Empty;
        public override int Size { get; set; }
        [System.Diagnostics.CodeAnalysis.AllowNull]
        public override string SourceColumn { get; set; } = string.Empty;
        public override bool SourceColumnNullMapping { get; set; }
        public override object? Value { get; set; }
        public override void ResetDbType() { }
    }

    private sealed class FakeSqlParameterCollection : System.Data.Common.DbParameterCollection
    {
        private readonly List<System.Data.Common.DbParameter> _items = [];
        public override int Count => _items.Count;
        public override object SyncRoot => _items;
        public override int Add(object value) { _items.Add((System.Data.Common.DbParameter)value); return _items.Count - 1; }
        public override void AddRange(Array values) { foreach (System.Data.Common.DbParameter p in values) _items.Add(p); }
        public override void Clear() => _items.Clear();
        public override bool Contains(object value) => _items.Contains((System.Data.Common.DbParameter)value);
        public override bool Contains(string value) => _items.Any(p => p.ParameterName == value);
        public override void CopyTo(Array array, int index) => ((System.Collections.ICollection)_items).CopyTo(array, index);
        public override System.Collections.IEnumerator GetEnumerator() => _items.GetEnumerator();
        public override int IndexOf(object value) => _items.IndexOf((System.Data.Common.DbParameter)value);
        public override int IndexOf(string parameterName) => _items.FindIndex(p => p.ParameterName == parameterName);
        public override void Insert(int index, object value) => _items.Insert(index, (System.Data.Common.DbParameter)value);
        public override void Remove(object value) => _items.Remove((System.Data.Common.DbParameter)value);
        public override void RemoveAt(int index) => _items.RemoveAt(index);
        public override void RemoveAt(string parameterName) { var idx = IndexOf(parameterName); if (idx >= 0) _items.RemoveAt(idx); }
        protected override System.Data.Common.DbParameter GetParameter(int index) => _items[index];
        protected override System.Data.Common.DbParameter GetParameter(string parameterName) => _items[IndexOf(parameterName)];
        protected override void SetParameter(int index, System.Data.Common.DbParameter value) => _items[index] = value;
        protected override void SetParameter(string parameterName, System.Data.Common.DbParameter value) => _items[IndexOf(parameterName)] = value;
    }

    private sealed class FakeSqlDataReader(IReadOnlyList<object?[]> rows) : System.Data.Common.DbDataReader
    {
        private int _index = -1;
        public override int FieldCount => rows.Count > 0 ? rows[0].Length : 0;
        public override bool HasRows => rows.Count > 0;
        public override bool IsClosed => false;
        public override int RecordsAffected => 0;
        public override int Depth => 0;
        public override object this[int ordinal] => rows[_index][ordinal] ?? DBNull.Value;
        public override object this[string name] => throw new NotSupportedException();
        public override bool Read() => ++_index < rows.Count;
        public override bool IsDBNull(int ordinal) => rows[_index][ordinal] is null or DBNull;
        public override string GetString(int ordinal) => (string)rows[_index][ordinal]!;
        public override bool GetBoolean(int ordinal) => (bool)rows[_index][ordinal]!;
        public override byte GetByte(int ordinal) => (byte)rows[_index][ordinal]!;
        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) => throw new NotSupportedException();
        public override char GetChar(int ordinal) => (char)rows[_index][ordinal]!;
        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) => throw new NotSupportedException();
        public override string GetDataTypeName(int ordinal) => GetFieldType(ordinal).Name;
        public override DateTime GetDateTime(int ordinal) => (DateTime)rows[_index][ordinal]!;
        public override decimal GetDecimal(int ordinal) => (decimal)rows[_index][ordinal]!;
        public override double GetDouble(int ordinal) => (double)rows[_index][ordinal]!;
        public override Type GetFieldType(int ordinal) => rows[_index][ordinal]?.GetType() ?? typeof(object);
        public override float GetFloat(int ordinal) => (float)rows[_index][ordinal]!;
        public override Guid GetGuid(int ordinal) => (Guid)rows[_index][ordinal]!;
        public override short GetInt16(int ordinal) => (short)rows[_index][ordinal]!;
        public override int GetInt32(int ordinal) => (int)rows[_index][ordinal]!;
        public override long GetInt64(int ordinal) => (long)rows[_index][ordinal]!;
        public override string GetName(int ordinal) => $"col{ordinal}";
        public override int GetOrdinal(string name) => throw new NotSupportedException();
        public override object GetValue(int ordinal) => rows[_index][ordinal] ?? DBNull.Value;
        public override int GetValues(object[] values) => throw new NotSupportedException();
        public override bool NextResult() => false;
        public override System.Collections.IEnumerator GetEnumerator() => throw new NotSupportedException();
    }
}
