using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DiagSpan.Central.Configuration;
using DiagSpan.Central.Security;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace DiagSpan.Central.Tests;

public sealed class SecurityReviewRegressionTests
{
    private const string AdminUser = "review-admin";
    private const string AdminPass = "Review-Admin-Pass-2026!";

    private static WebApplicationFactory<Program> CreateFactory(Dictionary<string, string?>? overrides = null)
    {
        var config = new Dictionary<string, string?>
        {
            ["Central:Storage:UseInMemoryForTesting"] = "true",
            ["Central:LocalAdmin:Username"] = AdminUser,
            ["Central:LocalAdmin:PasswordHash"] = new PasswordHasher<string>().HashPassword(AdminUser, AdminPass),
            ["Central:DeviceServer:Enabled"] = "false",
        };

        if (overrides is not null)
        {
            foreach (var kv in overrides)
            {
                config[kv.Key] = kv.Value;
            }
        }

        return new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseEnvironment("Testing");
                builder.ConfigureAppConfiguration((_, cfg) => cfg.AddInMemoryCollection(config));
            });
    }

    [Fact]
    public void LinuxLdaps_WhenDisabled_DoesNotModifyProcessEnvironment()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        var prevReqCert = Environment.GetEnvironmentVariable("LDAPTLS_REQCERT");
        var prevCaCert = Environment.GetEnvironmentVariable("LDAPTLS_CACERT");

        try
        {
            Environment.SetEnvironmentVariable("LDAPTLS_REQCERT", null);
            Environment.SetEnvironmentVariable("LDAPTLS_CACERT", null);

            var disabledOptions = new LdapOptions { Enabled = false };
            LinuxLdapTlsPolicy.ValidateForStartup(disabledOptions);

            using var factory = CreateFactory(new Dictionary<string, string?>
            {
                ["Central:Ldap:Enabled"] = "false",
            });
            using var client = factory.CreateClient();

            // Must NOT touch process environment when LDAP is disabled!
            Assert.Null(Environment.GetEnvironmentVariable("LDAPTLS_REQCERT"));
            Assert.Null(Environment.GetEnvironmentVariable("LDAPTLS_CACERT"));
        }
        finally
        {
            Environment.SetEnvironmentVariable("LDAPTLS_REQCERT", prevReqCert);
            Environment.SetEnvironmentVariable("LDAPTLS_CACERT", prevCaCert);
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("never")]
    [InlineData("allow")]
    [InlineData("try")]
    public void LinuxLdaps_WhenEnabled_RequiresProcessStartReqCertDemand_WithoutMutatingEnv(string? reqCertValue)
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        var options = new LdapOptions
        {
            Enabled = true,
            ServerUrl = "ldaps://directory.example.com:636",
            SearchBaseDn = "DC=example,DC=com",
            UserPrincipalDomain = "example.com",
            GroupRoles = new LdapGroupRoleMap
            {
                AdminGroups = ["CN=DiagSpan-Admins,OU=Groups,DC=example,DC=com"],
            },
        };

        var env = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["LDAPTLS_REQCERT"] = reqCertValue,
        };
        string? ReadEnv(string key) => env.TryGetValue(key, out var value) ? value : null;

        // Startup validation must fail closed and must NOT mutate process environment
        Assert.Throws<InvalidOperationException>(() => LinuxLdapTlsPolicy.ValidateForStartup(options, ReadEnv));

        Assert.True(LdapConfigValidator.TryValidate(options, out var validated, out _));
        Assert.Throws<InvalidOperationException>(() => LdapAuthProvider.CreateLdapsConnection(validated!, ReadEnv));
    }

    [Fact]
    public void LinuxLdaps_WhenEnabledWithProcessStartDemand_CreatesConnectionWithoutUnsupportedCallback()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        var options = new LdapOptions
        {
            Enabled = true,
            ServerUrl = "ldaps://directory.example.com:636",
            SearchBaseDn = "DC=example,DC=com",
            UserPrincipalDomain = "example.com",
            GroupRoles = new LdapGroupRoleMap
            {
                AdminGroups = ["CN=DiagSpan-Admins,OU=Groups,DC=example,DC=com"],
            },
        };

        var env = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["LDAPTLS_REQCERT"] = "demand",
            ["LDAPTLS_CACERT"] = "/etc/ssl/certs/ca-certificates.crt",
        };
        string? ReadEnv(string key) => env.TryGetValue(key, out var value) ? value : null;

        LinuxLdapTlsPolicy.ValidateForStartup(options, ReadEnv);
        Assert.True(LdapConfigValidator.TryValidate(options, out var validated, out _));

        // Must NOT throw LdapException(ServerUnavailable) from VerifyServerCertificate on Linux!
        using var conn = LdapAuthProvider.CreateLdapsConnection(validated!, ReadEnv);
        Assert.True(conn.SessionOptions.SecureSocketLayer);
        Assert.Equal(3, conn.SessionOptions.ProtocolVersion);
    }

    [Fact]
    public void LinuxLdaps_ExplicitTrustedCaPem_RequiresMatchingProcessStartLdapTlsCaCert_AndFailsClosedOtherwise()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        var tempDir = Path.Combine(Path.GetTempPath(), $"diagspan-ldap-ca-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var caPemPath = Path.Combine(tempDir, "ca.pem");
            var otherCaPemPath = Path.Combine(tempDir, "other-ca.pem");
            using var rsa = RSA.Create(2048);
            var req = new CertificateRequest("CN=Example Root CA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            using var caCert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
            File.WriteAllText(caPemPath, caCert.ExportCertificatePem());
            File.WriteAllText(otherCaPemPath, caCert.ExportCertificatePem());

            var options = new LdapOptions
            {
                Enabled = true,
                ServerUrl = "ldaps://directory.example.com:636",
                SearchBaseDn = "DC=example,DC=com",
                UserPrincipalDomain = "example.com",
                TrustedCaCertificatePath = caPemPath,
                GroupRoles = new LdapGroupRoleMap
                {
                    EngineerGroups = ["CN=DiagSpan-Engineers,OU=Groups,DC=example,DC=com"],
                },
            };

            Assert.True(LdapConfigValidator.TryValidate(options, out var validated, out _));

            // Missing LDAPTLS_CACERT -> fails closed
            string? MissingCaEnv(string key) => key == "LDAPTLS_REQCERT" ? "demand" : null;
            Assert.Throws<InvalidOperationException>(() => LinuxLdapTlsPolicy.ValidateForStartup(options, MissingCaEnv));
            Assert.Throws<InvalidOperationException>(() => LdapAuthProvider.CreateLdapsConnection(validated!, MissingCaEnv));

            // Mismatched LDAPTLS_CACERT -> fails closed
            string? MismatchedCaEnv(string key) => key switch
            {
                "LDAPTLS_REQCERT" => "demand",
                "LDAPTLS_CACERT" => otherCaPemPath,
                _ => null,
            };
            Assert.Throws<InvalidOperationException>(() => LinuxLdapTlsPolicy.ValidateForStartup(options, MismatchedCaEnv));
            Assert.Throws<InvalidOperationException>(() => LdapAuthProvider.CreateLdapsConnection(validated!, MismatchedCaEnv));

            // Matching process-start LDAPTLS_CACERT + LDAPTLS_REQCERT=demand -> succeeds!
            string? MatchingCaEnv(string key) => key switch
            {
                "LDAPTLS_REQCERT" => "demand",
                "LDAPTLS_CACERT" => caPemPath,
                _ => null,
            };
            LinuxLdapTlsPolicy.ValidateForStartup(options, MatchingCaEnv);
            using var conn = LdapAuthProvider.CreateLdapsConnection(validated!, MatchingCaEnv);
            Assert.True(conn.SessionOptions.SecureSocketLayer);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task ApiResponses_AlwaysIncludeCacheControlNoStore()
    {
        await using var factory = CreateFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false,
            HandleCookies = true,
        });

        // 401 on GET /api/me
        var unauthResp = await client.GetAsync("/api/me");
        Assert.Equal(HttpStatusCode.Unauthorized, unauthResp.StatusCode);
        Assert.True(unauthResp.Headers.CacheControl?.NoStore == true);

        // 200 on POST /api/login
        using var loginReq = new HttpRequestMessage(HttpMethod.Post, "/api/login");
        loginReq.Headers.Add("X-DiagSpan", "1");
        loginReq.Content = new StringContent(
            $$"""{"username":"{{AdminUser}}","password":"{{AdminPass}}","provider":"local"}""",
            System.Text.Encoding.UTF8,
            "application/json");
        var loginResp = await client.SendAsync(loginReq);
        Assert.Equal(HttpStatusCode.OK, loginResp.StatusCode);
        Assert.True(loginResp.Headers.CacheControl?.NoStore == true);

        // 200 on GET /api/me and GET /api/dashboard
        var meResp = await client.GetAsync("/api/me");
        Assert.Equal(HttpStatusCode.OK, meResp.StatusCode);
        Assert.True(meResp.Headers.CacheControl?.NoStore == true);

        var dashResp = await client.GetAsync("/api/dashboard");
        Assert.Equal(HttpStatusCode.OK, dashResp.StatusCode);
        Assert.True(dashResp.Headers.CacheControl?.NoStore == true);
    }

    [Fact]
    public async Task AuthCookie_DisablesSlidingExpiration()
    {
        await using var factory = CreateFactory();
        var cookieOpts = factory.Services
            .GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>()
            .Get(CookieAuthenticationDefaults.AuthenticationScheme);

        Assert.False(cookieOpts.SlidingExpiration);
    }

    [Fact]
    public void DeviceServerOptions_DefaultBindAddressIsLoopback()
    {
        var opts = new DeviceServerOptions();
        Assert.Equal("127.0.0.1", opts.BindAddress);
    }

    [Theory]
    [InlineData("not-an-ip", null)]
    [InlineData(null, "not-a-cidr")]
    [InlineData(null, "0.0.0.0/0")]
    [InlineData(null, "::/0")]
    public void ProxyOptions_InvalidOrWildcardTrustedProxyConfig_FailsClosedOnStartup(
        string? badProxyIp,
        string? badNetworkCidr)
    {
        var overrides = new Dictionary<string, string?>();
        if (badProxyIp is not null)
        {
            overrides["Central:Proxy:KnownProxies:0"] = badProxyIp;
        }

        if (badNetworkCidr is not null)
        {
            overrides["Central:Proxy:KnownNetworks:0"] = badNetworkCidr;
        }

        using var factory = CreateFactory(overrides);
        Assert.ThrowsAny<InvalidOperationException>(() => factory.CreateClient());
    }
}
