using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DiagSpan.Central.Configuration;
using DiagSpan.Central.Models;
using DiagSpan.Central.Security;
using Xunit;

namespace DiagSpan.Central.Tests;

public sealed class PasswordHashAndLdapTests
{
    [Fact]
    public void PasswordHashCli_ReadsStdinAndOutputsVerifiableAspNetHash()
    {
        const string inputPass = "Offline-Admin-Pass-2026!";
        using var stdin = new StringReader(inputPass + "\n");
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = PasswordHashCli.Run(stdin, stdout, stderr);

        Assert.Equal(0, exitCode);
        Assert.Equal(string.Empty, stderr.ToString());
        var hash = stdout.ToString().Trim();
        Assert.False(string.IsNullOrWhiteSpace(hash));
        Assert.DoesNotContain(inputPass, hash, StringComparison.Ordinal);
        Assert.True(LocalAdminPasswordHasher.VerifyPassword(hash, inputPass));
        Assert.False(LocalAdminPasswordHasher.VerifyPassword(hash, "wrong-password"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   \n")]
    public void PasswordHashCli_EmptyOrWhitespaceStdin_FailsWithNonZeroExit(string rawInput)
    {
        using var stdin = new StringReader(rawInput);
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = PasswordHashCli.Run(stdin, stdout, stderr);

        Assert.NotEqual(0, exitCode);
        Assert.Equal(string.Empty, stdout.ToString());
    }

    [Fact]
    public void LdapConfigValidator_RejectsPlainLdapAndInvalidConfigs_FailsClosed()
    {
        var baseGroups = new LdapGroupRoleMap
        {
            EngineerGroups = ["CN=DiagSpan-Engineers,OU=Groups,DC=example,DC=com"],
        };

        // Plaintext ldap:// must be rejected
        var plainLdap = new LdapOptions
        {
            Enabled = true,
            ServerUrl = "ldap://directory.example.com:389",
            SearchBaseDn = "DC=example,DC=com",
            UserPrincipalDomain = "example.com",
            GroupRoles = baseGroups,
        };
        Assert.False(LdapConfigValidator.TryValidate(plainLdap, out _, out var plainReason));
        Assert.Contains("LDAPS", plainReason, StringComparison.OrdinalIgnoreCase);

        // Missing group allowlist must be rejected
        var noGroups = new LdapOptions
        {
            Enabled = true,
            ServerUrl = "ldaps://directory.example.com:636",
            SearchBaseDn = "DC=example,DC=com",
            UserPrincipalDomain = "example.com",
            GroupRoles = new LdapGroupRoleMap(),
        };
        Assert.False(LdapConfigValidator.TryValidate(noGroups, out _, out _));

        // Invalid filter attribute (injection attempt) must be rejected
        var badAttr = new LdapOptions
        {
            Enabled = true,
            ServerUrl = "ldaps://directory.example.com:636",
            SearchBaseDn = "DC=example,DC=com",
            UserPrincipalDomain = "example.com",
            UserFilterAttribute = "sAMAccountName)(objectClass=*",
            GroupRoles = baseGroups,
        };
        Assert.False(LdapConfigValidator.TryValidate(badAttr, out _, out _));

        // Valid LDAPS config passes
        var valid = new LdapOptions
        {
            Enabled = true,
            ServerUrl = "ldaps://directory.example.com",
            SearchBaseDn = "DC=example,DC=com",
            UserPrincipalDomain = "example.com",
            GroupRoles = baseGroups,
        };
        Assert.True(LdapConfigValidator.TryValidate(valid, out var cfg, out _));
        Assert.NotNull(cfg);
        Assert.Equal("directory.example.com", cfg.Host);
        Assert.Equal(636, cfg.Port);
    }

    [Fact]
    public void LdapFilterEncoder_EscapesRfc4515SpecialCharacters()
    {
        var raw = "alice*(admin)\\\0)";
        var escaped = LdapFilterEncoder.Escape(raw);
        Assert.Equal(@"alice\2a\28admin\29\5c\00\29", escaped);
    }

    [Fact]
    public void LdapGroupRoleMapper_MapsAllowlistedGroupsByPrecedence_AndFailsClosedOtherwise()
    {
        var map = new LdapGroupRoleMap
        {
            AdminGroups = ["CN=DiagSpan-Admins,OU=Groups,DC=example,DC=com"],
            LeadGroups = ["CN=DiagSpan-Leads,OU=Groups,DC=example,DC=com"],
            EngineerGroups = ["CN=DiagSpan-Engineers,OU=Groups,DC=example,DC=com"],
            ViewerGroups = ["CN=DiagSpan-Viewers,OU=Groups,DC=example,DC=com"],
        };

        // Unmatched groups fail closed (null)
        Assert.Null(LdapGroupRoleMapper.ResolveRole(["CN=Other-Group,DC=example,DC=com"], map));
        Assert.Null(LdapGroupRoleMapper.ResolveRole([], map));

        // Single matches (case-insensitive)
        Assert.Equal(
            CentralRoles.Viewer,
            LdapGroupRoleMapper.ResolveRole(["cn=diagspan-viewers,ou=groups,dc=example,dc=com"], map));
        Assert.Equal(
            CentralRoles.Engineer,
            LdapGroupRoleMapper.ResolveRole(["CN=DiagSpan-Engineers,OU=Groups,DC=example,DC=com"], map));

        // Multiple groups resolve to highest privilege
        Assert.Equal(
            CentralRoles.Lead,
            LdapGroupRoleMapper.ResolveRole(
                [
                    "CN=DiagSpan-Viewers,OU=Groups,DC=example,DC=com",
                    "CN=DiagSpan-Leads,OU=Groups,DC=example,DC=com",
                ],
                map));
        Assert.Equal(
            CentralRoles.Admin,
            LdapGroupRoleMapper.ResolveRole(
                [
                    "CN=DiagSpan-Engineers,OU=Groups,DC=example,DC=com",
                    "CN=DiagSpan-Admins,OU=Groups,DC=example,DC=com",
                ],
                map));
    }

    [Fact]
    public void LdapServerCertValidation_EnforcesTrustChainAndHostname()
    {
        using var caKey = RSA.Create(2048);
        var caReq = new CertificateRequest("CN=Example Test Root CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var caCert = caReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        using var leafKey = RSA.Create(2048);
        var leafReq = new CertificateRequest("CN=directory.example.com", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddDnsName("directory.example.com");
        leafReq.CertificateExtensions.Add(sanBuilder.Build());
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        using var leafCert = leafReq.Create(caCert, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(7), [1, 2, 3, 4]);

        var trustRoots = new X509Certificate2Collection { caCert };

        // Trusted CA + matching hostname -> passes
        Assert.True(LdapAuthProvider.ValidateServerCertificate(leafCert, "directory.example.com", trustRoots));

        // Wrong hostname -> fails closed
        Assert.False(LdapAuthProvider.ValidateServerCertificate(leafCert, "other.example.com", trustRoots));

        // Untrusted CA (system store does not trust ephemeral CA) -> fails closed
        Assert.False(LdapAuthProvider.ValidateServerCertificate(leafCert, "directory.example.com", customTrustRoots: null));
    }
}
