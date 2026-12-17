using DiagSpan.Core.Configuration;
using Xunit;

namespace DiagSpan.Core.Tests;

/// <summary>
/// A1: Port bounds, manual/last/preset endpoint priority, language/theme preferences,
/// and strict exclusion of sensitive credentials from persistence.
/// </summary>
public sealed class A1_PreferencesAndConfigTests
{
    [Theory]
    [InlineData(1)]
    [InlineData(443)]
    [InlineData(8443)]
    [InlineData(65535)]
    public void PortValidator_AcceptsValidPorts(int port)
    {
        Assert.True(PortValidator.IsValidPort(port));
        Assert.True(PortValidator.TryParsePort(port.ToString(), out var parsed));
        Assert.Equal(port, parsed);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(65536)]
    [InlineData(100000)]
    public void PortValidator_RejectsOutOfRangePorts(int port)
    {
        Assert.False(PortValidator.IsValidPort(port));
        Assert.False(PortValidator.TryParsePort(port.ToString(), out _));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("abc")]
    [InlineData("8443.5")]
    public void PortValidator_RejectsNonIntegerPortStrings(string? rawPort)
    {
        Assert.False(PortValidator.TryParsePort(rawPort, out _));
    }

    [Fact]
    public void EndpointResolver_PrefersManualInputOverLastAndPreset()
    {
        var last = new ClientConnectionPreferences { LastHost = "10.0.0.20", LastPort = 9443 };
        var preset = new EndpointPreset("10.0.0.10", 8443);

        var resolved = EndpointResolver.Resolve("127.0.0.1", 10443, last, preset);

        Assert.NotNull(resolved);
        Assert.Equal("127.0.0.1", resolved.Host);
        Assert.Equal(10443, resolved.Port);
        Assert.Equal(EndpointSource.ManualInput, resolved.Source);
    }

    [Fact]
    public void EndpointResolver_FallsBackToLastSuccessfulBeforePreset()
    {
        var last = new ClientConnectionPreferences { LastHost = "10.0.0.20", LastPort = 9443 };
        var preset = new EndpointPreset("10.0.0.10", 8443);

        var resolved = EndpointResolver.Resolve(null, null, last, preset);

        Assert.NotNull(resolved);
        Assert.Equal("10.0.0.20", resolved.Host);
        Assert.Equal(9443, resolved.Port);
        Assert.Equal(EndpointSource.LastSuccessful, resolved.Source);
    }

    [Fact]
    public void EndpointResolver_FallsBackToPresetWhenManualAndLastUnavailable()
    {
        var preset = new EndpointPreset("10.0.0.10", 8443);

        var resolved = EndpointResolver.Resolve("  ", null, new ClientConnectionPreferences(), preset);

        Assert.NotNull(resolved);
        Assert.Equal("10.0.0.10", resolved.Host);
        Assert.Equal(8443, resolved.Port);
        Assert.Equal(EndpointSource.Preset, resolved.Source);
    }

    [Fact]
    public void PreferenceSerializer_RoundTripsClientAndServerPreferences_WithoutSensitiveFields()
    {
        var clientPrefs = new ClientConnectionPreferences
        {
            LastHost = "127.0.0.1",
            LastPort = 8443,
            Language = AppLanguage.EnUs,
            Theme = AppTheme.Dark,
            CloseBehavior = CloseBehavior.MinimizeToTray,
        };

        var clientJson = PreferenceSerializer.SerializeClientPreferences(clientPrefs);
        var restoredClient = PreferenceSerializer.DeserializeClientPreferences(clientJson);
        Assert.Equal(clientPrefs, restoredClient);
        Assert.DoesNotContain("PairingCode", clientJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ResumeToken", clientJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("PrivateKey", clientJson, StringComparison.OrdinalIgnoreCase);

        var serverPrefs = new ServerPreferences
        {
            BindAddress = "127.0.0.1",
            Port = 8443,
            Language = AppLanguage.ZhCn,
            Theme = AppTheme.Light,
        };

        var serverJson = PreferenceSerializer.SerializeServerPreferences(serverPrefs);
        var restoredServer = PreferenceSerializer.DeserializeServerPreferences(serverJson);
        Assert.Equal(serverPrefs, restoredServer);
        Assert.DoesNotContain("PairingCode", serverJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("CertificateThumbprint", serverJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ResumeToken", serverJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("PrivateKey", serverJson, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ClientConnectionPreferences_DefaultsMatchSpecification()
    {
        var defaults = new ClientConnectionPreferences();

        Assert.Equal(AppLanguage.System, defaults.Language);
        Assert.Equal(AppTheme.System, defaults.Theme);
        Assert.Equal(CloseBehavior.ExitAndDisconnect, defaults.CloseBehavior);
    }
}
