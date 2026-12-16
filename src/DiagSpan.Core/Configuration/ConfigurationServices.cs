using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DiagSpan.Core.Configuration;

public static class PortValidator
{
    public const int MinPort = 1;
    public const int MaxPort = 65535;

    public static bool IsValidPort(int port) => port is >= MinPort and <= MaxPort;

    public static bool TryParsePort(string? rawPort, out int port)
    {
        port = 0;
        if (string.IsNullOrWhiteSpace(rawPort))
        {
            return false;
        }

        var trimmed = rawPort.Trim();
        if (!int.TryParse(trimmed, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed))
        {
            return false;
        }

        if (!IsValidPort(parsed))
        {
            return false;
        }

        port = parsed;
        return true;
    }
}

public static class EndpointResolver
{
    public static ResolvedEndpoint? Resolve(
        string? manualHost,
        int? manualPort,
        ClientConnectionPreferences? lastPreferences,
        EndpointPreset? preset)
    {
        var hasManualHost = !string.IsNullOrWhiteSpace(manualHost);
        var hasManualPort = manualPort is int mp && PortValidator.IsValidPort(mp);

        if (hasManualHost || hasManualPort)
        {
            var host = hasManualHost
                ? manualHost!.Trim()
                : FirstNonEmpty(lastPreferences?.LastHost, preset?.Host);

            var port = hasManualPort
                ? manualPort!.Value
                : FirstValidPort(lastPreferences?.LastPort, preset?.Port);

            if (!string.IsNullOrWhiteSpace(host) && port is int resolvedPort)
            {
                return new ResolvedEndpoint(host, resolvedPort, EndpointSource.ManualInput);
            }
        }

        if (lastPreferences is not null
            && !string.IsNullOrWhiteSpace(lastPreferences.LastHost)
            && lastPreferences.LastPort is int lastPort
            && PortValidator.IsValidPort(lastPort))
        {
            return new ResolvedEndpoint(
                lastPreferences.LastHost.Trim(),
                lastPort,
                EndpointSource.LastSuccessful);
        }

        if (preset is not null
            && !string.IsNullOrWhiteSpace(preset.Host)
            && PortValidator.IsValidPort(preset.Port))
        {
            return new ResolvedEndpoint(
                preset.Host.Trim(),
                preset.Port,
                EndpointSource.Preset);
        }

        return null;
    }

    private static string? FirstNonEmpty(params string?[] candidates)
    {
        foreach (var candidate in candidates)
        {
            if (!string.IsNullOrWhiteSpace(candidate))
            {
                return candidate.Trim();
            }
        }

        return null;
    }

    private static int? FirstValidPort(params int?[] candidates)
    {
        foreach (var candidate in candidates)
        {
            if (candidate is int port && PortValidator.IsValidPort(port))
            {
                return port;
            }
        }

        return null;
    }
}

public static class PreferenceSerializer
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static string SerializeClientPreferences(ClientConnectionPreferences preferences)
    {
        ArgumentNullException.ThrowIfNull(preferences);

        var sanitized = new ClientConnectionPreferences
        {
            LastHost = string.IsNullOrWhiteSpace(preferences.LastHost) ? null : preferences.LastHost.Trim(),
            LastPort = preferences.LastPort is int port && PortValidator.IsValidPort(port) ? port : null,
            Language = Enum.IsDefined(preferences.Language) ? preferences.Language : AppLanguage.System,
            Theme = Enum.IsDefined(preferences.Theme) ? preferences.Theme : AppTheme.System,
            CloseBehavior = Enum.IsDefined(preferences.CloseBehavior)
                ? preferences.CloseBehavior
                : CloseBehavior.ExitAndDisconnect,
        };

        return JsonSerializer.Serialize(sanitized, SerializerOptions);
    }

    public static ClientConnectionPreferences DeserializeClientPreferences(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return new ClientConnectionPreferences();
        }

        var parsed = JsonSerializer.Deserialize<ClientConnectionPreferences>(json, SerializerOptions)
            ?? new ClientConnectionPreferences();

        return new ClientConnectionPreferences
        {
            LastHost = string.IsNullOrWhiteSpace(parsed.LastHost) ? null : parsed.LastHost.Trim(),
            LastPort = parsed.LastPort is int port && PortValidator.IsValidPort(port) ? port : null,
            Language = Enum.IsDefined(parsed.Language) ? parsed.Language : AppLanguage.System,
            Theme = Enum.IsDefined(parsed.Theme) ? parsed.Theme : AppTheme.System,
            CloseBehavior = Enum.IsDefined(parsed.CloseBehavior)
                ? parsed.CloseBehavior
                : CloseBehavior.ExitAndDisconnect,
        };
    }

    public static string SerializeServerPreferences(ServerPreferences preferences)
    {
        ArgumentNullException.ThrowIfNull(preferences);

        var sanitized = new ServerPreferences
        {
            BindAddress = string.IsNullOrWhiteSpace(preferences.BindAddress) ? null : preferences.BindAddress.Trim(),
            Port = PortValidator.IsValidPort(preferences.Port) ? preferences.Port : 8443,
            CertificateThumbprint = string.IsNullOrWhiteSpace(preferences.CertificateThumbprint)
                ? null
                : preferences.CertificateThumbprint.Trim(),
            DefaultPairingCodeTtlMinutes = Math.Clamp(preferences.DefaultPairingCodeTtlMinutes, 1, 60),
            Language = Enum.IsDefined(preferences.Language) ? preferences.Language : AppLanguage.System,
            Theme = Enum.IsDefined(preferences.Theme) ? preferences.Theme : AppTheme.System,
        };

        return JsonSerializer.Serialize(sanitized, SerializerOptions);
    }

    public static ServerPreferences DeserializeServerPreferences(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return new ServerPreferences();
        }

        var parsed = JsonSerializer.Deserialize<ServerPreferences>(json, SerializerOptions)
            ?? new ServerPreferences();

        return new ServerPreferences
        {
            BindAddress = string.IsNullOrWhiteSpace(parsed.BindAddress) ? null : parsed.BindAddress.Trim(),
            Port = PortValidator.IsValidPort(parsed.Port) ? parsed.Port : 8443,
            CertificateThumbprint = string.IsNullOrWhiteSpace(parsed.CertificateThumbprint)
                ? null
                : parsed.CertificateThumbprint.Trim(),
            DefaultPairingCodeTtlMinutes = Math.Clamp(parsed.DefaultPairingCodeTtlMinutes, 1, 60),
            Language = Enum.IsDefined(parsed.Language) ? parsed.Language : AppLanguage.System,
            Theme = Enum.IsDefined(parsed.Theme) ? parsed.Theme : AppTheme.System,
        };
    }
}
