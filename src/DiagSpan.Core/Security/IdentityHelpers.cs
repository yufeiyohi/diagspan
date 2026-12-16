using System.Reflection;
using System.Security.Cryptography;

namespace DiagSpan.Core.Security;

public static class DeviceIdGenerator
{
    public static string GenerateRandomDeviceId()
        => $"dev-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16))}";
}

public static class AppVersionReader
{
    public static string GetDisplayVersion(Assembly assembly)
    {
        ArgumentNullException.ThrowIfNull(assembly);

        var informational = assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?
            .InformationalVersion;

        if (!string.IsNullOrWhiteSpace(informational))
        {
            var plusIndex = informational.IndexOf('+');
            return plusIndex > 0 ? informational[..plusIndex] : informational;
        }

        return assembly.GetName().Version?.ToString(3) ?? "0.0.0";
    }
}
