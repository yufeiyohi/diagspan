using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Windows;
using DiagSpan.Core.Configuration;
using Microsoft.Win32;

namespace DiagSpan.Client.Services;

public static class ClientEnvironmentServices
{
    public static string GetPreferencesFilePath()
    {
        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(baseDir, "DiagSpan", "Client", "preferences.json");
    }

    public static ClientConnectionPreferences LoadPreferences()
    {
        try
        {
            var path = GetPreferencesFilePath();
            if (!File.Exists(path))
            {
                return new ClientConnectionPreferences();
            }

            return PreferenceSerializer.DeserializeClientPreferences(File.ReadAllText(path));
        }
        catch
        {
            return new ClientConnectionPreferences();
        }
    }

    public static void SavePreferences(ClientConnectionPreferences preferences)
    {
        try
        {
            var path = GetPreferencesFilePath();
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            File.WriteAllText(path, PreferenceSerializer.SerializeClientPreferences(preferences));
        }
        catch
        {
            // Non-sensitive preference persistence failure must never crash the app.
        }
    }

    public static EndpointPreset? LoadOptionalPreset()
    {
        try
        {
            var presetPath = Path.Combine(AppContext.BaseDirectory, "preset.json");
            if (!File.Exists(presetPath))
            {
                return null;
            }

            var preset = JsonSerializer.Deserialize<EndpointPreset>(
                File.ReadAllText(presetPath),
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true });

            if (preset is null || string.IsNullOrWhiteSpace(preset.Host) || !PortValidator.IsValidPort(preset.Port))
            {
                return null;
            }

            return new EndpointPreset(preset.Host.Trim(), preset.Port);
        }
        catch
        {
            return null;
        }
    }

    public static void ApplyLanguageAndTheme(System.Windows.Application app, AppLanguage language, AppTheme theme)
    {
        var effectiveZh = language switch
        {
            AppLanguage.ZhCn => true,
            AppLanguage.EnUs => false,
            _ => CultureInfo.CurrentUICulture.Name.StartsWith("zh", StringComparison.OrdinalIgnoreCase),
        };

        var effectiveDark = theme switch
        {
            AppTheme.Dark => true,
            AppTheme.Light => false,
            _ => DetectWindowsDarkTheme(),
        };

        var stringsUri = new Uri(
            effectiveZh ? "Resources/Strings.zh-CN.xaml" : "Resources/Strings.en-US.xaml",
            UriKind.Relative);
        var themeUri = new Uri(
            effectiveDark ? "Resources/Theme.Dark.xaml" : "Resources/Theme.Light.xaml",
            UriKind.Relative);

        var merged = app.Resources.MergedDictionaries;
        merged.Clear();
        merged.Add(new ResourceDictionary { Source = themeUri });
        merged.Add(new ResourceDictionary { Source = stringsUri });
    }

    private static bool DetectWindowsDarkTheme()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                writable: false);
            var val = key?.GetValue("AppsUseLightTheme");
            return val is int intVal && intVal == 0;
        }
        catch
        {
            return false;
        }
    }
}
