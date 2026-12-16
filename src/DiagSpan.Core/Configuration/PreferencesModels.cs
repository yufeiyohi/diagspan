namespace DiagSpan.Core.Configuration;

public enum AppLanguage
{
    System = 0,
    ZhCn = 1,
    EnUs = 2,
}

public enum AppTheme
{
    System = 0,
    Light = 1,
    Dark = 2,
}

public enum CloseBehavior
{
    ExitAndDisconnect = 0,
    MinimizeToTray = 1,
}

public enum EndpointSource
{
    ManualInput = 0,
    LastSuccessful = 1,
    Preset = 2,
}

public sealed record EndpointPreset(string Host, int Port);

public sealed record ResolvedEndpoint(string Host, int Port, EndpointSource Source);

public sealed record ClientConnectionPreferences
{
    public string? LastHost { get; init; }
    public int? LastPort { get; init; }
    public AppLanguage Language { get; init; } = AppLanguage.System;
    public AppTheme Theme { get; init; } = AppTheme.System;
    public CloseBehavior CloseBehavior { get; init; } = CloseBehavior.ExitAndDisconnect;
}

public sealed record ServerPreferences
{
    public string? BindAddress { get; init; }
    public int Port { get; init; } = 8443;
    public string? CertificateThumbprint { get; init; }
    public int DefaultPairingCodeTtlMinutes { get; init; } = 10;
    public AppLanguage Language { get; init; } = AppLanguage.System;
    public AppTheme Theme { get; init; } = AppTheme.System;
}
