namespace DiagSpan.Core.Overview;

public static class SensitiveDiagnostics
{
    // Only switch names with known diagnostic meaning can leave the device. No paths,
    // positional values, scripts, connection strings or environment assignments.
    private static readonly HashSet<string> SafeSwitches = new(StringComparer.OrdinalIgnoreCase)
    {
        "--verbose", "--debug", "--quiet", "--help", "--version", "--no-sandbox", "--headless",
        "--disable-gpu", "--safe-mode", "--no-restore", "--no-build", "--no-cache", "--no-proxy-server",
        "--enable-logging", "--service", "--console", "--config", "--port", "--log-level", "-v", "-q",
        "-NoProfile", "-NonInteractive", "-NoLogo", "-File", "-Command", "-k", "-s", "-p", "/safe", "/quiet"
    };

    public static string? ArgumentSummary(string? arguments)
    {
        if (string.IsNullOrWhiteSpace(arguments)) return null;
        if (arguments.Length > 8192) return "[redacted]";
        var parts = new List<string>();
        foreach (var word in arguments.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
        {
            if (parts.Count >= 24) { parts.Add("[redacted]"); break; }
            var name = word.Split(['=', ':'], 2)[0];
            var safe = SafeSwitches.TryGetValue(name, out var canonical);
            if (safe) parts.Add(canonical!);
            if ((!safe || name.Length != word.Length) && (parts.Count == 0 || parts[^1] != "[redacted]"))
                parts.Add("[redacted]");
        }
        return string.Join(' ', parts);
    }

    // Security log payloads can contain account names, command lines and tokens.
    // Reconstruct the message from trusted metadata instead of formatting raw event data.
    public static string SecuritySummary(int id) => id switch
    {
        4624 => "Logon succeeded", 4625 => "Logon failed", 4634 => "Session logged off",
        4647 => "User initiated logoff", 4648 => "Explicit credentials used",
        4672 => "Special privileges assigned to logon", 4688 => "Process created", 4689 => "Process exited",
        4719 => "Audit policy changed", 4740 => "Account locked out", 4771 => "Kerberos pre-authentication failed",
        4776 => "Credential validation attempted", 5152 => "Packet blocked", 5157 => "Connection blocked",
        1102 => "Audit log cleared", _ => $"Security event {id} (details withheld)"
    };
}
