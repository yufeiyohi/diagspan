namespace DiagSpan.Core.Overview;

/// <summary>Device-local health checks. Only aliases, never their addresses, go into the snapshot.</summary>
public sealed class ApprovedServices
{
    private readonly Dictionary<string, ApprovedEndpoint> _items = new(StringComparer.Ordinal);
    private ApprovedServices(ApprovedEndpoint first) => _items.Add(ApprovedEndpoint.ServiceAlias, first);
    public string[] Aliases => _items.Keys.ToArray();
    internal ApprovedEndpoint? Resolve(string alias) => _items.GetValueOrDefault(alias);

    public static ApprovedServices Parse(ApprovedEndpoint first, string? additional)
    {
        var result = new ApprovedServices(first);
        if (string.IsNullOrWhiteSpace(additional)) return result;
        foreach (var line in additional.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var f = line.Split('|', StringSplitOptions.TrimEntries);
            if (f.Length != 4 || result._items.Count >= 5 || f[0].Length is < 1 or > 32
                || !char.IsAsciiLetterLower(f[0][0]) || f[0].Any(c => !char.IsAsciiLetterLower(c) && !char.IsAsciiDigit(c) && c != '-')
                || (!first.AllowDns && f[1].Length != 0) || (!first.AllowTcp && f[3].Length != 0)
                || ((!first.AllowTcp && !first.AllowIcmp) && f[2].Length != 0))
                throw new ArgumentException("Invalid health check entry.");

            var parsed = ApprovedEndpoint.TryCreate(first.AllowDns, f[1], first.AllowTcp, first.AllowIcmp, f[2], f[3]);
            if (!parsed.IsValid || parsed.Endpoint is null || !result._items.TryAdd(f[0], parsed.Endpoint))
                throw new ArgumentException("Invalid or duplicate health check entry.");
        }
        return result;
    }
}
