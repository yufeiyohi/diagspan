namespace DiagSpan.Core.Overview;

/// <summary>Session-only additions to mandatory redaction. No regular expressions or user-provided replacements.</summary>
public sealed class EventRedactionRules
{
    private readonly string[] _terms;
    private EventRedactionRules(string[] terms) => _terms = terms;
    public static EventRedactionRules Default { get; } = new([]);

    public static EventRedactionRules Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return Default;
        var terms = text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase).OrderByDescending(t => t.Length).ToArray();
        if (terms.Length > 24 || terms.Any(t => t.Length is < 2 or > 128 || t.Any(char.IsControl)))
            throw new ArgumentException("Invalid redaction rules.");
        return new(terms);
    }

    public string? Apply(string? text)
    {
        var value = DetailPolicy.Redact(text);
        if (string.IsNullOrEmpty(value) || _terms.Length == 0) return value;
        // Mark matches in the original so overlapping terms cannot reveal partial values.
        var chars = value.ToCharArray();
        foreach (var term in _terms)
        {
            for (int start = 0; start < value.Length;)
            {
                var pos = value.IndexOf(term, start, StringComparison.OrdinalIgnoreCase);
                if (pos < 0) break;
                Array.Fill(chars, '*', pos, term.Length);
                start = pos + 1;
            }
        }
        return new string(chars);
    }
}
