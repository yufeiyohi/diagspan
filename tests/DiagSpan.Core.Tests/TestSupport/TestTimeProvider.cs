namespace DiagSpan.Core.Tests.TestSupport;

/// <summary>
/// Deterministic controllable clock for testing TTL, session expiry, and grace windows without real waiting.
/// </summary>
public sealed class TestTimeProvider : TimeProvider
{
    private DateTimeOffset _utcNow;

    public TestTimeProvider(DateTimeOffset? initialUtcNow = null)
    {
        _utcNow = initialUtcNow ?? new DateTimeOffset(2026, 12, 15, 12, 0, 0, TimeSpan.Zero);
    }

    public override DateTimeOffset GetUtcNow() => _utcNow;

    public void Advance(TimeSpan delta)
    {
        if (delta < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(delta), "Test clock cannot move backwards.");
        }

        _utcNow = _utcNow.Add(delta);
    }
}
