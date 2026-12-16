using DiagSpan.Core.Audit;
using DiagSpan.Core.Auth;
using DiagSpan.Core.Tests.TestSupport;
using Xunit;

namespace DiagSpan.Core.Tests;

/// <summary>
/// A2: One-time pairing codes default to 10 minutes, configurable lifetime,
/// exact boundary expiration via controllable clock, rejection of wrong/revoked/reused codes,
/// and atomic single-winner concurrent redemption.
/// </summary>
public sealed class A2_PairingCodeStoreTests
{
    [Fact]
    public void IssueCode_DefaultsToTenMinuteLifetime_AndAllowsCustomLifetime()
    {
        var clock = new TestTimeProvider();
        var store = new PairingCodeStore(timeProvider: clock);

        var defaultIssued = store.IssueCode();
        var customIssued = store.IssueCode(TimeSpan.FromMinutes(5));

        Assert.Equal(clock.GetUtcNow().AddMinutes(10), defaultIssued.ExpiresAtUtc);
        Assert.Equal(clock.GetUtcNow().AddMinutes(5), customIssued.ExpiresAtUtc);
        Assert.False(string.IsNullOrWhiteSpace(defaultIssued.Code));
        Assert.NotEqual(defaultIssued.Code, customIssued.Code);
    }

    [Fact]
    public void IssueCode_RejectsLifetimeOutsideConfiguredBounds()
    {
        var store = new PairingCodeStore(timeProvider: new TestTimeProvider());

        Assert.Throws<ArgumentOutOfRangeException>(() => store.IssueCode(TimeSpan.FromSeconds(10)));
        Assert.Throws<ArgumentOutOfRangeException>(() => store.IssueCode(TimeSpan.FromHours(4)));
    }

    [Fact]
    public void TryConsume_SucceedsJustBeforeExpiry_AndFailsAtExactExpiryBoundary()
    {
        var clock = new TestTimeProvider();
        var store = new PairingCodeStore(timeProvider: clock);

        var validBeforeExpiry = store.IssueCode();
        var expiringCode = store.IssueCode();

        clock.Advance(TimeSpan.FromMinutes(9) + TimeSpan.FromSeconds(59));
        var beforeResult = store.TryConsume(validBeforeExpiry.Code);
        Assert.True(beforeResult.Succeeded);

        clock.Advance(TimeSpan.FromSeconds(1));
        var expiredResult = store.TryConsume(expiringCode.Code);
        Assert.False(expiredResult.Succeeded);
        Assert.Equal(SafeErrorCategory.AuthenticationRejected, expiredResult.ErrorCategory);
        Assert.DoesNotContain(expiringCode.Code, expiredResult.SafeMessage, StringComparison.Ordinal);
    }

    [Fact]
    public void TryConsume_RejectsWrongRevokedAndAlreadyConsumedCodes_WithoutLeakingCode()
    {
        var clock = new TestTimeProvider();
        var store = new PairingCodeStore(timeProvider: clock);

        var revoked = store.IssueCode();
        Assert.True(store.Revoke(revoked.CodeId));
        var revokedResult = store.TryConsume(revoked.Code);
        Assert.False(revokedResult.Succeeded);
        Assert.DoesNotContain(revoked.Code, revokedResult.SafeMessage, StringComparison.Ordinal);

        var oneTime = store.IssueCode();
        Assert.True(store.TryConsume(oneTime.Code).Succeeded);
        var replayResult = store.TryConsume(oneTime.Code);
        Assert.False(replayResult.Succeeded);
        Assert.DoesNotContain(oneTime.Code, replayResult.SafeMessage, StringComparison.Ordinal);

        const string wrongCandidate = "WRONG-SECRET-CODE-9999";
        var wrongResult = store.TryConsume(wrongCandidate);
        Assert.False(wrongResult.Succeeded);
        Assert.DoesNotContain(wrongCandidate, wrongResult.SafeMessage, StringComparison.Ordinal);
        Assert.Equal(revokedResult.SafeMessage, wrongResult.SafeMessage);
        Assert.Equal(replayResult.SafeMessage, wrongResult.SafeMessage);
    }

    [Fact]
    public async Task TryConsume_ConcurrentRedemptionAllowsExactlyOneSuccess()
    {
        var clock = new TestTimeProvider();
        var store = new PairingCodeStore(timeProvider: clock);
        var issued = store.IssueCode();

        using var barrier = new ManualResetEventSlim(false);
        const int contenders = 16;

        var tasks = Enumerable.Range(0, contenders)
            .Select(_ => Task.Run(() =>
            {
                barrier.Wait();
                return store.TryConsume(issued.Code);
            }))
            .ToArray();

        barrier.Set();
        var results = await Task.WhenAll(tasks);

        Assert.Equal(1, results.Count(r => r.Succeeded));
        Assert.Equal(contenders - 1, results.Count(r => !r.Succeeded));
    }

    [Fact]
    public void TryConsume_ThrottlesAfterMaxFailedAttemptsUntilWindowAdvances()
    {
        var clock = new TestTimeProvider();
        var store = new PairingCodeStore(
            new PairingCodeOptions
            {
                MaxFailedAttemptsPerWindow = 3,
                FailureWindow = TimeSpan.FromMinutes(1),
            },
            timeProvider: clock);

        var validCode = store.IssueCode();

        for (var i = 0; i < 3; i++)
        {
            Assert.False(store.TryConsume($"WRONG-CODE-{i}").Succeeded);
        }

        // Throttled inside failure window even for a valid code
        Assert.False(store.TryConsume(validCode.Code).Succeeded);

        // Once failure window elapses on controllable clock, valid code can be consumed
        clock.Advance(TimeSpan.FromMinutes(1) + TimeSpan.FromSeconds(1));
        Assert.True(store.TryConsume(validCode.Code).Succeeded);
    }
}
