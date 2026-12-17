using DiagSpan.Core.Audit;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Storage;
using DiagSpan.Core.Tests.TestSupport;
using Xunit;

namespace DiagSpan.Core.Tests;

/// <summary>
/// A6 (v0.1.2): Restricted/unavailable overview fields expose explicit status and safe reason codes
/// without masking as 0/empty/normal while sibling fields remain available;
/// bounded audit records key lifecycle transitions without leaking secrets.
/// </summary>
public sealed class A6_OverviewSanitizationAndAuditTests
{
    [Fact]
    public void OverviewField_RestrictedFieldReportsUnavailableAndSafeReason_WhileOtherFieldsStayAvailable()
    {
        var overview = new SystemOverview
        {
            DeviceId = "dev-a6-01",
            ComputerName = OverviewField<string>.FromValue("POLICY-HOST-01"),
            WindowsVersion = OverviewField<string>.FromValue("Windows 11 Enterprise"),
            WindowsBuild = OverviewField<string>.Unavailable(
                FieldAvailabilityStatus.RestrictedByPolicy,
                "Policy.RegistryReadBlocked"),
            OsArchitecture = OverviewField<string>.FromValue("X64"),
            Uptime = OverviewField<TimeSpan?>.Unavailable(
                FieldAvailabilityStatus.InsufficientPermissions,
                "Permission.SystemCounterDenied"),
            ClientVersion = "0.1.2",
            CollectedAtUtc = new DateTimeOffset(2026, 12, 16, 12, 0, 0, TimeSpan.Zero),
        };

        Assert.True(overview.ComputerName.IsAvailable);
        Assert.True(overview.WindowsVersion.IsAvailable);
        Assert.True(overview.OsArchitecture.IsAvailable);

        Assert.False(overview.WindowsBuild.IsAvailable);
        Assert.Null(overview.WindowsBuild.Value);
        Assert.Equal(FieldAvailabilityStatus.RestrictedByPolicy, overview.WindowsBuild.Status);
        Assert.Equal("Policy.RegistryReadBlocked", overview.WindowsBuild.SafeReasonCode);

        Assert.False(overview.Uptime.IsAvailable);
        Assert.Null(overview.Uptime.Value);
        Assert.Equal(FieldAvailabilityStatus.InsufficientPermissions, overview.Uptime.Status);
        Assert.Equal("Permission.SystemCounterDenied", overview.Uptime.SafeReasonCode);
    }

    [Fact]
    public void BoundedAuditLog_EnforcesCapacityLimitAndPreservesLatestEvents()
    {
        var clock = new TestTimeProvider();
        var log = new BoundedAuditLog(capacity: 3, timeProvider: clock);

        log.Record("corr-1", AuditEventCategory.ServerStarted, succeeded: true);
        clock.Advance(TimeSpan.FromSeconds(1));
        log.Record("corr-2", AuditEventCategory.ApprovalRequested, succeeded: true);
        clock.Advance(TimeSpan.FromSeconds(1));
        log.Record("corr-3", AuditEventCategory.AuthenticationSucceeded, succeeded: true);
        clock.Advance(TimeSpan.FromSeconds(1));
        log.Record("corr-4", AuditEventCategory.SessionEnded, succeeded: true);

        var entries = log.GetEntries();
        Assert.Equal(3, entries.Count);
        Assert.Equal("corr-2", entries[0].CorrelationId);
        Assert.Equal("corr-4", entries[2].CorrelationId);
    }

    [Fact]
    public void SessionLifecycleAudit_RecordsApprovalTrustAndRevocation_WithoutLeakingTokens()
    {
        var clock = new TestTimeProvider();
        var audit = new BoundedAuditLog(timeProvider: clock);
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        var manager = new SessionManager(store, timeProvider: clock, auditLog: audit);

        const string keyId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        Assert.True(manager.TryCreatePendingApproval(keyId, "127.0.0.1", "0.1.2", out var pending, out _));
        var approved = manager.TryApprovePending(pending!.RequestId);
        Assert.True(approved.Succeeded);

        Assert.True(manager.UpdateFriendlyName(keyId, "Ops Laptop"));
        var revoked = manager.RevokeAndDeleteDevice(keyId);
        Assert.True(revoked.DeletedFromStore);

        var entries = audit.GetEntries();
        Assert.Contains(entries, e => e.Category == AuditEventCategory.ApprovalRequested && e.Succeeded);
        Assert.Contains(entries, e => e.Category == AuditEventCategory.ApprovalApproved && e.Succeeded);
        Assert.Contains(entries, e => e.Category == AuditEventCategory.AuthenticationSucceeded && e.Succeeded);
        Assert.Contains(entries, e => e.Category == AuditEventCategory.FriendlyNameUpdated && e.Succeeded);
        Assert.Contains(entries, e => e.Category == AuditEventCategory.DeviceTrustRevoked && e.Succeeded);
        Assert.Contains(entries, e => e.Category == AuditEventCategory.SessionEnded && e.Succeeded);

        foreach (var entry in entries)
        {
            var rendered = entry.ToString();
            Assert.DoesNotContain(approved.ResumeToken!, rendered, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void SpkiFingerprint_FormatsDeterministicallyAndDiffersAcrossKeys()
    {
        using var pki = EphemeralTestPki.Create();
        Assert.Equal(64, pki.ClientKeyIdA.Length);
        Assert.NotEqual(pki.ClientKeyIdA, pki.ClientKeyIdB);
        var formatted = SpkiFingerprint.FormatForDisplay(pki.ClientKeyIdA);
        Assert.Contains(":", formatted);
    }
}
