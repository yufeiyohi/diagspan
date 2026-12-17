using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Transport;

namespace DiagSpan.Core.Tests.TestSupport;

/// <summary>
/// Generates in-memory ephemeral self-signed mTLS certificates for isolated loopback tests.
/// Never writes to disk or modifies OS certificate trust stores.
/// </summary>
public sealed class EphemeralTestPki : IDisposable
{
    private EphemeralTestPki(
        X509Certificate2 serverCert,
        X509Certificate2 alternateServerCert,
        X509Certificate2 expiredServerCert,
        X509Certificate2 wrongEkuServerCert,
        X509Certificate2 clientCertA,
        X509Certificate2 clientCertB,
        X509Certificate2 expiredClientCert,
        X509Certificate2 wrongEkuClientCert)
    {
        ServerCert = serverCert;
        AlternateServerCert = alternateServerCert;
        ExpiredServerCert = expiredServerCert;
        WrongEkuServerCert = wrongEkuServerCert;
        ClientCertA = clientCertA;
        ClientCertB = clientCertB;
        ExpiredClientCert = expiredClientCert;
        WrongEkuClientCert = wrongEkuClientCert;
    }

    public X509Certificate2 ServerCert { get; }
    public X509Certificate2 AlternateServerCert { get; }
    public X509Certificate2 ExpiredServerCert { get; }
    public X509Certificate2 WrongEkuServerCert { get; }
    public X509Certificate2 ClientCertA { get; }
    public X509Certificate2 ClientCertB { get; }
    public X509Certificate2 ExpiredClientCert { get; }
    public X509Certificate2 WrongEkuClientCert { get; }

    public string ServerFingerprintHex => SpkiFingerprint.ComputeHex(ServerCert);
    public string AlternateServerFingerprintHex => SpkiFingerprint.ComputeHex(AlternateServerCert);
    public string ClientKeyIdA => SpkiFingerprint.ComputeHex(ClientCertA);
    public string ClientKeyIdB => SpkiFingerprint.ComputeHex(ClientCertB);

    public static EphemeralTestPki Create(TimeProvider? timeProvider = null)
    {
        var now = (timeProvider ?? TimeProvider.System).GetUtcNow();

        var serverCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("DiagSpan Test Server", timeProvider);
        var alternateServerCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("DiagSpan Test Server Alt", timeProvider);
        var expiredServerCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate(
            "DiagSpan Expired Server",
            timeProvider,
            notBeforeOverride: now.AddDays(-10),
            notAfterOverride: now.AddDays(-1));

        // Wrong EKU: ClientAuth cert presented as server
        var wrongEkuServerCert = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("DiagSpan Wrong EKU Server", timeProvider);

        var clientCertA = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("DiagSpan Test Client A", timeProvider);
        var clientCertB = SelfSignedIdentityFactory.CreateEphemeralClientCertificate("DiagSpan Test Client B", timeProvider);
        var expiredClientCert = SelfSignedIdentityFactory.CreateEphemeralClientCertificate(
            "DiagSpan Expired Client",
            timeProvider,
            notBeforeOverride: now.AddDays(-10),
            notAfterOverride: now.AddDays(-1));

        // Wrong EKU: ServerAuth cert presented as client
        var wrongEkuClientCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("DiagSpan Wrong EKU Client", timeProvider);

        return new EphemeralTestPki(
            serverCert,
            alternateServerCert,
            expiredServerCert,
            wrongEkuServerCert,
            clientCertA,
            clientCertB,
            expiredClientCert,
            wrongEkuClientCert);
    }

    public static async Task<PendingApprovalSnapshot> WaitForPendingApprovalAsync(
        DiagSpanTlsServer server,
        string clientKeyId,
        TimeSpan timeout)
    {
        var tcs = new TaskCompletionSource<PendingApprovalSnapshot>(TaskCreationOptions.RunContinuationsAsynchronously);

        void Check()
        {
            var match = server.SessionManager.GetPendingApprovals()
                .FirstOrDefault(p => string.Equals(p.ClientKeyId, clientKeyId, StringComparison.OrdinalIgnoreCase));
            if (match is not null)
            {
                tcs.TrySetResult(match);
            }
        }

        server.PendingApprovalsChanged += Check;
        try
        {
            Check();
            return await tcs.Task.WaitAsync(timeout);
        }
        finally
        {
            server.PendingApprovalsChanged -= Check;
        }
    }

    public static async Task<SessionAuthResult> ConnectAndApproveAsync(
        DiagSpanTlsServer server,
        DiagSpanTlsClient client,
        TimeSpan? timeout = null)
    {
        var effectiveTimeout = timeout ?? TimeSpan.FromSeconds(10);
        var pendingTask = WaitForPendingApprovalAsync(server, client.ClientKeyId, effectiveTimeout);
        var connectTask = client.ConnectAsync();

        var pending = await pendingTask;
        var approved = await server.ApprovePendingRequestAsync(pending.RequestId);
        if (!approved)
        {
            throw new InvalidOperationException("Expected pending approval to succeed.");
        }

        return await connectTask.WaitAsync(effectiveTimeout);
    }

    public void Dispose()
    {
        ServerCert.Dispose();
        AlternateServerCert.Dispose();
        ExpiredServerCert.Dispose();
        WrongEkuServerCert.Dispose();
        ClientCertA.Dispose();
        ClientCertB.Dispose();
        ExpiredClientCert.Dispose();
        WrongEkuClientCert.Dispose();
    }
}
