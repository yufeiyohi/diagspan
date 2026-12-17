# DiagSpan · 诊桥

[简体中文](README.zh-CN.md) · [Releases](https://github.com/yufeiyohi/diagspan/releases) · [Builds](https://github.com/yufeiyohi/diagspan/actions/workflows/build-release.yml)

DiagSpan is a pair of Windows desktop apps for **consent-based, read-only diagnostics**. A support operator can view a basic system overview from multiple approved devices. A user initiates the connection and can cancel or disconnect at any time. Neither app needs an external AI service.

**Use only in authorized environments.** CI builds are unsigned and do not replace interactive Windows 11 testing. DiagSpan does not offer remote desktop access, shell commands, file transfer or repairs.

## Safe first-time pairing (v0.1.2 / Protocol v2)

Download both self-contained Windows x64 executables from the same release. No separate .NET installation is needed. Compare `Get-FileHash .\DiagSpan.Client.exe -Algorithm SHA256` and the equivalent server hash to `SHA256SUMS.txt`. Checksums verify file integrity, not publisher identity.

Starting in `v0.1.2`, DiagSpan uses **mutual TLS (mTLS)** with automatic per-installation self-signed identities stored in Windows Current User non-exportable CNG keys (never written as raw keys to disk and never added to the Windows trust store). One-time pairing codes are removed.

1. **Support computer (`DiagSpan.Server.exe`):** choose an approved local address and port, then start listening. The server automatically generates its persistent identity and displays its **Server Fingerprint (`SPKI SHA-256`)** on screen. Share the address, port and fingerprint with the user through a trusted channel.
2. **Device being checked (`DiagSpan.Client.exe`):** review the read-only scope, enter the server IP or hostname and port, and click **Connect**. On first connection to a `host:port`, verify the displayed server fingerprint against what the support operator shared (the dialog defaults to **Reject**). After confirmation, the fingerprint is pinned to `host:port`. If the server fingerprint later changes, the connection is blocked until you verify the change and explicitly click **Reset Saved Server Pin**.
3. **Manual approval:** the server shows a non-blocking pending approval request with the client's `SPKI SHA-256` fingerprint, IP and a 60-second countdown. Approving trusts that device identity in the server's local SQLite database; rejecting, cancelling or timing out discards the request without trusting the device. No diagnostics are collected or sent before approval completes.
4. **Reconnect, friendly names, disconnect vs. delete:** trusted devices reconnect automatically without re-approval. You can assign a local friendly name (online or offline; clearing it falls back to the real computer name). **Disconnect** ends only the active session while keeping device trust. **Delete & Revoke** (requires secondary confirmation) atomically removes the device from SQLite, disconnects all active sessions for it, invalidates resume tokens, and requires manual approval on the next connection. Do not expose the listener to the public internet.

## Compatibility and upgrade

- **`v0.1.2` uses Protocol v2** and strictly rejects Protocol v1 (`v0.1.0` / `v0.1.1`). Upgrade **both** `DiagSpan.Server.exe` and `DiagSpan.Client.exe` together.
- Local SQLite persistence stores only trusted device identity metadata (`ClientKeyId`, real computer name, last IP, client version, approval/seen timestamps, and optional friendly name). It never stores diagnostic snapshots, private keys, or resume tokens.

The overview includes the computer name, Windows version and build, OS architecture, uptime, client version and collection time. Treat this information as confidential. Never post real device details, private keys or unredacted logs in public issues.

## Build and test

Use the .NET 10 SDK on Windows for WPF development. From the repository root:

```powershell
dotnet build DiagSpan.slnx -c Release
dotnet test tests/DiagSpan.Core.Tests/DiagSpan.Core.Tests.csproj -c Release
```

The core tests use loopback networking, ephemeral self-signed test identities, temporary SQLite stores and synthetic data. You can run them without the desktop apps. For packaging, see the [workflow](.github/workflows/build-release.yml).

- Pushes to `main` and manual runs scan, build, test and produce a temporary `DiagSpan-win-x64` artifact. They do **not** publish a release.
- A pushed `vMAJOR.MINOR.PATCH` tag must match `Directory.Build.props`. A successful run publishes the two executables and their SHA-256 manifest. The workflow initially marks `v0.*` builds as prereleases and does not replace existing releases. See [GitHub Releases](https://github.com/yufeiyohi/diagspan/releases) for the final status of each version.

## License

[Apache License 2.0](LICENSE). Third-party components retain their respective licenses.
