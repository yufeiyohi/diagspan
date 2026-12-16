# DiagSpan · 诊桥

[简体中文](README.zh-CN.md) · [Releases](https://github.com/yufeiyohi/diagspan/releases) · [Builds](https://github.com/yufeiyohi/diagspan/actions/workflows/build-release.yml)

DiagSpan is a pair of Windows desktop apps for **consent-based, read-only diagnostics**. A support operator can view a basic system overview from multiple paired devices. A user initiates the connection and can disconnect at any time. Neither app needs an external AI service.

**Preview software.** Test in an authorized environment before wider use. CI builds are unsigned and do not replace interactive Windows 11 testing. DiagSpan does not offer remote desktop access, shell commands, file transfer or repairs.

## Start a session

Download the two self-contained Windows x64 executables from the same release. No separate .NET installation is needed. Compare `Get-FileHash .\DiagSpan.Client.exe -Algorithm SHA256` and the equivalent server hash to `SHA256SUMS.txt`. Checksums verify file integrity, not publisher identity.

1. **Support computer:** open `DiagSpan.Server.exe`, select an approved local address, port and TLS certificate, then start listening. Use a valid server authentication certificate with an accessible private key in the Windows Personal store (Local Computer or Current User). The client must trust its issuer.
2. Generate a separate one-time pairing code for each device. Give the user the server name, port and code through a trusted channel. Use a DNS name covered by the certificate, or an IP address listed in its IP subject alternative names.
3. **Device being checked:** open `DiagSpan.Client.exe`, review what will be shared, enter the connection details and connect. Do not bypass a certificate error. Select the correct device on the server before refreshing its overview.
4. When finished, disconnect. Start a new session with a new code. Do not expose the listener to the public internet.

The overview includes the computer name, Windows version and build, OS architecture, uptime, client version and collection time. The server can also see connection and session metadata. Treat this information as confidential. Never post real pairing codes, device details, private keys or unredacted logs in public issues.

## Build and test

Use the .NET 10 SDK on Windows for WPF development. From the repository root:

```powershell
dotnet build DiagSpan.slnx -c Release
dotnet test tests/DiagSpan.Core.Tests/DiagSpan.Core.Tests.csproj -c Release
```

The core tests use loopback networking, temporary test identities and synthetic data. You can run them without the desktop apps. For packaging, see the [workflow](.github/workflows/build-release.yml).

- Pushes to `main` and manual runs scan, build, test and produce a temporary `DiagSpan-win-x64` artifact. They do **not** publish a release.
- A pushed `vMAJOR.MINOR.PATCH` tag must match `Directory.Build.props`. A successful run publishes the two executables and their SHA-256 manifest. `v0.*` versions are prereleases. Existing releases are not replaced.

## License

[Apache License 2.0](LICENSE). Third-party components retain their respective licenses.
