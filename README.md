# DiagSpan · 诊桥

[简体中文](README.zh-CN.md) · [Releases](https://github.com/yufeiyohi/diagspan/releases) · [Builds](https://github.com/yufeiyohi/diagspan/actions/workflows/build-release.yml)

DiagSpan is a pair of Windows desktop apps for **consent-based, read-only diagnostics**. A support operator can view a basic system overview from multiple approved devices. A user initiates the connection and can cancel or disconnect at any time. Neither app needs an external AI service.

**Use only in authorized environments.** CI builds are unsigned and do not replace interactive Windows 11 testing. DiagSpan does not offer remote desktop access, shell commands, file transfer or repairs.

## Screenshots

Windows 11, v0.1.2 (Simplified Chinese). Addresses and device identifiers are examples. Both fingerprints are hidden.

**Server** — Review connection requests and select a trusted device to see its read-only overview.

![DiagSpan Server with one trusted device online and no pending requests](docs/images/server.png)

**Client** — Check what is shared, disconnect, or choose what happens when you close the window.

![Connected DiagSpan Client showing the sharing scope and the minimize-to-tray option](docs/images/client.png)

## Safe first-time pairing

Download both self-contained Windows x64 executables from the same release. No separate .NET installation is needed. Compare `Get-FileHash .\DiagSpan.Client.exe -Algorithm SHA256` and the equivalent server hash to `SHA256SUMS.txt`. Checksums verify file integrity, not publisher identity.

Starting in `v0.1.2`, DiagSpan uses **mutual TLS (mTLS)** with automatic per-installation self-signed identities stored in Windows Current User non-exportable CNG keys (never written as raw keys to disk and never added to the Windows trust store). One-time pairing codes are removed.

1. **Support computer (`DiagSpan.Server.exe`):** choose an approved local address and port, then start listening. The server automatically generates its persistent identity and displays its **Server Fingerprint (`SPKI SHA-256`)** on screen. Share the address, port and fingerprint with the user through a trusted channel.
2. **Device being checked (`DiagSpan.Client.exe`):** review the read-only scope, enter the server IP or hostname and port, and click **Connect**. On first connection to a `host:port`, verify the displayed server fingerprint against what the support operator shared (the dialog defaults to **Reject**). After confirmation, the fingerprint is pinned to `host:port`. If the server fingerprint later changes, the connection is blocked until you verify the change and explicitly click **Reset Saved Server Pin**.
3. **Manual approval:** the server shows a non-blocking pending approval request with the client's `SPKI SHA-256` fingerprint, IP and a 60-second countdown. Approving trusts that device identity in the server's local SQLite database; rejecting, cancelling or timing out discards the request without trusting the device. No diagnostics are collected or sent before approval completes.
4. **Reconnect, friendly names, disconnect vs. delete:** trusted devices reconnect automatically without re-approval. You can assign a local friendly name (online or offline; clearing it falls back to the real computer name). **Disconnect** ends only the active session while keeping device trust. **Delete & Revoke** (requires secondary confirmation) atomically removes the device from SQLite, disconnects all active sessions for it, invalidates resume tokens, and requires manual approval on the next connection. Do not expose the listener to the public internet.

## Compatibility and upgrade

- **The `v0.2.0-beta.2` prerelease uses protocol v3 and rejects v1/v2. Upgrade both Server and Client to beta.2 together.** Do not mix beta builds: when LAN MCP consent is enabled, the beta.2 client sends a new consent field that the beta.1 server rejects, ending the connection. `v0.1.2` remains the latest stable release.
- **`v0.1.2` uses Protocol v2** and strictly rejects Protocol v1 (`v0.1.0` / `v0.1.1`). Upgrade **both** `DiagSpan.Server.exe` and `DiagSpan.Client.exe` together.
- Local SQLite persistence stores only trusted device identity metadata (`ClientKeyId`, real computer name, last IP, client version, approval/seen timestamps, and optional friendly name). It never stores diagnostic snapshots, private keys, or resume tokens.

The overview includes the computer name, Windows version and build, OS architecture, uptime, client version and collection time. Treat this information as confidential. Never post real device details, private keys or unredacted logs in public issues.

## Server storage

Closing the server does not delete its data. By default, `%LOCALAPPDATA%\DiagSpan\Server` holds `preferences.json` (listen address, port, language and theme) and `trusted-devices.db` (SQLite device trust and notes).

**Custom folders are available starting in `v0.2.0-beta.1` (prerelease), not in the `v0.1.2` stable release.**

1. Stop the service and open **Storage Settings**. Type or browse to a private local folder for each file. You can use the same folder for both, for example `D:\DiagSpan\Data`.
2. Check the full paths, choose **Apply & Close**, then confirm. The server copies and verifies the files whose locations changed. It won't overwrite existing destinations. Use empty folders, not shares or links.
3. Reopen the server under the same Windows account and check the device list and notes. The original files remain in place but are no longer updated.

Keep `storage-paths.json` and `storage-paths.required` in the default folder. The first records the selected folders; the second prevents a missing path file from reactivating old trust records. Do not run an older server against the original database. If a file or folder becomes unavailable, restore access or recover the latest verified backup. The server certificate stays in place and Windows continues to protect the private key.

## Read an authorized snapshot with AI (v0.2.0-beta.1 / v0.2.0-beta.2 prereleases)

**A connected device is not automatically shared with AI.** The device port (default `8443`) does not speak MCP. The `v0.1.2` stable release has no MCP server. In `v0.2.0-beta.1` and `v0.2.0-beta.2`, MCP is off by default. Use an approved MCP client that supports Streamable HTTP and Bearer authentication (WorkBuddy real-machine integration and Microsoft 365 Copilot connectors are **not** verified).

1. **Client:** review the scope and opt into extended read-only diagnostics before connecting. Basic-only sessions cannot be selected for MCP. In `v0.2.0-beta.2`, if you plan to use **LAN Remote (HTTPS)** MCP mode, the client must also explicitly opt into remote LAN MCP consent before connecting. Consent choices are not saved across runs.
2. **Server:** start the device listener, approve the device and wait for its overview. Open **MCP Settings**, select the listen mode, choose only the eligible online sessions you need and click **Start MCP**. The default port is `18765` and must differ from the device port:
   - **Local loopback (default):** `127.0.0.1` (or explicit `::1`). Note that `localhost` may resolve to either `127.0.0.1` or `::1`; prefer the explicit loopback IP shown in the dialog.
   - **LAN Remote (HTTPS, `v0.2.0-beta.2`):** manual opt-in only. Choose an assigned local RFC1918 IPv4 address (`10.x`, `172.16-31.x`, `192.168.x`), enter one explicit remote RFC1918 IPv4 client address (different from the listen IP), and select a valid `CurrentUser\My` HTTPS certificate with a private key and an exact IP SAN matching the listen IP. The remote client must also validate and trust this HTTPS certificate (for example via your internal CA)—do **not** disable or skip TLS certificate verification. DiagSpan never downgrades LAN mode to HTTP and never opens Windows Firewall automatically.
3. **Token & client config:** tokens default to temporary rotation on each start. In `v0.2.0-beta.2`, you may optionally enable a persistent token protected by Windows DPAPI under `%LOCALAPPDATA%\DiagSpan\Server` (it does not move with custom storage folders; unchecking uses a temporary token for that run only while clicking **Forget Saved Token** deletes the DPAPI token and reverts permanently to temporary tokens). Add a **Streamable HTTP** MCP server using the displayed URL (default `http://127.0.0.1:18765/mcp`). The one-click **Copy WorkBuddy Config** and **Copy Generic JSON** buttons copy templates containing only a `<TOKEN>` placeholder—never your real token. Click **Copy Token** separately (or reveal temporarily) to replace `<TOKEN>` in your client's secure credential field (`Authorization: Bearer <current token>`; do not add `Bearer` twice). Never put the token in URLs, chats, tickets or the repository.
4. **Check & self-test:** in `v0.2.0-beta.2`, click **Run Self-Test** while MCP is running to verify the active host endpoint and authentication, and watch the live safe request log (self-test entries carry a `[Self-Test]` visual label; only the initial `[Self-Test]` HTTP `401` with `missing_token` is expected; `invalid_token` indicates an authentication failure). In your AI app, refresh the tool list—DiagSpan exposes only `list_devices` and `get_overview`. Ask the assistant to run `list_devices` first and pass the returned opaque `deviceId` to `get_overview`, e.g. `{"deviceId":"<ID from this run>"}`, not a computer name, IP or fingerprint.
5. **Finish and reconnect:** closing the settings window clears any revealed token from screen while leaving MCP running. Click **Stop MCP** when done. Temporary tokens and anonymous device IDs rotate on every start. Offline and revoked devices cannot be queried. An automatic reconnect does not restore an MCP grant: stop MCP, reselect the device and start MCP again to resume sharing.

Try asking:

> List authorized DiagSpan devices. If there is more than one, ask me to confirm the ID. The PC feels slow. Read the snapshot and check its age, available memory and system disk space, CPU sample and recent errors. Separate evidence from hypotheses and suggest read-only checks. Do not change anything.

**Interpretation:** this is a snapshot, not continuous monitoring. To update it, select the device on the server, click **Refresh** and query it again. In addition to Windows family and build, architecture, uptime and client version, the summary includes CPU, memory, system disk, process count and top five working-set sizes, service and network interface counts, and critical/error/warning counts and frequent event IDs for the past 24 hours (up to 500 matching records per System or Application log). Missing or unavailable values are not zero. `truncated` means incomplete. Neither one CPU sample nor an event ID without its provider establishes a root cause.

**Troubleshooting:**
- **`405 Method Not Allowed` on `GET`:** expected behavior—Streamable HTTP MCP only accepts `POST` requests. Opening the URL in a browser address bar or sending a `GET` probe will always return `405` and appear in the live request log. Do not use legacy SSE.
- **`406 Not Acceptable`:** the client's `Accept` header must include **both** `application/json` and `text/event-stream` as required by Streamable HTTP MCP.
- **No requests appear in the live log:** check the client's configured URL/transport and its execution environment (for example, a cloud sandbox, container, or VM cannot reach the host's `127.0.0.1` / `::1` loopback).
- **`401 Unauthorized`:** `[Self-Test]` with `missing_token` is the expected Stage 1 probe verifying unauthenticated requests are rejected (display-only label, not a credential). Any `401` with `invalid_token` (from either `[Client]` or `[Self-Test]`) indicates an authentication error—check the active Bearer token (temporary tokens rotate on every restart; reset persistent tokens must also be updated). `[Client]` with `missing_token` means the client omitted the `Authorization: Bearer` header.
- **`200` with `tool_error`:** not a successful tool call—indicates a tool-level business error (for example, an invalid/stale `deviceId` or an offline/revoked session) and is highlighted as an error in the live log.
- **`403 Forbidden`:** use the exact configured IP (`127.0.0.1`, `[::1]`, or the selected LAN IP); browser requests carrying an `Origin` header and requests from any non-allowed remote IP are rejected.
- **Empty device list:** verify client extended-diagnostics opt-in (plus remote LAN MCP consent in LAN mode), online status, and server session selection.
- **LAN HTTPS errors:** verify the allowed client IP differs from the listen IP, the certificate is in `CurrentUser\My`, unexpired, has an accessible private key, has an exact IP SAN matching the listen IP, is properly verified and trusted by the remote client (do not bypass TLS certificate validation), and that your firewall permits only the intended single client IP. Never expose or proxy the MCP port to the public internet.

**Privacy:** MCP omits real device names, IPs, fingerprints, notes, process names and event text. It cannot run commands or trigger collection. A local app may still forward results to a cloud model. Follow organizational policy. [Microsoft 365 Copilot cloud MCP plugins](https://learn.microsoft.com/en-us/microsoft-365/copilot/extensibility/configure-plugin-mcp-servers) cannot directly reach this loopback address; this is not a verified Copilot connector. With v0.1.2 or a Copilot-only policy, manually share just the approved, redacted metrics and symptoms if permitted. Do not upload databases or configuration files.

## Build and test

Use the .NET 10 SDK on Windows for WPF development. From the repository root:

```powershell
dotnet build DiagSpan.slnx -c Release
dotnet test tests/DiagSpan.Core.Tests/DiagSpan.Core.Tests.csproj -c Release
```

The core tests use loopback networking, ephemeral self-signed test identities, temporary SQLite stores and synthetic data. You can run them without the desktop apps. For packaging, see the [workflow](.github/workflows/build-release.yml).

- Pushes to `main` and manual runs scan, build, test and produce a temporary `DiagSpan-win-x64` artifact. They do **not** publish a release.
- A pushed `vMAJOR.MINOR.PATCH` or `vMAJOR.MINOR.PATCH-beta.N` (lowercase `-beta.`, positive integer `N` without leading zeros) tag must match `Directory.Build.props` (exact case). A successful run publishes the two executables and their SHA-256 manifest without replacing existing releases. The workflow marks `v0.*` and all `-beta.N` builds as prereleases without replacing **Latest** (for example, `v0.1.2` remains the latest stable release while `v0.2.0-beta.1` is published as a prerelease). See [GitHub Releases](https://github.com/yufeiyohi/diagspan/releases) for the final status of each version.

## License

[Apache License 2.0](LICENSE). Third-party components retain their respective licenses.
