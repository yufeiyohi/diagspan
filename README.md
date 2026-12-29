# DiagSpan · 诊桥

[简体中文](README.zh-CN.md) · [Releases](https://github.com/yufeiyohi/diagspan/releases) · [Central Release Workflow](https://github.com/yufeiyohi/diagspan/actions/workflows/central-release.yml) · [Windows Builds](https://github.com/yufeiyohi/diagspan/actions/workflows/build-release.yml) · [Central Linux v0.3.1 Quickstart (Chinese)](deploy/central/hub/README.zh-CN.md) · [Central Offline Upgrade Guide (Chinese)](deploy/central/update/README.zh-CN.md)

DiagSpan provides **consent-based, read-only diagnostics** across two product lines: **DiagSpan Central** (Linux server offering web management and MCP for teams) and **DiagSpan Windows Desktop** (the Windows endpoint client plus an alternative standalone Windows server for direct support without Central). Users initiate connections and can cancel or disconnect at any time; neither product line requires an external AI service.

**Use only in authorized environments.** DiagSpan does not offer remote desktop access, shell commands, file transfer or repairs. CI-built Windows executables are unsigned and do not replace interactive Windows 11 testing.

## Downloads (version-pinned)

GitHub's `Latest` release points to Linux Central ([`v0.3.1`](https://github.com/yufeiyohi/diagspan/releases/tag/v0.3.1)). Windows desktop executables stay on [`v0.2.0`](https://github.com/yufeiyohi/diagspan/releases/tag/v0.2.0) — do **not** use `/releases/latest/download` for Windows EXEs.

| Product | Release | Direct Downloads | Notes & Guides |
| --- | --- | --- | --- |
| **DiagSpan Central**<br>Web management & MCP for teams (Linux `amd64`, external MySQL 8.4) | [`v0.3.1`](https://github.com/yufeiyohi/diagspan/releases/tag/v0.3.1)<br>(`Latest`) | **New deployment (Compose only, no image):**<br>[`DiagSpan-Central-0.3.1-compose.tar.gz`](https://github.com/yufeiyohi/diagspan/releases/download/v0.3.1/DiagSpan-Central-0.3.1-compose.tar.gz) · [`SHA256SUMS.txt`](https://github.com/yufeiyohi/diagspan/releases/download/v0.3.1/SHA256SUMS.txt)<br>**Offline upgrade (from `v0.3.0` only):**<br>[`diagspan-update-0.3.1.run`](https://github.com/yufeiyohi/diagspan/releases/download/v0.3.1/diagspan-update-0.3.1.run) · [`diagspan-update-0.3.1.run.sha256`](https://github.com/yufeiyohi/diagspan/releases/download/v0.3.1/diagspan-update-0.3.1.run.sha256) | Pulls `yufeiyohi/diagspan-central:0.3.1` and accepts Windows `v0.2.0` `DiagSpan.Client.exe` (Protocol v4 mTLS). `SHA256SUMS.txt` covers the Compose archive only. See [Quickstart (Chinese)](deploy/central/hub/README.zh-CN.md) and [Offline Upgrade Guide (Chinese)](deploy/central/update/README.zh-CN.md). |
| **DiagSpan Windows Desktop**<br>Endpoint client + standalone Windows option (x64) | [`v0.2.0`](https://github.com/yufeiyohi/diagspan/releases/tag/v0.2.0) | [`DiagSpan.Client.exe`](https://github.com/yufeiyohi/diagspan/releases/download/v0.2.0/DiagSpan.Client.exe)<br>[`DiagSpan.Server.exe`](https://github.com/yufeiyohi/diagspan/releases/download/v0.2.0/DiagSpan.Server.exe)<br>[`SHA256SUMS.txt`](https://github.com/yufeiyohi/diagspan/releases/download/v0.2.0/SHA256SUMS.txt) | `DiagSpan.Client.exe` connects to Central `v0.3.1` or standalone `DiagSpan.Server.exe` (direct Windows support without Central). See the Windows guide below. |

- **Offline upgrade restrictions (`diagspan-update-0.3.1.run`):** **only** for upgrading or rolling back from `v0.3.0` on Linux `amd64` with external MySQL, a single `central` service, and an existing independent reverse proxy. Verify the full-package SHA-256 checksum via an independently trusted channel before running.
- **Windows desktop guide (`v0.2.0`):** Sections below (`Screenshots` through `Read an authorized snapshot with AI (v0.2.0)`) cover `DiagSpan.Client.exe` and standalone `DiagSpan.Server.exe`. For Linux Central, use [deploy/central/hub/README.zh-CN.md](deploy/central/hub/README.zh-CN.md) and [deploy/central/update/README.zh-CN.md](deploy/central/update/README.zh-CN.md).

## Screenshots

Windows 11, v0.1.2 (Simplified Chinese). Addresses and device identifiers are examples. Both fingerprints are hidden.

**Server** — Review connection requests and select a trusted device to see its read-only overview.

![DiagSpan Server with one trusted device online and no pending requests](docs/images/server.png)

**Client** — Check what is shared, disconnect, or choose what happens when you close the window.

![Connected DiagSpan Client showing the sharing scope and the minimize-to-tray option](docs/images/client.png)

## Safe first-time pairing

Download both self-contained Windows x64 executables from the pinned [v0.2.0](https://github.com/yufeiyohi/diagspan/releases/tag/v0.2.0) release above (do not use `/releases/latest/download`, which points to Linux Central). No separate .NET installation is needed. Compare `Get-FileHash .\DiagSpan.Client.exe -Algorithm SHA256` and the equivalent server hash to the Windows `v0.2.0` `SHA256SUMS.txt`. Checksums verify file integrity, not publisher identity.

Starting in `v0.1.2`, DiagSpan uses **mutual TLS (mTLS)** with automatic per-installation self-signed identities stored in Windows Current User non-exportable CNG keys (never written as raw keys to disk and never added to the Windows trust store). One-time pairing codes are removed.

1. **Support computer (`DiagSpan.Server.exe`):** choose an approved local address and port, then start listening. The server automatically generates its persistent identity and displays its **Server Fingerprint (`SPKI SHA-256`)** on screen. Share the address, port and fingerprint with the user through a trusted channel.
2. **Device being checked (`DiagSpan.Client.exe`):** review the read-only scope, enter the server IP or hostname and port, and click **Connect**. On first connection to a `host:port`, verify the displayed server fingerprint against what the support operator shared (the dialog defaults to **Reject**). After confirmation, the fingerprint is pinned to `host:port`. If the server fingerprint later changes, the connection is blocked until you verify the change and explicitly click **Reset Saved Server Pin**.
3. **Manual approval:** the server shows a non-blocking pending approval request with the client's `SPKI SHA-256` fingerprint, IP and a 60-second countdown. Approving trusts that device identity in the server's local SQLite database; rejecting, cancelling or timing out discards the request without trusting the device. No diagnostics are collected or sent before approval completes.
4. **Reconnect, friendly names, disconnect vs. delete:** trusted devices reconnect automatically without re-approval. You can assign a local friendly name (online or offline; clearing it falls back to the real computer name). **Disconnect** ends only the active session while keeping device trust. **Delete & Revoke** (requires secondary confirmation) atomically removes the device from SQLite, disconnects all active sessions for it, invalidates resume tokens, and requires manual approval on the next connection. Do not expose the listener to the public internet.

## Compatibility and upgrade

- **`v0.2.0` uses Protocol v4** and rejects v1/v2/v3. **Upgrade Server and Client together to `v0.2.0`**. Do not mix with older stable or earlier beta builds (`v0.2.0-beta.1` and `v0.2.0-beta.2` used Protocol v3).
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

**Request audit logs (`v0.2.0`):** the server records redacted JSONL audit entries (request metadata, direction, result, real socket peer IPv4, and error codes—never tokens, private keys, or raw payloads) under `%LOCALAPPDATA%\DiagSpan\Server\AuditLogs` by default (settings saved in `audit-settings.json`; defaults: 7 days, 100 MB). Open **Request Audit** on the server to filter entries or, while the service is stopped, configure a private local audit directory, retention days (1–365), and total size limit (1–1024 MB, with automatic daily/size rotation and pruning). For authorized diagnostic sessions, the client also maintains a local redacted session journal under `%LOCALAPPDATA%\DiagSpan\Client\journal`.

## Read an authorized snapshot with AI (v0.2.0)

**A connected device is not automatically shared with AI.** The device port (default `8443`) does not speak MCP. The `v0.1.2` stable release has no MCP server. In `v0.2.0` (unsigned builds; CI does not replace interactive Windows 11 testing), MCP and all granular detail scopes are **off by default**. Use an approved MCP client that supports Streamable HTTP and Bearer authentication (WorkBuddy real-machine integration and Microsoft 365 Copilot connectors are **not** verified).

1. **Client (session consent):** before connecting, enable extended read-only diagnostics and select Identity, Events, Network, SystemInfo, Refresh and Connectivity as needed. SecurityEvents requires Events and ProcessArguments requires SystemInfo. LAN clients must allow remote MCP; cleartext requires separate HTTP consent. Choices and targets are locked during the session and cleared on disconnect.
2. **Server (intersection & listen mode):** start the device listener, approve the device and wait for its overview. Open **MCP Settings**, select the listen mode, choose only the eligible online sessions you need, optionally enable server-side detail scopes and audit query switches (**Allow MCP Request Audit Summary** / **Allow MCP Request Audit Full Details**, all off by default), and click **Start MCP**. Effective diagnostic access is strictly the **intersection** of client session consent and server MCP scopes. The default port is `18765` and must differ from the device port:
   - **Local loopback HTTP (default):** `127.0.0.1` (or explicit `::1`). Note that `localhost` may resolve to either `127.0.0.1` or `::1`; prefer the explicit loopback IP shown in the dialog.
   - **LAN Remote HTTPS:** manual opt-in only. Choose an assigned local RFC1918 IPv4 address (`10.x`, `172.16-31.x`, `192.168.x`), enter an explicit RFC1918 peer allowlist using single IPv4 addresses or narrow CIDRs from `/24` to `/32` (**prefer a single IP / `/32`**; comma-separated, must exclude the listen IP, and rejects broader CIDRs, public IPs, or forwarded headers), and select a valid `CurrentUser\My` HTTPS certificate with a private key and an exact IP SAN matching the listen IP. The remote client must also validate and trust this HTTPS certificate (for example via your internal CA)—do **not** disable or skip TLS certificate verification. DiagSpan never automatically downgrades HTTPS to HTTP and never modifies system configuration (such as Windows Firewall or trust stores).
   - **LAN plain HTTP (isolated test networks only):** after separate device consent, select LAN HTTP, an assigned private IPv4 address and the peer allowlist above. No MCP certificate is needed. Use `http://<private IPv4>:<port>/mcp` and a temporary token. Both token and data cross the network in cleartext. Restrict Windows Firewall separately. To revert, stop MCP, select HTTPS and its certificate, and restart MCP. Device transport stays TLS/mTLS.
3. **Token & client config:** tokens default to temporary rotation on each start. You may optionally enable a persistent token protected by Windows DPAPI under `%LOCALAPPDATA%\DiagSpan\Server` (it does not move with custom storage folders; unchecking uses a temporary token for that run only while clicking **Forget Saved Token** deletes the DPAPI token and reverts permanently to temporary tokens). Add a **Streamable HTTP** MCP server using the displayed URL (default `http://127.0.0.1:18765/mcp`). The one-click **Copy WorkBuddy Config** and **Copy Generic JSON** buttons copy templates containing only a `<TOKEN>` placeholder—never your real token. Click **Copy Token** separately (or reveal temporarily) to replace `<TOKEN>` in your client's secure credential field (`Authorization: Bearer <current token>`; do not add `Bearer` twice). Never put the token in URLs, chats, tickets or the repository.
4. **Check, self-test & 10 MCP tools:** click **Run Self-Test** while MCP is running to verify the active host endpoint and authentication, and watch the live safe request log (self-test entries carry a `[Self-Test]` visual label; only the initial `[Self-Test]` HTTP `401` with `missing_token` is expected; `invalid_token` indicates an authentication failure). In your AI app, refresh the tool list—`v0.2.0` registers **10 read-only tools**:
   - Always available for authorized sessions: `list_devices`, `get_overview`.
   - Gated by client ∩ server scope intersection (disabled by default): `get_network_diagnostics` (`Network`), `get_system_diagnostics` (`SystemInfo`), `get_events` (`Events`), `refresh_snapshot` & `get_refresh_status` (`Refresh`, rate-limited on-demand snapshot refresh), `run_connectivity_test` (`Connectivity`, restricted solely to locally approved aliases and enabled methods—arbitrary targets/ports/scans are rejected).
   - Gated by server audit switches (disabled by default, scoped to current run and currently authorized devices): `get_request_logs` (summary) and `get_request_detail` (redacted request detail).
   Ask the assistant to run `list_devices` first and pass the returned opaque `deviceId` to device tools, e.g. `{"deviceId":"<ID from this run>"}`, not a computer name, IP or fingerprint.
5. **Finish and reconnect:** closing the settings window clears any revealed token from screen while leaving MCP running. Click **Stop MCP** when done. Temporary tokens, anonymous device IDs and server scope switches reset on every stop/start. Offline and revoked devices cannot be queried. An automatic reconnect does not restore an MCP grant (and re-authorizing rotates to a new `dev_` ID): stop MCP, reselect the device and start MCP again to resume sharing.

Try asking:

> List authorized DiagSpan devices. If there is more than one, ask me to confirm the ID. The PC feels slow. Read the snapshot and check its age, available memory and system disk space, CPU sample and recent errors. Separate evidence from hypotheses and suggest read-only checks. Do not change anything.

**Interpretation:** cached tools read the latest snapshot, not continuous monitoring. Update the snapshot by clicking **Refresh** on the server or—only when `Refresh` is explicitly authorized on both ends—via `refresh_snapshot`. Summary diagnostics include CPU, memory, system disk, process/service/network counts, and 24-hour System/Application severity counts. When `Events` is explicitly authorized, `get_events` by default reads only `System` and `Application` logs from the past 24 hours (no `Security` log or raw XML), merged newest-to-oldest up to **200** records per snapshot with redacted messages capped at 2 KiB UTF-8. Missing or unavailable values are `null`, never zero; `truncated` means incomplete. Neither one CPU sample nor an event ID alone establishes a root cause.

**Additional internal diagnostics**

- With Events and SecurityEvents enabled at both ends, request `logName: "Security"` in `get_events` for up to 200 separate entries from the past 24 hours. Returns timestamp, provider, level, ID and an ID-based summary, not raw messages or XML. Insufficient OS permissions produce `FIELD_UNAVAILABLE` without elevation.
- With SystemInfo and ProcessArguments enabled at both ends, `includeCommandLine: true` in `get_system_diagnostics` returns a launch summary. Local WMI checks process creation time; only recognized switches are kept. Values, paths and unknown text become `[redacted]`. Unavailable `commandLine.value` is `null`.
- The client can add up to 24 case-insensitive literal masks for System/Application messages and task categories, 2–128 characters per line. Built-in redaction stays enabled.
- The primary health check alias is `service`. Add up to four lines `alias|domain|private IPv4|port`. Use lowercase letters, digits and hyphens starting with a letter, up to 32 characters. Same enabled methods as the primary; retain empty unused columns, e.g. DNS only: `backup|backup.corp.internal||`. With Connectivity authorized at both ends, choose one alias from `get_overview.probeAliases` per call. All share one rate limit. No caller-supplied addresses or ports.

**Troubleshooting:**
- **`405 Method Not Allowed` on `GET`:** expected behavior—Streamable HTTP MCP only accepts `POST` requests. Opening the URL in a browser address bar or sending a `GET` probe will always return `405` and appear in the live request log. Do not use legacy SSE.
- **`406 Not Acceptable`:** the client's `Accept` header must include **both** `application/json` and `text/event-stream` as required by Streamable HTTP MCP.
- **No requests appear in the live log:** check the client's configured URL/transport and its execution environment (for example, a cloud sandbox, container, or VM cannot reach the host's `127.0.0.1` / `::1` loopback).
- **`401 Unauthorized`:** `[Self-Test]` with `missing_token` is the expected Stage 1 probe verifying unauthenticated requests are rejected (display-only label, not a credential). Any `401` with `invalid_token` (from either `[Client]` or `[Self-Test]`) indicates an authentication error—check the active Bearer token (temporary tokens rotate on every restart; reset persistent tokens must also be updated). `[Client]` with `missing_token` means the client omitted the `Authorization: Bearer` header. Rejected requests are also recorded as `Denied` with the socket peer IP in the server's audit journal without storing tokens.
- **`200` with `tool_error`:** not a successful tool call—indicates a tool-level business error (for example, an unauthorized scope, expired snapshot, invalid/stale `deviceId`, or offline/revoked session) and is highlighted as an error in the live log.
- **`403 Forbidden`:** use the exact configured IP (`127.0.0.1`, `[::1]`, or the selected LAN IP); browser requests carrying an `Origin` header and requests from any socket peer outside the configured RFC1918 allowlist (`PEER_IP_NOT_ALLOWED`) are rejected.
- **Empty device list or `FIELD_UNAVAILABLE`:** verify client extended-diagnostics opt-in (plus remote LAN MCP consent in LAN mode), online status, server session selection, and that the required detail scope is enabled on **both** client and server.
- **LAN HTTPS errors:** verify the peer allowlist contains only RFC1918 IPv4 addresses or `/24`–`/32` CIDRs excluding the listen IP (prefer `/32`), the certificate is in `CurrentUser\My`, unexpired, has an accessible private key, has an exact IP SAN matching the listen IP, is properly verified and trusted by the remote client (do not bypass TLS certificate validation), and that your firewall permits only the intended peers. Never expose or proxy the MCP port to the public internet.

**Privacy:** by default, MCP hides real device names, IPs, fingerprints, notes, process names and event text. Even when optional detail scopes are explicitly enabled on both ends, DiagSpan never runs shell commands, never exposes raw process command lines, raw Security logs, raw XML, fingerprints, private keys or tokens, never sends automatic outbound probes, and never alters system configuration. A local app may still forward authorized results to a cloud model. Follow organizational policy. [Microsoft 365 Copilot cloud MCP plugins](https://learn.microsoft.com/en-us/microsoft-365/copilot/extensibility/configure-plugin-mcp-servers) cannot directly reach this loopback address; this is not a verified Copilot connector. With v0.1.2 or a Copilot-only policy, manually share just the approved, redacted metrics and symptoms if permitted. Do not upload databases, audit logs or configuration files.

## Build and test

Install .NET SDK 10.0.405 as pinned in `global.json` on Windows for WPF development. From the repository root:

```powershell
dotnet build DiagSpan.slnx -c Release
dotnet test tests/DiagSpan.Core.Tests/DiagSpan.Core.Tests.csproj -c Release
```

The core tests use loopback networking, ephemeral self-signed test identities, temporary SQLite stores and synthetic data. You can run them without the desktop apps. For Windows packaging, see [`.github/workflows/build-release.yml`](.github/workflows/build-release.yml); for Central releases and maintainer procedures, see [`.github/workflows/central-release.yml`](.github/workflows/central-release.yml) and [deploy/central/release/README.zh-CN.md](deploy/central/release/README.zh-CN.md).

- **Central release workflow (`.github/workflows/central-release.yml`, `v0.3.*`):** Triggered only on pushes to `main`, `feature/central-030`, and `v0.3.*` tags (no manual trigger). Branch pushes build and validate only without publishing a release. New, explicitly approved matching numeric `v0.3.x` tags that succeed in CI are published without overwriting existing releases and automatically become the regular GitHub `Latest` release once the four uploaded assets are verified (not manually promoted) per [deploy/central/release/README.zh-CN.md](deploy/central/release/README.zh-CN.md), while Windows `v0.2.0` remains independently available.
- **Windows release workflow (`.github/workflows/build-release.yml`, excluding `v0.3.*`):** Pushes to `main` and manual runs scan, build, test and produce temporary `DiagSpan-win-x64` and `DiagSpan-dotnet-info` artifacts only—they do **not** publish a release. A pushed `vMAJOR.MINOR.PATCH` or `vMAJOR.MINOR.PATCH-beta.N` (lowercase `-beta.`, positive integer `N` without leading zeros) tag must match `Directory.Build.props` (exact case). A successful run publishes the two executables and their SHA-256 manifest without replacing existing releases. Windows `v0.2.0` remains independently available as a pinned stable release; other `v0.*` Windows tags and all `-beta.N` builds remain prereleases.
- See [GitHub Releases](https://github.com/yufeiyohi/diagspan/releases) for the final status of each version.

## License

[Apache License 2.0](LICENSE). Third-party components retain their respective licenses.
