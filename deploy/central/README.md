# DiagSpan Central Deployment (`deploy/central`)

## Architecture

- **Web UI + API (`central`)**: Multi-stage Linux container built with Node 22 (`npm ci --ignore-scripts` and `npm run build` in `web/central` -> `wwwroot`), .NET SDK `10.0.405`, and ASP.NET Core runtime `10.0.16` with `libldap2` and `ca-certificates`.
- **Loopback HTTP behind HTTPS reverse proxy**: Binds only to `127.0.0.1:8080`. Terminate TLS at your reverse proxy (e.g., Nginx or Caddy for `central.example.com`) and forward `X-Forwarded-For` and `X-Forwarded-Proto: https`.
  - Only loopback (`127.0.0.1`, `::1`) is trusted for forwarded headers by default; there is no broad private-network CIDR default. If your reverse proxy connects over a Docker bridge or dedicated host IP, explicitly opt in with `CENTRAL_PROXY_KNOWN_PROXY` (exact IP) or `CENTRAL_PROXY_KNOWN_NETWORK` (narrow CIDR). Invalid IP/CIDR values or wildcard networks (`0.0.0.0/0`, `::/0`) fail closed on startup.
  - Authentication cookies always carry `Secure`, `HttpOnly`, and `SameSite=Strict`, with sliding expiration disabled so revoked directory group memberships expire deterministically. All `/api/*` responses include `Cache-Control: no-store`.
  - The SPA fallback (`wwwroot/index.html`) excludes `/api`, `/health`, and `/mcp` (including `/mcp/*`); `/mcp/*` subpaths always return `404 Not Found`, and `GET /mcp` returns `404 Not Found` while global MCP is disabled (`405 Method Not Allowed` when enabled, with legacy SSE disabled).
- **LDAPS Certificate Verification (Linux vs Windows)**:
  - **Linux**: `System.DirectoryServices.Protocols` delegates TLS to native OpenLDAP (`libldap2`), where assigning `SessionOptions.VerifyServerCertificate` fails with `LdapException` (`ServerUnavailable`), and post-launch .NET `Environment.SetEnvironmentVariable` does **not** configure native `libldap`. Therefore, when LDAP is enabled on Linux, Central requires the **process-start** environment to already contain `LDAPTLS_REQCERT=demand` (and a matching `LDAPTLS_CACERT` path whenever `Central:Ldap:TrustedCaCertificatePath` is configured), failing closed otherwise without mutating process environment variables (and leaving the environment untouched when LDAP is disabled). Both Compose files explicitly set `LDAPTLS_REQCERT=demand` and `LDAPTLS_CACERT=${CENTRAL_LDAP_TRUSTED_CA_PATH:-/etc/ssl/certs/ca-certificates.crt}`. To trust a private enterprise CA PEM bundle, mount it read-only and set `CENTRAL_LDAP_TRUSTED_CA_PATH` to the exact container path, for example:
    ```yaml
    volumes:
      - ./certs/enterprise-ca.pem:/etc/ssl/certs/diagspan-ldap-ca.pem:ro
    ```
    with `CENTRAL_LDAP_TRUSTED_CA_PATH=/etc/ssl/certs/diagspan-ldap-ca.pem` in `.env`.
  - **Windows**: Retains explicit `SessionOptions.VerifyServerCertificate` X.509 chain and hostname validation (system trust store or configured custom CA PEM bundle).
- **Database**:
  - Default (`compose.yml`): Bundled MySQL `8.4` attached to an `internal: true` network with no published host ports.
  - External (`compose.external-mysql.yml`): Connects to an externally managed MySQL 8.4+ instance via `CENTRAL_MYSQL_CONNECTION_STRING`.
- **Optional v4 mTLS Device Port (`compose.mtls.override.yml`)**:
  - Disabled by default (`Central:DeviceServer:Enabled=false`, default bind address `127.0.0.1`).
  - When enabled via `compose.mtls.override.yml`, host port publication defaults strictly to loopback (`127.0.0.1:8443`) and mounts the persistent server certificate (`ServerAuth` EKU, RSA >= 2048 or ECDSA >= 256) read-only. For deliberate LAN exposure, explicitly set `CENTRAL_MTLS_BIND_IP=<exact-lan-interface-ip>` in `.env`.
- **Device Groups, RBAC Scoping, and Revocation (Milestone 2)**:
  - **Single group per device**: Each trusted device belongs to at most one device group (`groupId: string | null`). Unassigned devices and unrouted pending approvals are accessible only to `admin`. `PUT /api/devices/{deviceId}/group` and `PUT /api/approvals/{requestId}/group` require an explicit `"groupId"` JSON property (even when `null`) so `{}` or property typos fail with `400 Bad Request` instead of silently unassigning.
  - **Admin-only management**: Only `admin` may create/update/delete device groups (`/api/device-groups`), route pending approvals (`PUT /api/approvals/{requestId}/group`), assign/move/unassign devices (`PUT /api/devices/{deviceId}/group`), or revoke devices (`POST /api/devices/{deviceId}/revoke` with `{"confirm":true}`). Deleting a group fails with `409 Conflict` while any managed device or active routed pending approval references it; obsolete pending routes are purged automatically without removing active routes.
  - **Dynamic LDAP scoping (bounded server-side session snapshot)**: Scoped `lead`, `engineer`, and `viewer` access is derived strictly from trusted LDAP direct `memberOf` DNs captured at login into a bounded, expiring, single-process server-side snapshot keyed by a random login handle in the encrypted auth cookie (no raw AD DNs in browser cookies/headers, no cookie chunking/overflow for staff in many AD groups, never silently truncated). On every request, snapshot DNs are matched against admin-defined `adGroupDns` using exact binary equality (`utf8mb4_bin` in MySQL schema and query so accented/distinct DNs such as `é` vs `e` never fold together). Missing/expired snapshots (including after process restart or logout) fail closed to `403` until re-login without falling back to broader scope. Removing or remapping an AD group DN takes effect immediately on existing cookies, and mutation scope is re-evaluated inside the serialization gate. Non-admin `GET /api/device-groups` redacts `cidrs` and `adGroupDns` to `[]`.
  - **IP CIDR recommendations**: Unique canonical IPv4/IPv6 CIDRs (including IPv4-mapped IPv6 normalization) provide longest-prefix `suggestedGroupId` hints only; IP matching never grants authorization or auto-assigns devices, and non-admin suggestions are restricted to allowed groups so out-of-scope groups are never leaked.
  - **Moves, Unassigned Approvals & Revocation**: Moving or unassigning a device clears active session ownership claims to prevent stale cross-group claims. Approving an unassigned pending request explicitly clears any stale membership for that device key; post-transport membership, pending-route, and session-ownership cleanup executes with `CancellationToken.None` so HTTP disconnects cannot skip cleanup. Revoking a device invokes the Core v4 mTLS transport revocation (`RevokeAndDeleteDeviceAsync` when online, or trusted-store deletion when offline), ends active sessions, invalidates trust/resume tokens, removes group membership and session ownership, and requires manual re-approval if the device reconnects.
- **Session Diagnostics, Active Checks & Operator Work (Milestone 3)**:
  - **Passive reads**: `GET /api/sessions/{sessionId}/diagnostics` serves sanitized server-cached overview, details, and session work to scoped viewers and peers without triggering remote client actions. Offline/disconnected/revoked sessions are not retained or accessible (`403` for non-admin, `409` for admin; no offline diagnostic history).
  - **Sanitized scope projection**: Uses `DetailPolicy.Project` with a strict safe allowlist (`identity`, `systemInfo`, `network`, `events`, `refresh`, `connectivity`). `SecurityEvents` and `ProcessArguments` (raw command lines) are always excluded, and only `Available` overview/summary fields are exposed.
  - **Owner-only active actions**: `POST /api/sessions/{sessionId}/diagnostics/refresh`, `POST /api/sessions/{sessionId}/diagnostics/connectivity`, and `PUT /api/sessions/{sessionId}/diagnostics/work` require the caller to be the current non-viewer claim owner (matched by stable `(provider, userKey)`; even `admin` must claim the session first), reject duplicate/unknown JSON field names (`400`), and require a matching `generation`. Refresh and connectivity checks additionally require live client-side grants (`Refresh` / `Connectivity`), accept only one client-configured alias and lowercase method (`dns|tcp|icmp`, never arbitrary hosts/IPs/ports), enforce hard-bounded per-session single-flight/cooldown (`429`) and action timeouts (`504`/`502`), and re-verify scope, unchanged device group, session state, generation, owner, and live connectivity permission/alias/result match inside `CentralMutationGate` both before dispatch and after remote I/O (without holding the global lock during remote waits).
  - **Session work persistence**: Only manual operator work (`ticket` <= 80 single-line chars, `notes` <= 2000 multiline chars) is persisted in `central_session_work` with atomic revision compare-and-swap (`409` on conflict) and zero note logging. Releasing and reclaiming the same session within the same group preserves work; moving/unassigning a device clears active/grace session ownership and work atomically in the same MySQL transaction as the membership update (no-op and invalid moves retain ownership and work), and revoking clears work so notes never leak across groups. Inactive session manual notes may remain stored in `central_session_work` after natural session disconnect/expiry, with no offline access or history UI; retention cleanup is planned for Milestone 5 (no sweeping deletion in M3).
- **Central MCP Server & Token Governance (Milestone 4)**:
  - **Policy & token management (cookie + CSRF `/api/*` only; Bearer tokens never authenticate `/api/*`)**:
    - Global MCP is **disabled by default** (`enabled: false`, default per-token limit `60` RPM, configurable `1..600` via admin `PUT /api/admin/mcp/settings`). Individual users default to `enabled: true` and `allowHistory: false` (`history` scope is permission-only, reserved for Milestone 5; no history tool exists in M4).
    - Users manage their own tokens via `GET /api/mcp/tokens`, `POST /api/mcp/tokens` (`name` 1..64, `expiresInDays` 1..365, unique scopes requiring `"read"`, optional `"refresh"`, `"connectivity"`, `"history"`; defaults to `["read"]`), and `POST /api/mcp/tokens/{id}/revoke`. Disabling MCP globally or per-user blocks issuing and using tokens without blocking listing or revoking existing tokens. `viewer` roles can never issue or use `refresh` or `connectivity`.
    - Token secrets are 256-bit CSPRNG values returned **once** at creation and persisted strictly as SHA-256 digests (`utf8mb4_bin` in `central_mcp_tokens`); secrets and RPC payloads are never logged. Admins inspect policy, opaque `userId`s (never raw LDAP DNs or keys), tokens, and bounded recent call metadata (`atUtc`, `username`, `tokenId`, `tool`, `outcome` — no arguments or diagnostic data) via `GET /api/admin/mcp`.
  - **Live identity re-evaluation (no stale role/group snapshots in tokens)**:
    - Every `/mcp` Bearer request checks per-token rate limits before performing live identity resolution by stable `(provider, userKey)`: local tokens verify the configured enabled local admin, and LDAP tokens perform a live service-bind LDAPS lookup (`Central:Ldap:BindDn` / `BindPassword`, never persisted user passwords), checking live role groups and live direct `memberOf` remapped against `IDeviceGroupStore`. External LDAP I/O always executes outside `CentralMutationGate`, while DB MCP policy, revocation, expiry, and `allowedGroupIds` are re-evaluated atomically under `CentralMutationGate` on every list, passive read, and active action.
    - **AD GUID vs non-AD DN service-bind semantics**: Active Directory `guid:` identities require a valid, parseable `userAccountControl` attribute without `ACCOUNTDISABLE` (`0x0002`); missing or malformed `userAccountControl` fails closed. Non-AD LDAP directories using DN-based (`dn:`) service-bind identities without a `userAccountControl` attribute are supported provided the DN remains strictly within `Central:Ldap:SearchBaseDn` (RFC 4514 RDN suffix check), service-bind succeeds, and `memberOf` still maps to an allowlisted role (if `userAccountControl` is present on a DN entry, malformed or disabled values still fail closed). Missing service-bind credentials or directory errors fail closed (`401`).
  - **Hardened stateless Streamable HTTP `/mcp` endpoint**:
    - Requires HTTPS (respecting `X-Forwarded-Proto: https` from trusted proxies), `Authorization: Bearer <secret>` (no cookies read or issued), rejects `Origin` headers (`403`), rejects query strings (`400`), caps request bodies at `64 KiB` (`413`), sets `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, disables legacy SSE (`EnableLegacySse=false`), and enforces per-token RPM (`429`) before external LDAP lookups.
    - Example client configuration (never commit or paste a real token secret; inject via environment variable):
      ```json
      {
        "mcpServers": {
          "diagspan-central": {
            "url": "https://central.example.com/mcp",
            "headers": {
              "Authorization": "Bearer ${DIAGSPAN_MCP_TOKEN}"
            }
          }
        }
      }
      ```
  - **Explicit 12-tool surface, pagination & safety boundaries**:
    - Registered tools: `list_devices`, `list_sessions`, `get_device_overview`, `get_system_info`, `get_network_info`, `list_processes`, `list_services`, `get_event_logs`, `refresh_diagnostics`, `check_connectivity`, `list_diagnostic_history`, `get_diagnostic_snapshot`. No claim, write, or admin tools are exposed.
    - `list_devices` and `list_sessions` apply authorization scoping **before** pagination in deterministic stable order (`deviceId` ascending for devices; `connectedAtUtc` descending then `sessionId` ascending for sessions) and accept optional `offset` (`>= 0`, default `0`) and `limit` (`1..200`, default `200`), returning `totalCount`, `truncated`, and `nextOffset` (`int | null`) so callers can page through the full authorized fleet.
    - All tools enforce scopes, live policy/revocation, and current group mappings under `CentralMutationGate` on every `tools/call` (not just `tools/list`) and return minimal sanitized bounded subsets without operator notes, process command lines, Security logs, or raw payloads.
    - Active tools (`refresh_diagnostics`, `check_connectivity`) are annotated `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=false` because they contact live client devices. They reuse the shared `SessionDiagnosticsService` directly (no loopback HTTP), require the caller to hold the active session claim (even for `admin`), require matching `generation`, client grants (`Refresh`/`Connectivity`), and client-configured probe aliases (`dns|tcp|icmp` only; never arbitrary hosts/IPs), enforce single-flight/cooldown guards, and re-verify live identity (outside the gate) plus token status, unchanged device group, and client grants (under the gate) after remote I/O before returning.
- **Diagnostic History, Retention Cleanup & Central Audit (Milestone 5)**:
  - **Explicit snapshot saving (no automatic collection)**:
    - History mode defaults to `off` (`overviewDays: 90`, `detailsDays: 30`, `auditDays: 180`, `mcpDays: 90`, `cleanupHourUtc: 19`; days `1..3650` with `detailsDays <= overviewDays`, hour `0..23`). Changing settings (including switching to `off` or `latest`) never purges existing unexpired snapshots.
    - `POST /api/sessions/{sessionId}/history` (`{"generation": <n>, "confirm": true}`) explicitly saves cached server diagnostics with zero client network traffic. Requires non-viewer claim owner, matching `generation` (`409` on stale), history mode enabled (`latest` replaces prior snapshots for that device; `timeline` retains multiple), and explicit Web `canSave` grant. Snapshots are immutable and store only bounded, sanitized grant-projected `overview`, `details` (no `SecurityEvents`, no process command lines, no raw payloads/grants/tokens), and the `ticket` + `notes` captured at save time.
  - **Independent Web vs MCP history permissions**:
    - Web history (`GET /api/history`, `GET /api/history/{id}`, `POST /api/sessions/{sessionId}/history`) requires explicit per-user Web `canView` / `canSave` grants (both default `false`, enforced even for `admin` via `PUT /api/admin/history/users/{userId}`), completely independent of M4 MCP `allowHistory`.
    - MCP history tools (`list_diagnostic_history`, `get_diagnostic_snapshot`, both `readOnlyHint=true`) require global MCP enabled, user MCP enabled, live `allowHistory=true`, and token `read` + `history` scopes re-evaluated under `CentralMutationGate` on every call (independent of Web grants). MCP history never exposes `work`, `ticket`, or `notes` and does not accept a `ticket` filter.
  - **Strict trust, move, revocation & expiry isolation**:
    - History list queries (`GET /api/history` and MCP `list_diagnostic_history`) execute authorized, SQL-paged metadata-only queries (`COUNT(*)` + `LIMIT`/`OFFSET`, zero N+1) joining `central_trusted_devices` (trust + matching approval timestamp) and `central_device_group_memberships` (current group == captured group, including unassigned admin devices), filtering invalidation, expiration, and allowed groups **before** paging; large `notes`, `overview_json`, and `details_json` columns are never read on list (and `ticket` is omitted completely for MCP). Detail queries re-verify the same trust/group/invalidation/expiry constraints under `CentralMutationGate`.
    - Moving a device across groups (`Changed == true`) permanently marks prior snapshots inaccessible (`invalidated_at_utc`) inside the same membership transaction without prematurely deleting unexpired rows (so pre-move history never leaks across groups even if moved back, while no-op/invalid moves preserve snapshots). Revoking a device likewise permanently invalidates its snapshots so re-approving the same key never restores pre-revocation history. Invalidated rows age out naturally via retention cleanup; true replacement of active snapshots happens only on explicit save in `latest` mode.
  - **Retention cleanup & central audit**:
    - Manual `POST /api/admin/history/cleanup` (`{"confirm": true}`) and bounded automatic daily UTC cleanup (`HistoryRetentionCleanupHostedService` via `TimeProvider` at/after `cleanupHourUtc`, at most once per UTC day) drain all expired records in bounded `500`-row SQL batches honoring cancellation: expired snapshots, expired details on unexpired snapshots, expired `web`/`system` audits (`auditDays`), expired `mcp` audits and M4 recent calls (`mcpDays`, preserving M4's 200 recent call cap), and old orphan `central_session_work` rows while always protecting active and offline-grace sessions.
    - `GET /api/admin/audit` (admin-only, paginated, optional `source` and allowlisted `action` filters) and `GET /api/admin/mcp` (recent MCP call cache, capped at 200) both enforce `mcpDays` (`atUtc > now - mcpDays`) on read independent of cleanup, while `auditDays` governs `web`/`system` audit entries. Audit persistence failures emit a safe warning (never silently swallowed and never logging raw exception internals), and audit entries never record untrusted raw login usernames, unverified route parameters, payloads, arbitrary paths, query args, secrets, LDAP DNs, tickets, or notes.

## Quick Start

1. Copy `.env.example` to `.env` and fill in values for your environment (never commit `.env` or real secrets).
2. Generate an offline password hash for the local emergency admin (reads from stdin, writes only the hash, logs nothing):
   ```bash
   dotnet run --project ../../src/DiagSpan.Central -- hash-password
   ```
   Set `CENTRAL_LOCAL_ADMIN_USERNAME` and `CENTRAL_LOCAL_ADMIN_PASSWORD_HASH` in `.env` (escape `$` if needed by your Compose version).
3. If using LDAPS with an enterprise/private CA, mount the CA PEM bundle read-only into `central` (e.g. `./certs/enterprise-ca.pem:/etc/ssl/certs/diagspan-ldap-ca.pem:ro`) and set `CENTRAL_LDAP_TRUSTED_CA_PATH=/etc/ssl/certs/diagspan-ldap-ca.pem` in `.env` (process-start `LDAPTLS_REQCERT=demand` and `LDAPTLS_CACERT` are wired by both base compose files).
4. Start with bundled internal MySQL 8.4:
   ```bash
   docker compose -f compose.yml --env-file .env up -d --build
   ```
   Or start with an external MySQL server:
   ```bash
   docker compose -f compose.external-mysql.yml --env-file .env up -d --build
   ```
   To also enable the v4 mTLS device port, add `-f compose.mtls.override.yml`.

## Single-Port 443 Edge Overlay (`compose.edge.yml` + `edge/nginx.conf`)

Requires **Docker Compose >= 2.24.4** (uses YAML `!reset` to remove all published host ports from `central` — both `8080` and `8443`).

### Files & Variables

- **Files**: `deploy/central/compose.edge.yml`, `deploy/central/edge/nginx.conf`, `deploy/central/.env.example`
- **Variables**:
  - `CENTRAL_EDGE_BIND_IP` (default `127.0.0.1` — loopback only; no automatic public exposure)
  - `CENTRAL_EDGE_PORT` (default `443`)
  - `CENTRAL_EDGE_CERTS_HOST_DIR` (required host directory mounted read-only at `/etc/nginx/certs` containing `fullchain.pem` and `privkey.pem`)
  - `CENTRAL_EDGE_NGINX_CONF` (default `./edge/nginx.conf`, mounted read-only)
  - `CENTRAL_EDGE_SUBNET` (default `172.30.240.0/29`, dedicated small bridge subnet)
  - `CENTRAL_EDGE_IPV4` (default `172.30.240.2`, static trusted `edge` IPv4; `compose.edge.yml` injects `Central__Proxy__KnownProxies__2` and explicitly clears `Central__Proxy__KnownNetworks__0: ""` so only loopback and the exact edge container IP are trusted)
  - `CENTRAL_EDGE_CENTRAL_IPV4` (default `172.30.240.3`, static `central` IPv4 on `central_edge` so `central` never claims `edge`'s `.2` IP dynamically before `edge` starts; if you change `CENTRAL_EDGE_SUBNET`, pick **two distinct reserved host addresses** inside that subnet and **never** the `.1` gateway or network/broadcast address)

### Protected Key Paths, Non-Root UID `1654` & Overlay Order

- **Non-root Central runtime (`app`, UID `1654`)**: `central` runs as non-root UID `1654` (`USER app`). Ensure host bind mounts read by `central` grant read access to UID `1654` without making private keys world-readable:
  - **ASP.NET Core DataProtection keys**: Docker volume `central_dp_keys` -> `/var/lib/diagspan-central/keys` (owned by UID `1654`; preserves encrypted cookie/CSRF keys across restarts).
  - **v4 mTLS device server certificate**: `CENTRAL_DEVICE_CERTS_HOST_DIR` -> `/var/lib/diagspan-central/certs:ro` (e.g., `server.pfx` or PEM cert+key: `chown 1654:1654` with `0400` file / `0550` dir, or group `1654` with `0440`).
  - **Edge Web TLS certificate**: `CENTRAL_EDGE_CERTS_HOST_DIR` -> `/etc/nginx/certs:ro` (`fullchain.pem` `0644`, `privkey.pem` `0600` owned by root; Nginx master reads certificates before dropping worker privileges).
  - **Optional enterprise LDAPS CA bundle**: Mount the public CA PEM read-only (e.g., `0444`, readable by UID `1654`) via a small local compose override file (e.g., `compose.ldaps-ca.local.yml`) mounting `./certs/enterprise-ca.pem:/etc/ssl/certs/diagspan-ldap-ca.pem:ro` and set `CENTRAL_LDAP_TRUSTED_CA_PATH=/etc/ssl/certs/diagspan-ldap-ca.pem` in `.env`.
- **Required Compose overlay order**: Always pass `-f` files in order from base to edge (plus optional local LDAPS CA bind-mount override last):
  1. Base: `-f compose.yml` (bundled MySQL) **or** `-f compose.external-mysql.yml` (external MySQL; both explicitly define `central_egress` so outbound MySQL/LDAPS egress is preserved when `compose.edge.yml` adds `central_edge`)
  2. v4 mTLS: `-f compose.mtls.override.yml`
  3. Edge: `-f compose.edge.yml` (must come **after** `compose.mtls.override.yml` so `ports: !reset []` clears both `8080` and `8443`, and `Central__Proxy__KnownNetworks__0: ""` overrides base proxy network settings)
  4. Optional local CA bind mount: `-f compose.ldaps-ca.local.yml` (adds only `central.volumes` entry for your private LDAPS root CA PEM)

### Deployment Steps

1. Edit `edge/nginx.conf` (or a host copy referenced by `CENTRAL_EDGE_NGINX_CONF`) and **replace every occurrence of `central.example.test`** with your real DNS FQDN (and `devices.example.test` if using Split-SNI mode).
2. Prepare `CENTRAL_EDGE_CERTS_HOST_DIR` (`fullchain.pem`, `privkey.pem`) and `CENTRAL_DEVICE_CERTS_HOST_DIR` (readable by UID `1654`).
3. Start the stack in the required overlay order:
   ```bash
   # Bundled MySQL + v4 mTLS + single-port edge
   docker compose -f compose.yml -f compose.mtls.override.yml -f compose.edge.yml --env-file .env up -d --build

   # External MySQL + v4 mTLS + single-port edge
   docker compose -f compose.external-mysql.yml -f compose.mtls.override.yml -f compose.edge.yml --env-file .env up -d --build
   ```
4. Verify with `docker compose ... ps` that ONLY `edge` publishes port `443` (bound to `CENTRAL_EDGE_BIND_IP`, default `127.0.0.1`) and `central` publishes zero host ports.

### Security, Logging Limitations & Trade-offs

- **Fail-closed SNI & ALPN multiplexing**: Unknown or missing SNI and unknown ALPN protocols are rejected immediately (`127.0.0.1:9449` `deny all`). HTTP (`h2` / `http/1.1` ALPN) routes to the internal TLS reverse proxy (`127.0.0.1:9443`) via loopback `proxy_protocol` so original client source IPs are preserved for Web UI, API, login rate limiting, and MCP while overwriting any client-spoofed `X-Forwarded-*`/`Forwarded` headers and rejecting mismatched `Host` headers (`421`). `/mcp` is unbuffered with a `64k` body cap and `/mcp/*` returns `404`.
- **Safe logging & Nginx error_log limitation**: `edge/nginx.conf` logs only safe HTTP metadata (`method`, `proto`, `status`, `bytes`, `rt` — never `$uri`, `$request_uri`, `$args`, `Authorization`, `Cookie`, or `X-CSRF-Token`) and sets `error_log /dev/stderr crit;` because Nginx's default `warn`/`error` levels include raw client request lines (paths and query strings) on invalid/oversized requests. If you temporarily raise `error_log` to `warn`/`error` while debugging, treat stderr logs as sensitive and restore `crit` afterward.
- **Docker DNS refresh**: Both `stream` and `http` use `resolver 127.0.0.11 valid=10s ipv6=off` with variable-based `proxy_pass` targets so recreating `central` refreshes upstream IPs automatically without restarting `edge`.
- **No PROXY header on v4 mTLS & lost device source IP**: Absent ALPN (`""`) routes through `127.0.0.1:9444`, which strips the loopback PROXY protocol header and forwards pure raw mTLS bytes to `central:8443`. Because v4 mTLS does not carry PROXY protocol metadata, **Central sees `CENTRAL_EDGE_IPV4` (`172.30.240.2`) as the device peer IP instead of the endpoint's real LAN IP**. Do **not** rely on IP CIDR auto-suggestions (`suggestedGroupId`) in single-port edge mode—leave group `cidrs` empty and assign/route devices explicitly (or use the direct `8443` fallback below if real device IPs are required).
- **Non-ALPN HTTP/MCP client limitation & Split-SNI alternative**: Single-FQDN mode routes absent ALPN exclusively to v4 mTLS (`:8443`), so HTTP or MCP clients that omit TLS ALPN will fail against `central.example.test`. If you must support non-ALPN HTTP/MCP clients on port `443`, enable the commented **Split-SNI Alternative** in `edge/nginx.conf` using two FQDNs (`central.example.test` for Web + MCP, `devices.example.test` for absent-ALPN v4 mTLS only).
- **Firewall & deliberate exposure**: `CENTRAL_EDGE_BIND_IP` defaults strictly to `127.0.0.1`. When deliberately publishing on a LAN/WAN interface IP, restrict inbound `TCP/443` via host/network firewall to authorized operator and managed-device subnets only.
- **Direct `8443` fallback**: To switch back to direct v4 mTLS with real endpoint source IPs (and your own external HTTPS proxy for `127.0.0.1:8080`), first stop and remove `edge` without touching volumes (`docker compose -f compose.yml -f compose.mtls.override.yml -f compose.edge.yml --env-file .env rm -sf edge`), then run `up -d` with `-f compose.yml -f compose.mtls.override.yml` (or `compose.external-mysql.yml`) omitting `-f compose.edge.yml`.

### Backups, Restore & Rollback

- **Prepare a 0600 MySQL client options file (no password in process `argv` or shell history)**:
  Store outside the repository (never commit), owned by the backup operator with `0600` permissions:
  ```bash
  (umask 077 && cat > /path/to/mysql-backup.cnf <<'EOF'
  [client]
  user=diagspan_app
  password=REPLACE_WITH_MYSQL_PASSWORD
  EOF
  chmod 0600 /path/to/mysql-backup.cnf)
  ```
  (Alternatively, generate/decrypt the `0600` options file on an encrypted host tmpfs just before running and shred/remove it immediately afterward.)
- **Logical Backup (new timestamped target file only, `umask 077`, `-T` no-TTY, `--defaults-extra-file` as first argument)**:
  ```bash
  # Mount the 0600 options file read-only into an ephemeral mysql:8.4 client container on the internal DB network
  # (or pass it directly to a local mysql client when using external MySQL).
  # `-T` disables TTY allocation to prevent stdout corruption; `$MYSQL_DATABASE` is read from the service container env.
  BACKUP_FILE="/path/to/backups/diagspan-central-$(date -u +%Y%m%dT%H%M%SZ).sql"
  (
    set -euo pipefail
    umask 077
    set -o noclobber
    docker compose -f compose.yml --env-file .env run --rm --no-deps -T \
      -v /path/to/mysql-backup.cnf:/run/secrets/mysql-backup.cnf:ro \
      mysql sh -ec 'exec mysqldump --defaults-extra-file=/run/secrets/mysql-backup.cnf --no-tablespaces --single-transaction --set-gtid-purged=OFF --hex-blob --triggers -h mysql "$MYSQL_DATABASE"' \
      > "$BACKUP_FILE"
    test -s "$BACKUP_FILE"
    tail -n 5 "$BACKUP_FILE" | grep -q "Dump completed"
  )
  ```
  Also back up (encrypted at rest): the `central_dp_keys` Docker volume (`/var/lib/diagspan-central/keys`), `CENTRAL_DEVICE_CERTS_HOST_DIR`, `CENTRAL_EDGE_CERTS_HOST_DIR`, `edge/nginx.conf`, and `.env`.
- **Restore Validation (empty isolated MySQL 8.4 instance ONLY — never overwrite production blindly)**:
  1. Provision a **separate, empty, isolated** MySQL 8.4 instance and database (e.g. `diagspan_central_restore_test`) with a dedicated `0600` restore options file (`/path/to/mysql-restore.cnf`) holding separate isolated target host/port and restore-privileged credentials (separate from production backup credentials and target).
  2. Import with `-T` (no TTY) and `--defaults-extra-file` as the first argument (no password in `argv`):
     ```bash
     (
       set -euo pipefail
       docker run --rm -i \
         --network <isolated-restore-network> \
         -v /path/to/mysql-restore.cnf:/run/secrets/mysql-restore.cnf:ro \
         mysql:8.4 sh -ec 'exec mysql --defaults-extra-file=/run/secrets/mysql-restore.cnf "$1"' _ diagspan_central_restore_test \
         < "$BACKUP_FILE"
     )
     ```
     (Or with an isolated compose project for restore testing: `docker compose -p diagspan-restore-test -f <isolated-compose.yml> run --rm --no-deps -T -v /path/to/mysql-restore.cnf:/run/secrets/mysql-restore.cnf:ro mysql sh -ec 'exec mysql --defaults-extra-file=/run/secrets/mysql-restore.cnf -h mysql "$MYSQL_DATABASE"' < "$BACKUP_FILE"`.)
  3. Verify expected schema tables and row counts against the isolated instance before scheduling any production cutover.
- **Rollback**:
  1. When rolling back from the edge overlay to direct `8443` / `127.0.0.1:8080`, **explicitly stop and remove `edge` first WITHOUT removing persistent volumes** (never run `down -v`):
     ```bash
     docker compose -f compose.yml -f compose.mtls.override.yml -f compose.edge.yml --env-file .env rm -sf edge
     ```
  2. If rolling back across application/schema versions, stop `central`, restore the validated pre-upgrade backup into a clean target database + restore `central_dp_keys`, and point Central at the restored database.
  3. Bring up the prior known-good compose stack (e.g., without `-f compose.edge.yml`) with `up -d` and verify `GET /health` returns `200 {"status":"healthy"}`.

## Pilot Verification Checklist (EN / 中文)

Run every verification step **only in an isolated lab/clone environment** (never directly against production). / *所有验证步骤**仅在隔离的实验/克隆环境中**执行（切勿直接针对生产环境）。*

- **Edge config & TLS chain / *Edge 配置与证书链***:
  - Run `docker compose ... exec edge nginx -t` to confirm syntax validity. / *在 `edge` 容器内运行 `nginx -t` 确认配置语法正确。*
  - Verify trusted TLS chain on loopback using true DNS/SNI without skipping verification (`--cacert` if private CA):
    `curl --fail-with-body --resolve central.example.test:443:127.0.0.1 --http2 https://central.example.test/health`
    and `curl --fail-with-body --resolve central.example.test:443:127.0.0.1 --http1.1 https://central.example.test/health`
    / *使用 `--resolve` 与真实 DNS/SNI（禁止 `-k` 跳过校验）在回环地址验证受信任的 TLS 证书链及 `h2`、`http/1.1` 访问。*
- **MCP & ALPN / SNI fail-closed checks / *MCP 与 ALPN/SNI 默认拒绝检查***:
  - TLS `POST https://central.example.test/mcp` without Bearer token denies (`401` when MCP is enabled; `403` when disabled); `GET /mcp` returns `405` (enabled) or `404` (disabled). / *未携带 Bearer 令牌的 TLS `POST /mcp` 必须被拒绝（启用时 `401`，禁用时 `403`）；`GET /mcp` 返回 `405`（启用）或 `404`（禁用）。*
  - Verify expected no-ALPN behavior (single-FQDN mode routes absent ALPN to v4 mTLS `:8443`; Split-SNI routes absent ALPN on the Web FQDN to HTTP/MCP and on the device FQDN to `:8443`). / *验证无 ALPN 时的预期路由行为（单域名模式路由至 v4 mTLS `:8443`；双域名 Split-SNI 模式按域名分别路由至 HTTP/MCP 或 `:8443`）。*
  - Verify wrong or missing SNI is rejected immediately at `:443`, and a mismatched `Host` header returns `421`. / *验证错误或缺失 SNI 在 `:443` 立即被拒绝，不匹配的 `Host` 请求头返回 `421`。*
- **Auth, RBAC, Ownership & Windows v0.2.0 client / *认证、RBAC、会话归属与 Windows v0.2.0 客户端***:
  - Verify AD direct `memberOf` scoping positive and negative cases (in-scope allowed, out-of-scope/unmapped/disabled denied). / *验证 AD 直接 `memberOf` 权限范围的正向与反向用例（范围内允许，越权/未映射/禁用账号默认拒绝）。*
  - Verify session ownership enforcement (claim/release; non-owner, viewer, and unclaimed admin denied on active actions and work edits). / *验证会话认领与归属控制（非认领人、只读角色及未认领的管理员均无法执行主动诊断或编辑工单备注）。*
  - Verify v0.2.0 Windows client SPKI server fingerprint pinning, manual approval, and reconnect/resume behavior. Note the default maximum of **16 simultaneous pending approvals** (this limits concurrent pending approvals only, not online users or active sessions)—onboard devices in waves. / *验证 v0.2.0 Windows 客户端的 SPKI 服务端指纹固定、人工审批及断线重连。注意默认最多允许 **16 个同时待审批请求**（仅限制待审批队列，不限制在线用户或活跃会话），请分批接入设备。*
- **Backup, isolated restore & rollback / *备份、隔离恢复与回滚***:
  - Execute a `-T` dump with `--defaults-extra-file`, validate dump completion, restore into an empty isolated MySQL 8.4 instance, and rehearse edge rollback (`rm -sf edge` without removing volumes). / *演练带 `-T` 与 `--defaults-extra-file` 的备份、校验导出完整性、恢复至空的隔离 MySQL 8.4 实例，以及不删除数据卷的 Edge 回滚（`rm -sf edge`）。*
- **Isolated localhost load testing / *隔离的本机负载测试***:
  - Follow [tests/DiagSpan.Central.LoadTest/README.md](../../tests/DiagSpan.Central.LoadTest/README.md) against **localhost only** (use lab SNI `localhost`): `1,950` synthetic offline devices + `50` approved real protocol sessions, run independent `4`-account then `30`-account stages. Because default login rate limiting is `10` attempts per IP per minute, stagger logins when testing behind NAT and **never disable security controls**. / *仅针对本机 `localhost`（实验 SNI 使用 `localhost`）按 LoadTest 文档执行压测（1,950 台合成离线设备 + 50 条已审批真实协议会话，分 4 账号与 30 账号两个独立阶段）；默认登录限流为每 IP 每分钟 10 次，NAT 后测试请错峰登录，切勿关闭安全控制。*
