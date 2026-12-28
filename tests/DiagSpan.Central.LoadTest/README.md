# DiagSpan.Central.LoadTest

Manual .NET 10 test-only console driver for isolated loopback capacity acceptance against DiagSpan Central.

## Constraints & Safety
- Hardcoded loopback target (`TargetHost = "localhost"`, SNI `localhost`); arbitrary hosts are not supported.
- Uses unmodified `DiagSpanTlsClient`, `SelfSignedIdentityFactory`, and `ISystemOverviewCollector` from `../../src/DiagSpan.Core`.
- Generates fresh in-memory ephemeral client certificates per simulated device (`LOADTEST-001` .. `LOADTEST-050`), client version `0.2.0`.
- Purely synthetic overview & diagnostic details (no live host data, no network probes, no secrets written to disk or logs).
- Strict server SPKI SHA-256 pin verification (no fingerprint bypass).
- Bounded wave concurrency (max 5 concurrent handshakes) and hard 12-minute maximum runtime guard.

## Build
```bash
dotnet build tests/DiagSpan.Central.LoadTest/DiagSpan.Central.LoadTest.csproj -m:1 -p:UseSharedCompilation=false
```

## Self-Test (CLI validation + synthetic collector + loopback reconnect smoke)
```bash
dotnet run --project tests/DiagSpan.Central.LoadTest/DiagSpan.Central.LoadTest.csproj -- --self-test
```

## Run Capacity Acceptance
```bash
dotnet run --project tests/DiagSpan.Central.LoadTest/DiagSpan.Central.LoadTest.csproj -- <port> <count 1..50> <sha256-server-spki-pin>
```
- `<port>`: integer `1..65535`
- `<count>`: integer `1..50`
- `<sha256-server-spki-pin>`: 64-character hex SHA-256 SPKI pin (raw hex or colon-separated `AA:BB:...` pairs)

### Stdin / Stdout Protocol
1. Driver connects clients in waves (max 5 concurrent handshakes). Approve each pending device via Central HTTP API.
2. When all `<n>` clients are approved and online, stdout prints:
   ```
   READY <n>
   ```
   (Exits nonzero if any client fails approval or disconnects before all are online.)
3. Send `reconnect` on stdin to gracefully disconnect all clients; stdout prints:
   ```
   OFFLINE
   ```
4. Send `connect` on stdin to reconnect all clients using the exact same in-memory identities; stdout prints:
   ```
   READY <n>
   ```
5. Send `stop` (or EOF / Ctrl-C) on stdin to dispose all clients cleanly and exit `0`.
