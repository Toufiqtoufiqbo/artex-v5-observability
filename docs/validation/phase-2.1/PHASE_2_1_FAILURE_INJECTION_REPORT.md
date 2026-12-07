# Phase 2.1 Failure Injection Report

Environment: Windows host, local PostgreSQL 18, Go 1.26.11 (no Windows race
detector: requires cgo/C compiler).

## Executed

### FI-1 Forced traffic-store close during concurrent capture

Test: `TestPhase21CaptureStoreFailureIsContained` (server package).

- Setup: real recording proxy, egress allowlist for a loopback target,
  8 concurrent clients × 4 requests.
- Injection: `traffic.Close()` immediately after the first request completes,
  while the others are in flight.
- Expected: requests fail with transport/5xx errors; no panic, no hang.
- Actual: the client goroutines finished with errors; the process did not
  panic or hang; the store reopened successfully.
- Post-recovery assertions: `PRAGMA integrity_check` = `ok`; zero
  `capture_ownership` rows referencing missing exchanges; zero
  `exchange_bodies` rows referencing missing exchanges.
- Result: **PASS** (safe failure, recovery possible, no corruption observed).

## Not verified (deterministic injection not available in-process)

| Case | Status | Reason |
|---|---|---|
| PostgreSQL connection loss mid-transaction | NOT VERIFIED | would require killing the shared server or a fault proxy; not done in this environment |
| Worker crash / unexpected termination | NOT VERIFIED | no deterministic hook; OS-level kill of a goroutine is not possible |
| Process kill mid-write | NOT VERIFIED | in-process tests cannot simulate an OS kill |
| Proxy startup failure | NOT VERIFIED | would require occupying the port or denying permissions; not exercised |
| Interrupted archive / persistence | NOT VERIFIED | archive staging recovery exists in code but was not fault-injected |
| Restart during incomplete task lifecycle | PARTIAL | `TestPhase21ServerReconstructionCycles` and `TestPhase21EvidenceOwnershipSurvivesStoreReopen` cover clean server reconstruction and store reopen, not process restarts or crashes |

## Assessment

The one executed injection shows safe failure and recoverability for the
traffic store. The unverified cases are listed as NOT VERIFIED rather than
assumed safe.
