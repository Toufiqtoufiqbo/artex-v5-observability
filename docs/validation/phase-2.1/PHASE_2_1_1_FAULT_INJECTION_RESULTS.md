# Phase 2.1.1 Fault Injection Results

All injections are local and synthetic: loopback services, a disposable
PostgreSQL test database, and a loopback TCP fault proxy. No real target,
credential, or shared database server was touched.

## FI-1 Deterministic traffic-store close during active capture

Test: `TestPhase21CaptureStoreFailureIsContained`.

Mechanism: the loopback target handler parks every request on a channel until
released. The test waits until at least 3 requests are parked (requests
forwarded, responses not yet recorded), then closes the traffic store, then
releases the handlers. No sleeps are used for synchronization.

Observed:

- `traffic.Close()` returned `<nil>` (reported, not ignored).
- Clients that received a response: > 0 (the responses were delivered).
- Persisted exchanges after reopening: **0** - every in-flight capture failed
  to persist because the store was closed, which proves the injection hit
  active capture operations.
- Reopened store: `PRAGMA integrity_check` = `ok`; zero ownership rows and zero
  body rows reference missing exchanges.
- No panic, no deadlock, no hang (60 s watchdog not hit).

Result: **PASS**, repeated 3/3.

## FI-2 PostgreSQL connection loss inside an open transaction

Test: `TestPhase21PostgresConnectionLossRollsBack`.

Mechanism: a loopback TCP fault proxy forwards to the real PostgreSQL server;
the test opens a transaction through it, inserts a company, severs every proxy
connection, then commits.

Observed:

- `tx.Commit()` failed with `conn closed` (logged).
- After reconnecting through the proxy, the inserted company row was **absent**
  (0 rows): no partial commit.
- The real PostgreSQL server was never stopped or modified.

Result: **PASS**.

## FI-3 Proxy startup failure (occupied port)

Test: `TestPhase21ProxyStartupFailureIsClean`.

Observed:

- `traffic.Open` on an occupied loopback port returned a bind error
  (`Only one usage of each socket address ...`), no panic.
- A `Manager` created with that occupied address stayed usable (task creation
  succeeded) and had no traffic store.
- A fresh `traffic.Open` on a free port succeeded afterwards.

Assessment: startup fails cleanly with no leaked listener. `Manager.trafficOn`
is read from the persisted `traffic_capture` setting independently of whether
the store opened (`server/manager.go`), so with the setting persisted as true a
bind failure would leave `TrafficEnabled()` reporting true with no store. This
was not demonstrated because the test database's setting was off; recorded as
an INFO observation, not a confirmed defect.

Result: **PASS**.

## FI-4 Archive payload integrity (not a fault, an integrity check)

`TestPhase21LifecycleCaptureEvidenceArchive` now extracts the archived evidence
entry, requires the exact captured response body, and checks
`sha256(extracted) == snapshot.RespHash`. A missing, truncated or corrupted entry
fails the test.

Result: **PASS**.

## NOT VERIFIED

| Case | Reason |
|---|---|
| Interrupted archive staging/publication | no deterministic injection point without a production seam; archive recovery code was not fault-injected |
| Worker crash / unexpected error at an execution boundary | Go cannot safely terminate goroutines; no subprocess worker boundary available |
| Process kill mid-write | the process-restart test terminates cleanly, not mid-write |
| Disk-full / permission failure | not injected |
