# Phase 2.1.1 Recovery Test Report

Baseline: `545b3b48c697bc2017f11e0afb6cd52d40076270` (`main`)
Branch: `work/phase-2-e2e-recovery` (continues PR #3)
Environment: Windows host, local PostgreSQL 18, Go 1.26.11; Linux/Windows/Race
matrix through `.github/workflows/phase-2-cross-platform.yml`.

## What the Phase 2.1 tests actually proved

The Phase 2.1 wording overstated these tests. Corrected classification:

| Phase 2.1 test | What it really does |
|---|---|
| `TestPhase21ServerReconstructionCycles` | Reconstructs the `Server` object three times on one open `Manager`; cancels and joins its workers; removes each temp tree. **Not** a restart of the application or the database. |
| `TestPhase21EvidenceOwnershipSurvivesStoreReopen` | Reopens the traffic SQLite store on the same directory; evidence binding is read through a fresh `evidence.Store`. **Not** a process or Manager restart. |

No Phase 2.1 test closed and reopened the `Manager`/PostgreSQL pool, and none
terminated the process.

## Added in Phase 2.1.1

### In-process Manager and stores reconstruction

`TestPhase21ManagerAndStoresReopenRecoversState`:

1. Creates a Manager (and PostgreSQL pool) on a persistent data directory.
2. Captures one exchange through the real proxy with a task capability.
3. Records a `traffic_search` citation and binds the exchange as evidence.
4. Closes the Manager (which closes the traffic store and the PostgreSQL pool).
5. Reopens a Manager on the same database and the traffic store on the same
   directory, and reconstructs the evidence store.
6. Verifies: `GetTask` returns the task, exactly one task row, exactly one
   ownership row for the exchange, the exchange body, and the evidence binding
   id/snapshot id/source traffic id plus its body.

Result: PASS.

This is a full application-object reconstruction, but still inside one process.

### Actual process termination and restart

`TestPhase21ProcessRestartRecoversState`:

1. The parent creates a dedicated child database and a persistent data
   directory.
2. It re-executes the test binary as a real child process
   (`-test.run=^TestPhase21ProcessChild$`, `PHASE21_CHILD=1`). The child runs
   on the child database (so the package advisory lock does not serialize
   parent and child) and creates a task, captures an exchange, cites it and
   binds evidence, writes its ids to `child.json`, closes the Manager, and
   exits.
3. The parent waits for the process to terminate and reopens the child
   database and the traffic/evidence stores from disk.
4. It verifies the task exists exactly once, the exchange ownership, the
   exchange body, the evidence binding identity and the evidence body.

Result: PASS. This is an actual OS process termination followed by recovery
from persisted state.

## CI

The complete Linux / Windows / Linux-race matrix runs on the pushed commit;
the run link is recorded in PR #3.

## Remaining limits

- Archive interruption and worker crash recovery remain unverified.
- The child database is dropped after the test; the child process itself is
  joined by `CombinedOutput`.
## PostgreSQL deadlock investigation (SQLSTATE 40P01)

Historical observation: `TestBlackboardToolsReadDirectSources` failed once with
`ERROR: deadlock detected (SQLSTATE 40P01)` during a full parallel Windows
suite run before the Phase 2.0 shutdown fixes.

Reproduction attempts on the current tree:

| Workload | Repetitions | Duration | Result | Deadlocks in PostgreSQL log |
|---|---:|---:|---|---:|
| `go test ./agent -run '^TestBlackboardToolsReadDirectSources$' -count=50` | 50 | 59.5 s | exit 0 | 0 |
| `go test ./agent -count=5` (full package, parallel tests and background workers) | 5 | 224.9 s | exit 0 | 0 |

The PostgreSQL log was captured as a byte-range delta for each run. No
`40P01` was reproduced. The observation is preserved as an unresolved risk: it
is not suppressed, not retried, and not claimed fixed. Recommended if it
recurs: capture `pg_stat_activity`, the `deadlock detected` detail lines from
the PostgreSQL log, `pg_locks`, and the full test log.
