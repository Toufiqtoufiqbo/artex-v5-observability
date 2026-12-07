# Phase 2.1.2 — Archive Crash Consistency Report

**Scope:** interruption of the cold-task archive pipeline at four deterministic
points, restart through the real archive recovery path, and verification that a
recovered archive is either cleanly failed or exactly and completely published —
never silently truncated, duplicated, or advertised as ready.

**Result:** PASS at all four checkpoints, including a real server process killed
at the last checkpoint. See the final decision in
[`PHASE_2_1_2_FINAL_REPORT.md`](PHASE_2_1_2_FINAL_REPORT.md).

## Environment and commits

| Item | Value |
|---|---|
| Repository | `github.com/Toufiqtoufiqbo/artex-v5-observability` |
| Branch | `work/phase-2-e2e-recovery` |
| PR | [#3](https://github.com/Toufiqtoufiqbo/artex-v5-observability/pull/3), Draft/open |
| PR base (`github/main`) | `545b3b48c697bc2017f11e0afb6cd52d40076270` |
| Previous head (Phase 2.1.1) | `3743eef4b36cec1f95bf31706b5d2f4a2909fc07` |
| First Phase 2.1.2 commit | `5faf34cc4e7138bb7f507e86610c8f14bb8b95bd` |
| Verified code/test head | `76354c02c1871b885d38767be5ced90ed636a8f9` |
| This report | docs-only follow-up commit; exact final branch head is recorded in PR #3 |
| Local OS | Windows 10/11, amd64 |
| Go | `go1.26.11 windows/amd64` |
| PostgreSQL | 18.7, loopback `127.0.0.1:55432`, user `artex` |
| Local test DSN | `postgres://artex@127.0.0.1:55432/artex_phase_2_1?sslmode=disable` |
| CI | Linux/Windows/Ubuntu `-race`; see section 9 of the final report |

The local `main` branch tracks a preserved local `origin` at `8f37c3a` and is
not the PR base. All comparisons in this report use `github/main`
(`545b3b48`). No commit was made to either base branch.

## Archive lifecycle architecture

The archive pipeline is a persistent FIFO job backed by PostgreSQL and a data
directory:

```
task_archives.state:
  archive_queued -> archiving -> ready
                         \----> archive_failed   (recoverable, same row/id)
  restore_queued -> restoring -> (task restored)
  delete_queued  -> deleting  -> (package removed)
```

Claiming a row is transactional (`FOR UPDATE SKIP LOCKED`) and changes the
queued state to its active form. One worker processes the head of the queue.
Successful completion writes the package path and SHA-256 into the row; failure
is recorded with the error and the task remains hot.

### On-disk layout

```
<dataDir>/task-archives/
  task-<taskID>-<archiveID>.tar.zst          final package
  task-<taskID>-<archiveID>.tar.zst.partial  synced pre-rename package
  .staging/<archiveID>/
    journal.json                             archive id, task id, file moves
    payload/                                 manifest, tables, workspace files,
                                             evidence snapshots, traffic export
  .restore/<archiveID>/                      restore extraction + journal
```

`writeTaskArchivePackage` builds `manifest.json`, streams large tables (LLM
records) to package files, walks the payload into a zstd-compressed tar while
hashing it, writes and fsyncs the `.partial`, then renames it to the final path
and applies the archive file mode. PostgreSQL completion happens only after the
package exists.

### Recovery path

On startup the archive worker runs recovery **before** starting its loop:

1. `RecoverTaskArchiveJobs` normalizes active states:
   `archiving -> archive_failed`, `restoring -> restore_queued`,
   `deleting -> delete_queued`, and marks `phase='interrupted'`.
2. `recoverTaskArchiveStages` reads each staging journal, rolls back any file
   moves that were not committed, removes the final package and `.partial`
   derived from the journal, and removes any different `ArchivePath` already
   recorded in PostgreSQL.
3. Restore and delete staging are recovered by their own journaled routines.
4. If any recovery step returns an error, the worker is disabled rather than
   running on ambiguous state.

A failed archive keeps its row and archive id. Re-queueing the same task reuses
that row, so retry is idempotent and cannot create a second completed archive.

## Deterministic checkpoints

The test seam is a single unexported package variable,
`taskArchiveCheckpointHook`, called through `taskArchiveCheckpoint(point)`. It
is `nil` in production; there is no public fault-injection API, environment
flag, or production configuration switch.

| Point | Name | Placement | Crash leaves |
|---|---|---|---|
| A | `archive_staging` | after the staging tree and journal exist, before the DB snapshot | staging only |
| B | `archive_partial_written` | after the payload is fully written and fsynced to `.partial`, before rename | staging + synced `.partial` |
| C | `archive_published` | after the atomic rename to the final path, before chmod/return | staging + final package |
| D | `archive_published_before_db` | after the package is returned, before traffic compaction, DB completion, and staging commit | staging + final package; DB still `archiving` |

The child test process calls `os.Exit(17)` inside the hook. No defers, cleanup
handlers, or server shutdown code run. The parent then reopens the same
dedicated PostgreSQL database and data directory through the real `NewManager`
and `startTaskArchiveWorker` recovery path.

## Scenarios and results

Each subtest creates a dedicated child database (`artex_phase_2_1_p212_<n>`)
and a dedicated `t.TempDir()`. The child records its task/archive/exchange/
evidence identifiers in a metadata file before crashing.

| # | Scenario | Pre-recovery state asserted | Post-recovery assertions | Retry |
|---|---|---|---|---|
| A | staging before complete | staging root exists; no package | `archive_failed`; staging removed; task workspace file restored byte-for-byte; zero `ready` rows | same archive id becomes `ready`; full integrity check |
| B | data written before publication | staging root and `.partial` exist; no final package | `archive_failed`; staging and `.partial` removed; task file restored | same archive id becomes `ready`; full integrity check |
| C | staging -> publication transition | staging root and final package exist; DB `archiving` | `archive_failed`; staging and final package removed; task file restored | same archive id becomes `ready`; full integrity check |
| D | final package published before DB completion | staging root and final package exist; DB `archiving` | `archive_failed`; staging and final package removed; task file restored; zero `ready` rows | same archive id becomes `ready`; full integrity check |

Additional assertions after every successful retry:

- `archive_path` equals the path derived from task id + archive id.
- exactly one `ready` row for the task;
- exactly one package copy matching `task-<taskID>-<archiveID>.tar.zst`;
- staging directory is gone;
- the archived task is no longer present in the hot `tasks` table;
- the package SHA-256 equals the value recorded in PostgreSQL.

Local timings from the final run (not performance assertions; the first subtest
includes child database/process setup):

| Test | Result | Time |
|---|---|---|
| `TestPhase212ArchiveCrashConsistency` | PASS | 38.75 s |
| `staging-before-complete` | PASS | 30.50 s |
| `partial-written-before-publish` | PASS | 2.68 s |
| `staging-to-publication` | PASS | 2.41 s |
| `published-before-db-complete` | PASS | 3.16 s |
| `TestPhase212ServerProcessAbruptKill` (real process kill at D) | PASS | 4.63 s |

Exact command:

```powershell
$env:ARTEX_PG_DSN = 'postgres://artex@127.0.0.1:55432/artex_phase_2_1?sslmode=disable'
go test ./server -run 'TestPhase212' -count=1 -v
# ok github.com/Autumn-27/artex/server 61.646s
```

The two child-helper tests (`TestPhase212ArchiveCrashChild`,
`TestPhase212ServerProcessChild`) report `--- SKIP: subprocess helper only` in
the parent process by design. Their bodies run as the re-executed children; the
parent asserts the child exit code (`17`), checkpoint marker, and on-disk state,
so a skipped helper cannot make the parent pass.

## Integrity verification

After retry, the package is opened and hashed independently, then extracted
with the production `extractTaskArchivePackage` using the checksum recorded in
PostgreSQL. The test then verifies:

- **Manifest:** task id matches; traffic count is at least one; captured host
  list is non-empty.
- **Task data:** the workspace file bytes equal the exact bytes written before
  the crash.
- **Evidence:** the extracted evidence tree contains the exact captured response
  payload bytes (`PHASE212-ARCHIVE-EVIDENCE-BODY`).
- **Traffic/ownership metadata:** `traffic/traffic.json` contains the exact
  exchange id, a URL containing `/phase212`, and the exact response body (inline
  or through the exported blob). The capture owner was asserted to be the task
  before archiving.
- **Package checksum:** the recomputed SHA-256 equals `task_archives.sha256`.
- **Database/file agreement:** `archive_path`, task id, and `ready` state in
  PostgreSQL point at the verified package; no duplicate completed row exists.
- **Cleanup:** staging is absent; only one package copy exists.

## Negative cases

`TestPhase212ArchiveIntegrityNegativeCases` builds a valid package, then checks
that the extractor rejects:

| Case | Mutation | Result |
|---|---|---|
| missing | path removed | rejected |
| truncated | first half of bytes | rejected |
| corrupt | last byte flipped | rejected |
| empty | zero-byte file | rejected |

All four pass. This pins the rule that a missing or damaged package is never
accepted as complete, including packets that would otherwise reach the tar
reader.

## Real server process kill at checkpoint D

`TestPhase212ServerProcessAbruptKill` starts the real server child (Manager,
Server, HTTP handler, traffic store, background archive worker), waits for its
readiness file, and waits until checkpoint D writes `abrupt-checkpoint.txt`.
The parent then calls `Process.Kill()` — a forced termination, not a graceful
stop — and asserts a non-zero child exit.

Before recovery the test confirms the database row is still `archiving` and the
final package exists. The parent then constructs a real `Server` via `New`,
which runs startup recovery. Afterwards:

- the row is `archive_failed` (not `ready`);
- final package, `.partial`, and staging are gone;
- the task row is retained;
- re-queueing reuses the same archive id and produces exactly one `ready` row;
- the full integrity check above passes.

This is the forced-termination counterpart to the graceful full-process test in
the worker lifecycle/final reports. No shutdown defer or rollback ran in the
killed child.

## Reproduction and isolation

- Every child database is created from `ARTEX_PG_DSN` with a unique name and is
  dropped `WITH (FORCE)` in `t.Cleanup`.
- Every data directory is a `t.TempDir()`; no shared archive directory is used.
- Child processes are re-executions of the test binary with a scrubbed
  environment (only the dedicated DSN and `PHASE212_*` variables), bounded by
  test timeouts.
- When `ARTEX_PG_DSN` is absent locally the PostgreSQL-backed tests skip
  explicitly. When it is set but unusable, they now **fail** instead of
  skipping, so CI cannot pass by silently omitting this coverage.
- The production hook is unexported and nil unless a test sets it. There is no
  public API, CLI flag, or settings key for interruption.

## Limits and explicit non-claims

- Power loss, filesystem reordering, and torn media writes are not simulated;
  the protocol relies on the existing `fsync` + rename ordering. The test kills
  the process at named protocol boundaries, not at an arbitrary instruction.
- A corrupt or unreadable staging journal is surfaced as a recovery error and
  disables the archive worker for manual repair; it is not silently discarded
  as a successful archive. The package-derived cleanup path depends on the
  journal being readable.
- Only the archive path is covered here. Restore/delete crash windows are
  covered by their own recovery routines and earlier Phase 2.1 tests, not by new
  interruption points in 2.1.2.
- Windows `-race` is not available; race coverage is Linux CI only.
