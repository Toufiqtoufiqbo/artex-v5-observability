# Phase 2.1.2 — Final Report

## Archive crash consistency and worker lifecycle

**Scope:** ARTEX Phase 2.1.2 on PR #3, branch
`work/phase-2-e2e-recovery`, on top of Phase 2.1.1 head
`3743eef4b36cec1f95bf31706b5d2f4a2909fc07`.

**Verdict:** **A. ARCHIVE AND WORKER RECOVERY VERIFIED** for the defined
Phase 2.1.2 scope. Residual risks that are outside that scope are listed
explicitly in section 10 and are not claimed closed.

This report contains the eleven requested evidence sections plus the final
decision. Detailed test evidence is in
[`PHASE_2_1_2_ARCHIVE_RECOVERY_REPORT.md`](PHASE_2_1_2_ARCHIVE_RECOVERY_REPORT.md)
and
[`PHASE_2_1_2_WORKER_LIFECYCLE_REPORT.md`](PHASE_2_1_2_WORKER_LIFECYCLE_REPORT.md).

---

## 1. Repository and commit verification

| Item | Value |
|---|---|
| Repository | `https://github.com/Toufiqtoufiqbo/artex-v5-observability` |
| Pull request | [#3](https://github.com/Toufiqtoufiqbo/artex-v5-observability/pull/3), **Draft**, open, not merged |
| Base branch / SHA | `main` / `545b3b48c697bc2017f11e0afb6cd52d40076270` |
| Head branch | `work/phase-2-e2e-recovery` |
| Previous head (Phase 2.1.1) | `3743eef4b36cec1f95bf31706b5d2f4a2909fc07` |
| First Phase 2.1.2 commit | `5faf34cc4e7138bb7f507e86610c8f14bb8b95bd` |
| Verified code/test head | `76354c02c1871b885d38767be5ced90ed636a8f9` |
| Final head | docs-only commit after this report; exact SHA recorded in PR #3 |
| Local worktree | `C:\Users\Rahim\AppData\Local\Temp\opencode\gate-a-2.1-worktree` |
| Merge base with PR base | `545b3b48c697bc2017f11e0afb6cd52d40076270` |

Verification performed:

- `github/main` is `545b3b48`; the branch merge-base is the same commit.
- Pushes were fast-forward only: `3743eef -> 5faf34c -> 76354c0 -> <docs>`.
- No force-push, branch deletion, history rewrite, duplicate PR, merge, or
  auto-merge was used. PR #3 remained Draft.
- No commit was made to `main`. The local `main` branch tracks a separate
  preserved local `origin` at `8f37c3a`; it is not the PR base and was not
  modified. All base comparisons use `github/main`.
- The worktree was clean at the start and after each commit.

## 2. Archive lifecycle architecture

The archive is a persistent PostgreSQL job with a journaled data-directory
protocol:

```
queued -> archiving -> ready
                 \--> archive_failed  (same row/id, retryable)
```

`task_archives` is the source of truth. A worker claims one row transactionally
(`FOR UPDATE SKIP LOCKED`). Staging lives under
`<dataDir>/task-archives/.staging/<archiveID>/` and contains `journal.json`
plus `payload/`. The package is written to a synced `.partial` file, atomically
renamed to `task-<taskID>-<archiveID>.tar.zst`, hashed with SHA-256, and only
then recorded as complete in PostgreSQL. The package contains the manifest,
small tables, streamed LLM records, workspace files, evidence snapshot bodies,
and the traffic export with ownership metadata.

Startup recovery runs before the worker loop:

- `RecoverTaskArchiveJobs` maps `archiving -> archive_failed`,
  `restoring -> restore_queued`, `deleting -> delete_queued`, and marks the
  phase `interrupted`.
- `recoverTaskArchiveStages` reads the journal, rolls back uncommitted file
  moves, removes the derived final package and `.partial`, and removes a
  different `ArchivePath` already recorded in PostgreSQL.
- A recovery error disables the worker instead of running on ambiguous state.

The four deterministic checkpoints (`archive_staging`,
`archive_partial_written`, `archive_published`, `archive_published_before_db`)
are implemented through one unexported package hook. It is `nil` in production;
there is no public fault-injection API, flag, or setting.

## 3. Interruption scenarios and results

Each scenario re-executed the test binary as a child, ran the real archive
pipeline, and exited with `os.Exit(17)` at the named checkpoint. The parent
reopened the same dedicated database and data directory through the real
`NewManager` + `startTaskArchiveWorker` recovery path.

| Point | Pre-recovery state | Recovery result | Retry result |
|---|---|---|---|
| A `archive_staging` | staging tree/journal only | `archive_failed`; staging removed; task file restored; no ready row | same id -> `ready`; full integrity PASS |
| B `archive_partial_written` | staging + synced `.partial` | `archive_failed`; staging/partial removed; task file restored | same id -> `ready`; full integrity PASS |
| C `archive_published` | staging + final package; DB `archiving` | `archive_failed`; staging/package removed; task file restored | same id -> `ready`; full integrity PASS |
| D `archive_published_before_db` | staging + final package; DB `archiving`, no `archive_path` | `archive_failed`; staging/package removed; task file restored; zero ready rows | same id -> `ready`; full integrity PASS |

All four subtests PASS. A real **forced** server-process termination at point D
is covered separately in section 6. After every successful retry:

- exactly one `ready` row exists for the task;
- exactly one package copy exists;
- the package path equals the derived path;
- staging is gone and the task is no longer hot;
- the database SHA-256 equals the recomputed package hash.

## 4. Archive integrity

`assertPhase212ArchiveIntegrity` independently hashes the package, then extracts
it through the production extractor with the checksum stored in PostgreSQL. It
asserts:

- **Exact evidence payload bytes:** the extracted evidence tree contains the
  exact captured response body (`PHASE212-ARCHIVE-EVIDENCE-BODY`), not merely a
  file with the same name.
- **Exact task file bytes:** the archived workspace file equals the bytes
  written before the crash.
- **Traffic and ownership metadata:** `traffic/traffic.json` contains the exact
  exchange id, a `/phase212` URL, and the exact response body; the capture owner
  was asserted to be the task before archiving.
- **Manifest:** task id matches, traffic count is at least one, and the captured
  host list is non-empty.
- **SHA-256:** the recomputed package hash equals
  `task_archives.sha256`.
- **No duplicates:** exactly one `ready` row and one package copy.
- **Cleanup:** staging is absent; the task is cold.

Negative cases are pinned separately: missing, truncated, last-byte-corrupt,
and empty packages are all rejected by the production extractor. All four PASS.
A damaged package is therefore never accepted as a complete archive.

## 5. Worker failure and cancellation

The tests use the real `Engine`/`Server` worker path, registration, control
handles, and PostgreSQL writes with a deterministic local provider.

| Scenario | Key assertions | Result |
|---|---|---|
| Unexpected provider error | intent `blocked`; in-flight `0`; active LLM `0`; task non-terminal; row retained | PASS 6.31 s |
| Controlled failure after operation starts | in-flight `1` while blocked; quiescence deadline exceeded; after release intent `blocked`, in-flight `0`, task retained | PASS 6.32 s |
| Cancellation while waiting | `ControlWork(pause)` returns; abort cause `work_paused_by_user`; intent `paused`; in-flight `0`; work handle removed; second control returns conflict | PASS 0.24 s |
| Archive failure during active sibling | B `archive_failed` and task retained; A in-flight unchanged; A completes `done`; retry B exactly one `ready`; A unchanged | PASS 0.32 s |
| Shutdown join | `Server.Wait` blocks while D is in flight; after release archive is `ready` on reopen; manager closes only after join | PASS 0.61 s |

Production fixes:

- `Server.Wait()` joins `archiveWG` and the side-question worker.
- `cmd/artex` now calls `srv.Wait()` after HTTP shutdown/context cancellation
  and before the deferred `Manager.Close()`, so workers cannot write through a
  closed PostgreSQL/traffic store.

A test-only fixture issue was also fixed: worker tests that construct `Manager`
without `NewServer` were reading the previous test's closed database through the
package-global `agent.ToolResolve` (`[tools] ... sql: database is closed`). The
fixture now calls `wireTools(m.pg, nil)` on its own store. This was not a
production defect; production always wires tools in `NewServer`.

## 6. Full server-process lifecycle

### Graceful restart

`TestPhase212FullServerProcessLifecycle` starts a real child process with:

- real `Manager`, `Server`, HTTP handler, and background archive worker;
- a loopback HTTP listener and readiness file;
- a real task, proxy capture, ownership citation, evidence record, and paused
  archive request.

The parent proves readiness through `GET /api/health` and `GET /api/tasks`,
queues the archive through `POST /api/tasks/{id}/archive`, and polls
`GET /api/task-archives` until `state:"ready"`. It then writes a stop marker.
The child performs `httpSrv.Shutdown -> cancel -> srv.Wait() -> m.Close()` and
writes a `stopped` marker only after the join returns.

The parent reopens the database/data directory, verifies the archive is `ready`,
runs the full integrity check, confirms the task is no longer hot and staging is
gone. A **fresh** server child then opens the same store and reports:

- health, task-list, and archive-list HTTP responses all 200;
- the archive is `ready` in the HTTP response;
- the archived task is not visible in `/api/tasks`;
- no worker is running for the archived task (`engine.Started == false`).

Result: PASS, 3.03 s.

### Forced termination

`TestPhase212ServerProcessAbruptKill` uses the same real server child but blocks
at checkpoint D. The parent calls `Process.Kill()` (not a graceful stop),
asserts a non-zero child exit, and observes the pre-recovery state: DB row
`archiving`, final package present.

A real `Server` constructed with `New` runs startup recovery. Afterwards:

- row is `archive_failed`, not `ready`;
- package, `.partial`, and staging are gone;
- the task row is retained;
- retry reuses the same archive id and produces exactly one `ready` row;
- the full integrity check passes.

Result: PASS, 4.63 s.

**Graceful restart** and **forced termination** are therefore separate,
explicitly labeled cases. The forced case proves recovery from the state a dead
process left behind; it does not rely on shutdown defers.

## 7. Proxy degraded-state findings and fix

**Finding (before the fix):** with persisted `traffic_capture=true` and a
controlled occupied loopback port, `traffic.Open` failed and the manager kept
`traffic == nil`, but `TrafficEnabled()` returned the persisted boolean. The
settings payload therefore advertised `traffic_capture: true` even though no
proxy or store existed. `GET /api/traffic` took the nil-store branch and
reported `enabled:false`, but without `requested`, `degraded`, or `error`, so the
UI could not explain that the operator's preference was not active. The
combination was a silent, contradictory state: settings said on, traffic said
off, and nothing identified the degradation.

**Production fix (smallest safe change):**

- `TrafficEnabled()` now reports the effective state:
  `trafficOn && traffic != nil`.
- `TrafficCaptureRequested()` reports the persisted operator preference.
- `TrafficCaptureDegraded()` returns `(true, detail)` when capture was requested
  but the proxy is unavailable, including the startup bind error.
- `SetTrafficEnabled(true)` returns an `unavailable` error instead of
  persisting a state the process cannot honor.
- `settingsPayload()` exposes `traffic_capture_requested`,
  `traffic_capture_degraded`, and `traffic_capture_error`; `GET /api/traffic`
  exposes `requested`, `degraded`, and `error`.

`TestPhase212TrafficCaptureDegradedWhenProxyPortUnavailable` (PASS, 1.27 s)
asserts, with the port occupied:

- store is absent;
- persisted preference is still `requested=true`;
- effective `enabled=false`, `degraded=true`, non-empty error;
- settings and `GET /api/traffic` report the same;
- `SetTrafficEnabled(true)` fails loudly;
- after releasing the port and reopening, capture is active, requested, and
  **not** degraded.

Scope: this fix covers a proxy that could not open at startup. A proxy that
dies after a successful startup is covered by the earlier capture-store failure
containment test, but is not reclassified as degraded without a restart; that
remains a residual case.

## 8. PostgreSQL deadlock status

The historical `TestBlackboardToolsReadDirectSources` observation of SQLSTATE
`40P01` remains **unreproduced and unresolved**. No new hypothesis was available
for this phase, so the large sequential rerun loop was intentionally not
repeated.

Evidence gathered in 2.1.2:

- full `./server` package: PASS, 115.467 s;
- focused `TestPhase212`: PASS, 61.646 s (a second earlier focused pass took
  65.965 s);
- no `40P01` or `deadlock detected` in the captured test output;
- PostgreSQL cumulative statistics for the local test database
  `artex_phase_2_1`: `deadlocks = 0`, `xact_rollback = 625`,
  `numbackends = 0` at capture time (PostgreSQL 18.7).

`xact_rollback` counts all rolled-back transactions, including expected test
failures; it is not a deadlock count. The deadlock counter is zero for this
database across the Phase 2.1.2 runs. The historical issue is **not claimed
fixed** and remains a documented risk. If it recurs, capture
`pg_stat_activity`, the PostgreSQL `deadlock detected` detail, and the full test
log.

## 9. Linux, Windows, and race CI results

Workflow: `.github/workflows/phase-2-cross-platform.yml`. It runs five packages
(`traffic`, `db`, `evidence`, `agent`, `server`) on Ubuntu, Windows, and Ubuntu
with `-race` — 15 jobs. Each non-race job creates an isolated PostgreSQL
database and exports `ARTEX_PG_DSN`; the Windows job starts a throwaway local
PostgreSQL cluster.

### Runs on the verified code/test head `76354c0`

| Run | Event | Result |
|---|---|---|
| [`47846650172`](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/47846650172) | push | 15/15 success |
| [`47846660541`](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/47846660541) | pull_request (cross-platform) | 15/15 success |
| [`47846660548`](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/47846660548) | pull_request (Gate A race) | 5/5 success |

Server/race annotations from the push run:

- Ubuntu server: `exit=0 failing_tests=0 tempdir_cleanup_failures=0`
- Windows server: `exit=0 failing_tests=0 tempdir_cleanup_failures=0`
- Ubuntu `-race` server: `exit=0 races=0 failing_tests=0`

The other four packages report the same zero-failure/tempdir/race pattern. The
push run produced 15 log artifacts (`phase2-log-*` and `phase2-race-log-*`).

### Earlier Phase 2.1.2 run on `5faf34c`

The first implementation commit was also fully green before the test-hardening
commit:

- push [`47844039789`](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/47844039789)
  — 15/15 success;
- pull request [`47844055047`](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/47844055047)
  — 15/15 success;
- Gate A race [`47844055111`](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/47844055111)
  — 5/5 success.

### Executed vs skipped

- The workflow sets `ARTEX_PG_DSN`, so the Phase 2.1.2 PostgreSQL tests are
  expected to execute. They now **fail** rather than skip when the DSN is set
  but PostgreSQL or child-database creation is unusable.
- Local final run: all Phase 2.1.2 tests executed; the only `--- SKIP` lines were
  `TestPhase212ArchiveCrashChild` and `TestPhase212ServerProcessChild`, the
  subprocess helper bodies. Their parent tests assert child exit code/files and
  fail if the child did not run.
- No Phase 2.1.2 PostgreSQL-backed test was skipped in the final local run.
- Windows `-race` is **not** run and is not claimed; only Ubuntu `-race` is
  validated.
- Job log/artifact **body** downloads require GitHub authentication; public
  annotations and artifact metadata were used. No claim is made about log
  contents that were not publicly exposed.

### Local build/vet

- `go test ./server -count=1` — PASS, 115.467 s.
- `go vet ./...` — exit 0.
- `go build ./...` — exit 0.
- `gofmt` — no output for changed files.

## 10. Remaining unverified cases

The following are explicitly **not** verified and are not claimed by the A
decision:

1. **Arbitrary power loss / media failure.** Interruption is deterministic at
   four protocol boundaries; torn writes, filesystem reordering, and disk
   failure are not simulated.
2. **Windows `-race`.** No cgo/C compiler on the local Windows host; race
   validation is Linux CI only.
3. **Runtime proxy death after a successful start.** The degraded reporting
   covers startup bind failure. The earlier capture-store failure test covers
   containment, but the manager does not dynamically flip to `degraded` after a
   successful startup if the listener/store later dies.
4. **Historical PostgreSQL `40P01`.** Unreproduced and unresolved; see section 8.
5. **Restore/delete crash windows.** Archive creation/publication is the new
   2.1.2 scope; restore and delete have earlier recovery coverage but no new
   interruption checkpoints.
6. **Real external network targets.** Tests are loopback-only by requirement;
   a real upstream network failure is out of scope.
7. **A real LLM provider.** Worker tests use a deterministic local provider;
   provider behavior is modeled, not exercised against a vendor endpoint.

## 11. Updated PR description and exact head SHA

PR #3 remains **Draft**, open, base `main` at `545b3b48`, with no auto-merge.
Its body was updated to remove the old blanket claim that crash/process-kill and
interrupted-archive recovery were “NOT VERIFIED”, and to distinguish:

- **Verified in 2.1:** lifecycle/capture/evidence/archive, concurrent isolation,
  restart cycles, capture-store failure containment, ownership across reopen.
- **Verified in 2.1.1:** real process restart, manager/store reopen on the same
  database, deterministic capture-store failure, PostgreSQL connection loss,
  clean proxy startup failure, archive payload equality/SHA.
- **Verified in 2.1.2:** four archive interruption points, exact bytes/SHA/
  traffic/ownership metadata, no duplicate ready archive, staging/package
  cleanup, negative corruption cases, worker error/controlled failure/
  cancellation/archive-transition behavior, shutdown join, full graceful server
  process plus fresh reopen, forced server kill at checkpoint D, and proxy
  degraded-state reporting/fix.
- **Still unresolved:** arbitrary power-loss durability, Windows `-race`,
  runtime proxy death after startup, the historical `40P01`, restore/delete
  crash points, loopback-only scope, and fake-provider scope.

The body also lists the Phase 2.1.2 production changes:

- `server/task_archive_package.go`: unexported checkpoint seam; recovery removes
  the journal-derived package/`.partial` and a different recorded `ArchivePath`;
- `server/task_archives.go`: checkpoint calls at staging, publication, and
  pre-DB completion;
- `server/manager.go`: effective traffic state, requested/degraded reporting,
  `SetTrafficEnabled(true)` guard;
- `server/server.go`: `Server.Wait`; settings and traffic status fields;
- `cmd/artex/main.go`: join workers before the deferred manager close.

**Exact verified code/test head:** `76354c02c1871b885d38767be5ced90ed636a8f9`.

**Final branch head:** the docs-only commit that adds this report; its exact SHA
is recorded in PR #3 and the handoff message. It changes no code or tests.

## 12. Final decision

### A. ARCHIVE AND WORKER RECOVERY VERIFIED

This decision is scoped to the Phase 2.1.2 requirements: deterministic archive
interruption/recovery, archive integrity, worker failure/cancellation/settlement,
shutdown join ordering, full server-process graceful restart and forced
termination, and proxy degraded-state reporting.

Rationale:

- all four archive interruption points were exercised with a real abrupt child
  exit and real startup recovery; every case settled to `archive_failed` with
  artifacts cleaned and retryable on the same row/id;
- every successful retry produced exact evidence/task bytes, exact traffic and
  ownership metadata, the recorded SHA-256, one ready row, one package, and no
  hot task;
- missing/truncated/corrupt/empty packages are rejected;
- worker errors, controlled in-flight failures, cancellation, sibling archive
  failure, and shutdown join all settled without false completion, stuck work,
  duplicates, or cross-task damage;
- the full graceful server lifecycle and a forced server kill at checkpoint D
  both recover through real startup wiring and a fresh process;
- proxy startup degradation no longer advertises a capture pipeline that does
  not exist;
- the final code/test head is green on Ubuntu, Windows, and Ubuntu `-race`
  (15/15 jobs), with `races=0` and `failing_tests=0`.

This is **not** a claim that every historical or environmental risk is closed.
The unresolved deadlock and the cases in section 10 remain open risks and are
tracked separately; they do not change the verdict for the archive/worker
recovery scope defined for Phase 2.1.2.
