# Phase 2.1.3 — Background Worker Shutdown and Archive Recovery

**Scope:** a targeted follow-up to Phase 2.1.2 on PR #3, branch
`work/phase-2-e2e-recovery`. It closes two reliability gaps: server-owned
background routines that could touch PostgreSQL or the traffic store after
`Manager.Close`, and archive startup recovery that logged a mandatory database
recovery failure but still started the worker.

**Verdict:** **A. SHUTDOWN AND RECOVERY GAPS CLOSED** for the routines and
recovery step enumerated below. Client-initiated task runs and other goroutines
that are not joined are listed explicitly in the limitations; no claim covers
them.

## Repository and commit verification

| Item | Value |
|---|---|
| Repository | `github.com/Toufiqtoufiqbo/artex-v5-observability` |
| Pull request | [#3](https://github.com/Toufiqtoufiqbo/artex-v5-observability/pull/3), **Draft**, open, not merged |
| Base (`github/main`) | `545b3b48c697bc2017f11e0afb6cd52d40076270` (unchanged) |
| Branch | `work/phase-2-e2e-recovery` |
| Expected remote head | `c26bdd1ed81621fa07f177d1c668f6d22f64f4cf` (verified before editing) |
| Verified code/test head | `afe1f8c3214a0fac94a858955655b1fc43cbaa3e` |
| Final docs head | recorded in PR #3 and the handoff message |
| Local OS | Windows, amd64 |
| Go | `go1.26.11 windows/amd64` |
| PostgreSQL | 18.7, loopback `127.0.0.1:55432`, user `artex` |
| Local test DSN | `postgres://artex@127.0.0.1:55432/artex_phase_2_1?sslmode=disable` |

Pushes were fast-forward only. No force-push, history rewrite, branch deletion,
main-branch commit, duplicate PR, merge, or auto-merge was used.

## Background goroutine inventory

This is the complete set of goroutines launched from `Server.New`, `Manager`
startup, and the workers those routines spawn, with what each can touch after
context cancellation. "Joined" means `Server.Wait()` (or the owning subsystem's
Close) blocks until the routine returns.

| # | Routine | Launched from | PostgreSQL / traffic access | Cancellation | Joined |
|---|---|---|---|---|---|
| 1 | evidence GC (`evidenceStore().RunGC`) | `Server.New` | evidence tables, traffic bodies, data dir | `s.ctx.Done()` in the hourly select; `Collect(ctx)` | **yes** (`background`) |
| 2 | scheduler (`newScheduler(s).Run`) | `Server.New` | triggers, findings, goals, tasks, tool calls; may start runs | `s.ctx.Done()` between ticks; most queries take no context | **yes** (`background`) |
| 3 | notifier (`newNotifier(s).Run`) | `Server.New` | `notification_events`, `notification_channels`, deliveries | `s.ctx.Done()`; step queries take `ctx` | **yes** (`background`) |
| 4 | MCP discovery (`discoverEmptyMCPsOnStartup`) | `Server.New` (startup-only) | `mcp_servers`, `mcp_tools_cache`; MCP child/HTTP clients | `s.ctx` plus a 90 s timeout per MCP; `ListMCP` takes no context | **yes** (`background`) |
| 5 | concurrency reconcile (`reconcileConcurrency`) | `Server.New`, 3 HTTP/control sites | task rows, engine state; may start task runtimes | none inside; finite | **yes** (`background`) |
| 6 | log-sink DB writer (`logSink.SetDB`) | `Server.New` (process-global, first server only) | `server_logs` | `ctx.Done()` | **yes** for the owning server (`background`) |
| 7 | archive worker (`startTaskArchiveWorker`) | `Server.New` | `task_archives`, staging files, traffic export | `s.ctx.Done()` between jobs; an in-flight job completes | **yes** (`background`, plus `archiveWG` mirror) |
| 8 | side-question snapshot flusher | `initSideQuestions` | side-question tables | `s.ctx.Done()` then a final flush | **yes** (`side.done`) |
| 9 | traffic proxy serve (`tr.Start`) | `NewManager` | traffic SQLite, loopback listener | `Traffic.Close` via `Manager.Close` | manager-owned; `Start` returns on close, no explicit join |
| 10 | proxy guard connection handlers | `traffic` | sockets forwarded to the proxy | listener close; handlers end when clients disconnect | not joined |
| 11 | task/chat/conversation/side runs | HTTP handlers, scheduler, engine | PostgreSQL, traffic, LLM providers | `s.ctx` plus per-task/per-run cancellation | not globally joined (documented policy) |
| 12 | self-update staging | update handlers | files, selfupdate state | `s.ctx` | not joined; the process restarts by design |

Startup-only asynchronous work is #4. It is kept asynchronous (a synchronous
connect would block startup on network MCPs), but it is now tracked and joined:
it reads and writes PostgreSQL and owns child/network clients, so leaving it
untracked would race `Manager.Close`. Its per-MCP 90 s context bounds the wait.

## Resource access by routine

- **PostgreSQL-only:** #2, #3, #5, #6, and the database portion of #4.
- **PostgreSQL + traffic store:** #1 (evidence bodies), #7 (traffic export and
  ownership metadata), and task runs (#11).
- **PostgreSQL + filesystem:** #7 (staging, partial and final packages), #1
  (evidence bodies).
- **Traffic store / listener only:** #9, #10.

Routines #1–#8 are now covered by a join before `Manager.Close`. #9–#12 are
owned by other subsystems or are client operations and are covered in the
limitations section.

## Lifecycle mechanism

`server/background.go` adds `backgroundTasks`:

- `Go` / `GoWithWaitGroup` register a routine **before** it starts.
- Registration and shutdown share one mutex. `Shutdown` sets `closed` and only
  then calls `WaitGroup.Wait`, so a positive `Add` can never race `Wait`
  (requirement 6).
- Once `closed` is set, registration returns `false` and the routine never runs
  (requirement 5).
- Each routine releases exactly one registration on return (requirement 2).
- `Shutdown` is idempotent and safe to call concurrently; repeated shutdown
  neither panics nor deadlocks.
- `GoWithWaitGroup` increments the legacy `archiveWG` mirror under the same
  gate, preserving every existing `archiveWG.Wait()` caller while the common
  mechanism owns the join.
- `activeCount` exists for deterministic tests: they assert on registration
  state instead of polling side effects.

`Server.New` now derives its own cancellable context from the caller's context
and forwards the parent's abort cause through `context.AfterFunc`, so deriving
does not flatten an `agent.AbortShutdown` cause to `context.Canceled`.
`Server.Wait` stops that forwarder, cancels the derived context (requirement 3),
then joins:

```go
func (s *Server) Wait() {
    if s.stopParentWatch != nil { s.stopParentWatch() }
    if s.cancelServer != nil { s.cancelServer() }
    s.background.Shutdown()
    s.archiveWG.Wait()
    if s.side != nil { <-s.side.done }
}
```

This preserves the Phase 2.1.2 archive and side-question cleanup guarantees
(requirement 7) and adds the scheduler, notifier, evidence GC, MCP discovery,
concurrency reconciliation and log persistence.

## Shutdown ordering in the executable

`cmd/artex/main.go` uses the same sequence for a normal signal and for a
self-update restart:

1. The signal context or `server.RestartRequested()` ends the main select.
2. `httpSrv.Shutdown(5 s)` stops accepting and drains requests. A timeout is no
   longer discarded: it is logged and followed by `httpSrv.Close()`.
3. `shutdown(agent.AbortShutdown)` propagates cancellation explicitly.
4. `srv.Wait()` cancels the derived context, closes the registration gate, and
   joins the tracked routines.
5. The deferred `Manager.Close()` then closes the traffic store and PostgreSQL.
6. The remaining defers (`shutdown`, `stop`, `settle.Stop`, `cancel`) run.

The 5 s HTTP drain is a documented policy: handlers that exceed it are forcibly
disconnected and the timeout is reported. `Server.Wait` itself has no timeout:
it holds PostgreSQL open until the routines that may use it finish. Routines
whose database calls do not observe cancellation (notably `ListMCP` in
discovery and most scheduler queries) can therefore delay shutdown until those
queries return, but they cannot be closed out from under.

## Deterministic join tests

File: `server/phase_2_1_3_shutdown_recovery_test.go`. Synchronization uses
channels, PostgreSQL table locks, `pg_stat_activity` state and bounded
watchdogs; no sleep stands in for an event.

| Test | Boundary | Assertions | Result |
|---|---|---|---|
| `TestPhase213BackgroundGateJoinsAndRefusesNewWork` | channel barrier | `Shutdown` does not return while the routine runs; `Go` after shutdown is refused and never runs; repeated `Shutdown` is safe; `activeCount` reaches 0 | PASS 0.10 s |
| `TestPhase213WaitJoinsMCPDiscoveryBeforeStoreClose` | `ACCESS EXCLUSIVE` on `mcp_servers` | the real discovery routine blocks in PostgreSQL; `Wait` does not return while blocked even after it cancels; releasing the lock lets `Wait` return; `activeCount == 0` before `Manager.Close` | PASS 1.21 s |
| `TestPhase213NotifierSettlesWhenServerContextCancelled` | `ACCESS EXCLUSIVE` on `notification_channels` | the real notifier blocks in its query; `Wait` cancels the context and returns without the lock being released; the notifier logs `context canceled`, not a closed database | PASS 3.35 s |
| `TestPhase213ArchiveStartupRecoveryFailsClosed` | injected recovery error | see below | PASS 2.36 s |

The 200 ms and 100 ms checks are bounded watchdogs for a negative assertion
(work must still be running); they do not synchronize any positive step.

## Archive startup recovery must fail closed

Before this change, `startTaskArchiveWorker` logged an error from
`RecoverTaskArchiveJobs()` but left `recoveryFailed` false, so the worker
started even though interrupted `archiving` rows had not been normalized. The
three file/staging recovery steps already failed closed.

After this change:

```go
if err := taskArchiveRecoverJobs(s.m.pg); err != nil {
    log.Printf("[task-archive] recover jobs: %v", err)
    recoveryFailed = true
    recoveryErrs = append(recoveryErrs, fmt.Errorf("recover jobs: %w", err))
}
```

All four mandatory steps accumulate into `archiveRecoveryErr` (joined errors)
and the worker is not registered. The error is logged with its cause and kept on
the `Server` for diagnostics.

The regression test:

1. Creates a row forced to `archiving` (ambiguous) and a second `archive_queued` row.
2. Replaces the unexported `taskArchiveRecoverJobs` seam with a function that
   returns `injected recovery failure`. There is no public fault-injection API.
3. Starts the worker and asserts the recorded error contains the injected cause,
   and `background.activeCount() == 0` (the worker was not started).
4. Asserts `GetTaskArchive` still succeeds, proving the database is healthy and
   the failure is not hidden by a permanent outage.
5. Asserts both rows are unchanged after cancellation and `Wait`: the queued job
   was not processed while recovery was incomplete.
6. Restores the real recovery, starts a clean server, and asserts the
   `archiving` row is normalized to `archive_failed` while the queued job is
   processed to `ready`.
7. Re-queues the failed task and asserts the same archive id is reused and
   reaches `ready`.

## Pre-merge audit follow-up

At test head `dc0aa79ba231f894dd0ad490861c8343d982870a` the final audit hardened
checks that could previously pass without exercising their claim:

- `TestPhase21ProxyStartupFailureIsClean` now forces the requested capture
  preference and asserts that effective capture is disabled, requested is true,
  the degraded detail is non-empty, and `SetTrafficEnabled(true)` returns an
  error. Previously it only logged a finding.
- Phase 2.1.1 PostgreSQL fixtures go through `phase21NewManager`, which skips
  only when `ARTEX_PG_DSN` is absent and fails when it is set but unusable;
  malformed DSNs and child-database creation failures are fatal instead of
  silent skips.
- `TestPhase212ArchiveExtractorRejectsUnsafeEntries` pins extractor containment
  for parent, nested and Windows backslash traversal, absolute entry names,
  symlink and hardlink entry types, duplicate names, and a safe nested positive
  control.

Repeated locally: gate/extractor cases 20 times, PostgreSQL lifecycle tests 3
times, proxy startup test 3 times; all PASS. The full serialized suite after the
change also PASSes (server package 147.752 s).

## Regression matrix

Local, on the verified code/test head:

```powershell
$env:ARTEX_PG_DSN = 'postgres://artex@127.0.0.1:55432/artex_phase_2_1?sslmode=disable'
go test ./server -count=1            # PASS 116.751s
go test ./server -run 'TestPhase21' -count=1 -v   # PASS 76.321s
go test ./... -p 1 -count=1          # PASS (all packages, exit 0)
go vet ./...                        # exit 0
go build ./...                      # exit 0
```

`./...` run in parallel (default `-p`) produced one failure in the `agent`
package (`TestInsertAssetsMultiIPSubdomain`, SQLSTATE `25P02`). The `agent`
package passes alone (`PASS 44.128s`), and the serialized `-p 1` run passes, so
this is cross-package interference from several packages sharing one local
PostgreSQL database, not a regression. CI runs one package per job and does not
share a database between packages.

Phase 2.0/2.1/2.1.1/2.1.2 suites, archive negative-integrity tests,
proxy-degraded tests and Gate A package tests are included in `./...`; no
Phase 2.1.3 test skipped. Subprocess helper bodies (`TestPhase212ArchiveCrashChild`,
`TestPhase212ServerProcessChild`, `TestPhase21ProcessChild`) report `--- SKIP` in
the parent by design; their parent tests execute the children and fail if a
child did not run.

## CI results

Workflow `.github/workflows/phase-2-cross-platform.yml` runs `traffic`, `db`,
`evidence`, `agent`, `server` on Ubuntu, Windows and Ubuntu `-race` (15 jobs),
plus the 5-job Gate A race workflow.

| Run | Event | Result |
|---|---|---|
| [`47882650615`](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/47882650615) | push | 15/15 success (2m 34s) |
| [`47882665814`](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/47882665814) | pull_request | 15/15 success |
| [`47882665424`](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/47882665424) | pull_request race | 5/5 success (2m 57s) |

Every one of the 35 check runs concluded `success`. The push run's per-job
annotations report `exit=0 failing_tests=0 tempdir_cleanup_failures=0` for
Ubuntu and Windows, and `exit=0 races=0 failing_tests=0` for the Ubuntu race
matrix; the standalone Gate A race run reports the same `races=0` for all five
packages. The push run produced 15 log artifacts and the race run 5.

Windows `-race` is not run and is not claimed; race validation is Linux only.

## Remaining limitations

- **Client-initiated task runs are not globally joined.** Planner/worker loops,
  main-agent turns, conversation runs, trigger runs and side-question runs are
  cancelled by `s.ctx` and their per-task/per-run contexts, and task runtimes
  are joined on deletion (`Engine.StopTask`). `Server.Wait` does not wait for
  every such run: an LLM or tool call can outlast any fixed shutdown budget. The
  process exits after `Manager.Close`, so this is a documented policy, not a
  claim that every goroutine is joined.
- **Traffic proxy internals are manager-owned.** `Traffic.Close` closes the
  guard listener and forwarder and waits for reclamation, but the proxy `Start`
  goroutine and per-connection guard handlers have no explicit join. They end
  when their sockets close; a client that never disconnects can keep a handler
  alive.
- **The log sink is process-global.** Only the first `Server` that calls
  `SetDB` owns the writer; a second `Server` in the same process (tests) does
  not wait for it. Production runs one server per process.
- **The recovery seam is a controlled error, not a real database outage.** The
  test proves later reads and a later clean startup work, but it does not make
  PostgreSQL itself fail mid-recovery.
- **Power loss, torn writes and filesystem reordering** are not simulated;
  archive crash recovery evidence remains at protocol boundaries.
- **Windows `-race`** is unavailable locally; only Linux race is validated.
- **Historical PostgreSQL `40P01`** from `TestBlackboardToolsReadDirectSources`
  remains unreproduced and unresolved. No new hypothesis was available, so the
  large sequential rerun loop was not repeated.

## Final decision

### A. SHUTDOWN AND RECOVERY GAPS CLOSED

For the defined scope: every server-owned startup routine that can touch
PostgreSQL, the traffic store or the log database is registered before it
starts, is joined by `Server.Wait`, cannot be registered after shutdown begins,
and cannot race `Manager.Close`. The archive worker no longer starts after a
failed mandatory database recovery, and the failure is visible with its cause.
Deterministic tests prove the join, cancellation settlement, repeated shutdown
and fail-closed behavior, and the complete local suite passes. The limitations
above are explicitly outside this claim.
