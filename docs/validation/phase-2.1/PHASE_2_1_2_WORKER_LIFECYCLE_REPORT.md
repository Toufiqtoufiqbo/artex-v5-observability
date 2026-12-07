# Phase 2.1.2 — Worker Lifecycle Report

**Scope:** verify that the real worker/engine path settles predictably after
unexpected errors, controlled in-flight failures, user cancellation, and an
archive failure while another task is running; verify that shutdown joins
background workers before PostgreSQL and the traffic store close.

**Result:** PASS for every scenario listed below. No production worker defect
was found beyond the shutdown-ordering fix and the archive orphan cleanup
documented in the archive report.

## Code and environment

| Item | Value |
|---|---|
| Repository | `github.com/Toufiqtoufiqbo/artex-v5-observability` |
| Branch | `work/phase-2-e2e-recovery` |
| PR | [#3](https://github.com/Toufiqtoufiqbo/artex-v5-observability/pull/3), Draft/open |
| Verified code/test head | `76354c02c1871b885d38767be5ced90ed636a8f9` |
| First Phase 2.1.2 commit | `5faf34cc4e7138bb7f507e86610c8f14bb8b95bd` |
| Go / OS / PostgreSQL | go1.26.11 windows/amd64; PostgreSQL 18.7 on loopback |
| Test DSN | `postgres://artex@127.0.0.1:55432/artex_phase_2_1?sslmode=disable` |

## Worker model under test

The tests drive the real `Engine` and `Server` methods, not a mock queue:

- An intent is inserted in the exploration store.
- `beginTaskOperation` admits one operation for the task and increments the
  in-flight counter.
- `runWorkerStep` claims the intent, builds the worker's tool set, executes the
  model call, and settles the intent (`done`, `blocked`, `paused`).
- `ControlWork` finds the registered work handle, cancels it with a typed cause,
  and waits for settlement before removing the handle.
- The single archive worker claims persistent `task_archives` rows through
  `FOR UPDATE SKIP LOCKED`; a failure is recorded on the row and does not touch
  unrelated tasks.
- Shutdown order in `cmd/artex`: stop accepting HTTP (`httpSrv.Shutdown`),
  cancel the server context, `srv.Wait()` (archive worker + side-question
  worker), then the deferred `Manager.Close()` releases PostgreSQL and traffic.

A deterministic fake provider is used for the model call. The test store,
engine, worker registration, cancellation, settlement, and PostgreSQL writes
are the production implementations.

## Scenarios

### 1. Unexpected worker error

`TestPhase212UnexpectedWorkerErrorIsVisibleAndSettles`

The provider returns an unexpected error immediately. Assertions:

- intent state is `blocked`;
- in-flight operations return to `0`;
- active LLM calls return to `0`;
- the task status is **not terminal** (no false completion);
- the task row still exists and is readable.

Result: PASS, 6.31 s. The two 3-second retry/backoff cycles are visible in the
worker log; the test waits for settlement rather than sleeping blindly.

### 2. Controlled failure after an operation starts

`TestPhase212ControlledFailureAfterOperationStarts`

The provider signals that it has started, then blocks. The test observes one
in-flight operation, then asks `waitTaskQuiescent` with a 30 ms deadline and
requires `context.DeadlineExceeded` — an active operation must not be reported
as quiescent. The provider is then released with a controlled error.

After settlement:

- intent state is `blocked`;
- in-flight operations are `0`;
- the task row remains present.

Result: PASS, 6.32 s. This closes the “failure before anything started” gap:
the error occurs after admission and provider entry.

### 3. Cancellation while the worker is waiting

`TestPhase212ControlWorkCancelsBlockedWorker`

The provider blocks on `ctx.Done()`. `ControlWork(ctx, intentID, "pause")` is
called from another goroutine.

Assertions:

- `ControlWork` returns successfully;
- the worker observes abort cause `work_paused_by_user`;
- intent state is `paused`;
- in-flight operations return to `0`;
- the engine work handle for the intent is removed;
- a second control call returns `errWorkControlConflict` (no duplicate run).

Result: PASS, 0.24 s. Cancellation propagation and handle cleanup are both
verified, not just the context cancellation.

### 4. Archive failure during an active task transition

`TestPhase212ArchiveFailureDuringActiveTaskTransition`

Task A has a worker blocked inside the provider. Task B is paused and queued for
archiving; its archive job is forced to fail at the staging checkpoint.

Immediately after the failure:

- B's archive state is `archive_failed`;
- B's task row is still present (no false completion or deletion);
- A's in-flight count is still `1` (the sibling task is unaffected).

A is then released and completes normally (`done`). B is re-queued; the same
archive id is reused, the retry reaches `ready`, exactly one completed archive
row exists, and A's intent remains `done`.

Result: PASS, 0.32 s.

### 5. Shutdown joins the archive worker before the store closes

`TestPhase212ShutdownWaitsForArchiveWorkerBeforeStoreClose`

The archive worker is blocked at checkpoint D (package published, PostgreSQL not
completed). The server context is cancelled and `Server.Wait()` is started.

- `Wait()` must **not** return within 50 ms while the job is still in flight.
- After the checkpoint is released, `Wait()` must return.
- Only then is `Manager.Close()` called.
- Reopening the same data directory must show a settled `ready` archive and a
  readable package.

Result: PASS, 0.61 s.

This test is the regression test for the production fix:

```go
// server/server.go
func (s *Server) Wait() {
    s.archiveWG.Wait()
    if s.side != nil {
        <-s.side.done
    }
}
```

```go
// cmd/artex/main.go — after httpSrv.Shutdown and context cancellation
srv.Wait()
// deferred mgr.Close() runs afterwards
```

Before the fix, a deferred manager close could release PostgreSQL while an
archive job was still writing through it.

## Test-fixture finding (test-only)

The worker tests construct `Manager`/`Engine` directly rather than through
`NewServer`. `NewServer` is what calls `wireTools`, which sets the
package-global `agent.ToolResolve`. Without that call, the first worker
assembly in a test used the resolver left by the **previous** test, whose
PostgreSQL pool had already closed. The log showed:

```
[tools] 读取工具表失败，按代码默认放行: sql: database is closed
```

The test still passed because its assertions do not depend on database tool
filtering, but the fallback (“allow by code default”) is not acceptable
evidence. This was a fixture-isolation issue, not a production path: production
always wires tools in `NewServer` before agents run.

Fix: the fixture now calls `wireTools(m.pg, nil)` on its own manager, and the
shutdown test does the same. The final focused run contains no
`database is closed` log line. The resolver is still a package global, so this
remains a test-only pattern; no production API was widened.

## Results summary

| Test | Result | Time |
|---|---|---|
| `TestPhase212UnexpectedWorkerErrorIsVisibleAndSettles` | PASS | 6.31 s |
| `TestPhase212ControlledFailureAfterOperationStarts` | PASS | 6.32 s |
| `TestPhase212ControlWorkCancelsBlockedWorker` | PASS | 0.24 s |
| `TestPhase212ArchiveFailureDuringActiveTaskTransition` | PASS | 0.32 s |
| `TestPhase212ShutdownWaitsForArchiveWorkerBeforeStoreClose` | PASS | 0.61 s |

Command:

```powershell
$env:ARTEX_PG_DSN = 'postgres://artex@127.0.0.1:55432/artex_phase_2_1?sslmode=disable'
go test ./server -run 'TestPhase212' -count=1 -v
# ok github.com/Autumn-27/artex/server 61.646s
```

Full server package on the same head:

```powershell
go test ./server -count=1
# ok github.com/Autumn-27/artex/server 115.467s
```

## What is and is not proven

Proven:

- unexpected and controlled worker errors settle with no stuck in-flight
  operation and no false terminal status;
- cancellation carries the expected typed cause, removes the work handle, and
  rejects a duplicate control call;
- an archive failure does not complete or delete its task and does not disturb a
  concurrently running sibling;
- a failed archive is retryable on the same row and produces exactly one ready
  archive;
- shutdown joins the archive worker before the shared stores close;
- the fixture itself no longer reads a closed prior test database.

Not proven here:

- killing an individual worker goroutine (Go does not expose that); the
  process-level abrupt-kill test covers the archive worker and a real server
  process;
- a real LLM provider (the provider is deterministic and local);
- Windows `-race` (race validation is Linux CI only);
- arbitrary power-loss durability (see the archive report limits).
