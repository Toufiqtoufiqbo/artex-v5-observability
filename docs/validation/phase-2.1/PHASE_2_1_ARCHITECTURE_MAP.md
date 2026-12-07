# Phase 2.1 Architecture Map

Verified against the source tree at `545b3b48` (Phase 2.0 merge) rather than README claims.

## Entry points

| Path | Role |
|---|---|
| `cmd/artex/main.go` | process startup, config/data dir resolution, signal handling |
| `server/manager.go` | `Manager`: owns the PostgreSQL handle, task registry, LLM profiles, traffic store |
| `server/server.go` | `Server`: HTTP mux, auth, and long-lived background workers started in `New` |
| `server/engine.go` | `Engine`: executes a task's intents through planner/worker agents |

## Task lifecycle

```
HTTP POST /api/tasks -> Server task handler -> Manager.CreateTaskWithOptions
  -> db.CreateTaskWithOptions (exploration row, origin fact, goal nodes)
  -> Manager.tasks registry
  -> Engine.Run(task) -> planner / worker intents
Task states: queued, running, paused, done/failed/timeout, archived/deleted.
Stop/delete: Engine.StopTask -> taskAgents cleared -> capture capability revoked
  (server/server_mgmt.go, server/task_archives.go, server/task_llm.go).
```

## Workers and agents

- `agent/worker.go`, `planner.go`, `mainagent.go`, `chat.go`: agent loops with
  `RunInfo{TaskID, ExplorationID, IntentID}` injected by the runtime.
- Each run directory is `ensureRunDir(<data dir>, taskID, intentID)`.
- `server/engine.go` starts/cancels work; `Engine.StopTask` cancels executions.
- Background server workers (`server/server.go: New`): evidence GC, scheduler,
  notifier, MCP discovery, archive worker (`task_archives.go`, `archiveWG`),
  side-question flusher (`side_questions.go`, `side.done`). They are tied to
  `Server.ctx`; tests must cancel and join them before removing temp dirs
  (Phase 2.0 fix).

## Asset and Exploration graphs

- `db/assets.go`, `db/asset_*`: Asset Graph in PostgreSQL (`assets` table).
- `db/companies.go`, `db/company_scope.go`: company scope and attribution.
- `db/exploration.go`, `db/intent_*`, `db/task_scope.go`: Exploration Graph
  (`exploration_nodes`, `edges`, `activity`) and task scope.

## Traffic capture and attribution

```
agent HTTP client / bash child -> recording proxy (traffic/proxy_guard.go public gate)
  -> go-mitmproxy private listener -> traffic/traffic.go sink
  -> captureConns[conn] = capability token
  -> Response -> captureTaskForToken -> recordFor (exchange + capture_ownership in one SQLite tx)
Capability issue/revoke: traffic/capture.go (captureMu; per-task 128-bit token).
Task binding: server/task_llm.go (ProxyAuthAddrForTask from verified task row).
```

## Traffic authorization and evidence

- Agent traffic tools: `traffic/traffic.go` (`traffic_search/get/blob`), wrapped by
  `server/manager.go` `taskScopedTrafficTool` (trusted task id from `RunInfo`).
- Cross-store lease: `Manager.scopedTrafficRead` (PG task + activity rows `FOR SHARE`,
  then SQLite read under `Traffic.wmu` read lock).
- Evidence: `evidence/store.go` `Record`/`Bind` validate that the traffic id is
  cited by this exploration's `traffic_search` tool result, before and inside the
  persistence transaction; snapshots are written under the data dir.
- Archive: `server/task_archives.go`, `server/task_archive_package.go`
  (snapshot, package, restore staging, journal recovery).

## Persistence and recovery

- PostgreSQL: tasks, exploration, assets, findings, activity, archives.
- SQLite (traffic): exchanges, bodies, blob refs, FTS, capture ownership.
- Files: evidence snapshots, task archives, transcripts, workspace, CA.
- Recovery: `Traffic.RecoverHostDeleteStages`, archive restore/delete staging
  recovery, `Manager.RecoverFindingRetests`, `Traffic.Open` schema/init.

## Shutdown

`Manager.Close` closes traffic then PostgreSQL. `Server` has no single Close;
its workers exit when `Server.ctx` is cancelled. Callers (tests, process) must
cancel, join workers (`archiveWG`, `side.done`), and only then close the manager.
