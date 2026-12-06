# OPERATION IRONBOUND 1.3 — TRUSTED TASK CONTEXT

Baseline `8f37c3af…`. Gate A only. No B/C/D/E/F. No commit/push/merge.

## Trusted source of task identity
- The agent runtime sets `agent.RunInfo{TaskID: taskID, ExplorationID: …}` on the
  run context inside `agent/worker.go`, `agent/planner.go`, and
  `agent/mainagent.go`, before tools are assembled and called. `taskID` comes
  from the task registry, never from model tool arguments.
- `server.Manager.HostTools()` wraps every traffic tool in
  `taskScopedTrafficTool`. At call time it reads `agent.RunInfoFrom(ctx)` and, if
  `TaskID > 0`, injects `traffic.WithTaskContext(ctx, id)`. A model cannot
  supply or override this value.
- `server/engine.go` additionally injects `traffic.WithTaskContext(workCtx, t.ID)`
  on the worker execution context (defense in depth).
- `traffic` uses its own unexported context key (`trafficTaskIDKey`). There is no
  mutable global "current task" and no shared cross-task authorization object.

## Framework facts
- `actool.ToolContext` (norma) does **not** carry a trusted task id; the trusted
  channel is `context.Context`.
- `agentKey` is an agent role, not a task; it is not used for authorization.
- `traffic` cannot query PostgreSQL itself (separate store). Ownership is checked
  by an injected `traffic.OwnershipVerifier` implemented in `server` against the
  PG activity ledger.

## Wiring (actual)
`agent runtime RunInfo` → `taskScopedTrafficTool.Call` →
`traffic.WithTaskContext` → `Traffic.rawReadAuthorized/authzReady` →
`server.Manager.trafficOwnershipVerifier` (`tasks.exploration_id` +
`db.ActivityCitesTrafficID`) → allow/deny.

STATUS: trusted context `PASS` (registry-derived, not model-derived), with the
wiring verified by server-level tests.
