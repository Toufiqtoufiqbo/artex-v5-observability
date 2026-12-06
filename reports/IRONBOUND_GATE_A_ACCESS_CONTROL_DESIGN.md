# OPERATION IRONBOUND 1.2 — GATE A ACCESS-CONTROL DESIGN (Phase B/C)

## Policy (target)
**agent default:** agent may read traffic only if `ActivityCitesTrafficID(current trusted task exp, id)`. no cross-task raw/blob; missing task ctx→deny; ownership lookup fail→deny; missing→deny; conflicting/ambiguous→deny; exact id; trusted ctx not caller-supplied; traffic-id guessing no bypass; raw not in errors. 
**`traffic_search`:** minimal metadata only (`id,method,url,status,resp_len`; no raw); task-scoped if safe. `body_contains`... limit/flag. 
**raw `traffic_get`/`traffic_blob` + `traffic.Get`/`BlobRange` + alternates:** same ownership check before returning. `Permissions:allow` insufficient. 
**operator-global:** **separately authorized operator path** (`OPERATOR_GLOBAL_ACCESS`); not applied indiscriminately. 

## Consistency
`verifyOwnership` uses PG activity; traffic content separate `traffic.Traffic`. **can't single atomic tx across PG+traffic.** check then read; ownership (activity append-only-ish but `DELETE FROM activity…`!) + traffic append-only-ish; **not proven no race.** `ActivityCitesTrafficIDTx` `FOR SHARE` applies to evidence-persistence PG tx, not a separate `traffic.Get`. document. 

## Why not implemented fully (honest)
1. **`traffic` package can't check PG activity** (`traffic` doesn't import `db`; `ActivityCitesTrafficID` in `db`). 
2. **no trusted task id in `actool.ToolContext`** (only `AgentID`,`WorkingDir`,`ToolUseID`,...; ignored). 
3. **`traffic.Tools()` process-wide; no per-task traffic.** 
4. **`traffic.ExchangeMeta` no `task_id`.** 
5. **can't prove no race + `-race` BLOCKED.** 

## Smallest defensible direction (recommendation; not applied)
- **authz in agent layer** (has `m.traffic`+`m.pg`+trusted task), NOT inside `traffic`. 
- wrap/replace `traffic_get`+`traffic_blob` registration in `server.Manager.Tools()`/`m.traffic.Tools()` (or `traffic` accept an **`OwnershipVerifier` + trusted-task-provider hook**) that calls `db.ActivityCitesTrafficID` for current trusted task exp before `t.Get`/`t.BlobRange`; **fail-closed.** 
- `traffic.Tools` takes a verifier param + trusted task source; `traffic_get`/`traffic_blob` use ctx. 
- `traffic_search` task-scope (optional). 
- blob→which exchange owns hash (need map hash→exchange→task via activity). 

**not applied. no schema migration w/o proof. no `task_id` added.** 

## Status
**traffic read authz NOT closed. `traffic_get_authorization=PARTIAL/FAIL-open`, `traffic_blob_authorization=PARTIAL/FAIL-open`. `traffic_search=PARTIAL`. C evidence binding PASS.** Gate A **PARTIAL.** 
