# OPERATION IRONBOUND 1.2 — GATE A TRAFFIC READ AUDIT (Phase A)

baseline `8f37c3af…`, `work/ironbound-gate-a`. read-only. no secrets. existing Gate A + 1.1 preserved. 

## Traffic storage model
`traffic.Traffic` **process-wide own store** (`traffic.Open(dir,addr)`, separate from PostgreSQL!). `m.traffic`. `m.traffic.Tools()`. `traffic.ExchangeMeta` **no `task_id`.** ownership = **PG `activity`** + `db.ActivityCitesTrafficID(Tx)`. **traffic store + activity ledger = separate storage systems; no cross-store atomic tx.** 

## Paths traced (registration→ctx→authz→store→body→output)
| Tool | Registered | Run ctx | Authz | Store | Output | Class |
|---|---|---|---|---|---|---|
| `traffic_search` | `traffic.go` `Tools` `actool.Build Name=traffic_search` `Permissions:allow` (+agent `reporter` restrict + server finding_workflow restrict) | **`_ context.Context` ignored** | **none**; host required (no full-scan); `t.query(host,contains,body_contains,...)`. **host-global.** | `t.query` traffic store | `liteRow{id,method,url,status,resp_len}` minimal, **no raw req/resp; no task filter; no response content. BUT `body_contains` full-text search can be used as an oracle!** | **METADATA_DISCOVERY** |
| `traffic_get` | `traffic.go` `Name=traffic_get` `Permissions:allow` (+reporter/server restrict) | **`_` ignored; `actool.ToolContext` not used** | **NONE** | `t.Get(a.ID)` | **raw `===REQUEST===`+`===RESPONSE===` clip 2500/4000; NO task check; secrets scrub NOT applied.** | **RAW_TRAFFIC_READ** |
| `traffic_blob` | `traffic.go` `Name=traffic_blob` `Permissions:allow` | **`_` ignored** | **NONE** | `t.BlobRange(hash,offset,length)` | **full blob 8KB pages; NO task check; binary→hex; secrets not scrubbed.** | **RAW_BODY_READ** |
| traffic meta (`ExchangeMeta`) | `traffic.Search` | n/a | none | traffic | id/method/url/status/resp_len | METADATA_DISCOVERY |
| raw req/resp | `traffic.Get(id)` | n/a | **no task check** | traffic | raw | RAW_TRAFFIC_READ |
| blob | `traffic.BlobRange(hash,…)` | n/a | **no task check** | traffic | raw | RAW_BODY_READ |
| evidence snapshot | `FindingTrafficTx`/`traffic_evidence_snapshots` + `evidence` | `verifyOwnershipTx` + `FOR SHARE` + `Lock*` + advisory + `ActivityCitesTrafficIDTx` | **task-ownership** | PG + scrubbed snapshot | scrubbed `[REDACTED]` | **EVIDENCE_BINDING** (+`get_finding_traffic`,`evidence verifier`) |
| operator-global | server traffic APIs + `traffic.Search/Get/BlobRange`, evidence verifier, operator UI | separate route auth (not `traffic_get` agent path) | **operator**, not agent | traffic | raw | **OPERATOR_GLOBAL_ACCESS** |

**`actool.ToolContext` (norma) fields: `WorkingDir,AgentID,ToolUseID,MaxOutputChars,OutputDir,Emit,Tasks` — NO trusted `task_id`/exploration!** `traffic_get`/`traffic_blob` ignore ctx. `traffic` package does NOT import `db`/`PG`/`ActivityCitesTrafficID`. 

## Reporter/agent restriction
`agent/finding_workflow.go` + `server/finding_workflow.go`: `agentKey=="reporter"` removes `traffic_search`,`traffic_get`,`traffic_blob` for reporter agent. **other agents retain.** not authz; can't bind foreign (Gate A) but can READ. 

## `traffic_search` minimal output
`liteRow{ID,Method,URL,Status,RespLen}` no raw content. **not raw disclosure itself; but no task filter + `body_contains` full-text oracle + foreign id discovery + then `traffic_get`.** 

## What can Task A get from Task B?
- **A discovering:** `traffic_search` same host → foreign ids + url + status + resp_len. 
- **B reading raw:** `traffic_get(foreign_id)` → **Task B raw req/resp.** `traffic_blob(foreign_hash)`→**Task B blob.** **NOT blocked.** `traffic.Get`/`BlobRange` no task. 
- **C binding:** `verifyOwnershipTx`+`ActivityCitesTrafficIDTx`→**PROTECTED.** 
- **alternate raw read paths:** `traffic_get`,`traffic_blob`,`traffic.Get`,`traffic.BlobRange`,`t.query`,server raw APIs,`traffic.ExchangeMeta`,evidence `traffic_get`... `traffic.Tools`. 

## Required flags
`traffic_search` host-global; no task; no `task_id`; minimal-meta-but-not-task-scoped + `body_contains`. raw `traffic_get`/`traffic_blob` global no-authz. raw not scrubbed. 
