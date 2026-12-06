# OPERATION IRONBOUND 1.1 — GATE A TRAFFIC-SEARCH DISCLOSURE REVIEW (Phase D)

no changes. no migration. 

## Known
`traffic_search` **host-global**; `traffic.Traffic` **process-wide**; `traffic.ExchangeMeta` **no `task_id`.** `traffic.Search(host,page,size)`. `traffic.Get(id)(req,resp,err)`. ownership proven via **`activity` ledger + `ActivityCitesTrafficID(Tx)`.** 

## Distinguish A / B / C
### A. Discovering traffic exists
`traffic_search(host)` returns matching ids/meta across ALL tasks on host. **Agent can discover another task's exchange id + method/url/status/resp_len.** no task filter. `traffic.ExchangeMeta` no task. 

### B. Reading another task's content
`traffic_get(id)` / `traffic_blob(hash)` → **`traffic.Get(id)` raw req+resp; `traffic` global; `traffic.Get` no task check.** **A task that discovers a foreign id may read its content.** `traffic_blob` global hash. **not conclusively re-wired line-by-line this phase, but `traffic.Get` global + host-global search + no task filter + `traffic.ExchangeMeta` no task ⇒ exposure risk.** **secrets scrub only applies to evidence snapshots, NOT necessarily raw `traffic_get` output.** 

### C. Binding another task's traffic to a finding
**PROTECTED.** `verifyOwnership`+`verifyOwnershipTx`+`ActivityCitesTrafficID(Tx)` inside persistence tx + exact token + trusted finding→task→exploration + `Lock*`. **Task A can't bind Task B.** 

**Gate A protects C, NOT A/B.** 

## Impact
cross-task **information disclosure** (A/B) possible even though **evidence forgery (C) blocked.** `traffic_search` global + `traffic_get` raw + no task. 

## Narrow Gate-A-compatible solution (proposal; NOT implemented)
- scope `traffic_search`,`traffic_get`,`traffic_blob` to current task's recorded activity + recorded traffic; filter `traffic.Search` by task; 
- add `task_id`/exploration to `traffic.ExchangeMeta` + producers; 
- `traffic.Get` verify `activityCites` before raw read; 
- keep binding check. 
**Not done; no schema migration; no `task_id` added w/o proving producers/consumers.** 

## Status
`traffic_search_review_status=PARTIAL`. known `traffic_search` host-global + no traffic `task_id`; `traffic_get` global; C protected; A/B residual security debt. **not redesigning traffic subsystem.** 
