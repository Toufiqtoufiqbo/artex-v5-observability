# OPERATION IRONBOUND 1.1 — GATE A ATOMICITY ANALYSIS

baseline `8f37c3af…`, `work/ironbound-gate-a`. existing Gate A preserved + backed up `gate-a-1.1-backup`. 

## Transaction flow (read actual code; not assumed)

### `evidence.Store.Record` (finding creation + evidence)
1. `NormalizeTrafficRefs`. 
2. if `len(refs)>0`: **outer `verifyOwnership(ctx,in.ExplorationID,refs)`** [fail-fast]; `if len==0 && AutoBind`: `autoBindRefs` (pickAutoBind, reads `ActivityCitesTrafficID`, exact host, tie reject) [outside tx]. 
3. **`s.DB.WithEvidenceTx(ctx, fn)`:** 
   a. `BeginTx(ctx,nil)` (Postgres **READ COMMITTED**). 
   b. `pg_advisory_xact_lock(findingEvidenceLockKey=7337741004)` (**global xact advisory lock; serializes evidence txs**). 
   c. `db.LockTaskEvidenceTx(tx,in.TaskID)` → `SELECT tasks … FOR UPDATE`, `ErrTaskArchiveState`, `task_archives`. 
   d. **NEW (1.1): `s.verifyOwnershipTx(ctx,tx,in.ExplorationID,refs)`** → `db.ActivityCitesTrafficIDTx(tx,…)`. 
   e. `s.prepare(ctx,refs)` reads traffic store + bodies (not tx; uses outer verified ids; `traffic_evidence_snapshots` written later). 
   f. `db.RecordFindingTx(ctx,tx,in,prepared)` (also `LockTaskEvidenceTx` again; `INSERT finding`+`activity`+`finding_traffic`+snapshots; `ON CONFLICT`). 
   g. commit. `defer tx.Rollback` rollback on error → **no partial binding**. 

### `evidence.Store.Bind` (manual `bind_finding_traffic`)
1. **outer `findingExploration(ctx,findingID)`** `SELECT t.exploration_id FROM findings f JOIN tasks t …` (trusted, fail-closed) + `verifyOwnership`. 
2. `WithEvidenceTx`: `pg_advisory_xact_lock`; `db.LockFindingEvidenceTx(tx,findingID,nil)`→`SELECT findings.task_id`,`LockTaskEvidenceTx`,`SELECT findings.evidence_version FOR UPDATE`; 
   **NEW `findingExplorationTx(ctx,tx,findingID)` re-derive** + **`verifyOwnershipTx`**; 
   `s.prepare`; `AddFindingTrafficTx`; `FindingTrafficTx`. commit/rollback. 

### `verifyOwnership` (outer) / NEW `verifyOwnershipTx` (inner)
`NormalizeTrafficRefs`; `explorationID>0`; for each `ActivityCitesTrafficID(Tx)`. outer `s.DB.Exploration(expID)`. inner **same `*sql.Tx`.** `ErrTrafficNotOwned`. 

### `ActivityCitesTrafficID` (baseline) vs NEW `db.ActivityCitesTrafficIDTx`
baseline `s.db.QueryContext` separate conn. **tx version `tx.QueryContext`, same tx.** `activity WHERE exploration_id=$1 AND kind IN('tool_use','tool_result') AND (detail ILIKE…OR metadata ILIKE…) ORDER BY id DESC LIMIT 200`, **whole-token regex** `(?:^|[^0-9A-Za-z_-])id(?:[^0-9A-Za-z_-]|$)`. **`FOR SHARE`.** 

### `findingExploration`/`findingExplorationTx`
`findings.task_id→tasks.exploration_id`, `COALESCE(...,0)`, fail-closed. tx version inside `LockFinding`. 

### `WithEvidenceTx`, `Lock*`, `RecordFindingTx`, activity mutation
`WithEvidenceTx` as above. `RecordFindingTx` tx + `LockTaskEvidenceTx`. `AppendActivity`, `DELETE FROM activity WHERE exploration_id=$1 AND node_id=$2`,`DELETE FROM activity WHERE exploration_id=$1`,`intent_admission`,`task_archives_restore`, finding `INSERT INTO activity`. 

## Q: which connection/tx? 
ownership **re-check NOW inside same `*sql.Tx`** + locks. outer check retained + traffic prepare. **`prepare` (traffic reads) outside tx but ids pre-verified + inside recheck.** 

## Q: ownership checked inside persistence tx? 
**`ownership_check_inside_persistence_transaction=true`.** (also outer.) 

## Q: which rows locked + order? 
`pg_advisory_xact_lock(findingEvidenceLockKey)` first; then `LockTaskEvidenceTx` (`tasks FOR UPDATE`,`task_archives`,`ErrTaskArchiveState`); `LockFindingEvidenceTx`(finding `task_id`,`tasks FOR UPDATE`,`evidence_version FOR UPDATE`,`ErrEvidenceConflict`); **activity rows `FOR SHARE`.** consistent order advisory→task→finding→activity. `RecordFindingTx` re-`LockTaskEvidenceTx`. no new broad table locks. 

## Q: can activity ownership rows be inserted/updated/deleted concurrently? 
**inserted** (`AppendActivity`, finding `INSERT INTO activity`, harness) — not serialized with `findingEvidenceLockKey`; concurrent inserts not visible to our statement snapshot; can't remove our matched row while `FOR SHARE`. **DELETED** (`DELETE FROM activity WHERE exploration_id=$1 AND node_id=$2`, `…WHERE exploration_id=$1`, `intent_admission`, `task_archives_restore`, `ClearActivity`?) — **not taking `findingEvidenceLockKey`, but `FOR SHARE` blocks deleting rows we rely on; `READ COMMITTED`.** no `UPDATE activity`. 

## Q: can task→exploration change concurrently? 
**`LockTaskEvidenceTx FOR UPDATE tasks`,`LockFindingEvidenceTx FOR UPDATE findings` + `tasks`.** `findingExplorationTx` inside tx. but `in.ExplorationID` for `Record` is caller; `RecordFindingTx(in.ExplorationID)`. **residual.** 

## Q: isolation + deadlock? 
**READ COMMITTED + global advisory + `FOR UPDATE`+`FOR SHARE`.** `pg_advisory_xact_lock` global serializes evidence; but **activity-mutation txs don't acquire it**; `FOR SHARE`+READ COMMITTED ordering can't rigorously prove no deadlock/interleaving; **not proven under `-race`.** 

## TOCTOU status
**PARTIAL.** inside-tx recheck + `FOR SHARE` + locks + same-tx test reduces gap. **NOT claiming atomic absolute.** residual below. 

## Remaining residual (not fully eliminated; honest)
1. `READ COMMITTED`, no single atomic proof; can't rigorously exclude all interleavings; **`-race` BLOCKED.** 
2. activity-mutation txs not taking `findingEvidenceLockKey`. 
3. concurrent `INSERT` snapshot timing. 
4. **`Record` `in.ExplorationID` caller + `in.TaskID` + `tasks.exploration_id`** recheck uses `in.ExplorationID` (Bind derives trusted). **no caller can override FINDING↔task for Bind; `Record` expID... `RecordFindingTx(in.ExplorationID)`.** flagged. 
5. ownership recheck + `prepare` ordering; traffic reads outside tx. 
6. deadlock possible not exhaustively proven. 
7. **`traffic_search`/`traffic_get`/`traffic_blob` global traffic + `traffic.Get` no task filter** (A/B disclosure; C binding protected). 
8. no schema migration; no `task_id` on `traffic.ExchangeMeta`. 

**Schema/architecture:** NOT requiring migration; hardening uses existing `activity` + `FOR SHARE`. **`db/schema.sql` NOT modified.** if full atomic proof required → would need serialized activity-mutation + `tasks.exp` trust + stress + `-race`. 
