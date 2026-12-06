# OPERATION IRONBOUND 1.2 — GATE A TRANSACTION REVIEW (Phase D)

baseline `8f37c3af…`. preserves 1.1. no change. 

## `verifyOwnershipTx`+`findingExplorationTx`+`ActivityCitesTrafficIDTx`+`WithEvidenceTx`+`Lock*`+`RecordFindingTx`+`AddFindingTrafficTx`+activity+`prepare` (read actual). 

## Q answers
1. **finding task relationship stable?** `LockFindingEvidenceTx FOR UPDATE findings`+`LockTaskEvidenceTx FOR UPDATE tasks`+`findingExplorationTx`. **Record `in.TaskID` locked; `in.ExplorationID` caller residual.** 
2. **exploration stable?** tasks FOR UPDATE + `findingExplorationTx`. `Record` `in.ExplorationID` residual. 
3. **activity row valid after auth?** `ActivityCitesTrafficIDTx FOR SHARE`. **but activity can `DELETE FROM activity…` not all taking `findingEvidenceLockKey`; `FOR SHARE` blocks delete-of-locked; READ COMMITTED; `INSERT` snapshot.** 
4. **activity insert/delete inconsistent decision?** possible; not fully serialized. 
5. **`prepare` can read traffic that changes/disappears between prepare + persist?** **YES. `prepare` reads `traffic` (separate store) + bodies OUTSIDE PG evidence tx.** ownership recheck is on PG activity; **not re-reading traffic content inside tx.** 
6. **evidence hashes == content ultimately persisted?** `InsertEvidenceSnapshotTx` recomputes `TrafficSnapshotID` + checks + `ON CONFLICT DO NOTHING`; hashes on scrubbed bytes; `prepare` snapshot then insert. **`prepare` outside tx + `ON CONFLICT`; traffic mutation between prepare + insert → persisted snapshot == prepared content; not re-verified against re-read traffic inside tx.** mostly, not proven. 
7. **rollback no partial?** `defer tx.Rollback` + `commit` + `ON CONFLICT`; `TestActivityCitesTrafficIDTxSameTransaction`. PG atomic. **but `prepare` traffic reads outside; snapshots inserted in tx; rollback removes.** 
8. **lock order consistent?** advisory→task→finding→activity→snapshots; `RecordFindingTx` re-lock. 
9. **deadlock?** possible; `READ COMMITTED`+advisory global+`FOR UPDATE`+`FOR SHARE`; **not exhaustively proven; activity-mutation paths don't take advisory.** 

## `prepare` note
`s.prepare(ctx,refs)` reads traffic + body OUTSIDE PG tx. ownership recheck + `Record`/`Bind` outer + `ActivityCites...`. **`traffic` separate; can't be atomic with PG.** 

## `traffic` vs `activity` separate
**`traffic.Traffic` own store + `db` PG. NO cross-store atomic.** 

## honest status
**not claiming atomic absolute.** `toctou_risk_status=PARTIAL`. Previous PARTIAL preserved; **this phase adds `traffic_get`/`traffic_blob` global raw residual.** 
