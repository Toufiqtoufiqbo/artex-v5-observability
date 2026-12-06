# OPERATION IRONBOUND PHASE 1 — GATE A — change map

**Only Gate A applied.** Exact baseline `8f37c3af38f1ff22a87e009a8500579b4f338c7f` root `b28fed0c…`. Workspace `…/obs-repo-ironbound-gate-a`, branch `work/ironbound-gate-a`. 

## Applied logical changes (block-level; NOT whole-file)
**Source:** recovered Gate A in `obs-repo-ironbound` + `ironbound-backup`(22; Gate A 11) vs exact baseline A. `git diff --no-index` reviewed pure-GateA; applied `git apply`. **C provenance: backup=A+GateA.** 

### `evidence/store.go`
- `ErrTrafficNotOwned`. 
- `ownedByExploration` + `verifyOwnership(ctx,explorationID,refs)`: `NormalizeTrafficRefs`; reject no-exploration; `ActivityCitesTrafficID`; `ErrTrafficNotOwned`; runs before bodies read/locks. 
- `findingExploration(ctx,findingID)`: `findings f JOIN tasks t`, `f.task_id→t.id→exploration_id`, fail-closed `ErrTrafficNotOwned`. 
- `Record`: `verifyOwnership` BEFORE `WithEvidenceTx`. 
- `Bind`: infer explorationID from `findings.task_id` JOIN `tasks`, `verifyOwnership` before `WithEvidenceTx` + `LockFindingEvidenceTx`. 

### `evidence/autobind.go`
- `pickAutoBind(ctx, explorationID, host, …)`: exact host match + `ActivityCitesTrafficID` + ownership + **tie/ambiguous reject** + no binding on conflict. 

### baseline reused (NOT changed)
`db/activity_evidence.go ActivityCitesTrafficID` (exact token); `evidence/scrub.go`; `server/evidence_verifier.go`. 

### Tests applied
`evidence/provenance_test.go`(new, cross-task + concurrent + forged + tie); `evidence/autobind_test.go`; `evidence/store_test.go`; `evidence/dedup_integrity_test.go`; `evidence/scrub_test.go`; `evidence/v8_6_3_evidence_validity_test.go`; `server/finding_traffic_test.go`; `server/finding_workflow_test.go`; `server/v8_6_3_evidence_gate_test.go`. 

## Cross-task tests (this phase, actual)
own task binds ✓; TaskA can't bind TaskB-only traffic ✓ (`TestAutoBindRefusesForeignTaskExchange`,`TestExplicitRefRejectsForeignTaskExchange`,`TestBindRejectsForeignTaskExchange`); identical host/method/path/status no cross ✓; missing ownership rejected ✓; conflicting rejected ✓; ambiguous auto rejected ✓ (`TestAutoBindAmbiguousOwnedExchangeDoesNotGuess`); exact host ✓; manual+auto same boundary ✓; `TestForgedTrafficIDRejected` ✓; `TestConcurrentCrossTaskBindingStaysIsolated` ✓; evidence/scrub intact ✓; server finding workflows ✓ (modulo shared-DB note). 

## Excluded (not applied)
**Gates B/C/D:** `db/task_scope.go`,`db/schema.sql`,`agent/tools_insert.go`,`agent/scopecheck.go`,`agent/oracle_api.go`,`server/server.go`,`intercept/*`,CI. **Judge default NOT changed. `defaultJudgeFailAction` NOT touched.** `db/activity_evidence.go`,`evidence/scrub.go` baseline unchanged. No `feat/coverage-dedupe`. No whole-file. 

## Transaction/concurrency analysis (honest)
`verifyOwnership` reads `ActivityCitesTrafficID` + finding/exp **BEFORE** `WithEvidenceTx` + `LockTaskEvidenceTx`/`LockFindingEvidenceTx`. **Not a single atomic tx proving ownership cannot change between verify+persist.** `Lock*EvidenceTx` serializes evidence writes; **ownership not re-checked inside tx.** `TestConcurrentCrossTaskBindingStaysIsolated` passes ordinary; **`-race` NOT run (blocked).** **Residual race documented; not claiming complete protection.** `traffic_search` host-global + no `task_id` in `traffic.ExchangeMeta`; ownership=activity ledger. 
