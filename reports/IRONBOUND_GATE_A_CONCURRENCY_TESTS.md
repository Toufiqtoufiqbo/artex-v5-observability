# OPERATION IRONBOUND 1.1 — GATE A CONCURRENCY TESTS

**deterministic; no sleeps.** real PG, barriers where used, `-count=1`. fresh isolated DB `artex_gate_a_11`. 

## Implemented + passing
- `evidence.TestConcurrentCrossTaskBindingStaysIsolated` (existing, Gate A): concurrent cross-task isolation; passes. 
- `db.TestActivityCitesTrafficIDTxSameTransaction` (**new 1.1**): tx inserts citing activity UNCOMMITTED; `ActivityCitesTrafficIDTx(tx,…)`→true (same tx); `tx.Rollback`; separate-conn `ActivityCitesTrafficID`→false; **no partial.** deterministic. PASS. 
- Gate A: `TestAutoBindRefusesForeignTaskExchange`,`TestExplicitRefRejectsForeignTaskExchange`,`TestBindRejectsForeignTaskExchange`,`TestAutoBindAmbiguousOwnedExchangeDoesNotGuess`,`TestForgedTrafficIDRejected`,`TestConcurrentCrossTaskBindingStaysIsolated`,`TestEvidenceProvenanceCallerCannotForge_v863`. PASS. 

## Requested coverage — status
1. normal same-task: **PASS.** 
2. Task A↛Task B: **PASS.** 
3. concurrent cross-task isolated: **PASS** (non-race). 
4. **TOCTOU / ownership verification + persistence:** inside-tx recheck + `FOR SHARE`; **same-tx test proves read-through; but full no-interleaving PROOF not possible** (READ COMMITTED + activity-mutation not serialized + no `-race`). **PARTIAL.** 
5. concurrent activity-ledger change can't silently invalidate authorized binding: `FOR SHARE` blocks delete-of-locked + global advisory; **not rigorously proven; concurrent INSERT snapshot timing; `-race` not run. PARTIAL.** 
6. concurrent Record+Bind preserve ownership: `pg_advisory_xact_lock` serializes evidence; `FOR UPDATE`. **tested concurrent isolated; not exhaustive. PARTIAL.** 
7. conflicting ownership rejected: **PASS.** 8. missing ownership rejected: **PASS.** 9. ambiguous auto rejected: **PASS.** 
10. DB transaction failure no partial binding: `defer tx.Rollback`, `commit`; `TestActivityCitesTrafficIDTxSameTransaction` rollback; **analysis; not a separate injected-failure test.** PARTIAL. 
11. rollback evidence-store consistency: **same-tx test + rollback semantics; not exhaustive injected.** PARTIAL. 12. valid same-task: **PASS.** 

## Not claiming thread/transaction safety based on goroutine-final-state only
added same-tx read-through + lock-order analysis; but **NOT upgrading to PASS without `-race`.** 

## `-race`
**`RACE_VALIDATION=BLOCKED`.** `go test -race ./evidence ./db ./server` → `-race requires cgo; CGO_ENABLED=1`, no gcc. windows/amd64 CGO=0. not substituted. 

## `deterministic_concurrency_tests` = PARTIAL
