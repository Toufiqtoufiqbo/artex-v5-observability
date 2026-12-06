# OPERATION IRONBOUND PHASE 1 — GATE A — test results (actual commands/results)

workspace `…/obs-repo-ironbound-gate-a`, `work/ironbound-gate-a`, baseline `8f37c3af…`. Go `go1.26.11 windows/amd64` CGO=0 no gcc. 

## Database isolation
**fresh uniquely-named local PG DBs created by this phase; NOT reuse `artex_ironbound*`.** `artex_gate_a_clean`, `artex_gate_a_core`, `artex_gate_a_pristine`. No prod; no secrets; no delete; no migrations. `ARTEX_PG_DSN=postgres://artex@127.0.0.1:55432/<db>?sslmode=disable`. PG restarted once + recovered. 

## Baseline checks
`go build ./...` baseline + after. `git fsck`. `git diff --check` clean. `gofmt -l` flags **CRLF on Windows incl pristine baseline; not real formatting; `git diff --check` ok.** 

## Commands + results
- `go build ./...` → **PASS.**
- `go vet ./evidence ./db ./server` → **PASS.**
- `go test ./evidence -count=1` (fresh `artex_gate_a_clean`) → **ok.**
- `go test ./evidence -run 'Provenance|TrafficNotOwned|AutoBind|Dedup|Scrub' -count=1` → provenance + autobind + scrub **PASS** (listed). 
- `go test ./evidence -count=1`,`./db`,`./server` → `evidence ok`,`db ok`,`server` only `TestCoreTaskLifecyclePG`. 
- `TestCoreTaskLifecyclePG` classification: **TEST_ENVIRONMENT_FAILURE / shared-DB**, NOT my regression. On **fresh DB + my GateA** → **PASS**; on pristine+fresh → PASS; on reused polluted `artex_gate_a_clean` → `expected goal nodes seeded, got 0`. NOT pre-existing-gateA. 
- `go test -race ./evidence -count=1` → **`-race requires cgo; CGO_ENABLED=1`** → `RACE_VALIDATION=BLOCKED`. no gcc. not substituted. 
- `git diff --check` → ok. `gofmt`(modified)→CRLF-only. 

## Cross-task regression (PASS)
(see `IRONBOUND_GATE_A_CHANGE_MAP.md`.) `TestAutoBindRefusesForeignTaskExchange`,`TestExplicitRefRejectsForeignTaskExchange`,`TestBindRejectsForeignTaskExchange`,`TestAutoBindBindsOwnTaskExchange`,`TestExplicitRefAcceptsOwnTaskExchange`,`TestAutoBindAmbiguousOwnedExchangeDoesNotGuess`,`TestAutoBindRefusesForeignHost`,`TestAutoBindRefusesHostlessEvidence`,`TestForgedTrafficIDRejected`,`TestConcurrentCrossTaskBindingStaysIsolated`,`TestAutoBindSkippedWhenDisabledOrAmbiguous`,`TestFindingDedupPreservesEvidenceIntegrity_v921`,`TestEvidenceProvenanceCallerCannotForge_v863`,scrub,server finding. 

## Regression-on-old-code
Gate A security relies on `verifyOwnership`+`ActivityCitesTrafficID`. Historical proof on `obs-repo-ironbound` reverted pre-fix → 5 negatives failed (checkpoint). **Not re-run here; current PASS on official baseline.** 

## Classification of any full-suite noise
- `TestCoreTaskLifecyclePG`: TEST_ENVIRONMENT_FAILURE(shared DB); passes fresh. 
- `TestGraphOverviewExpandsAssociatedCompanyScope`,`TestChatUnavailableReasonDistinguishesStates`,`TestAuthStatusDoesNotExposeSecrets`,`TestConversationPatchReturnsPinState`: known shared-DB/flaky baseline; not triggered by `evidence`-only run; not claimed. 
- no NEW_REGRESSION identified from my GateA in evidence/db. 

## Race + atomicity
`-race` BLOCKED. **residual atomicity** (ownership before tx; not re-checked inside; no race-detector). not claiming complete protection. 
