# ARTEX OPERATION IRONBOUND 1.6 — GATE A FINALIZATION REPORT

**Language:** Arabic summary in the chat; this report is the technical record.
**Scope:** Gate A only (Phases 1.0–1.6). Local `127.0.0.1` only. No production,
no third-party target, no secrets, no raw traffic. No commit/push/merge/tag/
release. Baseline `8f37c3af38f1ff22a87e009a8500579b4f338c7f`, root tree
`b28fed0c48c4f053387293ace098691cd4c7bad1`, branch `work/ironbound-gate-a`.

## 1. Executive summary

All Gate A security requirements have a demonstrated implementation and an
actual test result, **except race validation**, which cannot execute on this
Windows host (no C compiler, no WSL distribution, no Docker). A dedicated
Linux CI workflow was added but not executed (no push allowed). Per the
assignment's own acceptance rule, Gate A therefore remains **PARTIAL**.

Newly implemented in Phase 1.6:

1. Exchange ids upgraded from 64 to 128 random bits.
2. Evidence verification now authorizes the citation **before** reading traffic.
3. Capture capability revocation also on task archive/stop.
4. Archive ownership policy proven: restored traffic is unowned/operator-only,
   tamper cannot mint ownership.
5. New negative/regression tests (archive tampering, model-supplied task id,
   unowned browser traffic, task-delete-vs-lease).
6. Independent baseline regression comparison.

## 2. Gate A requirement matrix

| Requirement | Status | Evidence |
|---|---|---|
| A. Trusted evidence provenance | PASS | `db` citation tests; `evidence` suite; `IRONBOUND_GATE_A_PHASE_1_6_SOURCE_AUDIT.md` |
| B. Cross-task traffic confidentiality | PASS | `TestCrossTaskTrafficConfidentiality`, `TestConcurrentCaptureIsolation`, `TestUnownedCaptureIsOperatorOnlyAndUncitable` |
| C. Trusted capture-time attribution | PASS | `traffic/capture.go`, `TestCaptureBootstrapFirstExchange`, `TestCaptureHttpsConnectAttributionAndRestart` |
| D. Bootstrap recovery | PASS | `TestCaptureBootstrapFirstExchange`, `TestCaptureOwnershipBootstrapsSearchAndKeepsCitationSeparate` |
| E. Ownership ≠ citation | PASS | same tests; `ActivityCitesTrafficID` unchanged |
| F. Safe identifiers | PASS | 128-bit `newExchangeID`; `TestExchangeIdentityCollisionSafety`, `TestConcurrentRecordUniqueIDsAndOwnershipRollback` |
| G. Cross-store read consistency | PASS (lease only) | `TestScopedTrafficReadLeaseBlocksActivityDelete`, `…BlocksTaskDelete`, `…RollbackReleasesLocks`; no distributed atomicity claimed |
| H. Archive ownership semantics | PASS (unowned policy) | `TestArchiveRestoreLeavesExchangesUnowned`; `IRONBOUND_GATE_A_PHASE_1_6_ARCHIVE_POLICY.md` |
| I. Browser/MCP policy | PASS as explicit exclusion | unowned, agent-invisible, uncitable; operator path separate |
| J. Capability confidentiality | PASS | `IRONBOUND_GATE_A_PHASE_1_6_CAPABILITY_SECURITY.md` |
| K. Proxy auth/credential handling | PASS | credential stripped before target; constant-time process token; registry lookup |
| L. Concurrency and race validation | **PARTIAL/BLOCKED** | deterministic concurrency tests PASS; `-race` not executed |
| M. Full regression validation | PARTIAL | relevant packages PASS; shared-DB failures reproduce on clean baseline |
| N. Reproducible security evidence | PASS | this report set + preserved logs |

## 3. Changes implemented in 1.6

| Change | File | Security impact |
|---|---|---|
| 128-bit exchange ids | `traffic/traffic.go` | collision probability reduced to negligible; duplicate still rejected by PK |
| Citation check before traffic read | `server/evidence_verifier.go` | authorization precedes data access |
| Revoke capability on archive/stop | `server/task_archives.go` | capability lifetime ends with execution |
| Dedicated Gate A race workflow | `.github/workflows/gate-a-race.yml` | reproducible Linux race validation (not executed) |

## 4. Tests actually run (exact commands and outcomes)

Environment: `go1.26.11 windows/amd64`, PostgreSQL 18.7 local, database
`artex_gate_a_16_current` for Gate A runs and `artex_gate_a_16_baseline` for
baseline runs, `artex_gate_a_16_full` for the full suite.

| Command | Exit | Result |
|---|---|---|
| `go build ./...` | 0 | PASS |
| `go vet ./...` | 0 | PASS |
| `go vet ./traffic ./agent ./db ./server ./evidence` | 0 | PASS |
| `go test ./traffic -count=1` | 0 | PASS |
| `go test ./evidence -count=1` | 0 | PASS |
| `go test ./db -run 'TestActivityCites|TestAuthorizedTraffic|TestHasToolResultAnchor' -count=1` | 0 | PASS |
| `go test ./server -run '<security set>' -count=1` | 0 | PASS |
| security matrix (19 traffic + 4 db + 13 server, `-v`) | 0 | PASS (see `…_SECURITY_TEST_MATRIX.md`) |
| `go test ./agent -count=1` | 1 | FAIL: `TestGraphOverviewExpandsAssociatedCompanyScope` (reproduced on clean baseline) |
| `go test ./... -count=1` | 1 | PARTIAL: `agent` fails; see §5 |
| `go test -race …` | 1 | **BLOCKED** (no cgo/gcc) |

## 4. Full suite result

Command:

```
ARTEX_PG_DSN=…/artex_gate_a_16_full go test ./... -count=1
exit code 1
```

- `ok`: `benchmark`, `cmd/artex`, `config`, `db`, `enrich`, `evidence`,
  `guard`, `intercept`, `llmpool`, `llmrec`, `mcphttp`, `notify`,
  `selfupdate`, `sidequestion`, `telemetry`, `traffic`.
- `agent` FAIL: `TestGraphOverviewExpandsAssociatedCompanyScope`.
- `server` FAIL: `TestCoreTaskLifecyclePG`,
  `TestInheritedActivityDetailAndRelationDeletion`, `TestMgmtAPI`,
  `TestSyntheticSecretsNotExposedViaProfilesAPI`,
  `TestConversationBatchDeleteReportsMissing`,
  `TestConversationPatchReturnsPinState`.

Each failure was checked against the clean baseline (§5). None is a capture,
attribution, lease, blob or citation assertion. The suite is **not** green.


## 5. Baseline regression comparison

Clean baseline materialized with `git archive HEAD` into
`gate-a-baseline-1.6\tree`; separate fresh databases for each side; same Go and
PostgreSQL versions. Full detail:
`IRONBOUND_GATE_A_PHASE_1_6_BASELINE_REGRESSION.md`.

- Reproduced on the clean baseline: `TestGraphOverviewExpandsAssociatedCompanyScope`
  (alone and parallel), `TestCoreTaskLifecyclePG` and
  `TestInheritedActivityDetailAndRelationDeletion` (parallel shared DB).
- Intermittent on both: `TestTaskMetadataPatchReturnsRenameAndPin`.
- Environment-dependent baseline-only: `TestResolveChatAgentHonoursConversationProfile`.
- Not reproduced: `TestMgmtAPI`, `TestSyntheticSecretsNotExposedViaProfilesAPI`,
  `TestConversationPatchReturnsPinState`.
- `TestConversationBatchDeleteReportsMissing` appeared only in the full-suite run;
  it was not part of the seven-test comparison set and is classified
  **INCONCLUSIVE** (shared-DB suite; no Gate A code path involved).
- **Reproduced only on Gate A: none.**

Cause: the test harness runs packages in parallel against one mutable
PostgreSQL database. Proposed isolation (per-package DB) is documented; no
application behavior was changed and no test was removed.

## 6. Excluded capture paths (formal Gate A scope restriction)

Browser/MCP capture (Chromium via `--proxy-server`) cannot carry proxy
credentials and is therefore recorded **unowned**. It is excluded from agent
traffic attribution. Evidence: `TestUnownedCaptureIsOperatorOnlyAndUncitable`
(agent search/read denied, no citation possible, operator path allowed).
Operator-global raw access remains a separate explicit surface.

## 7. Remaining limitations

- **Race validation not executed** (blocking for PASS). CI workflow added,
  not executed.
- No distributed PG/SQLite atomicity; the read lease is not a cross-store
  transaction. A crash between stores has no durable side effect (read-only),
  but it is not one atomic commit.
- Theoretical activity-scan deadlock between different row orders; PG aborts
  one side and the read fails closed.
- Browser/MCP traffic is unattributed by design.
- Capability registry is in-memory; restart reissues capabilities (ownership
  persists).
- Archive/restore does not preserve ownership; restored exchanges are
  operator-only until cited.
- The full suite is not green due to pre-existing shared-DB tests.
- Bearer capability exposure through the worker environment is inherent to
  proxy userinfo; it is not logged or serialized elsewhere.

## 8. Final Gate A decision

```
trusted_evidence_provenance        = PASS
cross_task_confidentiality         = PASS
trusted_capture_attribution        = PASS
bootstrap_recovery                 = PASS
ownership_vs_citation_separation   = PASS
identifier_safety                  = PASS
cross_store_read_consistency       = PASS (lease, no distributed atomicity)
archive_ownership_policy           = PASS (unowned / operator-only)
browser_mcp_attribution            = EXCLUDED (operator-only, documented)
capability_security                = PASS
proxy_credential_handling          = PASS
concurrency_tests                  = PASS
race_validation                    = BLOCKED (not executed)
baseline_regression                = VERIFIED (no Gate A-only failure)
full_regression                    = PARTIAL (pre-existing shared-DB failures)
overall_gate_a                     = PARTIAL
production_ready                   = false
```

**Gate A = PARTIAL.** It is not declared PASS because race validation did not
execute. If the Linux race workflow (or an equivalent local race run) passes,
Gate A can be re-decided. **ARTEX is not production-ready.**

## 9. Git and data integrity

- HEAD `8f37c3af38f1ff22a87e009a8500579b4f338c7f`, branch `work/ironbound-gate-a`.
- No commit, push, merge, tag, release or GitHub modification.
- No `reset --hard`, `clean` or destructive checkout.
- Backups preserved (see the final chat response).
- Databases used: `artex_gate_a_15_p15`, `artex_gate_a_16_baseline`,
  `artex_gate_a_16_current`, `artex_gate_a_16_full`. None was deleted or
  reused from an earlier phase.

## 10. Evidence files

- `reports/IRONBOUND_GATE_A_PHASE_1_6_SOURCE_AUDIT.md`
- `reports/IRONBOUND_GATE_A_PHASE_1_6_CAPABILITY_SECURITY.md`
- `reports/IRONBOUND_GATE_A_PHASE_1_6_ARCHIVE_POLICY.md`
- `reports/IRONBOUND_GATE_A_PHASE_1_6_RACE_VALIDATION.md`
- `reports/IRONBOUND_GATE_A_PHASE_1_6_BASELINE_REGRESSION.md`
- `reports/IRONBOUND_GATE_A_PHASE_1_6_SECURITY_TEST_MATRIX.md`
- `reports/IRONBOUND_GATE_A_PHASE_1_6_FINAL_REPORT.md`
- `reports/IRONBOUND_GATE_A_PHASE_1_6_RESULTS.json`
