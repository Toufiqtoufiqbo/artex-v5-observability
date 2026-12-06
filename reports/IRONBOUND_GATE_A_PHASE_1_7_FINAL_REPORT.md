# ARTEX OPERATION IRONBOUND 1.7 — GATE A FINAL REPORT

**Scope:** Gate A closure only. Baseline
`8f37c3af38f1ff22a87e009a8500579b4f338c7f`, root tree
`b28fed0c48c4f053387293ace098691cd4c7bad1`, branch
`work/ironbound-gate-a`. Local `127.0.0.1` only. No production, no third-party
target, no real secrets, no raw traffic, no commit/push/merge/tag/release, no
destructive Git command, no production database.

## 1. Executive summary

Phase 1.7 completed the final Gate A verification:

- build, vet, formatting, and all isolated Gate A security tests pass;
- the baseline/current regression matrix is settled: the only deterministic
  failure is pre-existing, and the shared-suite failures are the same
  environmental database/Windows-cleanup artifacts on both sides;
- capture-capability exposure was audited across environment, child processes,
  HTTP errors, logs, diagnostics, telemetry, serialization, and temp files;
- two real revocation paths (archive and delete) were tested at the actual
  capture proxy, and keep-alive revocation was fixed and reproduced;
- a credential-echo defect in the capture-proxy parse error was fixed and
  regression-tested;
- the race detector could not be executed locally (no C compiler, no WSL
  distribution, no container runtime), and the CI workflow has not run.

**Gate A decision: `PARTIAL`.** Every checked Gate A security criterion has
passing evidence. The mandatory race validation is `BLOCKED` /
`NOT_EXECUTED`, so a PASS would be false.

## 2. Changes made in Phase 1.7

Only these files differ from the pre-1.7 backup:

| File | Change |
|---|---|
| `traffic/capture.go` | `captureMu`; serialized issue/revoke with fail-closed publication order |
| `traffic/traffic.go` | per-connection stores the capability token; re-resolves at response time; invalid presented credential clears attribution |
| `agent/egress_policy.go` | malformed capture-proxy error no longer echoes the credential |
| `traffic/capture_ownership_test.go` | keep-alive revocation, concurrent issue/revoke, 407 credential test, historical-owner assertion |
| `agent/capture_proxy_test.go` | credential-redaction regression test |
| `server/capture_lifecycle_test.go` | archive and delete revocation through the real proxy/API |
| `.github/workflows/gate-a-race.yml` | `contents: read`; Phase 1.7 status comment |

No application behavior outside Gate A capture attribution changed. No test was
deleted, skipped, or suppressed.

## 3. Verification results

### 3.1 Build and static checks

| Check | Result |
|---|---|
| `go build ./...` | PASS, exit 0, 8.39 s |
| `go vet ./...` | PASS, exit 0, 2.95 s |
| `gofmt -l` on changed files | clean |
| `git diff --check` | no whitespace errors |

### 3.2 Isolated Gate A security matrix

| Run | Tests | Pass | Fail |
|---|---|---|---|
| `./traffic` | 23 | 23 | 0 |
| `./db` | 4 | 4 | 0 |
| `./server` (includes lifecycle) | 15 | 15 | 0 |
| lifecycle recheck | 2 | 2 | 0 |

Total: 42 unique security tests, 0 failures. Full `./traffic` package also
passed (`15.612 s`).

### 3.3 Full suite

`go test ./... -count=1` on `artex_gate_a_17_full`: exit 1, 179.91 s. 19
packages passed, 1 has no tests, 2 failed:

- `TestGraphOverviewExpandsAssociatedCompanyScope` — pre-existing deterministic
  failure (baseline 6/6, current 6/6).
- `TestCoreTaskLifecyclePG` — pre-existing shared-database failure (passes 6/6
  isolated on both sides; fails on both shared runs).
- `TestSyntheticSecretsNotExposedViaProfilesAPI` — Windows `TempDir` cleanup
  race; passes 6/6 isolated on both sides, same cleanup class on baseline.

No Gate A capture/ownership/revocation assertion failed.

### 3.4 Regression classification

| Test | Classification |
|---|---|
| `TestGraphOverviewExpandsAssociatedCompanyScope` | `PRE_EXISTING_REPRODUCED` |
| `TestCoreTaskLifecyclePG` | `PRE_EXISTING_REPRODUCED` |
| `TestMgmtAPI` | `ENVIRONMENT_DEPENDENT` |
| `TestSyntheticSecretsNotExposedViaProfilesAPI` | `ENVIRONMENT_DEPENDENT` |
| `TestTaskMetadataPatchReturnsRenameAndPin` | `ENVIRONMENT_DEPENDENT` |
| `TestConversationBatchDeleteReportsMissing` | `ENVIRONMENT_DEPENDENT` |
| `TestConversationPatchReturnsPinState` | `ENVIRONMENT_DEPENDENT` |
| `TestInheritedActivityDetailAndRelationDeletion` | `NOT_REPRODUCED` |

No `CURRENT_BRANCH_ONLY`, no `INCONCLUSIVE`.

### 3.5 Lifecycle revocation

- Archive: active capture owned; after archive, reuse of the pre-revoke proxy
  URL returns 407, writes 0 exchanges, 0 ownership.
- Delete: same through the real authenticated delete handler.
- Keep-alive: after revoke, the same connection records new traffic unowned;
  historical owner remains unchanged.
- Restart: historical ownership survives; the in-memory registry is fresh;
  unknown/stale credentials fail closed.
- Restore: restored exchanges are unowned and not readable through a task.

### 3.6 Capability exposure

Audited and closed: parse-error echo, 407 body echo, logs/diagnostics/telemetry/
serialization/temp files. Residuals documented: intentional delivery to the
task's own bash/HTTP tools, same-user OS process inspection, and the raw
operator upstream proxy logged at `server/manager.go:457` (not a capture
capability).

### 3.7 Race validation

| Item | State |
|---|---|
| Local `-race` | BLOCKED: `-race requires cgo`; no gcc/clang/cc/zig/tcc |
| WSL / Docker / Podman | unavailable |
| Workflow defined | yes, YAML valid, 5-package matrix |
| Workflow executed | **NO / NOT_EXECUTED** |
| Race passed | **NO** |

No CI success is claimed. A workflow file is not a race run.

## 4. Gate A criteria

| Criterion | Evidence | Decision |
|---|---|---|
| Task-scoped capture attribution from trusted task id | source audit, bootstrap/ownership tests | PASS |
| No model-supplied task id / header / host trust | source audit, model-supplied-id test | PASS |
| Unowned capture is operator-only, fail closed | unowned/orphan/407 tests | PASS |
| Cross-task traffic read isolation | scoped read, blob, search, citation tests | PASS |
| Revocation on archive/delete, including open connections | lifecycle and keep-alive tests | PASS |
| Capability not exposed in errors/logs/diagnostics/telemetry/API/temp | exposure audit and tests | PASS (documented residuals) |
| No regression introduced by Gate A | baseline/current 6x matrix and shared runs | PASS (no branch-only regression) |
| Build, vet, security matrix | exit 0, 42/42 | PASS |
| Full suite | 3 classified pre-existing/environmental failures | NOT GREEN, non-blocking for Gate A scope |
| Race detector actually run and pass | no compiler/runtime; CI not run | **BLOCKED** |
| No commit/push/tag/release; no secrets | Git state, backup, audit | PASS |

## 5. Gate decision

```
GATE_A = PARTIAL
```

The only reason is the mandatory race validation. If the assignment treats
ordinary full-suite failures as a Gate A blocker, the decision is also PARTIAL
for that reason; these failures are pre-existing/environmental, not Gate A
defects.

To move to PASS:

1. Run `.github/workflows/gate-a-race.yml` (or an equivalent Linux + cgo run)
   against this exact tree.
2. Preserve passing `go test -race` output for `traffic`, `db`, `evidence`,
   `agent`, and `server`.
3. Re-run the full suite if a green full-suite run is required, using isolated
   databases per package to remove the known shared-DB artifacts.
4. Update this report and `IRONBOUND_GATE_A_PHASE_1_7_RESULTS.json`; do not mark
   PASS before that.

## 6. Workspace and evidence

- Branch/HEAD/root tree verified:
  `work/ironbound-gate-a` / `8f37c3af...` / `b28fed0c...`.
- 90 uncommitted status entries (28 modified, 62 untracked; includes the eight
  Phase 1.7 report files); no commit made.
- Pre-1.7 backup `gate-a-phase-1.7-backup`: 1,331 files, 21,481,134 bytes;
  SHA-256 manifest at
  `C:\Users\Rahim\AppData\Local\Temp\opencode\gate-a-1.7-backup-manifest.sha256`.
- Test databases: `artex_gate_a_17_b01..b08`, `c01..c08`, `baseline`,
  `baseline2`, `current`, `current2`, `security`, `full`.

Primary evidence directories:

- `gate-a-1.7-build`
- `gate-a-1.7-regression`
- `gate-a-1.7-shared`
- `gate-a-1.7-security`
- `gate-a-1.7-full`
- `gate-a-1.7-race`

Companion reports: `SECURITY_TEST_MATRIX`, `BASELINE_REGRESSION`,
`CAPABILITY_SECURITY`, `SOURCE_AUDIT`, `ARCHIVE_POLICY`, `RACE_VALIDATION`, and
`RESULTS.json` (all with prefix `IRONBOUND_GATE_A_PHASE_1_7_`).
