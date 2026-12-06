# ARTEX OPERATION IRONBOUND 1.7 — BASELINE REGRESSION COMPARISON

**Scope:** Gate A closure. Baseline
`8f37c3af38f1ff22a87e009a8500579b4f338c7f`, root tree
`b28fed0c48c4f053387293ace098691cd4c7bad1`, branch `work/ironbound-gate-a`.
No commit/push/merge/tag/release.

## 1. Method

- The active workspace was preserved untouched.
- A clean baseline tree was materialized with `git archive HEAD` into
  `C:\Users\Rahim\AppData\Local\Temp\opencode\gate-a-baseline-1.7\tree`
  (1278 tracked files).
- Each test was run **alone** 6 independent times on each side, with a separate
  fresh PostgreSQL database per test per side:
  `artex_gate_a_17_b01..b08` (baseline) and `artex_gate_a_17_c01..c08`
  (current).
- The realistic shared-database condition was then run twice per side with
  `go test ./agent ./server -count=1` on fresh databases
  (`artex_gate_a_17_baseline`, `..._baseline2`, `..._current`,
  `..._current2`).
- The full suite was run once with
  `ARTEX_PG_DSN=.../artex_gate_a_17_full` and `go test ./... -count=1`.
- Same Go toolchain (`go1.26.11`, windows/amd64) and PostgreSQL 18.7 on both
  sides.

No test was skipped, suppressed, or deleted.

## 2. Results — each test alone, 6 attempts per side

| # | Test | Package | Baseline | Current | Classification |
|---|---|---|---|---|---|
| 1 | `TestGraphOverviewExpandsAssociatedCompanyScope` | agent | FAIL 6/6 | FAIL 6/6 | `PRE_EXISTING_REPRODUCED` |
| 2 | `TestCoreTaskLifecyclePG` | server | PASS 6/6 | PASS 6/6 | `PRE_EXISTING_REPRODUCED` (shared-DB condition only) |
| 3 | `TestMgmtAPI` | server | PASS 6/6 | PASS 6/6 | `ENVIRONMENT_DEPENDENT` |
| 4 | `TestSyntheticSecretsNotExposedViaProfilesAPI` | server | PASS 6/6 | PASS 6/6 | `ENVIRONMENT_DEPENDENT` |
| 5 | `TestTaskMetadataPatchReturnsRenameAndPin` | server | PASS 6/6 | PASS 6/6 | `ENVIRONMENT_DEPENDENT` |
| 6 | `TestConversationBatchDeleteReportsMissing` | server | PASS 6/6 | PASS 6/6 | `ENVIRONMENT_DEPENDENT` |
| 7 | `TestConversationPatchReturnsPinState` | server | PASS 6/6 | PASS 6/6 | `ENVIRONMENT_DEPENDENT` |
| 8 | `TestInheritedActivityDetailAndRelationDeletion` | server | PASS 6/6 | PASS 6/6 | `NOT_REPRODUCED` |

The only deterministic isolated failure is the agent graph test, and it fails
identically on the untouched baseline:

```
blackboard_inheritance_test.go:87: task scope missing: <nil>
```

## 3. Results — shared database runs

Two runs per side, fresh database each time. Only failing tests are listed.

| Run | Side | Failing tests |
|---|---|---|
| shared-1 | baseline | GraphOverview, CoreTaskLifecyclePG, SyntheticSecrets, ConversationBatchDelete |
| shared-2 | baseline | GraphOverview, CoreTaskLifecyclePG, AuthStatusDoesNotExposeSecrets, TaskMetadataPatch, ConversationPatch |
| shared-1 | current | GraphOverview, CoreTaskLifecyclePG, MgmtAPI, TaskCategoryBatchRoute, TaskMetadataPatch |
| shared-2 | current | GraphOverview, CoreTaskLifecyclePG, SyntheticSecrets, TaskMetadataPatch, ConversationPatch |
| full suite | current | GraphOverview, CoreTaskLifecyclePG, SyntheticSecrets |

Failure messages fall into exactly two classes:

1. **Shared-database assertion interference**
   - `blackboard_inheritance_test.go:87: task scope missing: <nil>`
   - `core_test.go:88: expected goal nodes seeded, got 0`
2. **Windows `TempDir` cleanup race**
   - `testing.go:1464: TempDir RemoveAll cleanup: unlinkat ...: The directory is
     not empty.`

The cleanup class is not deterministic: it moves between tests and occurs on
both sides. In the same baseline that passed `TaskMetadataPatch` and
`ConversationPatch` alone 6/6, baseline shared-2 failed both only in cleanup.
`AuthStatusDoesNotExposeSecrets` failed the same way on baseline. The current
side shows the same behavior for `MgmtAPI` and `TaskCategoryBatchRoute`.

## 4. Classification

| Test | Classification | Evidence |
|---|---|---|
| `TestGraphOverviewExpandsAssociatedCompanyScope` | `PRE_EXISTING_REPRODUCED` | deterministic FAIL 6/6 both isolated; fails every shared run on both |
| `TestCoreTaskLifecyclePG` | `PRE_EXISTING_REPRODUCED` | PASS 6/6 isolated both; shared-DB assertion fails on baseline and current |
| `TestMgmtAPI` | `ENVIRONMENT_DEPENDENT` | PASS 6/6 isolated both; one cleanup-only shared failure on current; same class on baseline |
| `TestSyntheticSecretsNotExposedViaProfilesAPI` | `ENVIRONMENT_DEPENDENT` | PASS 6/6 isolated both; cleanup-only on baseline shared-1, current full, current shared-2 |
| `TestTaskMetadataPatchReturnsRenameAndPin` | `ENVIRONMENT_DEPENDENT` | PASS 6/6 isolated both; cleanup-only on baseline shared-2, current shared-1/2 |
| `TestConversationBatchDeleteReportsMissing` | `ENVIRONMENT_DEPENDENT` | PASS 6/6 isolated both; cleanup-only on baseline shared-1 |
| `TestConversationPatchReturnsPinState` | `ENVIRONMENT_DEPENDENT` | PASS 6/6 isolated both; cleanup-only on baseline shared-2, current shared-2 |
| `TestInheritedActivityDetailAndRelationDeletion` | `NOT_REPRODUCED` | PASS 6/6 isolated both; passes all shared and full runs |

No test was classified `CURRENT_BRANCH_ONLY` or `INCONCLUSIVE`. The two
incidental cleanup failures (`AuthStatusDoesNotExposeSecrets`,
`TaskCategoryBatchRoute`) were not part of the reported set; they are the same
environmental cleanup race and occurred on baseline/current respectively.

## 5. Cause

The suite shares one PostgreSQL database across packages and tests that run in
parallel. Tests create, delete, archive, and inspect tasks, prompts, profiles,
and archives while other tests read the same tables. The resulting failures
depend on scheduling and leftover rows. The `TempDir` cleanup failures occur
when background workers still write into a test directory after the test body
returns; on Windows, `RemoveAll` fails if the directory is non-empty.

The same failures occur on the untouched baseline. The shared-database harness
is a test-infrastructure property, not a Gate A regression.

## 6. Conclusion

- No Gate A-specific functional regression was found.
- The deterministic GraphOverview failure predates Gate A and is unchanged.
- CoreTaskLifecyclePG is a pre-existing shared-DB failure, not a product defect.
- The remaining reported tests pass in isolation on both sides; their shared-run
  failures are environmental.
- Gate A remains PARTIAL solely because race validation is blocked, not because
  of these regressions.

## 7. Evidence

- `gate-a-1.7-regression\baseline\summary.tsv` and `summary-08.tsv`
- `gate-a-1.7-regression\current\summary.tsv` and `summary-08.tsv`
- `gate-a-1.7-regression\<side>\<test>\attempt-*.log`
- `gate-a-1.7-shared\baseline.log`, `baseline2.log`, `current.log`,
  `current2.log`, `*-exit.txt`
- `gate-a-1.7-full\full.log`, `full\exit.txt`
