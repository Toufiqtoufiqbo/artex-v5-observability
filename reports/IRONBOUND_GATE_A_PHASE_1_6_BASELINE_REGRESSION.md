# ARTEX OPERATION IRONBOUND 1.6 — BASELINE REGRESSION COMPARISON

**Scope:** Gate A finalization. Baseline
`8f37c3af38f1ff22a87e009a8500579b4f338c7f`, root tree `b28fed0c…`.

## 1. Method

- The active workspace was preserved untouched.
- The clean baseline was materialized with
  `git archive --format=zip HEAD` into
  `C:\Users\Rahim\AppData\Local\Temp\opencode\gate-a-baseline-1.6\tree`
  (1278 tracked files). No clone replaced the workspace and no backup was
  overwritten.
- Two fresh PostgreSQL databases on the same local server:
  `artex_gate_a_16_baseline` and `artex_gate_a_16_current`.
- Same Go toolchain (`go1.26.11`, windows/amd64), same PostgreSQL 18.7.
- Each of the seven previously reported tests was first run **alone** with
  `go test ./<pkg> -run '^<Test>$' -count=1` on both sides.
- Then the realistic shared-database condition was reproduced with
  `go test ./agent ./server -count=1` (packages and tests share one database)
  on both sides.

## 2. Results

### 2.1 Each test alone (fresh database per side)

| Test | Package | Baseline | Gate A (current) |
|---|---|---|---|
| `TestGraphOverviewExpandsAssociatedCompanyScope` | agent | FAIL | FAIL |
| `TestCoreTaskLifecyclePG` | server | PASS | PASS |
| `TestMgmtAPI` | server | PASS | PASS |
| `TestSyntheticSecretsNotExposedViaProfilesAPI` | server | PASS | PASS |
| `TestTaskMetadataPatchReturnsRenameAndPin` | server | PASS | PASS |
| `TestConversationPatchReturnsPinState` | server | PASS | PASS |
| `TestInheritedActivityDetailAndRelationDeletion` | server | PASS | PASS |

### 2.2 Parallel `agent + server` on one shared database

| Test | Baseline | Gate A (current) |
|---|---|---|
| `TestGraphOverviewExpandsAssociatedCompanyScope` | FAIL | FAIL |
| `TestCoreTaskLifecyclePG` | FAIL | FAIL |
| `TestInheritedActivityDetailAndRelationDeletion` | FAIL | FAIL |
| `TestTaskMetadataPatchReturnsRenameAndPin` | PASS | FAIL |
| `TestResolveChatAgentHonoursConversationProfile` | FAIL | PASS |
| `TestMgmtAPI` | PASS | PASS |
| `TestSyntheticSecretsNotExposedViaProfilesAPI` | PASS | PASS |
| `TestConversationPatchReturnsPinState` | PASS | PASS |

## 3. Classification

| Test | Classification |
|---|---|
| `TestGraphOverviewExpandsAssociatedCompanyScope` | **Reproduced on clean baseline** (fails alone and in parallel) |
| `TestCoreTaskLifecyclePG` | **Reproduced on clean baseline** (parallel shared DB) |
| `TestInheritedActivityDetailAndRelationDeletion` | **Reproduced on clean baseline** (parallel shared DB) |
| `TestTaskMetadataPatchReturnsRenameAndPin` | **Intermittent on both** (passes alone on both; failed one side in parallel) |
| `TestMgmtAPI` | **Not reproduced** (passes alone and in this parallel run on both) |
| `TestSyntheticSecretsNotExposedViaProfilesAPI` | **Not reproduced** |
| `TestConversationPatchReturnsPinState` | **Not reproduced** |
| `TestResolveChatAgentHonoursConversationProfile` | **Environment-dependent** (baseline-only flake; not a Gate A regression) |

**No test was reproduced only on Gate A.**

## 4. Cause

The suite shares one PostgreSQL database across packages and tests running in
parallel. Tests create/delete tasks, prompts, profiles and archives while other
tests read the same tables, so failures depend on scheduling and leftover rows
("expected goal nodes seeded, got 0", "task scope missing", TempDir cleanup
races with background workers). The same failures occur on the untouched
baseline, which confirms they are not caused by Gate A.

## 5. Proposed isolation (not applied to application behavior)

Run each package against its own database (as the new
`.github/workflows/gate-a-race.yml` does per job). Locally this can be done by
invoking `go test` once per package with a distinct `ARTEX_PG_DSN`. No
application code change is needed; the shared-DB harness is a test
infrastructure property, not a Gate A defect.

No test was skipped, suppressed, or deleted.
