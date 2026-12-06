# ARTEX OPERATION IRONBOUND 1.4 — CROSS-STORE CONCURRENCY TESTS

**Scope:** Gate A / Phase 1.4, local only. Fresh database
`artex_gate_a_14_p14` (`postgres://artex@127.0.0.1:55432/...`). No production,
no prior database reused, no database deleted. Tests use temporary directories
for the SQLite traffic store. No raw traffic or secrets are recorded here.

## 1. What “deterministic” means in these tests

Every cross-store test synchronizes on explicit channels instead of `Sleep`:

1. a goroutine starts the lease/read and signals `started`;
2. the main goroutine performs the conflicting operation with a bounded lock
   timeout;
3. a non-blocking `select` proves the conflicting operation did not complete;
4. the holder is released and the test verifies the operation completes.

PG lock waits use `SET LOCAL lock_timeout = '500ms'` or a connection-level
`lock_timeout`, so a missing lock fails fast instead of hanging the suite.
SQLite writer exclusion is proven with `TryLock`, not timing.

## 2. Test inventory and result

### 2.1 PG ownership and citation semantics (`db`)

| Test | Proves | Result |
|---|---|---|
| `TestActivityCitesTrafficIDIsTaskLocalAndExact` | Another task's structured search does not cite an id for this task; exact ids, not prefixes; failed/non-search/`tool_use` rows never cite | PASS |
| `TestActivityCitesTrafficIDRejectsNonAuthoritativeRecords` | `tool_use`, `traffic_get` results, `HTTPRequest` results, failed results, and free-text mentions cannot authorize a predictable id | PASS |
| `TestActivityCitesTrafficIDTxSameTransaction` | `ActivityCitesTrafficIDTx`/`AuthorizedTrafficIDsTx` see uncommitted rows in the same PG tx; rollback removes them for a separate connection | PASS |
| `TestHasToolResultAnchorRequiresSameSuccessfulResult` | Two facts must occur in one successful tool result; a failed result is not evidence | PASS |

Command (actual): `go test ./db -run 'TestActivityCites|TestAuthorizedTraffic|TestHasToolResultAnchor' -count=1`
→ `ok github.com/Autumn-27/artex/db`.

### 2.2 Traffic store lease, blobs, and isolated scopes (`traffic`)

| Test | Proves | Result |
|---|---|---|
| `TestReadLeaseExcludesTrafficWriters` | While `withReadLease` holds `RLock`, `wmu.TryLock` fails; `DeleteHost` does not complete; after release it deletes exactly the row | PASS |
| `TestScopedBlobSharedOwnershipAndUnknownHash` | A blob referenced by one owned exchange is readable; no owned reference and an unknown hash are denied identically; empty scope denies | PASS |
| `TestBlobContentHashVerified` | An authentic blob is served; a tampered file is rejected by both the tool and `BlobRange` | PASS |
| `TestConcurrentScopedSearchesIsolated` | Eight concurrent tasks with different scopes each see exactly their own row; per-connection temp tables do not bleed | PASS |
| `TestTaskScopedSearchBeforePagination` | Scope is applied before `COUNT/LIMIT/OFFSET`; page 0/1/2 are dense and stable; total is the authorized total; empty scope is indistinguishable from “no traffic” | PASS |
| `TestTaskScopedSearchStableTieOrder` | Equal `ts` rows are ordered by `id DESC`; three pages of size 1 visit each row exactly once | PASS |
| `TestTaskScopedSearchBodyFilterUsesScope` | An unauthorized body match cannot make a page non-empty or change the total | PASS |

Command (actual): `go test ./traffic -count=1` → `ok github.com/Autumn-27/artex/traffic`
(13.0s). The focused run of the seven tests above also passed.

### 2.3 Server lease and end-to-end tools (`server`)

| Test | Proves | Result |
|---|---|---|
| `TestScopedTrafficReadLeaseBlocksActivityDelete` | While the lease holds `FOR SHARE` on the task and citing activity, a 500 ms-timeout `DELETE` of the citation fails; after release/commit it succeeds | PASS |
| `TestScopedTrafficReadRollbackReleasesLocks` | A read error propagates and rolls back; a 500 ms-timeout delete after rollback succeeds; a cancelled context fails closed | PASS |
| `TestTaskScopedSearchEndToEnd` | Real `HostTools` + `agent.RunInfo` task context: task A pages its two cited ids with correct totals, task B sees none, uncited raw read denied, cited raw read succeeds | PASS |
| `TestScopedTrafficReadFailsClosed` | Missing/empty/non-numeric/unknown task ids fail before any SQLite read | PASS |

Command (actual): `go test ./server -run 'TestScopedTrafficRead|TestTaskScopedSearchEndToEnd|TestTrafficScope|TestTrafficOwnership|TestFindingWorkflow' -count=1`
→ `ok github.com/Autumn-27/artex/server` (25.6s). The four lease tests were also
run with `-v`; all four reported `PASS`.

### 2.4 Existing 1.3 regressions re-run on the new DB

- `TestCrossTaskTrafficConfidentiality` — PASS
- `TestOperatorGlobalRawReadsUnaffected` — PASS
- `TestRawReadAuthorizedFailClosed` — PASS
- `TestTrafficTaskIDFromContextTrusted` — PASS
- `TestTrafficScopeEndToEndCrossTask` — PASS
- `TestTrafficOwnershipVerifierIsolation` — PASS
- `TestFindingWorkflowReporterBindsBeforeWritingReport` — PASS

## 3. Failure-path table

| Failure | Observed behavior |
|---|---|
| No trusted task id | `ErrTrafficNotAuthorized` before any store access |
| Task row missing | `ErrTrafficNotAuthorized` |
| Task row with `exploration_id <= 0` | `ErrTrafficNotAuthorized` |
| Empty authorized set | `traffic_search` returns “no matching traffic”; `traffic_get`/`traffic_blob` deny |
| Foreign id | Same uniform denial as unknown id |
| Unknown blob hash | Same uniform denial as a foreign hash |
| Read error / cancellation | PG tx rolls back; traffic `RLock` releases |
| Tampered blob | Hash mismatch error; no bytes returned |
| Concurrent activity delete | Blocks on `FOR SHARE`; cannot invalidate an in-flight read |
| Concurrent host/blob delete | Blocks on `wmu.Lock` for the duration of the read lease |

## 4. Full-suite status (not a Gate A claim)

`go test ./... -count=1` was run on `artex_gate_a_14_p14` (packages run in
parallel against one shared database). Result:

- `agent` — FAIL: `TestGraphOverviewExpandsAssociatedCompanyScope` (known
  shared-DB/flaky; also fails alone on this polluted DB).
- `server` — FAIL: `TestCoreTaskLifecyclePG` (known shared-DB/flaky;
  “expected goal nodes seeded, got 0” with 54 leftover tasks reloaded),
  `TestTaskMetadataPatchReturnsRenameAndPin` (known; passed alone on retry), and
  `TestInheritedActivityDetailAndRelationDeletion` (TempDir cleanup raced a
  background worker; failed once, passed immediately on retry).
- `db` — ok. `evidence` — ok. `traffic` — ok. The remaining packages — ok.

The full-suite failures are not caused by the Phase 1.4 diff and are not used to
claim a green suite. The Phase 1.4 packages and their targeted tests pass in
isolation (sections 2.1–2.4). A truly clean full-suite run would need a separate
disposable database per package/test, which is outside this phase’s single
`artex_gate_a_14_p14` database mandate.

## 5. Race detector

Command (actual):

```
go test -race ./traffic -run TestReadLeaseExcludesTrafficWriters -count=1
go: -race requires cgo; enable cgo by setting CGO_ENABLED=1
```

With `CGO_ENABLED=1`:

```
cgo: C compiler "gcc" not found: exec: "gcc": executable file not found in %PATH%
FAIL github.com/Autumn-27/artex/traffic [build failed]
```

`race_validation = BLOCKED`. No race-detector claim is made. WSL2 has no usable
distribution and Docker is not installed in this environment; no CI changes were
made.

## 6. Verdict

`cross_store_concurrency_tests = PASS` (deterministic)
`race_validation = BLOCKED`
`full_test_suite = PARTIAL` (pre-existing shared-DB failures)
