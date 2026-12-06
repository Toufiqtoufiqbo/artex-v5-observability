# ARTEX OPERATION IRONBOUND 1.4 — CROSS-STORE CONSISTENCY & TASK-SCOPED SEARCH — FINAL

**Language:** Arabic summary in the chat; this report is the technical record.
**Scope:** Gate A only. Local `127.0.0.1` only. No production, no third-party
target, no secrets, no raw traffic. No commit/push/merge/tag/release, no
destructive git. Baseline `8f37c3af38f1ff22a87e009a8500579b4f338c7f`, root tree
`b28fed0c48c4f053387293ace098691cd4c7bad1`, branch `work/ironbound-gate-a`.

## 1. Headline

Phase 1.4 closes the two mechanical defects it targeted:

- **cross-store read consistency** — a PG transaction locks the task and its
  citing activity rows `FOR SHARE`, enumerates the exact authorized id set, and
  only then lets traffic read SQLite under `wmu.RLock`; commit happens only after
  a successful read;
- **task-scoped search before pagination** — the authorized id set is applied in
  SQL via a per-connection temp table before `COUNT/LIMIT/OFFSET`, with stable
  `ts DESC, id DESC` ordering and a real `total`.

It also hardens citation semantics: only successful `traffic_search` structured
output can authorize an id. `tool_use`, error results, other tools, and free-text
echoes are rejected.

**However, Gate A remains `PARTIAL`, not `PASS`:**

1. **Bootstrap is a closed loop.** Search can only cite ids already in scope, so
   a fresh task’s scope can never become non-empty. Confidentiality is preserved,
   but the agent discovery workflow is non-functional for fresh tasks. A future
   phase needs capture-time attribution or a trusted grant.
2. **No cross-store atomicity.** The lease is not a distributed transaction.
3. **`-race` is BLOCKED** (no gcc/cgo in this environment).
4. **The full suite is not green** due to pre-existing shared-DB/flaky tests.

**Not production-ready.**

## 2. Baseline and workspace

- Official baseline `8f37c3af…`, root tree `b28fed0c…`.
- `HEAD == 8f37c3af…`; branch `work/ironbound-gate-a`; baseline is an ancestor.
- Workspace: `C:\Users\Rahim\AppData\Local\Temp\opencode\obs-repo-ironbound-gate-a`.
- Fresh database: `artex_gate_a_14_p14`
  (`postgres://artex@127.0.0.1:55432/artex_gate_a_14_p14?sslmode=disable`).
  No prior database reused, deleted, or migrated. No production DB.
- Backups preserved: `gate-a-1.4-backup`, `gate-a-1.3-backup`,
  `gate-a-1.3-enforced-backup`, `gate-a-1.1-backup`, `obs-repo`,
  `obs-repo-ironbound`, `obs-repo-ironbound-offline`,
  `obs-repo-ironbound-baseline`, `obs-repo-ironbound-online-recovery`,
  `wt-dedup`, `ironbound-backup`.

## 3. Changes applied (Phase 1.4 only)

Twelve files differ from `gate-a-1.4-backup`:

**Code / tests**
- `db/activity_evidence.go` — structured citation parser; `traffic_search` only;
  `AuthorizedTrafficIDs(Tx)`; `FOR SHARE` on citing rows.
- `db/activity_evidence_test.go` — exact/local/authoritative citation tests.
- `db/activity_evidence_tx_test.go` — same-tx visibility and rollback.
- `evidence/provenance_test.go` — fixtures cite through `traffic_search`.
- `server/finding_traffic_test.go` — fixtures cite through `traffic_search`.
- `server/manager.go` — `scopedTrafficRead` lease; `HostTools` installs it.
- `traffic/traffic.go` — `ScopedRead`/`withScopedLease`, `wmu.RWMutex`,
  `queryScoped` temp-table scope, blob hash verification, scoped tool paths.
- `traffic/archive.go` — read-only export takes `RLock` (staging/import stay
  exclusive).
- `traffic/evidence.go` — read-only evidence snapshot takes `RLock`.

**New tests**
- `traffic/scoped_search_test.go`
- `traffic/lease_blob_test.go`
- `server/traffic_lease_test.go`

No historical whole-file replacement; only targeted edits. No import of
`feat/coverage-dedupe`; no Gate B/C/D/E/F.

## 4. Forbidden scope untouched

Verified byte-identical to the pre-1.4 backup:

- `db/schema.sql`
- `db/task_scope.go`
- `agent/oracle_api.go`
- `server/server.go`
- `intercept/`
- `.github/` (CI)

Also unchanged: `defaultJudgeFailAction`, scrub behavior, scope-expansion, DNS
pinning, `agent/oracle_api.go`, and all Gate B/C/D/E/F code. No migration, no
`task_id` column in `traffic.ExchangeMeta`.

## 5. Cross-store consistency design

Detailed record: `IRONBOUND_GATE_A_CROSS_STORE_CONSISTENCY.md`.

Sequence per read:

```
trusted task id from context (agent.RunInfo; never model args)
  → BEGIN PG tx
  → SELECT exploration_id FROM tasks WHERE id=$1 FOR SHARE
  → db.AuthorizedTrafficIDsTx(activity … FOR SHARE)
  → traffic.wmu.RLock
  → SQLite read transaction
  → traffic.wmu.RUnlock
  → COMMIT PG (only on success) / ROLLBACK on error or cancel
```

Lock order: **PG task → PG activity → traffic wmu → SQLite**. Writers
(`record`, `DeleteHost`, `DeleteAll`, archive import/staging) take traffic
`Lock` then SQLite and never take a PG lock. Task deletion/archive takes the PG
task row first and then activity. No traffic → PG edge exists.

Guarantees:

- authorization cannot be withdrawn by a concurrent task/activity delete while
  bytes are read (`FOR SHARE` blocks it);
- a concurrent host/blob delete cannot remove the bytes during the read
  (`wmu.RLock` blocks `Lock`);
- a read error, denial, or cancellation rolls back and releases all locks;
- a tampered blob fails SHA-256 verification before any bytes are returned.

Non-guarantees:

- no distributed atomicity between PG and SQLite; a crash between the SQLite
  read and PG commit has no durable side effect because both are read-only, but
  it is still not a single atomic commit;
- no cross-store snapshot: new captures/citations are not part of an in-flight
  scope; they are visible on the next call;
- a theoretical deadlock remains between activity-row scans in different orders;
  PostgreSQL aborts one transaction and the read fails closed.

## 6. Task-scoped search

Detailed record: `IRONBOUND_GATE_A_TASK_SCOPED_SEARCH.md`.

- Scope source: exact ids in successful `traffic_search` JSON
  (`[{"id":…}]` or `{total,page,limit,results:[{id:…}]}`); `items` accepted.
- `queryScoped` uses a dedicated connection, `TEMP TABLE traffic_scope`, exact
  `id` join, then filters, `COUNT(*)`, and
  `ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`.
- Empty scope short-circuits before `exchanges` (no host-existence oracle).
- A page past the end returns the true total and empty `results`.
- `body_contains` FTS is scoped through
  `exchanges.rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)`.
- Operator-global access (`rawReadAuthz=false`) stays unscoped; legacy 1.3
  wiring without a lease keeps the old post-filter fallback and is not a Gate A
  claim.

### 6.1 Bootstrap closed loop (blocking)

Let `S_n` be the authorized set after `n` search results:

```
S_0 = ∅  (no trusted capture-time source)
result_n ⊆ S_n  (SQL scope join)
S_{n+1} = S_n ∪ ids(result_n) = S_n
⇒ S_n = ∅ for every n
```

A fresh task can never obtain its first citation. A restored/seeded task can
search inside its old set but cannot discover new captures. The old 1.3 matcher
was forgeable, which hid the loop; Phase 1.4 makes it explicit and fail-closed.

Safe future options (not implemented; each needs its own phase):

1. capture-time attribution via per-task proxy credentials and a traffic
   schema/migration (requires written justification);
2. a trusted operator/API grant of a host or exchange id to a task;
3. a trusted server-side handoff that writes the receiver’s citation row.

## 7. Citation hardening

`ActivityCitesTrafficID(Tx)` now requires:

- same exploration;
- `kind='tool_result'`;
- `NOT is_error`;
- `tool='traffic_search'`;
- exact id in the parsed JSON `id` field.

Rejected with tests:

- `tool_use` model input (the 1.3 forgery path);
- `traffic_get` / `HTTPRequest` / Bash output, even if it echoes an id;
- failed tool results;
- free-text mentions and prefix/suffix matches.

This prevents a target-controlled response body from minting ownership of a
predictable `unix-%04d` traffic id.

## 8. Blob integrity

- `Traffic.Blob` now opens the file, hashes its bytes, compares to the
  content-address, seeks back to 0, and only then returns it.
- `BlobRange` uses the verified `Blob`.
- Verification is cached by `(hash, size, mtime)` in a bounded map (reset at
  1024 entries), so paging a large body does not re-hash on every call.
- A tampered file fails closed; `TestBlobContentHashVerified` covers both the
  tool and `BlobRange`.
- Residual: an attacker who can rewrite a blob while preserving both size and
  mtime could satisfy the cache; this is a local-filesystem threat, outside the
  target’s remote-control model.

## 9. Tests actually run

All on `artex_gate_a_14_p14`, fresh temp dirs for SQLite:

- `go build ./...` — clean.
- `go vet ./traffic ./db ./server ./evidence` — clean.
- `go test ./traffic -count=1` — `ok` (11.3s after final formatting).
- `go test ./evidence -count=1` — `ok` (20.8s).
- `go test ./db -run '^(TestHasToolResultAnchorRequiresSameSuccessfulResult|TestActivityCitesTrafficIDIsTaskLocalAndExact|TestActivityCitesTrafficIDRejectsNonAuthoritativeRecords|TestActivityCitesTrafficIDTxSameTransaction)$' -count=1 -v`
  — 4/4 PASS.
- `go test ./server -run 'TestScopedTrafficRead|TestTaskScopedSearchEndToEnd|TestTrafficScope|TestTrafficOwnership|TestFindingWorkflow' -count=1`
  — `ok` (25.6s).
- Focused lease tests with `-v` — 4/4 PASS:
  `TestScopedTrafficReadLeaseBlocksActivityDelete`,
  `TestScopedTrafficReadRollbackReleasesLocks`,
  `TestTaskScopedSearchEndToEnd`, `TestScopedTrafficReadFailsClosed`.
- Focused search/blob tests — 7/7 PASS:
  `TestTaskScopedSearchBeforePagination`, `...StableTieOrder`,
  `...BodyFilterUsesScope`, `TestScopedBlobSharedOwnershipAndUnknownHash`,
  `TestBlobContentHashVerified`, `TestReadLeaseExcludesTrafficWriters`,
  `TestConcurrentScopedSearchesIsolated`.
- Re-ran 1.3 regressions: 4/4 traffic PASS; 3/3 server PASS.

Deterministic synchronization: channels + `started`/`release`,
`wmu.TryLock`, non-blocking `select`, `lock_timeout = '500ms'`. No `Sleep`-based
assertions.

### 9.1 Full suite

`go test ./... -count=1` → `db`, `evidence`, `traffic`, and the remaining
packages `ok`; `agent` and `server` fail on known shared-DB/flaky tests:

- `agent`: `TestGraphOverviewExpandsAssociatedCompanyScope`
  (known; also fails alone on the polluted DB).
- `server`: `TestCoreTaskLifecyclePG` (known; “expected goal nodes seeded, got 0”
  with 54 leftover tasks), `TestTaskMetadataPatchReturnsRenameAndPin`
  (known; passed alone on retry), `TestInheritedActivityDetailAndRelationDeletion`
  (TempDir cleanup raced a background worker; passed on immediate retry).

These failures are not traffic/lease assertions and are not used to claim a green
suite. Details: `IRONBOUND_GATE_A_CROSS_STORE_CONCURRENCY_TESTS.md`.

## 10. Race validation

`go test -race …` is **BLOCKED**:

```
go: -race requires cgo; enable cgo by setting CGO_ENABLED=1
cgo: C compiler "gcc" not found: exec: "gcc": executable file not found in %PATH%
```

WSL2 has no usable distribution and Docker is not installed; no CI changes were
made. No race claim is made.

## 11. Residuals / security debt

- **Bootstrap closed loop** — blocking functional gap (section 6.1).
- No cross-store atomicity; lease only.
- Theoretical activity-scan deadlock; fails closed.
- Traffic id immutability remains probabilistic (`unix-%04d`, `n%10000`,
  `INSERT OR REPLACE`).
- Blob verification cache trusts `(size, mtime)`.
- `exchangeIDsForBlob` scans `exchange_bodies` without a dedicated index.
- Full `go test ./...` is not green due to shared-DB/flaky tests.
- `-race` not run.
- The legacy no-lease search path remains output-filtered, not query-scoped;
  production uses the lease.

## 12. Preservation and Git

- All listed backups/assets preserved; none overwritten or deleted.
- No `reset --hard`, no `clean`, no destructive checkout.
- No commit, push, merge, tag, release, or GitHub modification.
- `git diff --check`: no whitespace errors (CRLF advisory only).
- `gofmt`: changed files formatted.
- No secrets or raw traffic in reports.

## 13. Gate A status

```
security_confidentiality_at_tool_layer   = PASS
cross_store_read_lease                   = PASS
task_scoped_search_before_pagination     = PASS
structured_citation_only                 = PASS
blob_hash_verification                   = PASS
cross_store_atomicity                    = NOT_RUN
search_bootstrap                         = BLOCKED
race_validation                          = BLOCKED
full_test_suite                          = PARTIAL
overall_gate_a                           = PARTIAL
production_ready                         = false
```

**Gate A is PARTIAL. Phase 1.4 does not make ARTEX production-ready.** The
security objective is preserved and the two targeted mechanical defects are
closed, but the missing trusted ownership source means the agent traffic
discovery workflow cannot function for fresh tasks. That must be addressed in a
follow-up phase before any Gate A PASS claim.

## 14. Outputs

- `reports/IRONBOUND_GATE_A_CROSS_STORE_CONSISTENCY.md`
- `reports/IRONBOUND_GATE_A_TASK_SCOPED_SEARCH.md`
- `reports/IRONBOUND_GATE_A_CROSS_STORE_CONCURRENCY_TESTS.md`
- `reports/IRONBOUND_GATE_A_PHASE_1_4_FINAL_REPORT.md`
- `reports/IRONBOUND_GATE_A_PHASE_1_4_RESULTS.json`
