# ARTEX OPERATION IRONBOUND 1.5 — TRUSTED CAPTURE ATTRIBUTION & BOOTSTRAP RECOVERY — FINAL

**Language:** Arabic summary in the chat; this report is the technical record.
**Scope:** Gate A only. Local `127.0.0.1` only. No production, no third-party
target, no secrets, no raw traffic in this report. No commit/push/merge/tag/
release. Baseline `8f37c3af38f1ff22a87e009a8500579b4f338c7f`, root tree
`b28fed0c48c4f053387293ace098691cd4c7bad1`, branch `work/ironbound-gate-a`.

## 1. Headline

The Phase 1.4 bootstrap deadlock is resolved by **trusted capture-time
attribution**:

- a task-bound agent receives an opaque, per-task proxy capability issued from
  the verified task record;
- the authenticated proxy gate validates it, and the recorder resolves the
  same capability to attach the task id to every exchange on that connection;
- the ownership is persisted in SQLite **in the same transaction** as the
  exchange;
- task-scoped search/read includes the task's durable ownership in the same
  pre-pagination scope, so a fresh task discovers its first capture without any
  prior `traffic_search` citation;
- structured evidence citation is unchanged and remains a separate
  requirement.

`Gate A = PARTIAL`, not PASS. The mission's own completion rule requires race
validation to succeed or Gate A to remain PARTIAL, and `-race` is blocked in
this environment (no gcc/cgo, no WSL distribution, no Docker). The remaining
residuals are listed in §11.

## 2. Baseline and workspace

- Official baseline `8f37c3af…`, root tree `b28fed0c…`.
- `HEAD == 8f37c3af…`; branch `work/ironbound-gate-a`; baseline is an ancestor.
- Workspace: `C:\Users\Rahim\AppData\Local\Temp\opencode\obs-repo-ironbound-gate-a`.
- New independent backup before editing: `gate-a-1.5-backup`.
- New isolated PostgreSQL database: `artex_gate_a_15_p15` on
  `127.0.0.1:55432`. No previous `artex_gate_a*` / `artex_ironbound*` database
  was reused, migrated or deleted.
- All earlier backups preserved: `gate-a-1.1-backup`, `gate-a-1.3-backup`,
  `gate-a-1.3-enforced-backup`, `gate-a-1.4-backup`, `gate-a-1.5-backup`,
  `obs-repo`, `obs-repo-ironbound`, `obs-repo-ironbound-offline`,
  `obs-repo-ironbound-baseline`, `obs-repo-ironbound-online-recovery`,
  `wt-dedup`, `ironbound-backup`.

## 3. Changes (Phase 1.5 only)

Ten modified files and three new files, compared with `gate-a-1.5-backup`:

**New**
- `traffic/capture.go` — capability registry, token resolution, ownership reads.
- `traffic/capture_ownership_test.go` — bootstrap/isolation/identity tests.
- `server/capture_bootstrap_test.go` — server lease + citation separation.

**Modified**
- `agent/egress_policy.go` — context-aware capture proxy resolver.
- `agent/httpclient.go` — `doHTTP` selects the proxy from the context.
- `traffic/proxy_guard.go` — accepts per-task capabilities; uniform Basic/Bearer
  extraction.
- `traffic/traffic.go` — `capture_ownership` schema; addon attribution;
  `recordFor`; unique exchange ids; ownership in scope/read; credential
  stripping.
- `server/manager.go` — `ProxyAuthAddrForTask`.
- `server/task_llm.go` — per-task capability for worker/planner/main; revocation.
- `server/server.go` — resolver installation in `syncCaptureProxy` (the only
  changed block in this file; it is a mixed file and the change is Gate A-only).
- `server/customtool.go` — the `http` tool's recording-proxy transport uses the
  task capability when the context carries one.
- `server/server_mgmt.go` — revoke on task deletion.
- `server/customtool_proxy_test.go` — updated call signature.

No historical whole-file replacement. No import of `feat/coverage-dedupe`.

## 4. Forbidden scope

Byte-identical to `gate-a-1.5-backup`: `db/schema.sql`, `db/task_scope.go`,
`agent/oracle_api.go`, `intercept/`, `.github/`. No Judge default, DNS pinning,
scope-expansion, scrubbing or CI change. No Gate B/C/D/E/F code. No migration,
no `task_id` in `traffic.ExchangeMeta`.

## 5. Trusted identity and storage

Source of capture identity: `agent.RunInfo.TaskID` from the task registry,
passed to `Manager.ProxyAuthAddrForTask` when the per-task agents are built.
The model never supplies it. Request headers and tool arguments are ignored;
`TestCaptureBootstrapFirstExchange` sends forged task headers and the owner
stays the capability's task.

Ownership store: SQLite side table

```sql
capture_ownership(exchange_id TEXT PRIMARY KEY, task_id INTEGER NOT NULL,
                  captured_at INTEGER NOT NULL, source TEXT NOT NULL)
```

written in the same transaction as the exchange. PostgreSQL keeps only the
citation ledger. This avoids a traffic → PG lock edge and the cross-store crash
window a PG ownership table would introduce. Historical exchanges have no row
and remain agent-inaccessible unless cited.

Exchange identity: `unix-<16 hex>` from crypto/rand, plain `INSERT`. The old
`unix-%04d` + `INSERT OR REPLACE` scheme could silently replace an exchange on
counter wrap or same-second restart; that would now corrupt ownership. See
`IRONBOUND_GATE_A_PHASE_1_5_TRAFFIC_IDENTITY.md`.

## 6. First-search bootstrap

`queryScoped` builds the per-connection `traffic_scope` temp table from:

1. the structured citation ids enumerated under the PG lease, and
2. `SELECT exchange_id FROM capture_ownership WHERE task_id = <trusted task>`.

Both are applied before `COUNT`, `LIMIT`, `OFFSET` and the stable
`ORDER BY ts DESC, id DESC`. `traffic_get` and `traffic_blob` accept an id when
it is cited **or** owned by the trusted task. An empty union still
short-circuits without touching `exchanges` (no host oracle).

The normal flow is preserved:

`capture attribution → task-owned search → structured search result → citation → finding binding`

Ownership is intentionally **not** accepted by `ActivityCitesTrafficID`.

## 7. Tests actually run

See `IRONBOUND_GATE_A_PHASE_1_5_BOOTSTRAP_TESTS.md` for the 30-case mapping.

```
go build ./...                                  → PASS
go vet ./traffic ./agent ./db ./server ./evidence → PASS
go test ./traffic -count=1                       → ok (13.705s)
go test ./evidence -count=1                      → ok (22.252s)
go test ./db -run 'TestActivityCites|TestAuthorizedTraffic|TestHasToolResultAnchor' -count=1 → ok
go test ./server -run 'TestCaptureOwnership|TestScopedTrafficRead|TestTaskScopedSearchEndToEnd|
  TestTrafficScope|TestTrafficOwnership|TestFindingWorkflow|TestCrossTaskTrafficConfidentiality|
  TestOperatorGlobalRawReadsUnaffected|TestRawReadAuthorizedFailClosed|TestHTTPProxyTransport' -count=1 → ok (6.332s)
```

New tests (8 in `traffic`, 1 in `server`) all PASS, including real HTTP and
HTTPS capture through the proxy, restart persistence, forged headers, invalid
capability, concurrent identical-URL capture, blob ownership, concurrent writes
and ownership-write failure rollback.

### Full suite

`go test ./... -count=1` on `artex_gate_a_15_p15` (packages share one
database):

- `db`, `evidence`, `traffic`, `benchmark`, `cmd/artex`, `config`, `enrich`,
  `guard`, `intercept`, `llmpool`, `llmrec`, `mcphttp`, `notify`, `selfupdate`,
  `sidequestion`, `telemetry` — **ok**.
- `agent` — FAIL: `TestGraphOverviewExpandsAssociatedCompanyScope`.
- `server` — FAIL: `TestCoreTaskLifecyclePG`, `TestInheritedActivityDetailAndRelationDeletion`,
  `TestMgmtAPI`, `TestSyntheticSecretsNotExposedViaProfilesAPI`,
  `TestTaskMetadataPatchReturnsRenameAndPin`, `TestConversationPatchReturnsPinState`.

All failures belong to the known shared-DB/flaky set documented in earlier
Gate A phases; none is a capture, attribution, lease or traffic assertion. They
are not used to claim a green suite. The Phase 1.5 packages and targeted tests
pass in isolation (section 7).

### Classification

- `TestGraphOverviewExpandsAssociatedCompanyScope` (agent) — **PRE_EXISTING_FAILURE**,
  already documented as shared-DB/flaky in Phase 1.4.
- `-race` — **INFRASTRUCTURE_FAILURE / BLOCKED**: `go: -race requires cgo`;
  with `CGO_ENABLED=1`: `cgo: C compiler "gcc" not found`. `wsl.exe` has no
  installed distribution and `docker` is not installed. No CI change.

## 8. Cross-store consistency

Unchanged from 1.4: the read runs inside a PG transaction holding `FOR SHARE`
on the task row and citing activity, then `wmu.RLock` on the traffic store,
then SQLite. Commit only after a successful read. This is a lease, not
distributed atomicity. Capture ownership is written atomically with the
exchange inside SQLite; there is no cross-store write on the capture path, so
no PG/SQLite partial-capture window exists for ownership.

## 9. Failure behavior

- Invalid/revoked/missing capability: 407 in required mode; nothing recorded.
- Optional mode / browser / chat: exchange recorded, no owner, agent-invisible.
- Ownership insert failure: the exchange transaction rolls back (tested).
- Task deleted: ownership rows are unreachable because the lease requires the
  task row.
- Restart: ownership persists; capabilities are reissued in memory.
- Cancellation: the traffic lease rolls back (1.4 test); capability revocation
  is explicit.

## 10. Backward compatibility

Old exchange ids remain valid opaque strings. Existing rows, bodies, blob refs,
archives and citations are untouched. No historical ownership is invented:
old exchanges stay operator-only unless structured evidence cites them.
Operator-global access remains the explicit `rawReadAuthz=false` path.

## 11. Residuals

- `-race` not run (environment).
- No distributed PG/SQLite atomicity; the lease covers reads only.
- Browser MCP (Chromium) captures are unattributed (operator-only).
- Capability registry is process memory: a crash loses capabilities, not
  ownership.
- The full suite is not green due to pre-existing shared-DB tests.
- Traffic archives do not carry ownership rows; restored exchanges are unowned
  until cited.

## 12. Preservation and Git

All backups preserved. No `reset --hard`, `clean` or destructive checkout.
No commit, push, merge, tag, release or GitHub modification.
`git diff --check`: no whitespace errors (CRLF advisory only). `gofmt` clean on
the changed files except the pre-existing comment quirk in `server/customtool.go`
(present in the backup too).

## 13. Gate A status

```
trusted_capture_identity          = PASS
capture_ownership_persisted       = PASS
capture_ownership_atomic_with_exchange = PASS (same SQLite transaction)
first_search_bootstrap            = PASS
traffic_get_task_isolation        = PASS
traffic_blob_task_isolation       = PASS
traffic_search_task_isolation     = PASS
body_contains_task_isolation      = PASS
structured_citation_still_required = PASS
traffic_id_collision_safety       = PASS
restart_persistence               = PASS
failure_handling                  = PASS
race_validation                   = BLOCKED
overall_gate_a                    = PARTIAL
production_ready                  = false
```

Gate A remains `PARTIAL` because race validation could not run; it is not
declared PASS. **ARTEX is not production-ready.**

## 14. Outputs

- `reports/IRONBOUND_GATE_A_PHASE_1_5_CAPTURE_FLOW.md`
- `reports/IRONBOUND_GATE_A_PHASE_1_5_ATTRIBUTION_DESIGN.md`
- `reports/IRONBOUND_GATE_A_PHASE_1_5_TRAFFIC_IDENTITY.md`
- `reports/IRONBOUND_GATE_A_PHASE_1_5_BOOTSTRAP_TESTS.md`
- `reports/IRONBOUND_GATE_A_PHASE_1_5_FINAL_REPORT.md`
- `reports/IRONBOUND_GATE_A_PHASE_1_5_RESULTS.json`
