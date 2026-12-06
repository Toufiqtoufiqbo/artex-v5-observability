# ARTEX OPERATION IRONBOUND 1.6 — SECURITY TEST MATRIX

**Scope:** Gate A finalization. Database:
`artex_gate_a_16_current` (`postgres://artex@127.0.0.1:55432/...`), SQLite in
per-test temp dirs. Synthetic traffic only. Full log:
`C:\Users\Rahim\AppData\Local\Temp\opencode\gate-a-1.6-security-matrix.log`.

All commands below were actually run. `-v` was used so each test's PASS/FAIL is
recorded; the log is preserved.

## 1. Traffic package (exit code 0)

Command:

```
ARTEX_PG_DSN=…/artex_gate_a_16_current go test ./traffic -run 'TestCapture|TestExchangeIdentity|TestConcurrentRecord|TestArchiveRestore|TestModelSupplied|TestCrossTaskTrafficConfidentiality|TestScopedBlob|TestBlobContentHash|TestReadLeaseExcludes|TestTaskScopedSearch|TestConcurrentScopedSearches|TestOperatorGlobalRawReads' -count=1 -v
```

| Test | Threat model | Expected | Actual |
|---|---|---|---|
| `TestCaptureBootstrapFirstExchange` | fresh task cannot see anything; forged `X-Task-ID`; credential forwarded to target | first capture discoverable by owner only; forged headers ignored; no credential at target | PASS |
| `TestCaptureHttpsConnectAttributionAndRestart` | CONNECT inner request inherits identity; restart | owner persists after restart; other task denied | PASS |
| `TestCaptureWithoutTaskCapabilityIsOrphaned` | process-token capture | recorded unowned; agent denied; operator allowed | PASS |
| `TestCaptureInvalidCapabilityFailsClosed` | invalid credential | 407, target not reached, nothing recorded | PASS |
| `TestCaptureCapabilityLifecycle` | capability reuse/cross-task/revocation | distinct per task; revoke is local; reissue changes secret; unknown rejected | PASS |
| `TestCaptureOwnershipAuthorizesBlob` | blob of an owned exchange | owner can read; non-owner denied | PASS |
| `TestConcurrentCaptureIsolation` | identical URL captured concurrently by two tasks | distinct owners, no crossover | PASS |
| `TestConcurrentRecordUniqueIDsAndOwnershipRollback` | concurrent writes; ownership write fails | 40 distinct ids; failed ownership rolls back exchange | PASS |
| `TestExchangeIdentityCollisionSafety` | duplicate id insertion; second owner | duplicate rejected; original preserved; second owner rejected | PASS |
| `TestArchiveRestoreLeavesExchangesUnowned` | tampered archive mints ownership | no ownership; agent denied; operator allowed; re-import idempotent | PASS |
| `TestModelSuppliedTaskIDIgnored` | model passes `task_id`/`taskID` args | trusted context still decides | PASS |
| `TestCrossTaskTrafficConfidentiality` | cross-task read/search/blob/concurrency | all denied uniformly; owner allowed | PASS |
| `TestOperatorGlobalRawReadsUnaffected` | operator path accidentally scoped | operator global read works | PASS |
| `TestScopedBlobSharedOwnershipAndUnknownHash` | shared blob / unknown hash | allowed with one owned ref; unknown and unauth identical | PASS |
| `TestBlobContentHashVerified` | tampered blob | rejected by tool and `BlobRange` | PASS |
| `TestReadLeaseExcludesTrafficWriters` | writer during read lease | `TryLock` fails; delete waits; then succeeds | PASS |
| `TestConcurrentScopedSearchesIsolated` | 8 concurrent scopes | each sees only its own row (temp table per connection) | PASS |
| `TestTaskScopedSearchBeforePagination` | scope after pagination | dense stable pages; true total; empty scope indistinguishable | PASS |
| `TestTaskScopedSearchStableTieOrder` | equal timestamps | `id DESC`; no duplicates/skips | PASS |
| `TestTaskScopedSearchBodyFilterUsesScope` | global FTS leak | unauthorized body match cannot affect page or total | PASS |

## 2. DB citation semantics (exit code 0)

Command: `go test ./db -run 'TestActivityCites|TestAuthorizedTraffic|TestHasToolResultAnchor' -count=1 -v`

| Test | Threat model | Expected | Actual |
|---|---|---|---|
| `TestActivityCitesTrafficIDIsTaskLocalAndExact` | other task's search; prefix match | only same exploration, exact id | PASS |
| `TestActivityCitesTrafficIDRejectsNonAuthoritativeRecords` | `tool_use`, `traffic_get`, `HTTPRequest`, failed results, free text | all rejected | PASS |
| `TestActivityCitesTrafficIDTxSameTransaction` | uncommitted row visibility / rollback | same tx sees it; rollback removes it | PASS |
| `TestHasToolResultAnchorRequiresSameSuccessfulResult` | anchors split across results | rejected | PASS |

## 3. Server package (exit code 0)

Command: `go test ./server -run 'TestCaptureOwnership|TestUnownedCapture|TestScopedTrafficRead|TestTaskScopedSearchEndToEnd|TestTrafficScope|TestTrafficOwnership|TestFindingWorkflow|TestCrossTaskTrafficConfidentiality|TestOperatorGlobalRawReadsUnaffected|TestRawReadAuthorizedFailClosed|TestHTTPProxyTransport' -count=1 -v`

| Test | Threat model | Expected | Actual |
|---|---|---|---|
| `TestCaptureOwnershipBootstrapsSearchAndKeepsCitationSeparate` | bootstrap vs citation conflation | first capture discoverable; ownership not a citation; structured citation required | PASS |
| `TestUnownedCaptureIsOperatorOnlyAndUncitable` | browser/MCP unowned traffic | agent search/read denied; no citation; operator read allowed | PASS |
| `TestScopedTrafficReadLeaseBlocksActivityDelete` | citation deleted mid-read | delete blocks on `FOR SHARE` | PASS |
| `TestScopedTrafficReadLeaseBlocksTaskDelete` | task deleted mid-read | delete blocks on `FOR SHARE` | PASS |
| `TestScopedTrafficReadRollbackReleasesLocks` | read error / cancellation | rollback releases locks; no content | PASS |
| `TestScopedTrafficReadFailsClosed` | missing/malformed/unknown task | denied before SQLite | PASS |
| `TestTaskScopedSearchEndToEnd` | cross-task search/read | A pages its ids; B sees none; uncited read denied | PASS |
| `TestTrafficScopeEndToEndCrossTask` | cross-task scope | isolated | PASS |
| `TestTrafficOwnershipVerifierIsolation` | verifier isolation | per-task only | PASS |
| `TestFindingWorkflow*` | finding binding order | binds before writing report | PASS |
| `TestHTTPProxyTransportNormalizesProxyURL` | proxy URL normalization | no `http://http://` | PASS |

## 4. Matrix summary

- Traffic security tests: 19 PASS, 0 FAIL.
- DB citation tests: 4 PASS, 0 FAIL.
- Server security tests: 13 PASS, 0 FAIL.
- No security test was skipped in these runs.
- The negative tests required by §13 are covered as follows: forged task id
  (model args and headers), invalid/reused capability, guessed traffic id,
  direct foreign exchange request, blob-only-for-A, cite A's id, ownership as
  citation, unowned browser traffic, archive-forged ownership, duplicate id
  overwrite, ownership-write failure, authorization DB failure
  (`TestScopedTrafficReadFailsClosed`), task deleted during read, concurrent
  identical URLs. The "authorization database becomes unavailable" case is
  covered by a missing/unreachable task row and by cancellation, not by
  killing PostgreSQL mid-test.
