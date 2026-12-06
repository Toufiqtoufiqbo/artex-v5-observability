# ARTEX OPERATION IRONBOUND 1.5 — BOOTSTRAP & ISOLATION TESTS

**Scope:** Gate A only. Local PostgreSQL `artex_gate_a_15_p15`
(`postgres://artex@127.0.0.1:55432/...`), SQLite in per-test temp dirs.
Synthetic traffic only. No production, no secrets.

## 1. How the tests exercise the real path

- `traffic/capture_ownership_test.go` starts the real recording proxy, sends
  real HTTP/HTTPS requests through the authenticated gate with a per-task
  capability, then calls the real `traffic_search` / `traffic_get` /
  `traffic_blob` tools under a scoped lease. Exchanges are never seeded by hand
  in the bootstrap/isolation tests.
- `server/capture_bootstrap_test.go` uses the real server, PostgreSQL lease and
  `HostTools`; the exchange and its ownership row are seeded directly because
  the actual capture path is already proven end to end in the traffic package.
- Concurrency is synchronized with channels and `sync.WaitGroup`; no test uses
  a timing sleep to establish a property.

## 2. Required cases → evidence

### Bootstrap

| # | Case | Test | Result |
|---|---|---|---|
| 1 | New task starts with zero authorized ids | `TestCaptureBootstrapFirstExchange` (pre-capture search total 0) | PASS |
| 2 | Task A generates its first HTTP exchange | same (real proxy request) | PASS |
| 3 | Recorded with trusted ownership for A | same (`captureOwner == 501`) | PASS |
| 4 | A discovers it without a prior citation | same (search total 1, exact id) | PASS |
| 5 | A retrieves its own request/response | same (`traffic_get`) | PASS |
| 6 | A cites it through structured `traffic_search` output | `TestCaptureOwnershipBootstrapsSearchAndKeepsCitationSeparate` (structured activity row exactly as the tool writes it) | PASS |
| 7 | Cited exchange binds to A's finding | same (`ActivityCitesTrafficID` true after citation) + existing finding workflow tests | PASS |

### Cross-task isolation

| # | Case | Test | Result |
|---|---|---|---|
| 8 | B cannot discover A's exchange | `TestCaptureBootstrapFirstExchange`, `TestCaptureOwnershipBootstrapsSearchAndKeepsCitationSeparate` | PASS |
| 9 | B cannot read A's raw traffic | same | PASS |
| 10 | B cannot read A's blobs | `TestCaptureOwnershipAuthorizesBlob`, `TestScopedBlobSharedOwnershipAndUnknownHash` | PASS |
| 11 | B cannot bind A's traffic | `TestCaptureOwnershipBootstrapsSearchAndKeepsCitationSeparate` (B's exploration cites nothing) | PASS |
| 12 | Identical host/method/path/status does not cross ownership | `TestConcurrentCaptureIsolation` (both tasks request the same URL concurrently) | PASS |
| 13 | Forged model task id cannot change ownership | no code path consults tool arguments; `TestCaptureBootstrapFirstExchange` sends forged task headers | PASS |
| 14 | Forged external header cannot change ownership | same (`X-Task-ID`, `X-Artex-Task-ID`, `X-Exploration-ID` = 999; owner stays 501) | PASS |
| 15 | Missing capture context creates no agent-readable ownership | `TestCaptureWithoutTaskCapabilityIsOrphaned` | PASS |
| 16 | Operator-global access only through the explicit path | same (task denied, operator read succeeds only with `rawReadAuthz` off) + `TestOperatorGlobalRawReadsUnaffected` | PASS |

### Concurrency and failure

| # | Case | Test | Result |
|---|---|---|---|
| 17 | Two tasks capture concurrently without crossover | `TestConcurrentCaptureIsolation` | PASS |
| 18 | Concurrent sessions cannot reuse each other's capability | `TestCaptureCapabilityLifecycle` (distinct tokens per task) | PASS |
| 19 | Concurrent writes cannot overwrite ids | `TestConcurrentRecordUniqueIDsAndOwnershipRollback` (40 concurrent records, 40 distinct ids) | PASS |
| 20 | Concurrent first-search remains isolated | `TestConcurrentCaptureIsolation` (per-task searches after concurrent capture) | PASS |
| 21 | Ownership survives process restart | `TestCaptureHttpsConnectAttributionAndRestart` | PASS |
| 22 | Invalid credentials fail closed | `TestCaptureInvalidCapabilityFailsClosed` (407, target not reached, nothing recorded) | PASS |
| 23 | Cancellation does not leak a capability | `TestCaptureCapabilityLifecycle` (revoke invalidates only that task) + 1.4 lease cancellation test | PASS |
| 24 | Ownership persistence failure creates no access | `TestConcurrentRecordUniqueIDsAndOwnershipRollback` (ownership table unavailable ⇒ exchange rolled back) | PASS |

### Evidence integrity

| # | Case | Test | Result |
|---|---|---|---|
| 25 | Ownership alone does not satisfy citation | `TestCaptureOwnershipBootstrapsSearchAndKeepsCitationSeparate` | PASS |
| 26 | Valid structured citation permits same-task binding | same | PASS |
| 27 | Foreign-task citations rejected | existing `db` citation tests (task-local) | PASS |
| 28 | Malformed activity cannot manufacture ownership | ownership lives in a separate SQLite table written only by the recorder; existing citation rejection tests | PASS |
| 29 | Textual echoes cannot create ownership | `TestActivityCitesTrafficIDRejectsNonAuthoritativeRecords` (1.4) | PASS |
| 30 | Existing provenance/lease/blob tests keep passing | full `traffic`, full `evidence`, targeted `server`, `db` citation tests | PASS |

## 3. Actual commands and results

Environment: `ARTEX_PG_DSN=postgres://artex@127.0.0.1:55432/artex_gate_a_15_p15?sslmode=disable`.

```
go build ./...                                             → PASS
go vet ./traffic ./agent ./db ./server ./evidence           → PASS
go test ./traffic -run 'TestCapture|TestExchangeIdentity|TestConcurrentRecord' -count=1
  → ok github.com/Autumn-27/artex/traffic (1.286s), 8/8 PASS
go test ./traffic -count=1                                  → ok (13.705s)
go test ./evidence -count=1                                 → ok (22.252s)
go test ./db -run 'TestActivityCites|TestAuthorizedTraffic|TestHasToolResultAnchor' -count=1
  → ok
go test ./server -run 'TestCaptureOwnership|TestScopedTrafficRead|TestTaskScopedSearchEndToEnd|
  TestTrafficScope|TestTrafficOwnership|TestFindingWorkflow|TestCrossTaskTrafficConfidentiality|
  TestOperatorGlobalRawReadsUnaffected|TestRawReadAuthorizedFailClosed|TestHTTPProxyTransport' -count=1
  → ok (6.332s)
```

`go test ./agent` fails only on the known shared-DB/flaky
`TestGraphOverviewExpandsAssociatedCompanyScope` (`task scope missing: <nil>`),
documented as a pre-existing failure in Phase 1.4. It is not a capture or
attribution assertion.

## 4. What is not covered

- Browser MCP traffic: Chromium cannot present proxy credentials, so it is
  unattributed by design (operator-only). No test claims otherwise.
- The full agent loop (model → tool call → activity row) is not simulated; the
  structured citation row is inserted exactly as the runtime writes it.
- `-race` is BLOCKED in this environment (no gcc/cgo; no WSL distribution; no
  Docker), so concurrency is proven deterministically, not by the race
  detector.
