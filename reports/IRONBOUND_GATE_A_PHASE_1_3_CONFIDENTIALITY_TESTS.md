# OPERATION IRONBOUND 1.3 — CONFIDENTIALITY TESTS (actual results)

All results below were produced by real commands on the working tree. No
invented numbers.

## traffic-layer unit + end-to-end (`traffic/`)
Command: `go test ./traffic -run 'CrossTaskTrafficConfidentiality|OperatorGlobalRawReadsUnaffected|RawReadAuthorizedFailClosed' -count=1 -v`
```
--- PASS: TestCrossTaskTrafficConfidentiality
--- PASS: TestOperatorGlobalRawReadsUnaffected
--- PASS: TestRawReadAuthorizedFailClosed
ok  github.com/Autumn-27/artex/traffic
```
`TestCrossTaskTrafficConfidentiality` seeds two exchanges (`owned`, `foreign`),
installs a verifier where task `1` owns only `owned`, and proves:
- `traffic_get(owned)` by task 1 → returns its body; `traffic_get(foreign)` by
  task 1 → uniform denial, no foreign body; task 2 reading `owned` → denial;
  unknown id and missing trusted task → denial.
- `traffic_search` by task 1 → only `owned`; by task 2 → no rows; without a
  trusted task → denial.
- `blobReadAuthorized`: owned blob allowed; foreign/unknown/cross-task blob
  denied.
- 48 concurrent `traffic_get` calls alternating owned/foreign/cross-task: every
  call's allow/deny matches expectation (per-call context isolation; no shared
  current-task state).

Command: `go test ./traffic -count=1`
```
ok  github.com/Autumn-27/artex/traffic
```

## Server glue + PG ledger (`server/`)
Command: `go test ./server -run 'TestTrafficScopeEndToEndCrossTask|TestTrafficOwnershipVerifierIsolation' -count=1 -v`
```
--- PASS: TestTrafficScopeEndToEndCrossTask
--- PASS: TestTrafficOwnershipVerifierIsolation
ok  github.com/Autumn-27/artex/server
```
`TestTrafficScopeEndToEndCrossTask` creates two distinct tasks, cites one traffic
id to each exploration, takes the real `Manager.HostTools()` tools, and proves:
task A reads `packet-a` but is denied `packet-b` (no body leak); task B reads
`packet-b` but is denied `packet-a`; a call with no `RunInfo` fails closed.
`TestTrafficOwnershipVerifierIsolation` proves the PG-backed verifier owns only
ids cited in the task's exploration and denies uncited / empty-task ids.

Command: `go test ./server -run 'TestFindingWorkflowReporterBindsBeforeWritingReport|TestFindingWorkflowAutoHintToPlannerAndSetting' -count=1`
```
ok  github.com/Autumn-27/artex/server
```
The reporter workflow test now runs with the same trusted `RunInfo` production
provides; it inspects its own packets and binds them successfully.

## Preserved Gate A / 1.1 evidence tests
`go test ./evidence ./db` was run on the isolated DB (see RESULTS.json); results
are recorded there. `TestActivityCitesTrafficIDTxSameTransaction` and the
cross-task binding tests remain in place.

## Honest limits
- `-race` cannot run on this host (no cgo/gcc): RACE_VALIDATION = BLOCKED. The
  concurrency test above is deterministic but not a race-detector run.
- `traffic_search` is output-filtered, not query-scoped; pagination completeness
  is PARTIAL (confidentiality holds).

STATUS: `cross_task_confidentiality_tests=PASS`,
`concurrent_context_isolation=PASS`, `race_validation=BLOCKED`.
