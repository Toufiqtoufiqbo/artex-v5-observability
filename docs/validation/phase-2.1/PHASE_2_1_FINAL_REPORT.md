# Phase 2.1 Final Report

## Baseline and commits

| Item | Value |
|---|---|
| Baseline (`main`) | `545b3b48c697bc2017f11e0afb6cd52d40076270` (Phase 2.0 merge) |
| Branch | `work/phase-2-e2e-recovery` |
| Worktree | isolated worktree `gate-a-2.1-worktree`, clean at start |
| Implementation commit | `e7481dee91ec8491654a9d0768e326401d4bd887` (parent `545b3b48`) |
| Code commit tree | `622f60e2d5d4c7a8f3aafef6cb2bbd1e798f6b99` |
| This report | added by an evidence-only follow-up commit; it changes no code or tests |

## Files changed in the implementation commit

- `server/phase_2_1_integration_test.go` (new, 504 lines)
- `.github/workflows/phase-2-cross-platform.yml` (push filter also covers `work/phase-2-e2e-recovery`)
- `docs/validation/phase-2.1/PHASE_2_1_ARCHITECTURE_MAP.md`
- `docs/validation/phase-2.1/PHASE_2_1_TEST_PLAN.md`
- `docs/validation/phase-2.1/PHASE_2_1_FAILURE_INJECTION_REPORT.md`

No production source file was changed.

## Implemented scenarios

| Scenario | Test | Result (local Windows, PG 18) |
|---|---|---|
| A lifecycle + evidence + archive | `TestPhase21LifecycleCaptureEvidenceArchive` | PASS |
| B concurrent task isolation | `TestPhase21ConcurrentTaskCaptureIsolation` | PASS |
| C server reconstruction and worker shutdown | `TestPhase21ServerReconstructionCycles` | PASS |
| D traffic-store failure | `TestPhase21CaptureStoreFailureIsContained` | PASS |
| E evidence/ownership across traffic-store reopen | `TestPhase21EvidenceOwnershipSurvivesStoreReopen` | PASS |

Exact command:

```bash
ARTEX_PG_DSN=postgres://artex@127.0.0.1:55432/artex_phase_2_1?sslmode=disable \
  go test ./server -run '^TestPhase21' -count=1 -v -timeout 15m
# ok github.com/Autumn-27/artex/server 5.522s, 5/5 PASS
```

Full packages (Windows, no `-race`): `go test ./agent` exit 0 (54.9s),
`go test ./server` exit 0 (68.2s).

## CI results

Push run for `e7481de`:
[47710197702](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/47710197702)

| Matrix | traffic | db | evidence | agent | server |
|---|---|---|---|---|---|
| Ubuntu | PASS | PASS | PASS | PASS | PASS |
| Windows | PASS | PASS | PASS | PASS | PASS |
| Ubuntu `-race` | PASS | PASS | PASS | PASS | PASS |

15/15 jobs success. Every job summary reports `exit=0` and
`failing_tests=0`; the Windows/Linux jobs report
`tempdir_cleanup_failures=0`; the race jobs report `races=0`.

The pull_request run on the merge ref is linked from the PR.

## Failure injection outcomes

- Forced traffic-store close under concurrent capture: requests fail safely,
  no panic or hang, the store reopens, `PRAGMA integrity_check` = `ok`, and no
  ownership/body rows reference missing exchanges. PASS.
- PostgreSQL connection loss, worker crash, process kill, proxy startup
  failure, interrupted archive: **NOT VERIFIED** (not deterministically
  injectable in this environment).

## PostgreSQL deadlock investigation

`TestBlackboardToolsReadDirectSources` was run 50 times sequentially on an
isolated database (`-count=50`, exit 0, 59.5 s) while the PostgreSQL log was
captured: **0 occurrences of `40P01` / `deadlock detected`**. The single
historical observation occurred during a full parallel Windows suite before
the Phase 2.0 shutdown fixes, when server workers could outlive their package.
It is not claimed fixed; it remains an unresolved risk with these conditions
recorded. If it recurs, capture `pg_stat_activity`, the `deadlock detected`
detail from the PostgreSQL log, and the full test log.

## Production defects and fixes

None found. The integration scenarios exercised the existing lifecycle,
isolation, persistence and recovery paths without exposing a production
defect.

## Known limitations and unresolved risks

- Windows `-race` is not available (requires cgo); race validation runs on
  Linux only.
- Job logs and artifact downloads require GitHub authentication; verification
  used public check-run annotations and artifact metadata.
- The deadlock observation is unreproduced, not resolved.
- Crash/process-kill recovery and database connection loss are not verified.
- The workspace TOCTOU and hard-link residuals remain as documented earlier.

## Release-readiness assessment

The five integration scenarios pass, cross-platform CI is green for Linux,
Windows and Linux `-race` at the implementation commit, and no security
guarantee was weakened. The unverified failure-injection cases and the
unreproduced deadlock prevent calling the milestone fully complete with all
acceptance criteria demonstrated.
