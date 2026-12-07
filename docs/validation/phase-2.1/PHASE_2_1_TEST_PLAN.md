# Phase 2.1 Test Plan

Target commit: `545b3b48c697bc2017f11e0afb6cd52d40076270`
Branch: `work/phase-2-e2e-recovery`
Environment: Windows host + local PostgreSQL 18, Linux/Windows/Race CI via
`.github/workflows/phase-2-cross-platform.yml`.

The tests below drive real server wiring (Manager, recording proxy, PostgreSQL,
evidence store, archive worker). Where a scenario cannot be exercised
deterministically in-process, it is marked NOT VERIFIED rather than mocked.

| Scenario | Test | Covers |
|---|---|---|
| A | `TestPhase21LifecycleCaptureEvidenceArchive` | task create -> real proxy capture -> ownership -> citation -> evidence record -> read back -> archive -> capability revoked |
| B | `TestPhase21ConcurrentTaskCaptureIsolation` | two tasks capturing concurrently; per-exchange ownership; cross-task tool denial |
| C | `TestPhase21ServerReconstructionCycles` | repeated server start/cancel/join with persisted task; temp tree removable each cycle; task state stable |
| D | `TestPhase21CaptureStoreFailureIsContained` | forced traffic-store close during concurrent capture; no panic/hang; reopened store integrity check; ownership/exchange consistency |
| E | `TestPhase21EvidenceOwnershipSurvivesStoreReopen` | traffic ownership + evidence binding identity stable across store reopen |
| Deadlock | `TestBlackboardToolsReadDirectSources` repeated under load | reproduce or document SQLSTATE 40P01 |

Not deterministically injectable in-process and therefore NOT VERIFIED:
process kill mid-write, PostgreSQL connection loss, OS-level crash during archive.

Existing Phase 2.0 regression tests remain in force (shutdown ordering,
`TestServerShutdownStopsWorkersAndTempDirs`, the five-package race matrix).
