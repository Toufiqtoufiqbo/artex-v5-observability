# ARTEX Phase 2.2 — Validation Report

## Starting and final SHAs

| Item | Value |
|---|---|
| Starting `main` | `9b7586459db69384f0e59a8afa6c1b037368aadc` (verified remote `main` HEAD; the expected Phase 2.1 merge is an ancestor) |
| Branch | `work/phase-2-security-hardening` |
| Audit starting head | `92b4cf09a14442e117779e27f429b8021c186aa9` (existing PR #4 work, resumed without rewrite) |
| Follow-up commits | see PR #4; the docs update cannot cite its own SHA |
| Final HEAD | recorded in PR #4 at handoff time; every claim below names its SHA |

## Environment

### Pre-audit run (recorded by the original Phase 2.2 work)

- Windows host, Go `go1.26.3 windows/amd64`, `CGO_ENABLED=0`, no local PostgreSQL.
- PostgreSQL-backed `server` tests therefore failed fast on the missing DSN (33 environmental failures); CI supplied isolated PostgreSQL 18 databases.
- `-race` was not executable without cgo.

### Independent pre-merge audit (this validation)

- Windows host, Go `go1.26.11 windows/amd64`, `CGO_ENABLED=0`, no C compiler.
- Local PostgreSQL 18.7 at `127.0.0.1:55432`:
  `postgres://artex@127.0.0.1:55432/artex_phase_2_1?sslmode=disable`.
- All fixtures remain loopback-only; no external target was contacted.

## Commands and results

### At the audit starting head `92b4cf0`

```
go vet ./...                                      # exit 0
go build ./...                                    # exit 0
go test ./... -p 1 -count=1 (with ARTEX_PG_DSN)    # PASS, all packages; server 169.681s
```

### Follow-up changes (hard-link fail-closed, dangling symlink, permission tests)

```
go test ./agent -run 'TestFsContainmentWriteBlocksHardLink' -count=1 -v
  # PASS after the correction; the new Windows test failed pre-fix with
  #   "Overwrote link.txt (5 bytes)"

go test ./traffic -run 'TestProxyGuardReauthorizesKeepAliveRequestsAfterRevocation|TestProxyGuardKeepAliveStillWorksWhileCapabilityIsLive|TestPhase22ImportArchiveWritesBlobsOwnerOnly' -count=20
  # PASS 3.823s

go test ./agent -run TestFsContainment -count=20
  # PASS 3.631s (dangling/resolvable symlink cases skip on Windows)

go test ./server -run TestPhase22ArchiveExtractionStripsGroupWorldWrite -count=1 -v
  # SKIP on Windows (Unix mode bits not observable); executes on Linux CI

go test ./traffic -run TestPhase22ImportArchiveWritesBlobsOwnerOnly -count=1 -v
  # PASS 0.17s (mode asserted only on Unix; content checked everywhere)

go vet ./...                                      # exit 0
go build ./...                                    # exit 0
go test ./... -p 1 -count=1 (final follow-up)      # PASS, all packages; server 176.105s
```

## CI

Every run below concluded **success**.

| Head | Workflow | Run | Jobs |
|---|---|---|---|
| `c7578a8` | Cross-platform validation | [47903249692](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/47903249692) | 15/15 |
| `c7578a8` | Gate A race validation | [47903256465](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/47903256465) | 5/5 |
| `c7578a8` | Cross-platform validation | [47904119207](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/47904119207) | 15/15 |
| `c7578a8` | Gate A race validation | [47904119017](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/47904119017) | 5/5 |
| `92b4cf0` (audit start) | Cross-platform validation | [47905781959](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/47905781959) | 15/15 |
| `92b4cf0` (audit start) | Gate A race validation | [47905781971](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/47905781971) | 5/5 |

On `92b4cf0`, every Ubuntu/Windows job reports
`exit=0 failing_tests=0 tempdir_cleanup_failures=0` and every race job reports
`exit=0 races=0 failing_tests=0`. The follow-up commits carry fresh CI runs on
their exact head; see PR #4 checks.

- Windows race: **not performed** by these workflows (requires cgo) — not
  claimed. Linux race matrices are the race evidence.
- No green check from an earlier commit is reused as evidence for a later head.

## Phase 2.2.1 follow-up validation

Head at start: `cfd5e53`. Follow-up commits: `69a7bcf`, `3996f20`,
`de28727`, plus the docs commit (which cannot cite itself).

Environment: Windows host, Go `go1.26.11 windows/amd64`, `CGO_ENABLED=0`, no C
compiler, PostgreSQL 18.7 at `127.0.0.1:55432`
(`postgres://artex@127.0.0.1:55432/artex_phase_2_1?sslmode=disable`).

```
go vet ./...                                      # exit 0
go build ./...                                    # exit 0
go test ./... -p 1 -count=1 (with ARTEX_PG_DSN)    # PASS, all packages; server 196.838s
go test ./agent -run TestReadBoundary -count=20    # PASS 5.733s
go test ./traffic -run '<revocation+framing>' -count=20  # PASS 11.194s
go test ./agent -count=1                           # PASS 40.102s
go test ./traffic -count=1                         # PASS 21.436s
go test ./server -run TestPhase21CaptureStoreFailureIsContained -count=3  # PASS
go test -race ...                                 # NOT RUN locally: "-race requires cgo" and no C compiler
```

One failure occurred during the follow-up and was fixed before the final
runs: `server/TestPhase21CaptureStoreFailureIsContained` failed because a
tentative shutdown sweep closed established connections on `traffic.Close()`.
The baseline (`cfd5e53`) passes the test; restoring the listener-only
shutdown semantics made it pass again (×3), and the final full suite is green.
Windows CI also failed `agent/TestReadBoundaryValidationSwapCannotEscape`
because the test validated the write target *after* swapping the victim path
(so validation itself refused the now-escaping link on the CI temp path).
`1658e16` validates read and write targets before the swap, which is the
TOCTOU window the test is meant to pin. The known pre-existing flake
`agent/TestSQLiBooleanNonDeterministicBodyDoesNotConfirm` did not occur in the
final run.

### CI on the Phase 2.2.1 head

| Workflow | Run | Jobs |
|---|---|---|
| Cross-platform validation | [48051535032](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/48051535032) | 15/15 success |
| Gate A race validation | [48051535280](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/48051535280) | 5/5 success |

All 20 checks on `1658e16` concluded success (Linux matrix, Windows matrix,
Linux race matrix). The docs commit is markdown-only; its run is recorded in
PR #4.

Windows `-race` is not performed (requires cgo) and is not claimed.

## Skips and known failures

- Windows host: `TestFsContainmentWriteRejectsDanglingSymlinkEscape`,
  `TestFsContainmentWriteAllowsResolvableSymlinkInside` and the Unix-mode
  archive assertion skip because this host cannot create symlinks or expose
  Unix mode bits. The Linux CI job executes them.
- `TestPhase212ArchiveCrashChild`, `TestPhase212ServerProcessChild` and
  `TestPhase21ProcessChild` skip in the parent by design; parent tests run the
  subprocesses.
- **Pre-existing flake (not introduced by this PR):**
  `agent/TestSQLiBooleanNonDeterministicBodyDoesNotConfirm` failed in two
  full-package runs and passed 20× in isolation. The fixture varies response
  bodies only by `time.Now()`, which on Windows can repeat across rapid
  requests, making three samples look reproducible and letting the oracle
  confirm a non-deterministic target. Repeating the single test 200×
  reproduced the failure. The test file is not modified by this PR; the
  `agent` package passes on its own (`PASS 39.635s`). It remains an open
  pre-existing test-determinism defect.
