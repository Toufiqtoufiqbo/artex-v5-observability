# ARTEX OPERATION IRONBOUND 1.7 — RACE VALIDATION

**Scope:** Gate A closure only. Baseline
`8f37c3af38f1ff22a87e009a8500579b4f338c7f`, root tree
`b28fed0c48c4f053387293ace098691cd4c7bad1`, branch `work/ironbound-gate-a`.
No commit/push/merge/tag/release.

## 1. Requirement

Gate A may be declared PASS only when the Go race detector has actually run
against the Gate A packages and passed. A workflow definition is not a run and
must not be reported as CI success.

## 2. Local environment

| Item | Value |
|---|---|
| OS / architecture | Windows / amd64 |
| Go | `go1.26.11` |
| `CGO_ENABLED` | `0` |
| C compilers (`gcc`, `clang`, `cc`, `zig`, `tcc`) | all missing from `PATH` |
| WSL | installed command, no usable distribution (`wsl -l -v` returns usage/no distribution) |
| Docker / Podman | not installed |
| GitHub CLI (`gh`) | not installed |
| Git remote | local only; no GitHub remote |

Evidence: `C:\Users\Rahim\AppData\Local\Temp\opencode\gate-a-1.7-race\environment.txt`.

## 3. Actual attempts

All commands were run from the working tree, package `./traffic`, test
`TestConcurrentCaptureIsolation`.

| # | Command | Exit | Error |
|---|---|---|---|
| 1 | `go test -race ./traffic -run '^TestConcurrentCaptureIsolation$' -count=1` | 2 | `go: -race requires cgo; enable cgo by setting CGO_ENABLED=1` |
| 2 | `CGO_ENABLED=1 CC=gcc go test -race ...` | 1 | `cgo: C compiler "gcc" not found: exec: "gcc": executable file not found in %PATH%` |
| 3 | `CGO_ENABLED=1 CC=clang go test -race ...` | 1 | `cgo: C compiler "clang" not found: exec: "clang": executable file not found in %PATH%` |

Raw logs:

- `gate-a-1.7-race\attempt1-default.log`
- `gate-a-1.7-race\attempt2-gcc.log`
- `gate-a-1.7-race\attempt3-clang.log`
- `gate-a-1.7-race\exit.txt` (`attempt1_exit=2`, `attempt2_exit=1`,
  `attempt3_exit=1`)

No race-enabled binary was produced and no test body executed under `-race`.
Installing a compiler, WSL distribution, or container runtime was deliberately
not attempted: it would change the host and is outside the authorized scope.

## 4. CI workflow (defined, not executed)

`.github/workflows/gate-a-race.yml`:

- workflow name `Gate A race validation`, permissions `contents: read`;
- jobs: one `race` job, matrix `[traffic, db, evidence, agent, server]`,
  `ubuntu-latest`, 40-minute timeout, `fail-fast: false`;
- PostgreSQL 18 service; one isolated database per matrix package
  (`artex_race_<package>`), `CGO_ENABLED=1`;
- `go test -race ./<package> -count=1 -timeout 30m`, log preserved as an
  artifact on failure;
- triggers: `workflow_dispatch`, `pull_request`, and push to
  `work/ironbound-gate-a`.

Validation performed: YAML parses successfully; matrix and permissions read
back correctly. SHA-256 of the file:
`4953DF9B3C7C36C52B7D7EB9269DB94055CC7549390BBC9148D545E09B17C53F`.

**Execution status: NOT_EXECUTED.** The branch was not pushed, the configured
remote is not GitHub, and the assignment forbids commit/push. No workflow run
exists, so no CI result is claimed.

## 5. Verdict and Gate impact

- `RACE_VALIDATION = BLOCKED`
- `RACE_DETECTOR_EXECUTED = false`
- `RACE_DETECTOR_PASSED = false`
- `CI_RACE_RUN_EXECUTED = false`

Because race validation is a mandatory Gate A criterion and it is blocked, the
final Gate A decision cannot be PASS. It is **PARTIAL**.

Required to close it: run the workflow (or an equivalent Linux/cgo local run)
against this exact tree and preserve a passing `go test -race` result for all
five packages. Then update this report and the JSON result.
