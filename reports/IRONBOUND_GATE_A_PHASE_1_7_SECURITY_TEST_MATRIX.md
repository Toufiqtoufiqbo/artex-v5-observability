# ARTEX OPERATION IRONBOUND 1.7 — SECURITY TEST MATRIX

**Scope:** Gate A closure. Baseline
`8f37c3af38f1ff22a87e009a8500579b4f338c7f`, branch
`work/ironbound-gate-a`, Windows/amd64, Go `go1.26.11`, PostgreSQL 18.7 on
`127.0.0.1:55432`. No commit/push/merge/tag/release.

## 1. Build and static checks

| Check | Command | Exit | Time | Log |
|---|---|---|---|---|
| Build | `go build ./...` | 0 | 8.39 s | `gate-a-1.7-build\build.log`, `exit.txt` |
| Vet | `go vet ./...` | 0 | 2.95 s | `gate-a-1.7-build\vet.log`, `exit.txt` |
| Format | `gofmt -l` on the seven changed files | 0 | — | no files listed |
| Whitespace | `git diff --check` | 0 | — | CRLF advisory warnings only |

## 2. Gate A security matrix

Database: `artex_gate_a_17_security`.

| Run | Package | Tests | Pass | Fail | Exit | Wall time | Log |
|---|---|---|---|---|---|---|---|
| security-traffic | `./traffic` | 23 | 23 | 0 | 0 | 6.67 s | `gate-a-1.7-security\traffic.log` |
| security-db | `./db` | 4 | 4 | 0 | 0 | 4.57 s | `gate-a-1.7-security\db.log` |
| security-server (includes lifecycle) | `./server` | 15 | 15 | 0 | 0 | 13.0 s | `gate-a-1.7-security\server.log` |
| lifecycle recheck | `./server` | 2 | 2 | 0 | 0 | 1.55 s | `gate-a-1.7-security\lifecycle.log` |

Total: 42 unique security tests, 0 failures. `summary.tsv` and `matrix.csv`
record the same run.

The traffic subset covers capture ownership, HTTPS/CONNECT attribution,
restart, invalid/orphaned capabilities, concurrent isolation, keep-alive
revocation, concurrent issue/revoke, credential redaction, blob authorization,
unique exchange ids, scoped search, read leases, model-supplied task ids, and
operator-global reads. The db subset covers evidence citations and authorized
traffic. The server subset covers ownership bootstrap, unowned/operator-only
capture, scoped reads/search, finding workflow, cross-task confidentiality, raw
read fail-closed, HTTP proxy transport, and the new archive/delete revocation
tests.

The full `./traffic` package was also run separately after the fixes:

```
ok  github.com/Autumn-27/artex/traffic  15.612s
```

Log: `gate-a-1.7-traffic-full.log`.

## 3. Full suite

Command:

```
ARTEX_PG_DSN=postgres://artex@127.0.0.1:55432/artex_gate_a_17_full?sslmode=disable
go test ./... -count=1
```

Result: **exit 1**, 179.91 s wall. 22 package lines: 19 `ok`, 1 `[no test
files]`, 2 `FAIL`.

| Package | Result | Time |
|---|---|---|
| `agent` | FAIL | 46.04 s |
| `server` | FAIL | 155.24 s |
| `db` | ok | 94.48 s |
| `evidence` | ok | 113.33 s |
| `traffic` | ok | 20.96 s |
| other 14 packages | ok | — |

Failing tests:

| Test | Message | Classification |
|---|---|---|
| `TestGraphOverviewExpandsAssociatedCompanyScope` | `task scope missing: <nil>` | `PRE_EXISTING_REPRODUCED` |
| `TestCoreTaskLifecyclePG` | `expected goal nodes seeded, got 0` | `PRE_EXISTING_REPRODUCED` (shared DB) |
| `TestSyntheticSecretsNotExposedViaProfilesAPI` | `TempDir RemoveAll cleanup: ... not empty` | `ENVIRONMENT_DEPENDENT` |

These are the same failure classes seen on the clean baseline. No product
assertion involving Gate A capture, ownership, search, citation, or revocation
failed. The full-suite database is shared across packages by design, so this run
is not used as the Gate A security result; the isolated matrix above is.

Log: `gate-a-1.7-full\full.log`, exit: `gate-a-1.7-full\exit.txt`.

## 4. Shared-database cross-check

Four `go test ./agent ./server -count=1` runs on fresh databases:

| Run | Exit | Failing tests |
|---|---|---|
| baseline shared-1 | 1 | GraphOverview, CoreTaskLifecyclePG, SyntheticSecrets, ConversationBatchDelete |
| baseline shared-2 | 1 | GraphOverview, CoreTaskLifecyclePG, AuthStatus, TaskMetadataPatch, ConversationPatch |
| current shared-1 | 1 | GraphOverview, CoreTaskLifecyclePG, MgmtAPI, TaskCategoryBatchRoute, TaskMetadataPatch |
| current shared-2 | 1 | GraphOverview, CoreTaskLifecyclePG, SyntheticSecrets, TaskMetadataPatch, ConversationPatch |

This confirms the failures are scheduling/cleanup artifacts shared by both
sides, not Gate A regressions. Details and classification are in
`IRONBOUND_GATE_A_PHASE_1_7_BASELINE_REGRESSION.md`.

## 5. Security matrix result

- Functional Gate A security tests: **PASS** (42/42).
- Build/vet/format: **PASS**.
- Full suite: **not green**, with only pre-existing/environmental failures
  classified above.
- Race detector: **BLOCKED / NOT_EXECUTED** (see race report).

Gate A decision remains **PARTIAL** because race validation is mandatory and
unexecuted. No test result in this matrix is claimed as race validation.
