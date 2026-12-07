# ARTEX Phase 2.2 — Validation Report

## Starting and final SHAs

| Item | Value |
|---|---|
| Starting `main` | `9b7586459db69384f0e59a8afa6c1b037368aadc` (verified: remote `main` HEAD, `compare` = identical) |
| Branch | `work/phase-2-security-hardening` |
| Fix commits | `fix(proxy): …`, `fix(fs): …`, `fix(security): …` (see PR) |
| Final HEAD | recorded in PR #N (head SHA at merge-review time); docs-only updates after CI carry their own fresh CI run |

## Environment (local)

- Windows host, Go `go1.26.3 windows/amd64` (extracted from official
  `go1.26.3.windows-amd64.zip`; first extraction via `Expand-Archive` was
  incomplete, re-extracted with `tar.exe` — noted because the corrupt SDK
  initially produced bogus "package not in std" vet errors).
- `CGO_ENABLED=0` locally. No C compiler → `-race` not executable locally.
- No local PostgreSQL (`ARTEX_PG_DSN` unset, no server binaries) → PostgreSQL
  dependent `server` tests fail fast on missing DSN (pre-existing contract);
  PostgreSQL evidence comes from CI jobs with isolated PG 18 databases.
- All network fixtures were loopback-only (httptest/ephemeral listeners);
  no external target was contacted. The only downloads were the Go toolchain
  and Go module dependencies.

## Commands and results (local, HEAD = last fix commit)

```
go build ./...                                    # exit 0
go vet ./...                                      # exit 0
go test ./traffic/ -count=1                       # ok (27.9s)
go test ./agent/ -run TestFsContainment -count=1  # ok (6/6 incl. new hard-link test)
go test ./server/ -run TestTaskArchive -count=1   # ok
go test ./... -p 1 -count=1                       # see below
```

Full suite (`-p 1`, serialized per PostgreSQL discipline):

- `agent`, `benchmark`, `cmd/artex`, `config`, `db`, `enrich`, `evidence`,
  `guard`, `intercept`, `llmpool`, `llmrec`, `mcphttp`, `notify`,
  `selfupdate`, `sidequestion`, `telemetry`, `traffic`: **ok**
- `server`: **33 failures, all environmental** — every failure is the
  fail-fast `ARTEX_PG_DSN 未设置` (DSN not configured) message; verified by
  scanning the full log (33/33 blocks contain the DSN message, 0 other
  failures). These tests are executed with a real isolated PostgreSQL in CI.
- Repetition: keep-alive/revocation tests `-count=20` → pass.
- Race: **not executed locally** (`-race requires cgo`); Linux race evidence
  is from CI (`gate-a-race` / cross-platform race jobs).

Pre-fix reproduction evidence (same machine):

- `TestProxyGuardReauthorizesKeepAliveRequestsAfterRevocation` (new):
  FAIL — "revoked capability reused … backend saw 2 requests, want 1".
- `TestFsContainmentWriteBlocksHardLinkEscape` (new):
  FAIL — edit through hard link succeeded.
- Existing `TestRevokedCapabilityDoesNotOwnExistingConnection` initially
  failed under the new semantics (exchange absent), then was updated to
  assert the stronger Phase 2.2 contract (see remediation report §1).

## CI

To be filled with the run for the exact final HEAD (push → PR → cross-platform
Linux/Windows + race matrices). Green checks from earlier commits are not
reused as evidence for a later HEAD; a docs-only update re-triggers CI and
its run is recorded here too.

- PR: (see final report) — cross-platform (Linux + Windows, PG 18 isolated
  per package) and Gate A race (Linux, PG 18 isolated per package).
- Windows race: **not performed by these workflows** (requires cgo) — not
  claimed.
