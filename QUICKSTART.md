# ARTEX v5 — Quickstart

**Status:** functionality documented by source and tests in this repository; benchmark numbers must be reproduced locally. Historical artifacts under `benchmark-artifacts/` predate the provenance gate and are unverified (see `NOTICE` and `scripts/unverified_artifacts.txt`). This guide covers local, authorized use only.

---

## 1. Prerequisites
- Go toolchain (repo uses Go 1.26+) on PATH.
- PostgreSQL 18.x running locally (default lab port used here: `55432`).
- A disposable database and two roles (migration for DDL, runtime for app DML).

## 2. Build
```powershell
go build ./...
go vet ./...
```

## 3. Create a disposable lab (PowerShell)
Run `scripts/setup_lab.ps1` with your own names:
```powershell
powershell -ExecutionPolicy Bypass -File scripts/setup_lab.ps1 `
  -DbName artex_lab -MigrationRole artex_lab_mig -RuntimeRole artex_lab_rt `
  -PgPort 55432 -PgUser postgres
```
The script creates the DB + roles, applies `db/schema.sql` with the migration role, then grants DML to the runtime role. It never touches existing databases. To tear down: `scripts/setup_lab.ps1 -Teardown ...` (same names).

## 4. Run the backend
```powershell
$env:ARTEX_PG_DSN = 'postgres://artex_lab_rt@localhost:55432/artex_lab?sslmode=disable'
$env:ARTEX_TELEMETRY_DIR = 'data/telemetry'     # optional; enables execution telemetry
go run ./cmd/artex -addr 127.0.0.1:8787 -data ./data
```

## 5. Run the benchmark suites
```powershell
$env:ARTEX_PG_DSN = 'postgres://artex_lab_rt@localhost:55432/artex_lab?sslmode=disable'
go run ./cmd/artex benchmark list
go run ./cmd/artex benchmark run -suite artex-v5-offline-baseline -mode offline -out benchmark-artifacts/my-run-1 -seed 1
go run ./cmd/artex benchmark run -suite artex-v5-planning-v922 -mode offline -out benchmark-artifacts/my-run-2 -seed 1
```
Expected on the reference machine (IX.2.4, historical — reproduce before citing): offline 7/7 TP=4 FP=0; planning 8/8, inflation=0. The checked-in artifacts behind those numbers are unverified; see `NOTICE`.

### Synthetic lab (Phase 2.3)
The live suite runs the real Planner/Worker against isolated loopback-only
synthetic fixtures (benchmark/lab). No target traffic may leave 127.0.0.1:
```powershell
go run ./cmd/artex benchmark lab list
go run ./cmd/artex benchmark lab validate
# Live mode is opt-in and budget-capped; it refuses to start without both:
$env:ARTEX_BENCHMARK_ALLOW_LIVE = '1'
$env:ARTEX_PG_DSN = 'postgres://artex@localhost:55432/artex_phase_2_1?sslmode=disable'
go run ./cmd/artex benchmark run -suite artex-live-synthetic-lab -mode live -repetitions 3 -max-provider-calls 25 -max-total-provider-calls 250 -max-total-tokens 200000 -token-mode strict -out benchmark-artifacts/live-1
```
Token budgeting is `strict` by default: a conservative input upper bound (verified against each supported Norma adapter's wire request) plus the output cap is reserved per call. `strict` refuses unverified provider formats; `-token-mode advisory` is an explicit opt-in for the weaker output-only reservation. A case with failed evidence collection or a budget breach is reported incomplete, never OK. Live runs require a default `llm_profiles` provider, print the model identity
and limits before starting, stop on budget exhaustion, and write one artifact
per repetition plus `repetitions.json`. See
`reports/PHASE_2_3_LIVE_BENCHMARK_RESULTS.md` for current status.

## 6. Diagnostics
```powershell
go run ./cmd/artex diagnostics summary
go run ./cmd/artex diagnostics task <task-id>
go run ./cmd/artex diagnostics metrics
```
HTTP (with the existing auth) additionally exposes:
`GET /api/diagnostics/summary|run|task|timeline|trend|compare|tools`.
Event-store reads (`run`/`task`/`timeline`/`tools`) are owner scoped to the
caller's own tasks; the registry-wide views (`summary`/`trend`/`compare`) are
admin-only (see `docs/UPGRADE.md`).

## 7. Safety
- Use only against systems you own or have written authorization to test.
- Scope is enforced by `agent/scopecheck.go` + dial accounting; it is fail-closed (unseeded or empty scope denies every request — set an explicit scope).
- No API keys, prompts, cookies or DSNs are written to telemetry events; see `docs/CONFIG_AND_PRIVACY.md`.

## 8. Where the proof lives
- `reports/PHASE9_2_4_STABILITY_AND_PROOF_RESULTS.md` — benchmark artifacts and run IDs.
- `reports/GLOBAL_PROJECT_REAUDIT_V2.md` — full source-level phase audit.
