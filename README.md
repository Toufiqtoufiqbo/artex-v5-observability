<div align="center">

# ARTEX v5 — Observability & Benchmark Fork

**Autonomous penetration testing with execution observability, finding deduplication, and reproducible benchmark evidence.**

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Go 1.26+](https://img.shields.io/badge/go-1.26%2B-00ADD8.svg)](go.mod)

</div>

> [!IMPORTANT]
> **Attribution and independence.** This repository is an **independent derivative of ARTEX**, originally created by [@Autumn-27](https://github.com/Autumn-27). The original repository is no longer available at its former URL; the community continuation is [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX), also licensed AGPL-3.0.
>
> This fork is maintained by [@Toufiqtoufiqbo](https://github.com/Toufiqtoufiqbo). It is **not** the upstream project and is **not affiliated with, sponsored by, or endorsed by** the original author or the maintainers of the community continuation. See [NOTICE.md](NOTICE.md) for details.
>
> The original Chinese documentation is preserved at [README.zh-CN.md](README.zh-CN.md). Arabic overview: [README.ar.md](README.ar.md).

---

## What this fork adds

This repository continues the v5 development line on top of the upstream ARTEX codebase. According to the phase reports in this repository, its focus is making agent execution auditable and benchmarkable:

| Area | What changed |
|---|---|
| **Execution observability** | Optional telemetry (`ARTEX_TELEMETRY_DIR`), a `diagnostics` CLI (`summary`, `task`, `metrics`) and read-only HTTP diagnostics endpoints. |
| **Intent / finding dedup** | Deduplication of intents and findings so repeated or overlapping agent loops do not inflate results. |
| **Benchmark suite** | Offline detection and planning suites with oracles, datasets, matchers, metrics and saved artifacts under `benchmark/`. |
| **Validation phases** | Fault-injection and recovery reports (phase 2.1), plus filesystem and security hardening reports (phase 2.2), under `docs/`. |
| **Reproducibility** | A disposable-lab setup script (`scripts/setup_lab.ps1`) and [QUICKSTART.md](QUICKSTART.md) with exact commands. |

## What ARTEX is

ARTEX is a self-hosted, LLM multi-agent autonomous penetration-testing platform. A planner explores the target, workers run real tooling, and every finding stays bound to the assets and HTTP traffic that support it. The backend is Go with an embedded Next.js UI, PostgreSQL storage, MCP support and custom tools.

## Status

- **Development line:** ARTEX v5 (phases IX.1 – IX.2.4).
- **Reported verification:** offline detection benchmark 7/7 with TP=4 and FP=0; planning benchmark 8/8 with zero inflation (see [`reports/`](reports/) and [`QUICKSTART.md`](QUICKSTART.md)).
- **Releases:** no tagged GitHub release is published yet; build from source or with `build.sh`.

These results are those of the repository's own reports and have not been independently re-verified by the upstream project.

## Requirements

- **Go 1.26+** (the module targets Go 1.26.3)
- **PostgreSQL 16+** (the verified lab guide uses 18.x)
- **Node.js 20+** — only when rebuilding the web UI
- Optional: an Anthropic- or OpenAI-compatible LLM endpoint and API key
- Linux, macOS or WSL recommended; Windows is supported for the local lab via PowerShell

## Quick start (from source)

```bash
git clone https://github.com/Toufiqtoufiqbo/artex-v5-observability.git
cd artex-v5-observability
```

### Windows / PowerShell lab

Create a disposable database and two roles, then run the backend:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/setup_lab.ps1 `
  -DbName artex_lab -MigrationRole artex_lab_mig -RuntimeRole artex_lab_rt `
  -PgPort 55432 -PgUser postgres

$env:ARTEX_PG_DSN = 'postgres://artex_lab_rt@localhost:55432/artex_lab?sslmode=disable'
go run ./cmd/artex -addr :8787 -data ./data
```

Open <http://localhost:8787>. Add `-proxy :8788` if you also want the HTTP traffic-recording proxy.

On Linux/macOS, create the database and roles yourself, apply `db/schema.sql` with a migration role, grant DML to the runtime role, then use the same `ARTEX_PG_DSN` and run command.

> Scope enforcement is fail-closed: a task with no scope (or an explicitly empty scope) cannot send any network traffic. Always set an explicit scope before running a task.

## Benchmarks

```powershell
go run ./cmd/artex benchmark list
go run ./cmd/artex benchmark run -suite artex-v5-offline-baseline -mode offline -out benchmark-artifacts/run-1 -seed 1
go run ./cmd/artex benchmark run -suite artex-v5-planning-v922 -mode offline -out benchmark-artifacts/run-2 -seed 1
```

Expected results for the verified baseline: offline 7/7 (TP=4, FP=0) and planning 8/8 with inflation=0. Artifacts and run metadata are written to `benchmark-artifacts/`.

## Diagnostics

```powershell
go run ./cmd/artex diagnostics summary
go run ./cmd/artex diagnostics task <task-id>
go run ./cmd/artex diagnostics metrics
```

With the API running, read-only diagnostics are also exposed at:

```
GET /api/diagnostics/summary
GET /api/diagnostics/run
GET /api/diagnostics/task
GET /api/diagnostics/timeline
GET /api/diagnostics/trend
GET /api/diagnostics/compare
GET /api/diagnostics/tools
```

These endpoints are owner scoped: `task`/`timeline`/`run`/`tools` only expose
the events of the caller's own tasks, and the registry-wide views
(`summary`/`trend`/`compare`) are admin-only. See [docs/UPGRADE.md](docs/UPGRADE.md).

Telemetry is disabled unless `ARTEX_TELEMETRY_DIR` is set. See [docs/CONFIG_AND_PRIVACY.md](docs/CONFIG_AND_PRIVACY.md) for what is and is not recorded.

## Build a release binary

```bash
./build.sh --release
```

This builds the frontend, embeds it into the Go binary, and writes platform archives under `dist/`. See `./build.sh --help` and the script for target selection.

## Docker

`docker-compose.yml` builds and runs **this repository's** image (service `artex`), together with PostgreSQL. The image only packages a prebuilt Linux binary, so build one first, then start the stack:

```bash
cd web && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/artex ./cmd/artex
printf 'POSTGRES_PASSWORD=%s\n' "$(openssl rand -hex 16)" > .env
docker compose up -d --build
```

Open <http://localhost:8787>. The API port is published on all interfaces (the app binds `:8787` inside the container with `ARTEX_ALLOW_NONLOOPBACK_BIND=1`), while the traffic proxy stays on `127.0.0.1:8788`. `./data` and `./skills` are bind-mounted; the container runs as a non-root user (uid 10001), so make sure `./data` is writable by it (on Linux: `sudo chown -R 10001 data`).

Use `GOARCH=arm64` and `dist/arm64/artex` on ARM hosts. For multi-architecture release builds, see `build.sh --release`; the Dockerfile only consumes a prebuilt binary under `dist/<arch>/`.

## Repository layout

| Path | Purpose |
|---|---|
| `cmd/artex/` | Main entrypoint, CLI, benchmark and diagnostics commands |
| `agent/`, `guard/`, `intercept/` | Agent runtime, scope enforcement and command interception |
| `benchmark/` | Benchmark suites, oracles, datasets, matchers and metrics |
| `server/`, `web/` | API/backend and Next.js frontend |
| `reports/` | v5 phase reports and benchmark evidence (paths redacted) |
| `docs/` | Configuration, privacy, validation and security reports |
| `scripts/` | Lab setup and maintenance scripts |
| `db/` | PostgreSQL schema and migrations |

## Documentation

- [QUICKSTART.md](QUICKSTART.md) — verified local lab, benchmark and diagnostics walkthrough
- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) — local build/test workflow and the isolated-database test runner
- [docs/](docs/) — configuration, privacy, validation and security reports
- [reports/](reports/) — phase IX.1 – IX.2.4 reports and proof artifacts
- [CHANGELOG.md](CHANGELOG.md) — upstream and fork change history
- [README.zh-CN.md](README.zh-CN.md) — archived upstream Chinese README
- [README.ar.md](README.ar.md) — Arabic overview
- [NOTICE.md](NOTICE.md) — attribution and modification notice

## Security and legal use

- Use ARTEX only against systems you own or have **written authorization** to test.
- Set an explicit scope for every task; scope enforcement is fail-closed (unseeded or empty scope denies every request).
- Do not record or publish third-party secrets, tokens, cookies or personal data obtained during testing.
- This software is provided **without warranty**, under the GNU Affero General Public License v3.0.

## Credits and license

- **Original project:** ARTEX by [@Autumn-27](https://github.com/Autumn-27)
- **Community continuation:** [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)
- **This fork:** maintained by [@Toufiqtoufiqbo](https://github.com/Toufiqtoufiqbo)

Licensed under the **GNU Affero General Public License v3.0** — see [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md). All original copyright notices remain in effect. "ARTEX" is used descriptively to identify the origin of the software.
