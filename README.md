<div align="center">

<img width="100%" src="https://capsule-render.vercel.app/api?type=waving&color=0:0d1117,50:003b2a,100:00e5a0&height=200&section=header&text=ARTEX%20v5&fontSize=64&fontColor=ffffff&fontAlignY=36&desc=Observability%20%26%20Benchmark%20Fork&descAlignY=56&descSize=20&animation=fadeIn" alt="ARTEX v5" />

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=700&size=21&duration=2400&pause=800&color=00E5A0&center=true&vCenter=true&width=860&lines=Autonomous+penetration+testing+that+can+prove+itself;Execution+observability+%C2%B7+finding+dedup;Reproducible+benchmark+evidence;Fail-closed+scope+%C2%B7+auditable+agent+loops" alt="Typing SVG" />

<br/>

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-00E5A0?style=for-the-badge&labelColor=0d1117)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00E5A0?style=for-the-badge&logo=go&labelColor=0d1117)](go.mod)
[![Stars](https://img.shields.io/github/stars/Toufiqtoufiqbo/artex-v5-observability?style=for-the-badge&color=00E5A0&labelColor=0d1117)](https://github.com/Toufiqtoufiqbo/artex-v5-observability/stargazers)
[![Forks](https://img.shields.io/github/forks/Toufiqtoufiqbo/artex-v5-observability?style=for-the-badge&color=00E5A0&labelColor=0d1117)](https://github.com/Toufiqtoufiqbo/artex-v5-observability/network/members)
[![Issues](https://img.shields.io/github/issues/Toufiqtoufiqbo/artex-v5-observability?style=for-the-badge&color=00E5A0&labelColor=0d1117)](https://github.com/Toufiqtoufiqbo/artex-v5-observability/issues)
[![Last commit](https://img.shields.io/github/last-commit/Toufiqtoufiqbo/artex-v5-observability?style=for-the-badge&color=00E5A0&labelColor=0d1117)](https://github.com/Toufiqtoufiqbo/artex-v5-observability/commits/main)

**Autonomous penetration testing with execution observability, finding deduplication, and reproducible benchmark evidence.**

[Quickstart](QUICKSTART.md) · [Documentation](docs/) · [Reports](reports/) · [العربية](README.ar.md) · [中文](README.zh-CN.md)

</div>

---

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
- **Releases:** tagged GitHub releases are published (5 platform zips + `SHA256SUMS` per release; `v0.1.0` verified end to end). Docker images are published to GHCR (`ghcr.io/toufiqtoufiqbo/artex-v5`) on every release tag; local builds from this repository also work (see Docker below).

These results are those of the repository's own reports and have not been independently re-verified by the upstream project.

## Requirements

- **Go 1.26.12+** (the module minimum; earlier 1.26.x carries reachable net/http + mime/multipart CVEs)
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
go run ./cmd/artex -addr 127.0.0.1:8787 -data ./data
```

Open <http://localhost:8787>. Add `-proxy 127.0.0.1:8788` if you also want the HTTP traffic-recording proxy. (Empty-host binds like `:8787` are refused by the bind policy; spell the host. A wider bind needs `ARTEX_ALLOW_NONLOOPBACK_BIND=1` and should sit behind a TLS reverse proxy.)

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

Open <http://localhost:8787>. Both ports are published on loopback only (`127.0.0.1:8787` for the API, `127.0.0.1:8788` for the traffic proxy), matching the app's loopback bind policy — the API is plain HTTP and first-run admin setup is unauthenticated, so it should not be reachable from the LAN before setup. To expose it deliberately, put it behind a TLS reverse proxy and change the compose mapping to `"8787:8787"`. `./data` and `./skills` are bind-mounted; the container runs as a non-root user (uid 10001), so make sure `./data` is writable by it (on Linux: `sudo chown -R 10001 data`).

Use `GOARCH=arm64` and `dist/arm64/artex` on ARM hosts. For multi-architecture release builds, see `build.sh --release`; the Dockerfile only consumes a prebuilt binary under `dist/<arch>/`.

Operator settings go in `.env` (copy `.env.example`); compose passes the
documented `ARTEX_*` variables through to the container — see
[docs/CONFIG_AND_PRIVACY.md](docs/CONFIG_AND_PRIVACY.md). Upgrading an
existing install: [docs/UPGRADE.md](docs/UPGRADE.md). Backing up / restoring:
[docs/BACKUP_RESTORE.md](docs/BACKUP_RESTORE.md).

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
---

## 🏗️ Architecture at a glance

```mermaid
flowchart TD
    P[Planner agent<br/>explores target, sets scope] --> W[Worker agents<br/>run real tooling via MCP]
    W --> F[Findings<br/>bound to assets + HTTP evidence]
    F --> D[Dedup engine<br/>intents & findings]
    D --> T[Telemetry<br/>ARTEX_TELEMETRY_DIR]
    T --> DG[Diagnostics CLI + HTTP<br/>summary · task · metrics]
    D --> B[Benchmark suites<br/>oracles · matchers · artifacts]
    S[(PostgreSQL)] --- P
    S --- F
    UI[Embedded Next.js UI] --- P
```

## ⭐ Star history

<div align="center">

[![Star History Chart](https://api.star-history.com/svg?repos=Toufiqtoufiqbo/artex-v5-observability&type=Date&theme=dark)](https://star-history.com/#Toufiqtoufiqbo/artex-v5-observability&Date)

</div>

<div align="center">

*Evidence over claims — every finding stays bound to the traffic that proves it.*

<img width="100%" src="https://capsule-render.vercel.app/api?type=waving&color=0:00e5a0,50:003b2a,100:0d1117&height=110&section=footer&animation=fadeIn" alt="footer" />

</div>
