# Development

How to build, test and run ARTEX locally. The CI workflows in `.github/workflows/`
are the source of truth for the blocking gates; this guide covers the local loop.

## Prerequisites

- **Go** — the toolchain named in `go.mod` (Go 1.26+).
- **PostgreSQL 18** — a reachable instance for the database-backed tests. They
  read the connection string from `ARTEX_PG_DSN` (or `db/config.json`) and skip
  cleanly when it is absent, so a Go-only checkout still builds and runs the
  non-database tests.
- **Python 3** — the server suite's `TestExecPython` executes a real Python
  script and skips when `python3` is missing. On Windows, make sure `python3`
  resolves to a real interpreter and not the Microsoft Store app-execution stub
  (which exits with code 9009): put a real Python ahead of it on `PATH`.

## Database-backed tests

The `db`, `server`, `traffic`, `agent`, `evidence` and `guard` suites need a
PostgreSQL. `db.Open()` creates the target database and applies the schema on
first connect, so pointing `ARTEX_PG_DSN` at an empty database is enough:

```powershell
$env:ARTEX_PG_DSN = 'postgres://user:pass@127.0.0.1:55432/artex_dev?sslmode=disable'
go test ./db ./server -count=1
```

### Use one database per package

Give each package its **own** database. The suites assert exact counts and share
one PostgreSQL instance during a local run, so rows one suite leaves behind can
change another suite's assertions. CI already isolates per package for this
reason; mirror it locally with `scripts/dev-test.ps1`:

```powershell
./scripts/dev-test.ps1 -PgHost 127.0.0.1 -PgPort 55432 -PgUser artex
./scripts/dev-test.ps1 -Packages db,server        # a subset
./scripts/dev-test.ps1 -KeepDatabases             # inspect the databases after
./scripts/dev-test.ps1 -Psql 'C:\pgsql\18\bin\psql.exe'   # explicit psql path
```

The script creates `artex_dev_<package>` per package, runs `go test`, and drops
the database afterwards (best effort, via `psql`). It drops each database before
the run too, so a previous crashed run cannot leave residue behind.

## Static gates

The same checks CI runs, locally (tool versions pinned to match
`.github/workflows/quality.yml`):

```powershell
go build ./...
go vet ./...
go install honnef.co/go/tools/cmd/staticcheck@2026.2.2
staticcheck -checks=SA*,U1000 ./...  # U1000 dead code: clean as of batch 6; CI step still SA* only until the workflow is updated by the owner
go install github.com/kisielk/errcheck@v1.30.0
errcheck -ignoretests -ignore 'Close|Rollback|Fprintf|Fprint|Remove' ./...
go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
govulncheck ./...
```

## Web UI

The frontend lives in `web/` (Next.js). `cd web; npm ci; npm run dev` starts the
dev server; `npm run build:static` produces the static export the release binary
embeds under `server/webui/dist`.

## Conventions

- Every change lands through a pull request with `go build ./...`, `go vet ./...`
  and the relevant `go test` packages green.
- Security fixes never wait for a release train.
- Database-backed tests must skip cleanly when no database is configured
  (neither `ARTEX_PG_DSN` nor a config file), so the suite stays hermetic on a
  machine without PostgreSQL. A configured database that cannot be opened is
  a failure, not a skip — CI must never pass by silently skipping.