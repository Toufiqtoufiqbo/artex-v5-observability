# scripts/dev-test.ps1 — run the database-backed Go test suites against
# isolated, per-package PostgreSQL databases.
#
# Why isolation: during a local run the db / server / traffic / agent / evidence
# / guard suites all point at one PostgreSQL instance. Each suite asserts exact
# counts, so rows one suite leaves behind can change another suite's assertions.
# CI already gives every package job its own database for this reason; this
# script mirrors that locally. db.Open() creates the target database and applies
# the schema on first connect, so no manual database setup is required.
#
# Prerequisites:
#   - Go on PATH (the toolchain named in go.mod).
#   - A reachable PostgreSQL: set -PgHost / -PgPort / -PgUser / -PgPassword.
#   - Python 3 for the server suite's TestExecPython. On Windows make sure
#     `python3` resolves to a real interpreter, not the Microsoft Store stub.
#   - psql on PATH (or -Psql) to drop the scratch databases afterwards; when it
#     is missing the databases are left in place and a warning is printed.
#
# Examples:
#   ./scripts/dev-test.ps1
#   ./scripts/dev-test.ps1 -Packages db,server
#   ./scripts/dev-test.ps1 -PgUser postgres -PgPassword s3cret -KeepDatabases
param(
  [string]$PgHost = '127.0.0.1',
  [int]$PgPort = 55432,
  [string]$PgUser = 'artex',
  [string]$PgPassword = '',
  [string[]]$Packages = @('db', 'server', 'traffic', 'agent', 'evidence', 'guard'),
  [string]$Psql = '',
  [switch]$KeepDatabases
)

# go and psql report failures through exit codes and stderr. PowerShell's
# ErrorActionPreference=Stop turns any native-command stderr into a terminating
# NativeCommandError, which would abort the run loop on the first warning (or on
# a package whose build writes to stderr); keep it at Continue and rely on the
# explicit $LASTEXITCODE checks below.
$ErrorActionPreference = 'Continue'

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
  Write-Error "go not found on PATH; install the Go toolchain named in go.mod."
  exit 1
}

$psqlExe = $Psql
if (-not $psqlExe) {
  $found = Get-Command psql -ErrorAction SilentlyContinue
  if ($found) { $psqlExe = $found.Source }
}
if (-not $psqlExe -and -not $KeepDatabases) {
  Write-Warning "psql not found; scratch databases (artex_dev_<package>) will not be dropped. Pass -Psql <path> or add psql to PATH."
}

function Drop-DevDatabase([string]$dbName) {
  if (-not $script:psqlExe) { return }
  # Best effort: psql prints a NOTICE to stderr when the database is already
  # absent and may refuse the drop while a connection is open; neither should
  # fail the run (the script's ErrorActionPreference is Continue).
  if ($PgPassword) { $env:PGPASSWORD = $PgPassword }
  & $script:psqlExe -h $PgHost -p $PgPort -U $PgUser -d postgres -c "DROP DATABASE IF EXISTS $dbName" 2>$null | Out-Null
  Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
}

$credential = if ($PgPassword) { "${PgUser}:${PgPassword}" } else { $PgUser }
$previousDsn = $env:ARTEX_PG_DSN
$failed = @()

try {
  foreach ($pkg in $Packages) {
    # The name is interpolated into a DROP DATABASE statement and a database
    # identifier, so restrict it to safe identifier characters — this also
    # rejects anything that is not a valid Go package name.
    if ($pkg -notmatch '^[A-Za-z0-9_-]+$') {
      Write-Error "invalid package name '$pkg'; use letters, digits, '_' or '-'."
      exit 1
    }
    $dbName = "artex_dev_$pkg"
    Drop-DevDatabase $dbName # start from a clean database each run
    $env:ARTEX_PG_DSN = "postgres://${credential}@${PgHost}:${PgPort}/${dbName}?sslmode=disable"
    Write-Host "==> go test ./$pkg (database $dbName)"
    go test "./$pkg" -count=1 -timeout 30m
    if ($LASTEXITCODE -ne 0) { $failed += $pkg }
    if (-not $KeepDatabases) { Drop-DevDatabase $dbName }
  }
}
finally {
  $env:ARTEX_PG_DSN = $previousDsn
}

if ($failed.Count -gt 0) {
  Write-Host "FAILED packages: $($failed -join ', ')"
  exit 1
}
Write-Host "All packages passed."