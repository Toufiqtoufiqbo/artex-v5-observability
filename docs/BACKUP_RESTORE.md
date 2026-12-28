# Backup & Restore Runbook

ARTEX ships built-in backup/restore subcommands (below). The manual
procedure at the end remains a valid fallback.

ARTEX state lives in three places; a backup is only complete with all three
from the same point in time:

| Piece | Where | Contains |
|---|---|---|
| PostgreSQL | `ARTEX_PG_DSN` database / compose `pgdata` volume | users, tasks, findings, settings (incl. LLM keys, MCP/custom-tool config), audit log |
| Data directory | `./data` (bind-mounted to `/app/data` in Docker) | SQLite traffic stores, uploads, evidence blobs |
| Session key | `jwt.key` in the base directory (next to the binary/config) | JWT signing key; included in automated backups unless `-no-jwt-key` |
| Operator config | `.env` / `config.json`, `skills/` | Postgres password, provider keys, egress/MCP allowlists, local skills |

Losing `jwt.key` invalidates every session (users log in again; nothing else
breaks). Losing the database loses accounts and findings. Restoring the
database without the matching data directory leaves findings pointing at
traffic/evidence files that do not exist, and vice versa — always restore
the pair from the same backup.

## Automated backup / restore

```bash
# Stop the server first for an exact DB/file match (see consistency note).
artex backup [-o FILE] [-data DIR] [-db-only] [-include-config] [-no-jwt-key]
artex restore -verify-only ARCHIVE          # checksums + manifest, writes nothing
artex restore [-data DIR] [-force] -yes ARCHIVE
```

Default output is `artex-backup-<UTC YYYYMMDD-HHMMSS>.tar.gz` in the working
directory; the default data dir is `<base>/data`, same as the server. The DSN
resolves exactly like the server (`ARTEX_PG_DSN` > `config.json`). There is
deliberately no HTTP endpoint: the admin boundary is shell + DB credentials.

**Archive format.** Gzip tar containing `manifest.json` (format/schema/ARTEX
versions, redacted source DSN, per-entry size + SHA-256, table columns and row
counts, sequence state, skipped-file list), `db/<table>.copy` per public
table (pgx `COPY` logical export inside one repeatable-read snapshot — no
`pg_dump` binary needed), `files/data/…` (tasks, transcripts, traffic stores,
evidence, uploads), `files/skills/…`, and `secrets/jwt.key` so sessions
survive a restore. `config/config.json` is included only with
`-include-config` (it holds the DB password); without it, recreate the
target DSN/config before restoring. Symlinks and non-regular files are
skipped and listed in the manifest, never followed. The archive is written
to a temp file with mode `0600`, moved into place only when complete, and
an existing output file is never overwritten.

**Secrets.** The archive contains password hashes, LLM keys, MCP/tool
credentials, traffic bodies and `jwt.key`. There is no built-in encryption
or signing: checksums detect corruption against the manifest, not origin
authenticity. Encrypt off-host (age/gpg) and store it like `.env`.

**Consistency.** The DB export is a consistent snapshot; files are copied
after it. For an exact DB/file match, stop the server before backing up.

**Restore safety.** Verification runs first (manifest structure, exact
entry set, every SHA-256/size, path-traversal and duplicate rejection),
then schema compatibility: an archive with a newer schema version than the
binary is refused; legacy `schema_version=0` archives are accepted with a
warning. Without `-yes`, restore prints the plan and exits 1. A non-empty
target database, data dir, `jwt.key`, config or skills file refuses without
`-force`; force overwrites same-path files but never deletes extras, and
warns about target tables not in the archive. The DB load is a single
transaction with per-table row-count checks — on failure it rolls back and
files are untouched. After restoring, start the server (it records/upgrades
the schema version) and check `schema_version` in `GET /api/health`.

**Schema versioning.** The binary records its schema version in a
`schema_version` table and refuses to start against a database recorded
newer than itself — upgrade the binary, or restore a backup. Downgrading
across a schema bump is therefore restore-from-backup, not old-binary.

**Retention.** No built-in rotation: schedule `artex backup` from
cron/systemd, verify with `restore -verify-only`, encrypt, and rotate
externally. Keep at least one pre-upgrade backup until the new version has
run cleanly.

## Manual backup (works today)

Stop writes first for a consistent pair (a running server can write traffic
files between the dump and the copy):

```bash
docker compose stop artex            # or stop the binary / start.sh
pg_dump "$ARTEX_PG_DSN" > artex-$(date +%F).sql
cp -a data data.backup-$(date +%F)   # jwt.key, traffic stores, uploads
cp -a .env skills "operator-config-$(date +%F)" 2>/dev/null || true
docker compose start artex
```

Docker-only variant (no local `pg_dump`):

```bash
docker compose exec -T postgres pg_dump -U "${POSTGRES_USER:-artex}" \
  "${POSTGRES_DB:-artex}" > artex-$(date +%F).sql
```

Treat every backup as a secret: it contains password hashes, LLM API keys,
stored tool/MCP credentials and `jwt.key`. Store it encrypted, off-host,
with the same care as `.env`.

## Manual restore

1. Stop the server (`docker compose stop artex`).
2. Restore PostgreSQL into an empty database (drop/recreate, or a fresh
   `pgdata` volume), then restore the data directory from the **same**
   backup, owned by the runtime user (`sudo chown -R 10001 data` in Docker).
3. Restore `.env` / `config.json` / `skills/` if the host is new; the
   Postgres password in `.env` must match the restored database.
4. Start the server. On startup it applies `db/schema.sql` idempotently
   (additive migrations), so restoring an older dump under a newer binary
   upgrades the schema in place. Restoring a **newer** dump under an older
   binary is unsupported — match or exceed the binary version that wrote
   the backup (see [UPGRADE.md](UPGRADE.md) rollback rules).
5. Verify: `GET /api/health` reports the expected version, log in as admin,
   open a task with findings and confirm its traffic/evidence loads, and
   check `GET /api/audit-log` shows the restore-time sign-in.

## Retention guidance

- Keep at least one backup from **before** every upgrade (see UPGRADE.md)
  until the new version has run cleanly, plus a rolling daily set.
- `audit_log` has no built-in pruning yet; if you prune it with your own
  job, do so only after a backup that contains the rows you are deleting.
- Automated archives carry the same retention rules; see above.

## Disaster checklist

- [ ] Binary/image of the same or newer version than the backup
- [ ] PostgreSQL dump + data directory from the same point in time
- [ ] `.env`/`config.json` (Postgres password, provider keys, allowlists)
- [ ] `skills/` if locally modified
- [ ] TLS reverse-proxy config, if the install is exposed through one
