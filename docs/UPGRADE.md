# Upgrade Guide

Applies to releases of this fork (`v0.1.0` and later). ARTEX stores state in
PostgreSQL plus the data directory; the binary is stateless.

## Before every upgrade

1. Read the release notes (`CHANGELOG` on the GitHub Release).
2. Back up:
   ```bash
   pg_dump "$ARTEX_PG_DSN" > artex-$(date +%F).sql
   cp -a data data.backup-$(date +%F)     # jwt.key, traffic stores, uploads
   ```
3. Note the current version (`GET /api/health` or the top bar).

## Binary upgrade (same major schema)

1. Stop the service (the start script handles SIGTERM; in Docker: `docker compose stop artex`).
2. Replace the binary (or pull the new image).
3. Start it again. On startup the server applies `db/schema.sql` idempotently
   (additive migrations only) unless `ARTEX_DB_SKIP_MIGRATION=1` is set.
4. Verify `GET /api/health` reports the new version and log in once.

The built-in one-click update (Settings → version card) performs the same steps
automatically: download, `SHA256SUMS` verify, smoke test, staged swap, restart
through the start script. It keeps the previous binary as `artex.old` for
rollback.

## Docker

```bash
docker compose build artex        # builds this repository's image
docker compose up -d artex
```

The PostgreSQL volume and `./data` are preserved. If you run the container as
the non-root user (uid 10001) and use bind mounts, make sure `./data` is
writable by that uid (`sudo chown -R 10001 data`).

## Coming from upstream ARTEX (or an older fork)

- Database: the schema is the same lineage and is applied additively on first
  start. If your database predates this fork, restore the backup if startup
  reports a schema error instead of forcing it.
- Data directory: keep `jwt.key` (sessions stay valid) or delete it to force
  re-login with a new key.
- Your old binary is not compatible with a newer schema: **downgrading** the
  binary after a migration is unsupported. Restore the PostgreSQL dump and the
  data backup instead.

## Rollback

- Binary only: stop, restore `artex.old` (or the previous image tag), start.
- After a schema migration: restore the dump from step "Before every upgrade".
  Migrations are additive; the old binary generally keeps working, but the
  safest rollback is the full restore.
