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

## Authentication changes (v0.1.1 and later)

The security closure changed how a browser session is obtained and protected.
**Existing sessions keep working**: the cookie name, lifetime and signing key
are unchanged, so an install that is already logged in does not have to log in
again after upgrading.

What changed, and what it means for you:

1. **The login/init response no longer contains the JWT.** It is
   `{"ok": true}`; the credential is the `HttpOnly` cookie the backend sets.
   Any script that used to read `token` from the JSON body must be updated to
   rely on the cookie (or on `Authorization: Bearer`, which still works).
2. **`/api/auth/login` and `/api/auth/init` now require same-origin evidence.**
   A browser sends it automatically, so the web UI is unaffected. A command
   line client must send it explicitly:

   ```bash
   curl -sS -X POST http://127.0.0.1:8787/api/auth/login \
     -H 'Content-Type: application/json' \
     -H 'Sec-Fetch-Site: same-origin' \
     -d '{"username":"ARTEX","password":"<your password>"}'
   ```

   The header is only honoured together with the correct `Origin`/host, so a
   forged value cannot be replayed from a cross-site page. Without it the
   endpoint answers `403` instead of `200` — this is the intended fail-closed
   behaviour, and it is what stops login/logout CSRF.
3. **Headless first-run setup.** The `ARTEX_ADMIN_PASSWORD` env bootstrap was
   already removed from this fork before this change, so `POST /api/auth/init`
   is the only way to set the initial password. Automation must therefore add
   the same `Sec-Fetch-Site: same-origin` header (see above). If you need
   unattended provisioning, restoring the env bootstrap is the cleaner option;
   it is tracked in `docs/PRODUCT_ROADMAP.md`.
4. **Proxy deployments.** `X-Forwarded-Proto`/`X-Forwarded-Host` are honoured
   only from peers listed in `ARTEX_TRUSTED_PROXY_PEERS` (default: `127.0.0.1,::1`,
   i.e. a reverse proxy on the same host). If your proxy runs elsewhere, set
   that variable to its IP/CIDR, otherwise the API will treat the request as
   plain HTTP and reject an `https:` Origin. For a genuinely cross-origin
   frontend, list its origin in `ARTEX_AUTH_ORIGINS`.
5. **Logout** (`POST /api/auth/logout`) expires both cookies and is included in
   the same origin protection.

## Rollback

- Binary only: stop, restore `artex.old` (or the previous image tag), start.
- After a schema migration: restore the dump from step "Before every upgrade".
  Migrations are additive; the old binary generally keeps working, but the
  safest rollback is the full restore.
