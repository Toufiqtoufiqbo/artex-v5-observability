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

## Accounts and roles (Level 2, after v0.1.0)

The single admin account (`ARTEX`, password in `settings['auth.password_hash']`)
is now a row in the `users` table.

- **Upgrade is automatic.** On first start after upgrading, the old password hash
  is moved into an `ARTEX` row with role `admin` and the legacy settings key is
  removed. The password does not change and existing sessions keep working
  (their token's subject is `ARTEX`).
- **Roles:**
  - `admin` — everything, including user management (`/api/users`).
  - `operator` — operational work; cannot manage users.
  - `viewer` — read-only: only `GET`/`HEAD` requests are allowed.
- **Account changes apply immediately:** the server checks the account row on
  every request while any account exists, so disabling or deleting a user cuts
  their session off on the next request, and a role change takes effect without
  re-login.
- **API:** `GET /api/auth/me` returns `{username, role, display_name}`.
  `GET/POST /api/users`, `PATCH/DELETE /api/users/{id}`,
  `POST /api/users/{id}/set-password` are admin-only. An admin cannot disable or
  delete their own account, and the last active admin cannot be demoted,
  disabled or deleted.
- **First run:** `POST /api/auth/init` now creates the first admin in `users`
  (optional `username`, default `ARTEX`) instead of writing the legacy setting.
  `GET /api/auth/status` reports `initialized` from the `users` table.
- **If you run with `ARTEX_DB_SKIP_MIGRATION=1`** the startup seed (including
  the legacy→users migration) does not run; either set the accounts up before
  enabling that flag or run without it once after upgrading.

### Audit trail (Level 2, after v0.1.0)

- Every authenticated state-changing API request (`POST/PUT/PATCH/DELETE` under
  `/api/`) and every sign-in, logout and password-change event is appended to
  the `audit_log` table: timestamp, actor, role, method, path, outcome status and
  client IP. Request bodies, headers, query strings, passwords and tokens are
  never stored; `GET`/`HEAD` reads are not recorded.
- Requests denied with a validly signed token (401 disabled/deleted account,
  403 role denial) are recorded; requests with an invalid or missing token are
  not.
- `GET /api/audit-log` is admin-only (`admin` role): filters `actor` (exact,
  case-insensitive), `method`, `path` (prefix), `status`, `since`/`until`
  (RFC3339); cursor pagination with `limit` (1-200, default 50) and `before_id`
  (`next_before_id` from the previous response). The admin UI is `/system/audit`.
  The pre-existing `GET /api/audit` route (agent tool-call audit feed) is
  unchanged.
- Auditing is best effort: if the insert fails the error is logged and the
  request is not failed (the row is missing, the action still happened). There
  is no retention/pruning policy yet - prune `audit_log` with your own
  maintenance job until the backup/retention tooling lands.
- No schema action is needed beyond the normal startup migration:
  `CREATE TABLE IF NOT EXISTS audit_log` runs on every start.

### Task ownership (Level 2, after v0.1.0)

Tasks now belong to an account (`tasks.owner_username`).

- **Upgrade is automatic.** On startup `migrateTaskOwnership` assigns every
  pre-existing task with an empty owner to the oldest active `admin` account
  (or `ARTEX` when no account exists yet). Tasks that still have no owner are
  visible to admins only. Nothing is deleted.
- **Creation:** `POST /api/tasks` stamps the signed-in account as owner.
  Orchestrator `spawn_task` children inherit the calling agent run's task owner
  (trusted run attribution), then the `parent_ref` task's owner, then the
  active task's owner. Internal tasks created by benchmarks/CLI without an
  owner are admin-only and get the oldest admin on the next restart.
- **Visibility:** `admin` sees and manages every task. `operator` and `viewer`
  see only tasks they own (case-insensitive). Enforced on `GET /api/tasks`,
  project task fields (`owner_username`), every `/api/tasks/{id}...` and
  `/api/task-archives/{id}...` route, explicit `?task=<id>` / `?task_id=<id>`
  selectors, `POST /api/active`, `POST /api/chat/upload?scope=task`,
  `source_task_ids` references, the batch control / category / archive
  endpoints, and the `/api/task-archives` list. A foreign task answers `403`
  (audited); a missing task still answers `404`.
- **Deleting an account that still owns tasks is refused** with `409` and the
  task count. Archived tasks keep their owner and count too, and a transfer
  moves them as well. Transfer first with the admin-only
  `POST /api/users/{id}/transfer-tasks` body `{"to": "<username>"}` (or the
  转移任务 button on `/system/users`), then delete the account.
- **Findings follow their task's owner.** Every findings read surface is
  owner-scoped through the finding's task: the global list (bare, paginated and
  global-dedup), the task-group and per-asset views, exports (filtered and
  selected ids), the stats cards (including archived cold aggregates) and the
  active-retest list only ever return findings whose task belongs to the
  caller. Per-finding routes (`GET/PATCH/DELETE /api/exploration/findings/{id}...`
  plus `/deepen`, `/retests...`, `/traffic...`, `/lineage`) are checked in the
  ownership middleware and re-checked in the handlers (a foreign finding
  answers `403 无权访问该漏洞`, a task-less legacy finding is admin-only);
  `?task=` / `?context_task=` selectors are ownership-checked too. Task-scoped
  views (activity feed / history / detail, intents, exploration graph, coverage,
  scope list, asset refs) additionally hide inherited data from direct source
  tasks that now belong to another account, and the shared active task never
  resolves for a foreign owner. Transferring a task (see above) immediately
  moves its findings and inherited history to the new owner.
- **Tool history and LLM records follow their task's owner.** The
  tool-execution history (`GET /api/commands`, `/api/commands/stats`) and every
  LLM-record surface (list, task picker, record detail, scoped delete, the
  per-model token view) are owner-scoped through the task registry. Note the
  `?task=` selector on `/api/commands` now means the **task id** (it used to be
  interpreted as an exploration id, which never matched what the UI sends); the
  free-text `llm_records.task_id` column resolves the task registry id first
  and falls back to the exploration id only when no task carries that id, so a
  colliding id can never move a record between accounts. Records without any
  task attribution stay admin-only. `GET /api/intercept/task/{id}` is checked in
  the ownership middleware and the body-carried `task_id` of `POST /api/assets`
  is authorized in the handler (a foreign task answers `403`).
- **Chat threads follow their owner.** `conversations.owner_username` (added by
  the startup migration; nothing is deleted). Backfill: retest threads inherit
  the owner of the retested finding's task (an admin task transfer moves the
  thread with the task, and the mapping is re-synced on every startup), every
  other unattributed thread goes to the oldest active admin - the same policy
  as tasks. New threads are stamped with the
  signed-in account; agent-triggered fires belong to the task that fired them.
  `GET /api/conversations`, the per-thread routes (rename / profile / messages /
  message detail / stop / send / delete), the batch delete, the conversation
  token summaries and the side-question parent check are owner scoped: a foreign
  thread answers `403 无权访问该会话`.
- **Recorded traffic follows the capturing task.** Exchanges carry a
  `capture_ownership` row (exchange → capturing task), so `GET /api/traffic`,
  `GET /api/traffic/hosts`, `GET /api/traffic/exchange?id=...` and
  `GET /api/traffic/blob?hash=...` are scoped to the exchanges captured under
  the caller's own tasks; unattributed exchanges are admin-only, and a blob is
  readable when ANY exchange referencing it belongs to the caller (unknown
  hashes are denied, so blobs cannot be used as an existence oracle). Every
  traffic mutation — `DELETE /api/traffic`, `/api/traffic/hosts`,
  `/api/traffic/all` — is admin-only: a host delete can sweep exchanges
  captured under other accounts' tasks, and purge-all is cross-tenant by
  definition. Foreign exchanges answer `403 无权访问该流量记录`.
- **Diagnostics follow the caller's tasks.** Telemetry events carry the task
  registry id they were emitted under, so the event-store reads are owner
  scoped: `GET /api/diagnostics/task?task_id=...` and
  `/api/diagnostics/timeline?task_id=...` answer `403 无权访问该诊断记录` for a
  task the caller does not own (a non-numeric id is refused too), and
  `GET /api/diagnostics/run?run_id=...` / `/api/diagnostics/tools?top=...`
  only expose the events emitted under the caller's own tasks (unattributed
  events are admin-only; a run with no visible events answers an empty list,
  never a distinguishing error). The registry-wide views —
  `GET /api/diagnostics/summary`, `/trend` and `/compare` — aggregate the
  process-wide metrics registry, which has no task dimension, so they are
  **admin-only** now.
- **The dashboard token view follows the caller's tasks.**
  `GET /api/tokens/usage` (the per-profile `llm_usage` ledger behind the
  dashboard's token card and daily chart) is owner scoped: a non-admin only
  sees the spend metered under their own tasks, and rows with no task
  attribution stay admin-only — the same rule `llm_records` applies. Admins
  keep the global view. With this, every data surface of the platform is
  owner scoped; there is no remaining global-by-default read.

## Rollback

- Binary only: stop, restore `artex.old` (or the previous image tag), start.
- After a schema migration: restore the dump from step "Before every upgrade".
  Migrations are additive; the old binary generally keeps working, but the
  safest rollback is the full restore.
