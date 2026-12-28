# Upgrade Guide

Applies to releases of this fork (`v0.1.0` and later). ARTEX stores state in
PostgreSQL plus the data directory; the binary is stateless.

## Before every upgrade

1. Read the release notes (`CHANGELOG` on the GitHub Release).
2. Back up (see [BACKUP_RESTORE.md](BACKUP_RESTORE.md) for the full runbook):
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

> **One-click update is currently disabled (fail-closed).** The self-update
> code exists (download, `SHA256SUMS` verify, smoke test, staged swap, restart
> through the start script, previous binary kept as `artex.old`), but network
> access for it is never enabled in production builds and it still points at
> the original upstream repository, which no longer publishes this fork's
> releases. Do not rely on Settings → version card until a release note says
> it has been re-pointed at this fork and enabled; upgrade by replacing the
> binary / image as above. Note also that `SHA256SUMS` is an integrity check
> against corruption, not a signature: it is published next to the archives it
> describes, so verify the release through GitHub itself.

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

## Hardening batches 1–4 (after v0.2.0, PRs #33–#36)

These merged after the Level 2 slices above and change behaviour in ways an
operator will notice. No manual migration step is required beyond the normal
startup schema application, but read the behaviour changes before upgrading a
multi-user install.

### Database

- `users.token_version` (integer, default `0`) is added additively. Tokens
  issued before the upgrade carry no version claim and keep working **until
  the account's version is first bumped**; after that, only tokens issued at
  the current version verify.
- The version is bumped — revoking every outstanding session for that
  account — on password change/reset, role change, disable, the new
  `POST /api/auth/logout-all` (revokes all of the caller's sessions, including
  the current one) and the admin-only
  `POST /api/users/{id}/revoke-sessions`. Display-name edits do not revoke.
  A user who changes their own password stays signed in on that device; every
  other device must log in again.
- Per-statement / per-lock-wait PostgreSQL timeouts now apply by default
  (60s / 30s). Override with `ARTEX_DB_STATEMENT_TIMEOUT` /
  `ARTEX_DB_LOCK_TIMEOUT` (duration like `30s`, plain seconds, or `0` to
  disable); a `statement_timeout` / `lock_timeout` already in the DSN wins
  over the default, the env var wins over both. Schema migration and long
  archive transactions are exempt. If a legitimately long report query starts
  failing with a statement timeout, raise the env var rather than disabling
  it globally.

### Roles and isolation

- **MCP server management is admin-only.** Operators can no longer create,
  edit or delete MCP servers (previously operator was effectively co-admin
  here). Existing MCP configuration is untouched; ask an admin to change it.
- **MCP stdio servers require `ARTEX_ALLOW_LOCAL_SHELL=1`** in the server
  environment — the same opt-in as Bash and custom command/script tools.
  Without it, stdio MCP servers refuse to spawn (including at startup
  discovery); remote (http/sse) MCP is unaffected. If your stdio MCP servers
  stop working after upgrading, this is why: set the variable only if you
  accept that configured commands run on the host.
- Owner isolation was extended to workspace files, background logs, intercept
  pending/history/decide, asset `auth` data and chat mentions: non-admins see
  only their own, and intercept decisions on another user's tool calls are
  refused. Admins keep the global view.
- Per-task target sessions: cookie jars / pinned headers are no longer shared
  between concurrent tasks (or users) against the same host. A workflow that
  relied on one task's login being visible to another must log in per task.

### Secrets in API responses

- Stored secrets are now masked everywhere they are echoed: HTTP custom-tool
  headers/proxy credentials, proxy URLs in settings / LLM profiles / traffic,
  and MCP `args`/`url` credentials. The UI shows a masked placeholder;
  **saving a form without touching a masked field keeps the stored value**
  (merge-on-save), and typing a new value replaces it. API clients that read
  a secret back out of a `GET` and re-`PUT` it will now write the mask
  placeholder pattern the server recognises as "unchanged" — but a client
  that copies the masked value into a *different* record will store a useless
  mask. Treat secrets as write-only.

### Agent / tool behaviour

- **LLM-facing platform tools are opt-in.** `create_mcp`, `update_mcp`,
  `create_custom_tool`, `create_skill`, `update_skill_file` and
  `delete_assets_by_host` are refused unless `ARTEX_ALLOW_PLATFORM_TOOLS=1`
  is set in the server environment (default off, so a prompt-injected agent
  cannot persist host configuration). Calls are audit-logged when enabled.
  Use the admin UI/API instead, or opt in deliberately.
- **Platform tools now queue for human approval** (schema version 2 adds
  `platform_tool_approvals`). With `ARTEX_ALLOW_PLATFORM_TOOLS=1` a call no
  longer executes inline: it waits (24h default,
  `ARTEX_PLATFORM_APPROVAL_TTL_HOURS`) for an admin decision at
  `/api/platform-approvals`, then executes the original parameters after
  re-validation. Trusted single-user setups can restore immediate execution
  with `ARTEX_PLATFORM_TOOLS_AUTO_APPROVE=1`. Downgrading across schema 2
  is refused like any schema bump — restore a pre-upgrade backup instead.
- HTTP custom tools are scope-checked against the task scope, credentials are
  stripped on cross-host redirects, and proxy dials go through the guarded
  dialer. A custom tool that called hosts outside the task scope will now be
  refused; add the host to the scope explicitly.
- Asset URLs are scheme-validated on write (stored-XSS fix): `javascript:` and
  other non-http(s) asset URLs are rejected.

### Authentication and browser policy

- **Disabled-account login now answers a generic `401`**, indistinguishable
  from a wrong password (previously a distinct `403` acted as an account
  enumeration/timing oracle). Automation that keyed on `403` for disabled
  accounts must treat `401` as "cannot sign in".
- Login throttling is per-account as well as per-IP, with a known-good-IP
  bypass so an attacker cannot lock the legitimate user out from elsewhere.
- `?token=` authentication is restricted to SSE paths; other `GET`/`HEAD`
  endpoints require the cookie or `Authorization: Bearer`. Clients that put
  the token in arbitrary URLs must switch to the header.
- CORS is tightened to the dev UI plus explicit origins: an arbitrary
  loopback origin (any port/scheme) no longer receives credentialed CORS.
  A genuinely cross-origin frontend must be listed in `ARTEX_AUTH_ORIGINS`.

### Docker / compose

- **Compose now publishes on loopback only** (`127.0.0.1:8787`,
  `127.0.0.1:8788`). If you relied on reaching the API from the LAN, it will
  stop answering after upgrading — deliberately: the API is plain HTTP and
  first-run admin setup is unauthenticated. Expose it only behind a TLS
  reverse proxy, then change the mapping to `"8787:8787"` (and set
  `ARTEX_TRUSTED_PROXY_PEERS` to the proxy if it is not on the same host).
- The compose `artex` service passes the operator env vars from `.env`
  through to the container (`ARTEX_TRUSTED_PROVIDER_HOSTS`,
  `ARTEX_CUSTOM_TOOL_HTTP_TEST_HOSTS`, `ARTEX_MCP_ALLOWED_HOSTS`,
  `ARTEX_MCP_INSECURE_HOSTS`, `ARTEX_TRUSTED_PROXY_PEERS`,
  `ARTEX_AUTH_ORIGINS`, `ARTEX_ALLOW_PLATFORM_TOOLS`,
  `ARTEX_ALLOW_LOCAL_SHELL`, `ARTEX_EGRESS_ALLOWLIST`,
  `ARTEX_DB_STATEMENT_TIMEOUT`, `ARTEX_DB_LOCK_TIMEOUT`). Before this, values
  set in `.env` for these were silently ignored by the container.
- `ARTEX_IMAGE` / `ARTEX_TAG` in `.env` select the image
  (`ghcr.io/toufiqtoufiqbo/artex-v5:${ARTEX_TAG:-latest}` by default);
  release tags publish to GHCR, so `docker compose pull` fetches the
  published image. To run a local build instead, build from the repository as
  in the Docker section above.
- Shutdown is bounded: `docker compose stop` now completes within the grace
  period instead of hanging until SIGKILL, and the scheduler persists state
  before firing (with a trigger-queue cap), so a restart no longer replays
  duplicate LLM runs.

### Reliability notes for developers

- DB-backed tests skip cleanly without a DSN (`go test ./...` is green
  without PostgreSQL); a configured-but-broken DSN still fails. CI package
  matrices cover all packages, not just the original five.

## Rollback

- Binary only: stop, restore `artex.old` (or the previous image tag), start.
- After a schema migration: restore the dump from step "Before every upgrade".
  Migrations are additive; the old binary generally keeps working, but the
  safest rollback is the full restore.
