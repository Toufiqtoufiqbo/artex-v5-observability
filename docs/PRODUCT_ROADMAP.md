# Product Roadmap

Track: **self-hosted product for security teams** (option B). This document is
the working plan for turning this repository into a shippable product; it is
owned by the maintainer and updated as items land.

## Positioning

ARTEX v5 is an autonomous, LLM-driven pentest platform whose differentiator is
**auditability**: every finding is bound to assets and HTTP evidence, duplicate
intents/findings are collapsed instead of inflating results, execution is
observable (telemetry, diagnostics CLI/API) and the detection/planning quality
is measured by reproducible benchmark suites. The product pitch is therefore
*"pentest results you can prove, not a black box"* - not raw offensive power,
which is table stakes in this market.

## Legal constraints (non-negotiable)

- The codebase is a derivative of ARTEX under **AGPL-3.0**. Distributing it, or
  offering it as a network service, requires keeping the notices and making the
  modified source available. Run `LICENSE` and `NOTICE.md` reviews before every
  public release.
- Use a distinct product brand. "ARTEX" stays a descriptive reference to the
  origin of the software.
- Customer data goes to whatever LLM endpoint the operator configures. Ship a
  clear data-flow document and make the provider explicit per task.

## Level 1 - shippable self-hosted release (weeks)

- [x] Merge the open feature PRs; keep `main` green (`go build`, `go vet`).
- [x] Close reachable dependency vulnerabilities. NOTE: the earlier
      `govulncheck: 0` claim was FALSE when made — the CI run on `main` failed
      with 6 reachable **standard-library** CVEs (net/http, mime/multipart;
      GO-2026-7049/7039/7037/6859/7051/7052, `go1.26.3`, fixed in `go1.26.12`).
      Resolved by raising the toolchain; verified locally on Go 1.26.12.
- [x] Fail-closed scope documented correctly in `README.md`/`QUICKSTART.md`.
- [x] `Dockerfile`: non-root user, pinned Playwright toolchain, Node 22.
- [x] `docker-compose.yml` builds this repository instead of an upstream image.
- [x] Tag `v0.1.0` and verify the `release` workflow: 5 platform zips published,
      all 5 `SHA256SUMS` re-verified against the downloaded assets, GitHub
      Release created. (Docker Hub push stays disabled until registry
      credentials are configured; the job now skips instead of failing.)
- [x] Web session hardening: the JWT lives in an `HttpOnly` cookie
      (`SameSite=Lax`, marker cookie for client routing), no `?token=` on SSE
      URLs, no token in `localStorage`.
- [x] `errcheck` policy: ignore `Close`/`Rollback` noise, gate the rest in CI
      (`.github/workflows/quality.yml`).
- [x] Remove dead code reported by `staticcheck` (`U1000`).
- [x] Upgrade guide: `docs/UPGRADE.md` (binary / Docker / rollback, incl. DB).
- [x] Compose smoke test on a clean runner:
      `.github/workflows/compose-smoke.yml` builds the frontend and the
      embedded-UI binary, starts the stack with disposable volumes and a
      synthetic password, and polls `/api/health`. Observed green in CI
      (run 50661428215): the endpoint answered
      `{"ok":true,"service":"artex","version":"dev"}` and the stack shut down
      cleanly. Writing this test is what exposed the Docker bind-policy defect
      below.
- [x] Docker image boots. `cmd/artex/bind_policy.go` refuses an empty host
      (`:8787`) *before* it consults `ARTEX_ALLOW_NONLOOPBACK_BIND`, so the
      image's original `CMD -addr :8787` could never start even though
      `docker-compose.yml` sets the opt-in. The CMD now spells the bind
      explicitly (`0.0.0.0:8787` / `0.0.0.0:8788`) — the same effective bind,
      and the form the policy already accepts under the opt-in. Guarded by
      `TestDockerfileCmdAddressesAreAcceptable`.
      **Open question for the maintainer:** should the opt-in also be honoured
      for an empty host? The refusal message advertises an escape hatch that
      does not apply to the most common Docker spelling. Left unchanged here
      rather than relaxing a security control inside a security-closure PR.

## Level 2 - multi-user product (months)

- [x] Users table + roles (admin / operator / viewer) + per-user sessions.
      `users` table + `db/users.go`; the legacy single-admin password is migrated
      into an admin row (`ARTEX`) on first start. JWT carries username + role and
      the account row is authoritative while any account exists (disabled/deleted
      users lose access on the next request, role changes apply immediately).
      `/api/auth/me`; admin-only `/api/users` CRUD + password reset; role policy
      enforced in `requireAuth` (viewer read-only, operator cannot manage users,
      admin everything). Login page takes any username. Migration, lifecycle and
      role-enforcement tests added.
- [x] Audit trail for every state-changing action (who ran what against which
      target). `audit_log` table (append-only) + middleware in `server/audit.go`
      records every authenticated `POST/PUT/PATCH/DELETE` (actor, role, method,
      path, status, client IP) and sign-in / logout / password-change events;
      rejected 401/403 attempts with a valid signed token are recorded too.
      Bodies, headers, query strings and secrets are never stored. Admin-only
      `GET /api/audit-log` (the pre-existing `GET /api/audit` agent tool-call
      feed is unchanged) with filters + cursor pagination, admin UI at
      `/system/audit`. Audit writes are best effort and never fail the request;
      no retention/pruning policy yet.
- [x] Per-user task ownership for the task lifecycle. `tasks.owner_username`
      (case-insensitive; pre-existing rows are backfilled to the oldest active
      admin by `migrateTaskOwnership`). API-created tasks are stamped with the
      caller; orchestrator-spawned tasks inherit the calling run's task owner
      (trusted run attribution), then the `parent_ref`/active task owner.
      Admin sees every task; operator/viewer only their own (legacy unowned
      rows are admin-only). Enforced on the task list, `/api/tasks/{id}...` and
      `/api/task-archives/{id}...`, explicit `?task=`/`?task_id=` selectors,
      `POST /api/active` and `POST /api/chat/upload?scope=task`, source-task
      references, batch control/category/archive requests and the archive
      list. Deleting a user who still owns tasks (including archived ones) is
      refused (409); admin-only `POST /api/users/{id}/transfer-tasks` moves
      them first (UI: 转移任务 dialog on /system/users).
- [x] Extend task ownership to the findings read surfaces. Findings are scoped
      through their task's owner (`lower(COALESCE(t.owner_username,''))`):
      global list / paginated / global-dedup, groups, asset tree, export
      (filtered + selected ids), stats (live + cold archive aggregates),
      active-retest list, and per-finding detail / lineage / patch / delete /
      deepen / retests / traffic all enforce ownership at the handler
      (`authorizeFindingAccess`, plus `?task=` / `?context_task=` selectors via
      `resolveVisibleTask` / `authorizeTaskAccess`); `/api/exploration/findings/{id}...`
      is ownership-checked in the middleware (403 无权访问该漏洞). Task-scoped
      read surfaces (activity feed/history/detail, intents, exploration graph,
      coverage / scope / asset refs) hide inherited data from direct source
      tasks that now belong to another account, and the process-wide active
      task is hidden from non-admins when it is foreign. Transferring a task
      immediately moves its findings and inherited history with it.
- [x] Extend task ownership to the operations surfaces: tool-execution history
      (`/api/commands`, `/api/commands/stats`) and the LLM-record surfaces
      (`/api/llm/records...`, task picker, scoped delete, per-model token view)
      are owner-scoped through the task registry (`?task=` now means the task
      id everywhere; the free-text `llm_records.task_id` resolves registry-id
      first, exploration-id only as a fallback). `GET /api/intercept/task/{id}`
      is ownership-checked in the middleware and the body-carried `task_id` of
      `POST /api/assets` is authorized in the handler.
- [x] Extend task ownership to the chat threads. `conversations.owner_username`
      (case-insensitive; startup backfill: retest threads inherit the retested
      finding's task owner, other legacy threads go to the oldest active admin,
      same policy as tasks). Creation stamps the signed-in account; triggered
      fires belong to the task that fired them. The list, per-thread routes
      (rename / profile / messages / detail / stop / send / delete), the batch
      delete gate, the conversation token summaries and the side-question
      parent check are all owner scoped (403 无权访问该会话).
- [x] Extend task ownership to the traffic store. Exchanges are matched to
      accounts through `capture_ownership` (exchange → capturing task →
      owner): the list, host picker, exchange read and blob read are scoped to
      the caller's own tasks (unattributed exchanges are admin-only; a blob is
      readable when ANY exchange referencing it belongs to the caller), and
      every traffic mutation (host delete, batch host delete, purge-all) is
      admin-only — a host sweep can cross tenants by construction.
- [x] Extend task ownership to the diagnostics surfaces. Telemetry events carry
      the task registry id they were emitted under:
      `/api/diagnostics/task` and `/api/diagnostics/timeline` are
      ownership-checked (a foreign or non-numeric task id answers
      `403 无权访问该诊断记录`), `/api/diagnostics/run` and
      `/api/diagnostics/tools` only expose the events emitted under the
      caller's own tasks (unattributed events are admin-only; a run with no
      visible events answers an empty list, never a distinguishing error), and
      the registry-wide views (`/summary`, `/trend`, `/compare`) — the metric
      table has no task dimension — are admin-only.
- [x] Owner-filter the dashboard token view (`GET /api/tokens/usage`, the
      per-profile `llm_usage` ledger). The ledger is keyed by the free-text
      `task_id` column with the same semantics as `llm_records`, so
      `UsageByProfile` / `UsageDaily` take an owner filter (registry-id space
      authoritative, unattributed rows admin-only) and the cold-archive merge
      uses the owner-scoped aggregate reader. A non-admin only sees the spend
      metered under their own tasks; admins keep the global view. With this,
      every data surface of the platform is owner scoped.
- [ ] Central LLM key management with a documented data-retention policy per
      provider.
- [ ] Backup / restore / retention tooling for PostgreSQL, traffic stores and
      evidence blobs.
- [ ] SSO (OIDC) for teams.
- [ ] Licensing: decide open-core split (AGPL core + commercially licensed
      additions that are cleanly separable).

## Level 3 - commercial differentiation (later)

- [ ] Client-ready report export from findings + evidence (the auditable story).
- [ ] Integrations: Jira, Slack/Teams, CI gates.
- [ ] Benchmark results published per release as reproducible proof of quality.
- [ ] Managed/hosted offering (only after the AGPL and data-protection review).

## Operating rules

- Every change lands through a PR with `go build ./...`, `go vet ./...` and the
  relevant `go test` packages green.
- Security fixes never wait for a release train.
- `reports/` describes research phases; this file describes the product.
