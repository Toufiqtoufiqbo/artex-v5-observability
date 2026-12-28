# Configuration & Privacy Notes

## Environment variables (verified paths in this repo)
| Variable | Purpose | Required |
|---|---|---|
| `ARTEX_PG_DSN` | PostgreSQL DSN for app runtime (restricted role) | yes for server/benchmarks |
| `ARTEX_DB_SKIP_MIGRATION` | `1` = skip auto schema application (use when migration already ran) | optional |
| `ARTEX_DB_STATEMENT_TIMEOUT` | Per-statement PostgreSQL timeout (duration like `30s`, plain seconds, or `0` to disable). Default `60s`; a `statement_timeout` already in the DSN wins over the default, this variable wins over both. Schema migration and long archive transactions are exempt. | optional |
| `ARTEX_DB_LOCK_TIMEOUT` | Per-lock-wait PostgreSQL timeout, same format and precedence as above. Default `30s`. | optional |
| `ARTEX_TELEMETRY_DIR` | Enables execution telemetry and sets JSONL/events dir | optional |
| `ARTEX_TRUSTED_PROXY_PEERS` | Reverse-proxy peers (IPs/CIDRs) whose `X-Forwarded-Proto` / `X-Forwarded-Host` are honoured for browser-origin validation. Default (unset or empty) `127.0.0.1,::1` — there is currently no spelling for "trust no peer"; set it to the proxy's IP/CIDR when the proxy is not on the same host. | optional |
| `ARTEX_AUTH_ORIGINS` | Extra browser origins allowed to use cookie auth on state-changing API requests (comma-separated absolute origins). Default empty. | optional |
| `ARTEX_ALLOW_LOCAL_SHELL` | `1` enables host execution surfaces: Bash tool, custom command/script tools, and MCP **stdio** servers. Default off (fail-closed). Only enable when everyone who can configure tools/MCP is trusted with host code execution; MCP management itself is admin-only. | optional |
| `ARTEX_ALLOW_PLATFORM_TOOLS` | `1` enables LLM-facing platform tools (`create_mcp`, `create_custom_tool`, `create_skill`, `delete_assets_by_host`, …). Default off so a prompt-injected agent cannot persist host configuration; when enabled, calls queue for admin approval (`/api/platform-approvals`) instead of executing immediately, and every outcome is audit-logged. | optional |
| `ARTEX_PLATFORM_TOOLS_AUTO_APPROVE` | `1` skips the platform-tool approval queue and executes LLM platform calls immediately. Trusted single-user setups only — this removes the human check the queue exists for. | optional |
| `ARTEX_PLATFORM_APPROVAL_TTL_HOURS` | Hours a queued platform-tool approval stays decidable (default 24, clamped 1–168). Expired requests never execute. | optional |
| `ARTEX_TRUSTED_PROVIDER_HOSTS` | Hosts (`host` or `host:port`, comma-separated) LLM connection tests may dial. Empty refuses all connection tests; metadata addresses are always refused. | optional |
| `ARTEX_CUSTOM_TOOL_HTTP_TEST_HOSTS` | Same allowlist for HTTP custom-tool test runs. Empty refuses all test runs. | optional |
| `ARTEX_MCP_ALLOWED_HOSTS` | Allowlist for remote MCP (http/sse) destinations. | optional |
| `ARTEX_MCP_INSECURE_HOSTS` | Hosts for which MCP TLS verification may be skipped (self-signed); ignored for other hosts. | optional |
| `ARTEX_LLM_PROXY` | Refused if set: a provider proxy would take the TCP dial away from the pinned trusted provider host (egress DENY). Profile save and model-list probes reject a proxy with the same reason. | optional |
| `ARTEX_EGRESS_ALLOWLIST` | Egress hosts for the traffic-recording proxy. Empty = deny-all capture (proxied tool requests fail 502). | optional |
| `ARTEX_ALLOW_NONLOOPBACK_BIND` | `1` permits binding wider than loopback (Docker sets it inside the container; compose still publishes loopback only). Empty-host addresses (`:8787`) are refused regardless — spell the bind (`127.0.0.1:8787`, `0.0.0.0:8787`). | optional |

In Docker, set these in `.env`: `docker-compose.yml` passes them through to
the `artex` container explicitly. A variable present only in `.env` but not
in the compose `environment:` block would be silently ignored, so a new
operator variable must be added to both places.

## Least privilege
- Migration role: applies `db/schema.sql` (DDL), used only at setup.
- Runtime role: DML only. Test suites that attempt DDL will fail/skip under it — this is expected (documented environmental set in IX.2.2/IX.2.3 reports).

## Telemetry privacy (IX.2.3–IX.2.3.3)
- Events store metadata only: ids, UTC timestamps, durations, outcomes, bounded error class, token counts.
- No prompts, HTTP authorization headers, cookies, DSNs, or private evidence bodies.
- `usage_metadata.available=false` means "provider did not report usage" — **never** 0 tokens.
- Labels are bounded enums (`read|write|shell|web|other`; `validation_error|authorization_rejection|...`). No endpoint strings, task ids, or prompt fragments as metric labels.
- Append-only JSONL with at-most-once rotation; malformed lines are skipped on read; write failures are counted, never fatal to execution.

## Diagnostics API auth
Routes `/api/diagnostics/*` are registered on the same authenticated mux as the rest of the API (`server/server.go`). They expose aggregates/metadata only. Event-store reads (`run`/`task`/`timeline`/`tools`) are owner scoped to the caller's own tasks; the registry-wide views (`summary`/`trend`/`compare`) are admin-only.

## Session and origin policy
- The session token is an `HttpOnly` cookie (`artex_token`, `SameSite=Lax`,
  `Secure` on https). It is never returned in a JSON body and never held by
  browser JavaScript; `artex_auth` is a readable non-sensitive marker only.
- State-changing auth routes (`/api/auth/login`, `/api/auth/init`,
  `/api/auth/change-password`, `/api/auth/logout`) fail closed: missing
  `Origin`+`Sec-Fetch-Site` evidence, `same-site`, `cross-site`, `none`, and
  mismatched ports/schemes are all rejected. Non-browser clients use
  `Authorization: Bearer`. `?token=` authenticates safe methods only.

## Known gaps (do not misread metrics)
- IX.2.1.1 finding-name fallback is now FIXED (see `GLOBAL_REAUDIT_FIXES_RESULTS.md`), but older benchmark artifacts reflect pre-fix behavior.
- `RACE DETECTOR UNKNOWN — ENVIRONMENTAL VERIFICATION DEBT` remains.
- Empty scope remains default-allow — configure explicit scope for every task.
