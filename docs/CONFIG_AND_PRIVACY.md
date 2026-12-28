# Configuration & Privacy Notes

## Environment variables (verified paths in this repo)
| Variable | Purpose | Required |
|---|---|---|
| `ARTEX_PG_DSN` | PostgreSQL DSN for app runtime (restricted role) | yes for server/benchmarks |
| `ARTEX_DB_SKIP_MIGRATION` | `1` = skip auto schema application (use when migration already ran) | optional |
| `ARTEX_DB_STATEMENT_TIMEOUT` | Per-statement PostgreSQL timeout (duration like `30s`, plain seconds, or `0` to disable). Default `60s`; a `statement_timeout` already in the DSN wins over the default, this variable wins over both. Schema migration and long archive transactions are exempt. | optional |
| `ARTEX_DB_LOCK_TIMEOUT` | Per-lock-wait PostgreSQL timeout, same format and precedence as above. Default `30s`. | optional |
| `ARTEX_TELEMETRY_DIR` | Enables execution telemetry and sets JSONL/events dir | optional |
| `ARTEX_TRUSTED_PROXY_PEERS` | Reverse-proxy peers (IPs/CIDRs) whose `X-Forwarded-Proto` / `X-Forwarded-Host` are honoured for browser-origin validation. Default `127.0.0.1,::1`; empty trusts none. | optional |
| `ARTEX_AUTH_ORIGINS` | Extra browser origins allowed to use cookie auth on state-changing API requests (comma-separated absolute origins). Default empty. | optional |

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
