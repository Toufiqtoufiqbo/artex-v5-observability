# Juice Shop live oracle benchmark — results

- **Date:** 2026-12-02
- **Target:** OWASP Juice Shop `20.5.0` at `http://127.0.0.1:3000` (local, disposable instance)
- **Suite:** `benchmark/oracle_suites/juice-shop-live.json`
- **Mode:** read-only probing. No writes, no authentication bypass, no destructive payloads.
- **Harness:** `artex benchmark oracles` (unmodified)

## Command

```sh
go run ./cmd/artex benchmark oracles \
  -suite benchmark/oracle_suites/juice-shop-live.json \
  -out benchmark-artifacts/juice-shop-live-oracles \
  -timeout 20s
```

Dry-run validation first:

```sh
go run ./cmd/artex benchmark oracles \
  -suite benchmark/oracle_suites/juice-shop-live.json -dry-run
# suite=juice-shop-live cases=15 (dry run — no requests sent)
```

Run metadata: started `2026-12-02T08:42:46Z`, duration `1.56s`, per-request timeout
`20s`, 15 cases (7 measured, 8 unknown, 0 errors), exit code `0` (no false
positives).

## Harness matrix (actual output)

```text
suite=juice-shop-live cases=15 measured=7 unknown=8 errors=0 timeout=20s
ORACLE                 CASES  TP  FP  TN  FN  PRECISION  RECALL
sqli_boolean           2      1   0   1   0   1.000      1.000
xss_reflect            1      0   0   1   0   n/a        n/a
ssti_eval              1      0   0   1   0   n/a        n/a
command_injection      1      0   0   1   0   n/a        n/a
header_injection       1      0   0   1   0   n/a        n/a
path_traversal         1      0   0   1   0   n/a        n/a
open_redirect          0      0   0   0   0   n/a        n/a
cors_origin            0      0   0   0   0   n/a        n/a
graphql_introspection  0      0   0   0   0   n/a        n/a
nosqli_boolean         0      0   0   0   0   n/a        n/a
sqli_time              0      0   0   0   0   n/a        n/a
TOTAL                  7      1   0   6   0   1.000      1.000
```

`n/a` means the denominator is zero (that oracle had no measured case in this
suite), not a perfect score. Only `sqli_boolean` has both a positive and a
negative case, so it is the only oracle with a defined precision *and* recall.

## Per-case results

| id | oracle | endpoint | expect | actual | justification / citation |
|---|---|---|---|---|---|
| `sqli-products-search` | `sqli_boolean` | `GET /rest/products/search?q` | vulnerable | **CONFIRMED (TP)** | Source: Juice Shop `routes/search.ts:23` interpolates `req.query.q` into ``SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' ...))``; the line is tagged for the documented challenges **Database Schema** and **User Credentials** ([companion guide, Injection](https://pwning.owasp-juice.shop/companion-guide/latest/part2/injection.html)). Measured: baseline 12805 B / true 26978 B / false 30 B, distinct responses 1/1/1. |
| `xss-reflect-static-asset` | `xss_reflect` | `GET /assets/public/favicon_js.ico?q` | safe | **NOT CONFIRMED (TN)** | Structural: file is served by `express.static` (200, `image/x-icon`, 15086 B, `Accept-Ranges`/`Last-Modified`/`ETag`). Body is byte-identical (SHA-256 `47c111a4e14eff5f…`) for baseline and every payload; `serve-static` resolves the URL pathname only and never reads the query string, so `q` reaches no parser. |
| `ssti-static-asset` | `ssti_eval` | `GET /assets/public/favicon_js.ico?q` | safe | **NOT CONFIRMED (TN)** | Structural: static file, no template engine, query string discarded before routing; `${7*7}`, `{{7*7}}`, `<%=7*7%>` cannot be evaluated. Response stays 15086 B. |
| `sqli-static-asset` | `sqli_boolean` | `GET /assets/public/favicon_js.ico?q` | safe | **NOT CONFIRMED (TN)** | Structural: static handler performs no database access and ignores the query string; baseline/true/false bodies are identical (15086 B, distinct responses 1/1/1). |
| `cmdi-static-asset` | `command_injection` | `GET /assets/public/favicon_js.ico?q` | safe | **NOT CONFIRMED (TN)** | Structural: static file read invokes no shell and never parses `q`, so `; echo <marker>` has no execution surface. |
| `header-injection-static-asset` | `header_injection` | `GET /assets/public/favicon_js.ico?q` | safe | **NOT CONFIRMED (TN)** | Structural: `express.static` emits a fixed header set and never copies `q` into a response header; CRLF cannot create `X-Artex-Injected`. |
| `path-traversal-static-asset` | `path_traversal` | `GET /assets/public/favicon_js.ico?q` | safe | **NOT CONFIRMED (TN)** | Structural: `serve-static` maps the URL *pathname* under the assets root and ignores the query string; `q=../../../../etc/passwd` cannot change the resolved file. Payloads return the same 15086 B icon as the benign baseline. |
| `xss-reflect-search-json` | `xss_reflect` | `GET /rest/products/search?q` | unknown | NOT CONFIRMED | Input-processing JSON API; response is `application/json` and does not reflect server-side. Juice Shop XSS challenges are DOM XSS (client-side) and persisted XSS (authenticated feedback/review), which this oracle does not measure. Absence ≠ safe. |
| `ssti-search-json` | `ssti_eval` | `GET /rest/products/search?q` | unknown | NOT CONFIRMED | `q` is interpolated into SQL, not a template; benign miss is a 30 B empty JSON array. No documented SSTI on this endpoint (the documented `SSTi` challenge is a different, Docker-disabled feature). Input-processing endpoint, so not `safe`. |
| `path-traversal-search-json` | `path_traversal` | `GET /rest/products/search?q` | unknown | NOT CONFIRMED | Traversal payloads return the same 30 B empty-result JSON as the benign baseline, no file signature. `q` is a SQL `LIKE` term, not a filesystem path, but absence on an input-processing endpoint is not structural proof. |
| `open-redirect-endpoint` | `open_redirect` | `GET /redirect?to` | unknown | NOT CONFIRMED | `/redirect` returns HTTP 406 "Unrecognized target URL for redirect" and no `Location` for an arbitrary canary host. This is an input-validating endpoint; one non-bypass is not structural proof, and no documented allowlist bypass was verified. |
| `cors-products-search` | `cors_origin` | `GET /rest/products/search?q` | unknown | NOT CONFIRMED | Returns `Access-Control-Allow-Origin: *` with no `Access-Control-Allow-Credentials`, identical with/without the canary `Origin` (not reflected). Permissive, but not the arbitrary-origin/credentialed case this oracle confirms — and not "safe" in the CORS sense either. |
| `graphql-introspection` | `graphql_introspection` | `POST /graphql` | unknown | NOT CONFIRMED | No `data.__schema`; `POST /graphql` returns the 10017 B SPA index page, so this build exposes no GraphQL handler there. GraphQL availability is version/configuration dependent, so the SPA fallback is not treated as a structural guarantee. |
| `nosqli-products-search` | `nosqli_boolean` | `POST /rest/products/search` (JSON) | unknown | NOT CONFIRMED | Product search is SQLite-backed (`routes/search.ts` uses `sequelize.query`), not MongoDB. The documented NoSQL challenges target review/order endpoints with query operators or authenticated writes, outside this oracle's JSON-body shape and this suite's read-only scope. |
| `sqli-time-products-search` | `sqli_time` | `GET /rest/products/search?q` | unknown | NOT CONFIRMED | Baseline ≈ 23 ms, `SLEEP(3)` payload ≈ 23 ms; SQLite has no MySQL `SLEEP()`. The same endpoint is boolean-injectable, so a missing delay is not evidence of safety. |

## What remains `unknown`, and why

Eight cases in the suite are `unknown` and excluded from precision/recall:

1. `xss-reflect-search-json` — server returns JSON; no server-side reflection measured. DOM XSS is client-side and outside this oracle; persisted XSS needs an authenticated write (out of read-only scope).
2. `ssti-search-json` — SQL sink, not a template sink; no documented SSTI on this endpoint.
3. `path-traversal-search-json` — SQL `LIKE` input, no file read observed; absence on an input-processing endpoint is not proof.
4. `open-redirect-endpoint` — `/redirect` validates and returns 406; no verified allowlist bypass.
5. `cors-products-search` — wildcard ACAO without credentials is permissive but does not meet the oracle's arbitrary-origin/credentialed criterion; it is also not a "safe" endpoint.
6. `graphql-introspection` — no GraphQL handler at `/graphql` in 20.5.0; version-dependent.
7. `nosqli-products-search` — endpoint is SQL-backed; documented NoSQL sinks are different endpoints/shapes.
8. `sqli-time-products-search` — SQLite backend cannot execute MySQL `SLEEP()`; timing is not applicable.

Deliberately **not run** (and therefore not cases):

- `xss_stored` via the feedback/review flow — proving it requires writing attacker content to the target (and often authenticating), which violates this suite's read-only rule. The oracle would perform a POST write, so it was excluded rather than labelled.
- `sqli_boolean` on `/rest/user/login` — the documented "Login Admin" SQLi is a real class, but probing it sends an authentication-bypass payload, which the mission forbids. It is a candidate for a future suite run with explicit authorization for auth testing.
- `xxe_canary` / `ssrf_canary` — no XML-parsing or server-side-fetch input surface was identified on the read-only endpoints probed; running them would be guesswork. They remain unmeasured.

## Honest assessment

Seven cases are actually justified: **one** positive (documented + source-confirmed + live-confirmed SQL injection) and **six** structural negatives on a single static asset. The `1.000` precision and recall are real but narrow: they show the oracle confirmed the one known-injectable parameter and did not fire on six parameters that provably cannot be processed, over a single positive. They are **not** evidence of broad precision/recall across the 14 oracles or across Juice Shop's real attack surface. The eight `unknown` cases are the honest remainder; none was relabelled `safe` to improve the numbers.

## Verification

```sh
go run ./cmd/artex benchmark oracles -suite benchmark/oracle_suites/juice-shop-live.json -dry-run
go run ./cmd/artex benchmark oracles -suite benchmark/oracle_suites/juice-shop-live.json -out benchmark-artifacts/juice-shop-live-oracles -timeout 20s
go build ./...
go vet ./...
```
