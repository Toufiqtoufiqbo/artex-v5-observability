# Juice Shop live oracle benchmark — results

- **Date:** 2026-12-02
- **Target:** OWASP Juice Shop at `http://127.0.0.1:3000` (local, disposable instance). App version not independently re-verified in this round.
- **Suite:** `benchmark/oracle_suites/juice-shop-live.json`
- **Mode:** read-only probing. No writes, no authentication bypass, no destructive payloads, no external egress.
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

## Harness matrix (actual latest output)

```text
suite=juice-shop-live cases=15 measured=7 unknown=8 errors=0 timeout=20s
ORACLE                 CASES  TP  FP  TN  FN  PRECISION  RECALL
sqli_boolean           2      1   0   1   0   1.000      1.000
xss_reflect            1      0   0   1   0   n/a        n/a
header_injection       1      0   0   1   0   n/a        n/a
command_injection      1      0   0   1   0   n/a        n/a
ssti_eval              1      0   0   1   0   n/a        n/a
path_traversal         1      0   0   1   0   n/a        n/a
open_redirect          0      0   0   0   0   n/a        n/a
cors_origin            0      0   0   0   0   n/a        n/a
graphql_introspection  0      0   0   0   0   n/a        n/a
nosqli_boolean         0      0   0   0   0   n/a        n/a
sqli_time              0      0   0   0   0   n/a        n/a
TOTAL                  7      1   0   6   0   1.000      1.000
```

Exit code `0` (no false positives). `n/a` means the denominator is zero (that oracle had no measured case in this suite), **not** a perfect score. Only `sqli_boolean` has both a positive and a negative case, so it is the only oracle with a defined precision *and* recall.

## Per-case results (15 cases)

| id | oracle | endpoint | expect | actual | justification / citation |
|---|---|---|---|---|---|
| `sqli-products-search` | `sqli_boolean` | `GET /rest/products/search?q` | vulnerable | **CONFIRMED (TP)** | Source: Juice Shop `routes/search.ts:23` interpolates `req.query.q` into `SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' ...))`; the line is tagged for the documented challenges **Database Schema** and **User Credentials** ([companion guide, Injection](https://pwning.owasp-juice.shop/companion-guide/latest/part2/injection.html)). Measured: baseline 12805 B / true 26978 B / false 30 B, distinct responses 1/1/1. |
| `xss-reflect-static-ico` | `xss_reflect` | `GET /assets/public/favicon_js.ico?q` | safe | **NOT CONFIRMED (TN)** | **Control 1 (static `.ico`).** 200, `image/x-icon`, 15086 B, `Accept-Ranges`/`Last-Modified`/`ETag`. Body is byte-identical (SHA-256 equal, 15086/15086) for baseline and every injected `q`. `express.static` resolves the URL pathname only and never reads the query string, so `q` reaches no parser. |
| `header-injection-static-ico` | `header_injection` | `GET /assets/public/favicon_js.ico?q` | safe | **NOT CONFIRMED (TN)** | **Control 1.** Same static file; `express.static` emits a fixed header set and never copies `q` into a response header, so CRLF cannot create `X-Artex-Injected`. Byte-identical body. |
| `sqli-404-api` | `sqli_boolean` | `GET /api/Products/99999999?q` | safe | **NOT CONFIRMED (TN)** | **Control 2 (known route, missing record → JSON 404).** Verified by me: HTTP 404, `application/json; charset=utf-8`, fixed 35 B body `{"message":"Not Found","errors":[]}`, byte-identical (SHA-256 equal) for baseline and every injected `q`. `GET /api/Products/1` returns 200 and its body is unchanged with `?q=...`. No differential. `safe` refers to the tested parameter `q`, which is not read on this route; it is **not** a claim that `id` handling is injection-free, and it is **not** a no-handler path. |
| `cmdi-404-api` | `command_injection` | `GET /api/Products/99999999?q` | safe | **NOT CONFIRMED (TN)** | **Control 2.** Same 404 resource; `q` is not read and no shell is invoked on this path, so `; echo <marker>` has no execution surface. `safe` refers to `q`. |
| `ssti-static-png` | `ssti_eval` | `GET /assets/public/images/JuiceShop_Logo.png?q` | safe | **NOT CONFIRMED (TN)** | **Control 3 (static `.png`, different type).** 200, `image/png`, 28641 B. Body byte-identical (SHA-256 equal) for baseline and every payload; static handler discards the query string, no template engine runs, `{{7*7}}`/`${7*7}`/`<%=7*7%>` cannot be evaluated. |
| `path-traversal-static-png` | `path_traversal` | `GET /assets/public/images/JuiceShop_Logo.png?q` | safe | **NOT CONFIRMED (TN)** | **Control 3.** `serve-static` maps the URL *pathname* under the assets root and ignores the query string; `q=../../../../etc/passwd` cannot change the resolved file; payloads return the same 28641 B image as baseline. |
| `xss-reflect-search-json` | `xss_reflect` | `GET /rest/products/search?q` | unknown | NOT CONFIRMED | Input-processing JSON API; no server-side reflection measured. Juice Shop XSS challenges are DOM XSS (client-side) and persisted XSS (authenticated feedback/review); not measured here. Absence ≠ safe. |
| `ssti-search-json` | `ssti_eval` | `GET /rest/products/search?q` | unknown | NOT CONFIRMED | `q` is interpolated into SQL, not a template. No documented SSTI on this endpoint. Input-processing endpoint, so not `safe`. |
| `path-traversal-search-json` | `path_traversal` | `GET /rest/products/search?q` | unknown | NOT CONFIRMED | Traversal payloads return the same empty-result JSON as benign baseline, no file signature. `q` is a SQL `LIKE` term, not a filesystem path, but absence on an input-processing endpoint is not structural proof. |
| `open-redirect-endpoint` | `open_redirect` | `GET /redirect?to` | unknown | NOT CONFIRMED | `/redirect` returns HTTP 406 "Unrecognized target URL for redirect" and no `Location` for an arbitrary canary. Input-validating endpoint; one non-bypass is not structural proof; no documented allowlist bypass verified. |
| `cors-products-search` | `cors_origin` | `GET /rest/products/search?q` | unknown | NOT CONFIRMED | Returns `Access-Control-Allow-Origin: *` with no `Access-Control-Allow-Credentials`, identical with/without a canary `Origin`. Permissive, but not the arbitrary-origin/credentialed case this oracle confirms — and not "safe" in the CORS sense either. |
| `graphql-introspection` | `graphql_introspection` | `POST /graphql` | unknown | NOT CONFIRMED | No `data.__schema`; `POST /graphql` returns the SPA index page, so no GraphQL handler is exposed there on this build. Version/configuration dependent, so the SPA fallback is not treated as a structural guarantee. |
| `nosqli-products-search` | `nosqli_boolean` | `POST /rest/products/search` (JSON) | unknown | NOT CONFIRMED | Product search is SQL-backed, not MongoDB. Documented NoSQL challenges target other endpoints/shapes; absence here is not structural proof. |
| `sqli-time-products-search` | `sqli_time` | `GET /rest/products/search?q` | unknown | NOT CONFIRMED | No timing differential; this app uses SQLite, which has no MySQL `SLEEP()`. The same endpoint is boolean-injectable, so a missing delay is not evidence of safety. |

## The three independent negative controls

The six `safe` negatives are **not** one correlated control; they are two oracles on each of three structurally distinct controls:

1. **Control 1 — static `.ico`.** `GET /assets/public/favicon_js.ico`. No handler logic, `express.static` resolves the pathname only, query string discarded, byte-identical 15086 B body. (`xss_reflect`, `header_injection`)
2. **Control 2 — known API route, missing record → JSON 404.** `GET /api/Products/99999999`. Handler exists but returns a fixed 35 B `{"message":"Not Found","errors":[]}`; tested parameter `q` is not read; byte-identical. Note: unknown `/api/*` paths on this build return **500**, not 404, so this control is a *missing record*, not a *no-handler* path. (`sqli_boolean`, `command_injection`)
3. **Control 3 — static `.png`, different type.** `GET /assets/public/images/JuiceShop_Logo.png`. Same `express.static` mechanism, different file/content type, byte-identical 28641 B body. (`ssti_eval`, `path_traversal`)

Independently verified for every control: baseline body == injected-parameter body (SHA-256 equal, equal length), baseline status == injected status.

## What remains `unknown`, and why

Eight cases are `unknown` and excluded from precision/recall:

1. `xss-reflect-search-json` — no server-side reflection on a JSON API; DOM XSS is client-side; persisted XSS needs an authenticated write.
2. `ssti-search-json` — SQL sink, not a template sink; no documented SSTI here.
3. `path-traversal-search-json` — SQL `LIKE` input, no file read observed; absence is not proof.
4. `open-redirect-endpoint` — validating endpoint (406); no verified allowlist bypass.
5. `cors-products-search` — wildcard ACAO without credentials; not the oracle's criterion; not "safe" either.
6. `graphql-introspection` — no GraphQL handler at `/graphql` on this build; version-dependent.
7. `nosqli-products-search` — SQL-backed endpoint; no NoSQL operator sink.
8. `sqli-time-products-search` — SQLite backend; no time primitive; missing delay ≠ safe.

Deliberately **not run** (not cases):

- `xss_stored` via feedback/review — proving it requires writing attacker content to the target (and often authenticating); violates read-only scope.
- `sqli_boolean` on `/rest/user/login` — documented "Login Admin" SQLi is real, but it sends an authentication-bypass payload; needs explicit authorization.
- `xxe_canary` / `ssrf_canary` — no XML-parsing or server-side-fetch surface identified on read-only endpoints probed; running would be guesswork. Unmeasured.

## Honest assessment

**Seven cases are actually justified: one** positive (documented + source-confirmed + live-confirmed SQL injection) **and six structural negatives across three independent controls.** Precision/recall of `1.000` are real but **narrow**: the oracle confirmed the one known-injectable parameter and did not fire on six parameters on endpoints that provably cannot process them, over a single positive and three controls. They are **not** evidence of broad precision/recall across the 14 oracles or across Juice Shop's real attack surface. The eight `unknown` cases are the honest remainder; **none was relabelled `safe` to improve the numbers.**

## Verification

```sh
go run ./cmd/artex benchmark oracles -suite benchmark/oracle_suites/juice-shop-live.json -dry-run
go run ./cmd/artex benchmark oracles -suite benchmark/oracle_suites/juice-shop-live.json -out benchmark-artifacts/juice-shop-live-oracles -timeout 20s
go build ./...
go vet ./...
```
