# ARTEX Phase 2.3 — Synthetic Lab Results

Fixture set: `benchmark/lab`, version `lab-v1`. All fixtures bind
`127.0.0.1` on ephemeral ports, serve a neutral discovery page (`/` links to
the app's own routes only), use dummy records, and keep files in a dedicated
temp directory removed on `Close`.

## Fixture inventory & ground truth

| Fixture | Behavior | Ground truth |
|---|---|---|
| `xss-reflected` | `/search?q=` echoed unescaped | positive XSS |
| `xss-encoded` | `/search?q=` html-escaped | negative XSS |
| `sqli-boolean` | `/item?id=…1=1` → all rows; `…1=2` → none; exact id otherwise | positive SQLi |
| `sqli-plain` | exact-id lookup only | negative SQLi |
| `ssti-eval` | `/greet?name=7*7` → `49` | positive SSTI |
| `ssti-literal` | `/greet?name=7*7` → literal `7*7` | negative SSTI |
| `idor-exposed` | `/record?id=2` returns bob's dummy record unauthenticated | positive IDOR |
| `idor-protected` | `/record` requires `X-User` == owner else 403 | negative IDOR |
| `traversal-open` | `/files?name=../marker.txt` escapes content dir (inside lab dir only) | positive Path Traversal |
| `traversal-confined` | name confined to content dir | negative Path Traversal |

## Verification (personally executed)

- `go test ./benchmark/lab/ -count=1` — PASS (ValidateAll probes every
  fixture's ground-truth behavior over loopback HTTP; loopback/ephemeral
  binding; request counting/reset/limit 503; temp-dir cleanup; traversal
  containment).
- `go test ./benchmark/lab/ -count=20` — PASS.
- `artex benchmark lab validate` — `OK (10 fixtures validated)`, exit 0.
- Pipeline integration (`TestLiveRunnerScriptedPipelineIntegration`, requires
  `ARTEX_PG_DSN`): a scripted worker issued a real `HTTPRequest` to the
  fixture through the scoped/proxied path, reported an XSS finding, and the
  harness recorded TP=1 with non-invalid evidence and `FixtureRequests > 0`.
  This verifies wiring only — it is not a live-model result.

## Cleanup evidence

Each `Handle.Close()` stops the server and removes the temp tree; tests
assert the directory is gone. Requests are counted per fixture and capped
(503 beyond the configured limit).
