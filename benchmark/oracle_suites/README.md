# Probe oracle benchmark suites

This directory holds suites for `artex benchmark oracles`. A suite is a list of
one-oracle measurements against explicitly listed HTTP targets, each with
independently authored ground truth. The command produces a confusion matrix
(TP/FP/TN/FN), precision and recall **per oracle**.

The Suites here are read-only probes. They are not exploits and they do not
write to the target.

## Run it

Against a local OWASP Juice Shop:

```sh
# terminal 1 — a disposable local instance you control
docker run --rm -p 3000:3000 bkimminich/juice-shop

# terminal 2 — from the artex repository root
go run ./cmd/artex benchmark oracles \
  -suite benchmark/oracle_suites/juice-shop.json \
  -out benchmark-artifacts/juice-shop-oracles
```

Other invocations:

```sh
# validate and print the plan without sending any request
go run ./cmd/artex benchmark oracles -suite benchmark/oracle_suites/juice-shop.json -dry-run

# machine-readable report on stdout (artifacts are still written)
go run ./cmd/artex benchmark oracles -suite ... -json

# bound each HTTP request; the whole oracle run is derived from it and capped
go run ./cmd/artex benchmark oracles -suite ... -timeout 30s
```

Artifacts (`oracle-report.json`, `oracle-report.md`) are written to `-out`,
which defaults to `benchmark-artifacts/<timestamp>-oracles`.

Exit codes:

| code | meaning |
|---|---|
| 0 | no false positives |
| 1 | at least one **false positive** — a `safe` case was confirmed |
| 2 | bad flags, unreadable/invalid suite, or artifacts could not be written |

False positives are the dangerous class: a confirmed-but-safe parameter is how a
report gains a finding that is not real. Any FP fails the command.

## Suite format

```json
{
  "name": "juice-shop",
  "description": "optional human context",
  "cases": [
    {
      "id": "sqli-search",
      "oracle": "sqli_boolean",
      "url": "http://127.0.0.1:3000/rest/products/search",
      "param": "q",
      "method": "GET",
      "expect": "vulnerable",
      "note": "why this ground truth is defensible"
    }
  ]
}
```

| field | required | meaning |
|---|---|---|
| `id` | yes | unique case id |
| `oracle` | yes | one of the 14 Probe oracles (`sqli_boolean`, `sqli_time`, `xss_reflect`, `xss_stored`, `ssti_eval`, `path_traversal`, `open_redirect`, `cors_origin`, `header_injection`, `command_injection`, `graphql_introspection`, `nosqli_boolean`, `xxe_canary`, `ssrf_canary`) |
| `url` | yes | absolute `http(s)://` target the case is authorised to contact |
| `param` | yes | parameter under test |
| `method` | no | `GET` (default) or `POST` |
| `read_url` | no | `xss_stored` only: independent endpoint that renders the stored value |
| `body_format` | no | `form` (default) or `json` for POST |
| `extra` | no | other parameters sent unchanged |
| `headers` | no | extra request headers (never written to artifacts) |
| `expect` | yes | `vulnerable`, `safe` or `unknown` |
| `note` | no | ground-truth justification, measurement, or why it is unknown |

Decoding is strict: unknown fields are rejected so a typo cannot silently change
a case.

### `expect` semantics and the matrix

| expect | oracle confirms | outcome |
|---|---|---|
| `vulnerable` | yes | TP |
| `vulnerable` | no | FN |
| `safe` | yes | **FP** |
| `safe` | no | TN |
| `unknown` | either | reported, **excluded** from precision/recall |

`unknown` exists on purpose. A case may be interesting to run before anyone has
established ground truth; running it is useful, but counting its result as a
correct detection (or as proof of safety) would be inventing truth. Unknown
cases appear in the per-case table and in the `unknown` counter, never in
precision or recall.

Errored cases (a request failed, timed out, or the oracle could not measure) are
also excluded from the matrix: a failed request is not a clean negative. They
are counted in `errors` and listed in the report.

Ratios are `n/a` when their denominator is zero. `n/a` is not a perfect score.

### Ground-truth labelling rules (contract)

A suite is only as good as its `expect` values, so these rules are strict:

- **`vulnerable`** requires **both**:
  1. the oracle returns `VERDICT: CONFIRMED` on a live run, **and**
  2. an independent justification: a documented challenge for that exact
     class/endpoint (name it and cite the URL/source), or the application
     source/handler showing the vulnerable pattern (cite path and line).

  "The oracle said so" is not independent justification.

- **`safe`** requires **both**:
  1. the endpoint is **structurally incapable** of the class — for example a
     static asset served by middleware that ignores query parameters, a
     404-only path, or a handler that performs no input processing, **and**
  2. the oracle returns `VERDICT: NOT CONFIRMED` there.

  Record the structural reason in `note`. Do **not** label an endpoint `safe`
  merely because an oracle did not confirm on an input-processing endpoint:
  absence of a detection is not proof of safety.

- **`unknown`** is everything else. It is the correct answer whenever the
  label cannot be justified. `unknown` cases run and are reported but are
  excluded from precision and recall.

Never relabel `unknown` as `safe` to make the numbers look better. A suite with
three defensible cases is better than twenty invented ones.

## Writing your own suite

1. Choose a target you own or have written authorization to test. List every
   endpoint in the suite; that list **is** the authorization the harness uses.
2. For each case, write down independently defensible ground truth. "The oracle
   said so" is not ground truth.
3. If you cannot establish truth, use `"expect": "unknown"` and say why in
   `note`.
4. Keep `safe` cases close to their `vulnerable` twin (same endpoint shape,
   different parameter or hardened fixture) so precision is meaningful.

Review the `agent/oracle_quality_test.go` corpus and
`benchmark/oracles_test.go` for the shape of constructed vulnerable/safe twins.

## Safety rules

- Only probe systems you own or are explicitly authorised to test. The suite is
  a declaration of that authorization; do not point it at a third party.
- Read-only probing only. The oracles send differential or canary payloads but
  never write, delete, exfiltrate, chain commands or run a DoS.
- The OOB oracles (`xxe_canary`, `ssrf_canary`) use an in-process loopback
  listener as the canary; the injected canary is never an external host.
  `open_redirect` never follows the redirect, and `cors_origin` never contacts
  the canary origin.
- Run against a disposable local instance (e.g. a container). Do not run against
  shared staging or production.
- Do not put secrets (tokens, cookies, passwords, API keys) in `headers` of a
  committed suite, and do not paste them into `note`. Artifacts do not include
  request headers, but oracle output can contain target response fragments —
  treat artifacts as sensitive.
- Keep suites bounded. Each case runs a handful of requests; do not add hundreds
  of cases against one small target.

## Limitations

- `benchmark/oracle_suites/juice-shop.json` is a starter. Only `sqli_boolean` on
  `/rest/products/search?q` has reviewed ground truth; the rest are `unknown` by
  design, so its precision/recall covers one oracle only.
- `benchmark/oracle_suites/juice-shop-live.json` is the reviewed live suite
  (Juice Shop 20.5.0). It has one `vulnerable` case (documented SQL injection in
  product search), six structural `safe` negatives on a static asset, and eight
  `unknown` cases. See `juice-shop-live-results.md` for the measured matrix,
  citations and the explicit list of what remains unknown.
- The offline self-test (`go test ./benchmark -run TestOracleBenchmarkSelfTest -v`)
  covers three oracles end to end (`sqli_boolean`, `xss_reflect`,
  `path_traversal`) against constructed fixtures. The remaining oracles are
  exercised by their own package tests, not by this harness yet.
- Measurements are point-in-time. A target can change between runs; re-review
  ground truth when a case starts disagreeing.
