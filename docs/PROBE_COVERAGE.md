# Probe Coverage (oracle level)

`GET /api/tasks/{id}/probe-coverage` — read-only, JWT-authenticated like every
other `/api/tasks/{id}/...` route.

## Asset coverage vs. probe coverage

Two different questions, two different endpoints:

| Endpoint | Question it answers |
|---|---|
| `GET /api/tasks/{id}/coverage` | Which **in-scope assets** were touched at all (denominator / tested / backlog). |
| `GET /api/tasks/{id}/probe-coverage` | Which **(endpoint, parameter, oracle)** measurements were actually run, and what each verdict was. |

Asset coverage says "we looked at `/login`". Probe coverage says "on `/login`
we ran `sqli_boolean` against `user` and it was **not confirmed**; we never ran
`xxe_canary` anywhere". A high `confirmed=...` count in a finding list without
this report cannot distinguish *probed and safe* from *never probed*.

## Response

```json
{
  "task_id": 1,
  "total_probes": 12,
  "by_oracle": [
    {"oracle": "sqli_boolean", "attempted": 5, "confirmed": 1, "negative": 4, "error": 0}
  ],
  "probes": [
    {
      "oracle": "sqli_boolean",
      "url": "http://target.example/search",
      "param": "q",
      "method": "GET",
      "verdict": "confirmed",
      "at": "2026-12-02T08:54:16Z"
    }
  ],
  "unprobed_oracles": ["xxe_canary", "ssrf_canary"],
  "truncated": false
}
```

- `verdict` ∈ `confirmed | negative | error`.
  - `confirmed` — the oracle observed its positive differential (the `VERDICT: CONFIRMED` line).
  - `negative` — the oracle ran and did **not** confirm (`VERDICT: NOT CONFIRMED`).
    **`negative` does not mean "safe"** — it means "probed once/few times under
    these payloads and not confirmed". Different payloads, encodings, auth
    state or timing may still expose the bug.
  - `error` — the attempt produced no trustworthy verdict: the tool call
    failed, the request errored before a verdict line, or the output was
    malformed. It was still *attempted*, so it is never counted as `negative`.
- `attempted` = `confirmed + negative + error`.
- `unprobed_oracles` — the canonical Probe oracle kinds
  (`agent.ProbeOracleKinds()`) that have **zero** recorded attempts for this
  task. An oracle that was attempted but only errored is **not** listed here;
  it appears in `by_oracle` with `error > 0`.
- `probes` — most recent first, capped at 500. `truncated: true` means older
  attempts exist that are not listed; `by_oracle` and `unprobed_oracles` still
  cover all attempts up to an internal 5000-row aggregation bound.
- `total_probes` — the true count of recorded Probe results (independent of
  the `probes` cap).
- `unknown` — an attempt whose oracle could not be attributed (e.g. the tool
  result was garbage and the input was not recorded). It is counted in
  `total_probes` rather than dropped.

## Data source and privacy

No schema change was required. Each Probe call already leaves two `activity`
rows in the task's exploration:

- `kind='tool_use', tool='Probe'` — the input JSON (`url`, `param`, `method`,
  `kind`, plus `headers`/`extra` which are **not** read by this endpoint).
- `kind='tool_result', tool='Probe'` — the oracle output text containing
  `oracle=<kind>` and the `VERDICT:` line.

Rows are joined by `tool_use_id`. The report is therefore retroactive: probes
recorded before this endpoint existed are included.

Privacy rules enforced by the handler:

- Only `url`, `param`, `method`, `oracle`, `verdict`, `at` are emitted.
- Headers, cookies, bodies and the tool input as a whole are never marshalled.
- `url` is reduced to `scheme://host/path`; userinfo, query string and fragment
  are stripped (query strings can carry session tokens or probe payloads).

## Limitations

- The report reflects **activity rows**, so it only sees probes run by a worker
  inside this task. Probe-like testing done with `Bash`/`HTTPRequest` is not
  counted (it is not the Probe tool).
- Verdicts are parsed from the Probe output text; the oracle logic and output
  format are unchanged.
- `negative` is a single-observation signal, not a proof of safety.
- Once a task exceeds ~5000 probe attempts, aggregates are computed over the
  most recent 5000 (the `truncated` flag is already true at 500).
