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
  "unique_probes": 4,
  "by_oracle": [
    {"oracle": "sqli_boolean", "attempted": 5, "confirmed": 1, "negative": 4, "error": 0, "unique": 2}
  ],
  "probes": [
    {
      "oracle": "sqli_boolean",
      "url": "http://target.example/search",
      "param": "q",
      "method": "GET",
      "verdict": "confirmed",
      "attempts": 3,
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
- `attempted` = `confirmed + negative + error`, counted per **raw attempt**.
- `total_probes` — the true count of recorded Probe results, i.e. **raw
  attempts** (independent of the `probes` cap). This field keeps its previous
  meaning so existing consumers continue to work; use `unique_probes` to tell
  how many distinct probes those attempts represent.
- `unique_probes` — number of distinct `(url, param, method, oracle)` keys among
  the attempts that were aggregated (exact up to the 5000-attempt aggregation
  bound).
- `unique` (`by_oracle` row) — distinct keys for that oracle. `attempted` and
  the verdict counters remain raw-attempt counts, so a row can show
  `attempted: 177, confirmed: 177, unique: 1` when the campaign hammered the
  same probe 177 times.
- `attempts` (`probes` entry) — how many raw attempts were collapsed into this
  unique entry (always ≥ 1).
- `unprobed_oracles` — the canonical Probe oracle kinds
  (`agent.ProbeOracleKinds()`) that have **zero** recorded attempts for this
  task. An oracle that was attempted but only errored is **not** listed here;
  it appears in `by_oracle` with `error > 0`.
- `probes` — **one entry per unique key**, most recent attempt first, capped at
  500 unique entries. `truncated: true` means the list cannot represent every
  recorded attempt (more than 500 unique keys, or more than 5000 attempts were
  not all aggregated); `by_oracle`, `unprobed_oracles` and `unique_probes`
  still cover all attempts up to the internal 5000-row aggregation bound.
- `unknown` — an attempt whose oracle could not be attributed (e.g. the tool
  result was garbage and the input was not recorded). It is counted in
  `total_probes` rather than dropped.

## Attempts vs. unique probes

Probe campaigns often repeat the same measurement many times (different payload
rounds, retries, the agent re-running a probe). Counting every call as a
separate line makes a report like "`sqli_boolean` confirmed 177" look like 177
distinct findings when it is 177 attempts against one endpoint/parameter/oracle.

The report therefore collapses attempts by the key
`(url, param, method, oracle)`:

- **URL sanitization happens before grouping**, so `?token=...` variants (and
  userinfo/fragment differences) collapse to the same key. The emitted URL is
  `scheme://host/path` only.
- Each unique key becomes exactly one `probes[]` entry. `attempts` is the number
  of raw calls collapsed into it and `at` is the most recent attempt's
  timestamp.
- The entry's verdict aggregates its attempts with the precedence
  **`confirmed` > `negative` > `error`**:
  - `confirmed` if **any** attempt confirmed — a confirmed measurement is
    never erased by later negatives;
  - otherwise `negative` if any attempt produced a clean negative verdict;
  - otherwise `error`.
- `probes` is ordered most recent first, where each key's position is set by its
  most recent attempt.

Aggregates (`total_probes`, `by_oracle.*.attempted/confirmed/negative/error`)
stay on raw attempts. `unique_probes` and `by_oracle.*.unique` expose the
deduplicated counts.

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
