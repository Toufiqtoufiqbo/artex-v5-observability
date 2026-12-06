# ARTEX OPERATION IRONBOUND 1.4 — TASK-SCOPED TRAFFIC SEARCH

**Scope:** Gate A / Phase 1.4, local only. No raw traffic, no secrets, no
production. Baseline `8f37c3af…`, root tree `b28fed0c…`.

## 1. The defect in the 1.3 search path

The 1.3 tool queried the whole exchange index with `LIMIT/OFFSET`, then filtered
the returned page by ownership in Go. Consequences:

- pages were sparse or empty even when the task owned matching exchanges;
- `total` did not exist, so an agent could not tell “no more rows” from
  “filtered out”;
- the number of returned rows leaked how many global rows matched before the
  filter;
- `body_contains` searched the entire FTS index, then filtered the page;
- pagination could repeat or skip rows when `ts` was not unique.

## 2. What changed

### 2.1 One scope source: structured `traffic_search` output

`db.ActivityCitesTrafficID` and `db.AuthorizedTrafficIDs(Tx)` now accept only
successful (`kind='tool_result' AND NOT is_error`) rows whose `tool` is
`traffic_search`, and parse the JSON payload:

- bare array: `[{"id":"…"}, …]` (legacy shape);
- paged envelope: `{"total":N,"page":P,"limit":L,"results":[{"id":"…"}]}`;
- `items` is also accepted for forward compatibility.

Only a top-level string `"id"` is extracted. Free text inside a body/URL is never
parsed as an id. `tool_use` is model input and is excluded. Error results are
excluded. Other tools (`traffic_get`, `HTTPRequest`, `traffic_blob`, Bash) are
excluded even if their output echoes an id.

This closes two forgery paths that existed in the 1.3 matcher:

1. a model could call `traffic_get` with a guessed foreign id; the model-supplied
   `tool_use` argument was treated as a citation;
2. a response body could echo a predictable id (`unix-%04d`) and a generic
   `detail ILIKE '%id%'` match would treat the target-controlled text as proof.

### 2.2 Scope in SQL before pagination

`Traffic.queryScoped`:

1. takes a dedicated `*sql.Conn`;
2. starts a SQLite transaction;
3. creates `TEMP TABLE traffic_scope(traffic_id TEXT PRIMARY KEY)` and inserts
   the authorized ids in chunks of 200 with `INSERT OR IGNORE`;
4. joins `exchanges` to `traffic_scope` (exact `id` equality);
5. applies host/url/`body_contains` filters;
6. runs `SELECT COUNT(*)` over the joined, filtered set;
7. runs `SELECT … ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`;
8. commits the read transaction.

The temp table is per connection, so concurrent searches with different scopes
cannot see each other's rows. An empty scope returns `(nil, 0)` **before**
touching `exchanges`, so it does not reveal whether a host exists.

The tool returns an envelope:

```json
{"total": 4, "page": 1, "limit": 2, "results": [{"id": "…", "method": "GET", "url": "…", "status": 200, "resp_len": 123}]}
```

A page past the end returns the true `total` and an empty `results`, rather than
claiming “no matching traffic”. `ts` ties are broken by `id DESC`, so a page
boundary cannot duplicate or skip a row.

### 2.3 Full-text filter stays inside the scope

`ftsFilter` now emits:

```sql
exchanges.rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)
```

instead of a bare `rowid IN (…)`, so an unauthorized row that contains the
needle cannot make the page non-empty or affect the total.

### 2.4 Operator and legacy paths

- `rawReadAuthz=false` (operator/global) keeps the unscoped path; operator raw
  access is a separate trust boundary and is covered by existing tests.
- `rawReadAuthz=true` with no installed lease (legacy 1.3 wiring) retains the
  old “query then filter” fallback and reports the filtered count. This path is
  kept only for compatibility/tests; production installs the lease in
  `HostTools`. Its pagination remains incomplete by design and is not used as a
  Gate A claim.

## 3. The bootstrap problem (blocking)

The new citation rule is secure, but it creates a **closed loop**:

- the search scope is the set of ids appearing in successful `traffic_search`
  results;
- every `traffic_search` result is itself restricted to the current scope;
- therefore a search can only return ids that were already in the scope, and a
  successful search cannot add a new id;
- a fresh task has no `traffic_search` result, so its scope is empty forever.

Formally, with `S_n` the authorized set after `n` search results:

```
S_0 = ∅                       (no trusted capture-time source)
result_n ⊆ S_n                (SQL join on traffic_scope)
S_{n+1} = S_n ∪ ids(result_n) = S_n
⇒ S_n = ∅ for every n
```

A task that was seeded/restored with an existing `S_0` can search inside `S_0`,
but still cannot discover any exchange captured after that seed. This is not a
performance bug; it is a missing trust source.

The Phase 1.3 enforcement had the same circularity, but the old matcher was
forgeable, so the loop was hidden by the vulnerability. Phase 1.4 makes the loop
explicit and fail-closed.

### 3.1 Why a minimal patch cannot fix it

- Allowing `traffic_get` success to cite does not help: a successful `traffic_get`
  already requires the id to be in scope.
- Allowing `HTTPRequest`/Bash results to cite does not help: they do not carry a
  trustworthy exchange id; any textual id is target-controlled or model-supplied.
- Treating the task goal/description as a grant is unsafe: it is user/model text,
  not a validated ownership record.
- Matching by host/time/status is not ownership; the recorder is process-wide,
  so concurrent tasks on the same host would be cross-attributed.

### 3.2 Safe follow-up options (not implemented in 1.4)

1. **Capture-time attribution (recommended).** Give each task a distinct proxy
   credential, tag the flow with the trusted task/exploration at record time, and
   scope searches by that tag. This requires a traffic SQLite schema change and
   proxy/worker wiring, so it needs an explicit written migration justification
   and its own phase.
2. **Trusted grant.** An operator/API action explicitly grants a host or exchange
   id to a task, recorded in a trusted PG row; the lease reads that grant. This
   gives an escape hatch without pretending model text is proof.
3. **Trusted handoff.** A task that already owns refs hands them to another task
   through a trusted server-side operation that writes the receiver's citation
   row. This still needs a bootstrap for the first owner.

Until one of these exists, the agent discovery workflow is **non-functional for
fresh tasks**, even though confidentiality is preserved. Gate A therefore
remains `PARTIAL`; it is not production-ready.

## 4. Tests (actual runs)

- `traffic`: `TestTaskScopedSearchBeforePagination`,
  `TestTaskScopedSearchStableTieOrder`,
  `TestTaskScopedSearchBodyFilterUsesScope`,
  `TestConcurrentScopedSearchesIsolated` — PASS.
- `server`: `TestTaskScopedSearchEndToEnd` — PASS (task A pages through its two
  cited ids; task B sees none; uncited `traffic_get` denied).
- `db`: `TestActivityCitesTrafficIDIsTaskLocalAndExact`,
  `TestActivityCitesTrafficIDRejectsNonAuthoritativeRecords`,
  `TestActivityCitesTrafficIDTxSameTransaction` — PASS.
- Full `traffic` package: `ok`.

## 5. Verdict

`task_scoped_search_before_pagination = PASS`
`structured_citation_only = PASS`
`tool_use_forgery_rejected = PASS`
`search_bootstrap = BLOCKED` (closed loop; needs capture-time attribution or a
trusted grant)
