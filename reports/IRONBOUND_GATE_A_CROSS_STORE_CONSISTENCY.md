# ARTEX OPERATION IRONBOUND 1.4 — CROSS-STORE CONSISTENCY (PG ↔ SQLite traffic)

**Scope:** Gate A / Phase 1.4, local only. No production, no third-party target,
no secrets, no raw traffic in this report. No commit/push/merge/tag/release.
Baseline `8f37c3af38f1ff22a87e009a8500579b4f338c7f`, root tree
`b28fed0c48c4f053387293ace098691cd4c7bad1`, branch `work/ironbound-gate-a`.

## 1. Problem

Traffic authorization is recorded in PostgreSQL (`tasks`, `activity`) while the
raw exchanges and blobs live in a process-wide SQLite store. Phase 1.3 checked
ownership in PG and then read SQLite, with no lease between the two. That left a
time-of-check/time-of-use window:

- the citing activity row, or the task row, could be deleted between the
  authorization decision and the bytes being read;
- a blob could be resolved to an owned exchange and then garbage-collected before
  the bytes were served;
- a task delete could remove the evidence that authorized an in-flight read.

Phase 1.4 adds a **cross-store read lease**. It is deliberately not described as
distributed atomicity: PG and SQLite have no shared transaction.

## 2. Design

### 2.1 Interface

`traffic.ScopedRead` (in `traffic/traffic.go`):

```go
type ScopedRead func(ctx context.Context, read func(authorized []string) error) error
```

The server installs `Manager.scopedTrafficRead` via `SetScopedRead` in
`HostTools`. The traffic layer never queries PostgreSQL itself. A nil lease, a
missing trusted task id, or a nil authorized set is fail-closed.

### 2.2 Lease sequence (one read)

1. `traffic` reads the **trusted** task id from `context.Context`
   (`traffic.WithTaskContext`, injected from `agent.RunInfo.TaskID` by
   `taskScopedTrafficTool`, and by `server/engine`). It is never taken from model
   tool arguments.
2. `Manager.scopedTrafficRead` opens a PostgreSQL transaction.
3. `SELECT exploration_id FROM tasks WHERE id=$1 FOR SHARE` — proves the task
   still exists, resolves its exploration, and blocks task deletion/update for
   the duration.
4. `db.AuthorizedTrafficIDsTx` selects this exploration's successful
   `traffic_search` tool results (`kind='tool_result' AND NOT is_error`) `FOR
   SHARE`, parses the structured JSON, deduplicates and sorts the exact ids.
   Every citing row is now locked until the PG transaction ends.
5. The traffic callback runs `t.withReadLease` (`wmu.RLock`) and performs the
   SQLite read. The SQLite read uses a dedicated connection and its own
   read-only transaction; no write is performed.
6. If the callback returns nil, the PG transaction commits; otherwise it rolls
   back (deferred `tx.Rollback`). A denial, read error, context cancellation, or
   timeout releases every lock.

### 2.3 Tool-specific behavior

| Tool | Under the lease |
|---|---|
| `traffic_search` | Scope is applied in SQL **before** `COUNT`/`LIMIT`/`OFFSET`; only ids in the lease set can appear. |
| `traffic_get` | The exact id must be in the lease set before `Get` is called; denial is uniform. |
| `traffic_blob` | Hash is resolved to referencing exchange ids; at least one must be in the lease set; the blob is re-hashed (SHA-256) before bytes are returned. |

Blob sharing is content-addressed: one authorized referencing exchange is enough,
because the task is entitled to that content. A hash with no authorized
reference is denied exactly like an unknown hash (no existence oracle).

### 2.4 Lock order

The order is fixed and documented:

```
PG tasks row (FOR SHARE / FOR UPDATE)
  → PG activity rows (FOR SHARE)
    → traffic.wmu (RLock for reads, Lock for record/delete)
      → SQLite transaction
```

Writers (`record`, `DeleteHost`, `DeleteAll`, archive import/staging) take
`traffic.wmu.Lock` and then SQLite. They never take a PG lock. Task deletion and
archive completion take the PG task row first, then delete activity. Therefore
the only cross-store order is PG → traffic, and there is no traffic → PG edge.
`ExportHosts` and `ReadEvidence` now take `RLock` because they only read; staging
and import keep the exclusive `Lock`.

A deadlock is still theoretically possible between two PG statements that scan
the same activity rows in different orders (the lease uses `ORDER BY id DESC`,
some maintenance deletes do not). PostgreSQL would abort one transaction, and
the traffic read fails closed. This is documented as a residual, not a safety
claim.

## 3. Guarantees actually established

- **Authorization cannot be withdrawn mid-read.** Task/activity deletion blocks
  on the `FOR SHARE` locks until the read finishes.
- **No cross-task raw read through an agent tool.** Tests in
  `traffic/lease_blob_test.go` and `server/traffic_lease_test.go` cover foreign
  ids, unknown ids, shared blobs, and concurrent tasks.
- **Blob integrity.** `Blob` verifies the SHA-256 of the file against its
  content address before returning it. A tampered blob fails closed. The
  verification result is cached by `(size, mtime)` in a bounded map (reset at
  1024 entries), so paging does not re-hash on every call.
- **Read stability.** `traffic_search` pages and totals are computed over the
  authorized set, with `ORDER BY ts DESC, id DESC` for a stable tie order.
- **Rollback/cancellation.** An error or cancelled context rolls back the PG
  transaction and releases the traffic read lock; no lock remains for the next
  operation.

## 4. What is NOT guaranteed

1. **No distributed atomicity.** PG and SQLite do not share a transaction. The
   lease prevents authorization withdrawal and store mutation during the read,
   but a process crash between the SQLite read and the PG commit cannot be
   “rolled back together”. Because the PG transaction is read-only and the
   SQLite transaction is read-only, the window has no durable side effect, but
   this is still not an atomic commit across stores.
2. **No snapshot across stores.** New exchanges recorded concurrently are not
   part of the enumerated scope. They are not cited yet, so they cannot be read
   through an existing scope. A new citation inserted concurrently is not
   visible to the current PG statement (READ COMMITTED); the next call sees it.
3. **Not a substitute for ownership at capture time.** The lease protects the
   *read*, not the *source* of ownership. See
   `IRONBOUND_GATE_A_TASK_SCOPED_SEARCH.md` for the bootstrap/closed-loop
   finding.
4. **No `-race` proof.** `go test -race` cannot build in this environment:
   `cgo: C compiler "gcc" not found`. Concurrency is covered by deterministic
   channel/lock tests, not by the race detector.
5. **Traffic id immutability is probabilistic.** `record` uses
   `unix seconds + %04d` with `n%10000`; more than 10,000 captures in one second,
   or a restart within the same second, can replace an existing id
   (`INSERT OR REPLACE`). This is pre-existing and outside Phase 1.4.

## 5. Code map

- `traffic/traffic.go` — `ScopedRead`, `SetScopedRead`, `withScopedLease`,
  `withReadLease`, `queryScoped`, `verifyBlob`, `exchangeIDsForBlob`.
- `traffic/evidence.go` — `ReadEvidence` under `RLock`.
- `traffic/archive.go` — `ExportHosts` under `RLock`; import/staging exclusive.
- `server/manager.go` — `scopedTrafficRead`, `HostTools` wiring.
- `db/activity_evidence.go` — `AuthorizedTrafficIDs(Tx)` and structured citation
  parsing.
- `db/activity_evidence_tx_test.go` — same-transaction visibility/rollback.

## 6. Verdict

`cross_store_read_lease = PASS` (mechanism, deterministic tests)
`cross_store_atomicity = NOT_RUN` (no distributed transaction attempted; not claimed)
`blob_hash_verification = PASS`
`race_validation = BLOCKED`
`gate_a = PARTIAL` — see the final report.
