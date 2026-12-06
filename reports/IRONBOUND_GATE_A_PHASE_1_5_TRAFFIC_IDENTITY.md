# ARTEX OPERATION IRONBOUND 1.5 — TRAFFIC IDENTITY

**Scope:** Gate A only. Baseline `8f37c3af…`.

## 1. The previous scheme

```go
n := t.seq.Add(1)
id := fmt.Sprintf("%d-%04d", now.Unix(), n%10000)
INSERT OR REPLACE INTO exchanges(id, ...)
INSERT OR REPLACE INTO exchange_bodies(id, ...)
```

The id is a unix second plus a modulo-10000 counter. `INSERT OR REPLACE` makes a
duplicate silent: the old exchange metadata and bodies are replaced, the old
FTS row is not deleted, and `blob_refs` for the replaced exchange are left
behind.

## 2. Actual collision risk

Two independent causes:

1. **More than 10,000 captures in one second**: `n%10000` wraps and reuses
   `unix-0000…`.
2. **Process restart within the same second**: `seq` resets to 0, so the first
   capture of the new process is `unix-0001` again if the previous process
   recorded in that same second (common in tests, restarts and short runs).

The second is realistic; the first needs a very busy recorder. Both would have
silently replaced an exchange, and after Phase 1.5 a replaced exchange would
carry the new capture's ownership, i.e. an ownership-corruption path. This is
why the identity had to change before ownership could rely on it.

## 3. The new scheme

```go
func newExchangeID(now time.Time, _ int64) (string, error) {
    var b [8]byte
    rand.Read(b[:])            // crypto/rand, 64 bits
    return fmt.Sprintf("%d-%s", now.Unix(), hex.EncodeToString(b[:])), nil
}
```

and a plain `INSERT` (not `INSERT OR REPLACE`) for both `exchanges` and
`exchange_bodies`.

Properties:

- 64 random bits per id: collision probability is negligible, and the unix
  prefix keeps ids sortable/readable.
- A duplicate primary key now fails the transaction instead of overwriting a
  row. `recordFor` logs and rolls back, so nothing is replaced and no
  ownership is transferred.
- Concurrent writers cannot obtain the same id through a shared counter; each
  draw is independent randomness.
- The id remains an opaque TEXT value. Nothing in the code parses it.

## 4. Ownership integrity

- `capture_ownership.exchange_id` is the PRIMARY KEY: one exchange has at most
  one owner, and a second owner insert fails.
- The ownership row is inserted in the same transaction as the exchange, so it
  can never point at a missing exchange or be half-written.
- `traffic_search`/`traffic_get`/`traffic_blob` compare exact ids from the
  durable scope, never id prefixes.

## 5. Compatibility

- Existing exchange ids (old `unix-%04d` shape) remain valid strings. Existing
  rows, bodies, blob references, archives and evidence citations keep working
  unchanged: no migration rewrites ids.
- Historical exchanges have no `capture_ownership` row and remain
  agent-inaccessible unless cited through the structured evidence path.
- Archives export/import exchanges by id; ownership rows are not part of the
  archive format, so restored exchanges are unowned (safe default) until cited.
- Old ids can no longer be generated, but nothing needs them to be.

## 6. Tests

`TestExchangeIdentityCollisionSafety` (actual run, PASS):

- 1,000 ids generated in the same second are all distinct;
- every id keeps the `unix-` prefix;
- a duplicate `INSERT` into `exchanges` is rejected and the existing row is
  unchanged;
- a second `capture_ownership` row for the same exchange is rejected.

## 7. Verdict

`traffic_id_collision_safety = PASS` for new captures. Pre-existing rows are
read-only with respect to this change; no historical id was rewritten.
