# ARTEX OPERATION IRONBOUND 1.6 — ARCHIVE AND RESTORE OWNERSHIP POLICY

**Scope:** Gate A only. Source: `traffic/archive.go`, `server/task_archives.go`.

## 1. Current archive format

`ArchiveSnapshot{Version:1, Exchanges[], Blobs[]}` written as `traffic.json`
plus content-addressed blob files. `ArchiveExchange` carries exchange metadata
and bodies only. There is **no ownership field**.

Export (`ExportHosts`) runs under `wmu.RLock` and reads exchanges/bodies.
Import (`ImportArchive`) runs under `wmu.Lock`, validates the version, verifies
every blob SHA-256, and inserts only missing exchange ids
(`INSERT OR IGNORE`); a duplicate id is skipped and the existing hot row wins.

## 2. Chosen policy: Option B (unowned restore)

Restored exchanges are **unowned**. They are visible to the explicit operator
path only, until a trusted structured citation authorizes them for a task.
Rationale:

- Ownership is a security claim. Importing it from a file would let anyone who
  can modify an archive grant traffic to a task.
- There is no authenticated manifest, so ownership metadata could not be
  protected against tampering without a new signing design.
- The safe default (unowned) preserves all existing operator workflows and
  never widens agent access.

## 3. Why no ownership was added to the archive

Option A would require: ownership rows in the manifest, an integrity mechanism
(HMAC/signature with a key not present in the archive), strict validation, and
a trust decision about who may restore ownership. That is a larger design with
a new key-management surface. It is unnecessary for Gate A closure: restored
traffic remains available to the operator and can be re-authorized through the
normal citation flow. This is documented as a formal limitation.

## 4. Tamper analysis

`TestArchiveRestoreLeavesExchangesUnowned` exports an exchange owned by task
77, injects `task_id`/`owner_task_id` fields into the manifest, imports it into
a fresh store, and verifies:

- `capture_ownership` has 0 rows;
- task 77 cannot search or read the restored exchange;
- the operator path can read it;
- a second import does not duplicate or replace the exchange.

Unknown JSON fields are ignored by the typed decoder, so a tampered manifest
cannot mint ownership. A changed version is rejected; a corrupted blob fails
the SHA-256 check. Exchange content itself is not signed: an operator who
controls the archive can change content, but cannot turn that into task
ownership. This is the same trust level as the operator UI.

## 5. Compatibility

- Old archives (version 1, no ownership) import exactly as before.
- Existing ids are preserved; no evidence reference is rewritten.
- A restore over an existing exchange id is skipped, so ownership of the hot
  row is never reassigned.

## 6. Residual

- Ownership is not preserved across archive/restore. A restored exchange must
  be re-discovered and cited. Documented in the final report.
- The archive is not content-signed; operator trust is assumed.

## 7. Verdict

`archive_restore_ownership_policy = UNOWNED_OPERATOR_ONLY`
`archive_tamper_cannot_mint_ownership = PASS`
`archive_duplicate_id_preserves_existing = PASS`
`archive_historical_compatibility = PASS`
