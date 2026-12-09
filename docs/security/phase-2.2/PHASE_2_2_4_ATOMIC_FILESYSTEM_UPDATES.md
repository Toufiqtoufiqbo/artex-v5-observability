# ARTEX Phase 2.2.4 — Atomic Filesystem Updates & Failure Resilience

Follow-up on PR #4, branch `work/phase-2-security-hardening`.
Starting head: `0a02e575b47193dda55df1e8bd606243742cd8ae` (Phase 2.2.3).
Previous code commit: `a23e23bc470e5ff75576b90492bd49c0a74dd0a9`.
Baseline `main`: `9b7586459db69384f0e59a8afa6c1b037368aadc` (unchanged).

## 1. Original problem

Residual R-18 (Phase 2.2.3), carried forward since 2.2.1:

> A write error after truncation could still leave a partial file.

Exact vulnerable execution sequence (pre-Phase-2.2.4 `fsRootedWrite` and
`fsRootedReadModify`, verified in source):

```
f.Open(..., O_WRONLY, ...)         // destination opened in place
f.Truncate(0)                      // original content destroyed
f.Seek(0, io.SeekStart)
f.Write(data)                      // ← any error here leaves a partial file
f.Sync()                           // ← any error here leaves updated, not durable
f.Close()
```
Edit/MultiEdit were the same shape after rendering `updated` in memory: the
size checks in Phase 2.2.3 ran before truncation, but truncation had already
occurred when a *write* or *sync* failed. `Write` created a new file
exclusively or opened an existing file; either way an existing destination was
truncated first.

## 2. Reproduction evidence

- Source-level reproduction: `f.Truncate(0)` precedes `f.Write`; every error
  return after `Truncate` returns without restoring the original bytes.
- The Phase 2.2.3 in-repo test only injected failure at temporary-file stages
  in Phase 2.2.4; in Phase 2.2.3 the documented residual stated this hazard.
- Regression `TestFsAtomicUpdateOriginalFailureSequenceNotDestroyed`: original
  5000-byte file, injected write failure, replacement content; destination
  keeps the original bytes.
- `TestFsAtomicUpdateFailureInjection` (Write, Edit, MultiEdit ×
  temp-creation, data-write, short-write, sync, chmod, close, rename,
  original-unchanged checks, temp-artifact checks) - fails against the old
  in-place implementation and passes against the atomic one.

## 3. Investigation findings

1. **Can a failed write after `Truncate(0)` destroy original content?** Yes
   (pre-fix); after the fix nothing is truncated at all.
2. **Can a failed `Sync()` leave a partially updated file?** Pre-fix `Sync`
   was called after a successful `Write`, so a `Sync` error meant content was
   fully written but not guaranteed durable; write/short-write errors were
   what left partials. Post-fix `Sync` runs on the *temporary* file before
   rename; a sync error aborts before rename, original intact.
3. **Can interrupted operations leave temporary files?** Post-fix, failed
   operations attempt removal of the exclusive temp; if removal itself fails
   the operation reports `could not be removed`. A process kill between temp
   creation and rename would leave an orphan `.artex-tmp-*` file; see
   residuals. On successful rename no temp remains.
4. **Permission and metadata preservation:** existing files' permission bits
   are read from the inspected handle and re-applied to the temp with `Chmod`
   before rename; a new file is created `0o644` honoring umask. Ownership is
   not transferred; ACLs, extended attributes, timestamps and other metadata
   are not preserved; on Windows only readonly-vs-writable permission is
   approximated by `Chmod`, and ACLs are re-derived for the replacement inode
   (they are not copied from the replaced inode).
5. **Replacement vs symlink:** `fsRootedEffectivePath` resolves an in-root
   symlink; the symlink's *target* is replaced, not the symlink itself, which
   is what truncate-in-place would have produced; containment is verified
   through `os.Root`. A symlink swapped in after inspection is rejected at
   commit; a dangling in-root symlink is handled by `fsRootedWrite` but the
   installed `fsContainedTool` rejects a final dangling symlink before it,
   matching the stricter Phase 2.2 policy. An escaping or absolute symlink is
   refused.
6. **Windows vs Linux:** see §5.
7. **Concurrent same-user modification:** commit re-checks destination type,
   identity (`os.SameFile`), size, mtime, and non-existence. It narrows the
   race; it cannot eliminate it (check + rename is not atomic against a same
   user racing between check and rename); a concurrent writer in between is
   only detected if it changed the inspected inode or created a destination;
   containment holds regardless because rename cannot move outside the root.
   A concurrent writer renaming a *different* inode over the destination
   *after* the check would win; rename would then fail on some platforms or
   replace it on others.
8. **Temporary-file vulnerability:** names are random (`crypto/rand`, 16 hex
   chars) inside the destination directory; creation is `O_EXCL`; nothing can
   pre-create or follow them; the temp file starts `0o600`. Rename commits
   over an existing destination only after verification.
9. **Directory synchronization:** `fsSyncDir` opens the directory and calls
   `Sync`, which succeeds on Unix; on Windows it is skipped. Directory-sync
   failures are best effort and do not fail the update. Rename durability
   against power loss on Windows relies on NTFS journaling; not verified.

## 4. Chosen implementation architecture

Single helper `fsReplaceFile(root *os.Root, rel, data, destInfo)`:

```
render complete result in memory (size checks already done)
 → fsCreateUpdateTemp(root, dir, perm)         O_EXCL random temp in same dir
 → write complete buffer (short writes rejected)
 → temp.Sync                                  (#1)
 → temp.Chmod(existing permission bits)       (existing files only)
 → temp.Sync                                  (#2 — metadata durability)
 → temp.Close                                 (close error reported)
 → fsVerifyDestForCommit(root, rel, destInfo) (recheck destination)
 → root.Rename(tempRel, rel)                  (os.Root-contained rename)
 → fsSyncDir                                  (best effort — directory sync only)
defer: close + remove(temp) + report cleanup failure   (unless published)
```

Callers:

- `fsRootedWrite` - resolves effective in-root path, creates parent dirs
  through `root.MkdirAll`, inspects destination type + hard-link count on an
  already-open handle, then calls `fsReplaceFile`.
- `fsRootedReadModify` - reads from an already-open handle with
  `io.LimitReader(..., limit+1)`, checks original size, renders, checks result
  size, re-checks destination type, then calls `fsReplaceFile`. No truncation
  of the original ever occurs; no partial edit; Phase 2.2.3 size checks
  retained; `fsRootedEffectivePath` resolution retained; hard-link refusal
  retained; content rendering preserves matching, uniqueness, `replace_all`
  and MultiEdit semantics.
- `fsWriteCall`, `fsEditCall`, `fsMultiEditCall` - unchanged signatures and
  tool identity; `fsWriteTarget`/`fsEditTarget` still enforce nil /
  empty-or-whitespace `WorkingDir`, read-root-vs-write-root separation and
  `os.Root`. There is no unrestricted fallback.

`fsUpdateOps` is a narrow injection table (`openFile`, `write`, `sync`,
`chmod`, `close`, `rename`, `remove`); production uses real `os.Root` /
`os.File`. Fault injection replaces individual fields; it does not mock the
implementation.

## 5. Platform guarantees

### Linux (CI-verified; see CI table)

- `rename(2)` atomically renames within a directory; rename over an existing
  destination atomically replaces it. Containment is `os.Root`. `Sync` on the
  temp works. `Sync` on the directory works.
- Symlink test `TestFsAtomicUpdateAllowedInRootSymlink` runs.
- `TestReadBoundaryEditReadModifyWriteUsesOneHandle` (atomic rename variant)
  runs.

### Windows (CI-verified; local host also runs Windows)

- `os.Root.Rename` uses `Renameat` (NTFS `FILE_RENAME_REPLACE_IF_EXISTS` /
  `FILE_RENAME_POSIX_SEMANTICS`, falling back to rename-with-replace where
  unsupported). Same-directory rename replacement is atomic on NTFS in the
  supported cases; it can fail with access-denied (e.g. destination open
  without share-delete, readonly destination), in which case the operation
  returns an error and the original remains; on filesystems lacking POSIX
  semantic rename the OS may choose its classic rename-over-existing
  behavior; no stronger claim is made.
- Windows opens files without `FILE_SHARE_DELETE`, which changes *what a
  concurrent swap can do* (it may fail rather than occur); containment does
  not rely on sharing.
- **Directory sync is skipped**; rename durability relies on NTFS journaling.
- **ACLs are not copied**; `Chmod` on Windows only toggles readonly. Owner,
  group, inherited ACL and audit settings are not preserved from the replaced
  inode.
- Reparse points (symlinks, junctions): in-root *relative* symlink targets
  work; **absolute reparse targets are refused by `os.Root`** (R-17); a
  reparse-point destination is rejected at commit.
- `TestFsAtomicUpdate*` permission checks verify content on Windows; Unix
  permission-bit verification runs on Linux.

### Race testing

Local Windows `-race` is not executable (requires cgo; no C compiler); not
claimed. Linux race matrix (`go test -race`, packages incl. `agent`, `traffic`,
`server`, `db`, `evidence`) is the race evidence. No Windows race coverage
was performed.

## 6. Failure-injection methodology

`agent/fs_atomic_update_test.go`, deterministic, sequential:

| Stage injected | Assertions |
|---|---|
| temp creation | error; original unchanged; no dest created; no temps |
| data write | error; original unchanged; temps removed |
| short write | `io.ErrShortWrite`-equivalent error; original unchanged |
| temp sync | original unchanged; temps removed |
| temp chmod | original unchanged; temps removed (existing file) |
| **second temp sync (after chmod, before close)** | **error; original byte-for-byte unchanged; temp removed; destination never replaced; recorded sequence is write,sync,chmod,sync,close,rename (Write/Edit/MultiEdit; new file: write,sync,sync,close,rename)** |
| temp close | actual close called, error returned; original unchanged; temp removed |
| rename | error; original unchanged; temp removed; destination not created if new |
| cleanup (remove) | error accurately reported; destination intact; leftover temp identified |
| concurrent destination created (new file) | refused; concurrent content preserved |
| concurrent destination replaced (rename over) | refused; concurrent content preserved |
| concurrent destination modified in place | refused; concurrent content preserved |
| concurrent destination swapped to symlink | refused; outside file unchanged |
| destination hard link | refused; outside inode unchanged; no temps |
| allowed in-root symlink | target replaced; symlink preserved; no temps |
| destination does not previously exist | created with complete content; no temps |
| permissions | `0600` preserved (Unix); readonly/writable round-trip (Windows); new file `0644`-with-umask |

No test mocks `fsRootedWrite`/`fsRootedReadModify` itself; injection is below
the real rooted filesystem operations. Concurrency tests are deterministic
(hooks inside `fsUpdateOps.sync`, no sleeps). Repeated runs `-count=20`.
No claim that injection equals a real power cut or NFS server failure.

## 7. Metadata preservation results

Verified preserved: existing permission bits (Unix verified; Windows readonly
mode verified; ACLs documented unpreserved). Verified for new files: `0644`
subject to umask on Unix. Not preserved: ownership, ACLs, xattrs, mtime/
atime, other reparse-point metadata, hard-link topology (multiply-linked
targets are refused rather than preserved), inode identity (replacement uses a
new inode; inode-based watchers may observe a replace event, not an in-place
modify). Hard-link count of a destination is verified `1` before replacement.

## 8. Temporary-file cleanup results

Injected failure at every pre-rename stage: `.artex-tmp-*` removed. Only
injected `remove` failure leaves an artifact, which is returned in the error.
Successful commits leave no `.artex-tmp-*`. Orphan temps after process kill
are **not** automatically recovered (R-20).

## 10. Metadata-durability correction

The first `Sync()` flushed only the written contents: `Chmod` ran after it, so
the permission change was not covered by that synchronization. A second
`fsUpdateOps.sync(tmp)` now follows the optional `Chmod` and precedes `Close`
for both existing and new destinations, so content (sync #1) and permissions
(sync #2) are both flushed before close. This is **file-level** durability of
the temporary file. Directory `Sync` remains best-effort and distinct: it
makes the rename durable where the platform supports it, is skipped on
Windows, and never fails an update. A second-sync failure aborts before
verify/rename; the original is byte-for-byte unchanged, the temp is cleaned,
and a cleanup failure is reported accurately.

Regression: `TestFsAtomicUpdateSecondSyncFailure` (Write/Edit/MultiEdit),
`TestFsAtomicUpdateSecondSyncOrder` (records `write,sync,chmod,sync,close,rename`),
`TestFsAtomicUpdateSecondSyncFailureNewFile`,
`TestFsAtomicUpdateSecondSyncFailureCleanupReported` — all pass.

## 11. What was not changed

Read/LS/Glob/Grep, secret-alias protections, proxy authorization, CONNECT
revocation, HTTP framing, archive extraction, database, schemas, tool identity
and input schema, `main`, Phase 2.3.

## 12. Validation

```
gofmt -l (changed Go files; CRLF checkout checked LF-normalized copies)   # clean
go vet ./...                                                              # exit 0
go build ./...                                                            # exit 0
go test ./agent -count=1                                                  # PASS 40.522s (follow-up runs recorded in PR #4)
go test ./agent -run 'TestFsAtomicUpdate' -count=20                        # PASS 9.802s
go test ./... -p 1 -count=1   (ARTEX_PG_DSN set)
  # PASS all packages (server 216.414s)
```

## 13. Remaining limitations & residual-risk identifiers

- **R-19 (Residual - containment vs secret policy remain as in 2.2.2):**
  classification verification narrows but cannot eliminate a same-user race on
  the *name* policy; containment itself remains absolute.
- **R-20 (New - orphan temporary files after process kill):** a kill between
  temp creation and rename leaves `.artex-tmp-*` in the destination
  directory. Content is incomplete but the original destination is intact; no
  automatic sweep exists. No secret content is exposed beyond what the writer
  intended; temp names are unpredictable.
- **R-21 (New - concurrent destination change between check and rename):**
  `fsVerifyDestForCommit` narrows the race and rejects observed changes, but
  a same-user process can still race between the check and `root.Rename`;
  outcome then is an OS-level rename result, but containment cannot be
  escaped. Concurrent edits already made before checks are rejected, not
  merged.
- **R-22 (New - replacement changes inode identity and metadata):** atomic
  replacement swaps inodes. Permission bits are preserved (and now flushed by
  the second `Sync` after `Chmod`); ownership, ACLs,
  xattrs, timestamps are not; inode-watching tools see replace events.
  Crash durability relies on `Sync` (twice, covering content and metadata)
  plus best-effort directory sync on Unix and NTFS
  journaling on Windows; power-loss injection was not performed. This does
  **not** prove complete power-loss durability on every filesystem.
- **R-23 (New - Windows replace semantic variance):** rename-over-existing
  and POSIX semantic rename availability depend on Windows version and
  filesystem; where unsupported the OS falls back to classic rename-with-
  replace; `access denied`/sharing cases fail closed with the original
  intact. Not exhaustively tested across FAT32/exFAT/SMB.
- **R-24 (New - error after rename):** nothing can fail after successful
  rename except best-effort directory sync, which is intentionally not fatal;
  a `close` error on temp after it was renamed cannot occur (close happens
  before rename); a crash after rename commits but before client receives
  success yields new content + error, which cannot be distinguished - the
  original is not restorable by us.

## 14. Final security-gate decision

**PASS WITH EXPLICIT RESIDUAL RISKS.**

The historical risk `A write error after truncation could still leave a
partial file.` is removed: every Write/Edit/MultiEdit update renders complete
content first and publishes it by renaming a fully written, synchronized
temporary file; failure before rename leaves the original byte-for-byte
intact. What remains is the explicitly listed concurrent-swap,
metadata-preservation, orphan-temp, platform-rename and durability residuals
above. Nothing in the formal statement claims that the entire filesystem
subsystem is formally proven secure.
