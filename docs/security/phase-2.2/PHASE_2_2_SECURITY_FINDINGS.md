# ARTEX Phase 2.2 — Security Findings Register

Classification: **Confirmed** = traced in code + reproduced by a failing test
before the fix. **Potential** = plausible from code reading, not independently
reproduced in this phase.

## F-2.2-01 — High — CONFIRMED — FIXED — Stale proxy authorization on keep-alive connections

- **Component:** `traffic/proxy_guard.go` (`handle`, `authorized`)
- **Trust boundary:** proxy client → recording proxy → upstream target
- **Preconditions:** attacker (or compromised task runtime) holds a capture
  capability; connection established while valid; capability later revoked
  (task archive/delete via manager).
- **Root cause:** the guard authorized only the first request head, then
  piped the connection verbatim (`io.Copy`) to mproxy forever. Revocation was
  enforced only for *attribution* of new exchanges on live connections
  (Gate A semantics, `capture_ownership_test.go`), not for forwarding.
- **Impact:** a revoked capability kept full proxy egress on the existing
  connection indefinitely — stale authorization reuse.
- **Reproduction:** `TestProxyGuardReauthorizesKeepAliveRequestsAfterRevocation`
  — backend received request 2 after revocation (pre-fix: `backend saw 2
  requests, want 1`).
- **Remediation:** per-request re-authorization in `forwardClientRequests`;
  bodies forwarded per framing (Content-Length/chunked verbatim); CONNECT,
  upgrades and the HTTP/2 preface become opaque tunnels bound by their
  establishing request (residual, F-2.2-05).
- **Compatibility:** `TestRevokedCapabilityDoesNotOwnExistingConnection`
  updated to the stronger semantics (407/no exchange after revoke; historical
  owners preserved). Full `traffic` package passes.

## F-2.2-02 — Medium — CONFIRMED — FIXED — In-place writes through hard-linked workspace files

- **Component:** `agent/fs_containment.go` (`fsContainedTool`)
- **Trust boundary:** LLM-invoked file tools → host filesystem
- **Preconditions:** a hard link inside the session workspace pointing at a
  file outside it (planted via task content or a prior tool), then an
  Edit/Write to the link path.
- **Root cause:** containment resolved symlinks and lexical prefixes only.
  A hard link is lexically inside and is not a symlink; norma's in-place
  rewrite truncates the shared inode, modifying the outside file.
- **Reproduction:** `TestFsContainmentWriteBlocksHardLinkEscape` — pre-fix
  edit succeeded (`Edited link.txt (1 replacement(s))`) through the link.
- **Remediation:** contained writes now reject targets with link count > 1
  (`rejectHardLinkTarget`; Windows `GetFileInformationByHandle.NumberOfLinks`
  via existing `golang.org/x/sys`, Unix `Stat_t.Nlink`). Read tools keep the
  name-based secret guard (see residual R-2).
- **Compatibility:** ordinary workspace files have link count 1; deliberately
  shared multiply-linked files (e.g. `git clone --local` objects, pnpm store
  files) are now refused for *writes* with a clear error — a fail-closed
  trade-off, reads unaffected.
- **Follow-up (audit):** the first implementation failed *open* when the
  target could not be inspected. With the outside file held for write without
  read sharing on Windows, `TestFsContainmentWriteBlocksHardLinkWhenLinkCountUnavailable`
  observed `Overwrote link.txt` before the correction. `rejectHardLinkTarget`
  now refuses the write when `Stat` fails for any reason other than
  not-exist, or when the link count cannot be read.

## F-2.2-03 — Low — CONFIRMED — FIXED — Over-permissive extracted/imported file modes

- **Component:** `server/task_archive_package.go` (`extractTaskArchivePackage`),
  `traffic/archive.go` (`ImportArchive`)
- **Root cause:** extraction honored archive modes up to `0777` (including
  group/world-writable); imported traffic blobs were written `0644` while the
  export path uses `0600`.
- **Remediation:** extraction masks `&^0o022`; imported blobs now `0600`.
  Setuid/setgid/sticky bits were already stripped by `&0o777`.
- **Regression tests:** `TestPhase22ArchiveExtractionStripsGroupWorldWrite`
  (Unix only — Windows does not expose Unix mode bits) and
  `TestPhase22ImportArchiveWritesBlobsOwnerOnly` (mode asserted on Unix,
  content on every platform).

## F-2.2-04 — Medium — POTENTIAL → FIXED (containment) — Symlink-swap TOCTOU in file-tool containment

- **Component:** `agent/fs_containment.go` (`fsContainedTool`) + norma tools
- **Status:** originally not independently reproduced end-to-end; the
  check-then-delegate structure was visible in code (wrapper validates a
  symlink-resolved path, norma re-opens by path later). Exploitation needs a
  concurrent writer able to swap a symlink inside the workspace during the
  call — i.e. precisely the same-OS-user adversary the threat model (§D)
  excludes guarantees against.
- **Phase 2.2.1 disposition:** fixed for containment. The file tools now run
  through `os.Root` handles (`agent/fs_rooted.go`): validation is policy only,
  and the open/stat/read/truncate/write happen on the same handle. A swap after
  validation cannot redirect the operation outside an approved root.
  Deterministic swap tests cover symlink (Linux), hard-link (Windows), and the
  Edit read-modify-write handle.
- **Remaining residual:** concurrent modification of the *same inode* between
  Edit's read and write is a lost update (data integrity), not a containment
  escape. See R-12.

## F-2.2-05 — Informational — POTENTIAL (by design) → PARTIALLY SUPERSEDED by F-2.2-07

- After a CONNECT head is authorized, tunneled TLS bytes cannot be
  re-authorized per message. Revocation during an open tunnel takes effect by
  terminating the tunnel (F-2.2-07, fixed in 2.2.1), not by re-reading
  tunneled bytes. Per-message re-authorization of an opaque tunnel remains
  impossible by protocol and is recorded as R-3.

## F-2.2-06 — Medium — CONFIRMED (code path) — FIXED — Dangling symlink bypassed write containment

- **Component:** `agent/fs_containment.go` (`fsContainmentPath`)
- **Trust boundary:** LLM-invoked file tools → host filesystem
- **Preconditions:** a dangling symlink inside the session workspace whose
  target is outside it, followed by a Write/Edit/MultiEdit through that name.
- **Root cause:** `filepath.EvalSymlinks` fails for a dangling target, so
  `fsResolveDeepest` re-appended the final component lexically and the
  containment check saw an inside path. The hard-link `Stat` also failed with
  not-exist, so nothing rejected it. norma's `os.WriteFile` follows the link
  and creates the target.
- **Impact:** creation of a file outside the workspace (an existing outside
  file is not overwritten because the link then resolves and is rejected).
- **Reproduction:** `TestFsContainmentWriteRejectsDanglingSymlinkEscape`. It
  cannot execute on this Windows host (symlink privilege); it executes in the
  Linux CI job.
- **Remediation:** a final symlink that cannot be resolved is rejected;
  resolvable inside links keep working
  (`TestFsContainmentWriteAllowsResolvableSymlinkInside`).
- **Residual:** the documented symlink-swap TOCTOU (F-2.2-04 / R-1) remains.

## F-2.2-07 — High — CONFIRMED — FIXED (2.2.1) — Revoked capture capability did not terminate established tunnels

- **Component:** `traffic/proxy_guard.go` (`handle`, `forwardClientRequests`,
  revocation registry), `traffic/capture.go` (`RevokeTaskCaptureToken`)
- **Trust boundary:** revoked task capability → recording proxy → egress
- **Preconditions:** a task-scoped capability established a CONNECT tunnel
  (or upgraded stream / HTTP/2 preface); the task's agents are invalidated
  (rebuild, archive, delete) while the tunnel is open.
- **Root cause:** authorization was evaluated when the head was forwarded, and
  the tunnel then became an opaque `io.Copy`. The resolver entry was deleted on
  revocation, which blocked *new* connections but did not touch established
  ones.
- **Impact:** a revoked capability kept full proxy egress through an open
  tunnel until the peer closed it.
- **Remediation:** connections are tracked per exact capability
  (`proxyGuard.byToken`); revocation deletes the resolver entry first, then
  closes that capability's client and backend sockets. `bind` re-resolves under
  the guard lock, closing the establishment/revocation race. The process-wide
  token and other tasks are never bound.
- **Tests:** `traffic/proxy_guard_revocation_test.go` (tunnel closed, exact
  scoping, process token unaffected, race, mid-body HTTP),
  `traffic/capture_revocation_tunnel_test.go` (real recording proxy).
- **Compatibility:** `Close` keeps the Phase 2.2 semantics of only stopping the
  listener; the pre-existing `server/TestPhase21CaptureStoreFailureIsContained`
  still passes.

## F-2.2-08 — High — CONFIRMED — FIXED (2.2.1) — File tools had no read boundary

- **Component:** `agent/fs_containment.go`, `agent/fs_rooted.go` (new)
- **Trust boundary:** LLM-invoked file tools → host filesystem
- **Preconditions:** the LLM can call `Read`/`LS`/`Glob`/`Grep` (all session
  surfaces include them).
- **Root cause:** read tools used Norma's path resolution (absolute paths pass
  through) with only a filename denylist. Reads were broader than writes by
  design, which allowed cross-task reads, captured traffic, and any process-user
  file not on the denylist; `Glob`/`Grep` could recurse from any directory.
- **Remediation:** rooted implementations over `os.Root` with an explicit
  server-configured root set (run dir, own task dir, skill root, operator
  `read_roots`/`ARTEX_READ_ROOTS`); no root from tool arguments. Hard-linked
  files and secret names (including in-root symlink targets) are refused;
  escaping/dangling symlinks are refused by the rooted open. Writes remain
  confined to `WorkingDir`.
- **Tests:** `agent/fs_read_boundary_test.go` (allowed roots, traversal,
  outside paths, glob escapes, cross-task reads, symlink/dangling escapes,
  secret names, hard-link aliases, protected-byte assertions, fail-closed empty
  `WorkingDir`, read-root-is-not-write-root).

## F-2.2-09 — Medium — CONFIRMED (code path) — FIXED (2.2.1) — Ambiguous HTTP/1.x framing forwarded verbatim

- **Component:** `traffic/proxy_guard.go` (`validateRequestHead`,
  `copyChunkedBody`, `readRequestHead`)
- **Root cause:** the guard replayed heads and bodies byte-for-byte while
  deciding body framing with Go's parser. Where a downstream parser can
  disagree with Go (e.g. `Content-Length` together with `Transfer-Encoding`,
  which Go resolves in favour of chunked while the raw head still carries
  `Content-Length`; duplicate `Content-Length`; obs-fold; bare LF), a request
  could be split differently by the next hop.
- **Remediation:** strict raw-byte validation before forwarding, rejecting the
  list in the follow-up report §6 without normalizing bytes; chunk-size lines,
  chunk terminators and trailers are validated before being written;
  `Transfer-Encoding` on HTTP/1.0 and framing fields in trailers are rejected;
  long header lines are read to the declared 64 KiB bound.
- **Tests:** `traffic/proxy_guard_framing_test.go` (rejection table,
  well-formed chunked forwarding, pipelined validation, long header line).

## F-2.2-10 — Low — POTENTIAL (by design) — Same-inode concurrent modification of Edit target

- `Edit`/`MultiEdit` now read and write through one `O_RDWR` handle, so a path
  swap cannot redirect the write. Another process with the same OS identity can
  still modify the same inode's content between the read and the write; the
  edit is then a lost update. This is a data-integrity race inside an approved
  root, not a containment escape. Recorded as R-12.

## Verified without defect (this phase, code + existing tests)

- **Egress dial pinning** (`traffic/egress_dial.go`): resolves itself, rejects
  empty/mixed/forbidden answers (incl. metadata prefixes), dials the
  validated IP literal; SNI preserved via CONNECT authority.
- **Redirect revalidation** (`agent/httpclient.go` and peers): per-hop scope
  revalidation, credential stripping cross-origin, hop bound; existing tests
  (`TestRedirectScopeRevalidated` et al.) pass in the agent suite.
- **Auth** (`server/auth.go`): HS256 pinned, alg confusion rejected, JWT key
  owner-only enforced, fail-closed data-source errors, cookie/query tokens
  only on GET/HEAD.
- **Archive extraction bounds:** entry/total limits, absolute/`..` rejection,
  non-regular entries rejected, `O_EXCL` duplicate protection, SHA-256 check.
- **Traffic blob import:** hash-format regex + SHA-256 verification before
  write; content-addressed destination.
- **Proxy credential:** 128-bit `crypto/rand` token. The process-wide token is
  compared in constant time; per-task capabilities are opaque random secrets
  resolved in the capture registry and revocable. The registry lookup is a map
  access, not a constant-time compare, but the 128-bit secret has no practical
  timing oracle.

## Historical: PostgreSQL `40P01`

Not reproduced in Phase 2.1 (50× sequential run, 0 occurrences) and not
reassessed as fixed here. Remains open in the residual register (R-5) —
a non-reproduction is not a resolution.
