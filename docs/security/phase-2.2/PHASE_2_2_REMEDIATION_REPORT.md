# ARTEX Phase 2.2 — Remediation Report

Baseline: `9b7586459db69384f0e59a8afa6c1b037368aadc` (`main`).
Branch: `work/phase-2-security-hardening`.

## 1. Per-request proxy re-authorization (F-2.2-01, High)

- **Commit:** `fix(proxy): re-authorize every keep-alive request at the proxy gate`
- **Before:** `traffic/proxy_guard.go handle()` authorized the first request
  head and then piped the connection raw to mproxy. A capability revoked
  mid-connection (archive/delete) kept forwarding on that connection; only
  attribution of new exchanges stopped.
- **Root cause:** authorization bound to connection establishment instead of
  to each request.
- **After:** `forwardClientRequests` forwards the first head, then per
  request: copies the body by its framing (Content-Length via `io.CopyN`;
  chunked decoded-chunk-verbatim via `copyChunkedBody`), reads the next
  head, and re-runs `authorized()` before forwarding it. Unauthorized later
  heads terminate the connection without reaching the backend. CONNECT,
  `Upgrade`, and the HTTP/2 `PRI` preface remain opaque tunnels (documented
  in code and F-2.2-05).
- **Invariant:** no request reaches mproxy/upstream on a credential that is
  not valid at the moment that request is forwarded (tunnels excepted).
- **Regression tests:** `traffic/proxy_guard_keepalive_test.go`
  (`TestProxyGuardReauthorizesKeepAliveRequestsAfterRevocation` — failed
  pre-fix with backend seeing the revoked request;
  `TestProxyGuardKeepAliveStillWorksWhileCapabilityIsLive` — GET +
  Content-Length POST + chunked POST on one connection).
  `traffic/capture_ownership_test.go`
  `TestRevokedCapabilityDoesNotOwnExistingConnection` updated to the stronger
  semantics (407/no exchange after revoke; historical owners intact).
  Repeated `-count=20` locally: pass.

## 2. Hard-link write guard (F-2.2-02, Medium)

- **Commit:** `fix(fs): refuse in-place writes through hard-linked workspace files`
- **Before:** symlink/lexical containment only; Edit through an in-workspace
  hard link truncated the outside file sharing the inode.
- **After:** contained write tools (Write/Edit/MultiEdit) reject existing
  targets with link count > 1 before delegating (`rejectHardLinkTarget` in
  `agent/fs_containment.go`; `agent/fs_hardlink_windows.go` via
  `GetFileInformationByHandle.NumberOfLinks`, `agent/fs_hardlink_unix.go`
  via `syscall.Stat_t.Nlink`). New files and directories unaffected.
- **Dependency note:** `golang.org/x/sys v0.47.0` was already in the module
  graph as an indirect dependency; it is now direct (same version). No new
  module introduced.
- **Invariant:** an in-place write through the contained tools can only
  affect an inode exclusively owned by that path (link count 1).
- **Regression test:** `TestFsContainmentWriteBlocksHardLinkEscape` (failed
  pre-fix: edit succeeded; passes post-fix on Windows locally and compiles
  for Linux via cross-vet; Linux CI exercises the Unix branch).
- **Compatibility:** multiply-linked files are refused for writes with an
  explicit error; reads untouched.
- **Follow-up (audit):** the guard originally skipped the check when the
  target could not be inspected. `TestFsContainmentWriteBlocksHardLinkWhenLinkCountUnavailable`
  reproduced a successful `Overwrote link.txt` while the outside file was
  held write-only. `rejectHardLinkTarget` now fails closed on inspection or
  link-count errors.

## 3. Archive/blob permission tightening (F-2.2-03, Low)

- **Commit:** `fix(security): tighten imported blob and archive extraction permissions`
- **Before:** extracted files could be group/world-writable (`&0o777`);
  imported traffic blobs written `0644`.
- **After:** extraction mode `&0o777 &^0o022`; imported blobs `0600`
  (matching the export path).
- **Invariant:** ARTEX-restored content is never group/world-writable by
  archive metadata alone.
- **Tests:** `TestPhase22ArchiveExtractionStripsGroupWorldWrite` (Unix
  mode assertion; skipped on Windows where mode bits are not observable)
  and `TestPhase22ImportArchiveWritesBlobsOwnerOnly` (mode on Unix, content
  everywhere), plus the existing archive round-trip suites.

## 4. Dangling-symlink containment bypass (F-2.2-06, Medium)

- **Commit:** `fix(fs): reject dangling symlink writes and fail closed on link inspection`
- **Before:** a dangling symlink inside the workspace made `EvalSymlinks`
  fail; the containment check fell back to the lexical inside path and a
  Write followed the link, creating a file outside the root.
- **Root cause:** the deepest-existing-ancestor resolution re-appended an
  unresolvable final component lexically, so an unresolvable link looked
  contained.
- **After:** `fsContainmentPath` rejects a final symlink that cannot be
  resolved. Resolvable links whose target is inside the workspace still work.
- **Invariant:** an unresolvable link cannot redirect a contained write.
- **Regression tests:** `TestFsContainmentWriteRejectsDanglingSymlinkEscape`
  and `TestFsContainmentWriteAllowsResolvableSymlinkInside` (both require
  symlink privilege; they skip on this Windows host and execute in Linux CI).
- **Compatibility:** dangling-link writes are refused; ordinary and
  resolvable inside links unchanged.

## Phase 2.2.1 follow-up (see `PHASE_2_2_1_FOLLOW_UP_REPORT.md`)

### 5. Capture-capability revocation terminates established tunnels (F-2.2-07, High)

- **Commits:** `69a7bcf`, plus the framing follow-ups in `de28727`
- **Before:** `RevokeTaskCaptureToken` removed the resolver entry but left established CONNECT/upgraded/HTTP-2 streams forwarding opaquely.
- **After:** connections are registered per exact capability and closed on revocation (client and backend sockets); `bind` re-resolves under the guard lock so establishment and revocation cannot interleave into an unauthorized tunnel. Process token and other tasks are untouched. `Close` keeps its listener-only semantics.
- **Tests:** `TestProxyGuardRevocationClosesEstablishedConnectTunnel`, `TestProxyGuardRevocationIsScopedToExactCapability`, `TestProxyGuardTaskRevocationLeavesProcessTokenTunnelAlive`, `TestProxyGuardRevocationRacingBindNeverForwards`, `TestProxyGuardMidBodyRevocationTerminatesConnection`, `TestRecordingProxyRevocationClosesConnectTunnels`.

### 6. Explicit rooted read boundary (F-2.2-08, High)

- **Commit:** `3996f20`
- **Before:** Read/LS/Glob/Grep passed absolute paths through with only a filename denylist.
- **After:** `agent/fs_rooted.go` implements them over `os.Root` with roots from server/operator configuration and the run's own directories only (never tool arguments). Hard-linked files and secret names are refused; escaping/dangling symlinks cannot be opened; Glob/Grep walk only inside the root. Writes remain confined to `WorkingDir`.
- **Config:** `config.ReadRoots` (`config.json` `read_roots`, `ARTEX_READ_ROOTS`), `agent.SetSkillReadRoot`, `agent.SetOperatorReadRoots`.
- **Tests:** `agent/fs_read_boundary_test.go` (see follow-up report §4).

### 7. Validation-to-open TOCTOU (F-2.2-04)

- **Commit:** `3996f20`
- Validation is policy only; open/stat/link-count/read/truncate/write happen on one `os.Root` handle. `Edit`/`MultiEdit` use a single `O_RDWR` handle (`fsRootedReadModify`).
- **Tests:** `TestReadBoundaryValidationSwapCannotEscape`, `TestReadBoundaryValidationSwapHardLinkCannotEscape`, `TestReadBoundaryEditReadModifyWriteUsesOneHandle`.
- **Residual:** same-inode lost update (R-12); no containment escape.

### 8. Strict HTTP framing (F-2.2-09)

- **Commits:** `69a7bcf`, `de28727`
- Raw-byte validation before forwarding rejects ambiguous framing without normalizing; chunk size lines, terminators and trailers are validated; HTTP/1.0 + Transfer-Encoding and framing trailers are rejected; long header lines are read to the 64 KiB bound.
- **Tests:** `traffic/proxy_guard_framing_test.go`.

## Not changed (deliberately)

- No API contract changes beyond the F-2.2-01 revocation semantics above.
- No new authorization mechanism; existing guard/store reused.
- Egress, redirect, JWT, and archive-boundary code verified as-is (see
  findings doc) — no speculative edits.
