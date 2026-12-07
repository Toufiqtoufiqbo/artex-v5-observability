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

## 3. Archive/blob permission tightening (F-2.2-03, Low)

- **Commit:** `fix(security): tighten imported blob and archive extraction permissions`
- **Before:** extracted files could be group/world-writable (`&0o777`);
  imported traffic blobs written `0644`.
- **After:** extraction mode `&0o777 &^0o022`; imported blobs `0600`
  (matching the export path).
- **Invariant:** ARTEX-restored content is never group/world-writable by
  archive metadata alone.
- **Tests:** existing archive round-trip/extraction suites
  (`server` TestTaskArchive*, `traffic` archive tests) pass locally.

## Not changed (deliberately)

- No API contract changes beyond the F-2.2-01 revocation semantics above.
- No new authorization mechanism; existing guard/store reused.
- Egress, redirect, JWT, and archive-boundary code verified as-is (see
  findings doc) — no speculative edits.
