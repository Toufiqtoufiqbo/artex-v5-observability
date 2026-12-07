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

## F-2.2-03 — Low — CONFIRMED — FIXED — Over-permissive extracted/imported file modes

- **Component:** `server/task_archive_package.go` (`extractTaskArchivePackage`),
  `traffic/archive.go` (`ImportArchive`)
- **Root cause:** extraction honored archive modes up to `0777` (including
  group/world-writable); imported traffic blobs were written `0644` while the
  export path uses `0600`.
- **Remediation:** extraction masks `&^0o022`; imported blobs now `0600`.
  Setuid/setgid/sticky bits were already stripped by `&0o777`.

## F-2.2-04 — Medium — POTENTIAL — Symlink-swap TOCTOU in file-tool containment

- **Component:** `agent/fs_containment.go` (`fsContainedTool`) + norma tools
- **Status:** not independently reproduced end-to-end in this phase; the
  check-then-delegate structure is visible in code (wrapper validates a
  symlink-resolved path, norma re-opens by path later). Exploitation needs a
  concurrent writer able to swap a symlink inside the workspace during the
  call — i.e. precisely the same-OS-user adversary the threat model (§D)
  excludes guarantees against. Carried from earlier phases; unchanged.
  Proper elimination needs directory-handle-based operations inside the tool
  implementations (e.g. `os.Root`), which norma's path-based API cannot
  receive without replacing the tools.

## F-2.2-05 — Informational — POTENTIAL (by design) — CONNECT tunnels bound at establishment

- After a CONNECT head is authorized, tunneled TLS bytes cannot be
  re-authorized per message. Revocation during an open tunnel takes effect
  at tunnel close / next connection. Documented in `proxy_guard.go`.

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
- **Proxy credential:** 128-bit `crypto/rand` token, constant-time compare,
  per-task capabilities resolvable/revocable in the store.

## Historical: PostgreSQL `40P01`

Not reproduced in Phase 2.1 (50× sequential run, 0 occurrences) and not
reassessed as fixed here. Remains open in the residual register (R-5) —
a non-reproduction is not a resolution.
