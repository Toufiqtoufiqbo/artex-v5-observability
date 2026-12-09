# ARTEX Phase 2.2.1 — Final Security Follow-up Report

Follow-up to the Phase 2.2 audit on PR #4. It enforces the three invariants the
Phase 2.2 gate left open or only partially closed: revocation of established
CONNECT/opaque tunnels, an explicit filesystem read boundary for LLM tools, and
the validation-to-open TOCTOU window.

## 1. Initial state

| Item | Value |
|---|---|
| PR | #4 `ARTEX Phase 2.2 — Security Boundary Assurance and Hardening` |
| State | open, Ready-for-review (not draft), not merged, no auto-merge |
| Head at start | `cfd5e53da0ad1166dcc56b3e752d27a422885eae` |
| Base | `main` @ `9b7586459db69384f0e59a8afa6c1b037368aadc` |
| Prior gate | `PASS WITH RESIDUAL RISKS` (Phase 2.2) |

`main`, the PR base and the remote branch were re-verified before any work; the
PR head matched `cfd5e53`. Work resumed on the existing branch in an isolated
worktree; no new branch or PR was created.

## 2. Scope reviewed

Source (functions):

- `traffic/proxy_guard.go`: `proxyGuard` lifecycle (`Close`, `addConn`,
  `bind`, `unbind`, `attachBackend`, `revokeCaptureToken`), `handle`,
  `forwardClientRequests`, `requestFraming`, `validateRequestHead`,
  `splitCRLFHead`, `readRequestHead`, `copyRequestBody`, `copyChunkedBody`,
  `parseChunkSize`, `readGuardCRLFLine`, `authorized`,
  `proxyCredentialToken`, `proxyCredentialOK`.
- `traffic/capture.go`: `ensureTaskCaptureToken`,
  `RevokeTaskCaptureToken`, `captureTaskForToken`,
  `ProxyAuthAddrForTask`, `captureCredentialFromHeader`.
- `traffic/traffic.go`: shutdown ordering around `Traffic.Close`.
- `server/task_llm.go`: the capability lifecycle call site
  (`revokeTaskCaptureToken` from `invalidateTaskAgents`).
- `agent/fs_containment.go`: `ContainFileTools`, `fsContainedTool`,
  `fsSecretGuardTool`, `fsContainmentPath`, `fsResolveDeepest`,
  `rejectHardLinkTarget`, `fsSecretTarget`.
- `agent/fs_rooted.go` (new): root policy
  (`fsReadRoots`, `fsMatchRoot`, `fsReadTarget`, `fsWriteTarget`,
  `fsEditTarget`), `fsRootedFile`, `fsRootedWrite`,
  `fsRootedReadModify`, and the rooted `Read`/`LS`/`Glob`/`Grep`/`Write`/
  `Edit`/`MultiEdit` calls.
- `agent/fs_hardlink_unix.go`, `agent/fs_hardlink_windows.go`: handle-based
  link counts.
- `agent/worker.go`, `agent/planner.go`, `agent/mainagent.go`, `agent/chat.go`:
  `ContainFileTools` call sites and their read roots.
- `config/config.go` (`ReadRoots`), `cmd/artex/main.go`
  (`SetSkillReadRoot`, `SetOperatorReadRoots`).

Tests reviewed/added: `traffic/proxy_guard_revocation_test.go`,
`traffic/proxy_guard_framing_test.go`,
`traffic/capture_revocation_tunnel_test.go`,
`agent/fs_read_boundary_test.go`, plus the existing
`traffic/proxy_guard_keepalive_test.go`,
`traffic/proxy_guard_test.go`, `traffic/capture_ownership_test.go`,
`agent/fs_containment_test.go`.

## 3. CONNECT / opaque-tunnel revocation

**Defect (F-2.2-07, High, confirmed):** a task capture capability authorized a
connection once. `handle` then forwarded the stream, and a CONNECT tunnel (or
an upgraded stream / HTTP/2 preface) became an opaque `io.Copy` that outlived
`RevokeTaskCaptureToken`. The resolver entry was deleted, so *new* connections
failed, but an established tunnel kept full egress after the task's capability
was revoked.

**Design:**

- Every accepted client connection is a `proxyConn` in `proxyGuard.active`.
  A connection that authenticated with a task capability is also registered in
  `byToken[exact secret]`.
- `RevokeTaskCaptureToken` first deletes the secret from the capture registry
  (`captureTokens`/`captureByTask`) under `captureMu`, then calls
  `guard.revokeCaptureToken(secret)`.
- `bind` re-resolves the secret while holding the guard mutex, so either the
  connection registers first (and the revocation sees and closes it) or the
  revocation wins (and `bind` refuses). There is no window where a tunnel
  becomes active after its capability was revoked.
- Revocation closes the client and backend sockets of exactly the connections
  bound to that secret; the process-wide token and optional-mode clients are
  never bound, so other tasks and the operator tunnel are unaffected.
- A connection that rebinds on a later keep-alive request moves between
  capability sets atomically with `unbindLocked`/`bind`.
- Shutdown (`Close`) keeps its Phase 2.2 behaviour of only stopping the
  listener; established connections may finish delivering responses. Tunnel
  termination is a revocation property, not a shutdown sweep. (An earlier
  draft swept all connections on `Close`; it broke the pre-existing
  `server/TestPhase21CaptureStoreFailureIsContained` expectation that in-flight
  responses are still delivered, so it was reverted. That test passes again.)

**Tests (loopback only, channel-synchronized; deadlines only bound hangs):**

- `TestProxyGuardRevocationClosesEstablishedConnectTunnel` — revoking the
  establishing capability ends an established CONNECT tunnel.
- `TestProxyGuardRevocationIsScopedToExactCapability` — task A revocation does
  not affect task B.
- `TestProxyGuardTaskRevocationLeavesProcessTokenTunnelAlive` — the
  process-wide token tunnel survives.
- `TestProxyGuardRevocationRacingBindNeverForwards` — establishment/revocation
  race: no byte is forwarded after revocation.
- `TestProxyGuardMidBodyRevocationTerminatesConnection` — ordinary HTTP
  semantics: at revocation the capability's connections are closed
  immediately; a request already being forwarded may be truncated at the
  backend and is not guaranteed to complete; no request not yet forwarded
  reaches the backend; keep-alive connections close.
- `TestRecordingProxyRevocationClosesConnectTunnels` — the same invariant
  through the real recording proxy (`Traffic.RevokeTaskCaptureToken`), with a
  reissued capability for the same task verified as a new secret.

## 4. Filesystem read boundary

**Defect (F-2.2-08, High, confirmed):** `Read`/`LS`/`Glob`/`Grep` used Norma's
path resolution (absolute paths passed through) with only a filename denylist.
An LLM-invoked tool could read any file the process user could read: other
tasks' directories, captured traffic, the JWT key (under another name), and
operator files. `Grep`/`Glob` could recurse from any directory.

**Design (no root ever comes from a tool argument):**

- Approved roots: the run's `tc.WorkingDir`; the surface's own task directory
  (`ContainFileTools(..., taskDir)` in worker/planner/mainagent/chat); the
  server-configured skill directory (`SetSkillReadRoot`); operator roots from
  `config.json` `read_roots` and `ARTEX_READ_ROOTS`
  (`SetOperatorReadRoots`).
- Relative paths resolve against `WorkingDir`; absolute paths must match one of
  the approved roots (longest match wins). A path that only matches after
  symlink resolution is still opened through the root handle.
- All opens go through `os.Root` (`OpenRoot`, `root.Open`, `root.OpenFile`,
  `root.Stat`, `root.Lstat`, `root.FS`), which resolves symlinks relative to
  the root and refuses escapes at open time.
- `Read`/`Grep` refuse multiply-linked files (a hard link under an innocent
  name shares an outside inode). `LS`/`Glob`/`Grep` walk only inside the root;
  escaping symlinks are neither followed nor listed. Secret names (`jwt.key`,
  `config.json`, `.env*`, `pgdata`) are refused directly and through in-root
  symlinks.
- Writes (`Write`/`Edit`/`MultiEdit`) remain confined to `WorkingDir`; extra
  read roots never widen them. `Edit`/`MultiEdit` validate against the write
  boundary as well, so a file in a read root is readable but not writable.
- Legacy behaviour with an empty `WorkingDir` is preserved for writes; reads
  fail closed when no root exists.

**Tests (`agent/fs_read_boundary_test.go`):**

- Allowed reads through workspace, task, skill and operator roots; `LS`,
  `Glob`, `Grep` keep working.
- Denied absolute paths, `..` traversal and glob escapes, with the protected
  marker asserted absent from tool output.
- Cross-task reads (Read, `..` path, Grep default root).
- Symlink file/dir escape and dangling symlink (skip on Windows without
  symlink privilege; execute on Linux CI).
- Secret names and hard-link aliases; ordinary files still readable.
- Empty `WorkingDir` fails closed.
- The installed surface is the rooted implementation.
- Write/Edit cannot modify a file that is only in an extra read root.

## 5. TOCTOU (validation-to-open)

`fsReadTarget`/`fsWriteTarget`/`fsEditTarget` are policy decisions only. The
actual open/stat/read/truncate/write happens on one `os.Root` handle, so a path
swapped between validation and open cannot change the container of the
operation:

- Read/Grep: `root.Open` then `Stat`, link-count and `ReadAll` on the same
  handle.
- Write: `OpenFile(O_WRONLY)` (no truncation), `Stat`, link count, then
  `Truncate`/`Seek`/`Write`/`Sync` on that handle.
- Edit/MultiEdit: one `O_RDWR` handle for read, modify, truncate and write
  (`fsRootedReadModify`). A swap after the open can at worst make the edit a
  lost update on the originally opened inode; it cannot overwrite an unrelated
  file.

Deterministic swap tests: `TestReadBoundaryValidationSwapCannotEscape`
(symlink, Linux-only), `TestReadBoundaryValidationSwapHardLinkCannotEscape`
(runs on Windows too), and
`TestReadBoundaryEditReadModifyWriteUsesOneHandle` (renames the open file;
skips on Windows because Windows opens without `FILE_SHARE_DELETE`).

**Remaining residual (explicit):** a same-OS-user process can still modify the
same inode's content between the read and write of `Edit`/`MultiEdit`; that is
a lost-update/data-integrity race, not a containment escape. In-root symlink
secret classification is also a pre-open check (defense in depth); the rooted
open, not the name check, is the boundary.

## 6. HTTP framing review

The guard forwards request heads and bodies verbatim, so it must reject any
head a downstream parser could read differently. The validator operates on the
raw bytes and never normalizes them. Rejected before forwarding (F-2.2-09,
confirmed code-path, fixed):

- bare CR / bare LF / LF-only heads; obs-fold; whitespace before a field colon;
  control bytes in field values;
- duplicate `Host`, duplicate `Content-Length` (even identical values),
  duplicate `Transfer-Encoding`, `Content-Length` with `Transfer-Encoding`;
- any transfer coding other than exactly `chunked`; `Transfer-Encoding` on an
  HTTP/1.0 request (a 1.0 parser may ignore it, Go does);
- `CONNECT` with a message body;
- malformed/empty/non-decimal `Content-Length`; malformed, empty, non-hex or
  oversized chunk-size lines; non-CRLF chunk lines or chunk-data terminators;
  malformed trailers, folded trailers, and framing fields (`Content-Length`,
  `Transfer-Encoding`, `Host`) in trailers.

The HTTP/2 client preface is accepted verbatim as an opaque stream. Oversized
heads are rejected at the declared 64 KiB bound (long header lines are read up
to it instead of being dropped at the bufio buffer size). Valid chunked bodies,
including chunk extensions and trailers, are still forwarded verbatim
(`TestProxyGuardForwardsWellFormedChunkedBody`,
`TestProxyGuardForwardsLongHeaderLine`).

## 7. Commits

| Commit | Subject | Files |
|---|---|---|
| `69a7bcf` | `fix(traffic): revoke established tunnels and reject ambiguous proxy framing` | 5 files, +1217/−41 |
| `3996f20` | `fix(agent): confine LLM file tools to explicit rooted filesystem boundaries` | 12 files, +1777/−19 |
| `de28727` | `fix(traffic): close remaining framing differentials at the proxy gate` | 2 files, +53/−4 |
| `1658e16` | `test(agent): validate both targets before the swap in the TOCTOU regression` | 1 file, +9/−7 |

The documentation commit follows these and is not cited by SHA (it cannot cite
itself); the final head is recorded in PR #4.

## 8. Local validation

Go `go1.26.11 windows/amd64`, `CGO_ENABLED=0`, PostgreSQL 18.7 at
`127.0.0.1:55432` (`ARTEX_PG_DSN=postgres://artex@127.0.0.1:55432/artex_phase_2_1?sslmode=disable`).

```
go vet ./...                                       # exit 0
go build ./...                                     # exit 0
go test ./... -p 1 -count=1 (with ARTEX_PG_DSN)     # PASS, all packages; server 196.838s
go test ./agent -run TestReadBoundary -count=20     # PASS 5.733s
go test ./traffic -run '<revocation+framing tests>' -count=20   # PASS 11.194s
go test ./agent -count=1                            # PASS 40.102s
go test ./traffic -count=1                          # PASS 21.436s
go test ./server -run TestPhase21CaptureStoreFailureIsContained -count=3  # PASS
go test -race ./traffic ...                         # NOT RUN: -race requires cgo; no C compiler on this host
```

The known pre-existing flake
`agent/TestSQLiBooleanNonDeterministicBodyDoesNotConfirm` did not occur in the
final full-suite run; it was neither hidden nor skipped. The one failure seen
during this follow-up (`server/TestPhase21CaptureStoreFailureIsContained`) was
caused by the tentative shutdown sweep described in §3 and disappeared after
restoring the baseline shutdown semantics (verified at baseline `cfd5e53`:
pass, and after the fix: pass ×3).

## 9. CI

| Workflow | Run | Jobs |
|---|---|---|
| Cross-platform validation (Linux, Windows, Linux race matrices) | [48051535032](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/48051535032) | 15/15 success |
| Gate A race validation (Linux) | [48051535280](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/48051535280) | 5/5 success |

All 20 checks on code head `1658e16` concluded **success**. This docs commit is
markdown-only and gets its own run of the same workflows; its run IDs are
recorded in PR #4 (a commit cannot cite its own CI).

Windows `-race` is **not** performed (requires cgo) and is not claimed; the
Linux race matrices are the race evidence.

## 10. Final state

| Item | Value |
|---|---|
| PR | #4 open, Ready-for-review, not merged, no auto-merge |
| Base | `main` unchanged @ `9b7586459db69384f0e59a8afa6c1b037368aadc` |
| Final head | recorded in PR #4 (this docs commit cannot cite itself) |

No `main` change, no force-push, no history rewrite, no merge, no auto-merge,
no release, no Phase 2.3.

## 11. Gate decision

**PASS WITH EXPLICIT RESIDUAL RISKS** — the three follow-up invariants are
enforced and regression-tested; the remaining items are enumerated in
`PHASE_2_2_RESIDUAL_RISKS.md` (same-OS-user boundary, per-message tunnel
re-authorization being impossible by protocol, lost-update race, secret-name
policy trade-offs, platform validation split).
