# ARTEX Phase 2.2 — Residual Risks

Unresolved items stay visible. Non-reproduction is not resolution.

- **R-1 (Medium, potential — F-2.2-04): symlink-swap TOCTOU in file tools.**
  **FIXED for containment in 2.2.1.** The file tools now open, inspect and
  modify through `os.Root` handles, so a path swapped after validation cannot
  redirect the operation outside an approved root. A same-OS-user concurrent
  writer can still modify the same inode's content (lost update, R-12).
- **R-2 (Low, potential): read-side hard-link alias to secret files.**
  **FIXED in 2.2.1.** `Read`/`Grep` refuse multiply-linked files on the open
  handle, so a hard link under an innocent name cannot expose an outside
  inode. Trade-off: legitimate multiply-linked workspace files (git objects,
  pnpm store) are also refused for reads through these tools (R-14).
- **R-3 (Informational — F-2.2-05): CONNECT tunnels** cannot be re-authorized
  per message; tunneled bytes are opaque. **2.2.1:** revoking the capability
  now terminates the tunnel (F-2.2-07). Per-message re-authorization remains
  impossible by protocol.
- **R-4: same-OS-user boundary.** Application-level containment does not
  isolate ARTEX from another process with unrestricted access under the
  same OS identity (files, sockets, memory). Loopback binding and per-run
  credentials raise the bar; they do not change the OS boundary.
- **R-5: historical PostgreSQL `40P01` deadlock** — single observation under
  parallel load pre-Phase-2.0; 50 sequential reproductions in Phase 2.1
  showed none. **Open, not fixed.** If it recurs, capture `pg_stat_activity`,
  the server-log deadlock detail, and the full test log.
- **R-6: crash/power-loss windows.** Archive publish/restore/delete and
  DB+filesystem compound operations have documented commit points from
  earlier phases; abrupt power loss can still leave staging artefacts that
  require the existing recovery paths. Not re-verified with power-fault
  injection in this phase.
- **R-7: manager-owned proxy routines / process-global log sink lifecycle**
  — carried from prior phases; long-lived goroutines tied to manager/server
  lifetime, not re-architected here.
- **R-8: runtime proxy failure** — if mproxy dies after startup, capture
  degrades (guard answers 503 to new connections while the backend dial
  fails); no automatic restart guarantee is claimed. HTTP client operations
  that *require* capture should surface the failure rather than proceed
  unattributed silently — behaviour varies by call site and was not
  exhaustively traced this phase.
- **R-9: client-initiated LLM operations may outlast cancellation** —
  provider calls already in flight cannot always be forcibly terminated;
  protected downstream operations remain gated by the checks above, but a
  cancelled turn can still complete provider-side. Documented, unchanged.
- **R-10: platform validation split.** `-race` requires cgo and is not
  executable on the Windows host, so race evidence is Linux CI only. On a
  host without PostgreSQL, `server` DB tests fail fast; the pre-merge audit
  ran the full suite against local PostgreSQL 18.7 and it passed. Windows
  does not expose Unix permission bits, so the extraction/blob mode
  assertions execute on Linux, while the content checks run on both.
- **R-11: Windows-specific filesystem semantics** (junctions, drive-relative
  paths, 8.3 names) are handled where the platform APIs expose them
  (symlink resolution, link counts) but were not exhaustively fuzzed;
  archive path handling rejects drive/UNC forms on Windows via `IsAbs` +
  `Rel` checks.
- **R-12 (Low, potential): same-inode concurrent modification.** `Edit`/
  `MultiEdit` read and write through one handle, so a path swap cannot redirect
  the write; but another process with the same OS identity can change the same
  inode between the read and the write, producing a lost update. No containment
  escape; the same-OS-user boundary (R-4) already excludes stronger guarantees.
- **R-13 (Low, trade-off): secret-name policy over-blocks legitimate files.**
  `config.json`, `.env*`, `jwt.key` and `pgdata` are refused by name inside
  approved roots too, so a source tree granted as an operator read root cannot
  read its own `config.json`/`.env.example` through the file tools. This is
  deliberately fail-closed; the rooted root boundary, not the denylist, is the
  containment mechanism.
- **R-14 (Low, trade-off): multiply-linked files are refused for read.**
  Hard-link refusal protects against aliases to outside inodes, but also
  blocks legitimate shared files (git object stores, pnpm). Fail-closed by
  design.
- **R-15 (Low, residual): secret classification vs access race.**
  Phase 2.2.2 resolves the effective path with the root's own primitives,
  classifies every component and re-verifies after the open (re-classification
  plus `os.SameFile`). A same-OS-user process can still race between the final
  resolution and the open; containment is enforced absolutely by `os.Root`,
  while the secret-name policy remains best-effort against that adversary
  (R-4).
- **R-16 (Low, by design): resource limits can hide content.**
  Read/Grep/Glob/LS and Edit/MultiEdit are bounded (8 MiB per file for
  Read/Grep and for Edit/MultiEdit input and result, 64 MiB scanned per Grep,
  20k files, 2k results, 50k Glob entries, 10k LS entries, 256 KiB output).
  Every cut is reported in the output; an Edit above the limit is refused
  entirely, leaving the file unchanged. An agent must not treat a limited
  result as complete. Defaults are sized for source repositories.
- **R-18 (Low, trade-off): Edit/MultiEdit refuse files above 8 MiB.**
  Even an edit that would shrink the file is refused when the original or the
  result exceeds `fsEditMaxFileBytes`; the operation is all-or-nothing with
  respect to the size policy. A write error after truncation (I/O failure,
  not a size-policy failure) could still leave a partial file; that window is
  unchanged from earlier phases.
- **R-17 (Informational, compatibility): Windows reparse points.**
  `os.Root` refuses absolute reparse targets (junctions, absolute symlinks)
  even when they point inside the root; relative symlinks work. Secret
  classification fails closed on them. This is a platform limitation of the
  rooted API, not a bypass: plain path APIs follow junctions, the rooted
  tools do not.
