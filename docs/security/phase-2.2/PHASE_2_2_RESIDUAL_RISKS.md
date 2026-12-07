# ARTEX Phase 2.2 — Residual Risks

Unresolved items stay visible. Non-reproduction is not resolution.

- **R-1 (Medium, potential — F-2.2-04): symlink-swap TOCTOU in file tools.**
  `fsContainedTool` validates the symlink-resolved path, then norma re-opens
  by path. A concurrent writer swapping a symlink in between can redirect an
  in-flight write. Exploitation needs a same-OS-user concurrent writer,
  which the threat model excludes guarantees against; eliminating it needs
  directory-handle operations inside the tool implementations (`os.Root`
  style), not achievable through norma's path-based API without replacing
  the tools.
- **R-2 (Low, potential): read-side hard-link alias to secret files.** Read
  tools deny secret *names* (`jwt.key`, `config.json`, `.env*`, `pgdata`).
  A hard link under an innocent name pointing at a secret inode is not
  caught by name. Writes through multiply-linked files are refused, and the
  write guard now fails closed if the target cannot be inspected
  (F-2.2-02 follow-up); reads of multiply-linked files remain allowed
  because legitimate workspaces contain them (git objects, pnpm store).
- **R-3 (Informational — F-2.2-05): CONNECT tunnels** are authorized at
  establishment; tunneled bytes cannot be re-authorized per message.
  Revocation mid-tunnel applies at close/next connection.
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
