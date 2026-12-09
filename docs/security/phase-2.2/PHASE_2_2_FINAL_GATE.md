# ARTEX Phase 2.2 — Final Gate

## Phase 2.2.4 decision: PASS WITH EXPLICIT RESIDUAL RISKS

**Finding: Confirmed and fixed.** `A write error after truncation could still
leave a partial file.` was verified in `fsRootedWrite` and
`fsRootedReadModify`. Both now render complete output, create an exclusive
randomly named temporary file inside the destination directory in `os.Root`,
write all bytes, sync, match existing permission bits, **sync again** (second
sync after `Chmod`, flushed so metadata is covered), close, verify the
destination has not changed, and rename the temporary file over the
destination; cleanup runs on failure; nothing truncates or partially
overwrites the original. Rejected size checks (8 MiB in / out for
Edit/MultiEdit, Phase 2.2.3) and every failure injection leave the original
byte-for-byte intact. Fault injection (Write/Edit/MultiEdit × temp creation,
write, short write, sync, **second sync**, chmod, close, rename, cleanup;
concurrent create/replace/modify/symlink; hard link; allowed symlink; missing
destination; permissions) passes; focused `-count=20`; full suite; vet;
build; Linux + Windows + Linux-race CI.

Remaining (R-19…R-24): check-then-rename concurrent-swap narrowing not
atomicity; orphan `.artex-tmp-*` after process kill; inode identity swap;
ownership/ACL/xattrs/timestamps not preserved; Windows rename variance;
post-commit durability residuals. Earlier findings remain as recorded.

No `main` change, no force-push, no merge.

## Phase 2.2.3 decision: PASS WITH EXPLICIT RESIDUAL RISKS — see history below.

Both targeted gaps were confirmed at the previous head, fixed, and covered by
regression tests:

- **Fail-closed writes:** `fsWriteTarget` has no legacy mode. Nil context,
  empty/whitespace `WorkingDir` and unconfined targets are refused before any
  open, create or truncate; `fsWriteCall` never reaches Norma's unrestricted
  implementation; `fsEditTarget` derives only from the write boundary, so read
  roots cannot authorize writes.
- **Bounded edits:** `fsRootedReadModify` reads with a bounded `LimitReader`,
  checks the original and the resulting size against `fsEditMaxFileBytes`
  (8 MiB) before truncating, and leaves the file byte-for-byte unchanged on
  refusal.

Evidence: pre-fix baseline worktree at `e83a729` failed three write-boundary
tests (including `Created ...\never-created.txt`) and accepted a 9 MiB edit
result; the fixed head passes them (file stays 3 bytes). Local: vet/build exit
0; full `go test ./... -p 1 -count=1` with PostgreSQL PASS (server 174.348 s);
focused `-count=20` PASS. CI on code head `a23e23b`: cross-platform run
48173483505 (15/15) and race run 48173483564 (5/5) succeeded. `-race` is not
executable locally (cgo); Windows race is not claimed.

Residual: Edit/MultiEdit refuse files above 8 MiB even when shrinking
(R-18), limits hide content by design (R-16), same-user races (R-4/R-15),
Windows reparse-point compatibility (R-17). No `main` change, no force-push,
no merge.

## Phase 2.2.2 decision: PASS WITH EXPLICIT RESIDUAL RISKS

The suspected intermediate-symlink secret bypass was confirmed at the policy
layer and fixed: secret classification now resolves the effective path with
the root's own primitives, classifies every component, fails closed on
unresolvable paths, and verifies after the open that the handle still refers to
the classified object. Read/LS/Glob/Grep are bounded by documented resource
limits with explicit truncation notices and cancellation.

- Baseline `main` @ `9b75864…` unchanged; PR #4 open, non-draft, not merged,
  no auto-merge. Starting head `d9a9e7c`; code head `ab7be8a`.
- Local: vet/build exit 0; full `go test ./... -p 1 -count=1` with PostgreSQL
  PASS (server 199.538 s); focused `-count=20` PASS. `-race` not executable
  locally (cgo); Windows race not claimed.
- CI on `ab7be8a`: cross-platform run 48164095185 (15/15) and race run
  48164095184 (5/5) succeeded, including the new symlink alias tests on Linux
  and Windows.
- Residual: same-user race on the name policy (containment stays absolute),
  Windows reparse-point compatibility, secret-name over-blocking,
  multiply-linked read refusal, limits hiding content by design (R-13…R-17).
- No `main` change, no force-push, no merge.

## Phase 2.2.1 decision: PASS WITH EXPLICIT RESIDUAL RISKS

The three follow-up invariants are enforced and regression-tested:

1. **CONNECT/opaque-tunnel revocation (F-2.2-07):** revoking a task capture
   capability terminates every established connection bound to that exact
   secret, without affecting other tasks or the process-wide token.
2. **Explicit filesystem read boundary (F-2.2-08):** LLM read tools are rooted
   in server/operator configuration plus the run's own directories; no root is
   ever taken from a tool argument.
3. **Validation-to-open TOCTOU (F-2.2-04):** file operations run on a single
   `os.Root` handle; Edit/MultiEdit use one `O_RDWR` handle for
   read-modify-write.

Residual risks R-1…R-15 are recorded in `PHASE_2_2_RESIDUAL_RISKS.md`
(same-OS-user boundary, per-message tunnel re-authorization being impossible,
same-inode lost update, secret-name/multiply-linked-file policy trade-offs,
platform validation split with Windows `-race` not claimed).

### Evidence

- Baseline `main` @ `9b75864…` unchanged; PR #4 open, non-draft, not merged,
  no auto-merge; head started at `cfd5e53`.
- Commits `69a7bcf`, `3996f20`, `de28727` on
  `work/phase-2-security-hardening` (fast-forward pushes only).
- Local: `go vet ./...` and `go build ./...` exit 0; full
  `go test ./... -p 1 -count=1` with PostgreSQL PASS (server 196.838 s);
  focused `-count=20` runs PASS.
- CI on the final head: Linux matrix, Windows matrix and Linux race matrix
  (run IDs in PR #4 / the validation report).
- No `main` change, no force-push, no history rewrite, no merge, no release,
  no Phase 2.3.

### Why not a cleaner PASS

The remaining items are real and explicit: an opaque tunnel cannot be
re-authorized per message (only terminated), a same-user process can still race
same-inode content, and Windows `-race` is unavailable so race evidence is
Linux-only. Claiming `PASS — FOLLOW-UP SECURITY INVARIANTS ENFORCED` without
those qualifications would overstate the evidence.

### Why not BLOCKED / INCOMPLETE

No confirmed defect remains open: every confirmed finding in scope was fixed
and covered by a regression test; the full suite, vet, build and CI matrices
pass on the exact final head (modulo the documented platform exclusions).

---

## Phase 2.2 decision (historical): PASS WITH RESIDUAL RISKS

### Evidence for the decision

- **Baseline verified (Gate 0):** remote `main` == expected Phase 2.1 merge
  `9b75864…` (compare: identical); isolated branch
  `work/phase-2-security-hardening`; prior worktree state preserved (fresh
  clone alongside the unrelated local checkout; nothing overwritten).
- **Threat model + boundary map (Gate 1):** rebuilt from current source
  (see architecture doc), including execution paths for proxy auth, egress
  dialing, archive extraction, file tools, and JWT auth.
- **Confirmed defects fixed with regression tests (Gates 2–4):**
  - F-2.2-01 (High): stale keep-alive authorization at the proxy gate —
    reproduced pre-fix, fixed per-request, `-count=20` locally, full
    `traffic` package green.
  - F-2.2-02 (Medium): hard-link write-through — reproduced pre-fix, fixed
    for contained writes on Windows + Unix; the audit then reproduced a
    fail-open inspection path (`Overwrote link.txt`) and corrected it to
    fail closed.
  - F-2.2-03 (Low): archive/blob permission tightening, now with
    mode-asserting regression tests on Unix.
  - F-2.2-06 (Medium): dangling-symlink containment bypass, fixed; the
    regression tests require symlink privilege and execute on Linux CI.
- **Regression/compatibility (Gate 5):** `go build`, `go vet`, and the full
  `-p 1` suite against PostgreSQL 18.7 pass (server package 169.681 s at the
  audit starting head). A pre-existing Windows clock-resolution flake in
  `agent/TestSQLiBooleanNonDeterministicBodyDoesNotConfirm` is documented in
  the validation report; it is not caused by this PR. The one intentional
  semantic change (revocation on live connections) is covered by the updated
  capture ownership test and documented.
- **CI (Gate 7):** PR runs the existing cross-platform (Linux/Windows) and
  race (Linux) matrices on the exact final HEAD; run IDs are recorded in the
  validation report / PR. No merge performed (human-owned).

### Why not a cleaner PASS

Residual risks R-1…R-11 remained open at that time: same-user TOCTOU in
path-based tool APIs, CONNECT-tunnel authorization binding, read-side
hard-link aliases, the unreproduced-but-unresolved PostgreSQL `40P01`,
crash/power-loss windows, and platform limits that local Windows execution
cannot cover (race detector; Unix permission-bit assertions). Claiming
"SECURITY HARDENING VALIDATED" without qualification would have overstated
the evidence. R-1, R-2 and R-3 were subsequently addressed in Phase 2.2.1.

### Why not BLOCKED / INCOMPLETE

All confirmed Critical/High findings within reach of local, loopback-only
proof were fixed and regression-tested; no confirmed High remained open.
Validation executed locally covers build/vet/full-suite (minus documented
environmental exclusions) plus targeted repetitions, and CI covers the
PostgreSQL/race matrices that this host cannot.
