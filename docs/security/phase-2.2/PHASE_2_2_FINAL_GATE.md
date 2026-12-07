# ARTEX Phase 2.2 — Final Gate

## Decision: PASS WITH RESIDUAL RISKS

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

Residual risks R-1…R-11 remain open and visible: same-user TOCTOU in
path-based tool APIs, CONNECT-tunnel authorization binding, read-side
hard-link aliases, the unreproduced-but-unresolved PostgreSQL `40P01`,
crash/power-loss windows, and platform limits that local Windows execution
cannot cover (race detector; Unix permission-bit assertions). Claiming
"SECURITY HARDENING VALIDATED" without qualification would overstate the
evidence.

### Why not BLOCKED / INCOMPLETE

All confirmed Critical/High findings within reach of local, loopback-only
proof were fixed and regression-tested; no confirmed High remains open.
Validation executed locally covers build/vet/full-suite (minus documented
environmental exclusions) plus targeted repetitions, and CI covers the
PostgreSQL/race matrices that this host cannot.
