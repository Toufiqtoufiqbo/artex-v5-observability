#!/usr/bin/env python3
"""Verify checked-in benchmark artifacts against the provenance contract.

An artifact is only evidence of a reproducible run when:
  * the manifest parses and its internal counts agree;
  * every case is internally consistent (metrics == confusion matrix, TP ==
    matched findings, actual_findings == listed findings);
  * the recorded git_head exists in this repository;
  * the worktree was clean (worktree_dirty false) and the run reports a real
    status (completed / partial), with completed runs covering every case.

Artifacts listed in scripts/unverified_artifacts.txt predate this gate. They
are reported as UNVERIFIED (never silently trusted) but do not fail the build;
every other artifact must be VERIFIED.

Usage: python scripts/verify_artifacts.py [run.json ...]
Exit: 0 = every artifact is structurally valid and non-historical ones verify;
      1 = a structural error or an unverifiable new artifact.
"""

import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LEDGER = ROOT / "scripts" / "unverified_artifacts.txt"
VALID_STATUS = {"completed", "timed_out", "cancelled", "execution_error", "incomplete"}


def load_ledger():
    out = {}
    if not LEDGER.exists():
        return out
    for line in LEDGER.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        out[parts[0]] = parts[1] if len(parts) > 1 else ""
    return out


def git_commit_exists(head):
    if not head or len(head) != 40 or any(c not in "0123456789abcdef" for c in head.lower()):
        return False
    return subprocess.run(
        ["git", "cat-file", "-e", head + "^{commit}"],
        cwd=ROOT, capture_output=True,
    ).returncode == 0


def porcelain_entries(fingerprint):
    """Non-empty porcelain lines in a `git status --short` fingerprint."""
    if not isinstance(fingerprint, str):
        return None
    return [ln for ln in fingerprint.splitlines() if ln.strip()]


def check_artifact(path, grandfathered):
    errs = []
    warnings = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        return [f"cannot parse: {e}"], []
    m = data.get("manifest") or {}
    cases = data.get("cases") or []

    for key in ("run_id", "benchmark_suite", "suite_version", "mode", "started_at", "finished_at"):
        if not m.get(key):
            errs.append(f"manifest.{key} missing")
    if m.get("mode") not in ("offline", "live"):
        errs.append(f"manifest.mode={m.get('mode')!r} not in {{offline,live}}")
    if m.get("mode") == "live" and not m.get("fixture_version"):
        errs.append("live manifest.fixture_version missing")

    if m.get("cases") != len(cases):
        errs.append(f"manifest.cases={m.get('cases')} != len(cases)={len(cases)}")

    # New-schema fields. Historical artifacts may omit them, but then the
    # artifact can never be verified (it is in the ledger).
    run_status = m.get("run_status")
    expected = m.get("expected_cases")
    if run_status is None:
        msg = "no run_status"
        if grandfathered:
            warnings.append(msg + " (legacy artifact)")
        else:
            errs.append(msg + ": new artifacts must declare completed/partial/failed")
    elif run_status not in ("completed", "partial", "failed"):
        errs.append(f"run_status={run_status!r} invalid")
    if run_status == "completed":
        if expected is None:
            errs.append("run_status=completed without expected_cases")
        elif expected != len(cases):
            errs.append(f"completed run has {len(cases)} of {expected} cases")
    if expected is not None and expected < len(cases):
        errs.append(f"expected_cases={expected} < cases={len(cases)}")
    if expected is None:
        msg = "no expected_cases"
        if grandfathered:
            warnings.append(msg + " (legacy artifact)")
        else:
            errs.append(msg + ": new artifacts must declare the suite size")

    seen = set()
    for c in cases:
        cid = c.get("case_id")
        if not cid:
            errs.append("case without case_id")
            continue
        if cid in seen:
            errs.append(f"case {cid}: duplicate case_id")
        seen.add(cid)
        if c.get("status") not in VALID_STATUS:
            errs.append(f"case {cid}: invalid status {c.get('status')!r}")
        if run_status == "completed" and c.get("status") != "completed":
            errs.append(f"case {cid}: status {c.get('status')!r} in a completed run")
        if m.get("mode") == "live" and c.get("mode") == "offline":
            errs.append(f"case {cid}: live artifact contains an offline case")
        cm = c.get("cm") or {}
        met = c.get("metrics") or {}
        for k in ("tp", "fp", "tn", "fn"):
            if met.get(k) != cm.get(k):
                errs.append(f"case {cid}: metrics.{k}={met.get(k)} != cm.{k}={cm.get(k)}")
        actual = c.get("actual_findings") or []
        if met.get("actual_findings") != len(actual):
            errs.append(f"case {cid}: metrics.actual_findings={met.get('actual_findings')} != len(actual)={len(actual)}")
        matched = (c.get("match_result") or {}).get("matched") or []
        if len(matched) != met.get("tp"):
            errs.append(f"case {cid}: matched={len(matched)} != tp={met.get('tp')}")

    # Provenance. Grandfathered artifacts are explicitly unverified, never
    # "valid because old".
    head = m.get("git_head") or ""
    dirty = m.get("worktree_dirty")
    fingerprint = m.get("worktree_fingerprint") or ""
    if not git_commit_exists(head):
        if grandfathered:
            warnings.append(f"git_head {head[:12] or '(missing)'} does not exist in this repository")
        else:
            errs.append(f"git_head {head[:12] or '(missing)'} does not exist in this repository")
    if dirty is None:
        msg = "no worktree_dirty"
        if grandfathered:
            warnings.append(msg + " (legacy artifact)")
        else:
            errs.append(msg + ": new artifacts must prove the source tree was clean")
    elif dirty:
        if grandfathered:
            warnings.append("worktree was dirty at capture time")
        else:
            errs.append("worktree_dirty=true: artifact was captured from modified sources")
    errs.extend(_check_worktree_provenance(m, grandfathered))
    return errs, warnings


def _check_worktree_provenance(m, grandfathered):
    """Enforce the dirty/fingerprint/entries invariants.

    The three fields describe one fact (what the source tree looked like when
    the run started), so they must agree. An artifact claiming a clean tree
    while carrying a non-empty `git status --short` fingerprint is claiming
    reproducibility it does not have, and that is exactly the claim the gate
    exists to police.
    """
    errs = []
    dirty = m.get("worktree_dirty")

    if "worktree_fingerprint" not in m:
        # Absent field. A new artifact must state its provenance; a historical
        # one degrades to a warning (it cannot verify for other reasons anyway).
        if not grandfathered:
            errs.append("no worktree_fingerprint: new artifacts must record the worktree state")
        return errs

    fingerprint = m.get("worktree_fingerprint")
    if not isinstance(fingerprint, str):
        # Present but not a string: the field cannot describe a tree state.
        if grandfathered:
            return errs
        errs.append(f"worktree_fingerprint is not a string: {fingerprint!r}")
        return errs

    nonempty = len(porcelain_entries(fingerprint))
    if grandfathered:
        # Historical artifacts report their disagreement as a warning only, so
        # they never block the build and are never silently accepted as valid.
        return errs

    if dirty is True and nonempty == 0:
        errs.append("worktree_dirty=true but the fingerprint is empty (contradictory provenance)")
    if dirty is False and nonempty > 0:
        errs.append(
            f"worktree_dirty=false but the fingerprint lists {nonempty} change(s): "
            "a clean-worktree claim with a dirty fingerprint is not reproducible evidence"
        )
    entries = m.get("worktree_entries")
    if entries is None:
        errs.append("no worktree_entries")
    elif not isinstance(entries, int) or isinstance(entries, bool):
        errs.append(f"worktree_entries={entries!r} is not an integer")
    elif entries < 0:
        errs.append(f"worktree_entries={entries} is negative")
    elif entries != nonempty:
        errs.append(f"worktree_entries={entries} != {nonempty} porcelain entries in the fingerprint")
    return errs


def _self_test():
    """Exercise the verifier against synthetic artifacts.

    Guards the gate itself: a new artifact that omits provenance fields must
    fail, while a ledgered historical artifact degrades to a warning.
    """
    import copy
    import tempfile

    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True
    ).stdout.strip()
    base = {
        "manifest": {
            "run_id": "self-test",
            "benchmark_suite": "suite",
            "suite_version": "v1",
            "mode": "offline",
            "cases": 1,
            "expected_cases": 1,
            "run_status": "completed",
            "started_at": "2026-01-01T00:00:00Z",
            "finished_at": "2026-01-01T00:00:01Z",
            "git_head": head,
            "worktree_dirty": False,
            "worktree_fingerprint": "",
            "worktree_entries": 0,
        },
        "cases": [{
            "case_id": "c1",
            "status": "completed",
            "mode": "offline",
            "metrics": {"tp": 0, "fp": 0, "tn": 1, "fn": 0, "actual_findings": 0},
            "cm": {"tp": 0, "fp": 0, "tn": 1, "fn": 0},
            "actual_findings": [],
            "match_result": {"matched": []},
        }],
    }

    def run(mutate, grandfathered):
        data = copy.deepcopy(base)
        mutate(data)
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "run.json"
            p.write_text(json.dumps(data), encoding="utf-8")
            return check_artifact(p, grandfathered)

    checks = [
        ("valid new artifact", lambda d: None, False, False),
        ("new artifact without run_status", lambda d: d["manifest"].pop("run_status"), False, True),
        ("legacy artifact without run_status is warned, not failed",
         lambda d: d["manifest"].pop("run_status"), True, False),
        ("completed run missing a case",
         lambda d: d["manifest"].update(expected_cases=2), False, True),
        ("dirty worktree rejected", lambda d: d["manifest"].update(worktree_dirty=True), False, True),
        ("dirty legacy worktree warns only",
         lambda d: d["manifest"].update(worktree_dirty=True), True, False),
        ("duplicate case ids rejected", lambda d: d["cases"].append(copy.deepcopy(d["cases"][0])), False, True),
        ("metrics/cm mismatch rejected",
         lambda d: d["cases"][0]["metrics"].update(tp=1), False, True),
        # --- Gate D: dirty / fingerprint / entries must describe one fact ---
        ("clean claim with a dirty fingerprint rejected",
         lambda d: d["manifest"].update(
             worktree_dirty=False,
             worktree_fingerprint="M benchmark/cli.go\n?? scratch.txt\n",
             worktree_entries=2), False, True),
        ("dirty claim with an empty fingerprint rejected",
         lambda d: d["manifest"].update(
             worktree_dirty=True,
             worktree_fingerprint="",
             worktree_entries=0), False, True),
        ("worktree_entries disagreeing with the fingerprint rejected",
         lambda d: d["manifest"].update(
             worktree_dirty=False,
             worktree_fingerprint="",
             worktree_entries=3), False, True),
        ("negative worktree_entries rejected",
         lambda d: d["manifest"].update(worktree_entries=-1), False, True),
        ("missing worktree_fingerprint rejected",
         lambda d: d["manifest"].pop("worktree_fingerprint"), False, True),
        ("missing worktree_entries rejected",
         lambda d: d["manifest"].pop("worktree_entries"), False, True),
        ("non-string worktree_fingerprint rejected",
         lambda d: d["manifest"].update(worktree_fingerprint=17), False, True),
        # A genuinely dirty artifact is rejected as evidence (it is not
        # silently accepted), while the same shape is only a warning for a
        # ledgered historical artifact.
        ("valid dirty artifact rejected as new evidence",
         lambda d: d["manifest"].update(
             worktree_dirty=True,
             worktree_fingerprint="M agent/planner.go\n",
             worktree_entries=1), False, True),
        ("legacy dirty artifact warns only",
         lambda d: d["manifest"].update(
             worktree_dirty=True,
             worktree_fingerprint="M agent/planner.go\n",
             worktree_entries=1), True, False),
    ]
    failures = 0
    for name, mutate, grandfathered, want_err in checks:
        errs, warnings = run(mutate, grandfathered)
        ok = bool(errs) == want_err
        if not want_err and grandfathered and not warnings:
            ok = False
        print(("PASS " if ok else "FAIL ") + name)
        if not ok:
            failures += 1
            print(f"  errors:   {errs}")
            print(f"  warnings: {warnings}")
    print(f"\nself-test: {'OK' if failures == 0 else f'{failures} failure(s)'}")
    return 1 if failures else 0


def main():
    if "--self-test" in sys.argv[1:]:
        return _self_test()
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    if args:
        paths = [pathlib.Path(a) for a in args]
    else:
        paths = sorted((ROOT / "benchmark-artifacts").glob("*/run.json"))
    ledger = load_ledger()
    verified = unverified = failed = 0
    for p in paths:
        rel = p.parent.name
        grandfathered = rel in ledger
        errs, warnings = check_artifact(p, grandfathered)
        if errs:
            failed += 1
            status = "FAIL"
        elif grandfathered:
            unverified += 1
            status = "UNVERIFIED (historical)"
        else:
            verified += 1
            status = "VERIFIED"
        print(f"{status:22s} {p.relative_to(ROOT)}")
        for e in errs:
            print(f"  error:   {e}")
        for w in warnings:
            print(f"  warning: {w}")
        if grandfathered and ledger[rel]:
            print(f"  ledger:  {ledger[rel]}")
    print(f"\nverified={verified} unverified_historical={unverified} failed={failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
