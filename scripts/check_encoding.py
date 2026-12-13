#!/usr/bin/env python3
"""Fail on non-UTF-8 or mojibake text in tracked files.

The repository has no encoding policy in CI, so a Windows/CP1252 editor can
silently double-encode UTF-8 text (an em dash's three UTF-8 bytes misread as
CP1252 characters). This check rejects that class of corruption before it lands.

Usage: python scripts/check_encoding.py [--all]
  (default) scan `git ls-files`; --all scans the working tree.
Exits 1 when any tracked text file is not clean UTF-8.
"""

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp",
    ".zip", ".gz", ".tgz", ".7z", ".exe", ".dll", ".so", ".dylib",
    ".db", ".sqlite", ".wasm", ".woff", ".woff2", ".ttf", ".pdf",
}
# Mojibake markers: CP1252-decoded UTF-8 lead bytes, written as escapes so
# this file does not itself contain (and trip on) the sequences it detects.
MOJIBAKE = ("\u00c3", "\u00e2\u20ac", "\u00c2")
# Generated/minified output is not authored text.
SKIP_DIRS = {".git", "node_modules", "web/out", "web/.next"}

def tracked_files(scan_all: bool):
    if scan_all:
        for p in sorted(ROOT.rglob("*")):
            if p.is_file() and not any(
                d in p.relative_to(ROOT).as_posix() for d in SKIP_DIRS
            ):
                yield p
        return
    out = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True
    ).stdout
    for raw in out.split(b"\0"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="replace")
        if any(d in rel for d in SKIP_DIRS):
            continue
        yield ROOT / rel

def main() -> int:
    scan_all = "--all" in sys.argv
    problems = []
    replacement_hits = []
    checked = 0
    for p in tracked_files(scan_all):
        if p.suffix.lower() in BINARY_SUFFIXES:
            continue
        try:
            data = p.read_bytes()
        except OSError as e:
            problems.append((p, f"unreadable: {e}"))
            continue
        checked += 1
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as e:
            problems.append((p, f"invalid UTF-8 at byte {e.start}"))
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if any(m in line for m in MOJIBAKE):
                problems.append((p, f"line {i}: mojibake (CP1252-double-encoded UTF-8)"))
        # U+FFFD is legal (sanitizers emit it deliberately, e.g.
        # strings.ToValidUTF8(s, "\uFFFD")), but a file full of it is corruption
        # that was re-saved as UTF-8 — which is exactly how .gitignore lost its
        # comments. Report it without failing the build; deliberate sanitizer
        # uses are excluded so the note stays actionable.
        authored = [
            ln for ln in text.splitlines() if "\ufffd" in ln and "ToValidUTF8" not in ln
        ]
        if authored:
            replacement_hits.append((p, len(authored)))
    if problems:
        for p, why in problems:
            try:
                rel = p.relative_to(ROOT)
            except ValueError:
                rel = p
            print(f"FAIL {rel}: {why}")
        print(f"\n{len(problems)} problem line(s) in {checked} files")
        return 1
    print(f"OK: {checked} tracked text files are clean UTF-8")
    for p, n in replacement_hits:
        try:
            rel = p.relative_to(ROOT)
        except ValueError:
            rel = p
        print(f"NOTE {rel}: {n} U+FFFD replacement character(s) — text was corrupted and re-saved")
    if replacement_hits:
        print(f"{len(replacement_hits)} file(s) contain replacement characters")
    return 0

if __name__ == "__main__":
    sys.exit(main())
