# ARTEX Phase 2.2.3 — Fail-Closed Write Boundary & Bounded Edit Operations

Follow-up on PR #4, branch `work/phase-2-security-hardening`.
Starting head: `e83a729ada3f64957553f920cfc962769d288606`.
Baseline `main`: `9b7586459db69384f0e59a8afa6c1b037368aadc` (unchanged).

## 1. Finding A — legacy unrestricted write fallback

### What the code did

`fsWriteTarget` returned `legacy=true` when `ToolContext` was nil or
`WorkingDir` was empty/whitespace. `fsWriteCall` then called Norma's original
`Write` implementation, which resolves absolute paths unchecked. `fsEditTarget`
first resolved the path through `fsReadTarget` (which accepts operator, skill
and surface read roots) and only replaced that result when `fsWriteTarget` was
not legacy - so with no `WorkingDir`, an Edit could use a read root as its
write root.

### Security implications (confirmed)

- A tool call without a per-run `WorkingDir` could write anywhere the process
  user could write, using `Write`.
- `Edit`/`MultiEdit` could modify files inside operator-approved, skill or
  surface read roots when no `WorkingDir` was set.
- Additional read roots could effectively grant write permission.

### Reproduction before the fix

A baseline worktree at `e83a729` was given the new
`agent/fs_write_boundary_test.go` and run. Three tests failed:

```
--- FAIL: TestWriteToolsFailClosedWithoutWorkingDir
--- FAIL: TestWriteToolsRefuseReadRootsWithoutWorkingDir
--- FAIL: TestWriteToolsNeverCreateTargetWhenRefused
    Write must be refused: "Created ...\never-created.txt (5 bytes)"
```

The last message is direct evidence: with no `WorkingDir`, the installed
`Write` tool created a file outside any working directory.

### Remediation

- `fsWriteTarget` no longer has a legacy mode: nil context, empty or
  whitespace-only `WorkingDir`, and unconfined targets are errors
  (`write refused: no per-run working directory is configured` /
  `path escapes working directory`).
- `fsWriteCall` never delegates to Norma's implementation.
- `fsEditTarget(tc, requested)` is exactly `fsWriteTarget(tc, requested)`:
  Edit/MultiEdit authorization comes exclusively from the write boundary.
  `extraRoots` are no longer consulted for writes.
- Failure happens before `os.OpenRoot`, before any open for modification and
  before any create/truncate. `os.Root` remains the final containment boundary,
  and the hard-link refusal on the opened handle is unchanged.

### Classification: Confirmed and fixed.

## 2. Finding B — unbounded Edit/MultiEdit memory

### What the code did

`fsRootedReadModify` read the whole file with `io.ReadAll` and wrote the
modified content after truncating, without any size check.

### Reproduction before the fix

Temporary probe (not committed) editing a 3-byte file into a 9 MiB result:

| Head | Tool result | File size after |
|---|---|---|
| `e83a729` (pre-fix) | no error | 9 437 184 bytes |
| fixed | error | 3 bytes (unchanged) |

### Remediation

`fsRootedReadModify` now:

1. opens once with `O_RDWR` (same handle for check, read and write),
2. keeps the same-handle hard-link refusal,
3. reads with `io.LimitReader(f, limit+1)`,
4. refuses when the original exceeds `fsEditMaxFileBytes`
   (`original file exceeds the N-byte edit limit`),
5. applies the edits in memory,
6. refuses when the result exceeds the limit
   (`resulting content would exceed the N-byte edit limit`),
7. only then truncates, seeks, writes and syncs.

The limit is `fsEditMaxFileBytes` (default 8 MiB), matching
`fsReadMaxFileBytes`; it is a var only so tests can lower it. A rejected
operation leaves the file untouched: no truncation happens before both checks.

### Classification: Confirmed and fixed.

## 3. Read root vs write root

`fsReadRoots` (WorkingDir + surface task dir + skill root + operator
`read_roots`/`ARTEX_READ_ROOTS`) authorizes only Read/LS/Glob/Grep.
`fsWriteTarget` uses only `tc.WorkingDir`, resolved and confined to it.
`fsEditTarget` no longer calls `fsReadTarget`, so no read root can become a
write root.

## 4. Fail-closed behavior

| Condition | Write / Edit / MultiEdit |
|---|---|
| `ToolContext` nil | refused before opening anything |
| `WorkingDir` empty | refused |
| `WorkingDir` whitespace | refused |
| Target outside `WorkingDir` | refused |
| Target in a read root only | refused |
| Valid target in `WorkingDir` | performed through `os.Root` |

## 5. Limits

| Limit | Default | Applies to |
|---|---|---|
| `fsEditMaxFileBytes` | 8 MiB | Edit/MultiEdit input file and resulting content |

## 6. Regression tests

`agent/fs_write_boundary_test.go` (actual `ContainFileTools` tools):

- `TestWriteToolsFailClosedWithoutWorkingDir` - nil, empty and whitespace
  context × Write/Edit/MultiEdit; target unchanged.
- `TestWriteToolsRefuseReadRootsWithoutWorkingDir` - operator root and skill
  root, no `WorkingDir`.
- `TestWriteToolsRefusePathsOutsideWorkingDir`.
- `TestWriteToolsRefuseReadRootTargetsWhenWorkingDirExists`.
- `TestWriteToolsStillWorkInsideWorkingDir` - Write, then Edit, then
  MultiEdit.
- `TestWriteToolsNeverCreateTargetWhenRefused` - no file is created.

`agent/fs_edit_limits_test.go`:

- exact input limit allowed; one byte above refused for Edit and MultiEdit;
- oversized result refused for Edit and MultiEdit, file byte-identical;
- shrinking replacement allowed;
- normal Edit/MultiEdit, uniqueness and `replace_all`;
- hard-link refusal on the opened handle with the outside file unchanged.

Every rejection asserts both the error and the unchanged bytes; the
same-handle TOCTOU regression from Phase 2.2.1
(`TestReadBoundaryEditReadModifyWriteUsesOneHandle`) still passes where
executable.

## 7. Validation

Windows host, Go `go1.26.11 windows/amd64`, `CGO_ENABLED=0`, PostgreSQL 18.7
on `127.0.0.1:55432`:

```
go vet ./...                                    # exit 0
go build ./...                                  # exit 0
go test ./agent -count=1                        # PASS 41.380s
go test ./agent -run '<write/edit/read/alias>' -count=20   # PASS 9.325s
go test ./... -p 1 -count=1 (ARTEX_PG_DSN set)   # PASS all packages; server 174.348s
gofmt -l <changed files>                         # clean (see note)
go test -race ...                               # NOT run: -race requires cgo; no C compiler
```

`go fmt ./...` is not run repo-wide: the checkout uses CRLF
(`core.autocrlf=true`) and gofmt rewrites CRLF to LF, which would touch every
tracked file. `agent/fs_read_boundary_test.go` is CRLF in the working tree;
its LF-normalized copy is gofmt-clean, as are the new files and
`agent/fs_rooted.go`.

Skips on this host: symlink-dependent tests (no symlink privilege). They run
on Linux and Windows CI. Windows `-race` is not performed or claimed.

### CI on the final head

| Workflow | Run | Jobs |
|---|---|---|
| Cross-platform validation (Linux, Windows, Linux race matrices) | [48173483505](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/48173483505) | 15/15 success |
| Gate A race validation (Linux) | [48173483564](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/48173483564) | 5/5 success |

All 20 checks on code head `a23e23b` concluded **success**. This docs commit
is markdown-only and gets its own run; its IDs are recorded in PR #4 (a commit
cannot cite its own CI). Windows `-race` is not performed or claimed.

## 8. Remaining limitations

- The standalone `fsContainedTool` wrapper keeps its own historical
  empty-`WorkingDir` passthrough (covered by
  `TestFsContainmentAllowsEmptyWorkingDir`). In the installed surface it wraps
  the rooted implementation, which refuses first; the wrapper alone is not a
  write surface.
- Edit/MultiEdit refuse files above 8 MiB even when the edit would shrink
  them (fail-closed trade-off).
- A write error after truncation could still leave a partial file; this is not
  a size-policy issue and was not changed.
- Same-user races (R-4/R-15) and the Windows reparse-point limitation (R-17)
  remain.

## 9. Gate

**PASS WITH EXPLICIT RESIDUAL RISKS** - both findings were confirmed,
reproduced at the previous head, fixed, and covered by regression tests; the
remaining items are the documented residual risks above.
