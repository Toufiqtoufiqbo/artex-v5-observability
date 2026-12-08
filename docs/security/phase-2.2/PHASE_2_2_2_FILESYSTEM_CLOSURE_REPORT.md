# ARTEX Phase 2.2.2 — Filesystem Secret Boundary Closure & Resource Limits

Follow-up on PR #4, branch `work/phase-2-security-hardening`.
Starting head: `d9a9e7cff19961ad426ea2fac70f8934932901d8`.
Baseline `main`: `9b7586459db69384f0e59a8afa6c1b037368aadc` (unchanged).

## 1. Original suspected vulnerability

`fsRootedSecretTarget` applied the secret-name policy to the *requested
spelling* and only resolved the path when the **final** component was a
symlink:

```go
if fsSecretTarget(rel) { return true }
li, err := root.Lstat(rel)
if err != nil || li.Mode()&os.ModeSymlink == 0 { return false }  // <-- intermediate links ignored
...
resolved, err := filepath.EvalSymlinks(full)                     // path-based, can disagree with os.Root
```

Hypothesis: with `friendly -> pgdata` inside an approved root, reading
`friendly/protected.db` sees no secret component in the spelling, a
non-symlink final component and a normal link count; `os.Root` follows the
in-root link, so the protected file may be returned.

## 2. Reproduction evidence before the fix

- **Code trace:** the branch above is taken for any path whose last component
  is a regular file; intermediate components are never resolved by the policy.
- **Local probe (Windows, junction):** this host cannot create symlinks
  (`SeCreateSymbolicLinkPrivilege` absent), so a directory junction was used.
  The OS resolves `friendly\protected.db` to `pgdata\protected.db`, but before
  the fix `fsRootedSecretTarget` returned **false (allowed)**. `os.Root`
  itself refused the junction (`path escapes from parent`), so the tool was
  contained even though the policy was blind.
- **Platform limit:** the exact tool-level bypass needs an in-root symlink,
  which cannot be created on this host. The committed regression tests run on
  Linux CI (and Windows CI, which has symlink privilege). They are written so
  that a pre-fix build fails them (the classification helper they exercise was
  observed returning "allowed" for a protected effective path).
- After the fix the same junction probe returns **true (denied)**.

No claim is made that the tool-level bypass was executed locally.

## 3. Root cause

1. The policy resolved only final-component symlinks.
2. It used `filepath.EvalSymlinks`, a path-based resolver that can disagree
   with what `os.Root` actually follows (it could not resolve the Windows
   junction at all).
3. Classification and access were separate operations on separate objects.

## 4. Remediation

`agent/fs_rooted.go`:

- **`fsRootedEffectivePath`** resolves `rel` with the root's own primitives:
  each component through `root.Lstat`, each symlink through `root.Readlink`,
  relative targets re-queued, absolute/escaping targets rejected, 8-link
  limit. This is exactly the resolution `os.Root` performs.
- **`fsRootedSecretTarget`** classifies every component of the effective path;
  unresolvable or escaping paths fail closed.
- **`fsRootedVerify`** runs after the open: it re-resolves, re-classifies and
  requires `os.SameFile` between the opened handle and the freshly resolved
  path. A swap that persists is caught by re-classification; a swap that is
  reverted is caught by the identity comparison (the handle still refers to
  the swapped inode).
- Applied to every read surface: `Read`/`Grep` files (`fsRootedFileLimit`),
  `LS` (start path plus post-open verification), `Glob` (start path and every
  match), `Grep` (start path and every scanned file).

Why it is safe: `os.Root` containment is unchanged and remains the boundary;
no root comes from model input; the policy no longer depends on the final
component; classification is tied to the opened object. The secret-name
guarantee and the containment guarantee stay distinct (see §8).

## 5. Resource limits

Defaults in `agent/fs_rooted.go` (vars only so tests can lower them; not
operator configuration):

| Limit | Default | Behavior when reached |
|---|---|---|
| Bytes from one file (`Read`, per Grep file) | 8 MiB | `[file truncated at N bytes; the remainder was not read]` |
| Aggregate bytes scanned by one Grep | 64 MiB | `[grep stopped at scan limit N bytes; results are partial]` |
| Files visited by Grep | 20 000 | `[grep stopped at file limit N; results are partial]` |
| Results (matching files) per Grep | 2 000 | `[grep stopped at result limit N; results are partial]` |
| Entries visited by Glob | 50 000 | `[glob stopped at entry limit N; results are partial]` |
| Results per Glob | 2 000 | `[glob stopped at result limit N; results are partial]` |
| Entries listed by LS | 10 000 | `... [listing truncated at N entries] ...` |
| Output bytes per tool result | 256 KiB | `... [output truncated at limit] ...` |

Rationale: the Go standard library is ~8k files, a large monorepo ~20k; 64 MiB
aggregate and 8 MiB per file cover source files, logs and documents while
bounding one tool call to a few hundred MiB worst case across the 64 MiB scan
budget. Read keeps its offset/limit semantics; Grep keeps all output modes,
context, `head_limit` and `offset`. Grep and Glob walks check `ctx.Err()` per
entry and Grep checks it per file; cancellation returns an explicit error.
Every cut is reported: a partial result is never presented as complete.

## 6. Regression tests

`agent/fs_secret_alias_test.go` (actual `ContainFileTools` surface):

- intermediate symlink to `pgdata`: Read (relative and absolute), Grep (alias
  and default path), LS, Glob;
- nested intermediate symlinks (`friendly -> middle -> pgdata`);
- aliases to directories holding `.env`, `.env.local`, `jwt.key`,
  `config.json`: Read and Grep, including a workspace-wide Grep;
- alias to a directory outside the root and a dangling alias (no leak; read
  and LS fail);
- legitimate in-root relative symlink: Read, LS, Grep and Glob still work;
- post-classification swap: `fsRootedVerify` refuses the swapped handle and
  the tool does not return the protected bytes.

Every denial asserts the protected marker is absent from the tool output, not
just that an error occurred.

`agent/fs_resource_limit_test.go`: per-file read limit with offset behavior,
Grep aggregate/file/result limits, Glob entry/result limits, LS and output
limits, cancellation of Grep and Glob, and a small-fixture compatibility test
asserting no limit notice on normal operations.

## 7. Validation

Windows host, Go `go1.26.11 windows/amd64`, `CGO_ENABLED=0`, PostgreSQL 18.7
on `127.0.0.1:55432`:

```
go vet ./...                                  # exit 0
go build ./...                                # exit 0
go test ./... -p 1 -count=1 (ARTEX_PG_DSN set) # PASS all packages; server 199.538s
go test ./agent -count=1                      # PASS 40.954s
go test ./agent -run '<new+existing read tests>' -count=20   # PASS 7.839s
go fmt ./...                                  # NOT run repo-wide (see below)
go test -race ...                             # NOT run (requires cgo; no C compiler)
```

`go fmt ./...` is not run repo-wide because this checkout uses CRLF
(`core.autocrlf=true`) and gofmt rewrites every CRLF file to LF; `gofmt -l` is
clean on every file changed by this phase (and on all previously changed
phase files). `-race` requires cgo, which this host cannot provide; the Linux
race matrix is the race evidence.

Skips on this host: every symlink-dependent test (no symlink privilege) - they
execute on Linux CI and on Windows CI. `TestSecretAliasSwapAfterClassificationDenied`
requires symlinks and skips here.

Known pre-existing flake `agent/TestSQLiBooleanNonDeterministicBodyDoesNotConfirm`
did not occur in the full-suite runs of this phase.

### CI on the final head

| Workflow | Run | Jobs |
|---|---|---|
| Cross-platform validation (Linux, Windows, Linux race matrices) | [48164095185](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/48164095185) | 15/15 success |
| Gate A race validation (Linux) | [48164095184](https://github.com/Toufiqtoufiqbo/artex-v5-observability/actions/runs/48164095184) | 5/5 success |

All 20 checks on code head `ab7be8a` concluded **success**, including the new
symlink alias tests on Linux and Windows. This docs commit is markdown-only
and gets its own run of the same workflows; its IDs are recorded in PR #4 (a
commit cannot cite its own CI). Windows `-race` is not performed or claimed.

## 8. Remaining limitations and trade-offs

- **Same-user race (residual):** `fsRootedVerify` narrows but cannot
  mathematically eliminate a race with another process of the same OS user
  between resolution and open; containment is absolute (`os.Root`), the
  secret-name policy is best-effort against that adversary (R-4, R-15).
- **Windows reparse points:** `os.Root` refuses absolute reparse targets
  (junctions, absolute symlinks) even inside the root; the classification
  fails closed on them. Relative symlinks work. This is a compatibility note,
  not a bypass (R-17).
- **Absolute symlinks:** `os.Root` refuses them on every platform, so a
  legitimate absolute in-root symlink is not readable. Documented, unchanged.
- **Secret-name denylist over-blocks** legitimate files named `config.json`,
  `.env*`, `jwt.key` inside approved roots (R-13).
- **Multiply-linked files are refused for read** (R-14).
- **Limits hide content beyond them** by design; the notice is explicit (R-16).
- **Windows `-race`** is not performed or claimed.

Final gate decision: **PASS WITH EXPLICIT RESIDUAL RISKS** (see
`PHASE_2_2_FINAL_GATE.md`).
