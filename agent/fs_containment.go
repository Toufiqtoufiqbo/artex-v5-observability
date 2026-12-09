package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// VIII.5 Gate B — filesystem path containment for the session file tools.
//
// Norma's Read/Write/Edit/MultiEdit/LS/Glob/Grep resolve paths with
// `resolvePath` (norma/tool/helpers.go): absolute paths pass through and
// relative paths are `filepath.Join(tc.WorkingDir, p)` — there is no
// containment check, no `..` rejection and no symlink resolution. Those tools
// are LLM-reachable (session surfaces include them), so the LLM can read or
// write anywhere in the process user's account. ARTEX installs
// `ContainFileTools` on its surfaces: relative paths are joined against
// tc.WorkingDir, the result is symlink-resolved, and any escape outside the
// resolved working directory is rejected (fail-closed). Legacy behavior is
// preserved when tc.WorkingDir is empty or absent (no containment possible).

// fsContainToolNames are the tools that WRITE files; their path inputs are
// contained. Read/LS/Glob/Grep stay permissive (reading broader roots is the
// norm in sessions where WorkingDir is the session subdir, and read-only
// access to the user account is a lower-severity boundary than writes).
var fsContainToolNames = map[string]struct{}{"Write": {}, "Edit": {}, "MultiEdit": {}}

// fsContainFields are the input fields interpreted as filesystem paths.
var fsContainFields = []string{"file_path", "path", "dir", "root"}

func fsWithinLex(root, cand string) bool {
	root = filepath.Clean(root)
	cand = filepath.Clean(cand)
	if root == "" || cand == "" {
		return false
	}
	if cand == root {
		return true
	}
	if runtime.GOOS == "windows" {
		// Windows paths are case-insensitive; a case-only difference is inside.
		lr, lc := strings.ToLower(root), strings.ToLower(cand)
		return strings.HasPrefix(lc, lr+string(os.PathSeparator))
	}
	return strings.HasPrefix(cand, root+string(os.PathSeparator))
}

// fsResolveDeepest returns the symlink-resolved path for the deepest existing
// ancestor of p (so symlinked directories redirect the check), or p itself.
func fsResolveDeepest(p string) (string, error) {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r, nil
	}
	dir := filepath.Dir(p)
	if dir != p && dir != "" && filepath.Base(p) != string(os.PathSeparator) {
		if r, err := fsResolveDeepest(dir); err == nil {
			return filepath.Join(r, filepath.Base(p)), nil
		}
	}
	return p, nil
}

// fsContainmentPath validates p against the session working directory:
//   - empty p: allowed.
//   - no WorkingDir: allowed (legacy).
//   - absolute p: must resolve (symlink-aware) inside the resolved WorkingDir.
//   - relative p: joined against WorkingDir; must resolve inside it.
func fsContainmentPath(tc *actool.ToolContext, p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", nil
	}
	root := ""
	if tc != nil {
		root = strings.TrimSpace(tc.WorkingDir)
	}
	if root == "" {
		return p, nil
	}
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	var cand string
	if filepath.IsAbs(p) {
		cand = filepath.Clean(p)
	} else {
		cand = filepath.Clean(filepath.Join(root, p))
	}
	resRoot, _ := fsResolveDeepest(root)
	resCand, _ := fsResolveDeepest(cand)
	if !fsWithinLex(resRoot, resCand) {
		return "", fmt.Errorf("path escapes working directory: %q", p)
	}
	// A dangling symlink makes EvalSymlinks fail, so fsResolveDeepest falls back
	// to the lexical path and the containment check above sees an inside name.
	// A later write would follow the link and create its target outside the
	// root. Resolvable links were already checked above; reject only the ones
	// that cannot be resolved.
	if info, lerr := os.Lstat(cand); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		if _, rerr := filepath.EvalSymlinks(cand); rerr != nil {
			return "", fmt.Errorf("path is a dangling symlink: %q", p)
		}
	}
	return cand, nil
}

// rejectHardLinkTarget refuses an in-place write through a multiply-linked
// file. A hard link inside the workspace shares the inode of a file outside
// it; lexical and symlink containment both see an innocent inside path, and
// truncation would modify the outside file. Phase 2.2.
//
// The check fails closed: if an existing target cannot be inspected or its
// link count cannot be read (for example a Windows file held open without read
// sharing), the write is refused rather than allowed uninspected.
func rejectHardLinkTarget(p string) error {
	info, err := os.Stat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // new file: nothing to write through
		}
		return fmt.Errorf("cannot inspect write target %q: %w", p, err)
	}
	if info.IsDir() {
		return nil
	}
	n, ok := hardLinkCount(p)
	if !ok {
		return fmt.Errorf("cannot determine hard link count for %q; refusing to write", p)
	}
	if n > 1 {
		return fmt.Errorf("path is a hard link (link count %d); refusing to write through it: %q", n, p)
	}
	return nil
}

// fsContainedTool rejects any input path that escapes the session working
// directory, then delegates to the inner tool.
type fsContainedTool struct {
	actool.CoreTool
}

func (t fsContainedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var m map[string]json.RawMessage
	if len(in) > 0 {
		if err := json.Unmarshal(in, &m); err != nil {
			return actool.Result{}, err
		}
	}
	contained := tc != nil && strings.TrimSpace(tc.WorkingDir) != ""
	for _, k := range fsContainFields {
		raw, ok := m[k]
		if !ok || len(raw) == 0 {
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			continue // non-string fields ignored
		}
		cand, err := fsContainmentPath(tc, s)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if contained && cand != "" {
			if err := rejectHardLinkTarget(cand); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
	}
	return t.CoreTool.Call(ctx, in, tc)
}

// fsSecretToolFields maps the read tools to the input fields that can name a
// file or glob root. Reads stay broader than writes (sessions legitimately read
// skills and reference material outside the task dir), but the server's own
// credential-bearing files must never be readable by an LLM-invoked tool.
var fsSecretToolFields = map[string][]string{
	"Read": {"file_path", "path"},
	"LS":   {"path", "dir"},
	"Glob": {"path", "pattern"},
	"Grep": {"path"},
}

// fsSecretNames are refused wherever they appear as a path component.
var fsSecretNames = map[string]bool{
	"jwt.key":     true,
	"config.json": true,
	"pgdata":      true,
}

func fsSecretTarget(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" {
		return false
	}
	for _, part := range strings.Split(filepath.ToSlash(strings.ToLower(p)), "/") {
		if fsSecretNames[part] || part == ".env" || strings.HasPrefix(part, ".env.") {
			return true
		}
	}
	return false
}

// fsSecretGuardTool refuses reads/globs that name ARTEX's secret files.
type fsSecretGuardTool struct {
	actool.CoreTool
}

func (t fsSecretGuardTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var m map[string]json.RawMessage
	if len(in) > 0 {
		if err := json.Unmarshal(in, &m); err != nil {
			return actool.Result{}, err
		}
	}
	for _, k := range fsSecretToolFields[t.Name()] {
		raw, ok := m[k]
		if !ok || len(raw) == 0 {
			continue
		}
		var s string
		if json.Unmarshal(raw, &s) != nil {
			continue
		}
		if fsSecretTarget(s) {
			return actool.Errorf(fmt.Sprintf("secret file access denied: %q", s)), nil
		}
	}
	return t.CoreTool.Call(ctx, in, tc)
}

// ContainFileTools installs the filesystem boundary on the file tools:
//
//   - Read/LS/Glob/Grep get the secret-name guard plus a rooted implementation
//     (fsRootedTool) whose approved roots are the run's WorkingDir, extraRoots
//     supplied by the surface (the current task directory), and the
//     server/operator roots. The rooted implementation replaces norma's
//     path-based Call; the guard remains as an explicit, early refusal.
//   - Write/Edit/MultiEdit keep the path containment check and then run the
//     rooted implementation, so the final open/truncate happens through an
//     os.Root handle instead of a path re-opened by norma.
//
// extraRoots are trusted surface configuration (for a worker: its task
// directory). They are never taken from tool arguments.
func ContainFileTools(ts []actool.CoreTool, extraRoots ...string) []actool.CoreTool {
	roots := append([]string(nil), extraRoots...)
	out := make([]actool.CoreTool, 0, len(ts))
	for _, t := range ts {
		switch t.Name() {
		case "Read":
			out = append(out, fsSecretGuardTool{CoreTool: fsRootedTool{CoreTool: t, extraRoots: roots, call: fsReadCall}})
		case "LS":
			out = append(out, fsSecretGuardTool{CoreTool: fsRootedTool{CoreTool: t, extraRoots: roots, call: fsLSCall}})
		case "Glob":
			out = append(out, fsSecretGuardTool{CoreTool: fsRootedTool{CoreTool: t, extraRoots: roots, call: fsGlobCall}})
		case "Grep":
			out = append(out, fsSecretGuardTool{CoreTool: fsRootedTool{CoreTool: t, extraRoots: roots, call: fsGrepCall}})
		case "Write":
			out = append(out, fsContainedTool{CoreTool: fsRootedTool{CoreTool: t, call: fsWriteCall}})
		case "Edit":
			out = append(out, fsContainedTool{CoreTool: fsRootedTool{CoreTool: t, call: fsEditCall}})
		case "MultiEdit":
			out = append(out, fsContainedTool{CoreTool: fsRootedTool{CoreTool: t, call: fsMultiEditCall}})
		default:
			out = append(out, t)
		}
	}
	return out
}
