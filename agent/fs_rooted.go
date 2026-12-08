package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"

	actool "github.com/Autumn-27/norma/tool"
)

// Phase 2.2.1 — explicit filesystem read boundary.
//
// Read/LS/Glob/Grep used to resolve paths exactly like the write tools (join
// against WorkingDir, otherwise pass absolute paths through) with only a
// filename denylist in front. An LLM-reachable tool could therefore read any
// file the process user can read, including other tasks' directories, captured
// traffic, the JWT key and the database configuration. The tools below replace
// those path-based implementations with rooted ones:
//
//   - Approved roots are server/operator configuration plus the run's own
//     WorkingDir; they are never taken from tool arguments.
//   - Every access goes through os.Root, which resolves symlinks relative to
//     the root handle and refuses any escape at open time (no check-then-open
//     window for symlink swaps).
//   - A file whose link count is >1 is refused: a hard link inside an approved
//     root shares the inode of a file outside it, which no path check can see.
//   - Writes stay confined to WorkingDir and use the same open-then-truncate
//     handle discipline, so a swapped symlink or hard link cannot redirect the
//     write after validation.

// fsSkillReadRoot is configured once by the server from its trusted skill
// directory. It is not derived from an agent prompt or tool argument.
var fsSkillReadRoot atomic.Value // string

// fsOperatorReadRoots holds additional read roots from server/operator
// configuration (config.json read_roots or ARTEX_READ_ROOTS). The model cannot
// change it.
var fsOperatorReadRoots atomic.Value // []string

// SetSkillReadRoot publishes the server-configured skill directory as an
// approved read root. Safe to call before agents are assembled.
func SetSkillReadRoot(dir string) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		fsSkillReadRoot.Store("")
		return
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	fsSkillReadRoot.Store(dir)
}

// SetOperatorReadRoots publishes additional operator-approved read roots. Each
// entry is canonicalized once; relative entries resolve against the process
// working directory, never against a tool argument.
func SetOperatorReadRoots(dirs []string) {
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		if r := fsAbsRoot(d); r != "" {
			out = append(out, r)
		}
	}
	fsOperatorReadRoots.Store(out)
}

// fsConfiguredReadRoots returns the operator/server-approved roots that apply
// to every agent surface: the trusted skill directory and the explicit
// operator list. ARTEX_READ_ROOTS is also read here so a deployment can grant
// a source tree without editing config.json; it is process configuration, not
// model input.
func fsConfiguredReadRoots() []string {
	var out []string
	if v, _ := fsSkillReadRoot.Load().(string); strings.TrimSpace(v) != "" {
		out = append(out, v)
	}
	if v, _ := fsOperatorReadRoots.Load().([]string); len(v) > 0 {
		out = append(out, v...)
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_READ_ROOTS")); v != "" {
		for _, p := range filepath.SplitList(v) {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

// fsAbsRoot canonicalizes an approved root: absolute, cleaned, and symlink
// resolved when it exists. Two spellings of the same directory must compare
// equal, or a root reached through a symlink would reject its own contents.
func fsAbsRoot(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	p = filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return filepath.Clean(resolved)
	}
	return p
}

// fsReadRoots assembles the approved roots for one call: the run's WorkingDir
// first (relative paths resolve against it), then surface-specific roots, then
// server/operator roots. Duplicates are removed case-insensitively on Windows.
func fsReadRoots(tc *actool.ToolContext, extra []string) []string {
	var raw []string
	if tc != nil {
		raw = append(raw, tc.WorkingDir)
	}
	raw = append(raw, extra...)
	raw = append(raw, fsConfiguredReadRoots()...)
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		r := fsAbsRoot(p)
		if r == "" {
			continue
		}
		key := r
		if runtime.GOOS == "windows" {
			key = strings.ToLower(key)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, r)
	}
	return out
}

// fsMatchRoot finds the longest approved root containing cand and returns the
// root plus the root-relative path.
func fsMatchRoot(roots []string, cand string) (root, rel string, ok bool) {
	best := ""
	for _, r := range roots {
		if fsWithinLex(r, cand) && len(r) > len(best) {
			best = r
		}
	}
	if best == "" {
		return "", "", false
	}
	r, err := filepath.Rel(best, cand)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(os.PathSeparator)) || filepath.IsAbs(r) {
		return "", "", false
	}
	return best, r, true
}

func fsNoReadRoot(requested string) error {
	return fmt.Errorf("path is outside the approved read roots: %q", requested)
}

// fsReadTarget resolves a requested read path to (root, root-relative path).
// Relative paths resolve against WorkingDir; absolute paths must fall inside
// one of the approved roots. A path that only resolves inside a root after
// following symlinks is accepted by matching its resolved form, but the open
// itself still goes through os.Root, so a later swap cannot escape.
func fsReadTarget(tc *actool.ToolContext, extra []string, requested string) (string, string, error) {
	roots := fsReadRoots(tc, extra)
	requested = strings.TrimSpace(requested)
	if requested == "" {
		requested = "."
	}
	var cand string
	if filepath.IsAbs(requested) {
		cand = filepath.Clean(requested)
	} else {
		base := ""
		if tc != nil {
			base = strings.TrimSpace(tc.WorkingDir)
		}
		if base == "" {
			if len(roots) == 0 {
				return "", "", fsNoReadRoot(requested)
			}
			base = roots[0]
		}
		cand = filepath.Clean(filepath.Join(base, requested))
	}
	if abs, err := filepath.Abs(cand); err == nil {
		cand = abs
	}
	if root, rel, ok := fsMatchRoot(roots, cand); ok {
		return root, rel, nil
	}
	if resolved, err := fsResolveDeepest(cand); err == nil {
		if abs, aerr := filepath.Abs(resolved); aerr == nil {
			if root, rel, ok := fsMatchRoot(roots, abs); ok {
				return root, rel, nil
			}
		}
	}
	return "", "", fsNoReadRoot(requested)
}

// fsWriteTarget confines a write to WorkingDir. Unlike reads, no extra root can
// widen it: writes are per-run and must never reach a shared root. A missing
// WorkingDir is refused - there is no unrestricted fallback.
func fsWriteTarget(tc *actool.ToolContext, requested string) (root, rel string, err error) {
	if tc == nil || strings.TrimSpace(tc.WorkingDir) == "" {
		return "", "", fmt.Errorf("write refused: no per-run working directory is configured")
	}
	root = fsAbsRoot(tc.WorkingDir)
	requested = strings.TrimSpace(requested)
	if requested == "" {
		return "", "", fmt.Errorf("empty write path")
	}
	var cand string
	if filepath.IsAbs(requested) {
		cand = filepath.Clean(requested)
	} else {
		cand = filepath.Clean(filepath.Join(tc.WorkingDir, requested))
	}
	if abs, aerr := filepath.Abs(cand); aerr == nil {
		cand = abs
	}
	check := fsWithinLex(root, cand)
	if !check {
		// A path reached through a symlinked spelling of the root may resolve
		// inside; the rooted open still enforces the final location.
		if resolved, rerr := fsResolveDeepest(cand); rerr == nil {
			if abs, aerr := filepath.Abs(resolved); aerr == nil && fsWithinLex(root, abs) {
				cand = abs
				check = true
			}
		}
	}
	if !check {
		return "", "", fmt.Errorf("path escapes working directory: %q", requested)
	}
	rel, rerr := filepath.Rel(root, cand)
	if rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", "", fmt.Errorf("path escapes working directory: %q", requested)
	}
	return root, rel, nil
}

// fsRootedEffectivePath resolves rel using the root's own view of the
// filesystem: every component is inspected with root.Lstat and symlinks are
// read with root.Readlink, so the result describes exactly what os.Root would
// follow. It deliberately does not use path-based EvalSymlinks, which can
// disagree with the rooted open (for example for Windows junctions).
// Absolute targets and paths that would climb above the root fail closed,
// matching os.Root's refusal.
func fsRootedEffectivePath(root *os.Root, rel string) (string, error) {
	rel = filepath.Clean(rel)
	if rel == "." {
		return ".", nil
	}
	parts := strings.Split(rel, string(os.PathSeparator))
	var resolved []string
	links := 0
Loop:
	for i := 0; i < len(parts); {
		p := parts[i]
		switch p {
		case "", ".":
			i++
			continue
		case "..":
			if len(resolved) == 0 {
				return "", fmt.Errorf("path escapes from parent")
			}
			resolved = resolved[:len(resolved)-1]
			i++
			continue
		}
		cur := filepath.Join(append(append([]string{}, resolved...), p)...)
		li, err := root.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				// Nothing exists here: keep the remaining spelling so the
				// caller can classify it; the open itself will fail.
				resolved = append(resolved, parts[i:]...)
				break Loop
			}
			return "", err
		}
		if li.Mode()&os.ModeSymlink != 0 {
			links++
			if links > 8 {
				return "", fmt.Errorf("too many levels of symbolic links")
			}
			target, terr := root.Readlink(cur)
			if terr != nil {
				return "", terr
			}
			if filepath.IsAbs(target) || filepath.VolumeName(target) != "" {
				return "", fmt.Errorf("absolute symlink target")
			}
			tparts := strings.Split(filepath.Clean(target), string(os.PathSeparator))
			parts = append(tparts, parts[i+1:]...)
			i = 0
			continue
		}
		resolved = append(resolved, p)
		i++
	}
	if len(resolved) == 0 {
		return ".", nil
	}
	return filepath.Join(resolved...), nil
}

// fsRootedSecretTarget applies the secret-name policy to the effective path of
// rel, not just to the spelling the model supplied: a protected directory
// reached through an intermediate symlink is classified like the directory
// itself. Unresolvable or escaping paths fail closed.
func fsRootedSecretTarget(root *os.Root, rel string) bool {
	if fsSecretTarget(rel) {
		return true
	}
	effective, err := fsRootedEffectivePath(root, rel)
	if err != nil {
		return true
	}
	return fsSecretTarget(effective)
}

// fsRootedVerify re-resolves rel after the open and confirms the opened object
// is still the classified, non-secret object. A swap that persists is caught
// by re-classification; a swap that is reverted before the check is caught by
// the identity comparison, because the handle still refers to the swapped
// inode. The handle is what gets read, so this ties classification and access
// to the same object. It narrows, but cannot eliminate, a same-user race with
// path-based APIs; containment itself is enforced by os.Root at open time.
func fsRootedVerify(root *os.Root, rel string, info os.FileInfo) error {
	effective, err := fsRootedEffectivePath(root, rel)
	if err != nil {
		return fmt.Errorf("cannot verify %q after open: %v", rel, err)
	}
	if fsSecretTarget(effective) {
		return fmt.Errorf("secret file access denied: %q", rel)
	}
	pi, err := root.Stat(effective)
	if err != nil {
		return fmt.Errorf("cannot verify %q after open: %v", rel, err)
	}
	if !os.SameFile(pi, info) {
		return fmt.Errorf("file changed while being accessed; refusing: %q", rel)
	}
	return nil
}

// fsRootedFile opens rel through root and returns at most fsReadMaxFileBytes
// of its bytes. It refuses directories, secret paths (including ones reached
// through symlink aliases) and multiply-linked files; the stat/read happen on
// the same open handle, so a path swap between them cannot change which inode
// is read.
func fsRootedFile(root *os.Root, rel string) ([]byte, os.FileInfo, error) {
	data, info, _, err := fsRootedFileLimit(root, rel, fsReadMaxFileBytes)
	return data, info, err
}

// fsRootedFileLimit is fsRootedFile with an explicit byte budget; truncated
// reports that the file was longer than limit and only limit bytes were read.
func fsRootedFileLimit(root *os.Root, rel string, limit int64) ([]byte, os.FileInfo, bool, error) {
	if fsRootedSecretTarget(root, rel) {
		return nil, nil, false, fmt.Errorf("secret file access denied: %q", rel)
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, nil, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, false, err
	}
	if info.IsDir() {
		return nil, info, false, fmt.Errorf("is a directory")
	}
	if err := fsRootedVerify(root, rel, info); err != nil {
		return nil, info, false, err
	}
	n, ok := hardLinkCountFile(f)
	if !ok {
		return nil, info, false, fmt.Errorf("cannot determine hard link count; refusing to read")
	}
	if n > 1 {
		return nil, info, false, fmt.Errorf("path is a hard link (link count %d); refusing to read", n)
	}
	if limit < 0 {
		limit = 0
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, info, false, err
	}
	truncated := int64(len(data)) > limit
	if truncated {
		data = data[:limit]
	}
	return data, info, truncated, nil
}

func fsIsBinary(data []byte) bool {
	n := len(data)
	if n > 8000 {
		n = 8000
	}
	for i := 0; i < n; i++ {
		if data[i] == 0 {
			return true
		}
	}
	return false
}

// fsRootedTool replaces a Norma file tool's path-based Call with a rooted
// implementation while keeping the tool's identity, schema, scheduler flags and
// permission check. extraRoots are surface-specific approved roots (the run's
// task directory, skill root, ...).
type fsRootedTool struct {
	actool.CoreTool
	extraRoots []string
	call       func(context.Context, json.RawMessage, *actool.ToolContext, *fsRootedTool) (actool.Result, error)
}

func (t fsRootedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	return t.call(ctx, in, tc, &t)
}

func (t *fsRootedTool) readTarget(tc *actool.ToolContext, requested string) (string, string, error) {
	return fsReadTarget(tc, t.extraRoots, requested)
}

// fsReadBytes resolves requested, refuses secret names, and reads the file
// through its approved root, reporting whether the byte limit truncated it.
func (t *fsRootedTool) readBytes(tc *actool.ToolContext, requested string) ([]byte, os.FileInfo, bool, error) {
	if fsSecretTarget(requested) {
		return nil, nil, false, fmt.Errorf("secret file access denied: %q", requested)
	}
	rootDir, rel, err := t.readTarget(tc, requested)
	if err != nil {
		return nil, nil, false, err
	}
	if fsSecretTarget(rel) {
		return nil, nil, false, fmt.Errorf("secret file access denied: %q", requested)
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, nil, false, err
	}
	defer root.Close()
	data, info, truncated, err := fsRootedFileLimit(root, rel, fsReadMaxFileBytes)
	if err != nil {
		return nil, info, false, err
	}
	return data, info, truncated, nil
}

// Phase 2.2.2 - resource limits for the rooted read surfaces. The defaults are
// sized for ordinary source repositories (a large monorepo stays inside them);
// they are vars only so tests can exercise the limit paths with small fixtures.
// They are not operator configuration. Every limit that cuts a result is
// reported in the tool output: a partial result is never presented as complete.
var (
	fsReadMaxFileBytes   int64 = 8 << 20  // one Read/Grep file
	fsEditMaxFileBytes   int64 = 8 << 20  // Edit/MultiEdit input file and result
	fsGrepMaxScanBytes   int64 = 64 << 20 // aggregate per Grep call
	fsGrepMaxFiles             = 20000
	fsGrepMaxResults           = 2000
	fsGlobMaxEntries           = 50000
	fsGlobMaxResults           = 2000
	fsLSMaxEntries             = 10000
	fsToolMaxOutputBytes       = 256 << 10
)

// fsCapOutput truncates s to max bytes on a line boundary and appends an
// explicit notice. ok reports whether anything was cut.
func fsCapOutput(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	cut := s[:max]
	if i := strings.LastIndexByte(cut, '\n'); i > 0 {
		cut = cut[:i+1]
	}
	return cut + "... [output truncated at limit] ...\n", true
}

const fsReadMaxLineLen = 2000

func fsReadCall(_ context.Context, in json.RawMessage, tc *actool.ToolContext, t *fsRootedTool) (actool.Result, error) {
	var arg struct {
		FilePath string `json:"file_path"`
		Offset   int    `json:"offset"`
		Limit    int    `json:"limit"`
	}
	if err := json.Unmarshal(in, &arg); err != nil {
		return actool.Result{}, err
	}
	data, info, truncated, err := t.readBytes(tc, arg.FilePath)
	if err != nil {
		if strings.HasPrefix(err.Error(), "secret file access denied") || strings.HasPrefix(err.Error(), "path is outside") {
			return actool.Errorf(err.Error()), nil
		}
		if info != nil && info.IsDir() {
			return actool.Errorf(fmt.Sprintf("Error: %s is a directory, not a file. Use LS or Glob to list its contents.", arg.FilePath)), nil
		}
		return actool.Errorf(fmt.Sprintf("Error reading %s: %v", arg.FilePath, err)), nil
	}
	limitNote := ""
	if truncated {
		limitNote = fmt.Sprintf("\n[file truncated at %d bytes; the remainder was not read]", fsReadMaxFileBytes)
	}
	if fsIsBinary(data) {
		return actool.Text(fmt.Sprintf("[binary file %s not shown - %d bytes]%s", arg.FilePath, len(data), limitNote)), nil
	}
	lines := strings.Split(string(data), "\n")
	start := 0
	if arg.Offset > 0 {
		start = arg.Offset - 1
	}
	if start > len(lines) {
		start = len(lines)
	}
	limit := arg.Limit
	if limit <= 0 {
		limit = 2000
	}
	end := start + limit
	if end > len(lines) {
		end = len(lines)
	}
	var b strings.Builder
	for i := start; i < end; i++ {
		line := lines[i]
		if len(line) > fsReadMaxLineLen {
			line = line[:fsReadMaxLineLen] + "... [line truncated]"
		}
		fmt.Fprintf(&b, "%6d\t%s\n", i+1, line)
	}
	if b.Len() == 0 {
		if len(data) == 0 {
			return actool.Text("(file is empty)" + limitNote), nil
		}
		return actool.Text("(no lines in the requested range)" + limitNote), nil
	}
	b.WriteString(limitNote)
	out, _ := fsCapOutput(b.String(), fsToolMaxOutputBytes)
	return actool.Text(actool.Capture(tc, out)), nil
}

func fsLSCall(_ context.Context, in json.RawMessage, tc *actool.ToolContext, t *fsRootedTool) (actool.Result, error) {
	var arg struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(in, &arg); err != nil {
		return actool.Result{}, err
	}
	requested := arg.Path
	if strings.TrimSpace(requested) == "" {
		requested = "."
	}
	if fsSecretTarget(requested) {
		return actool.Errorf(fmt.Sprintf("secret file access denied: %q", requested)), nil
	}
	rootDir, rel, err := t.readTarget(tc, requested)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error listing %s: %v", arg.Path, err)), nil
	}
	defer root.Close()
	if fsRootedSecretTarget(root, rel) {
		return actool.Errorf(fmt.Sprintf("secret file access denied: %q", requested)), nil
	}
	f, err := root.Open(rel)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error listing %s: %v", arg.Path, err)), nil
	}
	defer f.Close()
	if info, ierr := f.Stat(); ierr != nil {
		return actool.Errorf(fmt.Sprintf("Error listing %s: %v", arg.Path, ierr)), nil
	} else if verr := fsRootedVerify(root, rel, info); verr != nil {
		return actool.Errorf(verr.Error()), nil
	}
	var entries []os.DirEntry
	truncated := false
	for {
		batch, rerr := f.ReadDir(256)
		entries = append(entries, batch...)
		if len(entries) > fsLSMaxEntries {
			entries = entries[:fsLSMaxEntries]
			truncated = true
			break
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return actool.Errorf(fmt.Sprintf("Error listing %s: %v", arg.Path, rerr)), nil
		}
	}
	if len(entries) == 0 {
		return actool.Text("(empty directory)"), nil
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir() != entries[j].IsDir() {
			return entries[i].IsDir()
		}
		return entries[i].Name() < entries[j].Name()
	})
	var b strings.Builder
	for _, e := range entries {
		if fsSecretTarget(e.Name()) {
			continue
		}
		if e.IsDir() {
			fmt.Fprintf(&b, "%s/\n", e.Name())
			continue
		}
		var size int64
		if info, ierr := e.Info(); ierr == nil {
			size = info.Size()
		}
		fmt.Fprintf(&b, "%s\t%d bytes\n", e.Name(), size)
	}
	if truncated {
		fmt.Fprintf(&b, "... [listing truncated at %d entries] ...\n", fsLSMaxEntries)
	}
	if b.Len() == 0 {
		return actool.Text("(empty directory)"), nil
	}
	out, _ := fsCapOutput(b.String(), fsToolMaxOutputBytes)
	return actool.Text(actool.Capture(tc, out)), nil
}

// fsMatchGlob and fsGlobSegments mirror the Glob tool's documented semantics
// (** spans any depth), applied to root-relative paths only.
func fsMatchGlob(pattern, p string) bool {
	pattern = filepath.ToSlash(pattern)
	p = filepath.ToSlash(p)
	if !strings.Contains(pattern, "/") {
		if ok, _ := filepath.Match(pattern, filepath.Base(p)); ok {
			return true
		}
	}
	return fsGlobSegments(strings.Split(pattern, "/"), strings.Split(p, "/"))
}

func fsGlobSegments(pat, name []string) bool {
	if len(pat) == 0 {
		return len(name) == 0
	}
	if pat[0] == "**" {
		for i := 0; i <= len(name); i++ {
			if fsGlobSegments(pat[1:], name[i:]) {
				return true
			}
		}
		return false
	}
	if len(name) == 0 {
		return false
	}
	if ok, _ := filepath.Match(pat[0], name[0]); !ok {
		return false
	}
	return fsGlobSegments(pat[1:], name[1:])
}

func fsValidGlobPattern(pattern string) error {
	if pattern == "" {
		return fmt.Errorf("empty glob pattern")
	}
	if strings.ContainsRune(pattern, 0) {
		return fmt.Errorf("invalid glob pattern")
	}
	if len(pattern) > 4096 {
		return fmt.Errorf("glob pattern too long")
	}
	p := filepath.ToSlash(pattern)
	if strings.HasPrefix(p, "/") || filepath.IsAbs(pattern) || filepath.VolumeName(pattern) != "" {
		return fmt.Errorf("glob pattern must be relative to the approved root")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("glob pattern may not traverse above the approved root")
		}
	}
	return nil
}

var fsSkipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true}

func fsGlobCall(ctx context.Context, in json.RawMessage, tc *actool.ToolContext, t *fsRootedTool) (actool.Result, error) {
	var arg struct {
		Pattern string `json:"pattern"`
		Path    string `json:"path"`
	}
	if err := json.Unmarshal(in, &arg); err != nil {
		return actool.Result{}, err
	}
	if err := fsValidGlobPattern(arg.Pattern); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	rootDir, rel, err := t.readTarget(tc, arg.Path)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error searching %s: %v", arg.Path, err)), nil
	}
	defer root.Close()
	if fsRootedSecretTarget(root, rel) {
		return actool.Errorf(fmt.Sprintf("secret file access denied: %q", arg.Path)), nil
	}
	start := filepath.ToSlash(rel)
	if start == "" {
		start = "."
	}
	type match struct {
		path string
		mod  int64
	}
	var matches []match
	entries := 0
	truncated := ""
	walkErr := fs.WalkDir(root.FS(), start, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		entries++
		if entries > fsGlobMaxEntries {
			truncated = fmt.Sprintf("entry limit %d", fsGlobMaxEntries)
			return fs.SkipAll
		}
		if fsSecretTarget(p) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if fsSkipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		searchRel := p
		if start != "." {
			searchRel = strings.TrimPrefix(p, strings.TrimSuffix(start, "/")+"/")
		}
		if !fsMatchGlob(arg.Pattern, searchRel) {
			return nil
		}
		// Stat through the root: a symlink that escapes is not listed.
		if _, serr := root.Stat(filepath.FromSlash(p)); serr != nil {
			return nil
		}
		// The effective path is what the policy sees: an alias to a protected
		// directory is not listed.
		if fsRootedSecretTarget(root, filepath.FromSlash(p)) {
			return nil
		}
		if len(matches) >= fsGlobMaxResults {
			truncated = fmt.Sprintf("result limit %d", fsGlobMaxResults)
			return fs.SkipAll
		}
		var mod int64
		if info, ierr := d.Info(); ierr == nil {
			mod = info.ModTime().UnixNano()
		}
		matches = append(matches, match{path: filepath.Join(rootDir, filepath.FromSlash(p)), mod: mod})
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, fs.SkipAll) {
		if errors.Is(walkErr, context.Canceled) || errors.Is(walkErr, context.DeadlineExceeded) {
			return actool.Errorf("Error: glob canceled"), nil
		}
		return actool.Errorf(fmt.Sprintf("Error searching %s: %v", arg.Path, walkErr)), nil
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].mod > matches[j].mod })
	if len(matches) == 0 {
		if truncated != "" {
			return actool.Text(fmt.Sprintf("No files found (search stopped at %s; results are partial)", truncated)), nil
		}
		return actool.Text("No files found"), nil
	}
	var b strings.Builder
	for _, m := range matches {
		b.WriteString(m.path)
		b.WriteByte('\n')
	}
	if truncated != "" {
		fmt.Fprintf(&b, "... [glob stopped at %s; results are partial] ...\n", truncated)
	}
	out, _ := fsCapOutput(b.String(), fsToolMaxOutputBytes)
	return actool.Text(actool.Capture(tc, out)), nil
}

type fsGrepHit struct {
	path  string
	lines []string
	count int
}

func fsGrepCall(ctx context.Context, in json.RawMessage, tc *actool.ToolContext, t *fsRootedTool) (actool.Result, error) {
	var arg struct {
		Pattern    string `json:"pattern"`
		Path       string `json:"path"`
		Glob       string `json:"glob"`
		Type       string `json:"type"`
		OutputMode string `json:"output_mode"`
		IgnoreCase bool   `json:"-i"`
		LineNums   *bool  `json:"-n"`
		After      int    `json:"-A"`
		Before     int    `json:"-B"`
		Context    int    `json:"-C"`
		Multiline  bool   `json:"multiline"`
		HeadLimit  *int   `json:"head_limit"`
		Offset     int    `json:"offset"`
	}
	if err := json.Unmarshal(in, &arg); err != nil {
		return actool.Result{}, err
	}
	before, after := arg.Before, arg.After
	if arg.Context > 0 {
		before, after = arg.Context, arg.Context
	}
	flags := ""
	if arg.IgnoreCase {
		flags += "i"
	}
	if arg.Multiline {
		flags += "s"
	}
	pat := arg.Pattern
	if flags != "" {
		pat = "(?" + flags + ")" + pat
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error: invalid regex: %v", err)), nil
	}
	mode := arg.OutputMode
	if mode == "" {
		mode = "files_with_matches"
	}
	showLines := true
	if arg.LineNums != nil {
		showLines = *arg.LineNums
	}
	typeGlobs := fsGrepTypeGlobs(arg.Type)
	rootDir, rel, err := t.readTarget(tc, arg.Path)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error: %v", err)), nil
	}
	defer root.Close()
	if fsRootedSecretTarget(root, rel) {
		return actool.Errorf(fmt.Sprintf("secret file access denied: %q", arg.Path)), nil
	}
	start := filepath.ToSlash(rel)
	if start == "" {
		start = "."
	}
	info, err := root.Stat(filepath.FromSlash(start))
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error: %v", err)), nil
	}
	var files []string
	truncated := ""
	if info.IsDir() {
		walkErr := fs.WalkDir(root.FS(), start, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return nil
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if fsSecretTarget(p) {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if fsSkipDirs[d.Name()] {
					return fs.SkipDir
				}
				return nil
			}
			base := path.Base(p)
			if arg.Glob != "" {
				if ok, _ := filepath.Match(arg.Glob, base); !ok {
					return nil
				}
			}
			if len(typeGlobs) > 0 && !fsMatchAnyGlob(typeGlobs, base) {
				return nil
			}
			if len(files) >= fsGrepMaxFiles {
				truncated = fmt.Sprintf("file limit %d", fsGrepMaxFiles)
				return fs.SkipAll
			}
			files = append(files, p)
			return nil
		})
		if walkErr != nil && !errors.Is(walkErr, fs.SkipAll) {
			if errors.Is(walkErr, context.Canceled) || errors.Is(walkErr, context.DeadlineExceeded) {
				return actool.Errorf("Error: grep canceled"), nil
			}
			return actool.Errorf(fmt.Sprintf("Error searching %s: %v", arg.Path, walkErr)), nil
		}
	} else {
		files = []string{start}
	}
	var results []fsGrepHit
	scanned := int64(0)
	for _, p := range files {
		if ctx.Err() != nil {
			return actool.Errorf("Error: grep canceled"), nil
		}
		if fsSecretTarget(p) {
			continue
		}
		remaining := fsGrepMaxScanBytes - scanned
		if remaining <= 0 {
			truncated = fmt.Sprintf("scan limit %d bytes", fsGrepMaxScanBytes)
			break
		}
		limit := fsReadMaxFileBytes
		if limit > remaining {
			limit = remaining
		}
		data, _, fileTruncated, rerr := fsRootedFileLimit(root, filepath.FromSlash(p), limit)
		if rerr != nil {
			continue
		}
		scanned += int64(len(data))
		if fileTruncated && truncated == "" {
			truncated = fmt.Sprintf("scan limit %d bytes", fsGrepMaxScanBytes)
		}
		if fsIsBinary(data) {
			continue
		}
		display := p
		if info.IsDir() {
			if start != "." {
				display = strings.TrimPrefix(p, strings.TrimSuffix(start, "/")+"/")
			}
		} else {
			display = path.Base(p)
		}
		if hit := fsScanGrep(display, data, re, mode, showLines, arg.Multiline, before, after); hit != nil {
			results = append(results, *hit)
			if len(results) >= fsGrepMaxResults {
				truncated = fmt.Sprintf("result limit %d", fsGrepMaxResults)
				break
			}
		}
	}
	if len(results) == 0 {
		if truncated != "" {
			return actool.Text(fmt.Sprintf("No matches found (search stopped at %s; results are partial)", truncated)), nil
		}
		return actool.Text("No matches found"), nil
	}
	sort.Slice(results, func(i, j int) bool { return results[i].path < results[j].path })
	var lines []string
	switch mode {
	case "content":
		for _, r := range results {
			lines = append(lines, r.lines...)
		}
	case "count":
		for _, r := range results {
			lines = append(lines, fmt.Sprintf("%s: %d", r.path, r.count))
		}
	default:
		for _, r := range results {
			lines = append(lines, r.path)
		}
	}
	headLimit := 250
	if arg.HeadLimit != nil {
		headLimit = *arg.HeadLimit
	}
	if arg.Offset > 0 {
		if arg.Offset >= len(lines) {
			lines = nil
		} else {
			lines = lines[arg.Offset:]
		}
	}
	more := 0
	if headLimit > 0 && len(lines) > headLimit {
		more = len(lines) - headLimit
		lines = lines[:headLimit]
	}
	out := strings.Join(lines, "\n")
	if len(lines) > 0 {
		out += "\n"
	}
	if more > 0 {
		out += fmt.Sprintf("... [%d more result(s) - page with offset=%d, or head_limit=0 for all] ...\n", more, arg.Offset+len(lines))
	}
	if truncated != "" {
		out += fmt.Sprintf("... [grep stopped at %s; results are partial] ...\n", truncated)
	}
	out, _ = fsCapOutput(out, fsToolMaxOutputBytes)
	return actool.Text(actool.Capture(tc, out)), nil
}

func fsGrepTypeGlobs(t string) []string {
	if t == "" {
		return nil
	}
	if g, ok := normGrepFileTypes[strings.ToLower(t)]; ok {
		return g
	}
	return []string{"*." + t}
}

func fsMatchAnyGlob(globs []string, name string) bool {
	for _, g := range globs {
		if ok, _ := filepath.Match(g, name); ok {
			return true
		}
	}
	return false
}

func fsScanGrep(display string, data []byte, re *regexp.Regexp, mode string, showLines, multiline bool, before, after int) *fsGrepHit {
	lines := strings.Split(string(data), "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	var matches []int
	if multiline {
		lineStart := make([]int, len(lines))
		off := 0
		for i, ln := range lines {
			lineStart[i] = off
			off += len(ln) + 1
		}
		hit := make([]bool, len(lines))
		for _, loc := range re.FindAllIndex(data, -1) {
			s, e := loc[0], loc[1]
			for i := range lines {
				ls, le := lineStart[i], lineStart[i]+len(lines[i])
				if s <= le && e > ls {
					hit[i] = true
				}
			}
		}
		for i, h := range hit {
			if h {
				matches = append(matches, i)
			}
		}
	} else {
		for i, ln := range lines {
			if re.MatchString(ln) {
				matches = append(matches, i)
			}
		}
	}
	if len(matches) == 0 {
		return nil
	}
	res := &fsGrepHit{path: display, count: len(matches)}
	if mode != "content" {
		return res
	}
	isMatch := make(map[int]bool, len(matches))
	for _, m := range matches {
		isMatch[m] = true
	}
	var order []int
	seen := map[int]bool{}
	for _, m := range matches {
		lo, hi := m-before, m+after
		if lo < 0 {
			lo = 0
		}
		if hi >= len(lines) {
			hi = len(lines) - 1
		}
		for j := lo; j <= hi; j++ {
			if !seen[j] {
				seen[j] = true
				order = append(order, j)
			}
		}
	}
	sort.Ints(order)
	hasContext := before > 0 || after > 0
	prev := -2
	for _, j := range order {
		if hasContext && prev >= 0 && j != prev+1 {
			res.lines = append(res.lines, "--")
		}
		sep := "-"
		if isMatch[j] {
			sep = ":"
		}
		if showLines {
			res.lines = append(res.lines, fmt.Sprintf("%s%s%d%s%s", display, sep, j+1, sep, lines[j]))
		} else {
			res.lines = append(res.lines, fmt.Sprintf("%s%s%s", display, sep, lines[j]))
		}
		prev = j
	}
	return res
}

var normGrepFileTypes = map[string][]string{
	"go":       {"*.go"},
	"py":       {"*.py", "*.pyi"},
	"python":   {"*.py", "*.pyi"},
	"js":       {"*.js", "*.jsx", "*.mjs", "*.cjs", "*.vue"},
	"ts":       {"*.ts", "*.tsx", "*.mts", "*.cts"},
	"rust":     {"*.rs"},
	"java":     {"*.java"},
	"kotlin":   {"*.kt", "*.kts"},
	"c":        {"*.c", "*.h"},
	"cpp":      {"*.cpp", "*.cc", "*.cxx", "*.hpp", "*.hh", "*.hxx", "*.h"},
	"cs":       {"*.cs"},
	"rb":       {"*.rb"},
	"ruby":     {"*.rb"},
	"php":      {"*.php"},
	"swift":    {"*.swift"},
	"sh":       {"*.sh", "*.bash", "*.zsh"},
	"html":     {"*.html", "*.htm"},
	"css":      {"*.css", "*.scss", "*.sass", "*.less"},
	"json":     {"*.json"},
	"yaml":     {"*.yaml", "*.yml"},
	"toml":     {"*.toml"},
	"xml":      {"*.xml"},
	"md":       {"*.md", "*.markdown"},
	"markdown": {"*.md", "*.markdown"},
	"sql":      {"*.sql"},
	"proto":    {"*.proto"},
}

// ---------------------------------------------------------------------------
// Rooted writes (Write/Edit/MultiEdit)
// ---------------------------------------------------------------------------

// fsUpdateOps is the narrow set of filesystem primitives used by the atomic
// update path (temporary file, write, sync, chmod, close, rename, remove).
// Tests replace individual fields to inject failures at exact stages;
// production always uses the real rooted operations.
var fsUpdateOps = struct {
	openFile func(*os.Root, string, int, os.FileMode) (*os.File, error)
	write    func(*os.File, []byte) (int, error)
	sync     func(*os.File) error
	chmod    func(*os.File, os.FileMode) error
	close    func(*os.File) error
	rename   func(*os.Root, string, string) error
	remove   func(*os.Root, string) error
}{
	openFile: (*os.Root).OpenFile,
	write:    (*os.File).Write,
	sync:     (*os.File).Sync,
	chmod:    (*os.File).Chmod,
	close:    (*os.File).Close,
	rename:   (*os.Root).Rename,
	remove:   (*os.Root).Remove,
}

// fsTempPrefix marks ARTEX's transient update files. Names are random and
// created exclusively inside the destination directory.
const fsTempPrefix = ".artex-tmp-"

// fsCreateUpdateTemp creates an exclusively named temporary file in dir
// (root-relative). The unpredictable name means another process cannot
// usefully pre-create or follow it.
func fsCreateUpdateTemp(root *os.Root, dir string, perm os.FileMode) (*os.File, string, error) {
	for i := 0; i < 10; i++ {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, "", err
		}
		rel := filepath.Join(dir, fsTempPrefix+hex.EncodeToString(b[:]))
		f, err := fsUpdateOps.openFile(root, rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err == nil {
			return f, rel, nil
		}
		if !os.IsExist(err) {
			return nil, "", err
		}
	}
	return nil, "", fmt.Errorf("cannot create a unique temporary file in %q", dir)
}

// fsVerifyDestForCommit narrows the commit race: the destination must still be
// absent (new file) or still be the inspected inode (existing file). It cannot
// eliminate a same-user race between this check and the rename; os.Root keeps
// the whole operation inside the approved root regardless.
func fsVerifyDestForCommit(root *os.Root, rel string, want os.FileInfo) error {
	got, err := root.Lstat(rel)
	if want == nil {
		if err == nil {
			return fmt.Errorf("destination appeared during the update; refusing to overwrite it")
		}
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err != nil {
		return fmt.Errorf("destination changed during the update: %v", err)
	}
	if got.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("destination changed during the update; refusing to overwrite it")
	}
	fresh, serr := root.Stat(rel)
	if serr != nil {
		return fmt.Errorf("destination changed during the update: %v", serr)
	}
	if !os.SameFile(want, fresh) {
		return fmt.Errorf("destination changed during the update; refusing to overwrite it")
	}
	if want.Size() != fresh.Size() || !want.ModTime().Equal(fresh.ModTime()) {
		// Same inode, but its contents changed underneath us (in-place
		// concurrent modification). Refuse rather than lose that work.
		return fmt.Errorf("destination changed during the update; refusing to overwrite it")
	}
	return nil
}

// fsSyncDir makes the rename durable where the platform allows it. A Windows
// directory handle cannot be flushed, so there the rename relies on NTFS
// journaling; both failures are best effort and never fail the update.
func fsSyncDir(root *os.Root, dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	d, err := root.Open(dir)
	if err != nil {
		return
	}
	defer d.Close()
	_ = d.Sync()
}

// fsReplaceFile publishes data at rel (already effective and root-relative) by
// writing a fully synchronized temporary file in the same directory and
// renaming it over the destination. The destination is never truncated: a
// failure at any stage leaves the original content in place. destInfo, when
// non-nil, is the inspected destination; its permission bits are preserved and
// it must still name the same file at commit time.
func fsReplaceFile(root *os.Root, rel string, data []byte, destInfo os.FileInfo) (err error) {
	dir := filepath.Dir(rel)
	createPerm := os.FileMode(0o644)
	if destInfo != nil {
		createPerm = 0o600 // chmod to the preserved mode after sync
	}
	tmp, tmpRel, err := fsCreateUpdateTemp(root, dir, createPerm)
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if published {
			return
		}
		_ = fsUpdateOps.close(tmp)
		if rerr := fsUpdateOps.remove(root, tmpRel); rerr != nil {
			// The destination is intact; only an unpredictably named temp
			// file may remain. Surface it instead of hiding it.
			err = fmt.Errorf("%v (temporary file %q could not be removed: %v)", err, tmpRel, rerr)
		}
	}()
	n, werr := fsUpdateOps.write(tmp, data)
	if werr != nil {
		return werr
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	if serr := fsUpdateOps.sync(tmp); serr != nil {
		return serr
	}
	// An existing destination keeps its permission bits. A brand-new file keeps
	// what exclusive creation produced under the process umask, matching a
	// direct create with mode 0o644.
	if destInfo != nil {
		if cerr := fsUpdateOps.chmod(tmp, destInfo.Mode().Perm()); cerr != nil {
			return cerr
		}
	}
	if cerr := fsUpdateOps.close(tmp); cerr != nil {
		return cerr
	}
	if verr := fsVerifyDestForCommit(root, rel, destInfo); verr != nil {
		return verr
	}
	if rerr := fsUpdateOps.rename(root, tmpRel, rel); rerr != nil {
		return rerr
	}
	published = true
	fsSyncDir(root, dir)
	return nil
}

// fsRootedWrite writes data to rel inside root. The path is resolved to its
// effective location first (an in-root symlink is updated at its target, not
// replaced), the destination is inspected for hard links, and the content is
// published through fsReplaceFile, so a failed write never destroys the
// previous file.
func fsRootedWrite(root *os.Root, rel string, data []byte) (existed bool, err error) {
	effective, err := fsRootedEffectivePath(root, rel)
	if err != nil {
		return false, err
	}
	rel = effective
	if dir := filepath.Dir(rel); dir != "" && dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return false, err
		}
	}
	var destInfo os.FileInfo
	if li, lerr := root.Lstat(rel); lerr == nil {
		if li.IsDir() {
			return false, fmt.Errorf("is an existing directory, not a file")
		}
		f, oerr := root.Open(rel)
		if oerr != nil {
			return false, oerr
		}
		info, serr := f.Stat()
		n, ok := hardLinkCountFile(f)
		_ = f.Close()
		if serr != nil {
			return false, serr
		}
		if !ok {
			return false, fmt.Errorf("cannot determine hard link count; refusing to write")
		}
		if n > 1 {
			return false, fmt.Errorf("path is a hard link (link count %d); refusing to write through it", n)
		}
		destInfo = info
		existed = true
	} else if !os.IsNotExist(lerr) {
		return false, lerr
	}
	if err := fsReplaceFile(root, rel, data, destInfo); err != nil {
		return existed, err
	}
	return existed, nil
}

// fsEditTarget resolves Edit/MultiEdit's target exclusively from the write
// boundary. It never consults fsReadTarget: an operator-approved, skill or
// surface read root must not authorize a write.
func fsEditTarget(tc *actool.ToolContext, requested string) (string, string, error) {
	return fsWriteTarget(tc, requested)
}

// fsRootedReadModify performs Edit/MultiEdit's read-modify-write on a single
// O_RDWR handle. Opening the file once, before reading, closes the
// validation-to-write window: a path swapped after the open cannot redirect the
// write to another inode, so the worst outcome of a concurrent same-root swap is
// that the edit is lost, never that an unrelated file is overwritten. The
// hard-link refusal happens on the same handle before any truncation, and both
// the input file and the edited result are bounded: nothing is truncated or
// written when either size check fails.
// fsRootedReadModify performs Edit/MultiEdit's read-modify-write by rendering
// the complete result in memory, checking both size limits, and publishing it
// with fsReplaceFile - an exclusively created temporary file, synced, then
// renamed over the destination. The original file is read from an already-open
// handle; it is never truncated, and a failure at any stage leaves it intact.
// An in-root symlink target is updated at its target. Both the input file and
// the edited result are bounded.
func fsRootedReadModify(root *os.Root, rel string, modify func([]byte) ([]byte, error)) error {
	// Resolve an in-root symlink to its target, matching fsRootedWrite.
	effective, err := fsRootedEffectivePath(root, rel)
	if err != nil {
		return err
	}
	rel = effective
	f, err := root.Open(rel)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	if info.IsDir() {
		_ = f.Close()
		return fmt.Errorf("is a directory")
	}
	n, ok := hardLinkCountFile(f)
	if !ok {
		_ = f.Close()
		return fmt.Errorf("cannot determine hard link count; refusing to edit")
	}
	if n > 1 {
		_ = f.Close()
		return fmt.Errorf("path is a hard link (link count %d); refusing to edit through it", n)
	}
	data, err := io.ReadAll(io.LimitReader(f, fsEditMaxFileBytes+1))
	if err != nil {
		_ = f.Close()
		return err
	}
	if int64(len(data)) > fsEditMaxFileBytes {
		_ = f.Close()
		return fmt.Errorf("original file exceeds the %d-byte edit limit; refusing to edit", fsEditMaxFileBytes)
	}
	if cerr := f.Close(); cerr != nil {
		return cerr
	}
	if int64(len(data)) > fsEditMaxFileBytes { // defensive; checked above
		return fmt.Errorf("original file exceeds the %d-byte edit limit; refusing to edit", fsEditMaxFileBytes)
	}
	updated, err := modify(data)
	if err != nil {
		return err
	}
	if int64(len(updated)) > fsEditMaxFileBytes {
		return fmt.Errorf("resulting content would exceed the %d-byte edit limit; refusing to edit", fsEditMaxFileBytes)
	}
	// Destination type re-check: it must still be an ordinary in-root file.
	if li, lerr := root.Lstat(rel); lerr != nil {
		return lerr
	} else if li.IsDir() {
		return fmt.Errorf("is a directory")
	} else if li.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("destination changed during the update; refusing to overwrite it")
	}
	// The content checks have passed; publish atomically without truncation.
	return fsReplaceFile(root, rel, updated, info)
}

func fsWriteCall(_ context.Context, in json.RawMessage, tc *actool.ToolContext, _ *fsRootedTool) (actool.Result, error) {
	var arg struct {
		FilePath string `json:"file_path"`
		Content  string `json:"content"`
	}
	if err := json.Unmarshal(in, &arg); err != nil {
		return actool.Result{}, err
	}
	rootDir, rel, err := fsWriteTarget(tc, arg.FilePath)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error creating directory: %v", err)), nil
	}
	defer root.Close()
	existed, err := fsRootedWrite(root, rel, []byte(arg.Content))
	if err != nil {
		if strings.Contains(err.Error(), "directory") {
			return actool.Errorf(fmt.Sprintf("Error: %s is an existing directory, not a file.", arg.FilePath)), nil
		}
		return actool.Errorf(fmt.Sprintf("Error writing %s: %v", arg.FilePath, err)), nil
	}
	verb := "Created"
	if existed {
		verb = "Overwrote"
	}
	return actool.Text(fmt.Sprintf("%s %s (%d bytes)", verb, arg.FilePath, len(arg.Content))), nil
}

func fsEditCall(_ context.Context, in json.RawMessage, tc *actool.ToolContext, t *fsRootedTool) (actool.Result, error) {
	var arg struct {
		FilePath   string `json:"file_path"`
		OldString  string `json:"old_string"`
		NewString  string `json:"new_string"`
		ReplaceAll bool   `json:"replace_all"`
	}
	if err := json.Unmarshal(in, &arg); err != nil {
		return actool.Result{}, err
	}
	if arg.OldString == arg.NewString {
		return actool.Errorf("Error: old_string and new_string are identical"), nil
	}
	rootDir, rel, err := fsEditTarget(tc, arg.FilePath)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error reading %s: %v", arg.FilePath, err)), nil
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error writing %s: %v", arg.FilePath, err)), nil
	}
	defer root.Close()
	count := 0
	err = fsRootedReadModify(root, rel, func(data []byte) ([]byte, error) {
		content := string(data)
		n := strings.Count(content, arg.OldString)
		if n == 0 {
			return nil, fmt.Errorf("old_string not found")
		}
		if n > 1 && !arg.ReplaceAll {
			return nil, fmt.Errorf("old_string is not unique (%d matches); add context or set replace_all", n)
		}
		if arg.ReplaceAll {
			count = n
			return []byte(strings.ReplaceAll(content, arg.OldString, arg.NewString)), nil
		}
		count = 1
		return []byte(strings.Replace(content, arg.OldString, arg.NewString, 1)), nil
	})
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error editing %s: %v", arg.FilePath, err)), nil
	}
	return actool.Text(fmt.Sprintf("Edited %s (%d replacement(s))", arg.FilePath, count)), nil
}

func fsMultiEditCall(_ context.Context, in json.RawMessage, tc *actool.ToolContext, t *fsRootedTool) (actool.Result, error) {
	var arg struct {
		FilePath string `json:"file_path"`
		Edits    []struct {
			OldString  string `json:"old_string"`
			NewString  string `json:"new_string"`
			ReplaceAll bool   `json:"replace_all"`
		} `json:"edits"`
	}
	if err := json.Unmarshal(in, &arg); err != nil {
		return actool.Result{}, err
	}
	if len(arg.Edits) == 0 {
		return actool.Errorf("Error: no edits provided"), nil
	}
	rootDir, rel, err := fsEditTarget(tc, arg.FilePath)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error reading %s: %v", arg.FilePath, err)), nil
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error writing %s: %v", arg.FilePath, err)), nil
	}
	defer root.Close()
	total := 0
	err = fsRootedReadModify(root, rel, func(data []byte) ([]byte, error) {
		content := string(data)
		for i, e := range arg.Edits {
			if e.OldString == e.NewString {
				return nil, fmt.Errorf("edit %d: old_string and new_string are identical", i+1)
			}
			count := strings.Count(content, e.OldString)
			if count == 0 {
				return nil, fmt.Errorf("edit %d: old_string not found", i+1)
			}
			if count > 1 && !e.ReplaceAll {
				return nil, fmt.Errorf("edit %d: old_string is not unique (%d matches); add context or set replace_all", i+1, count)
			}
			if e.ReplaceAll {
				content = strings.ReplaceAll(content, e.OldString, e.NewString)
			} else {
				content = strings.Replace(content, e.OldString, e.NewString, 1)
			}
			total += count
		}
		return []byte(content), nil
	})
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error editing %s: %v", arg.FilePath, err)), nil
	}
	return actool.Text(fmt.Sprintf("Applied %d edits to %s (%d replacement(s))", len(arg.Edits), arg.FilePath, total)), nil
}
