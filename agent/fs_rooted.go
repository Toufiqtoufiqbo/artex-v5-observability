package agent

import (
	"context"
	"encoding/json"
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
// widen it: writes are per-run and must never reach a shared root.
func fsWriteTarget(tc *actool.ToolContext, requested string) (root, rel string, legacy bool, err error) {
	if tc == nil || strings.TrimSpace(tc.WorkingDir) == "" {
		return "", "", true, nil
	}
	root = fsAbsRoot(tc.WorkingDir)
	requested = strings.TrimSpace(requested)
	if requested == "" {
		return "", "", false, fmt.Errorf("empty write path")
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
		return "", "", false, fmt.Errorf("path escapes working directory: %q", requested)
	}
	rel, rerr := filepath.Rel(root, cand)
	if rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", "", false, fmt.Errorf("path escapes working directory: %q", requested)
	}
	return root, rel, false, nil
}

// fsRootedSecretTarget reports whether rel names a secret file either directly
// or after following an in-root symlink. The rooted open remains the actual
// containment boundary; this is the secret-name policy applied to the file the
// handle will read, not just the requested spelling.
func fsRootedSecretTarget(root *os.Root, rel string) bool {
	if fsSecretTarget(rel) {
		return true
	}
	li, err := root.Lstat(rel)
	if err != nil || li.Mode()&os.ModeSymlink == 0 {
		return false
	}
	full := filepath.Join(root.Name(), rel)
	resolved, err := filepath.EvalSymlinks(full)
	if err != nil {
		return false
	}
	rootResolved, rerr := filepath.EvalSymlinks(root.Name())
	if rerr != nil {
		rootResolved = root.Name()
	}
	r, err := filepath.Rel(rootResolved, resolved)
	if err != nil {
		return true
	}
	if r == ".." || strings.HasPrefix(r, ".."+string(os.PathSeparator)) || filepath.IsAbs(r) {
		// A symlink that escapes is denied by the rooted open anyway; classify it
		// as out of policy here too so the error never echoes file contents.
		return true
	}
	return fsSecretTarget(r)
}

// fsRootedFile opens rel through root and returns its bytes. It refuses
// directories, secret names (including an in-root symlink to one) and
// multiply-linked files; the stat/read happen on the same open handle, so a
// path swap between them cannot change which inode is read.
func fsRootedFile(root *os.Root, rel string) ([]byte, os.FileInfo, error) {
	if fsRootedSecretTarget(root, rel) {
		return nil, nil, fmt.Errorf("secret file access denied: %q", rel)
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if info.IsDir() {
		return nil, info, fmt.Errorf("is a directory")
	}
	n, ok := hardLinkCountFile(f)
	if !ok {
		return nil, info, fmt.Errorf("cannot determine hard link count; refusing to read")
	}
	if n > 1 {
		return nil, info, fmt.Errorf("path is a hard link (link count %d); refusing to read", n)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, info, err
	}
	return data, info, nil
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
// through its approved root.
func (t *fsRootedTool) readBytes(tc *actool.ToolContext, requested string) ([]byte, os.FileInfo, error) {
	if fsSecretTarget(requested) {
		return nil, nil, fmt.Errorf("secret file access denied: %q", requested)
	}
	rootDir, rel, err := t.readTarget(tc, requested)
	if err != nil {
		return nil, nil, err
	}
	if fsSecretTarget(rel) {
		return nil, nil, fmt.Errorf("secret file access denied: %q", requested)
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	data, info, err := fsRootedFile(root, rel)
	if err != nil {
		return nil, info, err
	}
	return data, info, nil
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
	data, info, err := t.readBytes(tc, arg.FilePath)
	if err != nil {
		if strings.HasPrefix(err.Error(), "secret file access denied") || strings.HasPrefix(err.Error(), "path is outside") {
			return actool.Errorf(err.Error()), nil
		}
		if info != nil && info.IsDir() {
			return actool.Errorf(fmt.Sprintf("Error: %s is a directory, not a file. Use LS or Glob to list its contents.", arg.FilePath)), nil
		}
		return actool.Errorf(fmt.Sprintf("Error reading %s: %v", arg.FilePath, err)), nil
	}
	if fsIsBinary(data) {
		return actool.Text(fmt.Sprintf("[binary file %s not shown - %d bytes]", arg.FilePath, len(data))), nil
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
			return actool.Text("(file is empty)"), nil
		}
		return actool.Text("(no lines in the requested range)"), nil
	}
	return actool.Text(actool.Capture(tc, b.String())), nil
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
	f, err := root.Open(rel)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error listing %s: %v", arg.Path, err)), nil
	}
	defer f.Close()
	entries, err := f.ReadDir(-1)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error listing %s: %v", arg.Path, err)), nil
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
	if b.Len() == 0 {
		return actool.Text("(empty directory)"), nil
	}
	return actool.Text(actool.Capture(tc, b.String())), nil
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

func fsGlobCall(_ context.Context, in json.RawMessage, tc *actool.ToolContext, t *fsRootedTool) (actool.Result, error) {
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
	start := filepath.ToSlash(rel)
	if start == "" {
		start = "."
	}
	type match struct {
		path string
		mod  int64
	}
	var matches []match
	_ = fs.WalkDir(root.FS(), start, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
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
		var mod int64
		if info, ierr := d.Info(); ierr == nil {
			mod = info.ModTime().UnixNano()
		}
		matches = append(matches, match{path: filepath.Join(rootDir, filepath.FromSlash(p)), mod: mod})
		return nil
	})
	sort.Slice(matches, func(i, j int) bool { return matches[i].mod > matches[j].mod })
	if len(matches) == 0 {
		return actool.Text("No files found"), nil
	}
	var b strings.Builder
	for _, m := range matches {
		b.WriteString(m.path)
		b.WriteByte('\n')
	}
	return actool.Text(actool.Capture(tc, b.String())), nil
}

type fsGrepHit struct {
	path  string
	lines []string
	count int
}

func fsGrepCall(_ context.Context, in json.RawMessage, tc *actool.ToolContext, t *fsRootedTool) (actool.Result, error) {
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
	start := filepath.ToSlash(rel)
	if start == "" {
		start = "."
	}
	info, err := root.Stat(filepath.FromSlash(start))
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error: %v", err)), nil
	}
	var files []string
	if info.IsDir() {
		_ = fs.WalkDir(root.FS(), start, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return nil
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
			files = append(files, p)
			return nil
		})
	} else {
		files = []string{start}
	}
	var results []fsGrepHit
	for _, p := range files {
		if fsSecretTarget(p) {
			continue
		}
		data, _, rerr := fsRootedFile(root, filepath.FromSlash(p))
		if rerr != nil || fsIsBinary(data) {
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
		}
	}
	if len(results) == 0 {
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

func fsRootedWrite(root *os.Root, rel string, data []byte) (existed bool, err error) {
	if dir := filepath.Dir(rel); dir != "" && dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return false, err
		}
	}
	// Open without truncation first so a multiply-linked inode is detected
	// before any byte is destroyed. If the file does not exist, create it
	// exclusively; an exclusivity race falls back to the open-existing path.
	f, err := root.OpenFile(rel, os.O_WRONLY, 0)
	if err != nil {
		if !os.IsNotExist(err) {
			return false, err
		}
		f, err = root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			if !os.IsExist(err) {
				return false, err
			}
			f, err = root.OpenFile(rel, os.O_WRONLY, 0)
			if err != nil {
				return false, err
			}
		}
	} else {
		existed = true
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return existed, err
	}
	if info.IsDir() {
		return existed, fmt.Errorf("is an existing directory, not a file")
	}
	n, ok := hardLinkCountFile(f)
	if !ok {
		return existed, fmt.Errorf("cannot determine hard link count; refusing to write")
	}
	if n > 1 {
		return existed, fmt.Errorf("path is a hard link (link count %d); refusing to write through it", n)
	}
	if err := f.Truncate(0); err != nil {
		return existed, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return existed, err
	}
	if _, err := f.Write(data); err != nil {
		return existed, err
	}
	return existed, f.Sync()
}

func fsEditTarget(tc *actool.ToolContext, extra []string, requested string) (string, string, error) {
	rootDir, rel, err := fsReadTarget(tc, extra, requested)
	if err != nil {
		return "", "", err
	}
	// Edit/MultiEdit are write tools: their target must satisfy the write
	// boundary, not merely a read root. Without this an Edit naming a file in
	// the task/skill/operator read roots would write outside WorkingDir.
	writeRoot, writeRel, legacy, werr := fsWriteTarget(tc, requested)
	if !legacy {
		if werr != nil {
			return "", "", werr
		}
		rootDir, rel = writeRoot, writeRel
	}
	return rootDir, rel, nil
}

// fsRootedReadModify performs Edit/MultiEdit's read-modify-write on a single
// O_RDWR handle. Opening the file once, before reading, closes the
// validation-to-write window: a path swapped after the open cannot redirect the
// write to another inode, so the worst outcome of a concurrent same-root swap is
// that the edit is lost, never that an unrelated file is overwritten. The
// hard-link refusal happens on the same handle before any truncation.
func fsRootedReadModify(root *os.Root, rel string, modify func([]byte) ([]byte, error)) error {
	f, err := root.OpenFile(rel, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("is a directory")
	}
	n, ok := hardLinkCountFile(f)
	if !ok {
		return fmt.Errorf("cannot determine hard link count; refusing to edit")
	}
	if n > 1 {
		return fmt.Errorf("path is a hard link (link count %d); refusing to edit through it", n)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	updated, err := modify(data)
	if err != nil {
		return err
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := f.Write(updated); err != nil {
		return err
	}
	return f.Sync()
}

func fsWriteCall(_ context.Context, in json.RawMessage, tc *actool.ToolContext, t *fsRootedTool) (actool.Result, error) {
	var arg struct {
		FilePath string `json:"file_path"`
		Content  string `json:"content"`
	}
	if err := json.Unmarshal(in, &arg); err != nil {
		return actool.Result{}, err
	}
	rootDir, rel, legacy, err := fsWriteTarget(tc, arg.FilePath)
	if legacy {
		return t.CoreTool.Call(context.Background(), in, tc)
	}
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
	rootDir, rel, err := fsEditTarget(tc, t.extraRoots, arg.FilePath)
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
	rootDir, rel, err := fsEditTarget(tc, t.extraRoots, arg.FilePath)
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
