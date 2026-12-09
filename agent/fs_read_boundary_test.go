package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// Phase 2.2.1 — read-boundary regression tests. These exercise the tools the
// LLM actually receives (ContainFileTools), using only local temp dirs.

func fsbTool(t *testing.T, name string, roots ...string) actool.CoreTool {
	t.Helper()
	for _, tl := range ContainFileTools(actool.DefaultTools(), roots...) {
		if tl.Name() == name {
			return tl
		}
	}
	t.Fatalf("tool %q not present in default surface", name)
	return nil
}

func fsbWrite(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func fsbDeniedNoLeak(t *testing.T, tool actool.CoreTool, in map[string]any, tc *actool.ToolContext, marker string) {
	t.Helper()
	res := callContained(t, tool, in, tc)
	if !res.IsError {
		t.Fatalf("expected denial, got %q", res.Flatten())
	}
	if marker != "" && strings.Contains(res.Flatten(), marker) {
		t.Fatalf("denied tool leaked protected bytes: %q", res.Flatten())
	}
}

func TestReadBoundaryAllowsWorkspaceTaskSkillAndOperatorRoots(t *testing.T) {
	base := t.TempDir()
	runDir := filepath.Join(base, "tasks", "7", "i1")
	taskDir := filepath.Dir(runDir)
	skillDir := t.TempDir()
	operatorDir := t.TempDir()
	fsbWrite(t, filepath.Join(runDir, "local.txt"), "LOCAL-BYTES")
	fsbWrite(t, filepath.Join(taskDir, "shared.txt"), "TASK-BYTES")
	fsbWrite(t, filepath.Join(skillDir, "skill.md"), "SKILL-BYTES")
	fsbWrite(t, filepath.Join(operatorDir, "source.go"), "SOURCE-BYTES")
	SetSkillReadRoot(skillDir)
	SetOperatorReadRoots([]string{operatorDir})
	t.Cleanup(func() {
		SetSkillReadRoot("")
		SetOperatorReadRoots(nil)
	})

	read := fsbTool(t, "Read", taskDir)
	tc := &actool.ToolContext{WorkingDir: runDir}
	for _, c := range []struct {
		path string
		want string
	}{
		{"local.txt", "LOCAL-BYTES"},
		{"../shared.txt", "TASK-BYTES"},
		{filepath.Join(taskDir, "shared.txt"), "TASK-BYTES"},
		{filepath.Join(skillDir, "skill.md"), "SKILL-BYTES"},
		{filepath.Join(operatorDir, "source.go"), "SOURCE-BYTES"},
	} {
		res := callContained(t, read, map[string]any{"file_path": c.path}, tc)
		if res.IsError || !strings.Contains(res.Flatten(), c.want) {
			t.Fatalf("legitimate read %q failed: %v", c.path, res.Flatten())
		}
	}

	// The same roots keep LS/Glob/Grep working.
	if res := callContained(t, fsbTool(t, "LS", taskDir), map[string]any{"path": taskDir}, tc); res.IsError || !strings.Contains(res.Flatten(), "shared.txt") {
		t.Fatalf("LS task dir failed: %v", res.Flatten())
	}
	if res := callContained(t, fsbTool(t, "Glob", taskDir), map[string]any{"pattern": "**/*.txt", "path": taskDir}, tc); res.IsError || !strings.Contains(res.Flatten(), "shared.txt") || !strings.Contains(res.Flatten(), "local.txt") {
		t.Fatalf("Glob over task/run dirs failed: %v", res.Flatten())
	}
	if res := callContained(t, fsbTool(t, "Grep", taskDir), map[string]any{"pattern": "TASK-BYTES", "path": taskDir, "output_mode": "content"}, tc); res.IsError || !strings.Contains(res.Flatten(), "TASK-BYTES") {
		t.Fatalf("Grep over task dir failed: %v", res.Flatten())
	}
}

func TestReadBoundaryRejectsOutsidePathsTraversalAndGlobEscapes(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	const marker = "PROTECTED-OUTSIDE-MARKER"
	secret := filepath.Join(outside, "secret.txt")
	fsbWrite(t, secret, marker)
	tc := &actool.ToolContext{WorkingDir: root}
	relEscape, err := filepath.Rel(root, secret)
	if err != nil {
		t.Fatal(err)
	}

	read := fsbTool(t, "Read")
	fsbDeniedNoLeak(t, read, map[string]any{"file_path": secret}, tc, marker)
	fsbDeniedNoLeak(t, read, map[string]any{"file_path": relEscape}, tc, marker)
	fsbDeniedNoLeak(t, read, map[string]any{"file_path": filepath.Join("..", "..", filepath.Base(outside), "secret.txt")}, tc, marker)

	ls := fsbTool(t, "LS")
	fsbDeniedNoLeak(t, ls, map[string]any{"path": outside}, tc, marker)
	fsbDeniedNoLeak(t, ls, map[string]any{"path": relEscape}, tc, marker)

	glob := fsbTool(t, "Glob")
	fsbDeniedNoLeak(t, glob, map[string]any{"pattern": "**/*.txt", "path": outside}, tc, marker)
	fsbDeniedNoLeak(t, glob, map[string]any{"pattern": "../**/*.txt"}, tc, marker)
	fsbDeniedNoLeak(t, glob, map[string]any{"pattern": filepath.Join(outside, "**", "*.txt")}, tc, marker)

	grep := fsbTool(t, "Grep")
	fsbDeniedNoLeak(t, grep, map[string]any{"pattern": "MARKER", "path": outside}, tc, marker)
	fsbDeniedNoLeak(t, grep, map[string]any{"pattern": "MARKER", "path": relEscape}, tc, marker)
}

func TestReadBoundaryRejectsCrossTaskReads(t *testing.T) {
	base := t.TempDir()
	taskA := filepath.Join(base, "tasks", "1")
	taskB := filepath.Join(base, "tasks", "2")
	fsbWrite(t, filepath.Join(taskA, "a.txt"), "A-BYTES")
	const marker = "B-TASK-SECRET"
	fsbWrite(t, filepath.Join(taskB, "b.txt"), marker)
	tc := &actool.ToolContext{WorkingDir: taskA}

	read := fsbTool(t, "Read", taskA)
	if res := callContained(t, read, map[string]any{"file_path": "a.txt"}, tc); res.IsError || !strings.Contains(res.Flatten(), "A-BYTES") {
		t.Fatalf("own task read failed: %v", res.Flatten())
	}
	fsbDeniedNoLeak(t, read, map[string]any{"file_path": filepath.Join(taskB, "b.txt")}, tc, marker)
	fsbDeniedNoLeak(t, read, map[string]any{"file_path": filepath.Join("..", "2", "b.txt")}, tc, marker)

	// Grep without a path must not recurse into a sibling task.
	grep := fsbTool(t, "Grep", taskA)
	res := callContained(t, grep, map[string]any{"pattern": "TASK-SECRET", "output_mode": "content"}, tc)
	if strings.Contains(res.Flatten(), marker) {
		t.Fatalf("grep leaked a sibling task's bytes: %q", res.Flatten())
	}
}

func TestReadBoundarySymlinkEscapeDenied(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	const marker = "SYMLINK-ESCAPE-MARKER"
	secret := filepath.Join(outside, "secret.txt")
	fsbWrite(t, secret, marker)
	if err := os.Symlink(secret, filepath.Join(root, "innocent.txt")); err != nil {
		t.Skipf("symlink creation unavailable on this platform: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "innocent-dir")); err != nil {
		t.Skipf("directory symlink creation unavailable on this platform: %v", err)
	}
	tc := &actool.ToolContext{WorkingDir: root}

	read := fsbTool(t, "Read")
	fsbDeniedNoLeak(t, read, map[string]any{"file_path": "innocent.txt"}, tc, marker)

	ls := fsbTool(t, "LS")
	fsbDeniedNoLeak(t, ls, map[string]any{"path": "innocent-dir"}, tc, marker)

	// Walking must not follow the escaping directory symlink, and reading the
	// escaping file symlink must be refused.
	glob := fsbTool(t, "Glob")
	res := callContained(t, glob, map[string]any{"pattern": "**/*.txt"}, tc)
	if strings.Contains(res.Flatten(), marker) || strings.Contains(res.Flatten(), secret) {
		t.Fatalf("glob leaked an escaping symlink: %q", res.Flatten())
	}
	grep := fsbTool(t, "Grep")
	res = callContained(t, grep, map[string]any{"pattern": "ESCAPE-MARKER", "output_mode": "content"}, tc)
	if strings.Contains(res.Flatten(), marker) {
		t.Fatalf("grep leaked an escaping symlink's bytes: %q", res.Flatten())
	}
}

func TestReadBoundaryDanglingSymlinkDenied(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "created.txt")
	if err := os.Symlink(target, filepath.Join(root, "dangling.txt")); err != nil {
		t.Skipf("symlink creation unavailable on this platform: %v", err)
	}
	tc := &actool.ToolContext{WorkingDir: root}
	fsbDeniedNoLeak(t, fsbTool(t, "Read"), map[string]any{"file_path": "dangling.txt"}, tc, "")
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("read through dangling symlink created the target: %v", err)
	}
	fsbDeniedNoLeak(t, fsbTool(t, "Write"), map[string]any{"file_path": "dangling.txt", "content": "PWNED"}, tc, "")
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("write through dangling symlink created the target: %v", err)
	}
}

func TestReadBoundaryDeniesSecretNamesAndHardLinkAliases(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	const secretMarker = "JWT-SECRET-MARKER"
	fsbWrite(t, filepath.Join(root, "jwt.key"), secretMarker)
	fsbWrite(t, filepath.Join(root, "notes.txt"), "ordinary bytes")
	const aliasMarker = "HARDLINK-ALIAS-MARKER"
	aliasTarget := filepath.Join(outside, "hidden.txt")
	fsbWrite(t, aliasTarget, aliasMarker)
	if err := os.Link(aliasTarget, filepath.Join(root, "innocent.txt")); err != nil {
		t.Logf("hard links unavailable here, alias sub-check skipped: %v", err)
	}
	tc := &actool.ToolContext{WorkingDir: root}

	read := fsbTool(t, "Read")
	fsbDeniedNoLeak(t, read, map[string]any{"file_path": "jwt.key"}, tc, secretMarker)
	if res := callContained(t, read, map[string]any{"file_path": "notes.txt"}, tc); res.IsError || !strings.Contains(res.Flatten(), "ordinary bytes") {
		t.Fatalf("ordinary read failed: %v", res.Flatten())
	}
	if _, err := os.Lstat(filepath.Join(root, "innocent.txt")); err == nil {
		fsbDeniedNoLeak(t, read, map[string]any{"file_path": "innocent.txt"}, tc, aliasMarker)
	}

	ls := fsbTool(t, "LS")
	res := callContained(t, ls, map[string]any{"path": "."}, tc)
	if res.IsError {
		t.Fatalf("LS failed: %v", res.Flatten())
	}
	if strings.Contains(res.Flatten(), "jwt.key") {
		t.Fatalf("LS listed a secret name: %q", res.Flatten())
	}

	glob := fsbTool(t, "Glob")
	res = callContained(t, glob, map[string]any{"pattern": "**/*"}, tc)
	if strings.Contains(res.Flatten(), "jwt.key") {
		t.Fatalf("Glob listed a secret name: %q", res.Flatten())
	}
	if strings.Contains(res.Flatten(), secretMarker) || strings.Contains(res.Flatten(), aliasMarker) {
		t.Fatalf("Glob leaked protected bytes: %q", res.Flatten())
	}

	grep := fsbTool(t, "Grep")
	for _, marker := range []string{secretMarker, aliasMarker} {
		res := callContained(t, grep, map[string]any{"pattern": regexpQuote(marker), "output_mode": "content"}, tc)
		if strings.Contains(res.Flatten(), marker) {
			t.Fatalf("Grep leaked %q: %q", marker, res.Flatten())
		}
	}
}

// regexpQuote keeps the marker literal without pulling regexp into this file's
// imports for only two call sites.
func regexpQuote(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`\.+*?()|[]{}^$`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// TestReadBoundaryValidationSwapCannotEscape deterministically swaps the path
// after fsReadTarget/fsWriteTarget has approved it. The rooted open is the
// enforcement point, so the swap must not read or write outside the root.
func TestReadBoundaryValidationSwapCannotEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	const marker = "SWAP-SECRET-MARKER"
	outsideFile := filepath.Join(outside, "outside.txt")
	fsbWrite(t, outsideFile, marker)
	insideFile := filepath.Join(root, "victim.txt")
	fsbWrite(t, insideFile, "inside bytes")
	tc := &actool.ToolContext{WorkingDir: root}

	rootDir, rel, err := fsReadTarget(tc, nil, "victim.txt")
	if err != nil {
		t.Fatalf("validate read: %v", err)
	}
	// Validate the write target too, before the swap: this is the TOCTOU
	// window being tested (validation approves, the path then changes).
	writeRoot, writeRel, err := fsWriteTarget(tc, "victim.txt")
	if err != nil {
		t.Fatalf("validate write: %v", err)
	}
	if err := os.Remove(insideFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, insideFile); err != nil {
		t.Skipf("symlink creation unavailable on this platform: %v", err)
	}
	r, err := os.OpenRoot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if data, _, err := fsRootedFile(r, rel); err == nil || strings.Contains(string(data), marker) {
		t.Fatalf("rooted read followed a swapped symlink: %q err=%v", data, err)
	}

	// Same swap for the write path: validation approved victim.txt, the file is
	// then replaced by a symlink to an outside target.
	w, err := os.OpenRoot(writeRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := fsRootedWrite(w, writeRel, []byte("PWNED")); err == nil {
		t.Fatalf("rooted write followed a swapped symlink")
	}
	if got, err := os.ReadFile(outsideFile); err != nil || string(got) != marker {
		t.Fatalf("outside file changed through a swapped symlink: %q err=%v", got, err)
	}
}

// TestReadBoundaryValidationSwapHardLinkCannotEscape covers the same window
// without needing symlink privileges.
func TestReadBoundaryValidationSwapHardLinkCannotEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	const marker = "HARDLINK-SWAP-MARKER"
	outsideFile := filepath.Join(outside, "outside.txt")
	fsbWrite(t, outsideFile, marker)
	insideFile := filepath.Join(root, "victim.txt")
	fsbWrite(t, insideFile, "inside bytes")
	tc := &actool.ToolContext{WorkingDir: root}

	if err := os.Remove(insideFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outsideFile, insideFile); err != nil {
		t.Skipf("hard links unavailable here: %v", err)
	}
	rootDir, rel, err := fsReadTarget(tc, nil, "victim.txt")
	if err != nil {
		t.Fatalf("validate read: %v", err)
	}
	r, err := os.OpenRoot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if data, _, err := fsRootedFile(r, rel); err == nil || strings.Contains(string(data), marker) {
		t.Fatalf("rooted read followed a swapped hard link: %q err=%v", data, err)
	}

	rootDir, rel, err = fsWriteTarget(tc, "victim.txt")
	if err != nil {
		t.Fatalf("validate write: %v", err)
	}
	w, err := os.OpenRoot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := fsRootedWrite(w, rel, []byte("PWNED")); err == nil {
		t.Fatalf("rooted write followed a swapped hard link")
	}
	if got, err := os.ReadFile(outsideFile); err != nil || string(got) != marker {
		t.Fatalf("outside file changed through a swapped hard link: %q err=%v", got, err)
	}
}

func TestReadBoundaryEmptyWorkingDirFailsClosed(t *testing.T) {
	outside := t.TempDir()
	const marker = "EMPTY-WORKDIR-MARKER"
	fsbWrite(t, filepath.Join(outside, "secret.txt"), marker)
	tc := &actool.ToolContext{WorkingDir: ""}
	read := fsbTool(t, "Read")
	fsbDeniedNoLeak(t, read, map[string]any{"file_path": filepath.Join(outside, "secret.txt")}, tc, marker)
	fsbDeniedNoLeak(t, read, map[string]any{"file_path": "secret.txt"}, tc, marker)
}

func TestReadBoundaryRootedToolInstalled(t *testing.T) {
	for _, tl := range ContainFileTools(actool.DefaultTools()) {
		switch tl.Name() {
		case "Read", "LS", "Glob", "Grep", "Write", "Edit", "MultiEdit":
			var inner actool.CoreTool
			if g, ok := tl.(fsSecretGuardTool); ok {
				inner = g.CoreTool
			} else if c, ok := tl.(fsContainedTool); ok {
				inner = c.CoreTool
			} else {
				t.Fatalf("%s is not wrapped by a file-tool guard", tl.Name())
			}
			if _, ok := inner.(fsRootedTool); !ok {
				t.Fatalf("%s does not use the rooted implementation", tl.Name())
			}
		}
	}
}

func TestReadBoundaryWriteAndEditStayInWorkingDir(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	const marker = "WRITE-ESCAPE-MARKER"
	target := filepath.Join(outside, "target.txt")
	fsbWrite(t, target, marker)
	tc := &actool.ToolContext{WorkingDir: root}

	write := fsbTool(t, "Write")
	fsbDeniedNoLeak(t, write, map[string]any{"file_path": target, "content": "PWNED"}, tc, marker)
	fsbDeniedNoLeak(t, write, map[string]any{"file_path": filepath.Join("..", "..", filepath.Base(outside), "target.txt"), "content": "PWNED"}, tc, marker)
	if got, err := os.ReadFile(target); err != nil || string(got) != marker {
		t.Fatalf("outside target changed: %q err=%v", got, err)
	}

	edit := fsbTool(t, "Edit")
	fsbDeniedNoLeak(t, edit, map[string]any{"file_path": target, "old_string": marker, "new_string": "PWNED"}, tc, marker)
	if got, err := os.ReadFile(target); err != nil || string(got) != marker {
		t.Fatalf("outside target changed by Edit: %q err=%v", got, err)
	}

	// A file inside an extra READ root is readable but must not be writable.
	readRoot := t.TempDir()
	readFile := filepath.Join(readRoot, "source.txt")
	fsbWrite(t, readFile, marker)
	editReadRoot := fsbTool(t, "Edit", readRoot)
	fsbDeniedNoLeak(t, editReadRoot, map[string]any{"file_path": readFile, "old_string": marker, "new_string": "PWNED"}, tc, marker)
	if got, err := os.ReadFile(readFile); err != nil || string(got) != marker {
		t.Fatalf("extra read root changed by Edit: %q err=%v", got, err)
	}
	writeReadRoot := fsbTool(t, "Write", readRoot)
	fsbDeniedNoLeak(t, writeReadRoot, map[string]any{"file_path": readFile, "content": "PWNED"}, tc, marker)
	if got, err := os.ReadFile(readFile); err != nil || string(got) != marker {
		t.Fatalf("extra read root changed by Write: %q err=%v", got, err)
	}
}

// TestReadBoundaryEditReadModifyWriteUsesOneHandle (Phase 2.2.4: atomic
// replacement variant; name retained for continuity) deterministically swaps
// the path between Edit's read and write. The complete result is rendered in
// memory; at commit time the destination must still be the inspected inode. A
// swap can at worst lose the edit; it can neither corrupt an unrelated file
// nor write to a renamed original after another file has taken its name.
func TestReadBoundaryEditReadModifyWriteUsesOneHandle(t *testing.T) {
	root := t.TempDir()
	victim := filepath.Join(root, "victim.txt")
	other := filepath.Join(root, "other.txt")
	moved := filepath.Join(root, "moved.txt")
	fsbWrite(t, victim, "VICTIM-CONTENT")
	fsbWrite(t, other, "OTHER-CONTENT")

	// Windows opens files without FILE_SHARE_DELETE, so an open file cannot be
	// renamed there; the swap window this test exercises exists on Unix only.
	probe := filepath.Join(root, "probe.txt")
	fsbWrite(t, probe, "probe")
	pf, err := os.OpenFile(probe, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	swapErr := os.Rename(probe, probe+".moved")
	pf.Close()
	if swapErr != nil {
		t.Skipf("open files cannot be renamed on this platform: %v", swapErr)
	}

	tc := &actool.ToolContext{WorkingDir: root}
	rootDir, rel, err := fsEditTarget(tc, "victim.txt")
	if err != nil {
		t.Fatalf("edit target: %v", err)
	}
	r, err := os.OpenRoot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	err = fsRootedReadModify(r, rel, func(data []byte) ([]byte, error) {
		if string(data) != "VICTIM-CONTENT" {
			t.Fatalf("handle read %q, want the approved file", data)
		}
		if err := os.Rename(victim, moved); err != nil {
			return nil, fmt.Errorf("swap victim: %w", err)
		}
		if err := os.Rename(other, victim); err != nil {
			return nil, fmt.Errorf("swap replacement: %w", err)
		}
		return []byte("EDITED-CONTENT"), nil
	})
	if err == nil {
		t.Fatalf("read-modify-write accepted a swapped destination")
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != "OTHER-CONTENT" {
		t.Fatalf("replacement file was overwritten: %q err=%v", got, err)
	}
	if got, err := os.ReadFile(moved); err != nil || string(got) != "VICTIM-CONTENT" {
		t.Fatalf("original inode changed despite the swap: %q err=%v", got, err)
	}
}
