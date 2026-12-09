package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// VIII.5 Gate B — filesystem write-path containment tests (agent package,
// local temp dirs only).

func callContained(t *testing.T, tool actool.CoreTool, in map[string]any, tc *actool.ToolContext) actool.Result {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tool.Call(context.Background(), b, tc)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	return res
}

func TestFsContainmentWriteBlocksRelativeEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	rel, err := filepath.Rel(root, filepath.Join(outside, "evil.txt"))
	if err != nil || filepath.IsAbs(rel) {
		t.Fatalf("rel=%v err=%v", rel, err)
	}
	res := callContained(t, fsContainedTool{actool.NewWrite()}, map[string]any{"file_path": rel, "content": "x"}, &actool.ToolContext{WorkingDir: root})
	if !res.IsError || !strings.Contains(res.Flatten(), "escapes working directory") {
		t.Fatalf("relative write escape must be rejected, res=%+v", res)
	}
	if _, err := os.Stat(filepath.Join(outside, "evil.txt")); !os.IsNotExist(err) {
		t.Fatal("escaped file was written")
	}
}

func TestFsContainmentWriteBlocksAbsoluteEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "evil.txt")
	res := callContained(t, fsContainedTool{actool.NewWrite()}, map[string]any{"file_path": target, "content": "x"}, &actool.ToolContext{WorkingDir: root})
	if !res.IsError || !strings.Contains(res.Flatten(), "escapes working directory") {
		t.Fatalf("absolute write escape must be rejected, res=%+v", res)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("escaped file was written")
	}
}

func TestFsContainmentWriteAllowsInsidePaths(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(root, "sub", "ok.txt")
	tc := &actool.ToolContext{WorkingDir: root}
	for _, p := range []string{"new.txt", "sub/ok.txt", inside} {
		res := callContained(t, fsContainedTool{actool.NewWrite()}, map[string]any{"file_path": p, "content": "x"}, tc)
		if res.IsError {
			t.Fatalf("inside write %q must be allowed: %v", p, res.Flatten())
		}
	}
}

// Phase 2.2 — a hard link inside the workspace references the *same inode* as
// a file outside it. Lexical/symlink containment sees only an inside path,
// and an in-place write (truncate) would modify the outside file. The write
// tools must refuse to write through a multiply-linked target.
func TestFsContainmentWriteBlocksHardLinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("ORIGINAL"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.txt")
	if err := os.Link(secret, link); err != nil {
		t.Skipf("hard links unavailable here: %v", err)
	}
	tc := &actool.ToolContext{WorkingDir: root}

	res := callContained(t, fsContainedTool{actool.NewEdit()}, map[string]any{
		"file_path": "link.txt", "old_string": "ORIGINAL", "new_string": "PWNED",
	}, tc)
	if !res.IsError || !strings.Contains(res.Flatten(), "hard link") {
		t.Fatalf("edit through a hard link must be rejected, res=%+v", res)
	}
	got, err := os.ReadFile(secret)
	if err != nil || string(got) != "ORIGINAL" {
		t.Fatalf("outside file modified through hard link: %q err=%v", got, err)
	}
}

// Phase 2.2 follow-up: a *dangling* symlink defeats EvalSymlinks, so the
// containment check falls back to the lexical inside path while the write tool
// would follow the link and create the target outside the workspace.
func TestFsContainmentWriteRejectsDanglingSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "created.txt")
	if err := os.Symlink(target, filepath.Join(root, "escape.txt")); err != nil {
		t.Skipf("symlink creation unavailable on this platform: %v", err)
	}
	res := callContained(t, fsContainedTool{actool.NewWrite()}, map[string]any{
		"file_path": "escape.txt", "content": "PWNED",
	}, &actool.ToolContext{WorkingDir: root})
	if !res.IsError || !strings.Contains(res.Flatten(), "dangling symlink") {
		t.Fatalf("write through a dangling symlink must be rejected, res=%+v", res)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("outside target created through dangling symlink: %v", err)
	}
}

// The dangling-link rejection must stay narrow: a resolvable symlink whose
// target is inside the workspace keeps working for writes.
func TestFsContainmentWriteAllowsResolvableSymlinkInside(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "real.txt")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "link.txt")); err != nil {
		t.Skipf("symlink creation unavailable on this platform: %v", err)
	}
	res := callContained(t, fsContainedTool{actool.NewWrite()}, map[string]any{
		"file_path": "link.txt", "content": "new",
	}, &actool.ToolContext{WorkingDir: root})
	if res.IsError {
		t.Fatalf("resolvable inside symlink must stay writable: %v", res.Flatten())
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "new" {
		t.Fatalf("symlink target = %q (%v), want %q", got, err, "new")
	}
}

func TestFsContainmentAllowsEmptyWorkingDir(t *testing.T) {
	outside := t.TempDir()
	target := filepath.Join(outside, "anywhere.txt")
	res := callContained(t, fsContainedTool{actool.NewWrite()}, map[string]any{"file_path": target, "content": "x"}, &actool.ToolContext{WorkingDir: ""})
	if res.IsError {
		t.Fatalf("empty WorkingDir must preserve legacy writes: %v", res.Flatten())
	}
}

func TestContainFileToolsWrapsWriteTools(t *testing.T) {
	surfaces := ContainFileTools(actool.DefaultTools())
	for _, tl := range surfaces {
		switch tl.Name() {
		case "Write", "Edit", "MultiEdit":
			if _, ok := tl.(fsContainedTool); !ok {
				t.Errorf("surface tool %q must be the containment wrapper", tl.Name())
			}
		case "Read":
			if _, ok := tl.(fsSecretGuardTool); !ok {
				t.Error("Read must carry the secret-file guard")
			}
		}
	}
}

func TestSecretFileReadDenied(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"jwt.key", ".env", filepath.Join("pgdata", "postgresql.conf")} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("SECRET"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "notes.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}

	var read actool.CoreTool
	for _, tl := range ContainFileTools(actool.DefaultTools()) {
		if tl.Name() == "Read" {
			read = tl
			break
		}
	}
	if read == nil {
		t.Skip("Read tool not present in default surface")
	}
	tc := &actool.ToolContext{WorkingDir: root}
	for _, name := range []string{"jwt.key", ".env", filepath.Join("pgdata", "postgresql.conf")} {
		res := callContained(t, read, map[string]any{"file_path": name}, tc)
		if !res.IsError || !strings.Contains(res.Flatten(), "secret file access denied") {
			t.Fatalf("reading %q must be denied: %+v", name, res)
		}
	}
	if res := callContained(t, read, map[string]any{"file_path": "notes.txt"}, tc); res.IsError {
		t.Fatalf("ordinary read must stay allowed: %v", res.Flatten())
	}
}

func TestFsContainmentEditBlocksEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(target, []byte("TOP-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(root, target)
	if err != nil || filepath.IsAbs(rel) {
		t.Fatalf("rel=%v err=%v", rel, err)
	}
	res := callContained(t, fsContainedTool{actool.NewEdit()}, map[string]any{"file_path": rel, "old_string": "TOP-SECRET", "new_string": "X"}, &actool.ToolContext{WorkingDir: root})
	if !res.IsError || !strings.Contains(res.Flatten(), "escapes working directory") {
		t.Fatalf("edit escape must be rejected, res=%+v", res)
	}
}
