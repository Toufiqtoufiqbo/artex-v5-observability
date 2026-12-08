package agent

import (
	"os"
	"path/filepath"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// Phase 2.2.3 - the write boundary must fail closed. A missing per-run
// WorkingDir may never fall back to Norma's unrestricted implementation, and no
// read root may authorize a write. These tests drive the tools actually
// installed by ContainFileTools.

const writeBoundaryOriginal = "ORIGINAL-CONTENT"

type writeOp struct {
	name string
	in   func(path string) map[string]any
}

var writeOps = []writeOp{
	{"Write", func(p string) map[string]any { return map[string]any{"file_path": p, "content": "PWNED"} }},
	{"Edit", func(p string) map[string]any {
		return map[string]any{"file_path": p, "old_string": writeBoundaryOriginal, "new_string": "PWNED"}
	}},
	{"MultiEdit", func(p string) map[string]any {
		return map[string]any{"file_path": p, "edits": []map[string]any{{"old_string": writeBoundaryOriginal, "new_string": "PWNED"}}}
	}},
}

func assertWriteRefusedUnchanged(t *testing.T, op writeOp, in map[string]any, tc *actool.ToolContext, target string) {
	t.Helper()
	res := callContained(t, fsbTool(t, op.name), in, tc)
	if !res.IsError {
		t.Fatalf("%s must be refused, got %q", op.name, res.Flatten())
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != writeBoundaryOriginal {
		t.Fatalf("%s modified %s: %q err=%v", op.name, target, got, err)
	}
}

func TestWriteToolsFailClosedWithoutWorkingDir(t *testing.T) {
	outside := t.TempDir()
	target := filepath.Join(outside, "target.txt")
	fsbWrite(t, target, writeBoundaryOriginal)

	contexts := []struct {
		name string
		tc   *actool.ToolContext
	}{
		{"nil-context", nil},
		{"empty-working-dir", &actool.ToolContext{WorkingDir: ""}},
		{"whitespace-working-dir", &actool.ToolContext{WorkingDir: "   "}},
	}
	for _, op := range writeOps {
		for _, c := range contexts {
			t.Run(op.name+"/"+c.name, func(t *testing.T) {
				assertWriteRefusedUnchanged(t, op, op.in(target), c.tc, target)
			})
		}
	}
}

func TestWriteToolsRefuseReadRootsWithoutWorkingDir(t *testing.T) {
	readRoot := t.TempDir()
	target := filepath.Join(readRoot, "target.txt")
	fsbWrite(t, target, writeBoundaryOriginal)

	t.Run("operator-root", func(t *testing.T) {
		SetOperatorReadRoots([]string{readRoot})
		t.Cleanup(func() { SetOperatorReadRoots(nil) })
		for _, op := range writeOps {
			assertWriteRefusedUnchanged(t, op, op.in(target), &actool.ToolContext{}, target)
		}
	})
	t.Run("skill-root", func(t *testing.T) {
		SetSkillReadRoot(readRoot)
		t.Cleanup(func() { SetSkillReadRoot("") })
		for _, op := range writeOps {
			assertWriteRefusedUnchanged(t, op, op.in(target), &actool.ToolContext{WorkingDir: " "}, target)
		}
	})
}

func TestWriteToolsRefusePathsOutsideWorkingDir(t *testing.T) {
	work := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "target.txt")
	fsbWrite(t, target, writeBoundaryOriginal)
	tc := &actool.ToolContext{WorkingDir: work}
	for _, op := range writeOps {
		assertWriteRefusedUnchanged(t, op, op.in(target), tc, target)
	}
}

func TestWriteToolsRefuseReadRootTargetsWhenWorkingDirExists(t *testing.T) {
	work := t.TempDir()
	readRoot := t.TempDir()
	target := filepath.Join(readRoot, "target.txt")
	fsbWrite(t, target, writeBoundaryOriginal)
	SetOperatorReadRoots([]string{readRoot})
	t.Cleanup(func() { SetOperatorReadRoots(nil) })
	tc := &actool.ToolContext{WorkingDir: work}
	for _, op := range writeOps {
		assertWriteRefusedUnchanged(t, op, op.in(target), tc, target)
	}
}

func TestWriteToolsStillWorkInsideWorkingDir(t *testing.T) {
	root := t.TempDir()
	tc := &actool.ToolContext{WorkingDir: root}
	path := filepath.Join(root, "file.txt")

	if res := callContained(t, fsbTool(t, "Write"), map[string]any{"file_path": path, "content": "alpha"}, tc); res.IsError {
		t.Fatalf("Write inside WorkingDir failed: %v", res.Flatten())
	}
	if res := callContained(t, fsbTool(t, "Edit"), map[string]any{"file_path": path, "old_string": "alpha", "new_string": "beta"}, tc); res.IsError {
		t.Fatalf("Edit inside WorkingDir failed: %v", res.Flatten())
	}
	res := callContained(t, fsbTool(t, "MultiEdit"), map[string]any{"file_path": path, "edits": []map[string]any{
		{"old_string": "beta", "new_string": "gamma"},
		{"old_string": "gamma", "new_string": "delta"},
	}}, tc)
	if res.IsError {
		t.Fatalf("MultiEdit inside WorkingDir failed: %v", res.Flatten())
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "delta" {
		t.Fatalf("final content = %q err=%v, want delta", got, err)
	}
}

func TestWriteToolsNeverCreateTargetWhenRefused(t *testing.T) {
	for _, tc := range []*actool.ToolContext{nil, {WorkingDir: ""}, {WorkingDir: "  "}} {
		target := filepath.Join(t.TempDir(), "never-created.txt")
		res := callContained(t, fsbTool(t, "Write"), map[string]any{"file_path": target, "content": "PWNED"}, tc)
		if !res.IsError {
			t.Fatalf("Write must be refused: %q", res.Flatten())
		}
		if _, err := os.Stat(target); !os.IsNotExist(err) {
			t.Fatalf("refused Write created %s: %v", target, err)
		}
	}
}
