package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// Phase 2.2.3 - Edit/MultiEdit are bounded on both the input file and the
// resulting content. A rejected operation must leave the file byte-for-byte
// unchanged: nothing is truncated before both checks pass.
//
// These tests lower the package limit through setLimit (fs_resource_limit_test.go);
// agent tests run sequentially, so the shared var is restored by t.Cleanup
// before the next test starts.

func editLimitFixture(t *testing.T, content string) (string, *actool.ToolContext) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "target.txt")
	fsbWrite(t, path, content)
	return path, &actool.ToolContext{WorkingDir: root}
}

func readExact(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestEditInputSizeLimit(t *testing.T) {
	setLimit(t, &fsEditMaxFileBytes, 100)

	// Exactly at the limit, with a same-size replacement: allowed.
	atLimit := "OLD" + strings.Repeat("x", 97)
	path, tc := editLimitFixture(t, atLimit)
	res := callContained(t, fsbTool(t, "Edit"), map[string]any{"file_path": "target.txt", "old_string": "OLD", "new_string": "NEW"}, tc)
	if res.IsError {
		t.Fatalf("edit at the limit was refused: %v", res.Flatten())
	}
	if got := readExact(t, path); got != "NEW"+strings.Repeat("x", 97) {
		t.Fatalf("edit at the limit produced %q", got)
	}

	// One byte above: refused before any write.
	above := "OLD" + strings.Repeat("x", 98)
	path, tc = editLimitFixture(t, above)
	res = callContained(t, fsbTool(t, "Edit"), map[string]any{"file_path": "target.txt", "old_string": "OLD", "new_string": "NEW"}, tc)
	if !res.IsError || !strings.Contains(res.Flatten(), "original file exceeds") {
		t.Fatalf("edit above the limit: %v", res.Flatten())
	}
	if got := readExact(t, path); got != above {
		t.Fatalf("rejected edit changed the file: %d bytes", len(got))
	}
}

func TestMultiEditInputSizeLimit(t *testing.T) {
	setLimit(t, &fsEditMaxFileBytes, 100)
	above := "OLD" + strings.Repeat("x", 98)
	path, tc := editLimitFixture(t, above)
	res := callContained(t, fsbTool(t, "MultiEdit"), map[string]any{"file_path": "target.txt", "edits": []map[string]any{
		{"old_string": "OLD", "new_string": "NEW"},
	}}, tc)
	if !res.IsError || !strings.Contains(res.Flatten(), "original file exceeds") {
		t.Fatalf("multi-edit above the limit: %v", res.Flatten())
	}
	if got := readExact(t, path); got != above {
		t.Fatalf("rejected multi-edit changed the file: %d bytes", len(got))
	}
}

func TestEditResultSizeLimit(t *testing.T) {
	setLimit(t, &fsEditMaxFileBytes, 100)
	original := "OLD" + strings.Repeat("x", 97)
	path, tc := editLimitFixture(t, original)
	res := callContained(t, fsbTool(t, "Edit"), map[string]any{"file_path": "target.txt", "old_string": "OLD", "new_string": "FOUR"}, tc)
	if !res.IsError || !strings.Contains(res.Flatten(), "resulting content would exceed") {
		t.Fatalf("oversized edit result: %v", res.Flatten())
	}
	if got := readExact(t, path); got != original {
		t.Fatalf("rejected edit truncated or changed the file: %q", got)
	}
}

func TestMultiEditResultSizeLimit(t *testing.T) {
	setLimit(t, &fsEditMaxFileBytes, 100)
	original := "OLD" + strings.Repeat("x", 97)
	path, tc := editLimitFixture(t, original)
	res := callContained(t, fsbTool(t, "MultiEdit"), map[string]any{"file_path": "target.txt", "edits": []map[string]any{
		{"old_string": "x", "new_string": "yy", "replace_all": true},
	}}, tc)
	if !res.IsError || !strings.Contains(res.Flatten(), "resulting content would exceed") {
		t.Fatalf("oversized multi-edit result: %v", res.Flatten())
	}
	if got := readExact(t, path); got != original {
		t.Fatalf("rejected multi-edit truncated or changed the file: %d bytes", len(got))
	}
}

func TestEditShrinksFileWithinLimit(t *testing.T) {
	setLimit(t, &fsEditMaxFileBytes, 100)
	original := "LONG-TOKEN" + strings.Repeat("y", 90)
	path, tc := editLimitFixture(t, original)
	res := callContained(t, fsbTool(t, "Edit"), map[string]any{"file_path": "target.txt", "old_string": "LONG-TOKEN", "new_string": "S"}, tc)
	if res.IsError {
		t.Fatalf("shrinking edit refused: %v", res.Flatten())
	}
	if got, want := readExact(t, path), "S"+strings.Repeat("y", 90); got != want {
		t.Fatalf("shrinking edit = %q, want %q", got, want)
	}
}

func TestEditAndMultiEditNormalOperations(t *testing.T) {
	path, tc := editLimitFixture(t, "hello OLD world")
	if res := callContained(t, fsbTool(t, "Edit"), map[string]any{"file_path": "target.txt", "old_string": "OLD", "new_string": "NEW"}, tc); res.IsError {
		t.Fatalf("normal edit failed: %v", res.Flatten())
	}
	res := callContained(t, fsbTool(t, "MultiEdit"), map[string]any{"file_path": "target.txt", "edits": []map[string]any{
		{"old_string": "NEW", "new_string": "brave"},
		{"old_string": "world", "new_string": "earth"},
	}}, tc)
	if res.IsError {
		t.Fatalf("normal multi-edit failed: %v", res.Flatten())
	}
	if got := readExact(t, path); got != "hello brave earth" {
		t.Fatalf("normal edits produced %q", got)
	}

	// Uniqueness and replace_all semantics are preserved.
	path, tc = editLimitFixture(t, "dup dup dup")
	res = callContained(t, fsbTool(t, "Edit"), map[string]any{"file_path": "target.txt", "old_string": "dup", "new_string": "x"}, tc)
	if !res.IsError || !strings.Contains(res.Flatten(), "not unique") {
		t.Fatalf("non-unique edit must be refused: %v", res.Flatten())
	}
	res = callContained(t, fsbTool(t, "Edit"), map[string]any{"file_path": "target.txt", "old_string": "dup", "new_string": "x", "replace_all": true}, tc)
	if res.IsError {
		t.Fatalf("replace_all edit failed: %v", res.Flatten())
	}
	if got := readExact(t, path); got != "x x x" {
		t.Fatalf("replace_all produced %q", got)
	}
}

func TestEditHardLinkRefusedOnHandle(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	outPath := filepath.Join(outside, "outside.txt")
	fsbWrite(t, outPath, "OUTSIDE-CONTENT")
	if err := os.Link(outPath, filepath.Join(root, "inside.txt")); err != nil {
		t.Skipf("hard links unavailable here: %v", err)
	}
	tc := &actool.ToolContext{WorkingDir: root}
	res := callContained(t, fsbTool(t, "Edit"), map[string]any{"file_path": "inside.txt", "old_string": "OUTSIDE", "new_string": "PWNED"}, tc)
	if !res.IsError || !strings.Contains(res.Flatten(), "hard link") {
		t.Fatalf("edit through a hard link must be refused: %v", res.Flatten())
	}
	if got := readExact(t, outPath); got != "OUTSIDE-CONTENT" {
		t.Fatalf("outside file changed through a hard link: %q", got)
	}
}
