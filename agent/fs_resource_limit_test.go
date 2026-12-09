package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// Phase 2.2.2 - bounded filesystem operations. Each test lowers one limit with
// a small fixture, asserts the explicit truncation notice, and asserts that the
// data beyond the limit is absent (a partial result is never presented as a
// complete one).

func setLimit[T int | int64](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func TestReadLimitTruncatesLargeFile(t *testing.T) {
	root := t.TempDir()
	fsbWrite(t, filepath.Join(root, "big.txt"), "FIRST-LINE\n"+strings.Repeat("b", 4000)+"\nLAST-LINE\n")
	setLimit(t, &fsReadMaxFileBytes, 100)
	tc := &actool.ToolContext{WorkingDir: root}
	read := fsbTool(t, "Read")

	out := callContained(t, read, map[string]any{"file_path": "big.txt"}, tc).Flatten()
	if !strings.Contains(out, "FIRST-LINE") {
		t.Fatalf("first line missing: %q", out)
	}
	if !strings.Contains(out, "truncated at 100 bytes") {
		t.Fatalf("no truncation notice: %q", out)
	}
	if strings.Contains(out, "LAST-LINE") {
		t.Fatalf("bytes beyond the limit were returned: %q", out)
	}

	// Offset past the read limit must still report the limit, not a silent
	// "no lines in range" complete answer.
	out = callContained(t, read, map[string]any{"file_path": "big.txt", "offset": 500}, tc).Flatten()
	if !strings.Contains(out, "truncated at 100 bytes") {
		t.Fatalf("offset beyond limit lost the truncation notice: %q", out)
	}

	// A small file is unaffected.
	fsbWrite(t, filepath.Join(root, "small.txt"), "SMALL-OK\n")
	if out := callContained(t, read, map[string]any{"file_path": "small.txt"}, tc).Flatten(); !strings.Contains(out, "SMALL-OK") || strings.Contains(out, "truncated") {
		t.Fatalf("small read changed: %q", out)
	}
}

func TestGrepAggregateScanLimit(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 4; i++ {
		fsbWrite(t, filepath.Join(root, fmt.Sprintf("f%d.txt", i)), "NEEDLE-"+strings.Repeat("x", 40)+"\n")
	}
	setLimit(t, &fsGrepMaxScanBytes, 50) // only the first file fits
	tc := &actool.ToolContext{WorkingDir: root}
	out := callContained(t, fsbTool(t, "Grep"), map[string]any{"pattern": "NEEDLE", "output_mode": "content"}, tc).Flatten()
	if !strings.Contains(out, "grep stopped at scan limit 50 bytes") {
		t.Fatalf("no scan-limit notice: %q", out)
	}
	if n := strings.Count(out, "NEEDLE"); n != 1 {
		t.Fatalf("scanned beyond the aggregate budget: %d matches in %q", n, out)
	}
}

func TestGrepFileAndResultLimits(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 5; i++ {
		fsbWrite(t, filepath.Join(root, fmt.Sprintf("f%d.txt", i)), "MATCH-ME\n")
	}
	tc := &actool.ToolContext{WorkingDir: root}

	setLimit(t, &fsGrepMaxFiles, 2)
	out := callContained(t, fsbTool(t, "Grep"), map[string]any{"pattern": "MATCH-ME"}, tc).Flatten()
	if !strings.Contains(out, "grep stopped at file limit 2") {
		t.Fatalf("no file-limit notice: %q", out)
	}

	setLimit(t, &fsGrepMaxFiles, 20000)
	setLimit(t, &fsGrepMaxResults, 2)
	out = callContained(t, fsbTool(t, "Grep"), map[string]any{"pattern": "MATCH-ME"}, tc).Flatten()
	if !strings.Contains(out, "grep stopped at result limit 2") {
		t.Fatalf("no result-limit notice: %q", out)
	}
	if n := countResultLines(out); n > 2 {
		t.Fatalf("%d results despite the limit: %q", n, out)
	}
}

func TestGlobEntryAndResultLimits(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 10; i++ {
		fsbWrite(t, filepath.Join(root, fmt.Sprintf("f%d.txt", i)), "x")
	}
	tc := &actool.ToolContext{WorkingDir: root}

	setLimit(t, &fsGlobMaxEntries, 5)
	out := callContained(t, fsbTool(t, "Glob"), map[string]any{"pattern": "**/*.txt"}, tc).Flatten()
	if !strings.Contains(out, "glob stopped at entry limit 5") {
		t.Fatalf("no entry-limit notice: %q", out)
	}

	setLimit(t, &fsGlobMaxEntries, 50000)
	setLimit(t, &fsGlobMaxResults, 2)
	out = callContained(t, fsbTool(t, "Glob"), map[string]any{"pattern": "**/*.txt"}, tc).Flatten()
	if !strings.Contains(out, "glob stopped at result limit 2") {
		t.Fatalf("no result-limit notice: %q", out)
	}
	if n := countResultLines(out); n > 2 {
		t.Fatalf("%d results despite the limit: %q", n, out)
	}
}

// countResultLines counts output lines that are file paths (not notices).
func countResultLines(out string) int {
	n := 0
	for _, ln := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.HasSuffix(strings.TrimSpace(ln), ".txt") {
			n++
		}
	}
	return n
}

func TestLSAndOutputLimits(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 6; i++ {
		fsbWrite(t, filepath.Join(root, fmt.Sprintf("f%d.txt", i)), "x")
	}
	tc := &actool.ToolContext{WorkingDir: root}

	setLimit(t, &fsLSMaxEntries, 3)
	out := callContained(t, fsbTool(t, "LS"), map[string]any{"path": "."}, tc).Flatten()
	if !strings.Contains(out, "listing truncated at 3 entries") {
		t.Fatalf("no LS truncation notice: %q", out)
	}

	setLimit(t, &fsLSMaxEntries, 10000)
	setLimit(t, &fsToolMaxOutputBytes, 60)
	out = callContained(t, fsbTool(t, "LS"), map[string]any{"path": "."}, tc).Flatten()
	if !strings.Contains(out, "output truncated at limit") {
		t.Fatalf("no output-limit notice: %q", out)
	}
	if len(out) > 200 {
		t.Fatalf("output not bounded: %d bytes", len(out))
	}
}

func TestGrepAndGlobRespectCancellation(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 5; i++ {
		fsbWrite(t, filepath.Join(root, fmt.Sprintf("f%d.txt", i)), "x")
	}
	tc := &actool.ToolContext{WorkingDir: root}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	for _, name := range []string{"Grep", "Glob"} {
		in, _ := json.Marshal(map[string]any{"pattern": "x"})
		res, err := fsbTool(t, name).Call(ctx, in, tc)
		if err != nil {
			t.Fatalf("%s Call: %v", name, err)
		}
		if !res.IsError || !strings.Contains(res.Flatten(), "canceled") {
			t.Fatalf("%s did not report cancellation: %+v", name, res)
		}
	}
}

func TestSmallOperationsRemainComplete(t *testing.T) {
	root := t.TempDir()
	fsbWrite(t, filepath.Join(root, "a.txt"), "ALPHA-BYTES\n")
	fsbWrite(t, filepath.Join(root, "sub", "b.txt"), "BETA-BYTES\n")
	tc := &actool.ToolContext{WorkingDir: root}

	checks := []struct {
		tool string
		in   map[string]any
		want string
	}{
		{"Read", map[string]any{"file_path": "a.txt"}, "ALPHA-BYTES"},
		{"LS", map[string]any{"path": "."}, "a.txt"},
		{"Glob", map[string]any{"pattern": "**/*.txt"}, "b.txt"},
		{"Grep", map[string]any{"pattern": "BETA-BYTES", "output_mode": "content"}, "BETA-BYTES"},
	}
	for _, c := range checks {
		out := callContained(t, fsbTool(t, c.tool), c.in, tc).Flatten()
		if !strings.Contains(out, c.want) {
			t.Fatalf("%s missing %q: %q", c.tool, c.want, out)
		}
		if strings.Contains(out, "truncated") || strings.Contains(out, "limit") {
			t.Fatalf("%s reported a limit on a small fixture: %q", c.tool, out)
		}
	}
}
