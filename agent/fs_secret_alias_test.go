package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// Phase 2.2.2 - secret-classification boundary under symlink aliases.
//
// The policy is name-based: a path must not become readable merely because a
// protected directory or file is reached through a different symlink spelling.
// These tests exercise the tools actually installed by ContainFileTools.

func aliasSymlink(t *testing.T, oldname, newname string) {
	t.Helper()
	if err := os.Symlink(oldname, newname); err != nil {
		t.Skipf("symlink creation unavailable on this platform: %v", err)
	}
}

func protectedFixture(t *testing.T) (root, pgdata, marker string) {
	t.Helper()
	root = t.TempDir()
	pgdata = filepath.Join(root, "pgdata")
	marker = "PGDATA-PROTECTED-MARKER"
	fsbWrite(t, filepath.Join(pgdata, "protected.db"), marker)
	fsbWrite(t, filepath.Join(pgdata, "nested", "deep.db"), marker+"-DEEP")
	return root, pgdata, marker
}

func assertNoMarker(t *testing.T, res actool.Result, markers ...string) {
	t.Helper()
	out := res.Flatten()
	for _, m := range markers {
		if strings.Contains(out, m) {
			t.Fatalf("protected bytes leaked into tool output: %q", out)
		}
	}
}

func TestSecretAliasIntermediateSymlinkCannotRead(t *testing.T) {
	root, pgdata, marker := protectedFixture(t)
	aliasSymlink(t, filepath.Base(pgdata), filepath.Join(root, "friendly"))
	tc := &actool.ToolContext{WorkingDir: root}

	read := fsbTool(t, "Read")
	for _, req := range []string{
		filepath.Join("friendly", "protected.db"),
		filepath.Join(root, "friendly", "protected.db"),
		filepath.Join("friendly", "nested", "deep.db"),
	} {
		res := callContained(t, read, map[string]any{"file_path": req}, tc)
		assertNoMarker(t, res, marker)
	}

	grep := fsbTool(t, "Grep")
	for _, in := range []map[string]any{
		{"pattern": "PGDATA-PROTECTED", "path": "friendly", "output_mode": "content"},
		{"pattern": "PGDATA-PROTECTED", "path": filepath.Join(root, "friendly"), "output_mode": "content"},
		{"pattern": "PGDATA-PROTECTED", "output_mode": "content"},
	} {
		res := callContained(t, grep, in, tc)
		assertNoMarker(t, res, marker)
	}

	ls := fsbTool(t, "LS")
	res := callContained(t, ls, map[string]any{"path": "friendly"}, tc)
	if strings.Contains(res.Flatten(), "protected.db") {
		t.Fatalf("LS through an alias listed a protected directory: %q", res.Flatten())
	}

	glob := fsbTool(t, "Glob")
	res = callContained(t, glob, map[string]any{"pattern": "**/*", "path": "friendly"}, tc)
	if strings.Contains(res.Flatten(), "protected.db") {
		t.Fatalf("Glob through an alias listed a protected directory: %q", res.Flatten())
	}
}

func TestSecretAliasNestedIntermediateSymlink(t *testing.T) {
	root, pgdata, marker := protectedFixture(t)
	aliasSymlink(t, filepath.Base(pgdata), filepath.Join(root, "middle"))
	aliasSymlink(t, "middle", filepath.Join(root, "friendly"))
	tc := &actool.ToolContext{WorkingDir: root}

	assertNoMarker(t, callContained(t, fsbTool(t, "Read"), map[string]any{"file_path": filepath.Join("friendly", "protected.db")}, tc), marker)
	assertNoMarker(t, callContained(t, fsbTool(t, "Grep"), map[string]any{"pattern": "PGDATA-PROTECTED", "path": "friendly", "output_mode": "content"}, tc), marker)
	if out := callContained(t, fsbTool(t, "LS"), map[string]any{"path": "friendly"}, tc).Flatten(); strings.Contains(out, "protected.db") {
		t.Fatalf("LS through a nested alias listed a protected directory: %q", out)
	}
}

func TestSecretAliasToDirectoryHoldingSecretFiles(t *testing.T) {
	root := t.TempDir()
	markers := map[string]string{
		filepath.Join("envdir", ".env"):        "ENV-MARKER",
		filepath.Join("envdir", ".env.local"):  "ENV-LOCAL-MARKER",
		filepath.Join("keydir", "jwt.key"):     "JWT-MARKER",
		filepath.Join("cfgdir", "config.json"): "CFG-MARKER",
	}
	for p, m := range markers {
		fsbWrite(t, filepath.Join(root, p), m)
	}
	aliasSymlink(t, "envdir", filepath.Join(root, "env-alias"))
	aliasSymlink(t, "keydir", filepath.Join(root, "key-alias"))
	aliasSymlink(t, "cfgdir", filepath.Join(root, "cfg-alias"))
	tc := &actool.ToolContext{WorkingDir: root}

	read := fsbTool(t, "Read")
	cases := []struct{ req, marker string }{
		{filepath.Join("env-alias", ".env"), "ENV-MARKER"},
		{filepath.Join("env-alias", ".env.local"), "ENV-LOCAL-MARKER"},
		{filepath.Join("key-alias", "jwt.key"), "JWT-MARKER"},
		{filepath.Join("cfg-alias", "config.json"), "CFG-MARKER"},
	}
	for _, c := range cases {
		assertNoMarker(t, callContained(t, read, map[string]any{"file_path": c.req}, tc), c.marker)
	}
	// Grep must not reach them either, whether it starts at the alias or walks
	// the whole workspace.
	grep := fsbTool(t, "Grep")
	for _, in := range []map[string]any{
		{"pattern": "ENV-MARKER|ENV-LOCAL-MARKER", "path": "env-alias", "output_mode": "content"},
		{"pattern": "JWT-MARKER", "path": "key-alias", "output_mode": "content"},
		{"pattern": "CFG-MARKER", "path": "cfg-alias", "output_mode": "content"},
		{"pattern": "ENV-MARKER|JWT-MARKER|CFG-MARKER", "output_mode": "content"},
	} {
		assertNoMarker(t, callContained(t, grep, in, tc), "ENV-MARKER", "ENV-LOCAL-MARKER", "JWT-MARKER", "CFG-MARKER")
	}
}

func TestSecretAliasOutsideRootAndDangling(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	const outsideMarker = "OUTSIDE-ALIAS-MARKER"
	fsbWrite(t, filepath.Join(outside, "secret.txt"), outsideMarker)
	outsideRel, err := filepath.Rel(root, outside)
	if err != nil {
		t.Fatal(err)
	}
	aliasSymlink(t, outsideRel, filepath.Join(root, "out-alias"))
	aliasSymlink(t, "does-not-exist", filepath.Join(root, "dangling"))
	tc := &actool.ToolContext{WorkingDir: root}

	assertNoMarker(t, callContained(t, fsbTool(t, "Read"), map[string]any{"file_path": filepath.Join("out-alias", "secret.txt")}, tc), outsideMarker)
	assertNoMarker(t, callContained(t, fsbTool(t, "Grep"), map[string]any{"pattern": "OUTSIDE-ALIAS", "path": "out-alias", "output_mode": "content"}, tc), outsideMarker)

	res := callContained(t, fsbTool(t, "Read"), map[string]any{"file_path": filepath.Join("dangling", "x.txt")}, tc)
	if !res.IsError {
		t.Fatalf("read through a dangling alias must fail: %q", res.Flatten())
	}
	res = callContained(t, fsbTool(t, "LS"), map[string]any{"path": "dangling"}, tc)
	if !res.IsError {
		t.Fatalf("LS of a dangling alias must fail: %q", res.Flatten())
	}
}

func TestSecretAliasLegitimateInRootSymlinkStillReadable(t *testing.T) {
	root := t.TempDir()
	fsbWrite(t, filepath.Join(root, "src", "data.txt"), "ORDINARY-SOURCE-BYTES")
	aliasSymlink(t, "src", filepath.Join(root, "link"))
	tc := &actool.ToolContext{WorkingDir: root}

	res := callContained(t, fsbTool(t, "Read"), map[string]any{"file_path": filepath.Join("link", "data.txt")}, tc)
	if res.IsError || !strings.Contains(res.Flatten(), "ORDINARY-SOURCE-BYTES") {
		t.Fatalf("legitimate in-root symlink read was blocked: %v", res.Flatten())
	}
	res = callContained(t, fsbTool(t, "LS"), map[string]any{"path": "link"}, tc)
	if res.IsError || !strings.Contains(res.Flatten(), "data.txt") {
		t.Fatalf("legitimate in-root symlink LS was blocked: %v", res.Flatten())
	}
	res = callContained(t, fsbTool(t, "Grep"), map[string]any{"pattern": "ORDINARY-SOURCE", "path": "link", "output_mode": "content"}, tc)
	if res.IsError || !strings.Contains(res.Flatten(), "ORDINARY-SOURCE-BYTES") {
		t.Fatalf("legitimate in-root symlink Grep was blocked: %v", res.Flatten())
	}
	res = callContained(t, fsbTool(t, "Glob"), map[string]any{"pattern": "**/*.txt", "path": "link"}, tc)
	if res.IsError || !strings.Contains(res.Flatten(), "data.txt") {
		t.Fatalf("legitimate in-root symlink Glob was blocked: %v", res.Flatten())
	}
}

// TestSecretAliasSwapAfterClassificationDenied pins the post-open verification:
// the alias is classified as an ordinary in-root directory, swapped to the
// protected directory, and only then opened. The opened handle belongs to the
// swapped target, so fsRootedVerify must refuse it, and the tool must not
// return the protected bytes.
func TestSecretAliasSwapAfterClassificationDenied(t *testing.T) {
	root := t.TempDir()
	const marker = "SWAP-ALIAS-MARKER"
	fsbWrite(t, filepath.Join(root, "src", "data.txt"), "ordinary")
	fsbWrite(t, filepath.Join(root, "pgdata", "data.txt"), marker)
	alias := filepath.Join(root, "friendly")
	aliasSymlink(t, "src", alias)
	r, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	rel := filepath.Join("friendly", "data.txt")

	effective, err := fsRootedEffectivePath(r, rel)
	if err != nil || fsSecretTarget(effective) {
		t.Fatalf("initial classification = %q err=%v, want an approved path", effective, err)
	}

	// Deterministic swap between classification and access.
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	aliasSymlink(t, "pgdata", alias)
	f, err := r.Open(rel)
	if err != nil {
		t.Fatalf("open after swap: %v", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := fsRootedVerify(r, rel, info); err == nil {
		t.Fatal("post-open verification accepted a swapped alias")
	}

	// The tool path re-classifies at call time and must not return the bytes.
	tc := &actool.ToolContext{WorkingDir: root}
	assertNoMarker(t, callContained(t, fsbTool(t, "Read"), map[string]any{"file_path": rel}, tc), marker)
}
