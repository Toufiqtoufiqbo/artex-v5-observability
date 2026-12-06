package server

import (
	"path/filepath"
	"testing"
)

// TestWSResolveRejectsDotDotTraversal pins the traversal contract without
// relying on symlink support (symlink creation is unavailable on some Windows
// hosts, where TestWSResolveRejectsSymlinkEscape skips).
func TestWSResolveRejectsDotDotTraversal(t *testing.T) {
	base := t.TempDir()
	s := &Server{m: &Manager{dir: base}}

	rejected := []string{
		"../outside",
		"..",
		"a/../../b",
		"a/../b",
		`..\outside`,
		`a\..\..\b`,
		`mixed/..\..\x`,
		"/../etc/passwd",
	}
	for _, rel := range rejected {
		if abs, ok := s.wsResolve(rel); ok {
			t.Errorf("wsResolve(%q) = %q, true; want rejection", rel, abs)
		}
	}

	allowed := []string{
		"ok.txt",
		"new/dir/file.txt",
		"a/.../b",
		"a..b/c",
	}
	for _, rel := range allowed {
		abs, ok := s.wsResolve(rel)
		if !ok {
			t.Errorf("wsResolve(%q) rejected a legitimate path", rel)
			continue
		}
		if !wsWithinBase(abs, filepath.Clean(base)) {
			t.Errorf("wsResolve(%q) = %q escapes %q", rel, abs, base)
		}
	}

	// Absolute-looking paths are neutralised into the workspace, never outside.
	for _, rel := range []string{"/etc/passwd", `C:\Windows\System32`} {
		if abs, ok := s.wsResolve(rel); ok && !wsWithinBase(abs, filepath.Clean(base)) {
			t.Errorf("wsResolve(%q) = %q escapes %q", rel, abs, base)
		}
	}
}
