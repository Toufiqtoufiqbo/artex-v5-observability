package server

import (
	"os"
	"path/filepath"
	"testing"
)

// A symlink inside the workspace must not become a read/write/delete gateway to
// paths outside it (wsResolve previously checked only the lexical prefix).
func TestWSResolveRejectsSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink unavailable on this host: %v", err)
	}
	s := &Server{m: &Manager{dir: base}}

	if _, ok := s.wsResolve("link/secret.txt"); ok {
		t.Fatal("symlink escape allowed (file)")
	}
	if _, ok := s.wsResolve("link"); ok {
		t.Fatal("symlink escape allowed (dir)")
	}

	if err := os.WriteFile(filepath.Join(base, "ok.txt"), []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	abs, ok := s.wsResolve("ok.txt")
	if !ok || abs != filepath.Join(base, "ok.txt") {
		t.Fatalf("normal in-workspace path rejected: %q ok=%v", abs, ok)
	}
	if _, ok := s.wsResolve("../outside"); ok {
		t.Fatal("dotdot escape allowed")
	}
	if _, ok := s.wsResolve("new/dir/file.txt"); !ok {
		t.Fatal("not-yet-created nested path rejected (write/mkdir need it)")
	}
}
