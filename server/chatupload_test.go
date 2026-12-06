package server

import (
	"os"
	"path/filepath"
	"testing"
)

// A symlink planted at the exact upload destination name would be followed by
// os.Create and write outside the work dir (the destination is chosen for
// uniqueness against the filesystem, so the classic lexically-clean path is not
// enough).
func TestUploadDestInsideRejectsSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "keep.txt"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "uploads")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "escape")); err != nil {
		t.Skipf("symlink unavailable on this host: %v", err)
	}
	s := &Server{}

	// Writing THROUGH the link must be refused (needs symlink creation rights;
	// on Windows without elevation this half is skipped, as in
	// TestWSResolveRejectsSymlinkEscape).
	if s.uploadDestInside(dir, filepath.Join(dir, "escape", "payload.txt")) {
		t.Fatal("a destination under a symlink pointing outside must be refused")
	}
	// A normal name inside the same dir is fine.
	if !s.uploadDestInside(dir, filepath.Join(dir, "plain.txt")) {
		t.Fatal("an ordinary in-directory upload must be allowed")
	}
	// ...and a plainly outside path is refused even with no symlink involved, so
	// the check is not a no-op on hosts where symlinks cannot be created.
	if s.uploadDestInside(dir, filepath.Join(outside, "payload.txt")) {
		t.Fatal("a destination outside the upload dir must be refused")
	}
}
