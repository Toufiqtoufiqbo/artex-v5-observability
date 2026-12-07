package server

// Phase 2.2 regression proof for F-2.2-03: archive metadata must not be able to
// create group/world-writable files on restore.

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPhase22ArchiveExtractionStripsGroupWorldWrite(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Windows does not expose Unix permission bits through os.Stat; the
		// Linux CI job executes this assertion.
		t.Skip("Unix permission bits are not observable on Windows")
	}
	pkg := filepath.Join(t.TempDir(), "mode.tar.zst")
	writePhase212RawPackage(t, pkg, []phase212RawEntry{{name: "artifact.txt", body: "mode", mode: 0o777}})
	dest := t.TempDir()
	if err := extractTaskArchivePackage(pkg, "", dest); err != nil {
		t.Fatalf("extract package: %v", err)
	}
	info, err := os.Stat(filepath.Join(dest, "artifact.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm() & 0o022; got != 0 {
		t.Fatalf("extracted mode %v retains group/world write (%v)", info.Mode(), got)
	}
	if info.Mode().Perm()&0o700 == 0 {
		t.Fatalf("owner access was stripped too: %v", info.Mode())
	}
}
