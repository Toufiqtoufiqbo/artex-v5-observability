package traffic

// Phase 2.2 regression proof for F-2.2-03: imported traffic blobs are
// content-addressed copies of captured bodies and must be owner-only, matching
// the export path.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPhase22ImportArchiveWritesBlobsOwnerOnly(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	data := []byte("phase22 imported blob body")
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	archiveDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(archiveDir, "blobs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archiveDir, "blobs", hash+".bin"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(ArchiveSnapshot{Version: 1, Blobs: []string{hash}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archiveDir, "traffic.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.ImportArchive(archiveDir); err != nil {
		t.Fatalf("import archive: %v", err)
	}
	destination := filepath.Join(tr.dir, "_blobs", "sha256", hash[:2], hash+".bin")
	info, err := os.Stat(destination)
	if err != nil {
		t.Fatalf("imported blob: %v", err)
	}
	if runtime.GOOS != "windows" {
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("imported blob mode = %v, want 0600", info.Mode())
		}
	}
	body, err := os.ReadFile(destination)
	if err != nil || string(body) != string(data) {
		t.Fatalf("imported blob body = %q (%v), want %q", body, err, data)
	}
}
