//go:build linux

package traffic

// A non-regular, non-directory entry in the blob store (FIFO, socket, device)
// is not a blob and must be refused rather than chmod'ed through. Linux-only:
// creating a FIFO needs syscall.Mkfifo.

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestHardenBlobStoreRefusesNonRegularEntries(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "_blobs", "sha256"), 0o755); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "_blobs", "sha256", "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	err := HardenBlobStore(dir)
	if err == nil {
		t.Fatal("a store containing a FIFO was accepted")
	}
	if !errors.Is(err, ErrInsecureBlobStore) {
		t.Fatalf("error = %v, want ErrInsecureBlobStore", err)
	}
	// The FIFO itself must not have been chmod'ed.
	if st, err := os.Lstat(fifo); err != nil {
		t.Fatal(err)
	} else if st.Mode()&os.ModeNamedPipe == 0 {
		t.Fatal("entry lost its FIFO type")
	}
}
