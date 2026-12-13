package traffic

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Live capture writes target credentials into the blob store. The export path
// (archive.go) and the archive import both write blobs 0600; the live writer
// must match, otherwise every recorded request/response body is world-readable
// for the life of the recording while the repo's own threat model treats other
// local processes as attackers.
func TestLiveBlobStoreIsOwnerOnly(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	// > maxInlineBody (256 KiB) so the body spills into the content-addressed
	// blob store rather than staying inline in the index.
	body := []byte(strings.Repeat("A", 400*1024))
	sum := tr.spill(body, "text/plain")
	if sum.hash == "" {
		t.Fatal("large body did not spill to the blob store")
	}
	blob := filepath.Join(tr.dir, "_blobs", "sha256", sum.hash[:2], sum.hash+".bin")
	info, err := os.Stat(blob)
	if err != nil {
		t.Fatalf("blob not written: %v", err)
	}
	if runtime.GOOS != "windows" {
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("live blob mode = %o, want 0600", got)
		}
		dirInfo, err := os.Stat(filepath.Join(tr.dir, "_blobs", "sha256", sum.hash[:2]))
		if err != nil {
			t.Fatal(err)
		}
		if got := dirInfo.Mode().Perm(); got != 0o700 {
			t.Fatalf("blob dir mode = %o, want 0700", got)
		}
	}
}