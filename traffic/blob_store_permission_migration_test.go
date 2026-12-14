package traffic

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// posixOnly skips on Windows: mode bits are not an isolation control there and
// chmod is a no-op for the read-only bit, so permission assertions are
// meaningless. Windows protection is ACL-based and is documented as a
// limitation rather than tested as if it were a POSIX guarantee.
func posixOnly(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode bits are not an isolation control on Windows (documented limitation)")
	}
}

// writeLegacyBlobStore builds the store an older build would have left behind:
// permissive directory and file modes, nested buckets, with real content.
func writeLegacyBlobStore(t *testing.T, dir string) (want []byte) {
	t.Helper()
	root := filepath.Join(dir, "_blobs", "sha256")
	if err := os.MkdirAll(filepath.Join(root, "ab"), 0o755); err != nil {
		t.Fatal(err)
	}
	want = []byte(strings.Repeat("legacy capture body ", 4096)) // > maxInlineBody
	blob := filepath.Join(root, "ab", strings.Repeat("a", 64)+".bin")
	if err := os.WriteFile(blob, want, 0o644); err != nil {
		t.Fatal(err)
	}
	// A nested legacy bucket, also permissive.
	nested := filepath.Join(root, "cd", "ef")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, strings.Repeat("b", 64)+".bin"), want, 0o644); err != nil {
		t.Fatal(err)
	}
	return want
}

func blobFiles(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	root := filepath.Join(dir, "_blobs")
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			out = append(out, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The migration must repair an existing, permissive store — not only supervise
// newly created directories (which is what testing t.TempDir() alone proves).
func TestHardenBlobStoreRepairsLegacyPermissions(t *testing.T) {
	posixOnly(t)
	dir := t.TempDir()
	want := writeLegacyBlobStore(t, dir)

	if err := HardenBlobStore(dir); err != nil {
		t.Fatalf("harden legacy store: %v", err)
	}

	root := filepath.Join(dir, "_blobs")
	if st, err := os.Stat(root); err != nil {
		t.Fatal(err)
	} else if st.Mode().Perm() != 0o700 {
		t.Fatalf("blob root mode = %o, want 0700", st.Mode().Perm())
	}
	for _, d := range []string{
		filepath.Join(root, "sha256"),
		filepath.Join(root, "sha256", "ab"),
		filepath.Join(root, "sha256", "cd", "ef"),
	} {
		if st, err := os.Stat(d); err != nil {
			t.Fatal(err)
		} else if st.Mode().Perm() != 0o700 {
			t.Fatalf("dir %s mode = %o, want 0700", filepath.Base(d), st.Mode().Perm())
		}
	}
	for _, f := range blobFiles(t, dir) {
		st, err := os.Stat(f)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("blob %s mode = %o, want 0600", filepath.Base(f), st.Mode().Perm())
		}
		// Content must survive the permission migration byte-identical.
		got, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Fatalf("blob %s content changed by the migration", filepath.Base(f))
		}
	}
}

// The migration must be safe to run repeatedly, including after a restart, and
// a store that is already correct must not be disturbed.
func TestHardenBlobStoreIsIdempotentAndSafeOnRestart(t *testing.T) {
	posixOnly(t)
	dir := t.TempDir()
	want := writeLegacyBlobStore(t, dir)
	_ = want
	for i := 0; i < 3; i++ {
		if err := HardenBlobStore(dir); err != nil {
			t.Fatalf("pass %d: %v", i, err)
		}
	}
	for _, f := range blobFiles(t, dir) {
		got, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Fatalf("content changed across repeated hardening")
		}
	}
	// A fresh store (created 0700/0600 by the writer) is accepted unchanged.
	fresh := t.TempDir()
	tr, err := Open(fresh, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if err := HardenBlobStore(fresh); err != nil {
		t.Fatalf("hardening a fresh store failed: %v", err)
	}
}

// A symlink anywhere in the blob tree is not a blob: it must be refused, not
// chmod'ed through (which would follow it out of the store).
func TestHardenBlobStoreRefusesSymlinks(t *testing.T) {
	// Not posixOnly: this asserts the refusal decision, not a mode. It still
	// skips when the platform cannot create a symlink at all.
	dir := t.TempDir()
	writeLegacyBlobStore(t, dir)

	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.bin")
	if err := os.WriteFile(secret, []byte("outside-the-store"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "_blobs", "sha256", "ab", strings.Repeat("c", 64)+".bin")
	if err := os.Symlink(secret, link); err != nil {
		t.Skipf("symlinks unavailable on this platform: %v", err)
	}

	err := HardenBlobStore(dir)
	if err == nil {
		t.Fatal("a blob store containing a symlink was accepted")
	}
	if !errors.Is(err, ErrInsecureBlobStore) {
		t.Fatalf("error = %v, want ErrInsecureBlobStore", err)
	}
	// Fail closed: Open must refuse the store too, before serving anything.
	if _, err := Open(dir, "127.0.0.1:0"); err == nil {
		t.Fatal("Open() accepted an insecure blob store")
	}
	// The target outside the store must be untouched.
	if st, err := os.Stat(secret); err != nil {
		t.Fatal(err)
	} else if st.Mode().Perm() != 0o600 {
		t.Fatalf("symlink target was chmod'ed through: mode now %o", st.Mode().Perm())
	}
}

// An unreadable entry must stop the migration rather than being skipped: a
// blob we could not secure must not be served as if it were safe.
func TestHardenBlobStoreFailsClosedOnPermissionError(t *testing.T) {
	posixOnly(t)
	if os.Geteuid() == 0 {
		t.Skip("running as root: chmod does not restrict the owner")
	}
	dir := t.TempDir()
	writeLegacyBlobStore(t, dir)
	locked := filepath.Join(dir, "_blobs", "sha256", "ab")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })

	if err := HardenBlobStore(dir); err == nil {
		t.Fatal("hardening an unreadable directory succeeded; must fail closed")
	}
}

// The write path must not leave a pre-existing blob at its old, wider mode.
func TestSpillRepairsExistingBlobMode(t *testing.T) {
	posixOnly(t)
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	body := []byte(strings.Repeat("Z", 300*1024))
	sb := tr.spill(body, "text/plain")
	if sb.hash == "" {
		t.Fatal("body did not spill")
	}
	blob := filepath.Join(dir, "_blobs", "sha256", sb.hash[:2], sb.hash+".bin")
	if err := os.Chmod(blob, 0o644); err != nil {
		t.Fatal(err)
	}
	// Spilling the same content again must repair the mode, not skip it.
	tr.spill(body, "text/plain")
	st, err := os.Stat(blob)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("existing blob left at mode %o", st.Mode().Perm())
	}
}

// A blob that is not owner-only must not be served, even if the migration was
// bypassed (e.g. the file appeared after Open).
func TestBlobRefusesToServeInsecurely(t *testing.T) {
	posixOnly(t)
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	body := []byte(strings.Repeat("Q", 300*1024))
	sb := tr.spill(body, "text/plain")
	if sb.hash == "" {
		t.Fatal("body did not spill")
	}
	blob := filepath.Join(dir, "_blobs", "sha256", sb.hash[:2], sb.hash+".bin")
	if err := os.Chmod(blob, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tr.Blob(sb.hash); err == nil {
		t.Fatal("Blob() served a world-readable blob")
	} else if !errors.Is(err, ErrInsecureBlobStore) {
		t.Fatalf("Blob() error = %v, want ErrInsecureBlobStore", err)
	}
}

// A symlink planted at a blob path must not be followed out of the store.
func TestBlobPathRejectsSymlinkedBlob(t *testing.T) {
	// Not posixOnly: the refusal comes from an Lstat + regular-file check.
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	body := []byte(strings.Repeat("R", 300*1024))
	sb := tr.spill(body, "text/plain")
	if sb.hash == "" {
		t.Fatal("body did not spill")
	}
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.bin")
	if err := os.WriteFile(secret, body, 0o600); err != nil {
		t.Fatal(err)
	}
	blob := filepath.Join(dir, "_blobs", "sha256", sb.hash[:2], sb.hash+".bin")
	if err := os.Remove(blob); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, blob); err != nil {
		t.Skipf("symlinks unavailable on this platform: %v", err)
	}
	if _, _, err := tr.Blob(sb.hash); err == nil {
		t.Fatal("Blob() followed a symlink out of the blob store")
	}
}
