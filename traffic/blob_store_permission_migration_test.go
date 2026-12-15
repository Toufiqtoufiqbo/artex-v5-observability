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
	// The target outside the store must be untouched. The absolute value is
	// only meaningful on POSIX: Windows emulates mode bits and reports 0666 for
	// a file written 0600 (and 0777 for a 0700 directory), so an absolute
	// assertion there tests the emulation, not the code.
	before, err := os.Stat(secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := HardenBlobStore(dir); err == nil {
		t.Fatal("a blob store containing a symlink was accepted")
	} else if !errors.Is(err, ErrInsecureBlobStore) {
		t.Fatalf("error = %v, want ErrInsecureBlobStore", err)
	}
	after, err := os.Stat(secret)
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode().Perm() != before.Mode().Perm() {
		t.Fatalf("symlink target was chmod'ed through: mode %o -> %o",
			before.Mode().Perm(), after.Mode().Perm())
	}
	if runtime.GOOS != "windows" && after.Mode().Perm() != 0o600 {
		t.Fatalf("symlink target mode = %o, want 0600", after.Mode().Perm())
	}
}

// The blob store root itself must not be a symlink: chmod would follow it and
// harden whatever it points at, which is outside the store.
func TestHardenBlobStoreRefusesSymlinkedRoot(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	root := filepath.Join(dir, "_blobs")
	if err := os.Symlink(outside, root); err != nil {
		t.Skipf("platform cannot create symlinks: %v", err)
	}
	// Capture the target's mode before the call: asserting an absolute mode
	// would be wrong, because t.TempDir() creates 0o777&^umask (0755 on a
	// typical CI runner), not 0700. The invariant is "unchanged".
	before, err := os.Stat(outside)
	if err != nil {
		t.Fatal(err)
	}
	if err := HardenBlobStore(dir); err == nil {
		t.Fatal("a symlinked blob store root was accepted")
	} else if !errors.Is(err, ErrInsecureBlobStore) {
		t.Fatalf("error = %v, want ErrInsecureBlobStore", err)
	}
	after, err := os.Stat(outside)
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode().Perm() != before.Mode().Perm() {
		t.Fatalf("symlink target was chmod'ed through: mode %o -> %o",
			before.Mode().Perm(), after.Mode().Perm())
	}
}

// A blob store root that is not a directory is refused on every platform,
// including Windows (where the mode bits are not meaningful but a stray file
// named _blobs still is not a store).
func TestHardenBlobStoreRefusesNonDirectoryRoot(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "_blobs"), []byte("not a store"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := HardenBlobStore(dir)
	if err == nil {
		t.Fatal("a regular file at the blob store root was accepted")
	}
	if !errors.Is(err, ErrInsecureBlobStore) {
		t.Fatalf("error = %v, want ErrInsecureBlobStore", err)
	}
}
