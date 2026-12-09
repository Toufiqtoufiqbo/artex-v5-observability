package agent

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// Phase 2.2.4 - atomic filesystem updates & failure resilience. Deterministic
// fault injection into the narrow fsUpdateOps layer; the real rooted
// filesystem is still used underneath. Every rejected operation must leave the
// destination byte-for-byte unchanged (or fully updated), never partial, and
// no unreported temporary artifacts may remain.

var errFsInjected = errors.New("injected filesystem failure")

// savedUpdateOps snapshots the fsUpdateOps table for restoration; agent tests
// run sequentially and no test here calls t.Parallel.
func savedUpdateOps(t *testing.T) {
	t.Helper()
	old := fsUpdateOps
	t.Cleanup(func() { fsUpdateOps = old })
}

func listTemps(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var tmps []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), fsTempPrefix) {
			tmps = append(tmps, e.Name())
		}
	}
	return tmps
}

func runWriteOp(t *testing.T, op writeOp, targetPath string, tc *actool.ToolContext) bool {
	t.Helper()
	res := callContained(t, fsbTool(t, op.name), op.in(targetPath), tc)
	return res.IsError
}

// TestFsAtomicUpdateFailureInjection drives Write/Edit/MultiEdit through every
// injection stage; for each, the destination must keep its original bytes and
// no temporary artifact may remain.
func TestFsAtomicUpdateSecondSyncFailure(t *testing.T) {
	for _, op := range writeOps {
		t.Run(op.name, func(t *testing.T) {
			savedUpdateOps(t)
			realSync := fsUpdateOps.sync
			syncsSeen := 0
			fsUpdateOps.sync = func(f *os.File) error {
				syncsSeen++
				if syncsSeen == 2 {
					return errFsInjected
				}
				return realSync(f)
			}

			dir := t.TempDir()
			target := filepath.Join(dir, "target.txt")
			fsbWrite(t, target, writeBoundaryOriginal)
			tc := &actool.ToolContext{WorkingDir: dir}

			if res := callContained(t, fsbTool(t, op.name), op.in("target.txt"), tc); !res.IsError {
				t.Fatalf("%s must fail when the second Sync fails", op.name)
			}
			if got, err := os.ReadFile(target); err != nil || string(got) != writeBoundaryOriginal {
				t.Fatalf("%s changed the destination after second-sync failure: %q err=%v", op.name, got, err)
			}
			if tmps := listTemps(t, dir); len(tmps) > 0 {
				t.Fatalf("%s left temporary artifacts: %v", op.name, tmps)
			}
			if syncsSeen != 2 {
				t.Fatalf("%s ran %d syncs, want exactly 2 (first before Chmod, second after)", op.name, syncsSeen)
			}
		})
	}
}

func TestFsAtomicUpdateSecondSyncOrder(t *testing.T) {
	savedUpdateOps(t)
	realWrite := fsUpdateOps.write
	realSync := fsUpdateOps.sync
	realChmod := fsUpdateOps.chmod
	realClose := fsUpdateOps.close
	realRename := fsUpdateOps.rename

	var seq []string
	fsUpdateOps.close = func(f *os.File) error {
		seq = append(seq, "close")
		return realClose(f)
	}
	fsUpdateOps.write = func(f *os.File, b []byte) (int, error) {
		seq = append(seq, "write")
		return realWrite(f, b)
	}
	fsUpdateOps.sync = func(f *os.File) error {
		seq = append(seq, "sync")
		return realSync(f)
	}
	fsUpdateOps.chmod = func(f *os.File, m os.FileMode) error {
		seq = append(seq, "chmod")
		return realChmod(f, m)
	}
	fsUpdateOps.rename = func(r *os.Root, a, b string) error {
		seq = append(seq, "rename")
		return realRename(r, a, b)
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	fsbWrite(t, target, writeBoundaryOriginal)
	res := callContained(t, fsbTool(t, "Write"), map[string]any{"file_path": "target.txt", "content": "new-content"}, &actool.ToolContext{WorkingDir: dir})
	if res.IsError {
		t.Fatalf("write failed: %v", res.Flatten())
	}
	got := strings.Join(seq, ",")
	want := "write,sync,chmod,sync,close,rename"
	if got != want {
		t.Fatalf("operation sequence = %s, want %s", got, want)
	}
	if got := readExact(t, target); got != "new-content" {
		t.Fatalf("content = %q", got)
	}
}

func TestFsAtomicUpdateSecondSyncFailureNewFile(t *testing.T) {
	savedUpdateOps(t)
	realSync := fsUpdateOps.sync
	syncsSeen := 0
	fsUpdateOps.sync = func(f *os.File) error {
		syncsSeen++
		if syncsSeen == 2 {
			return errFsInjected
		}
		return realSync(f)
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "never-created.txt")
	res := callContained(t, fsbTool(t, "Write"), map[string]any{"file_path": "never-created.txt", "content": "hello"}, &actool.ToolContext{WorkingDir: dir})
	if !res.IsError {
		t.Fatal("must fail when the second Sync fails")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("destination was created despite second-sync failure: %v", err)
	}
	if tmps := listTemps(t, dir); len(tmps) > 0 {
		t.Fatalf("temporary artifacts left: %v", tmps)
	}
}

func TestFsAtomicUpdateSecondSyncFailureCleanupReported(t *testing.T) {
	savedUpdateOps(t)
	realSync := fsUpdateOps.sync
	syncsSeen := 0
	fsUpdateOps.sync = func(f *os.File) error {
		syncsSeen++
		if syncsSeen == 2 {
			return errFsInjected
		}
		return realSync(f)
	}
	fsUpdateOps.remove = func(*os.Root, string) error { return errFsInjected }

	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	fsbWrite(t, target, writeBoundaryOriginal)

	res := callContained(t, fsbTool(t, "Write"), map[string]any{"file_path": "target.txt", "content": "PWNED"}, &actool.ToolContext{WorkingDir: dir})
	if !res.IsError || !strings.Contains(res.Flatten(), "could not be removed") {
		t.Fatalf("cleanup failure must be reported accurately: %q", res.Flatten())
	}
	if got := readExact(t, target); got != writeBoundaryOriginal {
		t.Fatalf("destination changed: %q", got)
	}
	// Exactly one leftover temp; remove it so the fixture cleans up.
	tmps := listTemps(t, dir)
	if len(tmps) != 1 {
		t.Fatalf("expected exactly one leftover temp, got %v", tmps)
	}
	_ = os.Remove(filepath.Join(dir, tmps[0]))
}

func TestFsAtomicUpdateFailureInjection(t *testing.T) {
	realOpenFile := fsUpdateOps.openFile
	realWrite := fsUpdateOps.write
	realSync := fsUpdateOps.sync
	realClose := fsUpdateOps.close

	stages := []struct {
		name   string
		inject func()
	}{
		{"temp-creation", func() {
			fsUpdateOps.openFile = func(*os.Root, string, int, os.FileMode) (*os.File, error) { return nil, errFsInjected }
		}},
		{"data-write", func() { fsUpdateOps.write = func(*os.File, []byte) (int, error) { return 0, errFsInjected } }},
		{"short-write", func() {
			fsUpdateOps.write = func(_ *os.File, b []byte) (int, error) { return len(b) - 1, nil }
		}},
		{"sync", func() { fsUpdateOps.sync = func(*os.File) error { return errFsInjected } }},
		{"chmod", func() { fsUpdateOps.chmod = func(*os.File, os.FileMode) error { return errFsInjected } }},
		{"close", func() {
			fsUpdateOps.close = func(f *os.File) error { _ = realClose(f); return errFsInjected }
		}},
		{"rename", func() {
			fsUpdateOps.rename = func(*os.Root, string, string) error { return errFsInjected }
		}},
	}
	_ = realWrite
	_ = realOpenFile
	_ = realSync

	for _, op := range writeOps {
		for _, stage := range stages {
			t.Run(op.name+"/"+stage.name, func(t *testing.T) {
				savedUpdateOps(t)
				stage.inject()

				dir := t.TempDir()
				target := filepath.Join(dir, "target.txt")
				fsbWrite(t, target, writeBoundaryOriginal)
				tc := &actool.ToolContext{WorkingDir: dir}

				if !runWriteOp(t, op, "target.txt", tc) {
					t.Fatalf("%s must report an error when %s fails", op.name, stage.name)
				}
				if got, err := os.ReadFile(target); err != nil || string(got) != writeBoundaryOriginal {
					t.Fatalf("%s after %s failure: content %q err=%v, want original unchanged", op.name, stage.name, got, err)
				}
				if tmps := listTemps(t, dir); len(tmps) > 0 {
					t.Fatalf("%s after %s failure left temporary artifacts: %v", op.name, stage.name, tmps)
				}
			})
		}
	}

	// The pure injection hooks saved above are restored per-subtest.
}

func TestFsAtomicUpdateCleanupFailureIsReported(t *testing.T) {
	savedUpdateOps(t)
	realSync := fsUpdateOps.sync
	realRemove := fsUpdateOps.remove
	_ = realSync
	_ = realRemove
	fsUpdateOps.sync = func(*os.File) error { return errFsInjected }           // force an early failure
	fsUpdateOps.remove = func(*os.Root, string) error { return errFsInjected } // cleanup failure

	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	fsbWrite(t, target, writeBoundaryOriginal)

	res := callContained(t, fsbTool(t, "Write"), map[string]any{"file_path": "target.txt", "content": "PWNED"}, &actool.ToolContext{WorkingDir: dir})
	if !res.IsError {
		t.Fatal("write must fail when sync fails")
	}
	if !strings.Contains(res.Flatten(), "could not be removed") {
		t.Fatalf("cleanup failure must be reported accurately: %q", res.Flatten())
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != writeBoundaryOriginal {
		t.Fatalf("destination changed: %q err=%v", got, err)
	}
	// The temp really could not be removed; it remains, and it is reported.
	tmps := listTemps(t, dir)
	if len(tmps) != 1 {
		t.Fatalf("expected exactly one leftover temp, got %v", tmps)
	}
	// The leftover holds no destination name; the destination is intact. Its
	// content (if any) is a temporary artifact only.
	_ = os.Remove(filepath.Join(dir, tmps[0]))
}

func TestFsAtomicUpdateTempCreationFailureOnMissingDestination(t *testing.T) {
	savedUpdateOps(t)
	fsUpdateOps.openFile = func(*os.Root, string, int, os.FileMode) (*os.File, error) { return nil, errFsInjected }

	dir := t.TempDir()
	if !runWriteOp(t, writeOps[0], "never.txt", &actool.ToolContext{WorkingDir: dir}) {
		t.Fatal("must fail when temp creation fails")
	}
	if _, err := os.Stat(filepath.Join(dir, "never.txt")); !os.IsNotExist(err) {
		t.Fatalf("destination was created despite temp creation failure: %v", err)
	}
	if tmps := listTemps(t, dir); len(tmps) > 0 {
		t.Fatalf("temporary artifacts left: %v", tmps)
	}
}

func TestFsAtomicUpdateMissingDestinationOnSuccess(t *testing.T) {
	dir := t.TempDir()
	tc := &actool.ToolContext{WorkingDir: dir}
	if res := callContained(t, fsbTool(t, "Write"), map[string]any{"file_path": "new.txt", "content": "hello"}, tc); res.IsError {
		t.Fatalf("write to a new file failed: %v", res.Flatten())
	}
	got, err := os.ReadFile(filepath.Join(dir, "new.txt"))
	if err != nil || string(got) != "hello" {
		t.Fatalf("new file = %q err=%v", got, err)
	}
	if tmps := listTemps(t, dir); len(tmps) > 0 {
		t.Fatalf("temporary artifacts left: %v", tmps)
	}
}

func TestFsAtomicUpdateMissingDestinationOnInjectedFailure(t *testing.T) {
	savedUpdateOps(t)
	fsUpdateOps.sync = func(*os.File) error { return errFsInjected }

	dir := t.TempDir()
	if res := callContained(t, fsbTool(t, "Write"), map[string]any{"file_path": "new.txt", "content": "hello"}, &actool.ToolContext{WorkingDir: dir}); !res.IsError {
		t.Fatal("must fail when sync fails")
	}
	if _, err := os.Stat(filepath.Join(dir, "new.txt")); !os.IsNotExist(err) {
		t.Fatalf("destination exists after rejected update: %v", err)
	}
	if tmps := listTemps(t, dir); len(tmps) > 0 {
		t.Fatalf("temporary artifacts left: %v", tmps)
	}
}

func TestFsAtomicUpdateDestinationModifiedInPlaceConcurrently(t *testing.T) {
	savedUpdateOps(t)
	realSync := fsUpdateOps.sync

	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	fsbWrite(t, target, writeBoundaryOriginal)

	fsUpdateOps.sync = func(f *os.File) error {
		if err := realSync(f); err != nil {
			return err
		}
		// Concurrent in-place modification of the *same inode*.
		if err := os.WriteFile(target, []byte("CONCURRENT-IN-PLACE"), 0o600); err != nil {
			return err
		}
		return os.Chtimes(target, time.Now(), time.Now())
	}
	if res := callContained(t, fsbTool(t, "Edit"), map[string]any{
		"file_path": "target.txt", "old_string": writeBoundaryOriginal, "new_string": "PWNED",
	}, &actool.ToolContext{WorkingDir: dir}); !res.IsError {
		t.Fatal("must refuse to overwrite a destination that was modified in place concurrently")
	}
	if got := readExact(t, target); got != "CONCURRENT-IN-PLACE" {
		t.Fatalf("concurrent in-place change was lost: %q", got)
	}
}

func TestFsAtomicUpdateDestinationChangedConcurrentlyNewFile(t *testing.T) {
	savedUpdateOps(t)
	realSync := fsUpdateOps.sync

	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")

	fsUpdateOps.sync = func(f *os.File) error {
		if err := realSync(f); err != nil {
			return err
		}
		// Concurrent creation after destination checks, before rename.
		return os.WriteFile(target, []byte("CONCURRENT"), 0o600)
	}
	if res := callContained(t, fsbTool(t, "Write"), map[string]any{"file_path": "target.txt", "content": "PWNED"}, &actool.ToolContext{WorkingDir: dir}); !res.IsError {
		t.Fatal("must refuse to overwrite a destination that appeared concurrently")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "CONCURRENT" {
		t.Fatalf("concurrently created file was overwritten: %q err=%v", got, err)
	}
	if tmps := listTemps(t, dir); len(tmps) > 0 {
		t.Fatalf("temporary artifacts left: %v", tmps)
	}
}

func TestFsAtomicUpdateDestinationChangedConcurrentlyExistingFile(t *testing.T) {
	savedUpdateOps(t)
	realSync := fsUpdateOps.sync

	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	fsbWrite(t, target, writeBoundaryOriginal)

	fsUpdateOps.sync = func(f *os.File) error {
		if err := realSync(f); err != nil {
			return err
		}
		// Concurrent replacement: rename a file created while the original is
		// still in place over the destination.
		concurrent := filepath.Join(dir, "concurrent-source.txt")
		if err := os.WriteFile(concurrent, []byte("CONCURRENT"), 0o600); err != nil {
			return err
		}
		if err := os.Rename(concurrent, target); err != nil {
			// Windows cannot rename over an existing target on every FS; remove
			// then rename is still a concurrent replace for this test.
			_ = os.Remove(target)
			if rerr := os.Rename(concurrent, target); rerr != nil {
				return err
			}
		}
		return nil
	}
	if res := callContained(t, fsbTool(t, "Edit"), map[string]any{
		"file_path": "target.txt", "old_string": writeBoundaryOriginal, "new_string": "PWNED",
	}, &actool.ToolContext{WorkingDir: dir}); !res.IsError {
		t.Fatal("must refuse to rename over a destination that changed concurrently")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "CONCURRENT" {
		t.Fatalf("concurrently replaced file was overwritten: %q err=%v", got, err)
	}
	if tmps := listTemps(t, dir); len(tmps) > 0 {
		t.Fatalf("temporary artifacts left: %v", tmps)
	}
}

func TestFsAtomicUpdateDestinationSwappedForSymlinkConcurrently(t *testing.T) {
	savedUpdateOps(t)
	realSync := fsUpdateOps.sync

	dir := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	outsideFile := filepath.Join(outside, "outside.txt")
	fsbWrite(t, target, writeBoundaryOriginal)
	fsbWrite(t, outsideFile, "OUTSIDE-SAFE")

	fsUpdateOps.sync = func(f *os.File) error {
		if err := realSync(f); err != nil {
			return err
		}
		if err := os.Remove(target); err != nil {
			return err
		}
		return os.Symlink(outsideFile, target)
	}
	if res := callContained(t, fsbTool(t, "Write"), map[string]any{"file_path": "target.txt", "content": "PWNED"}, &actool.ToolContext{WorkingDir: dir}); !res.IsError {
		t.Fatal("must refuse to rename over a symlink that appeared concurrently")
	}
	if got, err := os.ReadFile(outsideFile); err != nil || string(got) != "OUTSIDE-SAFE" {
		t.Fatalf("outside file modified through a swapped symlink: %q err=%v", got, err)
	}
	if tmps := listTemps(t, dir); len(tmps) > 0 {
		t.Fatalf("temporary artifacts left: %v", tmps)
	}
}

func TestFsAtomicUpdateHardLinkRefused(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	outPath := filepath.Join(outside, "outside.txt")
	fsbWrite(t, outPath, writeBoundaryOriginal)
	linkPath := filepath.Join(dir, "inside.txt")
	if err := os.Link(outPath, linkPath); err != nil {
		t.Skipf("hard links unavailable here: %v", err)
	}
	tc := &actool.ToolContext{WorkingDir: dir}

	for _, op := range writeOps {
		in := op.in("inside.txt")
		// Point replacement matching at the actual original content.
		if op.name == "Edit" {
			in["old_string"] = writeBoundaryOriginal
		}
		if op.name == "MultiEdit" {
			in["edits"] = []map[string]any{{"old_string": writeBoundaryOriginal, "new_string": "PWNED"}}
		}
		res := callContained(t, fsbTool(t, op.name), in, tc)
		if !res.IsError || !strings.Contains(res.Flatten(), "hard link") {
			t.Fatalf("%s through a hard link must be refused: %v", op.name, res.Flatten())
		}
		if got, err := os.ReadFile(outPath); err != nil || string(got) != writeBoundaryOriginal {
			t.Fatalf("%s modified the outside inode: %q err=%v", op.name, got, err)
		}
		if tmps := listTemps(t, dir); len(tmps) > 0 {
			t.Fatalf("%s left temporary artifacts: %v", op.name, tmps)
		}
	}
}

func TestFsAtomicUpdateAllowedInRootSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.txt")
	fsbWrite(t, target, "old")
	if err := os.Symlink("real.txt", filepath.Join(dir, "link.txt")); err != nil {
		t.Skipf("symlink creation unavailable on this platform: %v", err)
	}
	tc := &actool.ToolContext{WorkingDir: dir}

	if res := callContained(t, fsbTool(t, "Write"), map[string]any{"file_path": "link.txt", "content": "new"}, tc); res.IsError {
		t.Fatalf("write through an allowed in-root symlink failed: %v", res.Flatten())
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "new" {
		t.Fatalf("symlink target not updated: %q err=%v", got, err)
	}
	if li, err := os.Lstat(filepath.Join(dir, "link.txt")); err != nil || li.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink was replaced instead of its target: %v %v", li, err)
	}
	if tmps := listTemps(t, dir); len(tmps) > 0 {
		t.Fatalf("temporary artifacts left: %v", tmps)
	}
}

func TestFsAtomicUpdateDanglingInRootSymlinkWritesTarget(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := os.Symlink("real.txt", filepath.Join(dir, "link.txt")); err != nil {
		t.Skipf("symlink creation unavailable on this platform: %v", err)
	}
	// fsRootedWrite follows an in-root dangling symlink and creates its target
	// inside the root (note: the installed fsContainedTool additionally rejects
	// a final dangling symlink before this point; that is the stricter policy).
	if _, err := fsRootedWrite(root, "link.txt", []byte("new")); err != nil {
		t.Fatalf("write through an in-root dangling symlink failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "real.txt"))
	if err != nil || string(got) != "new" {
		t.Fatalf("dangling in-root target not created at the target name: %q err=%v", got, err)
	}
	if tmps := listTemps(t, dir); len(tmps) > 0 {
		t.Fatalf("temporary artifacts left: %v", tmps)
	}
}

func TestFsAtomicUpdateEscapingDanglingSymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(filepath.Join(outside, "created.txt"), filepath.Join(dir, "link.txt")); err != nil {
		t.Skipf("symlink creation unavailable on this platform: %v", err)
	}
	tc := &actool.ToolContext{WorkingDir: dir}
	if res := callContained(t, fsbTool(t, "Write"), map[string]any{"file_path": "link.txt", "content": "PWNED"}, tc); !res.IsError {
		t.Fatal("must refuse a symlink that would create its target outside the root")
	}
	if _, err := os.Stat(filepath.Join(outside, "created.txt")); !os.IsNotExist(err) {
		t.Fatalf("outside target was created: %v", err)
	}
}

func TestFsAtomicUpdatePreservesPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Windows does not expose Unix permission bits; verify content instead
		// (ACL preservation across replacement is documented as unverified).
		dir := t.TempDir()
		target := filepath.Join(dir, "target.txt")
		fsbWrite(t, target, "old")
		if res := callContained(t, fsbTool(t, "Write"), map[string]any{"file_path": "target.txt", "content": "new"}, &actool.ToolContext{WorkingDir: dir}); res.IsError {
			t.Fatalf("write failed: %v", res.Flatten())
		}
		if got := readExact(t, target); got != "new" {
			t.Fatalf("content %q", got)
		}
		return
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	fsbWrite(t, target, "old")
	if err := os.Chmod(target, 0o600); err != nil {
		t.Fatal(err)
	}
	if res := callContained(t, fsbTool(t, "Write"), map[string]any{"file_path": "target.txt", "content": "new"}, &actool.ToolContext{WorkingDir: dir}); res.IsError {
		t.Fatalf("write failed: %v", res.Flatten())
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("permissions not preserved: %v, want 0600", perm)
	}
	if got := readExact(t, target); got != "new" {
		t.Fatalf("content %q", got)
	}
}

func TestFsAtomicUpdateOriginalFailureSequenceNotDestroyed(t *testing.T) {
	// The historical hazard: destination truncated to zero, then write fails.
	// Injected at the *temporary file* write, the destination must never have
	// been truncated at all.
	savedUpdateOps(t)
	fsUpdateOps.write = func(*os.File, []byte) (int, error) { return 0, errFsInjected }

	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	original := strings.Repeat("A", 5000)
	fsbWrite(t, target, original)

	res := callContained(t, fsbTool(t, "Write"), map[string]any{"file_path": "target.txt", "content": strings.Repeat("B", 5000)}, &actool.ToolContext{WorkingDir: dir})
	if !res.IsError {
		t.Fatal("must fail")
	}
	if got := readExact(t, target); got != original {
		t.Fatalf("original destroyed: len=%d, want %d unchanged", len(got), len(original))
	}
}
