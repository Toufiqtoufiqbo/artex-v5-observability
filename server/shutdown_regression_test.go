package server

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// TestServerShutdownStopsWorkersAndTempDirs exercises the test-lifecycle
// contract the TempDir cleanup failures violated: after the server context is
// cancelled, its background workers stop, the manager's DB close returns, and
// the test TempDirs are removable empty.
func TestServerShutdownStopsWorkersAndTempDirs(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	root := t.TempDir()
	s := New(ctx, m, root, root, root)

	task, err := m.CreateTask("shutdown fixture", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()

	cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.archiveWG.Wait()
		<-s.side.done
	}()
	deadline := time.After(10 * time.Second)
	select {
	case <-done:
	case <-deadline:
		t.Fatal("server workers did not stop within 10s")
	}

	if err := m.Close(); err != nil {
		t.Fatalf("manager close: %v", err)
	}

	// Nothing may legitimately remain under the task trees except the task
	// output directories the test itself owns; the manager-wide tree must be
	// removable.
	removed := make(chan error, 1)
	go func() { removed <- os.RemoveAll(root) }()
	select {
	case err := <-removed:
		if err != nil {
			t.Fatalf("remove server temp tree: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server temp tree removal did not finish within 10s")
	}

	// Manager dir itself was a TempDir owned by the test; assert it can be
	// removed now that workers are joined.
	mgrDir := filepath.Clean(m.dir)
	if _, err := os.Stat(mgrDir); err == nil {
		if err := os.RemoveAll(mgrDir); err != nil {
			t.Fatalf("remove manager temp tree: %v", err)
		}
	}
}
