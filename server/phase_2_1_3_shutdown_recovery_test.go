package server

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// phase213WaitUntil polls a condition with a bounded watchdog. Tests use it to
// wait for observable state (a blocked statement, a committed row) instead of
// sleeping for an assumed duration.
func phase213WaitUntil(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, what)
}

func phase213WaitClosed(t *testing.T, ch <-chan struct{}, timeout time.Duration, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(timeout):
		t.Fatalf("timed out after %s waiting for %s", timeout, what)
	}
}

func phase213LockTable(t *testing.T, m *Manager, table string) *sql.Tx {
	t.Helper()
	tx, err := m.pg.Begin()
	if err != nil {
		t.Fatalf("begin lock transaction: %v", err)
	}
	if _, err := tx.Exec("LOCK TABLE " + table + " IN ACCESS EXCLUSIVE MODE"); err != nil {
		_ = tx.Rollback()
		t.Fatalf("lock %s: %v", table, err)
	}
	return tx
}

// phase213WaitBlocked waits until a SELECT against table is visibly waiting on
// a PostgreSQL lock in another backend. It distinguishes the test's own LOCK
// statement (which holds the lock) from the blocked reader.
func phase213WaitBlocked(t *testing.T, m *Manager, table string, timeout time.Duration) {
	t.Helper()
	phase213WaitUntil(t, timeout, "a backend blocked reading "+table, func() bool {
		var n int
		err := m.pg.QueryRow(`SELECT count(*) FROM pg_stat_activity
WHERE datname = current_database()
  AND wait_event_type = 'Lock'
  AND query LIKE 'SELECT%'
  AND query ILIKE '%' || $1 || '%'`, table).Scan(&n)
		return err == nil && n > 0
	})
}

func TestPhase213BackgroundGateJoinsAndRefusesNewWork(t *testing.T) {
	var gate backgroundTasks
	started := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan struct{})
	if !gate.Go(func() {
		close(started)
		<-release
		close(finished)
	}) {
		t.Fatal("Go refused work before shutdown")
	}
	<-started
	if n := gate.activeCount(); n != 1 {
		t.Fatalf("active routines = %d, want 1", n)
	}

	shutdownDone := make(chan struct{})
	go func() {
		gate.Shutdown()
		close(shutdownDone)
	}()
	select {
	case <-shutdownDone:
		t.Fatal("Shutdown returned while a registered routine was still running")
	case <-time.After(100 * time.Millisecond):
	}

	ranLate := make(chan struct{}, 1)
	if gate.Go(func() { ranLate <- struct{}{} }) {
		t.Fatal("Go accepted work after shutdown began")
	}
	select {
	case <-ranLate:
		t.Fatal("routine registered after shutdown still ran")
	default:
	}

	close(release)
	phase213WaitClosed(t, finished, 5*time.Second, "registered routine to finish")
	phase213WaitClosed(t, shutdownDone, 5*time.Second, "Shutdown to join the routine")
	if n := gate.activeCount(); n != 0 {
		t.Fatalf("active routines after Shutdown = %d, want 0", n)
	}
	gate.Shutdown() // repeated shutdown must not panic or deadlock
}

func TestPhase213WaitJoinsMCPDiscoveryBeforeStoreClose(t *testing.T) {
	m := phase212NewManager(t, t.TempDir())
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())

	// Hold an ACCESS EXCLUSIVE lock so the real discovery routine is stuck
	// inside a database read that does not take a context.
	tx := phase213LockTable(t, m, "mcp_servers")
	if !s.background.Go(s.discoverEmptyMCPsOnStartup) {
		_ = tx.Rollback()
		t.Fatal("could not register MCP discovery")
	}
	phase213WaitBlocked(t, m, "mcp_servers", 20*time.Second)

	waitDone := make(chan struct{})
	go func() {
		s.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
		_ = tx.Rollback()
		t.Fatal("Server.Wait returned while MCP discovery was still blocked in PostgreSQL")
	case <-time.After(200 * time.Millisecond):
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("release mcp_servers lock: %v", err)
	}
	phase213WaitClosed(t, waitDone, 30*time.Second, "Server.Wait to join MCP discovery")
	if n := s.background.activeCount(); n != 0 {
		t.Fatalf("tracked routines still active before Manager.Close: %d", n)
	}
	s.Wait() // repeated shutdown
}

func TestPhase213NotifierSettlesWhenServerContextCancelled(t *testing.T) {
	m := phase212NewManager(t, t.TempDir())
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())

	// The notifier's first query reads notification_channels with the server
	// context. Holding the table lock parks it inside that query.
	tx := phase213LockTable(t, m, "notification_channels")
	phase213WaitBlocked(t, m, "notification_channels", 25*time.Second)

	waitDone := make(chan struct{})
	go func() {
		s.Wait()
		close(waitDone)
	}()
	// Wait must cancel the server context, which aborts the blocked query; it
	// must not require the lock to be released.
	phase213WaitClosed(t, waitDone, 20*time.Second, "Server.Wait to settle the notifier after cancellation")
	if err := tx.Rollback(); err != nil {
		t.Fatalf("release notification_channels lock: %v", err)
	}
	if n := s.background.activeCount(); n != 0 {
		t.Fatalf("tracked routines still active before Manager.Close: %d", n)
	}
	s.Wait()
}

func TestPhase213ArchiveStartupRecoveryFailsClosed(t *testing.T) {
	m := phase212NewManager(t, t.TempDir())
	t.Cleanup(func() { _ = m.Close() })

	mk := func(label string) (*Task, *db.TaskArchive) {
		t.Helper()
		task, err := m.CreateTask(label, label, nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		id := mustPhase212Int(task.ID)
		if err := m.pg.SetPaused(id, true); err != nil {
			t.Fatal(err)
		}
		archive, err := m.pg.QueueTaskArchive(id)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, id)
			_ = m.pg.DeleteTask(id)
		})
		return task, archive
	}

	// A: an interrupted active job that only RecoverTaskArchiveJobs can
	// normalize. B: a queued job a wrongly-started worker would process while
	// A is still ambiguous.
	taskA, archiveA := mk("phase213 recovery A")
	taskB, archiveB := mk("phase213 recovery B")
	if _, err := m.pg.Exec(`UPDATE task_archives SET state='archiving', phase='running' WHERE id=$1`, archiveA.ID); err != nil {
		t.Fatal(err)
	}

	original := taskArchiveRecoverJobs
	taskArchiveRecoverJobs = func(*db.DB) error { return errors.New("injected recovery failure") }
	t.Cleanup(func() { taskArchiveRecoverJobs = original })

	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{ctx: ctx, m: m, engine: NewEngine(m)}
	s.startTaskArchiveWorker()

	if s.archiveRecoveryErr == nil {
		t.Fatal("startup recovery failure was not recorded")
	}
	if !strings.Contains(s.archiveRecoveryErr.Error(), "injected recovery failure") {
		t.Fatalf("recovery error = %v, want the injected cause", s.archiveRecoveryErr)
	}
	if n := s.background.activeCount(); n != 0 {
		t.Fatalf("archive worker started despite failed recovery (active=%d)", n)
	}
	// The database is still usable: the failure was a recovery error, not a
	// permanent outage that would make every later check meaningless.
	if _, err := m.pg.GetTaskArchive(archiveB.ID); err != nil {
		t.Fatalf("database read after recovery failure: %v", err)
	}
	assertState := func(id int64, want string) {
		t.Helper()
		item, err := m.pg.GetTaskArchive(id)
		if err != nil || item == nil || item.State != want {
			t.Fatalf("archive %d = %+v (%v), want state %q", id, item, err, want)
		}
	}
	assertState(archiveA.ID, db.Archiving)
	assertState(archiveB.ID, db.ArchiveQueued)
	cancel()
	s.Wait()
	assertState(archiveA.ID, db.Archiving)
	assertState(archiveB.ID, db.ArchiveQueued)

	// A later clean startup must recover A and process B.
	taskArchiveRecoverJobs = original
	ctx2, cancel2 := context.WithCancel(context.Background())
	s2 := &Server{ctx: ctx2, m: m, engine: NewEngine(m)}
	s2.startTaskArchiveWorker()
	if s2.archiveRecoveryErr != nil {
		cancel2()
		s2.Wait()
		t.Fatalf("clean startup recovery error: %v", s2.archiveRecoveryErr)
	}
	waitPhase212ArchiveReady(t, m.pg, archiveB.ID, 45*time.Second)
	assertState(archiveA.ID, db.ArchiveFailed)
	requeued, err := m.pg.QueueTaskArchive(mustPhase212Int(taskA.ID))
	if err != nil {
		cancel2()
		s2.Wait()
		t.Fatalf("requeue failed archive: %v", err)
	}
	if requeued.ID != archiveA.ID {
		cancel2()
		s2.Wait()
		t.Fatalf("recovery created archive %d, want reuse of %d", requeued.ID, archiveA.ID)
	}
	waitPhase212ArchiveReady(t, m.pg, archiveA.ID, 45*time.Second)
	cancel2()
	s2.Wait()
	if _, err := m.pg.GetTask(mustPhase212Int(taskB.ID)); err != nil {
		t.Fatalf("task B after archive: %v", err)
	}
}
