package server

// Phase 2.1.2 worker lifecycle tests. They drive the real Engine worker path
// (intent claim, Execute, settlement, ControlWork) with a deterministic fake
// model provider, plus the archive worker hand-off and shutdown join.

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type phase212WorkerFixture struct {
	m      *Manager
	s      *Server
	task   *Task
	ctx    context.Context
	cancel context.CancelFunc
}

func newPhase212WorkerFixture(t *testing.T, name string) *phase212WorkerFixture {
	t.Helper()
	m := phase212NewManager(t, t.TempDir())
	// Worker assembly consults the package-global agent.ToolResolve. Production
	// wires it in NewServer; point it at this test's DB so it never reads a
	// previous test's closed database.
	wireTools(m.pg, nil)
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		ctx: ctx, m: m, engine: NewEngine(m),
		chatBusy:   map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{},
	}
	task, err := m.CreateTask(name, "worker lifecycle", nil, 0, 0)
	if err != nil {
		_ = m.Close()
		t.Fatalf("create task: %v", err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		cancel()
		s.engine.StopTask(task.ID)
		_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = m.pg.DeleteTask(tid)
		_ = m.Close()
	})
	return &phase212WorkerFixture{m: m, s: s, task: task, ctx: ctx, cancel: cancel}
}

func (f *phase212WorkerFixture) addIntent(t *testing.T, state string) int64 {
	t.Helper()
	id, err := f.task.Store.AddNode(db.KindIntent, map[string]any{"summary": "phase212 worker"}, 1, state, "", nil)
	if err != nil {
		t.Fatalf("add intent: %v", err)
	}
	return id
}

func (f *phase212WorkerFixture) worker(t *testing.T, complete func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error)) *agent.Worker {
	t.Helper()
	worker := agent.NewWorker(retestProvider{complete: complete}, "test", f.m.dir, nil, 10000, 1)
	worker.SetNonStreaming(func() bool { return true })
	return worker
}

func (f *phase212WorkerFixture) runWorker(worker *agent.Worker) error {
	if !f.s.engine.beginTaskOperation(f.task.ID) {
		return errors.New("task operation admission rejected")
	}
	defer f.s.engine.decInflight(f.task.ID)
	if !f.s.engine.runWorkerStep(f.ctx, f.task, "work#1", worker) {
		return errors.New("worker did not claim the seeded intent")
	}
	return nil
}

func phase212IntentState(t *testing.T, store *db.ExplorationStore, intentID int64) string {
	t.Helper()
	node, err := store.GetNode(intentID)
	if err != nil {
		t.Fatalf("get intent %d: %v", intentID, err)
	}
	if node == nil {
		t.Fatalf("intent %d disappeared", intentID)
	}
	return node.State
}

func TestPhase212UnexpectedWorkerErrorIsVisibleAndSettles(t *testing.T) {
	f := newPhase212WorkerFixture(t, "unexpected worker error")
	intentID := f.addIntent(t, "open")
	providerErr := errors.New("provider exploded")
	worker := f.worker(t, func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{}, "", llm.Usage{}, providerErr
	})
	if err := f.runWorker(worker); err != nil {
		t.Fatal(err)
	}
	if got := phase212IntentState(t, f.task.Store, intentID); got != "blocked" {
		t.Fatalf("intent state = %q, want blocked (unexpected provider error)", got)
	}
	if got := f.s.engine.inflightCount(f.task.ID); got != 0 {
		t.Fatalf("inflight operations after worker error = %d, want 0", got)
	}
	if got := f.s.engine.ActiveLLMCalls(f.task.ID); got != 0 {
		t.Fatalf("active LLM calls after worker error = %d, want 0", got)
	}
	if got := f.m.TaskStatus(f.task.ID); isTerminalStatus(got) {
		t.Fatalf("task status = %q, want non-terminal (no false completion)", got)
	}
	if task, err := f.m.pg.GetTask(mustPhase212Int(f.task.ID)); err != nil || task == nil {
		t.Fatalf("task disappeared after worker error: %+v (%v)", task, err)
	}
}

func TestPhase212ControlledFailureAfterOperationStarts(t *testing.T) {
	f := newPhase212WorkerFixture(t, "controlled worker failure")
	intentID := f.addIntent(t, "open")
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	worker := f.worker(t, func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		once.Do(func() { close(started) })
		<-release
		return llm.Message{}, "", llm.Usage{}, errors.New("controlled executor failure")
	})
	done := make(chan error, 1)
	go func() { done <- f.runWorker(worker) }()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("worker never reached the provider")
	}
	if got := f.s.engine.inflightCount(f.task.ID); got != 1 {
		t.Fatalf("inflight operations while blocked = %d, want 1", got)
	}
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer waitCancel()
	if err := f.s.waitTaskQuiescent(waitCtx, f.task.ID); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("quiescence while operation active = %v, want deadline exceeded", err)
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("worker did not settle after its controlled failure")
	}
	if got := phase212IntentState(t, f.task.Store, intentID); got != "blocked" {
		t.Fatalf("intent state = %q, want blocked", got)
	}
	if got := f.s.engine.inflightCount(f.task.ID); got != 0 {
		t.Fatalf("inflight operations after settlement = %d, want 0", got)
	}
	if task, err := f.m.pg.GetTask(mustPhase212Int(f.task.ID)); err != nil || task == nil {
		t.Fatalf("task disappeared after controlled failure: %+v (%v)", task, err)
	}
}

func TestPhase212ControlWorkCancelsBlockedWorker(t *testing.T) {
	f := newPhase212WorkerFixture(t, "cancel blocked worker")
	intentID := f.addIntent(t, "open")
	started := make(chan struct{})
	cause := make(chan string, 1)
	worker := f.worker(t, func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		close(started)
		<-ctx.Done()
		code, _, _, _ := agent.AbortReason(ctx)
		cause <- code
		return llm.Message{}, "end_turn", llm.Usage{}, ctx.Err()
	})
	done := make(chan error, 1)
	go func() { done <- f.runWorker(worker) }()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("worker never reached the provider")
	}
	control := make(chan error, 1)
	go func() { control <- f.s.engine.ControlWork(context.Background(), intentID, "pause") }()
	select {
	case err := <-control:
		if err != nil {
			t.Fatalf("ControlWork pause: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ControlWork did not return after cancellation")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("cancelled worker did not settle")
	}
	if got := <-cause; got != "work_paused_by_user" {
		t.Fatalf("worker cancellation cause = %q, want work_paused_by_user", got)
	}
	if got := phase212IntentState(t, f.task.Store, intentID); got != "paused" {
		t.Fatalf("intent state after cancellation = %q, want paused", got)
	}
	if got := f.s.engine.inflightCount(f.task.ID); got != 0 {
		t.Fatalf("inflight operations after cancellation = %d, want 0", got)
	}
	f.s.engine.workMu.Lock()
	_, retained := f.s.engine.work[intentID]
	f.s.engine.workMu.Unlock()
	if retained {
		t.Fatal("work control handle retained after settlement")
	}
	if err := f.s.engine.ControlWork(context.Background(), intentID, "cancel"); !errors.Is(err, errWorkControlConflict) {
		t.Fatalf("second control error = %v, want conflict (no duplicate run)", err)
	}
}

func TestPhase212ArchiveFailureDuringActiveTaskTransition(t *testing.T) {
	f := newPhase212WorkerFixture(t, "archive transition with live worker")
	aIntent := f.addIntent(t, "open")
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	aWorker := f.worker(t, func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		once.Do(func() { close(started) })
		<-release
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
	})
	aDone := make(chan error, 1)
	go func() { aDone <- f.runWorker(aWorker) }()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("task A worker never started")
	}

	// Task B is paused and queued for archiving. Its archive transition fails at
	// the staging checkpoint while task A's worker is still in flight.
	bTask, err := f.m.CreateTask("archive failure sibling", "worker B", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	bID := mustPhase212Int(bTask.ID)
	defer func() {
		_, _ = f.m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, bID)
		_ = f.m.pg.DeleteTask(bID)
	}()
	if err := f.m.pg.SetPaused(bID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := f.m.pg.QueueTaskArchive(bID)
	if err != nil {
		t.Fatal(err)
	}
	taskArchiveCheckpointHook = func(point string) error {
		if point == phase212CheckpointA {
			return errors.New("controlled archive staging failure")
		}
		return nil
	}
	t.Cleanup(func() { taskArchiveCheckpointHook = nil })
	if err := f.s.runOneTaskArchiveJob(); err == nil || !strings.Contains(err.Error(), "controlled archive staging failure") {
		t.Fatalf("archive job error = %v, want controlled staging failure", err)
	}
	failed, err := f.m.pg.GetTaskArchive(archive.ID)
	if err != nil || failed == nil {
		t.Fatalf("failed archive row: %+v (%v)", failed, err)
	}
	if failed.State != db.ArchiveFailed {
		t.Fatalf("archive state = %q, want %q", failed.State, db.ArchiveFailed)
	}
	if task, err := f.m.pg.GetTask(bID); err != nil || task == nil {
		t.Fatalf("archived task B falsely completed/removed: %+v (%v)", task, err)
	}
	if got := f.s.engine.inflightCount(f.task.ID); got != 1 {
		t.Fatalf("sibling task A inflight = %d, want 1 (unaffected)", got)
	}

	close(release)
	select {
	case err := <-aDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("task A worker did not settle after archive failure")
	}
	if got := phase212IntentState(t, f.task.Store, aIntent); got != "done" {
		t.Fatalf("task A intent state = %q, want done", got)
	}

	// The failed transition is recoverable: a clean retry must complete exactly
	// once without disturbing task A's settled state.
	taskArchiveCheckpointHook = nil
	retried, err := f.m.pg.QueueTaskArchive(bID)
	if err != nil {
		t.Fatalf("retry queue: %v", err)
	}
	if retried.ID != archive.ID {
		t.Fatalf("retry archive id = %d, want reused id %d", retried.ID, archive.ID)
	}
	if err := f.s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("archive retry: %v", err)
	}
	ready, err := f.m.pg.GetTaskArchive(archive.ID)
	if err != nil || ready == nil || ready.State != db.ArchiveReady {
		t.Fatalf("archive retry state = %+v (%v)", ready, err)
	}
	var archiveRows, readyRows int
	if err := f.m.pg.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE state='ready') FROM task_archives WHERE task_id=$1`, bID).
		Scan(&archiveRows, &readyRows); err != nil {
		t.Fatalf("count archive rows: %v", err)
	}
	if archiveRows != 1 || readyRows != 1 {
		t.Fatalf("archive rows for task B = %d total / %d ready, want exactly 1 completed archive", archiveRows, readyRows)
	}
	if got := phase212IntentState(t, f.task.Store, aIntent); got != "done" {
		t.Fatalf("task A intent changed after sibling archive retry: %q", got)
	}
}

func TestPhase212ShutdownWaitsForArchiveWorkerBeforeStoreClose(t *testing.T) {
	m := phase212NewManager(t, t.TempDir())
	wireTools(m.pg, nil)
	dataDir := m.dir
	task, err := m.CreateTask("shutdown archive join", "archive join", nil, 0, 0)
	if err != nil {
		_ = m.Close()
		t.Fatal(err)
	}
	tid := mustPhase212Int(task.ID)
	if err := m.pg.SetPaused(tid, true); err != nil {
		_ = m.Close()
		t.Fatal(err)
	}
	archive, err := m.pg.QueueTaskArchive(tid)
	if err != nil {
		_ = m.Close()
		t.Fatal(err)
	}
	reached := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	taskArchiveCheckpointHook = func(point string) error {
		if point == phase212CheckpointD {
			once.Do(func() { close(reached) })
			<-release
		}
		return nil
	}
	t.Cleanup(func() { taskArchiveCheckpointHook = nil })

	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{ctx: ctx, m: m, engine: NewEngine(m)}
	s.startTaskArchiveWorker()
	select {
	case <-reached:
	case <-time.After(10 * time.Second):
		cancel()
		_ = m.Close()
		t.Fatal("archive worker did not reach the pre-DB checkpoint")
	}
	cancel()
	waitDone := make(chan struct{})
	go func() { s.Wait(); close(waitDone) }()
	select {
	case <-waitDone:
		close(release)
		_ = m.Close()
		t.Fatal("Server.Wait returned while the archive job was still in flight")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-waitDone:
	case <-time.After(10 * time.Second):
		_ = m.Close()
		t.Fatal("Server.Wait did not join the archive worker")
	}
	if err := m.Close(); err != nil {
		t.Fatalf("manager close after Wait: %v", err)
	}

	// Reopening after the joined shutdown must find a settled, readable archive
	// rather than a half-committed job.
	m2, err := NewManager(dataDir, "")
	if err != nil {
		t.Fatalf("manager reopen after shutdown: %v", err)
	}
	t.Cleanup(func() { _ = m2.Close() })
	t.Cleanup(func() { _, _ = m2.pg.Exec(`DELETE FROM task_archives WHERE id=$1`, archive.ID) })
	ready, err := m2.pg.GetTaskArchive(archive.ID)
	if err != nil || ready == nil || ready.State != db.ArchiveReady {
		t.Fatalf("archive after joined shutdown = %+v (%v)", ready, err)
	}
	if _, err := os.Stat(ready.ArchivePath); err != nil {
		t.Fatalf("archive package after joined shutdown: %v", err)
	}
}

func mustPhase212Int(value string) int64 {
	id, _ := strconv.ParseInt(value, 10, 64)
	return id
}
