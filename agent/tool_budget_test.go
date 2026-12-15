package agent

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// Phase 2.3.1 - the per-task tool dispatch cap is checked BEFORE execution:
// the first invocation over the cap must never run the underlying tool.

func countingProbe(runs *atomic.Int64) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "CountingProbe",
		Description: "test probe",
		Schema:      map[string]any{"type": "object"},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			runs.Add(1)
			return actool.Text("ran"), nil
		},
	})
}

func TestGuardToolBudgetBlocksFirstDisallowedInvocation(t *testing.T) {
	var runs atomic.Int64
	const taskID int64 = 7001
	SetTaskToolBudget(taskID, 2, nil)
	t.Cleanup(func() { ClearTaskToolBudget(taskID) })
	tools := GuardToolBudget([]actool.CoreTool{countingProbe(&runs)}, taskID)
	ctx := context.Background()
	tc := &actool.ToolContext{}

	for i := 0; i < 2; i++ {
		if _, err := tools[0].Call(ctx, json.RawMessage(`{}`), tc); err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
	}
	res, err := tools[0].Call(ctx, json.RawMessage(`{}`), tc)
	if err != nil {
		t.Fatalf("guarded call returned a Go error instead of a tool error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("third call must be refused: %q", res.Flatten())
	}
	if runs.Load() != 2 {
		t.Fatalf("first disallowed invocation executed: runs=%d, want 2", runs.Load())
	}
	used, executed, rejected := TaskToolBudgetCounts(taskID)
	if used != 3 || executed != 2 || rejected != 1 {
		t.Fatalf("counts=%d/%d/%d, want 3/2/1", used, executed, rejected)
	}
}

func TestGuardToolBudgetCancelsOnExhaustion(t *testing.T) {
	var runs atomic.Int64
	const taskID int64 = 7002
	var canceled atomic.Bool
	SetTaskToolBudget(taskID, 1, func() { canceled.Store(true) })
	t.Cleanup(func() { ClearTaskToolBudget(taskID) })
	tools := GuardToolBudget([]actool.CoreTool{countingProbe(&runs)}, taskID)

	if _, err := tools[0].Call(context.Background(), json.RawMessage(`{}`), &actool.ToolContext{}); err != nil {
		t.Fatal(err)
	}
	if canceled.Load() {
		t.Fatal("cancel must not fire before the cap is reached")
	}
	if res, _ := tools[0].Call(context.Background(), json.RawMessage(`{}`), &actool.ToolContext{}); !res.IsError {
		t.Fatal("second call must be refused")
	}
	if !canceled.Load() {
		t.Fatal("exhaustion must invoke the cancel callback")
	}
	if runs.Load() != 1 {
		t.Fatalf("runs=%d, want 1", runs.Load())
	}
}

func TestGuardToolBudgetWithoutTaskIsTransparent(t *testing.T) {
	var runs atomic.Int64
	tools := GuardToolBudget([]actool.CoreTool{countingProbe(&runs)}, 0)
	for i := 0; i < 5; i++ {
		if _, err := tools[0].Call(context.Background(), json.RawMessage(`{}`), &actool.ToolContext{}); err != nil {
			t.Fatal(err)
		}
	}
	if runs.Load() != 5 {
		t.Fatalf("no-task surface changed: runs=%d", runs.Load())
	}
}

func TestGuardToolBudgetConcurrentDispatchesNeverExceedCap(t *testing.T) {
	var runs atomic.Int64
	const taskID int64 = 7003
	SetTaskToolBudget(taskID, 5, nil)
	t.Cleanup(func() { ClearTaskToolBudget(taskID) })
	tools := GuardToolBudget([]actool.CoreTool{countingProbe(&runs)}, taskID)

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = tools[0].Call(context.Background(), json.RawMessage(`{}`), &actool.ToolContext{})
		}()
	}
	wg.Wait()
	if runs.Load() != 5 {
		t.Fatalf("underlying tool ran %d times, want exactly the cap 5", runs.Load())
	}
	attempted, executed, rejected := TaskToolBudgetCounts(taskID)
	if attempted != 50 || executed != 5 || rejected != 45 {
		t.Fatalf("counts=%d/%d/%d, want 50/5/45", attempted, executed, rejected)
	}
	// The counter is per task and does not leak.
	if a, e, rj := TaskToolBudgetCounts(taskID + 1); a != 0 || e != 0 || rj != 0 {
		t.Fatalf("counter leaked to another task: %d/%d/%d", a, e, rj)
	}
}

func TestGuardToolBudgetCancelsOnceUnderConcurrency(t *testing.T) {
	var canceled atomic.Int64
	const taskID int64 = 7004
	SetTaskToolBudget(taskID, 1, func() { canceled.Add(1) })
	t.Cleanup(func() { ClearTaskToolBudget(taskID) })
	var runs atomic.Int64
	tools := GuardToolBudget([]actool.CoreTool{countingProbe(&runs)}, taskID)

	if _, err := tools[0].Call(context.Background(), json.RawMessage(`{}`), &actool.ToolContext{}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = tools[0].Call(context.Background(), json.RawMessage(`{}`), &actool.ToolContext{})
		}()
	}
	wg.Wait()
	if canceled.Load() != 1 {
		t.Fatalf("cancel invoked %d times, want exactly 1", canceled.Load())
	}
	if runs.Load() != 1 {
		t.Fatalf("underlying tool ran %d times, want 1", runs.Load())
	}
}
