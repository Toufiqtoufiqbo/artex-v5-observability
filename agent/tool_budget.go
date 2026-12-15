package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"

	actool "github.com/Autumn-27/norma/tool"
)

// Phase 2.3.1 - execution-time tool invocation budget.
//
// The benchmark's MaxToolInvocations used to be checked only after a task had
// finished, which cannot prevent the extra invocations. Each tool dispatch now
// passes through a per-task counter that checks the cap BEFORE the underlying
// tool runs; the first disallowed invocation never executes. A cap of 0 (or no
// entry for the task) means unlimited, so normal agent surfaces are unchanged.
type toolBudgetState struct {
	limit      int
	used       atomic.Int64
	rejected   atomic.Int64
	cancel     func()
	cancelOnce sync.Once
}

var toolBudgets sync.Map // task id (int64) -> *toolBudgetState

// SetTaskToolBudget installs a per-task tool dispatch cap. cancel, when
// non-nil, is invoked once when the cap is first exceeded so the caller can
// stop the task cleanly.
func SetTaskToolBudget(taskID int64, limit int, cancel func()) {
	if taskID <= 0 {
		return
	}
	toolBudgets.Store(taskID, &toolBudgetState{limit: limit, cancel: cancel})
}

// ClearTaskToolBudget drops a task's cap (call on every exit path).
func ClearTaskToolBudget(taskID int64) { toolBudgets.Delete(taskID) }

// TaskToolBudgetCounts returns (attempted, executed, rejected) for a task.
// attempted counts every dispatch that reached the guard; executed counts the
// ones the underlying tool actually ran; rejected counts the ones refused at
// the cap. attempted = executed + rejected.
func TaskToolBudgetCounts(taskID int64) (attempted, executed, rejected int64) {
	v, ok := toolBudgets.Load(taskID)
	if !ok {
		return 0, 0, 0
	}
	st := v.(*toolBudgetState)
	attempted = st.used.Load()
	rejected = st.rejected.Load()
	return attempted, attempted - rejected, rejected
}

func consumeToolBudget(taskID int64) error {
	v, ok := toolBudgets.Load(taskID)
	if !ok {
		return nil
	}
	st := v.(*toolBudgetState)
	n := st.used.Add(1)
	if st.limit > 0 && n > int64(st.limit) {
		st.rejected.Add(1)
		if st.cancel != nil {
			// Exactly one cancellation notification even under concurrent
			// rejection.
			st.cancelOnce.Do(st.cancel)
		}
		return fmt.Errorf("tool invocation budget exceeded: at most %d tool calls are allowed for this task", st.limit)
	}
	return nil
}

// toolBudgetGuard counts one dispatch and refuses it when the task's cap is
// already reached.
type toolBudgetGuard struct {
	actool.CoreTool
	taskID int64
}

func (g toolBudgetGuard) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if err := consumeToolBudget(g.taskID); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return g.CoreTool.Call(ctx, in, tc)
}

// GuardToolBudget wraps a tool surface with the per-task dispatch cap. It is a
// no-op for taskID<=0 so surfaces without a task keep their behavior.
func GuardToolBudget(ts []actool.CoreTool, taskID int64) []actool.CoreTool {
	if taskID <= 0 {
		return ts
	}
	out := make([]actool.CoreTool, 0, len(ts))
	for _, t := range ts {
		out = append(out, toolBudgetGuard{CoreTool: t, taskID: taskID})
	}
	return out
}
