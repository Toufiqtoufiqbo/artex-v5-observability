package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestProveGoalIdempotentWhenAlreadyMet(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("[proof] idempotent", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	local := d.Exploration(task.ExplorationID)
	goalID, err := local.AddNode(db.KindGoal, map[string]any{"text": "local goal"}, 0, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	factID, err := local.AddNode(db.KindFact, map[string]any{"summary": "confirmed", "detail": "GET /x returned HTTP/1.1 200"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(local, "worker")
	tools.SetTaskID(task.ID)
	tools.SetEvidenceVerifier(&fakeEvidenceVerifier{})
	input := json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"proven"}`, goalID, factID))

	first, err := tools.proveGoal().Call(context.Background(), input, nil)
	if err != nil || first.IsError {
		t.Fatalf("first prove_goal failed: isError=%v err=%v text=%s", first.IsError, err, first.Flatten())
	}
	second, err := tools.proveGoal().Call(context.Background(), input, nil)
	if err != nil || second.IsError {
		t.Fatalf("second prove_goal failed: isError=%v err=%v text=%s", second.IsError, err, second.Flatten())
	}
	if !strings.Contains(second.Flatten(), "already marked met") {
		t.Fatalf("repeated prove_goal with the same evidence should be a no-op, got %s", second.Flatten())
	}
}

// A met goal must not become a one-way door: a DIFFERENT, gated piece of
// evidence may still be attached as additional proof, while the goal stays met.
func TestProveGoalAllowsNewEvidenceAfterMet(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("[proof] more evidence", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	local := d.Exploration(task.ExplorationID)
	goalID, err := local.AddNode(db.KindGoal, map[string]any{"text": "local goal"}, 0, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	factA, err := local.AddNode(db.KindFact, map[string]any{"summary": "first", "detail": "GET /a returned HTTP/1.1 200"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	factB, err := local.AddNode(db.KindFact, map[string]any{"summary": "second", "detail": "GET /b returned HTTP/1.1 200"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(local, "worker")
	tools.SetTaskID(task.ID)
	tools.SetEvidenceVerifier(&fakeEvidenceVerifier{})

	call := func(ev int64) string {
		in := json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"proven"}`, goalID, ev))
		res, err := tools.proveGoal().Call(context.Background(), in, nil)
		if err != nil || res.IsError {
			t.Fatalf("prove_goal(%d) failed: isError=%v err=%v text=%s", ev, res.IsError, err, res.Flatten())
		}
		return res.Flatten()
	}
	call(factA)
	got := call(factB)
	if !strings.Contains(got, "additional proof") {
		t.Fatalf("new evidence on a met goal should be linked, got %s", got)
	}
	linked, err := local.HasEdge(factB, db.RelProves, goalID)
	if err != nil || !linked {
		t.Fatalf("expected edge factB->goal, linked=%v err=%v", linked, err)
	}
	node, err := local.GetNode(goalID)
	if err != nil || node == nil || node.State != "met" {
		t.Fatalf("goal should stay met, node=%+v err=%v", node, err)
	}
}
