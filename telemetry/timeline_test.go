package telemetry

import (
	"testing"
)

func TestBuildTimelineNestsAndSorts(t *testing.T) {
	e1 := NewEvent(EngineTaskStarted, "engine", "t1")
	e2 := NewEvent(WorkerExecutionStarted, "worker", "t1")
	e3 := NewEvent(PlannerPlanStarted, "planner", "t1")
	e1.End(OutcomeOK, "")
	e3.End(OutcomeOK, "")
	e2.End(OutcomeOK, "")
	tl := BuildTimeline([]*Event{e2, e1, e3}, "t1")
	if len(tl.Flat) != 3 {
		t.Fatalf("flat=%d", len(tl.Flat))
	}
	tl.SortFlat()
	if len(tl.Flat) != 3 {
		t.Fatalf("flat=%d", len(tl.Flat))
	}
	for i := 1; i < len(tl.Flat); i++ {
		if tl.Flat[i-1].StartedAt.After(tl.Flat[i].StartedAt) {
			t.Fatalf("timeline not sorted: %v", tl.Flat)
		}
	}
	seen := map[string]bool{}
	for _, e := range tl.Flat {
		seen[string(e.EventType)] = true
	}
	if len(seen) != 3 || !seen[string(EngineTaskStarted)] {
		t.Fatalf("flat set = %v", seen)
	}
	if len(tl.Root.Children) == 0 || len(tl.Root.Children[0].Children) == 0 {
		t.Fatal("timeline nesting empty")
	}
	totals, counts := tl.Durations()
	if counts["engine:0"]+counts["engine"] != 1 {
		t.Fatalf("counts=%v", counts)
	}
	if _, ok := totals["engine"]; !ok {
		t.Fatal("totals missing engine")
	}
}

func TestBuildTimelineClosesCompletionEvents(t *testing.T) {
	// Engine STARTED does not carry a parent id in older logs: the type
	// fallback must close it. Worker completion carries an explicit parent.
	engineStart := NewEvent(EngineTaskStarted, "engine", "t1")
	workerStart := NewChildEvent(WorkerExecutionStarted, "worker", "t1", engineStart)
	workerDone := NewChildEvent(WorkerExecutionCompleted, "worker", "t1", workerStart)
	workerDone.End(OutcomeOK, "")
	engineDone := NewEvent(EngineTaskCompleted, "engine", "t1") // no parent id
	engineDone.End(OutcomeOK, "")
	after := NewEvent(WorkerExecutionStarted, "worker", "t1")

	tl := BuildTimeline([]*Event{
		engineStart, workerStart, workerDone, engineDone, after,
	}, "t1")

	if len(tl.Root.Children) != 2 {
		t.Fatalf("root children=%d, want 2 (engine span and the later worker)", len(tl.Root.Children))
	}
	engineNode := tl.Root.Children[0]
	if engineNode.Event.EventType != EngineTaskStarted {
		t.Fatalf("first root child=%s", engineNode.Event.EventType)
	}
	for _, ch := range engineNode.Children {
		if ch.Event.EventType == WorkerExecutionStarted {
			continue
		}
		if ch.Event.EventType != EngineTaskCompleted {
			t.Fatalf("unexpected engine child %s", ch.Event.EventType)
		}
	}
	var workerNode *TimelineNode
	for _, ch := range engineNode.Children {
		if ch.Event.EventType == WorkerExecutionStarted {
			workerNode = ch
		}
	}
	if workerNode == nil || len(workerNode.Children) != 1 || workerNode.Children[0].Event.EventType != WorkerExecutionCompleted {
		t.Fatalf("worker span not closed with its completion: %+v", workerNode)
	}
	if tl.Root.Children[1].Event.EventType != WorkerExecutionStarted {
		t.Fatalf("post-completion event leaked into the engine span: %s", tl.Root.Children[1].Event.EventType)
	}
}

func TestBuildTimelineClosesPlannerWithParentID(t *testing.T) {
	start := NewEvent(PlannerPlanStarted, "planner", "t1")
	done := NewChildEvent(PlannerPlanCompleted, "planner", "t1", start)
	done.End(OutcomeOK, "")
	tl := BuildTimeline([]*Event{start, done}, "t1")
	node := tl.Root.Children[0]
	if node.Event.EventType != PlannerPlanStarted || len(node.Children) != 1 {
		t.Fatalf("planner span not closed: %+v", node)
	}
	if node.Children[0].Event.EventType != PlannerPlanCompleted {
		t.Fatalf("planner child=%s", node.Children[0].Event.EventType)
	}
}

func TestBuildTimelineIgnoresOtherTasks(t *testing.T) {
	e1 := NewEvent(EngineTaskStarted, "engine", "t1")
	e2 := NewEvent(WorkerExecutionStarted, "worker", "t2")
	tl := BuildTimeline([]*Event{e1, e2}, "t1")
	if len(tl.Flat) != 1 || tl.Flat[0].EventType != EngineTaskStarted {
		t.Fatalf("tl=%+v", tl.Flat)
	}
}

func TestTimelineStringIsNonEmpty(t *testing.T) {
	e1 := NewEvent(EngineTaskStarted, "engine", "t1")
	e1.End(OutcomeOK, "")
	if s := BuildTimeline([]*Event{e1}, "t1").String(); s == "" {
		t.Fatal("empty timeline string")
	}
}
