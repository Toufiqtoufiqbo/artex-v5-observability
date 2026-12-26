package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/telemetry"
)

// diagEvent builds one stored telemetry event with the fields the diagnostics
// ownership rules key on: the task registry id, the run id and the tool
// operation name.
func diagEvent(taskID, runID, op string) *telemetry.Event {
	e := telemetry.NewEvent(telemetry.WorkerExecutionCompleted, "worker", taskID)
	e.RunID = runID
	e.Operation = op
	e.Outcome = telemetry.OutcomeOK
	return e
}

// seedDiagnosticsEvents writes events into a telemetry store directory.
func seedDiagnosticsEvents(t *testing.T, dir string, evs ...*telemetry.Event) {
	t.Helper()
	rec := telemetry.NewRecorder(telemetry.Config{Enabled: true, Dir: dir})
	for _, ev := range evs {
		rec.Append(ev)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("close telemetry recorder: %v", err)
	}
}

// TestDiagnosticsEventScopeUnit covers the event-visibility rule without a
// database: a nil set is unrestricted, and an event is readable only when its
// task id is a positive integer inside the caller's set.
func TestDiagnosticsEventScopeUnit(t *testing.T) {
	set := map[int64]bool{1: true, 2: true}
	cases := []struct {
		taskID string
		want   bool
	}{
		{"1", true},
		{"2", true},
		{" 1 ", true},
		{"3", false},
		{"0", false},
		{"-1", false},
		{"", false},
		{"abc", false},
		{"1x", false},
	}
	for _, tc := range cases {
		if got := eventVisibleToTaskSet(&telemetry.Event{TaskID: tc.taskID}, set); got != tc.want {
			t.Errorf("eventVisibleToTaskSet(taskID=%q) = %v, want %v", tc.taskID, got, tc.want)
		}
	}
	if !eventVisibleToTaskSet(&telemetry.Event{TaskID: "9"}, nil) {
		t.Fatal("nil set must be unrestricted")
	}
}

// TestDiagnosticsOwnershipActorlessAndAdmin drives the handlers without a task
// registry: admins and actor-less requests are unrestricted, and a
// non-admin request fails closed (503) when ownership cannot be resolved —
// serving foreign diagnostics without being able to attribute them is not an
// option.
func TestDiagnosticsOwnershipActorlessAndAdmin(t *testing.T) {
	dir := t.TempDir()
	seedDiagnosticsEvents(t, dir,
		diagEvent("1", "run-1", "http.get"),
		diagEvent("2", "run-1", "http.post"),
		diagEvent("", "run-2", "evidence"),
	)
	t.Setenv("ARTEX_TELEMETRY_DIR", dir)

	// A server without a task registry.
	s := &Server{m: &Manager{}}

	asAdmin := func(target string) *http.Request {
		return findingsTestReq(http.MethodGet, target, "", "root", pgdb.RoleAdmin)
	}
	asOperator := func(target string) *http.Request {
		return findingsTestReq(http.MethodGet, target, "", "alice", pgdb.RoleOperator)
	}
	actorLess := func(target string) *http.Request {
		return findingsTestReq(http.MethodGet, target, "", "", "")
	}

	type diagCase struct {
		name    string
		req     *http.Request
		handler func(http.ResponseWriter, *http.Request)
		want    int
	}
	cases := []diagCase{
		{"actorless task", actorLess("/api/diagnostics/task?task_id=1"), s.diagnosticsTask, http.StatusOK},
		{"actorless timeline", actorLess("/api/diagnostics/timeline?task_id=1"), s.diagnosticsTimeline, http.StatusOK},
		{"actorless run", actorLess("/api/diagnostics/run?run_id=run-1"), s.diagnosticsRun, http.StatusOK},
		{"actorless tools", actorLess("/api/diagnostics/tools?top=10"), s.diagnosticsTopTools, http.StatusOK},
		{"actorless summary", actorLess("/api/diagnostics/summary"), s.diagnosticsSummary, http.StatusOK},
		{"admin task", asAdmin("/api/diagnostics/task?task_id=2"), s.diagnosticsTask, http.StatusOK},
		{"admin timeline", asAdmin("/api/diagnostics/timeline?task_id=2"), s.diagnosticsTimeline, http.StatusOK},
		{"admin run", asAdmin("/api/diagnostics/run?run_id=run-1"), s.diagnosticsRun, http.StatusOK},
		{"admin tools", asAdmin("/api/diagnostics/tools?top=10"), s.diagnosticsTopTools, http.StatusOK},
		{"admin summary", asAdmin("/api/diagnostics/summary"), s.diagnosticsSummary, http.StatusOK},
		{"admin trend", asAdmin("/api/diagnostics/trend"), s.diagnosticsTrend, http.StatusOK},
		{"admin compare", asAdmin("/api/diagnostics/compare"), s.diagnosticsCompare, http.StatusOK},
		// Without a registry a non-admin cannot be attributed: fail closed.
		{"operator task", asOperator("/api/diagnostics/task?task_id=1"), s.diagnosticsTask, http.StatusServiceUnavailable},
		{"operator timeline", asOperator("/api/diagnostics/timeline?task_id=1"), s.diagnosticsTimeline, http.StatusServiceUnavailable},
		{"operator run", asOperator("/api/diagnostics/run?run_id=run-1"), s.diagnosticsRun, http.StatusServiceUnavailable},
		{"operator tools", asOperator("/api/diagnostics/tools?top=10"), s.diagnosticsTopTools, http.StatusServiceUnavailable},
		// The registry views are admin-only even with a healthy registry.
		{"operator summary", asOperator("/api/diagnostics/summary"), s.diagnosticsSummary, http.StatusForbidden},
		{"operator trend", asOperator("/api/diagnostics/trend"), s.diagnosticsTrend, http.StatusForbidden},
		{"operator compare", asOperator("/api/diagnostics/compare"), s.diagnosticsCompare, http.StatusForbidden},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		tc.handler(rec, tc.req)
		if rec.Code != tc.want {
			t.Errorf("%s: status=%d want %d body=%s", tc.name, rec.Code, tc.want, rec.Body.String())
		}
	}
}

// TestDiagnosticsOwnershipHandlers drives the diagnostics HTTP handlers with a
// real task registry and a seeded event store: task/timeline reads are scoped
// to the caller's own tasks, run/tools reads only expose the caller's events,
// and the registry-wide views stay admin-only.
func TestDiagnosticsOwnershipHandlers(t *testing.T) {
	s, pg := withUsersDB(t)
	if _, err := pg.CreateFirstAdmin("root", "Root", bcryptOrFatal(t, "rootpass123")); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.CreateUser("alice", "Alice", bcryptOrFatal(t, "alicepass123"), pgdb.RoleOperator); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.CreateUser("bob", "Bob", bcryptOrFatal(t, "bobpass123"), pgdb.RoleViewer); err != nil {
		t.Fatal(err)
	}

	aliceTask, err := pg.CreateTaskWithOptions("diag-own-alice", "goal", pgdb.TaskCreateOptions{OwnerUsername: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	bobTask, err := pg.CreateTaskWithOptions("diag-own-bob", "goal", pgdb.TaskCreateOptions{OwnerUsername: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pg.DeleteTask(aliceTask.ID)
		_ = pg.DeleteTask(bobTask.ID)
	})

	dir := t.TempDir()
	seedDiagnosticsEvents(t, dir,
		diagEvent(itoa(aliceTask.ID), "run-1", "http.get"),
		diagEvent(itoa(bobTask.ID), "run-1", "http.post"),
		diagEvent("", "run-2", "evidence"),
		diagEvent(itoa(aliceTask.ID), "run-2", "http.get"),
	)
	t.Setenv("ARTEX_TELEMETRY_DIR", dir)

	asAlice := func(target string) *http.Request {
		return findingsTestReq(http.MethodGet, target, "", "alice", pgdb.RoleOperator)
	}
	asBob := func(target string) *http.Request {
		return findingsTestReq(http.MethodGet, target, "", "bob", pgdb.RoleViewer)
	}
	asAdmin := func(target string) *http.Request {
		return findingsTestReq(http.MethodGet, target, "", "root", pgdb.RoleAdmin)
	}

	type eventsResp struct {
		Events []*telemetry.Event `json:"events"`
	}
	type timelineResp struct {
		Flat []*telemetry.Event `json:"flat"`
	}
	type toolKV struct {
		Name  string `json:"name"`
		Calls int    `json:"calls"`
	}

	// Task reads: own task OK, foreign / non-numeric refused, admin unrestricted.
	taskCases := []struct {
		name string
		req  *http.Request
		want int
		n    int
	}{
		{"alice own", asAlice("/api/diagnostics/task?task_id=" + itoa(aliceTask.ID)), http.StatusOK, 2},
		{"alice foreign", asAlice("/api/diagnostics/task?task_id=" + itoa(bobTask.ID)), http.StatusForbidden, 0},
		{"alice non-numeric", asAlice("/api/diagnostics/task?task_id=abc"), http.StatusForbidden, 0},
		{"bob own", asBob("/api/diagnostics/task?task_id=" + itoa(bobTask.ID)), http.StatusOK, 1},
		{"admin foreign", asAdmin("/api/diagnostics/task?task_id=" + itoa(bobTask.ID)), http.StatusOK, 1},
	}
	for _, tc := range taskCases {
		rec := httptest.NewRecorder()
		s.diagnosticsTask(rec, tc.req)
		if rec.Code != tc.want {
			t.Errorf("diagnosticsTask %s: status=%d want %d body=%s", tc.name, rec.Code, tc.want, rec.Body.String())
			continue
		}
		if tc.want == http.StatusOK {
			var resp eventsResp
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("diagnosticsTask %s json: %v", tc.name, err)
			}
			if len(resp.Events) != tc.n {
				t.Errorf("diagnosticsTask %s: events=%d want %d", tc.name, len(resp.Events), tc.n)
			}
		}
	}

	// Timeline reads: same ownership gate.
	rec := httptest.NewRecorder()
	s.diagnosticsTimeline(rec, asAlice("/api/diagnostics/timeline?task_id="+itoa(aliceTask.ID)))
	if rec.Code != http.StatusOK {
		t.Fatalf("alice timeline: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var tl timelineResp
	if err := json.Unmarshal(rec.Body.Bytes(), &tl); err != nil {
		t.Fatal(err)
	}
	if len(tl.Flat) != 2 {
		t.Fatalf("alice timeline flat = %d want 2", len(tl.Flat))
	}
	rec = httptest.NewRecorder()
	s.diagnosticsTimeline(rec, asAlice("/api/diagnostics/timeline?task_id="+itoa(bobTask.ID)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("alice foreign timeline: status=%d want 403", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.diagnosticsTimeline(rec, asAdmin("/api/diagnostics/timeline?task_id="+itoa(bobTask.ID)))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin timeline: status=%d want 200", rec.Code)
	}

	// Run reads: only the caller's own events of the run; unknown runs answer
	// an empty list (no existence oracle).
	runCases := []struct {
		name string
		req  *http.Request
		n    int
	}{
		{"alice run-1", asAlice("/api/diagnostics/run?run_id=run-1"), 1},
		{"bob run-1", asBob("/api/diagnostics/run?run_id=run-1"), 1},
		{"admin run-1", asAdmin("/api/diagnostics/run?run_id=run-1"), 2},
		{"alice run-2 (unattributed hidden)", asAlice("/api/diagnostics/run?run_id=run-2"), 1},
		{"alice unknown run", asAlice("/api/diagnostics/run?run_id=run-none"), 0},
	}
	for _, tc := range runCases {
		rec := httptest.NewRecorder()
		s.diagnosticsRun(rec, tc.req)
		if rec.Code != http.StatusOK {
			t.Errorf("diagnosticsRun %s: status=%d want 200 body=%s", tc.name, rec.Code, rec.Body.String())
			continue
		}
		var resp eventsResp
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("diagnosticsRun %s json: %v", tc.name, err)
		}
		if len(resp.Events) != tc.n {
			t.Errorf("diagnosticsRun %s: events=%d want %d", tc.name, len(resp.Events), tc.n)
		}
	}

	// Tools reads: counts restricted to the caller's own tasks.
	toolCases := []struct {
		name string
		req  *http.Request
		want map[string]int
	}{
		{"alice", asAlice("/api/diagnostics/tools?top=10"), map[string]int{"http.get": 2}},
		{"bob", asBob("/api/diagnostics/tools?top=10"), map[string]int{"http.post": 1}},
		{"admin", asAdmin("/api/diagnostics/tools?top=10"), map[string]int{"http.get": 2, "http.post": 1, "evidence": 1}},
	}
	for _, tc := range toolCases {
		rec := httptest.NewRecorder()
		s.diagnosticsTopTools(rec, tc.req)
		if rec.Code != http.StatusOK {
			t.Errorf("diagnosticsTopTools %s: status=%d want 200 body=%s", tc.name, rec.Code, rec.Body.String())
			continue
		}
		var out []toolKV
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("diagnosticsTopTools %s json: %v", tc.name, err)
		}
		got := map[string]int{}
		for _, kv := range out {
			got[kv.Name] = kv.Calls
		}
		if len(got) != len(tc.want) {
			t.Errorf("diagnosticsTopTools %s: got %v want %v", tc.name, got, tc.want)
			continue
		}
		for name, calls := range tc.want {
			if got[name] != calls {
				t.Errorf("diagnosticsTopTools %s: %s=%d want %d", tc.name, name, got[name], calls)
			}
		}
	}

	// Registry-wide views: admin-only.
	rec = httptest.NewRecorder()
	s.diagnosticsSummary(rec, asAlice("/api/diagnostics/summary"))
	if rec.Code != http.StatusForbidden {
		t.Errorf("alice summary: status=%d want 403", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.diagnosticsTrend(rec, asAlice("/api/diagnostics/trend"))
	if rec.Code != http.StatusForbidden {
		t.Errorf("alice trend: status=%d want 403", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.diagnosticsCompare(rec, asAlice("/api/diagnostics/compare"))
	if rec.Code != http.StatusForbidden {
		t.Errorf("alice compare: status=%d want 403", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.diagnosticsSummary(rec, asAdmin("/api/diagnostics/summary"))
	if rec.Code != http.StatusOK {
		t.Errorf("admin summary: status=%d want 200", rec.Code)
	}
}
