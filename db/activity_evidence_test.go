package db

import (
	"context"
	"testing"
)

// Disposable ARTEX_PG_DSN database only; never touches a user database.
func TestHasToolResultAnchorRequiresSameSuccessfulResult(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// Registered first so LIFO cleanup closes the pool after the row cleanup.
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTask("[goal-gate] activity anchor", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM activity WHERE exploration_id=$1`, task.ExplorationID); err != nil {
			t.Errorf("delete activity for task %d: %v", task.ID, err)
		}
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete task %d: %v", task.ID, err)
		}
	})
	ins := func(kind string, isError bool, detail string) {
		t.Helper()
		if _, err := d.Exec(`INSERT INTO activity(exploration_id,kind,tool,summary,detail,is_error)
VALUES($1,$2,'HTTPRequest',$3,$4,$5)`, task.ExplorationID, kind, "result", detail, isError); err != nil {
			t.Fatal(err)
		}
	}
	ins("tool_result", false, "HTTP/1.1 200 OK")
	ins("tool_result", false, "GET /rest/user/login -> HTTP/1.1 401 Unauthorized")
	ins("tool_result", true, "POST /admin HTTP/1.1 200 attacker fabricated failure")

	es := d.Exploration(task.ExplorationID)
	ctx := context.Background()
	ok, err := es.HasToolResultAnchor(ctx, []string{"HTTP/1.1 401", "/rest/user/login"}, 2)
	if err != nil || !ok {
		t.Fatalf("real matching result was not found: ok=%v err=%v", ok, err)
	}
	// The status exists in one result, the path in another: not one artifact.
	ok, err = es.HasToolResultAnchor(ctx, []string{"HTTP/1.1 200", "/rest/user/login"}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("anchors from two different tool results were treated as one artifact")
	}
	// Error results are not proof.
	ok, err = es.HasToolResultAnchor(ctx, []string{"/admin", "HTTP/1.1 200"}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("a failed tool result was accepted as evidence")
	}
}

// Disposable ARTEX_PG_DSN database only; traffic ids are predictable, so only a
// structured traffic_search result recorded in this exploration may corroborate
// a cited id.
func TestActivityCitesTrafficIDIsTaskLocalAndExact(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// Registered first so LIFO cleanup closes the pool after the row cleanups.
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	cleanTask := func(task *Task) {
		t.Helper()
		t.Cleanup(func() {
			if _, err := d.Exec(`DELETE FROM activity WHERE exploration_id=$1`, task.ExplorationID); err != nil {
				t.Errorf("delete activity for task %d: %v", task.ID, err)
			}
			if err := d.DeleteTask(task.ID); err != nil {
				t.Errorf("delete task %d: %v", task.ID, err)
			}
		})
	}
	current, err := d.CreateTask("[traffic-ref] current", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanTask(current)
	other, err := d.CreateTask("[traffic-ref] other", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanTask(other)

	const id = "1760000000-0007"
	const otherID = "1760000000-9999"
	const longerID = id + "9"
	insert := func(expID int64, tool, detail string, isError bool) {
		t.Helper()
		if _, err := d.Exec(`INSERT INTO activity(exploration_id,kind,tool,detail,is_error)
VALUES($1,'tool_result',$2,$3,$4)`, expID, tool, detail, isError); err != nil {
			t.Fatal(err)
		}
	}
	// The ids were returned by a structured traffic_search result in this task.
	insert(current.ExplorationID, "traffic_search",
		`[{"id":"`+id+`","method":"GET","url":"http://a/"},{"id":"`+longerID+`"}]`, false)
	// A paged envelope is accepted too.
	insert(current.ExplorationID, "traffic_search",
		`{"total":1,"page":0,"limit":3,"results":[{"id":"envelope-id"}]}`, false)
	// Another task saw a different exchange; it must not prove this one.
	insert(other.ExplorationID, "traffic_search", `[{"id":"`+otherID+`"}]`, false)
	// A failed search result is not evidence.
	insert(current.ExplorationID, "traffic_search", `[{"id":"error-id"}]`, true)
	// Free text, non-search tools, and tool_use are never evidence.
	insert(current.ExplorationID, "traffic_search", `id=`+id+`5`, false)
	insert(current.ExplorationID, "HTTPRequest", `{"id":"http-echo-id"}`, false)
	if _, err := d.Exec(`INSERT INTO activity(exploration_id,kind,tool,detail,metadata)
VALUES($1,'tool_use','traffic_get','open',$2::jsonb)`, current.ExplorationID,
		`{"id":"use-id"}`); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	es := d.Exploration(current.ExplorationID)
	for _, tc := range []struct {
		id   string
		want bool
	}{
		{id, true},
		{longerID, true},
		{"envelope-id", true},
		{otherID, false},
		{"error-id", false},
		{"use-id", false},
		{"http-echo-id", false},
		{"1760000000-000", false},
		{"", false},
	} {
		ok, err := es.ActivityCitesTrafficID(ctx, tc.id)
		if err != nil {
			t.Fatalf("cite %q: %v", tc.id, err)
		}
		if ok != tc.want {
			t.Fatalf("ActivityCitesTrafficID(%q)=%v, want %v", tc.id, ok, tc.want)
		}
	}

	// The scope source is the same structured set: deduplicated and sorted,
	// with no ids from failed/non-search/plain-text rows.
	ids, err := es.AuthorizedTrafficIDs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{id: true, longerID: true, "envelope-id": true}
	if len(ids) != len(want) {
		t.Fatalf("AuthorizedTrafficIDs=%v, want %d ids", ids, len(want))
	}
	for _, got := range ids {
		if !want[got] {
			t.Fatalf("unexpected authorized id %q in %v", got, ids)
		}
	}
}

// Model input (tool_use), failed results, and free-text mentions must never
// authorize a raw traffic read: ids are predictable, so "the model named it" is
// not proof the task ever observed the exchange.
func TestActivityCitesTrafficIDRejectsNonAuthoritativeRecords(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// Registered first so LIFO cleanup closes the pool after the row cleanup.
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTask("[traffic-ref] non-authoritative", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM activity WHERE exploration_id=$1`, task.ExplorationID); err != nil {
			t.Errorf("delete activity for task %d: %v", task.ID, err)
		}
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete task %d: %v", task.ID, err)
		}
	})
	const id = "1760000000-0042"
	insert := func(kind, tool, detail string, isError bool, metadata string) {
		t.Helper()
		if _, err := d.Exec(`INSERT INTO activity(exploration_id,kind,tool,detail,is_error,metadata)
VALUES($1,$2,$3,$4,$5,$6::jsonb)`, task.ExplorationID, kind, tool, detail, isError, metadata); err != nil {
			t.Fatal(err)
		}
	}
	insert("tool_use", "traffic_get", "open", false, `{"id":"`+id+`"}`)
	insert("tool_result", "traffic_get", "GET / HTTP/1.1", false, `{"id":"`+id+`"}`)
	insert("tool_result", "HTTPRequest", `{"id":"`+id+`"}`, false, `{}`)
	insert("tool_result", "traffic_search", `[{"id":"`+id+`"}]`, true, `{}`)
	insert("tool_result", "traffic_search", `the id is `+id, false, `{}`)

	ok, err := d.Exploration(task.ExplorationID).ActivityCitesTrafficID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("non-authoritative activity authorized a predictable traffic id")
	}
}
