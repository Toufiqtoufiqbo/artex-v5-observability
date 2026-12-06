package evidence

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// citeTraffic records a harness-written traffic_search result in an
// exploration's activity ledger. Ownership is proven by activity, not by the
// traffic store's global index, so a test that wants a binding must create the
// same structured citation the real search tool writes.
func citeTraffic(t *testing.T, s *Store, explorationID int64, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if _, err := s.DB.Exec(`INSERT INTO activity(exploration_id,kind,tool,detail,metadata)
VALUES($1,'tool_result','traffic_search',$2,'{}'::jsonb)`, explorationID, fmt.Sprintf(`[{"id":%q,"status":200}]`, id)); err != nil {
			t.Fatalf("cite traffic %q: %v", id, err)
		}
	}
}

func otherTask(t *testing.T, s *Store) *db.Task {
	t.Helper()
	task, err := s.DB.CreateTask("evidence provenance other "+t.Name(), "local fixtures", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.DB.DeleteFindingsByTask(task.ID)
		s.DB.DeleteTask(task.ID)
	})
	return task
}

func seedNamedExchange(t *testing.T, s *Store, id, host, path, rawURL string, status, respLen int) {
	t.Helper()
	_, err := s.Traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,'GET',?,?,?, 'text/html',0,?,'')`,
		id, time.Now().Unix(), host, path, rawURL, status, respLen)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		id, "GET "+path+" HTTP/1.1\nHost: "+host+"\n", []byte(""), "HTTP 200\n", []byte(strings.Repeat("x", respLen)))
	if err != nil {
		t.Fatal(err)
	}
}

// A finding in Task A must not be "proven" by an identical exchange Task B
// recorded: the recorder is process-wide, so method/path/status/host alone are
// not ownership.
func TestAutoBindRefusesForeignTaskExchange(t *testing.T) {
	s, inA, _ := evidenceFixture(t)
	s.AutoBind = true
	b := otherTask(t, s)
	seedNamedExchange(t, s, "prov-b-only", "127.0.0.1", "/api/products", "http://127.0.0.1:3000/api/products", 401, 64)
	citeTraffic(t, s, b.ExplorationID, "prov-b-only")

	inA.Name = t.Name()
	inA.Evidence = "HTTP 401 response from GET http://127.0.0.1:3000/api/products"
	got, err := s.Record(context.Background(), inA, nil)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if len(got.Traffic.Bindings) != 0 {
		t.Fatalf("task A acquired task B's exchange: %v", got.Traffic.Bindings)
	}
}

// The same exchange binds when the finding's own task recorded the citation.
func TestAutoBindBindsOwnTaskExchange(t *testing.T) {
	s, inA, _ := evidenceFixture(t)
	s.AutoBind = true
	seedNamedExchange(t, s, "prov-a-own", "127.0.0.1", "/api/products", "http://127.0.0.1:3000/api/products", 401, 64)
	citeTraffic(t, s, inA.ExplorationID, "prov-a-own")

	inA.Name = t.Name()
	inA.Evidence = "HTTP 401 response from GET http://127.0.0.1:3000/api/products"
	got, err := s.Record(context.Background(), inA, nil)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if len(got.Traffic.Bindings) != 1 || got.Traffic.Bindings[0].Snapshot.SourceTrafficID != "prov-a-own" {
		t.Fatalf("own exchange did not bind: %+v", got.Traffic.Bindings)
	}
}

// An explicit ref to another task's (globally existing) exchange is rejected
// through the real Record path, not silently dropped.
func TestExplicitRefRejectsForeignTaskExchange(t *testing.T) {
	s, inA, _ := evidenceFixture(t)
	b := otherTask(t, s)
	seedNamedExchange(t, s, "prov-explicit-b", "127.0.0.1", "/login", "http://127.0.0.1:3000/login", 200, 32)
	citeTraffic(t, s, b.ExplorationID, "prov-explicit-b")

	inA.Name = t.Name()
	inA.Evidence = "confirmed login response"
	_, err := s.Record(context.Background(), inA, []db.TrafficRef{{TrafficID: "prov-explicit-b", Role: "proof"}})
	if err == nil || !errors.Is(err, ErrTrafficNotOwned) {
		t.Fatalf("foreign explicit ref accepted: err=%v", err)
	}
}

func TestExplicitRefAcceptsOwnTaskExchange(t *testing.T) {
	s, inA, _ := evidenceFixture(t)
	seedNamedExchange(t, s, "prov-explicit-a", "127.0.0.1", "/login", "http://127.0.0.1:3000/login", 200, 32)
	citeTraffic(t, s, inA.ExplorationID, "prov-explicit-a")

	inA.Name = t.Name()
	inA.Evidence = "confirmed login response"
	got, err := s.Record(context.Background(), inA, []db.TrafficRef{{TrafficID: "prov-explicit-a", Role: "proof"}})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if len(got.Traffic.Bindings) != 1 || got.Traffic.Bindings[0].Snapshot.SourceTrafficID != "prov-explicit-a" {
		t.Fatalf("own explicit ref did not bind: %+v", got.Traffic.Bindings)
	}
}

// Manual binding derives ownership from the finding's task, so a caller cannot
// attach task B's exchange to a task A finding by knowing its id.
func TestBindRejectsForeignTaskExchange(t *testing.T) {
	s, inA, _ := evidenceFixture(t)
	b := otherTask(t, s)
	seedNamedExchange(t, s, "prov-bind-b", "127.0.0.1", "/admin", "http://127.0.0.1:3000/admin", 403, 12)
	citeTraffic(t, s, b.ExplorationID, "prov-bind-b")

	inA.Name = t.Name()
	inA.Evidence = "text-only finding"
	got, err := s.Record(context.Background(), inA, nil)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if _, err := s.Bind(context.Background(), got.FindingID, []db.TrafficRef{{TrafficID: "prov-bind-b"}}); err == nil || !errors.Is(err, ErrTrafficNotOwned) {
		t.Fatalf("manual bind accepted foreign exchange: err=%v", err)
	}
}

// Two owned exchanges that are indistinguishable by the cited length must not
// be resolved by "newest first": ambiguous provenance means no binding.
func TestAutoBindAmbiguousOwnedExchangeDoesNotGuess(t *testing.T) {
	s, inA, _ := evidenceFixture(t)
	s.AutoBind = true
	seedNamedExchange(t, s, "prov-amb-1", "127.0.0.1", "/search", "http://127.0.0.1:3000/search?q=1", 200, 77)
	seedNamedExchange(t, s, "prov-amb-2", "127.0.0.1", "/search", "http://127.0.0.1:3000/search?q=2", 200, 77)
	citeTraffic(t, s, inA.ExplorationID, "prov-amb-1", "prov-amb-2")

	inA.Name = t.Name()
	inA.Evidence = "ARTEX Probe oracle=sqli_boolean CONFIRMED on GET http://127.0.0.1:3000/search -> HTTP/1.1 200. Measurements: true: status=200 len=77."
	got, err := s.Record(context.Background(), inA, nil)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if len(got.Traffic.Bindings) != 0 {
		t.Fatalf("ambiguous match was guessed: %v", got.Traffic.Bindings)
	}
}

// A forged id that never existed in the recorder is rejected by the same
// ownership gate before any body is read.
func TestForgedTrafficIDRejected(t *testing.T) {
	s, inA, _ := evidenceFixture(t)
	inA.Name = t.Name()
	inA.Evidence = "forged"
	_, err := s.Record(context.Background(), inA, []db.TrafficRef{{TrafficID: "1760000000-9999", Role: "proof"}})
	if err == nil || !errors.Is(err, ErrTrafficNotOwned) {
		t.Fatalf("forged id accepted: err=%v", err)
	}
}

// Concurrent submissions from two tasks that recorded identical exchanges must
// each bind only their own traffic, and duplicate submissions of the same
// finding must not create a second version.
func TestConcurrentCrossTaskBindingStaysIsolated(t *testing.T) {
	s, inA, _ := evidenceFixture(t)
	b := otherTask(t, s)
	seedNamedExchange(t, s, "prov-conc-a", "127.0.0.1", "/same", "http://127.0.0.1:3000/same", 200, 50)
	seedNamedExchange(t, s, "prov-conc-b", "127.0.0.1", "/same", "http://127.0.0.1:3000/same", 200, 50)
	citeTraffic(t, s, inA.ExplorationID, "prov-conc-a")
	citeTraffic(t, s, b.ExplorationID, "prov-conc-b")

	inA.Name = t.Name() + "-a"
	inB := db.RecordFindingInput{TaskID: b.ID, ExplorationID: b.ExplorationID, Worker: "test", VulnClass: "TEST", Name: t.Name() + "-b", Severity: "low", Summary: "local"}
	inA.Evidence, inB.Evidence = "same path", "same path"

	type result struct {
		got *db.RecordedFinding
		err error
	}
	results := make([]result, 2)
	var wg sync.WaitGroup
	for i, pair := range []struct {
		in   db.RecordFindingInput
		ref  string
		slot int
	}{{inA, "prov-conc-a", 0}, {inB, "prov-conc-b", 1}} {
		wg.Add(1)
		go func(i int, in db.RecordFindingInput, ref string, slot int) {
			defer wg.Done()
			got, err := s.Record(context.Background(), in, []db.TrafficRef{{TrafficID: ref, Role: "proof"}})
			results[slot] = result{got: got, err: err}
		}(i, pair.in, pair.ref, pair.slot)
	}
	wg.Wait()
	for i, r := range results {
		if r.err != nil {
			t.Fatalf("task %d record: %v", i, r.err)
		}
		want := []string{"prov-conc-a", "prov-conc-b"}[i]
		if len(r.got.Traffic.Bindings) != 1 || r.got.Traffic.Bindings[0].Snapshot.SourceTrafficID != want {
			t.Fatalf("task %d bound wrong exchange: %+v", i, r.got.Traffic.Bindings)
		}
	}
	// Re-submitting the same finding must keep the existing binding/version.
	again, err := s.Record(context.Background(), inA, []db.TrafficRef{{TrafficID: "prov-conc-a", Role: "proof"}})
	if err != nil {
		t.Fatalf("duplicate record: %v", err)
	}
	if again.Traffic.Version != 1 || len(again.Traffic.Bindings) != 1 {
		t.Fatalf("duplicate changed evidence: %+v", again.Traffic)
	}
}
