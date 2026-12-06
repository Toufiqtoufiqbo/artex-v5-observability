package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

type trafficSearchPage struct {
	Total   int `json:"total"`
	Page    int `json:"page"`
	Limit   int `json:"limit"`
	Results []struct {
		ID string `json:"id"`
	} `json:"results"`
}

func seedTrafficExchange(t *testing.T, s *Server, id, host string, ts int64, body []byte) {
	t.Helper()
	_, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,'GET','/',?,200,'text/plain',0,?,'')`, id, ts, host, "http://"+host+"/", len(body))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,'GET / HTTP/1.1','',NULL,'HTTP/1.1 200 OK',?,NULL)`, id, body)
	if err != nil {
		t.Fatal(err)
	}
}

func findTrafficTool(t *testing.T, tools []actool.CoreTool, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("missing tool %s", name)
	return nil
}

func callTaskTrafficTool(t *testing.T, tool actool.CoreTool, taskID int64, in map[string]any) (string, bool) {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	r, err := tool.Call(ctx, raw, nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	return r.Flatten(), r.IsError
}

// Gate A 1.4: the read lease keeps a PostgreSQL transaction open across the
// SQLite read. While it is held, deleting the activity row that proves ownership
// must block (FOR SHARE), so authorization cannot be withdrawn mid-read. After
// release/commit the delete succeeds.
func TestScopedTrafficReadLeaseBlocksActivityDelete(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	m := s.m
	taskID := func() int64 {
		var id int64
		if err := m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, f.FindingID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}()
	expID := findingExplorationID(t, m.pg, f.FindingID)
	const cited = "lease-cited"
	citeServerTraffic(t, m.pg, expID, cited)

	ctx := traffic.WithTaskContext(context.Background(), strconv.FormatInt(taskID, 10))
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- m.scopedTrafficRead(ctx, func(ids []string) error {
			found := false
			for _, id := range ids {
				if id == cited {
					found = true
				}
			}
			if !found {
				return fmt.Errorf("authorized set %v lacks %s", ids, cited)
			}
			close(started)
			<-release
			return nil
		})
	}()
	<-started

	conn, err := m.pg.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tx, err := conn.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '500ms'`); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if _, err := tx.Exec(`DELETE FROM activity WHERE exploration_id=$1 AND tool='traffic_search'`, expID); err == nil {
		tx.Rollback()
		t.Fatal("activity delete succeeded while the read lease was held")
	}
	// The failed DELETE aborted the transaction; roll it back explicitly.
	_ = tx.Rollback()

	close(release)
	if err := <-done; err != nil {
		t.Fatalf("lease failed: %v", err)
	}
	if _, err := m.pg.Exec(`DELETE FROM activity WHERE exploration_id=$1 AND tool='traffic_search'`, expID); err != nil {
		t.Fatalf("activity delete after commit: %v", err)
	}
}

// A read error or cancellation must roll the lease back, leaving no PG locks
// behind, and must not return any traffic content.
func TestScopedTrafficReadRollbackReleasesLocks(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	m := s.m
	expID := findingExplorationID(t, m.pg, f.FindingID)
	citeServerTraffic(t, m.pg, expID, "rollback-cited")
	var taskID int64
	if err := m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, f.FindingID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	ctx := traffic.WithTaskContext(context.Background(), strconv.FormatInt(taskID, 10))

	readErr := errors.New("read failed")
	err := m.scopedTrafficRead(ctx, func([]string) error { return readErr })
	if !errors.Is(err, readErr) {
		t.Fatalf("read error not propagated: %v", err)
	}

	// If the lease rolled back, this delete completes immediately (a 500ms lock
	// timeout would fire if the FOR SHARE locks were still held).
	conn, err := m.pg.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(context.Background(), `SET lock_timeout = '500ms'`); err != nil {
		t.Fatal(err)
	}
	defer conn.ExecContext(context.Background(), `RESET lock_timeout`) //nolint:errcheck
	if _, err := conn.ExecContext(context.Background(), `DELETE FROM activity WHERE exploration_id=$1 AND tool='traffic_search'`, expID); err != nil {
		t.Fatalf("delete after rollback blocked: %v", err)
	}

	// Cancelled context: the transaction cannot start / must roll back.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := m.scopedTrafficRead(cancelled, func([]string) error { return nil }); err == nil {
		t.Fatal("cancelled lease unexpectedly succeeded")
	}
}

// A task delete must also block on the lease's FOR SHARE lock: the task row
// that authorizes the read cannot disappear while the read is in flight.
func TestScopedTrafficReadLeaseBlocksTaskDelete(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	m := s.m
	var taskID int64
	if err := m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, f.FindingID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	ctx := traffic.WithTaskContext(context.Background(), strconv.FormatInt(taskID, 10))
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- m.scopedTrafficRead(ctx, func([]string) error {
			close(started)
			<-release
			return nil
		})
	}()
	<-started

	conn, err := m.pg.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tx, err := conn.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '500ms'`); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if _, err := tx.Exec(`DELETE FROM tasks WHERE id=$1`, taskID); err == nil {
		tx.Rollback()
		close(release)
		<-done
		t.Fatal("task delete succeeded while the read lease was held")
	}
	_ = tx.Rollback()

	close(release)
	if err := <-done; err != nil {
		t.Fatalf("lease failed: %v", err)
	}
}

// Gate A 1.4 end to end: task A's structured search citations become the exact
// SQL scope, so limit/page/total are computed over the authorized set only. Task
// B, which cited nothing, sees an empty result rather than task A's rows.
func TestTaskScopedSearchEndToEnd(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	m := s.m
	if err := m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.SetTrafficEnabled(false) })
	var taskA int64
	if err := m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, f.FindingID).Scan(&taskA); err != nil {
		t.Fatal(err)
	}
	expA := findingExplorationID(t, m.pg, f.FindingID)
	for i := 0; i < 5; i++ {
		seedTrafficExchange(t, s, fmt.Sprintf("scope-%d", i), "scope.local", int64(i+1), []byte("body"))
	}
	citeServerTraffic(t, m.pg, expA, "scope-1", "scope-3")

	taskB, err := m.CreateTask("search scope task B", "local only", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tidB, _ := strconv.ParseInt(taskB.ID, 10, 64)
	t.Cleanup(func() {
		m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tidB)
		m.pg.DeleteTask(tidB)
	})

	tools := m.HostTools()
	search := findTrafficTool(t, tools, "traffic_search")
	page := func(task int64, n int) trafficSearchPage {
		t.Helper()
		got, isErr := callTaskTrafficTool(t, search, task, map[string]any{
			"host": "scope.local", "limit": 1, "page": n,
		})
		if isErr {
			t.Fatalf("task %d page %d denied: %s", task, n, got)
		}
		var out trafficSearchPage
		if err := json.Unmarshal([]byte(got), &out); err != nil {
			t.Fatalf("task %d page %d not JSON: %v (%q)", task, n, err, got)
		}
		return out
	}
	p0 := page(taskA, 0)
	if p0.Total != 2 || len(p0.Results) != 1 || p0.Results[0].ID != "scope-3" {
		t.Fatalf("page0=%+v", p0)
	}
	p1 := page(taskA, 1)
	if p1.Total != 2 || len(p1.Results) != 1 || p1.Results[0].ID != "scope-1" {
		t.Fatalf("page1=%+v", p1)
	}
	p2 := page(taskA, 2)
	if p2.Total != 2 || len(p2.Results) != 0 {
		t.Fatalf("page2=%+v", p2)
	}

	got, isErr := callTaskTrafficTool(t, search, tidB, map[string]any{"host": "scope.local"})
	if isErr || !strings.Contains(got, "无匹配流量") {
		t.Fatalf("task B saw task A's scope: err=%v %q", isErr, got)
	}

	// A raw read of an uncited id is denied by the same lease.
	get := findTrafficTool(t, tools, "traffic_get")
	if got, isErr := callTaskTrafficTool(t, get, taskA, map[string]any{"id": "scope-0"}); !isErr || strings.Contains(got, "body") {
		t.Fatalf("uncited raw read not denied: err=%v %q", isErr, got)
	}
	if got, isErr := callTaskTrafficTool(t, get, taskA, map[string]any{"id": "scope-1"}); isErr || !strings.Contains(got, "body") {
		t.Fatalf("cited raw read failed: err=%v %q", isErr, got)
	}
}

// The lease's task lookup must not authorize a task that has no exploration, and
// malformed/missing trusted ids fail closed before any SQLite read.
func TestScopedTrafficReadFailsClosed(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	m := s.m
	read := func([]string) error {
		t.Fatal("read must not run without a valid lease")
		return nil
	}
	for _, ctx := range []context.Context{
		context.Background(),
		traffic.WithTaskContext(context.Background(), ""),
		traffic.WithTaskContext(context.Background(), "not-a-number"),
		traffic.WithTaskContext(context.Background(), "9223372036854775807"),
	} {
		if err := m.scopedTrafficRead(ctx, read); !errors.Is(err, traffic.ErrTrafficNotAuthorized) {
			t.Fatalf("ctx %v: err=%v, want ErrTrafficNotAuthorized", ctx, err)
		}
	}
}
