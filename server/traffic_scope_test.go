package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

// TestTrafficScopeEndToEndCrossTask exercises the full server wiring: the
// taskScopedTrafficTool injects the trusted task id from agent.RunInfo, the
// PG-backed trafficOwnershipVerifier checks the activity ledger, and the
// traffic tool denies a cross-task raw read. This complements the traffic-layer
// unit test by proving the production glue is actually connected.
func TestTrafficScopeEndToEndCrossTask(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	m := s.m
	if err := m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.SetTrafficEnabled(false) })

	taskA := func() int64 {
		var id int64
		if err := m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, f.FindingID).Scan(&id); err != nil {
			t.Fatalf("finding task id: %v", err)
		}
		return id
	}()
	expA := findingExplorationID(t, m.pg, f.FindingID)
	seedServerEvidenceFlowAt(t, s, expA, "packet-a", []byte("A-SECRET-BODY"))

	taskB, err := m.CreateTask("second traffic scope task", "local only", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tidB, _ := strconv.ParseInt(taskB.ID, 10, 64)
	t.Cleanup(func() {
		m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tidB)
		m.pg.DeleteTask(tidB)
	})
	seedServerEvidenceFlowAt(t, s, taskB.ExpID, "packet-b", []byte("B-SECRET-BODY"))

	tools := m.HostTools()
	var get actool.CoreTool
	for _, x := range tools {
		if x.Name() == "traffic_get" {
			get = x
			break
		}
	}
	if get == nil {
		t.Fatal("traffic_get not exposed by HostTools")
	}
	call := func(taskID int64, id string) (string, bool) {
		t.Helper()
		ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
		raw, _ := json.Marshal(map[string]any{"id": id})
		r, err := get.Call(ctx, raw, nil)
		if err != nil {
			t.Fatalf("traffic_get call: %v", err)
		}
		return r.Flatten(), r.IsError
	}

	// Each task can read its own packet.
	if got, isErr := call(taskA, "packet-a"); isErr || !strings.Contains(got, "A-SECRET-BODY") {
		t.Fatalf("task A could not read its own traffic: err=%v %q", isErr, got)
	}
	if got, isErr := call(tidB, "packet-b"); isErr || !strings.Contains(got, "B-SECRET-BODY") {
		t.Fatalf("task B could not read its own traffic: err=%v %q", isErr, got)
	}
	// Neither task can read the other's packet, and no foreign body leaks.
	if got, isErr := call(taskA, "packet-b"); !isErr || strings.Contains(got, "B-SECRET-BODY") {
		t.Fatalf("task A read/leaked task B traffic: err=%v %q", isErr, got)
	}
	if got, isErr := call(tidB, "packet-a"); !isErr || strings.Contains(got, "A-SECRET-BODY") {
		t.Fatalf("task B read/leaked task A traffic: err=%v %q", isErr, got)
	}
	// A missing trusted task (no RunInfo) must fail closed.
	raw, _ := json.Marshal(map[string]any{"id": "packet-a"})
	r, err := get.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !r.IsError || strings.Contains(r.Flatten(), "A-SECRET-BODY") {
		t.Fatalf("missing trusted task did not fail closed: err=%v %q", r.IsError, r.Flatten())
	}
}

// TestTrafficOwnershipVerifierIsolation unit-tests the PG-backed verifier: an
// id cited only in task A's exploration is owned by A and not by B, and unknown
// ids / invalid task ids are denied.
func TestTrafficOwnershipVerifierIsolation(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	m := s.m
	taskA := func() int64 {
		var id int64
		if err := m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, f.FindingID).Scan(&id); err != nil {
			t.Fatalf("finding task id: %v", err)
		}
		return id
	}()
	expA := findingExplorationID(t, m.pg, f.FindingID)
	citeServerTraffic(t, m.pg, expA, "cited-a")

	taskB, err := m.CreateTask("verifier isolation task", "local only", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tidB, _ := strconv.ParseInt(taskB.ID, 10, 64)
	t.Cleanup(func() {
		m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tidB)
		m.pg.DeleteTask(tidB)
	})

	ctx := context.Background()
	if ok, err := m.trafficOwnershipVerifier(ctx, strconv.FormatInt(taskA, 10), "cited-a"); err != nil || !ok {
		t.Fatalf("task A should own cited-a: ok=%v err=%v", ok, err)
	}
	if ok, err := m.trafficOwnershipVerifier(ctx, taskB.ID, "cited-a"); err != nil || ok {
		t.Fatalf("task B must not own task A's traffic: ok=%v err=%v", ok, err)
	}
	if ok, err := m.trafficOwnershipVerifier(ctx, strconv.FormatInt(taskA, 10), "not-cited"); err != nil || ok {
		t.Fatalf("uncited id must be denied: ok=%v err=%v", ok, err)
	}
	if ok, err := m.trafficOwnershipVerifier(ctx, "", "cited-a"); err != nil || ok {
		t.Fatalf("empty task must be denied: ok=%v err=%v", ok, err)
	}
}
