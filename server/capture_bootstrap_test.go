package server

import (
	"context"
	"strconv"
	"strings"
	"testing"
)

// Browser/MCP traffic has no task capability (Chromium cannot present proxy
// credentials), so it is recorded unowned. Gate A scope: it must be invisible
// to agent-mode tools, uncitable, and visible only through the explicit
// operator path.
func TestUnownedCaptureIsOperatorOnlyAndUncitable(t *testing.T) {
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
	const unownedID = "unowned-browser-1"
	seedTrafficExchange(t, s, unownedID, "browser.local", 1, []byte("BROWSER-BODY"))

	tools := m.HostTools()
	search := findTrafficTool(t, tools, "traffic_search")
	get := findTrafficTool(t, tools, "traffic_get")
	if got, isErr := callTaskTrafficTool(t, search, taskA, map[string]any{"host": "browser.local"}); isErr || strings.Contains(got, unownedID) {
		t.Fatalf("agent saw unowned browser traffic: err=%v %q", isErr, got)
	}
	if body, isErr := callTaskTrafficTool(t, get, taskA, map[string]any{"id": unownedID}); !isErr || strings.Contains(body, "BROWSER-BODY") {
		t.Fatalf("agent read unowned browser traffic: err=%v %q", isErr, body)
	}
	// No structured search result can exist for it, so no citation can be
	// minted through the agent tools, and binding has nothing to accept.
	if cited, err := m.pg.Exploration(expA).ActivityCitesTrafficID(context.Background(), unownedID); err != nil || cited {
		t.Fatalf("unowned traffic cited = %v, %v", cited, err)
	}
	// The operator's explicit global path is separate and still works.
	m.traffic.SetRawReadAuthz(false)
	t.Cleanup(func() { m.traffic.SetRawReadAuthz(true) })
	if body, isErr := callTaskTrafficTool(t, get, taskA, map[string]any{"id": unownedID}); isErr || !strings.Contains(body, "BROWSER-BODY") {
		t.Fatalf("operator read of unowned traffic: err=%v %q", isErr, body)
	}
}

func TestCaptureOwnershipBootstrapsSearchAndKeepsCitationSeparate(t *testing.T) {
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

	const ownedID = "capture-owned-1"
	seedTrafficExchange(t, s, ownedID, "bootstrap.local", 1, []byte("OWNED-CAPTURE-BODY"))
	if _, err := m.traffic.DB().Exec(
		`INSERT INTO capture_ownership(exchange_id,task_id,captured_at,source) VALUES(?,?,1,'proxy')`,
		ownedID, taskA); err != nil {
		t.Fatal(err)
	}

	taskB, err := m.CreateTask("capture bootstrap task B", "local only", nil, 0, 0)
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
	get := findTrafficTool(t, tools, "traffic_get")

	// No citation exists yet: the only reason task A can see the exchange is
	// capture ownership.
	got, isErr := callTaskTrafficTool(t, search, taskA, map[string]any{"host": "bootstrap.local"})
	if isErr || !strings.Contains(got, ownedID) {
		t.Fatalf("task A did not discover its capture: err=%v %q", isErr, got)
	}
	if got, isErr := callTaskTrafficTool(t, search, tidB, map[string]any{"host": "bootstrap.local"}); isErr || strings.Contains(got, ownedID) {
		t.Fatalf("task B saw task A's capture: err=%v %q", isErr, got)
	}
	if body, isErr := callTaskTrafficTool(t, get, taskA, map[string]any{"id": ownedID}); isErr || !strings.Contains(body, "OWNED-CAPTURE-BODY") {
		t.Fatalf("task A raw read: err=%v %q", isErr, body)
	}
	if body, isErr := callTaskTrafficTool(t, get, tidB, map[string]any{"id": ownedID}); !isErr || strings.Contains(body, "OWNED-CAPTURE-BODY") {
		t.Fatalf("task B raw read not denied: err=%v %q", isErr, body)
	}

	// Capture ownership alone must NOT satisfy the structured citation rule.
	ctx := context.Background()
	cited, err := m.pg.Exploration(expA).ActivityCitesTrafficID(ctx, ownedID)
	if err != nil {
		t.Fatal(err)
	}
	if cited {
		t.Fatal("capture ownership was treated as an evidence citation")
	}
	if ids, err := m.pg.Exploration(expA).AuthorizedTrafficIDs(ctx); err != nil || len(ids) != 0 {
		t.Fatalf("citation set before citing = %v, %v", ids, err)
	}

	// The normal flow: an explicit structured traffic_search result cites it,
	// and only then does the evidence ledger accept it.
	citeServerTraffic(t, m.pg, expA, ownedID)
	if cited, err := m.pg.Exploration(expA).ActivityCitesTrafficID(ctx, ownedID); err != nil || !cited {
		t.Fatalf("structured citation not honoured: %v %v", cited, err)
	}
	if ids, err := m.pg.Exploration(expA).AuthorizedTrafficIDs(ctx); err != nil || len(ids) != 1 || ids[0] != ownedID {
		t.Fatalf("citation set after citing = %v, %v", ids, err)
	}

	// Task B still cannot bind it: its exploration has no citation.
	expB := taskB.ExpID
	if expB > 0 {
		if cited, err := m.pg.Exploration(expB).ActivityCitesTrafficID(ctx, ownedID); err != nil || cited {
			t.Fatalf("task B citation = %v, %v", cited, err)
		}
	}
}
