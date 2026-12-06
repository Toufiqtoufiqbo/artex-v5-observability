package server

import (
	"encoding/json"
	"fmt"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// A worker seeds its task scope when its execute loop starts, so a scope row
// written later stays invisible to the run that is already in flight. Both the
// add and the delete path must refresh the in-memory per-task scope immediately;
// otherwise an operator grant is only usable after the next worker execute and
// the worker keeps reporting "no target scope is configured".
func TestTaskScopeAddDeleteAppliesToRunningWorker(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	task, err := s.m.CreateTask("scope live sync", "local scope sync", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { agent.ClearTaskScopeForTask(taskID); s.m.pg.DeleteTask(taskID) })
	agent.ClearTaskScopeForTask(taskID)

	if err := agent.CheckScopeForTask(taskID, "http://127.0.0.1:19006/health"); err == nil {
		t.Fatal("scope store authorizes before any scope was added")
	}
	w := request("POST", fmt.Sprintf("/api/tasks/%d/scope", taskID), `{"kind":"ip","value":"127.0.0.1","reason":"live sync"}`)
	if w.Code != 200 {
		t.Fatalf("add scope: %d %s", w.Code, w.Body)
	}
	if err := agent.CheckScopeForTask(taskID, "http://127.0.0.1:19006/health"); err != nil {
		t.Fatalf("scope added mid-task did not reach the running worker: %v", err)
	}

	var listed struct {
		Scope []struct {
			ID int64 `json:"id"`
		} `json:"scope"`
	}
	if err := json.Unmarshal([]byte(request("GET", fmt.Sprintf("/api/tasks/%d/scope", taskID), "").Body.String()), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Scope) == 0 {
		t.Fatal("no scope rows returned after add")
	}
	if w := request("DELETE", fmt.Sprintf("/api/tasks/%d/scope/%d", taskID, listed.Scope[0].ID), ""); w.Code != 200 {
		t.Fatalf("delete scope: %d %s", w.Code, w.Body)
	}
	if err := agent.CheckScopeForTask(taskID, "http://127.0.0.1:19006/health"); err == nil {
		t.Fatal("deleted scope still authorizes the running worker")
	}
}
