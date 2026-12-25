package db

import (
	"fmt"
	"strconv"
	"testing"
	"time"
)

// TestCommandsAndLLMRecordsOwnership covers the owner scoping of the
// tool-execution (commands) and LLM-record surfaces: tool executions are keyed
// by exploration (resolved from the task registry id) and LLM records by the
// free-text task_id column, which may hold a task registry id or (legacy
// callers) an exploration id. The registry-id space is authoritative: a row
// only falls back to the exploration-id space when no task carries that id.
// Non-empty owners only ever see their own rows; unattributed rows stay
// admin-only.
func TestCommandsAndLLMRecordsOwnership(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	// llm_records / llm_usage are created by the explicit Ensure* steps (the
	// server startup path runs them; a bare Open does not).
	if err = d.EnsureLLMRecordsTable(); err != nil {
		t.Fatalf("EnsureLLMRecordsTable: %v", err)
	}
	if err = d.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("EnsureLLMUsageTable: %v", err)
	}
	// Close inside the cleanup (not via defer): test-function defers run
	// BEFORE t.Cleanup callbacks, so a deferred Close would make every
	// cleanup statement fail against a closed database and leak rows.
	marker := fmt.Sprintf("ownops%d", time.Now().UnixNano())
	var taskIDs []int64
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_records WHERE model LIKE $1`, marker+"%")
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE model LIKE $1`, marker+"%")
		for i := len(taskIDs) - 1; i >= 0; i-- {
			_ = d.DeleteTask(taskIDs[i])
		}
		d.Close()
	})

	newTask := func(desc, owner string) *Task {
		t.Helper()
		tk, err := d.CreateTaskWithOptions(desc, "goal", TaskCreateOptions{OwnerUsername: owner})
		if err != nil {
			t.Fatalf("CreateTaskWithOptions(%s): %v", desc, err)
		}
		taskIDs = append(taskIDs, tk.ID)
		return tk
	}
	aliceTask := newTask("ownops-alice", "alice")
	bobTask := newTask("ownops-bob", "bob")
	legacyTask := newTask("ownops-legacy", "")
	aliceRef := strconv.FormatInt(aliceTask.ID, 10)
	bobRef := strconv.FormatInt(bobTask.ID, 10)
	legacyRef := strconv.FormatInt(legacyTask.ID, 10)
	aliceExpRef := strconv.FormatInt(aliceTask.ExplorationID, 10)

	addCmd := func(tk *Task, tool string) {
		t.Helper()
		if _, err := d.Exploration(tk.ExplorationID).AppendActivity(Activity{
			Worker: "worker", Kind: "tool_use", Tool: tool, Summary: tool, Detail: tool + " " + marker,
		}); err != nil {
			t.Fatalf("AppendActivity(%s): %v", tool, err)
		}
	}
	addCmd(aliceTask, "Bash")
	addCmd(aliceTask, "WebFetch")
	addCmd(bobTask, "Bash")
	addCmd(legacyTask, "Bash")

	aliceRec1, aliceRec2, bobRec, noneRec := marker+"-a1", marker+"-a2", marker+"-bob", marker+"-none"
	insertRec := func(model, session, taskRef string) {
		t.Helper()
		if err := d.InsertLLMRecord(&LLMRecord{Model: model, SessionID: session, TaskID: taskRef, Status: "ok"}); err != nil {
			t.Fatalf("InsertLLMRecord(%s): %v", model, err)
		}
	}
	insertRec(aliceRec1, "exp1-worker", aliceRef)
	insertRec(aliceRec2, "exp1-worker-i2", aliceRef)
	insertRec(bobRec, "exp3-worker", bobRef)
	insertRec(noneRec, "conv-9", "")

	for _, u := range []*LLMUsage{
		{TaskID: aliceRef, ExplorationID: aliceTask.ExplorationID, Worker: "worker", Model: marker + "-um1", InputTokens: 5, Status: "ok"},
		{TaskID: bobRef, ExplorationID: bobTask.ExplorationID, Worker: "worker", Model: marker + "-um2", InputTokens: 7, Status: "ok"},
	} {
		if err := d.InsertLLMUsage(u); err != nil {
			t.Fatalf("InsertLLMUsage: %v", err)
		}
	}

	// Commands: owner scope + task registry id filter.
	recs, total, err := d.ListCommands(nil, "", "alice", 0, 100)
	if err != nil || total != 2 || len(recs) != 2 {
		t.Fatalf("ListCommands(alice) = %d rows, total %d, err %v", len(recs), total, err)
	}
	for _, rc := range recs {
		if rc.ExpID != aliceTask.ExplorationID {
			t.Fatalf("ListCommands(alice) leaked exploration %d: %+v", rc.ExpID, rc)
		}
	}
	if _, total, err := d.ListCommands(nil, "", "bob", 0, 100); err != nil || total != 1 {
		t.Fatalf("ListCommands(bob) total = %d,%v", total, err)
	}
	if _, total, err := d.ListCommands(nil, "", "", 0, 100); err != nil || total != 4 {
		t.Fatalf("ListCommands(admin) total = %d,%v", total, err)
	}
	tid := aliceTask.ID
	if _, total, err := d.ListCommands(&tid, "", "alice", 0, 100); err != nil || total != 2 {
		t.Fatalf("ListCommands(task id filter) total = %d,%v", total, err)
	}
	if _, total, err := d.ListCommands(&bobTask.ID, "", "", 0, 100); err != nil || total != 1 {
		t.Fatalf("ListCommands(bob task id filter) total = %d,%v", total, err)
	}
	stats, err := d.ToolStats(nil, "", "alice")
	if err != nil || len(stats) != 2 {
		t.Fatalf("ToolStats(alice) = %+v, err %v", stats, err)
	}
	stats, err = d.ToolStats(nil, "", "")
	if err != nil || len(stats) != 2 {
		t.Fatalf("ToolStats(admin) tools = %+v, err %v", stats, err)
	}
	for _, st := range stats {
		if st.Tool == "Bash" && st.Total != 3 {
			t.Fatalf("ToolStats(admin) Bash total = %d, want 3", st.Total)
		}
	}

	// LLM records: owner scope on unambiguous registry-id references.
	lrecs, ltotal, err := d.ListLLMRecords("", "", "", "alice", 0, 100)
	if err != nil || ltotal != 2 || len(lrecs) != 2 {
		t.Fatalf("ListLLMRecords(alice) = %d rows, total %d, err %v", len(lrecs), ltotal, err)
	}
	seen := map[string]bool{}
	for _, lr := range lrecs {
		seen[lr.Model] = true
	}
	if !seen[aliceRec1] || !seen[aliceRec2] || seen[bobRec] || seen[noneRec] {
		t.Fatalf("ListLLMRecords(alice) models = %v", seen)
	}
	if _, ltotal, err := d.ListLLMRecords("", "", "", "", 0, 100); err != nil || ltotal != 4 {
		t.Fatalf("ListLLMRecords(admin) total = %d,%v", ltotal, err)
	}
	if _, ltotal, err := d.ListLLMRecords("", "", "", "bob", 0, 100); err != nil || ltotal != 1 {
		t.Fatalf("ListLLMRecords(bob) total = %d,%v", ltotal, err)
	}

	// A legacy record whose task_id holds an exploration id resolves through
	// the registry-id space first: expected owner is computed from the ids this
	// test controls, so the assertion never depends on sequence drift.
	legacyRec := marker + "-legacy"
	insertRec(legacyRec, "exp2-planner", aliceExpRef)
	knownOwners := map[string]string{aliceRef: "alice", bobRef: "bob", legacyRef: ""}
	resolve := func(ref string) string {
		if o, ok := knownOwners[ref]; ok {
			return o // registry-id match wins, even when the owner is empty
		}
		if ref == aliceExpRef {
			return "alice" // exploration-id fallback
		}
		return ""
	}
	wantLegacyOwner := resolve(aliceExpRef)

	recordID := func(model string) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`SELECT id FROM llm_records WHERE model=$1`, model).Scan(&id); err != nil {
			t.Fatalf("record id for %s: %v", model, err)
		}
		return id
	}
	ownerCases := []struct {
		model string
		want  string
	}{
		{aliceRec1, "alice"},
		{bobRec, "bob"},
		{noneRec, ""}, // unattributed stays admin-only
		{legacyRec, wantLegacyOwner},
	}
	for _, tc := range ownerCases {
		owner, found, err := d.GetLLMRecordOwner(recordID(tc.model))
		if err != nil || !found || owner != tc.want {
			t.Fatalf("GetLLMRecordOwner(%s) = %q,%v,%v; want %q", tc.model, owner, found, err, tc.want)
		}
	}
	if _, found, err := d.GetLLMRecordOwner(999999999999); err != nil || found {
		t.Fatalf("GetLLMRecordOwner(missing) = found:%v err:%v", found, err)
	}
	if owner, found, err := d.TaskOwnerForRef(aliceRef); err != nil || !found || owner != "alice" {
		t.Fatalf("TaskOwnerForRef(task id) = %q,%v,%v", owner, found, err)
	}
	if owner, found, err := d.TaskOwnerForRef(aliceExpRef); err != nil || !found || owner != wantLegacyOwner {
		t.Fatalf("TaskOwnerForRef(exp id) = %q,%v,%v; want %q", owner, found, err, wantLegacyOwner)
	}
	if _, found, err := d.TaskOwnerForRef("definitely-not-a-ref"); err != nil || found {
		t.Fatalf("TaskOwnerForRef(unknown) = found:%v err:%v", found, err)
	}

	// Task picker: exactly the refs that resolve to the caller's tasks.
	wantAlice := map[string]bool{aliceRef: true}
	if wantLegacyOwner == "alice" {
		wantAlice[aliceExpRef] = true
	}
	tasksList, err := d.LLMTasks("alice")
	if err != nil {
		t.Fatal(err)
	}
	gotAlice := map[string]bool{}
	for _, tk := range tasksList {
		gotAlice[tk.TaskID] = true
	}
	if len(gotAlice) != len(wantAlice) {
		t.Fatalf("LLMTasks(alice) = %v, want %v", gotAlice, wantAlice)
	}
	for ref := range wantAlice {
		if !gotAlice[ref] {
			t.Fatalf("LLMTasks(alice) missing %q: %v", ref, gotAlice)
		}
	}
	tasksList, err = d.LLMTasks("bob")
	if err != nil {
		t.Fatal(err)
	}
	gotBob := map[string]bool{}
	for _, tk := range tasksList {
		gotBob[tk.TaskID] = true
	}
	if len(gotBob) != 1 || !gotBob[bobRef] {
		t.Fatalf("LLMTasks(bob) = %v, want {%s}", gotBob, bobRef)
	}

	// Token ledger exact-match aggregation (authorization is handler-level).
	models, err := d.TokenByModel(aliceRef)
	if err != nil || len(models) != 1 || models[0].Model != marker+"-um1" || models[0].InputTokens != 5 {
		t.Fatalf("TokenByModel(alice) = %+v, err %v", models, err)
	}

	// Scoped delete: a scoped caller can never delete another account's rows.
	if n, err := d.DeleteLLMRecords(bobRef, "alice"); err != nil || n != 0 {
		t.Fatalf("DeleteLLMRecords(foreign, alice) = %d,%v; want 0", n, err)
	}
	if n, err := d.DeleteLLMRecords(aliceRef, "alice"); err != nil || n != 2 {
		t.Fatalf("DeleteLLMRecords(own, alice) = %d,%v; want 2", n, err)
	}
	var wantLegacyDeleted int64
	if wantLegacyOwner == "alice" {
		wantLegacyDeleted = 1
	}
	if n, err := d.DeleteLLMRecords(aliceExpRef, "alice"); err != nil || n != wantLegacyDeleted {
		t.Fatalf("DeleteLLMRecords(legacy ref, alice) = %d,%v; want %d", n, err, wantLegacyDeleted)
	}
	if n, err := d.DeleteLLMRecords(bobRef, ""); err != nil || n != 1 {
		t.Fatalf("DeleteLLMRecords(foreign, admin) = %d,%v; want 1", n, err)
	}
}
