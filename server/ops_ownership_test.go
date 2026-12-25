package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
)

// TestOpsSurfacesOwnershipHandlers drives the commands / LLM-record / asset
// HTTP handlers directly with an authenticated actor (bypassing the middleware
// so the handler-level scoping is what is under test): tool executions and LLM
// records are owner-scoped, record detail and the per-model token view refuse
// foreign tasks, scoped deletes cannot touch another account's rows, and the
// body-carried task_id of POST /api/assets is ownership-checked.
func TestOpsSurfacesOwnershipHandlers(t *testing.T) {
	s, pg := withUsersDB(t)
	// llm_records / llm_usage are created by the explicit Ensure* steps (the
	// server startup path runs them; withUsersDB builds a bare Manager).
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		t.Fatalf("EnsureLLMRecordsTable: %v", err)
	}
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("EnsureLLMUsageTable: %v", err)
	}
	if _, err := pg.CreateFirstAdmin("root", "Root", bcryptOrFatal(t, "rootpass123")); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.CreateUser("alice", "Alice", bcryptOrFatal(t, "alicepass123"), pgdb.RoleOperator); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.CreateUser("bob", "Bob", bcryptOrFatal(t, "bobpass123"), pgdb.RoleViewer); err != nil {
		t.Fatal(err)
	}

	marker := fmt.Sprintf("opsh%d", time.Now().UnixNano())
	var taskIDs []int64
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM llm_records WHERE model LIKE $1`, marker+"%")
		_, _ = pg.Exec(`DELETE FROM llm_usage WHERE model LIKE $1`, marker+"%")
		_, _ = pg.Exec(`DELETE FROM assets WHERE domain LIKE $1`, marker+"%")
		for i := len(taskIDs) - 1; i >= 0; i-- {
			_ = pg.DeleteTask(taskIDs[i])
		}
	})
	newTask := func(desc, owner string) *pgdb.Task {
		t.Helper()
		tk, err := pg.CreateTaskWithOptions(desc, "goal", pgdb.TaskCreateOptions{OwnerUsername: owner})
		if err != nil {
			t.Fatalf("CreateTaskWithOptions(%s): %v", desc, err)
		}
		taskIDs = append(taskIDs, tk.ID)
		return tk
	}
	rootTask := newTask("opsh root", "root")
	aliceTask := newTask("opsh alice", "Alice")
	bobTask := newTask("opsh bob", "bob")
	aliceRef := itoa(aliceTask.ID)
	bobRef := itoa(bobTask.ID)

	addCmd := func(tk *pgdb.Task, tool string) {
		t.Helper()
		if _, err := pg.Exploration(tk.ExplorationID).AppendActivity(pgdb.Activity{
			Worker: "worker", Kind: "tool_use", Tool: tool, Summary: tool, Detail: tool + " " + marker,
		}); err != nil {
			t.Fatalf("AppendActivity(%s): %v", tool, err)
		}
	}
	addCmd(aliceTask, "Bash")
	addCmd(aliceTask, "WebFetch")
	addCmd(rootTask, "Bash")
	addCmd(bobTask, "Bash")

	aliceModel, bobModel, noneModel := marker+"-a", marker+"-b", marker+"-n"
	insertRec := func(model, taskRef string) {
		t.Helper()
		if err := pg.InsertLLMRecord(&pgdb.LLMRecord{Model: model, SessionID: "exp1-worker", TaskID: taskRef, Status: "ok"}); err != nil {
			t.Fatalf("InsertLLMRecord(%s): %v", model, err)
		}
	}
	insertRec(aliceModel, aliceRef)
	insertRec(bobModel, bobRef)
	insertRec(noneModel, "")
	for _, u := range []*pgdb.LLMUsage{
		{TaskID: aliceRef, ExplorationID: aliceTask.ExplorationID, Worker: "worker", Model: marker + "-ua", InputTokens: 5, Status: "ok"},
		{TaskID: bobRef, ExplorationID: bobTask.ExplorationID, Worker: "worker", Model: marker + "-ub", InputTokens: 7, Status: "ok"},
	} {
		if err := pg.InsertLLMUsage(u); err != nil {
			t.Fatalf("InsertLLMUsage: %v", err)
		}
	}

	asAlice := func(method, target, body string) *http.Request {
		return findingsTestReq(method, target, body, "alice", pgdb.RoleOperator)
	}
	asAdmin := func(method, target, body string) *http.Request {
		return findingsTestReq(method, target, body, "root", pgdb.RoleAdmin)
	}

	// Commands list + per-tool tally are owner scoped.
	var cmdResp struct {
		Commands []struct {
			ExpID int64  `json:"exploration_id"`
			Tool  string `json:"tool"`
		} `json:"commands"`
		Total int `json:"total"`
	}
	rec := httptest.NewRecorder()
	s.pgListCommands(rec, asAlice(http.MethodGet, "/api/commands", ""))
	if err := json.Unmarshal(rec.Body.Bytes(), &cmdResp); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("alice commands: status=%d err=%v body=%s", rec.Code, err, rec.Body.String())
	}
	if cmdResp.Total != 2 || len(cmdResp.Commands) != 2 {
		t.Fatalf("alice commands total=%d len=%d", cmdResp.Total, len(cmdResp.Commands))
	}
	for _, c := range cmdResp.Commands {
		if c.ExpID != aliceTask.ExplorationID {
			t.Fatalf("alice commands leaked exploration %d", c.ExpID)
		}
	}
	rec = httptest.NewRecorder()
	s.pgListCommands(rec, asAdmin(http.MethodGet, "/api/commands", ""))
	if err := json.Unmarshal(rec.Body.Bytes(), &cmdResp); err != nil || rec.Code != http.StatusOK || cmdResp.Total != 4 {
		t.Fatalf("admin commands: status=%d total=%d err=%v", rec.Code, cmdResp.Total, err)
	}
	var statResp struct {
		Stats []struct {
			Tool  string `json:"tool"`
			Total int    `json:"total"`
		} `json:"stats"`
	}
	rec = httptest.NewRecorder()
	s.pgToolStats(rec, asAlice(http.MethodGet, "/api/commands/stats", ""))
	if err := json.Unmarshal(rec.Body.Bytes(), &statResp); err != nil || rec.Code != http.StatusOK || len(statResp.Stats) != 2 {
		t.Fatalf("alice tool stats: status=%d stats=%+v err=%v", rec.Code, statResp.Stats, err)
	}
	for _, st := range statResp.Stats {
		if st.Tool == "Bash" && st.Total != 1 {
			t.Fatalf("alice tool stats Bash total = %d, want 1", st.Total)
		}
	}

	// LLM record list + task picker are owner scoped.
	var recResp struct {
		Records []struct {
			Model string `json:"model"`
		} `json:"records"`
		Total int `json:"total"`
	}
	rec = httptest.NewRecorder()
	s.pgListLLMRecords(rec, asAlice(http.MethodGet, "/api/llm/records", ""))
	if err := json.Unmarshal(rec.Body.Bytes(), &recResp); err != nil || rec.Code != http.StatusOK || recResp.Total != 1 {
		t.Fatalf("alice llm records: status=%d total=%d err=%v body=%s", rec.Code, recResp.Total, err, rec.Body.String())
	}
	if len(recResp.Records) == 1 && recResp.Records[0].Model != aliceModel {
		t.Fatalf("alice llm records models = %+v", recResp.Records)
	}
	rec = httptest.NewRecorder()
	s.pgListLLMRecords(rec, asAdmin(http.MethodGet, "/api/llm/records", ""))
	if err := json.Unmarshal(rec.Body.Bytes(), &recResp); err != nil || rec.Code != http.StatusOK || recResp.Total != 3 {
		t.Fatalf("admin llm records: status=%d total=%d err=%v body=%s", rec.Code, recResp.Total, err, rec.Body.String())
	}
	var tasksResp struct {
		Tasks []struct {
			TaskID string `json:"task_id"`
		} `json:"tasks"`
	}
	rec = httptest.NewRecorder()
	s.pgLLMTasks(rec, asAlice(http.MethodGet, "/api/llm/records/tasks", ""))
	if err := json.Unmarshal(rec.Body.Bytes(), &tasksResp); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("alice llm tasks: status=%d err=%v body=%s", rec.Code, err, rec.Body.String())
	}
	sawAlice, sawBob := false, false
	for _, tk := range tasksResp.Tasks {
		if tk.TaskID == aliceRef {
			sawAlice = true
		}
		if tk.TaskID == bobRef {
			sawBob = true
		}
	}
	if !sawAlice || sawBob {
		t.Fatalf("alice llm tasks picker: alice=%v bob=%v tasks=%+v", sawAlice, sawBob, tasksResp.Tasks)
	}

	// Record detail: foreign record is refused before any body is read.
	recordID := func(model string) int64 {
		t.Helper()
		var id int64
		if err := pg.QueryRow(`SELECT id FROM llm_records WHERE model=$1`, model).Scan(&id); err != nil {
			t.Fatalf("record id for %s: %v", model, err)
		}
		return id
	}
	bobRecID := recordID(bobModel)
	aliceRecID := recordID(aliceModel)
	detailCases := []struct {
		name string
		id   int64
		req  *http.Request
		want int
	}{
		{"alice foreign", bobRecID, asAlice(http.MethodGet, "/api/llm/records/"+itoa(bobRecID), ""), http.StatusForbidden},
		{"alice own", aliceRecID, asAlice(http.MethodGet, "/api/llm/records/"+itoa(aliceRecID), ""), http.StatusOK},
		{"admin foreign", bobRecID, asAdmin(http.MethodGet, "/api/llm/records/"+itoa(bobRecID), ""), http.StatusOK},
		{"missing", 999999999, asAlice(http.MethodGet, "/api/llm/records/999999999", ""), http.StatusNotFound},
	}
	for _, tc := range detailCases {
		rec = httptest.NewRecorder()
		s.pgGetLLMRecord(rec, findingsTestPathID(tc.req, tc.id))
		if rec.Code != tc.want {
			t.Errorf("pgGetLLMRecord %s: status=%d want %d body=%s", tc.name, rec.Code, tc.want, rec.Body.String())
		}
	}

	// Per-model token view: the task reference is ownership-checked.
	rec = httptest.NewRecorder()
	s.pgTokenByModel(rec, asAlice(http.MethodGet, "/api/llm/records/by-model?task="+bobRef, ""))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("alice by-model foreign task: status=%d want 403 body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.pgTokenByModel(rec, asAlice(http.MethodGet, "/api/llm/records/by-model?task="+aliceRef, ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("alice by-model own task: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.pgTokenByModel(rec, asAdmin(http.MethodGet, "/api/llm/records/by-model?task="+bobRef, ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin by-model foreign task: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Scoped delete cannot touch another account's rows.
	var delResp struct {
		Deleted int64 `json:"deleted"`
	}
	rec = httptest.NewRecorder()
	s.pgDeleteLLMRecords(rec, asAlice(http.MethodDelete, "/api/llm/records?task="+bobRef, ""))
	if err := json.Unmarshal(rec.Body.Bytes(), &delResp); err != nil || rec.Code != http.StatusOK || delResp.Deleted != 0 {
		t.Fatalf("alice delete foreign: status=%d deleted=%d err=%v", rec.Code, delResp.Deleted, err)
	}
	rec = httptest.NewRecorder()
	s.pgDeleteLLMRecords(rec, asAlice(http.MethodDelete, "/api/llm/records?task="+aliceRef, ""))
	if err := json.Unmarshal(rec.Body.Bytes(), &delResp); err != nil || rec.Code != http.StatusOK || delResp.Deleted != 1 {
		t.Fatalf("alice delete own: status=%d deleted=%d err=%v", rec.Code, delResp.Deleted, err)
	}

	// POST /api/assets: the body-carried task id is ownership-checked.
	assetBody := func(taskID int64) string {
		return fmt.Sprintf(`{"task_id":%d,"assets":[{"type":"root_domain","domain":"%s-x.invalid"}]}`, taskID, marker)
	}
	rec = httptest.NewRecorder()
	s.insertAssets(rec, asAlice(http.MethodPost, "/api/assets", assetBody(rootTask.ID)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("alice insert assets foreign task: status=%d want 403 body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.insertAssets(rec, asAlice(http.MethodPost, "/api/assets", assetBody(aliceTask.ID)))
	if rec.Code != http.StatusOK {
		t.Fatalf("alice insert assets own task: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.insertAssets(rec, asAdmin(http.MethodPost, "/api/assets", assetBody(rootTask.ID)))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin insert assets foreign task: status=%d body=%s", rec.Code, rec.Body.String())
	}
}
