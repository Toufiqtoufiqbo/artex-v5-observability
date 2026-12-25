package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
)

func findingsTestReq(method, target, body, username, role string) *http.Request {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, "http://artex.local"+target, rdr)
	if username != "" {
		r = r.WithContext(withAuthUser(r.Context(), authUser{Username: username, Role: role}))
	}
	return r
}

func findingsTestPathID(r *http.Request, id int64) *http.Request {
	r.SetPathValue("id", itoa(id))
	return r
}

// TestFindingOwnershipHelpersUnit covers the request-scoped ownership helpers
// without a database: actor-less/admin bypass, operator/viewer refusal, the
// fail-closed behavior when PostgreSQL is unavailable, and source filtering.
func TestFindingOwnershipHelpersUnit(t *testing.T) {
	admin := authUser{Username: "root", Role: pgdb.RoleAdmin}
	op := authUser{Username: "alice", Role: pgdb.RoleOperator}
	viewer := authUser{Username: "bob", Role: pgdb.RoleViewer}
	withUser := func(u *authUser) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://artex.local/", nil)
		if u != nil {
			r = r.WithContext(withAuthUser(r.Context(), *u))
		}
		return r
	}

	scopeCases := []struct {
		name string
		u    *authUser
		want string
	}{
		{"actorless", nil, ""},
		{"admin", &admin, ""},
		{"operator", &op, "alice"},
		{"viewer", &viewer, "bob"},
		{"trimmed", &authUser{Username: "  alice  ", Role: pgdb.RoleOperator}, "alice"},
	}
	for _, tc := range scopeCases {
		if got := findingOwnerScope(withUser(tc.u)); got != tc.want {
			t.Errorf("findingOwnerScope(%s) = %q, want %q", tc.name, got, tc.want)
		}
	}

	s := &Server{}
	tid := int64(42)
	withTask := &pgdb.DBFinding{ID: 1, TaskID: &tid}
	taskless := &pgdb.DBFinding{ID: 2}

	for _, tc := range []struct {
		name string
		u    *authUser
	}{{"actorless", nil}, {"admin", &admin}} {
		rec := httptest.NewRecorder()
		if !s.authorizeFindingAccess(rec, withUser(tc.u), withTask) {
			t.Errorf("authorizeFindingAccess(%s, task finding) = false (%d %s)", tc.name, rec.Code, rec.Body.String())
		}
		rec = httptest.NewRecorder()
		if !s.authorizeFindingAccess(rec, withUser(tc.u), taskless) {
			t.Errorf("authorizeFindingAccess(%s, taskless finding) = false (%d %s)", tc.name, rec.Code, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	if s.authorizeFindingAccess(rec, withUser(&op), taskless) || rec.Code != http.StatusForbidden {
		t.Errorf("authorizeFindingAccess(operator, taskless) allowed/code = %d, want 403", rec.Code)
	}
	rec = httptest.NewRecorder()
	if s.authorizeFindingAccess(rec, withUser(&op), withTask) || rec.Code != http.StatusServiceUnavailable {
		t.Errorf("authorizeFindingAccess(operator, no db) allowed/code = %d, want 503", rec.Code)
	}
	rec = httptest.NewRecorder()
	if s.authorizeFindingAccess(rec, withUser(&viewer), withTask) || rec.Code != http.StatusServiceUnavailable {
		t.Errorf("authorizeFindingAccess(viewer, no db) allowed/code = %d, want 503", rec.Code)
	}

	if !s.taskOwnerVisible(withUser(nil), 42) || !s.taskOwnerVisible(withUser(&admin), 42) {
		t.Error("actor-less/admin should see task ownership")
	}
	if s.taskOwnerVisible(withUser(&op), 42) || s.taskOwnerVisible(withUser(&op), 0) {
		t.Error("operator without a database must see no task")
	}

	m := &Manager{tasks: map[string]*Task{itoa(tid): {ID: itoa(tid)}}, active: itoa(tid)}
	s = &Server{m: m}
	if s.resolveVisibleTask(withUser(nil), "") == nil || s.resolveVisibleTask(withUser(&admin), "active") == nil {
		t.Error("actor-less/admin should resolve the active task")
	}
	if s.resolveVisibleTask(withUser(&op), itoa(tid)) != nil {
		t.Error("operator must not resolve a task whose ownership cannot be verified")
	}
	sources := []pgdb.DirectSourceStore{{Task: pgdb.TaskSource{TaskID: 7}}}
	if got := len(s.visibleSources(withUser(nil), sources)); got != 1 {
		t.Errorf("actor-less visibleSources = %d, want 1", got)
	}
	if got := len(s.visibleSources(withUser(&admin), sources)); got != 1 {
		t.Errorf("admin visibleSources = %d, want 1", got)
	}
	if got := len(s.visibleSources(withUser(&op), sources)); got != 0 {
		t.Errorf("operator visibleSources without db = %d, want 0", got)
	}
}

// TestFindingsOwnershipHandlers drives the findings HTTP handlers directly with
// an authenticated actor (bypassing the middleware so the handler-level defense
// in depth is what is under test): global list/paginated/dedup, groups, asset
// tree, export, stats, detail + context_task, retests, deepen, patch, delete,
// lineage and traffic.
func TestFindingsOwnershipHandlers(t *testing.T) {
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

	baseAlice, err := pg.FindingStatsScoped("alice")
	if err != nil {
		t.Fatal(err)
	}
	baseBob, err := pg.FindingStatsScoped("bob")
	if err != nil {
		t.Fatal(err)
	}
	baseAll, err := pg.FindingStats()
	if err != nil {
		t.Fatal(err)
	}

	marker := fmt.Sprintf("srvown%d", time.Now().UnixNano())
	var convIDs, findingIDs, taskIDs []int64
	t.Cleanup(func() {
		for _, id := range convIDs {
			_, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, id)
		}
		for _, id := range findingIDs {
			_, _ = pg.Exec(`DELETE FROM findings WHERE id=$1`, id)
		}
		for i := len(taskIDs) - 1; i >= 0; i-- {
			_, _ = pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskIDs[i])
			_ = pg.DeleteTask(taskIDs[i])
		}
	})

	newTask := func(desc, owner string, sources []int64) *pgdb.Task {
		t.Helper()
		tk, err := pg.CreateTaskWithOptions(desc, "goal", pgdb.TaskCreateOptions{OwnerUsername: owner, SourceTaskIDs: sources})
		if err != nil {
			t.Fatalf("CreateTaskWithOptions(%s): %v", desc, err)
		}
		taskIDs = append(taskIDs, tk.ID)
		return tk
	}
	rootTask := newTask("srvown root", "root", nil)
	aliceTask := newTask("srvown alice", "Alice", nil) // mixed case on purpose
	bobTask := newTask("srvown bob", "bob", nil)

	addFinding := func(taskID int64, name, severity, summary string) int64 {
		t.Helper()
		id, err := pg.AddFinding(taskID, 0, marker, name, severity, summary, "", "worker", nil)
		if err != nil {
			t.Fatalf("AddFinding(%s): %v", name, err)
		}
		findingIDs = append(findingIDs, id)
		return id
	}
	rootF := addFinding(rootTask.ID, "shared-title", pgdb.SeverityHigh, "root shared")
	aliceF := addFinding(aliceTask.ID, "shared-title", pgdb.SeverityHigh, "alice shared")
	aliceF2 := addFinding(aliceTask.ID, "alice-only", pgdb.SeverityLow, "alice only")
	bobF := addFinding(bobTask.ID, "bob-only", pgdb.SeverityCritical, "bob only")
	orphanF := addFinding(0, "orphan-only", pgdb.SeverityMedium, "orphan only")

	asAlice := func(method, target, body string) *http.Request {
		return findingsTestReq(method, target, body, "alice", pgdb.RoleOperator)
	}
	asAdmin := func(method, target, body string) *http.Request {
		return findingsTestReq(method, target, body, "root", pgdb.RoleAdmin)
	}
	asAnon := func(method, target, body string) *http.Request {
		return findingsTestReq(method, target, body, "", "")
	}

	decodeFindingList := func(rec *httptest.ResponseRecorder) []FindingDTO {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("findings list status=%d body=%s", rec.Code, rec.Body.String())
		}
		var out []FindingDTO
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("findings list json: %v body=%s", err, rec.Body.String())
		}
		return out
	}
	idsOf := func(items []FindingDTO) map[string]bool {
		out := map[string]bool{}
		for _, item := range items {
			out[item.ID] = true
		}
		return out
	}

	// Global bare list: operator sees only own findings, actor-less sees all.
	rec := httptest.NewRecorder()
	s.findings(rec, asAlice(http.MethodGet, "/api/exploration/findings", ""))
	aliceListIDs := idsOf(decodeFindingList(rec))
	if !aliceListIDs[itoa(aliceF)] || !aliceListIDs[itoa(aliceF2)] ||
		aliceListIDs[itoa(rootF)] || aliceListIDs[itoa(bobF)] || aliceListIDs[itoa(orphanF)] {
		t.Fatalf("alice bare findings list = %v", aliceListIDs)
	}
	rec = httptest.NewRecorder()
	s.findings(rec, asAnon(http.MethodGet, "/api/exploration/findings", ""))
	allListIDs := idsOf(decodeFindingList(rec))
	for _, id := range []int64{rootF, aliceF, aliceF2, bobF, orphanF} {
		if !allListIDs[itoa(id)] {
			t.Fatalf("actor-less bare findings list missing %d: %v", id, allListIDs)
		}
	}

	// Paginated list: marker filter plus owner scope.
	type pagedFindings struct {
		Items []FindingDTO `json:"items"`
		Total int          `json:"total"`
	}
	rec = httptest.NewRecorder()
	s.findings(rec, asAlice(http.MethodGet, "/api/exploration/findings?q="+marker+"&page=1&limit=50", ""))
	var page pagedFindings
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("alice paged findings: status=%d err=%v body=%s", rec.Code, err, rec.Body.String())
	}
	if page.Total != 2 || len(page.Items) != 2 {
		t.Fatalf("alice paged findings total=%d len=%d", page.Total, len(page.Items))
	}
	for _, item := range page.Items {
		if item.ID != itoa(aliceF) && item.ID != itoa(aliceF2) {
			t.Fatalf("alice paged findings leaked %s", item.ID)
		}
	}
	rec = httptest.NewRecorder()
	s.findings(rec, asAdmin(http.MethodGet, "/api/exploration/findings?q="+marker+"&page=1&limit=50", ""))
	var adminPage pagedFindings
	if err := json.Unmarshal(rec.Body.Bytes(), &adminPage); err != nil || rec.Code != http.StatusOK || adminPage.Total != 5 {
		t.Fatalf("admin paged findings: status=%d total=%d err=%v", rec.Code, adminPage.Total, err)
	}

	// Global dedup: partition count is computed within the caller's owner scope.
	rec = httptest.NewRecorder()
	s.findings(rec, asAlice(http.MethodGet, "/api/exploration/findings?q="+marker+"&dedup=global", ""))
	aliceDedup := decodeFindingList(rec)
	if len(aliceDedup) != 2 {
		t.Fatalf("alice dedup rows = %d, want 2", len(aliceDedup))
	}
	aliceShared := 0
	for _, item := range aliceDedup {
		if item.TaskID != itoa(aliceTask.ID) {
			t.Fatalf("alice dedup row task = %q, want %d", item.TaskID, aliceTask.ID)
		}
		if item.Name == "shared-title" {
			aliceShared++
			if item.DuplicateCount != 1 {
				t.Fatalf("alice dedup shared-title duplicate_count = %d, want 1", item.DuplicateCount)
			}
		}
	}
	if aliceShared != 1 {
		t.Fatalf("alice dedup shared-title rows = %d, want 1", aliceShared)
	}
	rec = httptest.NewRecorder()
	s.findings(rec, asAdmin(http.MethodGet, "/api/exploration/findings?q="+marker+"&dedup=global", ""))
	adminDedup := decodeFindingList(rec)
	if len(adminDedup) != 4 {
		t.Fatalf("admin dedup rows = %d, want 4", len(adminDedup))
	}
	adminShared := 0
	for _, item := range adminDedup {
		if item.Name == "shared-title" {
			adminShared++
			if item.DuplicateCount != 2 {
				t.Fatalf("admin dedup shared-title duplicate_count = %d, want 2", item.DuplicateCount)
			}
		}
	}
	if adminShared != 1 {
		t.Fatalf("admin dedup shared-title rows = %d, want 1", adminShared)
	}

	// Groups.
	rec = httptest.NewRecorder()
	s.findingGroups(rec, asAlice(http.MethodGet, "/api/exploration/findings/groups?q="+marker+"&page=1&limit=50", ""))
	var groupsResp struct {
		Items        []pgdb.FindingGroup `json:"items"`
		Total        int                 `json:"total"`
		FindingTotal int                 `json:"finding_total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &groupsResp); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("alice groups: status=%d err=%v body=%s", rec.Code, err, rec.Body.String())
	}
	if groupsResp.Total != 1 || groupsResp.FindingTotal != 2 || len(groupsResp.Items) != 1 {
		t.Fatalf("alice groups total=%d findings=%d items=%d", groupsResp.Total, groupsResp.FindingTotal, len(groupsResp.Items))
	}
	if groupsResp.Items[0].TaskID == nil || *groupsResp.Items[0].TaskID != aliceTask.ID || groupsResp.Items[0].Count != 2 {
		t.Fatalf("alice group = %+v", groupsResp.Items[0])
	}
	rec = httptest.NewRecorder()
	s.findingGroups(rec, asAdmin(http.MethodGet, "/api/exploration/findings/groups?q="+marker+"&page=1&limit=50", ""))
	var adminGroups struct {
		Items        []pgdb.FindingGroup `json:"items"`
		Total        int                 `json:"total"`
		FindingTotal int                 `json:"finding_total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &adminGroups); err != nil || rec.Code != http.StatusOK ||
		adminGroups.Total != 4 || adminGroups.FindingTotal != 5 {
		t.Fatalf("admin groups status=%d total=%d findings=%d err=%v", rec.Code, adminGroups.Total, adminGroups.FindingTotal, err)
	}

	// Asset tree total honours the owner filter even with no anchored assets.
	rec = httptest.NewRecorder()
	s.findingAssetTree(rec, asAlice(http.MethodGet, "/api/exploration/findings/asset-tree?q="+marker, ""))
	var treeAlice pgdb.FindingAssetTree
	if err := json.Unmarshal(rec.Body.Bytes(), &treeAlice); err != nil || rec.Code != http.StatusOK || treeAlice.FindingTotal != 2 {
		t.Fatalf("alice asset tree status=%d total=%d err=%v", rec.Code, treeAlice.FindingTotal, err)
	}
	rec = httptest.NewRecorder()
	s.findingAssetTree(rec, asAdmin(http.MethodGet, "/api/exploration/findings/asset-tree?q="+marker, ""))
	var treeAdmin pgdb.FindingAssetTree
	if err := json.Unmarshal(rec.Body.Bytes(), &treeAdmin); err != nil || rec.Code != http.StatusOK || treeAdmin.FindingTotal != 5 {
		t.Fatalf("admin asset tree status=%d total=%d err=%v", rec.Code, treeAdmin.FindingTotal, err)
	}

	// Export: selected ids and filtered export both drop foreign findings.
	parseExportedIDs := func(rec *httptest.ResponseRecorder) map[string]bool {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("export status=%d body=%s", rec.Code, rec.Body.String())
		}
		var exported []struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &exported); err != nil {
			t.Fatalf("export json: %v body=%s", err, rec.Body.String())
		}
		out := map[string]bool{}
		for _, item := range exported {
			out[item.ID] = true
		}
		return out
	}
	selected := itoa(aliceF) + "," + itoa(rootF) + "," + itoa(orphanF)
	rec = httptest.NewRecorder()
	s.findingsExport(rec, asAlice(http.MethodGet, "/api/exploration/findings/export?scope=selected&format=json&ids="+selected, ""))
	if got := parseExportedIDs(rec); len(got) != 1 || !got[itoa(aliceF)] {
		t.Fatalf("alice selected export = %v", got)
	}
	rec = httptest.NewRecorder()
	s.findingsExport(rec, asAdmin(http.MethodGet, "/api/exploration/findings/export?scope=selected&format=json&ids="+selected, ""))
	if got := parseExportedIDs(rec); len(got) != 3 || !got[itoa(aliceF)] || !got[itoa(rootF)] || !got[itoa(orphanF)] {
		t.Fatalf("admin selected export = %v", got)
	}
	rec = httptest.NewRecorder()
	s.findingsExport(rec, asAlice(http.MethodGet, "/api/exploration/findings/export?scope=filtered&format=json&q="+marker, ""))
	if got := parseExportedIDs(rec); len(got) != 2 || !got[itoa(aliceF)] || !got[itoa(aliceF2)] {
		t.Fatalf("alice filtered export = %v", got)
	}

	// Stats: live deltas scoped to the caller (plus their archived aggregates).
	statsDelta := func(rec *httptest.ResponseRecorder) int {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("stats status=%d body=%s", rec.Code, rec.Body.String())
		}
		var st pgdb.FindingStats
		if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
			t.Fatalf("stats json: %v body=%s", err, rec.Body.String())
		}
		return st.Total
	}
	rec = httptest.NewRecorder()
	s.findingStats(rec, asAlice(http.MethodGet, "/api/exploration/findings/stats", ""))
	if got := statsDelta(rec) - baseAlice.Total; got != 2 {
		t.Fatalf("alice stats delta = %d, want 2", got)
	}
	rec = httptest.NewRecorder()
	s.findingStats(rec, findingsTestReq(http.MethodGet, "/api/exploration/findings/stats", "", "bob", pgdb.RoleViewer))
	if got := statsDelta(rec) - baseBob.Total; got != 1 {
		t.Fatalf("bob stats delta = %d, want 1", got)
	}
	rec = httptest.NewRecorder()
	s.findingStats(rec, asAdmin(http.MethodGet, "/api/exploration/findings/stats", ""))
	if got := statsDelta(rec) - baseAll.Total; got != 5 {
		t.Fatalf("admin stats delta = %d, want 5", got)
	}

	// Register tasks in the in-memory manager for detail probes and later
	// context_task checks.
	s.m.tasks = map[string]*Task{}
	for _, pt := range []*pgdb.Task{rootTask, aliceTask, bobTask} {
		s.m.tasks[itoa(pt.ID)] = taskFromPG(pt, pg.Exploration(pt.ExplorationID), nil)
	}

	// Detail + context_task authorization.
	rec = httptest.NewRecorder()
	s.getFinding(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/exploration/findings/"+itoa(aliceF), ""), aliceF))
	if rec.Code != http.StatusOK {
		t.Fatalf("alice getFinding own: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var dto FindingDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	if dto.ID != itoa(aliceF) || dto.FindingID != itoa(aliceF) || dto.TaskID != itoa(aliceTask.ID) {
		t.Fatalf("alice getFinding dto = id:%q finding_id:%q task:%q", dto.ID, dto.FindingID, dto.TaskID)
	}
	getCases := []struct {
		name string
		id   int64
		req  *http.Request
		want int
	}{
		{"alice foreign", rootF, asAlice(http.MethodGet, "/api/exploration/findings/"+itoa(rootF), ""), http.StatusForbidden},
		{"alice taskless", orphanF, asAlice(http.MethodGet, "/api/exploration/findings/"+itoa(orphanF), ""), http.StatusForbidden},
		{"bob taskless", orphanF, findingsTestReq(http.MethodGet, "/api/exploration/findings/"+itoa(orphanF), "", "bob", pgdb.RoleViewer), http.StatusForbidden},
		{"admin taskless", orphanF, asAdmin(http.MethodGet, "/api/exploration/findings/"+itoa(orphanF), ""), http.StatusOK},
		{"admin foreign", rootF, asAdmin(http.MethodGet, "/api/exploration/findings/"+itoa(rootF), ""), http.StatusOK},
		{"missing", 999999999, asAlice(http.MethodGet, "/api/exploration/findings/999999999", ""), http.StatusNotFound},
	}
	for _, tc := range getCases {
		rec = httptest.NewRecorder()
		s.getFinding(rec, findingsTestPathID(tc.req, tc.id))
		if rec.Code != tc.want {
			t.Errorf("getFinding %s: status=%d want %d body=%s", tc.name, rec.Code, tc.want, rec.Body.String())
		}
	}

	rec = httptest.NewRecorder()
	s.getFinding(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/exploration/findings/"+itoa(aliceF)+"?context_task="+itoa(aliceTask.ID), ""), aliceF))
	if rec.Code != http.StatusOK {
		t.Fatalf("getFinding own context_task: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.getFinding(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/exploration/findings/"+itoa(aliceF)+"?context_task="+itoa(rootTask.ID), ""), aliceF))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("getFinding foreign context_task: status=%d want 403 body=%s", rec.Code, rec.Body.String())
	}

	// Active retests: scoped through the finding's task owner.
	ctx := context.Background()
	retestAlice, convAlice, _, err := pg.CreateFindingRetest(ctx, aliceF, "alice retest")
	if err != nil {
		t.Fatalf("CreateFindingRetest(alice): %v", err)
	}
	convIDs = append(convIDs, convAlice.ID)
	retestRoot, convRoot, _, err := pg.CreateFindingRetest(ctx, rootF, "root retest")
	if err != nil {
		t.Fatalf("CreateFindingRetest(root): %v", err)
	}
	convIDs = append(convIDs, convRoot.ID)

	type activeRetestsResp struct {
		Retests []struct {
			ID        int64  `json:"id"`
			FindingID string `json:"finding_id"`
		} `json:"retests"`
	}
	decodeActiveRetests := func(rec *httptest.ResponseRecorder) map[int64]string {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("active retests status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp activeRetestsResp
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("active retests json: %v body=%s", err, rec.Body.String())
		}
		out := map[int64]string{}
		for _, item := range resp.Retests {
			out[item.ID] = item.FindingID
		}
		return out
	}
	rec = httptest.NewRecorder()
	s.listActiveFindingRetests(rec, asAlice(http.MethodGet, "/api/exploration/findings/retests/active", ""))
	aliceActive := decodeActiveRetests(rec)
	if fid, ok := aliceActive[retestAlice.ID]; !ok || fid != itoa(aliceF) {
		t.Fatalf("alice active retests = %v", aliceActive)
	}
	if _, ok := aliceActive[retestRoot.ID]; ok {
		t.Fatalf("alice active retests leaked root retest: %v", aliceActive)
	}
	rec = httptest.NewRecorder()
	s.listActiveFindingRetests(rec, asAdmin(http.MethodGet, "/api/exploration/findings/retests/active", ""))
	adminActive := decodeActiveRetests(rec)
	if _, ok := adminActive[retestAlice.ID]; !ok {
		t.Fatalf("admin active retests missing alice retest: %v", adminActive)
	}
	if _, ok := adminActive[retestRoot.ID]; !ok {
		t.Fatalf("admin active retests missing root retest: %v", adminActive)
	}

	// Per-finding retests.
	rec = httptest.NewRecorder()
	s.listFindingRetests(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/exploration/findings/"+itoa(aliceF)+"/retests", ""), aliceF))
	if rec.Code != http.StatusOK {
		t.Fatalf("alice listFindingRetests own: status=%d body=%s", rec.Code, rec.Body.String())
	}
	retestCases := []struct {
		name string
		id   int64
		req  *http.Request
		want int
	}{
		{"list foreign", rootF, asAlice(http.MethodGet, "/api/exploration/findings/"+itoa(rootF)+"/retests", ""), http.StatusForbidden},
		{"list taskless", orphanF, asAlice(http.MethodGet, "/api/exploration/findings/"+itoa(orphanF)+"/retests", ""), http.StatusForbidden},
		{"list missing", 999999999, asAlice(http.MethodGet, "/api/exploration/findings/999999999/retests", ""), http.StatusNotFound},
	}
	for _, tc := range retestCases {
		rec = httptest.NewRecorder()
		s.listFindingRetests(rec, findingsTestPathID(tc.req, tc.id))
		if rec.Code != tc.want {
			t.Errorf("listFindingRetests %s: status=%d want %d", tc.name, rec.Code, tc.want)
		}
	}
	startCases := []struct {
		name string
		id   int64
		req  *http.Request
		want int
	}{
		{"start foreign", rootF, asAlice(http.MethodPost, "/api/exploration/findings/"+itoa(rootF)+"/retests", `{"notes":"x"}`), http.StatusForbidden},
		{"start taskless", orphanF, asAlice(http.MethodPost, "/api/exploration/findings/"+itoa(orphanF)+"/retests", `{"notes":"x"}`), http.StatusForbidden},
		{"start missing", 999999999, asAlice(http.MethodPost, "/api/exploration/findings/999999999/retests", `{"notes":"x"}`), http.StatusNotFound},
		{"start bad json", aliceF, asAlice(http.MethodPost, "/api/exploration/findings/"+itoa(aliceF)+"/retests", `{bad`), http.StatusBadRequest},
	}
	for _, tc := range startCases {
		rec = httptest.NewRecorder()
		s.startFindingRetest(rec, findingsTestPathID(tc.req, tc.id))
		if rec.Code != tc.want {
			t.Errorf("startFindingRetest %s: status=%d want %d body=%s", tc.name, rec.Code, tc.want, rec.Body.String())
		}
	}

	// Deepen: foreign refused before origin checks; own passes auth and fails
	// on the missing originating node (409).
	rec = httptest.NewRecorder()
	s.deepenFinding(rec, findingsTestPathID(asAlice(http.MethodPost, "/api/exploration/findings/"+itoa(rootF)+"/deepen", `{"description":"follow up foreign"}`), rootF))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("deepen foreign: status=%d want 403 body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.deepenFinding(rec, findingsTestPathID(asAlice(http.MethodPost, "/api/exploration/findings/"+itoa(aliceF)+"/deepen", `{"description":"follow up own"}`), aliceF))
	if rec.Code != http.StatusConflict {
		t.Fatalf("deepen own without node: status=%d want 409 body=%s", rec.Code, rec.Body.String())
	}

	// Patch.
	rec = httptest.NewRecorder()
	s.patchFinding(rec, findingsTestPathID(asAlice(http.MethodPatch, "/api/exploration/findings/"+itoa(rootF), `{"status":"resolved"}`), rootF))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("patch foreign: status=%d want 403 body=%s", rec.Code, rec.Body.String())
	}
	if f, err := pg.GetFinding(rootF); err != nil || f == nil || f.Status == pgdb.FindingResolved {
		t.Fatalf("foreign patch mutated finding: %+v,%v", f, err)
	}
	rec = httptest.NewRecorder()
	s.patchFinding(rec, findingsTestPathID(asAlice(http.MethodPatch, "/api/exploration/findings/"+itoa(aliceF), `{"severity":"critical"}`), aliceF))
	if rec.Code != http.StatusOK {
		t.Fatalf("patch own: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if f, err := pg.GetFinding(aliceF); err != nil || f == nil || f.Severity != pgdb.SeverityCritical {
		t.Fatalf("own patch did not apply: %+v,%v", f, err)
	}
	rec = httptest.NewRecorder()
	s.patchFinding(rec, findingsTestPathID(asAdmin(http.MethodPatch, "/api/exploration/findings/"+itoa(rootF), `{"status":"resolved"}`), rootF))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin patch: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if f, err := pg.GetFinding(rootF); err != nil || f == nil || f.Status != pgdb.FindingResolved {
		t.Fatalf("admin patch did not apply: %+v,%v", f, err)
	}
	rec = httptest.NewRecorder()
	s.patchFinding(rec, findingsTestPathID(asAlice(http.MethodPatch, "/api/exploration/findings/999999999", `{"severity":"low"}`), 999999999))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("patch missing: status=%d want 404", rec.Code)
	}

	// Delete. A dedicated taskless finding backs the admin-delete case so the
	// orphanF reused by the traffic taskless probe below survives this section.
	deleteOrphan := addFinding(0, "orphan-delete", pgdb.SeverityMedium, "orphan delete")
	rec = httptest.NewRecorder()
	s.deleteFinding(rec, findingsTestPathID(asAlice(http.MethodDelete, "/api/exploration/findings/"+itoa(rootF), ""), rootF))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("delete foreign: status=%d want 403 body=%s", rec.Code, rec.Body.String())
	}
	if f, err := pg.GetFinding(rootF); err != nil || f == nil {
		t.Fatalf("foreign delete removed finding: %+v,%v", f, err)
	}
	rec = httptest.NewRecorder()
	s.deleteFinding(rec, findingsTestPathID(asAlice(http.MethodDelete, "/api/exploration/findings/"+itoa(orphanF), ""), orphanF))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("delete taskless: status=%d want 403 body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.deleteFinding(rec, findingsTestPathID(asAlice(http.MethodDelete, "/api/exploration/findings/"+itoa(aliceF2), ""), aliceF2))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete own: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if f, err := pg.GetFinding(aliceF2); err != nil || f != nil {
		t.Fatalf("own delete left finding: %+v,%v", f, err)
	}
	rec = httptest.NewRecorder()
	s.deleteFinding(rec, findingsTestPathID(asAdmin(http.MethodDelete, "/api/exploration/findings/"+itoa(deleteOrphan), ""), deleteOrphan))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin delete taskless: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if f, err := pg.GetFinding(deleteOrphan); err != nil || f != nil {
		t.Fatalf("admin delete left taskless finding: %+v,%v", f, err)
	}
	rec = httptest.NewRecorder()
	s.deleteFinding(rec, findingsTestPathID(asAlice(http.MethodDelete, "/api/exploration/findings/999999999", ""), 999999999))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("delete missing: status=%d want 404", rec.Code)
	}

	// Lineage.
	rec = httptest.NewRecorder()
	s.findingLineage(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/exploration/findings/"+itoa(rootF)+"/lineage", ""), rootF))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("lineage foreign: status=%d want 403 body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.findingLineage(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/exploration/findings/"+itoa(aliceF)+"/lineage", ""), aliceF))
	if rec.Code != http.StatusOK {
		t.Fatalf("lineage own: status=%d want 200 body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.findingLineage(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/exploration/findings/999999999/lineage", ""), 999999999))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("lineage missing: status=%d want 404", rec.Code)
	}

	// Traffic: own readable, foreign/taskless refused, context_task authorised.
	rec = httptest.NewRecorder()
	s.getFindingTraffic(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/exploration/findings/"+itoa(aliceF)+"/traffic", ""), aliceF))
	if rec.Code != http.StatusOK {
		t.Fatalf("traffic own: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.getFindingTraffic(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/exploration/findings/"+itoa(rootF)+"/traffic", ""), rootF))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("traffic foreign: status=%d want 403 body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.getFindingTraffic(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/exploration/findings/"+itoa(orphanF)+"/traffic", ""), orphanF))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("traffic taskless: status=%d want 403 body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.getFindingTraffic(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/exploration/findings/999999999/traffic", ""), 999999999))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("traffic missing: status=%d want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.getFindingTraffic(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/exploration/findings/"+itoa(aliceF)+"/traffic?context_task="+itoa(aliceTask.ID), ""), aliceF))
	if rec.Code != http.StatusOK {
		t.Fatalf("traffic own context_task: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.getFindingTraffic(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/exploration/findings/"+itoa(aliceF)+"/traffic?context_task="+itoa(rootTask.ID), ""), aliceF))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("traffic foreign context_task: status=%d want 403 body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.bindFindingTraffic(rec, findingsTestPathID(asAlice(http.MethodPost, "/api/exploration/findings/"+itoa(rootF)+"/traffic", `{"traffic_refs":[{"snapshot_id":"x","role":"proof"}]}`), rootF))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bind traffic foreign: status=%d want 403 body=%s", rec.Code, rec.Body.String())
	}
}

// TestTaskReadSurfacesOwnership covers the task-scoped read surfaces: the
// process-wide active task is hidden from non-admins when it belongs to another
// account, and inherited data from direct source tasks is filtered by the
// source task's live owner (including after a transfer).
func TestTaskReadSurfacesOwnership(t *testing.T) {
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

	assets := pg.Assets()
	var taskIDs, assetIDs []int64
	t.Cleanup(func() {
		for i := len(taskIDs) - 1; i >= 0; i-- {
			_, _ = pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskIDs[i])
			_ = pg.DeleteTask(taskIDs[i])
		}
		if len(assetIDs) > 0 {
			_, _ = assets.DeleteByIDs(assetIDs)
		}
	})
	newTask := func(desc, owner string, sources []int64) *pgdb.Task {
		t.Helper()
		tk, err := pg.CreateTaskWithOptions(desc, "goal", pgdb.TaskCreateOptions{OwnerUsername: owner, SourceTaskIDs: sources})
		if err != nil {
			t.Fatalf("CreateTaskWithOptions(%s): %v", desc, err)
		}
		taskIDs = append(taskIDs, tk.ID)
		return tk
	}
	bobSrc := newTask("srvown bob source", "bob", nil)
	aliceSrc := newTask("srvown alice source", "alice", nil)
	curTask := newTask("srvown alice current", "alice", []int64{bobSrc.ID, aliceSrc.ID})

	// Scope + assets + fact anchors give each task one tested asset.
	domains := map[int64]string{
		curTask.ID:  fmt.Sprintf("srvown-cur-%d.invalid", curTask.ID),
		aliceSrc.ID: fmt.Sprintf("srvown-asrc-%d.invalid", aliceSrc.ID),
		bobSrc.ID:   fmt.Sprintf("srvown-bsrc-%d.invalid", bobSrc.ID),
	}
	assetByTask := map[int64]int64{}
	for _, tk := range []*pgdb.Task{curTask, aliceSrc, bobSrc} {
		domain := domains[tk.ID]
		aid, err := assets.UpsertRootDomain(pgdb.UpsertRootDomainReq{Domain: domain, TaskID: tk.ID})
		if err != nil {
			t.Fatalf("UpsertRootDomain(%s): %v", domain, err)
		}
		assetIDs = append(assetIDs, aid)
		assetByTask[tk.ID] = aid
		if _, err := assets.AddAgentScope(tk.ID, "root_domain", domain, "test", "agent"); err != nil {
			t.Fatalf("AddAgentScope(%s): %v", domain, err)
		}
		if _, err := pg.Exploration(tk.ExplorationID).AddNode(pgdb.KindFact, map[string]any{"summary": "tested " + domain}, 0, "confirmed", "worker", []int64{aid}); err != nil {
			t.Fatalf("AddNode(fact %s): %v", domain, err)
		}
	}

	// Local activity, local intent and local finding node on the current task.
	localStep, err := pg.Exploration(curTask.ExplorationID).AppendActivity(pgdb.Activity{Worker: "worker", Kind: "text", Summary: "local step", Detail: "local detail"})
	if err != nil {
		t.Fatal(err)
	}
	localIntent, err := pg.Exploration(curTask.ExplorationID).AddIntent(map[string]any{"summary": "local intent work"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	localFindingNode, err := pg.Exploration(curTask.ExplorationID).AddNode(pgdb.KindFinding, map[string]any{
		"summary": "local finding node", "vulnclass": "srvown-local", "severity": "high", "name": "local node finding",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Bob's source: terminal intent + inherited worker activity + finding node.
	bobIntent, err := pg.Exploration(bobSrc.ExplorationID).AddIntent(map[string]any{"summary": "bob source work"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.Exploration(bobSrc.ExplorationID).SetIntentState(bobIntent, "done"); err != nil {
		t.Fatal(err)
	}
	bobStep, err := pg.Exploration(bobSrc.ExplorationID).AppendActivity(pgdb.Activity{
		NodeID: &bobIntent, Worker: "worker", Kind: "result", Summary: "bob shared result", Detail: "bob secret detail",
	})
	if err != nil {
		t.Fatal(err)
	}
	bobFindingNode, err := pg.Exploration(bobSrc.ExplorationID).AddNode(pgdb.KindFinding, map[string]any{
		"summary": "bob source finding", "vulnclass": "srvown-bob", "severity": "high", "name": "bob node finding",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Alice's own source behaves like the source above but must stay visible.
	aliceIntent, err := pg.Exploration(aliceSrc.ExplorationID).AddIntent(map[string]any{"summary": "alice source work"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.Exploration(aliceSrc.ExplorationID).SetIntentState(aliceIntent, "done"); err != nil {
		t.Fatal(err)
	}
	aliceStep, err := pg.Exploration(aliceSrc.ExplorationID).AppendActivity(pgdb.Activity{
		NodeID: &aliceIntent, Worker: "worker", Kind: "result", Summary: "alice shared result", Detail: "alice source detail",
	})
	if err != nil {
		t.Fatal(err)
	}
	aliceFindingNode, err := pg.Exploration(aliceSrc.ExplorationID).AddNode(pgdb.KindFinding, map[string]any{
		"summary": "alice source finding", "vulnclass": "srvown-alice", "severity": "medium", "name": "alice node finding",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Wire the manager used by the handlers.
	s.m.assets = assets
	s.m.tasks = map[string]*Task{}
	for _, tk := range []*pgdb.Task{bobSrc, aliceSrc, curTask} {
		s.m.tasks[itoa(tk.ID)] = taskFromPG(tk, pg.Exploration(tk.ExplorationID), nil)
	}
	s.m.active = itoa(bobSrc.ID)

	asAlice := func(method, target string) *http.Request {
		return findingsTestReq(method, target, "", "alice", pgdb.RoleOperator)
	}
	asAdmin := func(method, target string) *http.Request {
		return findingsTestReq(method, target, "", "root", pgdb.RoleAdmin)
	}

	// --- active task default: bob's task is hidden from alice ---
	rec := httptest.NewRecorder()
	s.activity(rec, asAlice(http.MethodGet, "/api/exploration/activity"))
	var actResp struct {
		Items []struct {
			Summary string `json:"summary"`
		} `json:"items"`
		Cursor int64 `json:"cursor"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &actResp); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("alice activity on foreign active task: status=%d err=%v body=%s", rec.Code, err, rec.Body.String())
	}
	if len(actResp.Items) != 0 || actResp.Cursor != 0 {
		t.Fatalf("alice activity leaked foreign active task: %+v", actResp)
	}
	rec = httptest.NewRecorder()
	s.activityHistory(rec, asAlice(http.MethodGet, "/api/exploration/activity/history?session=main"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("alice activityHistory on foreign active task: status=%d want 404 body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.explorationGraph(rec, asAlice(http.MethodGet, "/api/exploration/graph"))
	var graphResp struct {
		Nodes []TaskNodeDTO `json:"nodes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &graphResp); err != nil || rec.Code != http.StatusOK || len(graphResp.Nodes) != 0 {
		t.Fatalf("alice graph on foreign active task: status=%d nodes=%d err=%v", rec.Code, len(graphResp.Nodes), err)
	}
	rec = httptest.NewRecorder()
	s.explorationNodes(rec, asAlice(http.MethodGet, "/api/exploration/nodes"))
	var nodesResp struct {
		Total int `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &nodesResp); err != nil || rec.Code != http.StatusOK || nodesResp.Total != 0 {
		t.Fatalf("alice nodes on foreign active task: status=%d total=%d err=%v", rec.Code, nodesResp.Total, err)
	}
	rec = httptest.NewRecorder()
	s.tokenStats(rec, asAlice(http.MethodGet, "/api/exploration/tokens"))
	if rec.Code != http.StatusOK {
		t.Fatalf("alice tokenStats on foreign active task: status=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.getReport(rec, asAlice(http.MethodGet, "/api/report"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("alice report on foreign active task: status=%d want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.mainSessions(rec, asAlice(http.MethodGet, "/api/exploration/main/sessions"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("alice mainSessions on foreign active task: status=%d want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.streamActivity(rec, asAlice(http.MethodGet, "/api/exploration/stream"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("alice streamActivity on foreign active task: status=%d want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.activityDetail(rec, asAlice(http.MethodGet, "/api/exploration/activity/1"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("alice activityDetail on foreign active task: status=%d want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.taskFindings(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/tasks/"+itoa(bobSrc.ID)+"/findings"), bobSrc.ID))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("alice taskFindings foreign: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.taskIntents(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/tasks/"+itoa(bobSrc.ID)+"/intents?page=1"), bobSrc.ID))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("alice taskIntents foreign: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.findings(rec, asAlice(http.MethodGet, "/api/exploration/findings?task="+itoa(bobSrc.ID)))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("alice findings foreign task: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.findings(rec, asAlice(http.MethodGet, "/api/exploration/findings?task=active"))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("alice findings foreign active: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.taskChatStatus(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/tasks/"+itoa(bobSrc.ID)+"/chat/status"), bobSrc.ID))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("alice taskChatStatus foreign: status=%d want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.stopChat(rec, findingsTestPathID(asAlice(http.MethodPost, "/api/tasks/"+itoa(bobSrc.ID)+"/chat/stop"), bobSrc.ID))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("alice stopChat foreign: status=%d want 404", rec.Code)
	}

	// --- own active task: local data remains visible ---
	s.m.active = itoa(curTask.ID)
	rec = httptest.NewRecorder()
	s.activity(rec, asAlice(http.MethodGet, "/api/exploration/activity"))
	var localAct struct {
		Items []struct {
			Seq     int64  `json:"seq"`
			Summary string `json:"summary"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &localAct); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("alice activity on own active task: status=%d err=%v body=%s", rec.Code, err, rec.Body.String())
	}
	sawLocal := false
	for _, item := range localAct.Items {
		if item.Seq == localStep {
			sawLocal = item.Summary == "local step"
		}
		if item.Summary == "bob shared result" {
			t.Fatalf("own active task activity leaked source step: %+v", item)
		}
	}
	if !sawLocal {
		t.Fatalf("own active task activity missing local step %d: %+v", localStep, localAct.Items)
	}
	rec = httptest.NewRecorder()
	s.getAudit(rec, asAlice(http.MethodGet, "/api/exploration/audit"))
	if rec.Code != http.StatusOK {
		t.Fatalf("alice audit on own active task: status=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.mainSessions(rec, asAlice(http.MethodGet, "/api/exploration/main/sessions"))
	if rec.Code != http.StatusOK {
		t.Fatalf("alice mainSessions on own active task: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.frontier(rec, asAlice(http.MethodGet, "/api/exploration/frontier"))
	if rec.Code != http.StatusOK {
		t.Fatalf("alice frontier on own active task: status=%d", rec.Code)
	}

	// --- coverage / scope / asset refs filter direct sources by live owner ---
	decodeScope := func(rec *httptest.ResponseRecorder) []pgdb.TaskScope {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("scope status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp struct {
			Scope []pgdb.TaskScope `json:"scope"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("scope json: %v body=%s", err, rec.Body.String())
		}
		return resp.Scope
	}
	fetchScope := func(user *http.Request) []pgdb.TaskScope {
		t.Helper()
		rec := httptest.NewRecorder()
		s.taskScopeList(rec, findingsTestPathID(user, curTask.ID))
		return decodeScope(rec)
	}
	fetchCoverage := func(user *http.Request) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		s.taskCoverage(rec, findingsTestPathID(user, curTask.ID))
		return rec
	}
	fetchCoverageGraph := func(user *http.Request) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		s.taskCoverageGraph(rec, findingsTestPathID(user, curTask.ID))
		return rec
	}
	aliceScope := fetchScope(asAlice(http.MethodGet, "/api/tasks/"+itoa(curTask.ID)+"/scope"))
	if len(aliceScope) != 2 {
		t.Fatalf("alice scope rows = %d, want 2 (local + own source): %+v", len(aliceScope), aliceScope)
	}
	for _, row := range aliceScope {
		if row.TaskID != curTask.ID && row.TaskID != aliceSrc.ID {
			t.Fatalf("alice scope leaked task %d: %+v", row.TaskID, row)
		}
	}
	adminScope := fetchScope(asAdmin(http.MethodGet, "/api/tasks/"+itoa(curTask.ID)+"/scope"))
	if len(adminScope) != 3 {
		t.Fatalf("admin scope rows = %d, want 3", len(adminScope))
	}

	var covAlice pgdb.Coverage
	rec = fetchCoverage(asAlice(http.MethodGet, "/api/tasks/"+itoa(curTask.ID)+"/coverage"))
	if err := json.Unmarshal(rec.Body.Bytes(), &covAlice); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("alice coverage: status=%d err=%v body=%s", rec.Code, err, rec.Body.String())
	}
	if !covAlice.Enabled || covAlice.Denominator != 2 || covAlice.Tested != 2 {
		t.Fatalf("alice coverage = %+v, want 2/2", covAlice)
	}
	var covAdmin pgdb.Coverage
	rec = fetchCoverage(asAdmin(http.MethodGet, "/api/tasks/"+itoa(curTask.ID)+"/coverage"))
	if err := json.Unmarshal(rec.Body.Bytes(), &covAdmin); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("admin coverage: status=%d err=%v body=%s", rec.Code, err, rec.Body.String())
	}
	if covAdmin.Denominator != 3 || covAdmin.Tested != 3 {
		t.Fatalf("admin coverage = %+v, want 3/3", covAdmin)
	}

	graphAssets := func(user *http.Request) map[int64]bool {
		t.Helper()
		rec := fetchCoverageGraph(user)
		if rec.Code != http.StatusOK {
			t.Fatalf("coverage graph status=%d body=%s", rec.Code, rec.Body.String())
		}
		var g pgdb.CoverageGraphData
		if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
			t.Fatalf("coverage graph json: %v body=%s", err, rec.Body.String())
		}
		out := map[int64]bool{}
		for _, node := range g.Nodes {
			if node.AssetID > 0 {
				out[node.AssetID] = true
			}
		}
		return out
	}
	aliceGraph := graphAssets(asAlice(http.MethodGet, "/api/tasks/"+itoa(curTask.ID)+"/coverage-graph"))
	if !aliceGraph[assetByTask[curTask.ID]] || !aliceGraph[assetByTask[aliceSrc.ID]] || aliceGraph[assetByTask[bobSrc.ID]] {
		t.Fatalf("alice coverage graph assets = %v", aliceGraph)
	}
	adminGraph := graphAssets(asAdmin(http.MethodGet, "/api/tasks/"+itoa(curTask.ID)+"/coverage-graph"))
	if !adminGraph[assetByTask[curTask.ID]] || !adminGraph[assetByTask[aliceSrc.ID]] || !adminGraph[assetByTask[bobSrc.ID]] {
		t.Fatalf("admin coverage graph assets = %v", adminGraph)
	}

	refCount := func(user *http.Request) int {
		t.Helper()
		rec := httptest.NewRecorder()
		s.taskAssetRefs(rec, findingsTestPathID(user, curTask.ID))
		if rec.Code != http.StatusOK {
			t.Fatalf("asset refs status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp struct {
			Facts []json.RawMessage `json:"facts"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("asset refs json: %v body=%s", err, rec.Body.String())
		}
		return len(resp.Facts)
	}
	if got := refCount(asAlice(http.MethodGet, "/api/tasks/"+itoa(curTask.ID)+"/asset-refs?asset_id="+itoa(assetByTask[bobSrc.ID]))); got != 0 {
		t.Fatalf("alice asset refs for foreign source = %d, want 0", got)
	}
	if got := refCount(asAlice(http.MethodGet, "/api/tasks/"+itoa(curTask.ID)+"/asset-refs?asset_id="+itoa(assetByTask[aliceSrc.ID]))); got != 1 {
		t.Fatalf("alice asset refs for own source = %d, want 1", got)
	}
	if got := refCount(asAlice(http.MethodGet, "/api/tasks/"+itoa(curTask.ID)+"/asset-refs?asset_id="+itoa(assetByTask[curTask.ID]))); got != 1 {
		t.Fatalf("alice asset refs for local asset = %d, want 1", got)
	}
	if got := refCount(asAdmin(http.MethodGet, "/api/tasks/"+itoa(curTask.ID)+"/asset-refs?asset_id="+itoa(assetByTask[bobSrc.ID]))); got != 1 {
		t.Fatalf("admin asset refs for source = %d, want 1", got)
	}

	// --- activity intent feed, detail, history, intents and graph ---
	type activityFeed struct {
		Items []struct {
			Seq          int64  `json:"seq"`
			Summary      string `json:"summary"`
			SourceTaskID string `json:"source_task_id"`
			Inherited    bool   `json:"inherited"`
		} `json:"items"`
		Cursor int64 `json:"cursor"`
	}
	fetchActivity := func(user *http.Request) activityFeed {
		t.Helper()
		rec := httptest.NewRecorder()
		s.activity(rec, user)
		if rec.Code != http.StatusOK {
			t.Fatalf("activity status=%d body=%s", rec.Code, rec.Body.String())
		}
		var out activityFeed
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("activity json: %v body=%s", err, rec.Body.String())
		}
		return out
	}
	baseActivity := "/api/exploration/activity?task=" + itoa(curTask.ID)
	aliceBobFeed := fetchActivity(asAlice(http.MethodGet, baseActivity+"&intent="+itoa(bobIntent)))
	if len(aliceBobFeed.Items) != 0 || aliceBobFeed.Cursor != 0 {
		t.Fatalf("alice inherited foreign activity leaked: %+v", aliceBobFeed)
	}
	adminBobFeed := fetchActivity(asAdmin(http.MethodGet, baseActivity+"&intent="+itoa(bobIntent)))
	if len(adminBobFeed.Items) != 1 || adminBobFeed.Cursor != bobStep ||
		adminBobFeed.Items[0].SourceTaskID != itoa(bobSrc.ID) || !adminBobFeed.Items[0].Inherited ||
		adminBobFeed.Items[0].Summary != "bob shared result" {
		t.Fatalf("admin inherited bob activity = %+v", adminBobFeed)
	}
	aliceOwnFeed := fetchActivity(asAlice(http.MethodGet, baseActivity+"&intent="+itoa(aliceIntent)))
	if len(aliceOwnFeed.Items) != 1 || aliceOwnFeed.Items[0].SourceTaskID != itoa(aliceSrc.ID) ||
		aliceOwnFeed.Items[0].Summary != "alice shared result" {
		t.Fatalf("alice inherited own-source activity = %+v", aliceOwnFeed)
	}

	fetchDetail := func(user *http.Request, stepID int64) string {
		t.Helper()
		r := user
		r.SetPathValue("seq", itoa(stepID))
		rec := httptest.NewRecorder()
		s.activityDetail(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("activity detail %d status=%d body=%s", stepID, rec.Code, rec.Body.String())
		}
		var body struct {
			Detail string `json:"detail"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("activity detail %d json: %v body=%s", stepID, err, rec.Body.String())
		}
		return body.Detail
	}
	detailBase := "/api/exploration/activity/"
	detailQuery := "?task=" + itoa(curTask.ID)
	if got := fetchDetail(asAlice(http.MethodGet, detailBase+itoa(bobStep)+detailQuery), bobStep); got != "" {
		t.Fatalf("alice inherited foreign detail leaked: %q", got)
	}
	if got := fetchDetail(asAdmin(http.MethodGet, detailBase+itoa(bobStep)+detailQuery), bobStep); got != "bob secret detail" {
		t.Fatalf("admin inherited source detail = %q", got)
	}
	if got := fetchDetail(asAlice(http.MethodGet, detailBase+itoa(localStep)+detailQuery), localStep); got != "local detail" {
		t.Fatalf("alice local detail = %q", got)
	}
	if got := fetchDetail(asAlice(http.MethodGet, detailBase+itoa(aliceStep)+detailQuery), aliceStep); got != "alice source detail" {
		t.Fatalf("alice own-source detail = %q", got)
	}

	rec = httptest.NewRecorder()
	s.activityHistory(rec, asAlice(http.MethodGet, "/api/exploration/activity/history?task="+itoa(curTask.ID)+"&session=intent:"+itoa(bobIntent)))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("alice foreign source session: status=%d want 404 body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.activityHistory(rec, asAdmin(http.MethodGet, "/api/exploration/activity/history?task="+itoa(curTask.ID)+"&session=intent:"+itoa(bobIntent)))
	var historyResp struct {
		Items []struct {
			Seq          int64  `json:"seq"`
			SourceTaskID string `json:"source_task_id"`
			Inherited    bool   `json:"inherited"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &historyResp); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("admin source session: status=%d err=%v body=%s", rec.Code, err, rec.Body.String())
	}
	sawBobStep := false
	for _, item := range historyResp.Items {
		if item.Seq == bobStep && item.SourceTaskID == itoa(bobSrc.ID) && item.Inherited {
			sawBobStep = true
		}
	}
	if !sawBobStep {
		t.Fatalf("admin source session missing bob step: %+v", historyResp.Items)
	}
	rec = httptest.NewRecorder()
	s.activityHistory(rec, asAlice(http.MethodGet, "/api/exploration/activity/history?task="+itoa(curTask.ID)+"&session=intent:"+itoa(aliceIntent)))
	var aliceHistory struct {
		Items []struct {
			Seq          int64  `json:"seq"`
			SourceTaskID string `json:"source_task_id"`
			Inherited    bool   `json:"inherited"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &aliceHistory); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("alice own-source session: status=%d err=%v body=%s", rec.Code, err, rec.Body.String())
	}
	sawAliceStep := false
	for _, item := range aliceHistory.Items {
		if item.Seq == aliceStep && item.SourceTaskID == itoa(aliceSrc.ID) && item.Inherited {
			sawAliceStep = true
		}
	}
	if !sawAliceStep {
		t.Fatalf("alice own-source session missing own-source step: %+v", aliceHistory.Items)
	}

	// Paged intents include visible sources only; bare intents stay local.
	type intentsPage struct {
		Items []TaskNodeDTO `json:"items"`
	}
	intentSet := func(rec *httptest.ResponseRecorder) map[string]TaskNodeDTO {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("intents status=%d body=%s", rec.Code, rec.Body.String())
		}
		var page intentsPage
		if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
			t.Fatalf("intents json: %v body=%s", err, rec.Body.String())
		}
		out := map[string]TaskNodeDTO{}
		for _, item := range page.Items {
			out[item.ID] = item
		}
		return out
	}
	rec = httptest.NewRecorder()
	s.intents(rec, asAlice(http.MethodGet, "/api/exploration/intents?task="+itoa(curTask.ID)+"&page=1&limit=50"))
	aliceIntents := intentSet(rec)
	if aliceIntents[itoa(bobIntent)] != (TaskNodeDTO{}) {
		t.Fatalf("alice intents leaked bob source intent: %+v", aliceIntents)
	}
	if _, ok := aliceIntents[itoa(localIntent)]; !ok {
		t.Fatalf("alice intents missing local intent: %+v", aliceIntents)
	}
	if got, ok := aliceIntents[itoa(aliceIntent)]; !ok || !got.Inherited || got.SourceTaskID != itoa(aliceSrc.ID) {
		t.Fatalf("alice intents missing own-source inherited intent: %+v", aliceIntents)
	}
	rec = httptest.NewRecorder()
	s.intents(rec, asAdmin(http.MethodGet, "/api/exploration/intents?task="+itoa(curTask.ID)+"&page=1&limit=50"))
	adminIntents := intentSet(rec)
	if got, ok := adminIntents[itoa(bobIntent)]; !ok || !got.Inherited || got.SourceTaskID != itoa(bobSrc.ID) {
		t.Fatalf("admin intents missing bob source intent: %+v", adminIntents)
	}
	// Bare intents (no paging) only return the local list.
	rec = httptest.NewRecorder()
	s.intents(rec, asAlice(http.MethodGet, "/api/exploration/intents?task="+itoa(curTask.ID)))
	if rec.Code != http.StatusOK {
		t.Fatalf("bare intents status=%d", rec.Code)
	}
	var bareIntents []TaskNodeDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &bareIntents); err != nil {
		t.Fatalf("bare intents json: %v body=%s", err, rec.Body.String())
	}
	for _, item := range bareIntents {
		if item.ID == itoa(bobIntent) || item.ID == itoa(aliceIntent) {
			t.Fatalf("bare intents leaked source intent %s: %s", item.ID, rec.Body.String())
		}
	}

	// Exploration graph inherits only visible source nodes (and terminal source intents).
	type graphDTO struct {
		Nodes []TaskNodeDTO `json:"nodes"`
	}
	fetchGraph := func(user *http.Request) map[string]TaskNodeDTO {
		t.Helper()
		rec := httptest.NewRecorder()
		s.explorationGraph(rec, user)
		if rec.Code != http.StatusOK {
			t.Fatalf("graph status=%d body=%s", rec.Code, rec.Body.String())
		}
		var g graphDTO
		if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
			t.Fatalf("graph json: %v body=%s", err, rec.Body.String())
		}
		out := map[string]TaskNodeDTO{}
		for _, n := range g.Nodes {
			out[n.ID] = n
		}
		return out
	}
	aliceGraphNodes := fetchGraph(asAlice(http.MethodGet, "/api/exploration/graph?task="+itoa(curTask.ID)))
	if _, ok := aliceGraphNodes[itoa(bobIntent)]; ok {
		t.Fatal("alice graph leaked bob intent node")
	}
	if _, ok := aliceGraphNodes[itoa(bobFindingNode)]; ok {
		t.Fatal("alice graph leaked bob finding node")
	}
	if got, ok := aliceGraphNodes[itoa(aliceIntent)]; !ok || !got.Inherited || got.SourceTaskID != itoa(aliceSrc.ID) {
		t.Fatalf("alice graph missing own-source inherited intent: %+v", aliceGraphNodes)
	}
	if _, ok := aliceGraphNodes[itoa(localFindingNode)]; !ok {
		t.Fatal("alice graph missing local finding node")
	}
	adminGraphNodes := fetchGraph(asAdmin(http.MethodGet, "/api/exploration/graph?task="+itoa(curTask.ID)))
	if got, ok := adminGraphNodes[itoa(bobIntent)]; !ok || !got.Inherited || got.SourceTaskID != itoa(bobSrc.ID) {
		t.Fatalf("admin graph missing bob inherited intent: %+v", adminGraphNodes)
	}

	// Task-scoped findings include only visible sources' finding nodes.
	fetchTaskFindings := func(rec *httptest.ResponseRecorder) map[string]FindingDTO {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("task findings status=%d body=%s", rec.Code, rec.Body.String())
		}
		var items []FindingDTO
		if err := json.Unmarshal(rec.Body.Bytes(), &items); err != nil {
			t.Fatalf("task findings json: %v body=%s", err, rec.Body.String())
		}
		out := map[string]FindingDTO{}
		for _, item := range items {
			out[item.ID] = item
		}
		return out
	}
	rec = httptest.NewRecorder()
	s.taskFindings(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/tasks/"+itoa(curTask.ID)+"/findings"), curTask.ID))
	aliceTF := fetchTaskFindings(rec)
	if _, ok := aliceTF[itoa(bobFindingNode)]; ok {
		t.Fatal("alice task findings leaked bob source finding node")
	}
	if _, ok := aliceTF[itoa(localFindingNode)]; !ok {
		t.Fatal("alice task findings missing local finding node")
	}
	if got, ok := aliceTF[itoa(aliceFindingNode)]; !ok || !got.Inherited || got.SourceTaskID != itoa(aliceSrc.ID) {
		t.Fatalf("alice task findings missing own-source inherited finding: %+v", aliceTF)
	}
	rec = httptest.NewRecorder()
	s.taskFindings(rec, findingsTestPathID(asAdmin(http.MethodGet, "/api/tasks/"+itoa(curTask.ID)+"/findings"), curTask.ID))
	adminTF := fetchTaskFindings(rec)
	if got, ok := adminTF[itoa(bobFindingNode)]; !ok || !got.Inherited || got.SourceTaskID != itoa(bobSrc.ID) {
		t.Fatalf("admin task findings missing bob inherited finding: %+v", adminTF)
	}

	// taskIntents paged form uses visible sources as well.
	rec = httptest.NewRecorder()
	s.taskIntents(rec, findingsTestPathID(asAlice(http.MethodGet, "/api/tasks/"+itoa(curTask.ID)+"/intents?page=1&limit=50"), curTask.ID))
	aliceTaskIntents := intentSet(rec)
	if _, ok := aliceTaskIntents[itoa(bobIntent)]; ok {
		t.Fatal("alice taskIntents leaked bob source intent")
	}
	if _, ok := aliceTaskIntents[itoa(aliceIntent)]; !ok {
		t.Fatal("alice taskIntents missing own-source intent")
	}

	// A live transfer makes the inherited source visible to its new owner.
	if _, err := pg.Exec(`UPDATE tasks SET owner_username='alice' WHERE id=$1`, bobSrc.ID); err != nil {
		t.Fatal(err)
	}
	aliceTransferredFeed := fetchActivity(asAlice(http.MethodGet, baseActivity+"&intent="+itoa(bobIntent)))
	if len(aliceTransferredFeed.Items) != 1 || aliceTransferredFeed.Items[0].SourceTaskID != itoa(bobSrc.ID) {
		t.Fatalf("alice transferred-source activity = %+v", aliceTransferredFeed)
	}
	if got := fetchDetail(asAlice(http.MethodGet, detailBase+itoa(bobStep)+detailQuery), bobStep); got != "bob secret detail" {
		t.Fatalf("alice transferred-source detail = %q", got)
	}
	rec = httptest.NewRecorder()
	s.activityHistory(rec, asAlice(http.MethodGet, "/api/exploration/activity/history?task="+itoa(curTask.ID)+"&session=intent:"+itoa(bobIntent)))
	var transferredHistory struct {
		Items []struct {
			Seq          int64  `json:"seq"`
			SourceTaskID string `json:"source_task_id"`
			Inherited    bool   `json:"inherited"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &transferredHistory); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("alice transferred-source session: status=%d err=%v body=%s", rec.Code, err, rec.Body.String())
	}
	sawTransferredStep := false
	for _, item := range transferredHistory.Items {
		if item.Seq == bobStep && item.SourceTaskID == itoa(bobSrc.ID) && item.Inherited {
			sawTransferredStep = true
		}
	}
	if !sawTransferredStep {
		t.Fatalf("alice transferred-source session missing transferred step: %+v", transferredHistory.Items)
	}
	if _, err := pg.Exec(`UPDATE tasks SET owner_username='bob' WHERE id=$1`, bobSrc.ID); err != nil {
		t.Fatal(err)
	}
	if got := fetchDetail(asAlice(http.MethodGet, detailBase+itoa(bobStep)+detailQuery), bobStep); got != "" {
		t.Fatalf("ownership change back to bob left inherited detail visible: %q", got)
	}
}
