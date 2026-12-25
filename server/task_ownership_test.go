package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
)

func TestTaskVisibilityAndPathParsingUnit(t *testing.T) {
	admin := authUser{Username: "root", Role: pgdb.RoleAdmin}
	op := authUser{Username: "alice", Role: pgdb.RoleOperator}
	viewer := authUser{Username: "bob", Role: pgdb.RoleViewer}

	vis := []struct {
		u     authUser
		owner string
		want  bool
	}{
		{admin, "", true},
		{admin, "anyone", true},
		{op, "alice", true},
		{op, "ALICE", true},
		{op, "root", false},
		{op, "", false}, // legacy unowned task is admin-only
		{viewer, "bob", true},
		{viewer, "alice", false},
	}
	for _, tc := range vis {
		if got := taskVisibleTo(tc.u, tc.owner); got != tc.want {
			t.Errorf("taskVisibleTo(%+v, %q) = %v, want %v", tc.u, tc.owner, got, tc.want)
		}
	}

	paths := []struct {
		path   string
		kind   string
		id     int64
		wantOK bool
	}{
		{"/api/tasks/42", "task", 42, true},
		{"/api/tasks/42/control", "task", 42, true},
		{"/api/tasks/", "", 0, false},
		{"/api/tasks/category/batch", "", 0, false},
		{"/api/tasks/control/batch", "", 0, false},
		{"/api/tasks/0", "", 0, false},
		{"/api/tasks/abc", "", 0, false},
		{"/api/tasks/-5", "", 0, false},
		// Leading '+' is accepted by strconv.ParseInt (and therefore by the
		// handlers' pathInt / canonicalTaskID): the middleware must resolve it
		// to the same task id instead of letting it slip through unchecked.
		{"/api/tasks/+42", "task", 42, true},
		{"/api/tasks/+42/archive", "task", 42, true},
		{"/api/tasks/+0", "", 0, false},
		{"/api/task-archives/+7/restore", "archive", 7, true},
		{"/api/task-archives/7/restore", "archive", 7, true},
		{"/api/task-archives/restore/batch", "", 0, false},
		{"/api/users/1", "", 0, false},
		{"/api/exploration/findings", "", 0, false},
		{"/api/exploration/findings/42", "finding", 42, true},
		{"/api/exploration/findings/42/deepen", "finding", 42, true},
		{"/api/exploration/findings/42/retests", "finding", 42, true},
		{"/api/exploration/findings/42/traffic", "finding", 42, true},
		{"/api/exploration/findings/42/traffic/9/body", "finding", 42, true},
		{"/api/exploration/findings/0", "", 0, false},
		{"/api/exploration/findings/groups", "", 0, false},
		{"/api/exploration/findings/asset-tree", "", 0, false},
		{"/api/exploration/findings/stats", "", 0, false},
		{"/api/exploration/findings/export", "", 0, false},
		{"/api/exploration/findings/retests/active", "", 0, false},
		{"/api/intercept/task/42", "task", 42, true},
		{"/api/intercept/task/42/decide", "task", 42, true},
		{"/api/intercept/task/+42", "task", 42, true},
		{"/api/intercept/pending", "", 0, false},
		{"/api/intercept/history", "", 0, false},
	}
	for _, tc := range paths {
		kind, id, ok := taskPathID(tc.path)
		if ok != tc.wantOK || (ok && (kind != tc.kind || id != tc.id)) {
			t.Errorf("taskPathID(%q) = %q,%d,%v; want %q,%d,%v", tc.path, kind, id, ok, tc.kind, tc.id, tc.wantOK)
		}
	}
}

// TestTaskOwnershipMiddleware drives the middleware through requireAuth with a
// real database: admins pass, owners pass, everyone else gets 403 on task paths,
// archive paths and explicit ?task= / ?task_id= selectors; missing tasks fall
// through to the handler; denials are audited.
func TestTaskOwnershipMiddleware(t *testing.T) {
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

	newTask := func(owner string) *pgdb.Task {
		t.Helper()
		tk, err := pg.CreateTaskWithOptions("ownership middleware", "goal", pgdb.TaskCreateOptions{OwnerUsername: owner})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tk.ID)
			_ = pg.DeleteTask(tk.ID)
		})
		return tk
	}
	rootTask := newTask("root")
	aliceTask := newTask("alice")
	bobTask := newTask("bob")

	newArchive := func(taskID int64, name string) int64 {
		t.Helper()
		var id int64
		if err := pg.QueryRow(`INSERT INTO task_archives(task_id, state, task_name) VALUES ($1,'ready',$2) RETURNING id`, taskID, name).Scan(&id); err != nil {
			t.Fatalf("insert archive: %v", err)
		}
		return id
	}
	rootArchive := newArchive(rootTask.ID, "ownership root archive")
	aliceArchive := newArchive(aliceTask.ID, "ownership alice archive")

	addFinding := func(taskID int64, name string) int64 {
		t.Helper()
		id, err := pg.AddFinding(taskID, 0, "ownership middleware finding", name, pgdb.SeverityHigh, name, "", "test", nil)
		if err != nil {
			t.Fatalf("add finding %s: %v", name, err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM findings WHERE id=$1`, id) })
		return id
	}
	aliceFinding := addFinding(aliceTask.ID, "middleware alice finding")
	rootFinding := addFinding(rootTask.ID, "middleware root finding")
	orphanFinding := addFinding(0, "middleware orphan finding")

	tok := func(username, role string) string {
		tk, err := signJWTFor(s.jwtKey, username, role)
		if err != nil {
			t.Fatal(err)
		}
		return tk
	}
	adminTok := tok("root", pgdb.RoleAdmin)
	aliceTok := tok("alice", pgdb.RoleOperator)
	bobTok := tok("bob", pgdb.RoleViewer)

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	chain := s.requireAuth(s.auditMiddleware(s.taskOwnershipMiddleware(inner)))
	do := func(bearer, method, target string) int {
		r := httptest.NewRequest(method, target, nil)
		r.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		chain.ServeHTTP(w, r)
		return w.Code
	}

	cases := []struct {
		name           string
		bearer, method string
		target         string
		want           int
	}{
		{"admin reads any task", adminTok, http.MethodGet, "http://artex.local/api/tasks/" + itoa(aliceTask.ID), http.StatusOK},
		{"admin deletes any task", adminTok, http.MethodDelete, "http://artex.local/api/tasks/" + itoa(aliceTask.ID), http.StatusOK},
		{"owner reads own task", aliceTok, http.MethodGet, "http://artex.local/api/tasks/" + itoa(aliceTask.ID), http.StatusOK},
		{"owner controls own task", aliceTok, http.MethodPost, "http://artex.local/api/tasks/" + itoa(aliceTask.ID) + "/control", http.StatusOK},
		{"operator cannot read foreign task", aliceTok, http.MethodGet, "http://artex.local/api/tasks/" + itoa(rootTask.ID), http.StatusForbidden},
		{"operator cannot control foreign task", aliceTok, http.MethodPost, "http://artex.local/api/tasks/" + itoa(rootTask.ID) + "/control", http.StatusForbidden},
		{"operator cannot delete foreign task", aliceTok, http.MethodDelete, "http://artex.local/api/tasks/" + itoa(rootTask.ID), http.StatusForbidden},
		{"viewer reads own task", bobTok, http.MethodGet, "http://artex.local/api/tasks/" + itoa(bobTask.ID), http.StatusOK},
		{"viewer cannot read foreign task", bobTok, http.MethodGet, "http://artex.local/api/tasks/" + itoa(aliceTask.ID), http.StatusForbidden},
		{"explicit task selector own", aliceTok, http.MethodGet, "http://artex.local/api/exploration/findings?task=" + itoa(aliceTask.ID), http.StatusOK},
		{"explicit task selector foreign", aliceTok, http.MethodGet, "http://artex.local/api/exploration/findings?task=" + itoa(rootTask.ID), http.StatusForbidden},
		{"explicit task_id selector foreign", aliceTok, http.MethodGet, "http://artex.local/api/assets?task_id=" + itoa(bobTask.ID), http.StatusForbidden},
		{"active selector with no active task falls through", aliceTok, http.MethodGet, "http://artex.local/api/exploration/findings?task=active", http.StatusOK},
		{"owner reads own finding", aliceTok, http.MethodGet, "http://artex.local/api/exploration/findings/" + itoa(aliceFinding), http.StatusOK},
		{"owner lists own finding retests", aliceTok, http.MethodGet, "http://artex.local/api/exploration/findings/" + itoa(aliceFinding) + "/retests", http.StatusOK},
		{"operator cannot read foreign finding", aliceTok, http.MethodGet, "http://artex.local/api/exploration/findings/" + itoa(rootFinding), http.StatusForbidden},
		{"operator cannot patch foreign finding", aliceTok, http.MethodPatch, "http://artex.local/api/exploration/findings/" + itoa(rootFinding), http.StatusForbidden},
		{"operator cannot delete foreign finding", aliceTok, http.MethodDelete, "http://artex.local/api/exploration/findings/" + itoa(rootFinding), http.StatusForbidden},
		{"operator cannot deepen foreign finding", aliceTok, http.MethodPost, "http://artex.local/api/exploration/findings/" + itoa(rootFinding) + "/deepen", http.StatusForbidden},
		{"operator cannot list foreign finding retests", aliceTok, http.MethodGet, "http://artex.local/api/exploration/findings/" + itoa(rootFinding) + "/retests", http.StatusForbidden},
		{"operator cannot start foreign finding retest", aliceTok, http.MethodPost, "http://artex.local/api/exploration/findings/" + itoa(rootFinding) + "/retests", http.StatusForbidden},
		{"operator cannot read foreign finding traffic", aliceTok, http.MethodGet, "http://artex.local/api/exploration/findings/" + itoa(rootFinding) + "/traffic", http.StatusForbidden},
		{"operator cannot read taskless finding", aliceTok, http.MethodGet, "http://artex.local/api/exploration/findings/" + itoa(orphanFinding), http.StatusForbidden},
		{"admin reads any finding", adminTok, http.MethodGet, "http://artex.local/api/exploration/findings/" + itoa(rootFinding), http.StatusOK},
		{"admin reads taskless finding", adminTok, http.MethodGet, "http://artex.local/api/exploration/findings/" + itoa(orphanFinding), http.StatusOK},
		{"missing finding falls through to the handler", aliceTok, http.MethodGet, "http://artex.local/api/exploration/findings/999999999", http.StatusOK},
		{"active retests collection is not a finding path", aliceTok, http.MethodGet, "http://artex.local/api/exploration/findings/retests/active", http.StatusOK},
		{"finding groups collection is not a finding path", aliceTok, http.MethodGet, "http://artex.local/api/exploration/findings/groups", http.StatusOK},
		{"missing task falls through to the handler", aliceTok, http.MethodGet, "http://artex.local/api/tasks/999999999", http.StatusOK},
		{"non-numeric task path falls through", aliceTok, http.MethodGet, "http://artex.local/api/tasks/not-a-number", http.StatusOK},
		{"non-task path untouched", aliceTok, http.MethodPost, "http://artex.local/api/chat", http.StatusOK},
		{"owner reads own archive", aliceTok, http.MethodGet, "http://artex.local/api/task-archives/" + itoa(aliceArchive), http.StatusOK},
		{"operator cannot read foreign archive", aliceTok, http.MethodGet, "http://artex.local/api/task-archives/" + itoa(rootArchive), http.StatusForbidden},
		{"operator cannot restore foreign archive", aliceTok, http.MethodPost, "http://artex.local/api/task-archives/" + itoa(rootArchive) + "/restore", http.StatusForbidden},
		{"admin reads any archive", adminTok, http.MethodGet, "http://artex.local/api/task-archives/" + itoa(rootArchive), http.StatusOK},
		// Non-canonical "+id" / "%2Bid" segments are parsed to the same id by
		// the handlers: the middleware must own them too (no 403 bypass).
		{"operator cannot delete foreign task via plus id", aliceTok, http.MethodDelete, "http://artex.local/api/tasks/+" + itoa(rootTask.ID), http.StatusForbidden},
		{"operator cannot archive foreign task via plus id", aliceTok, http.MethodPost, "http://artex.local/api/tasks/+" + itoa(rootTask.ID) + "/archive", http.StatusForbidden},
		{"operator cannot edit foreign intercept rules via plus id", aliceTok, http.MethodPost, "http://artex.local/api/tasks/+" + itoa(rootTask.ID) + "/intercept-rules", http.StatusForbidden},
		{"encoded plus foreign task is rejected", aliceTok, http.MethodDelete, "http://artex.local/api/tasks/%2B" + itoa(rootTask.ID), http.StatusForbidden},
		{"owner reads own task via plus id", aliceTok, http.MethodGet, "http://artex.local/api/tasks/+" + itoa(aliceTask.ID), http.StatusOK},
		{"operator cannot restore foreign archive via plus id", aliceTok, http.MethodPost, "http://artex.local/api/task-archives/+" + itoa(rootArchive) + "/restore", http.StatusForbidden},
		{"admin reads foreign archive via plus id", adminTok, http.MethodGet, "http://artex.local/api/task-archives/+" + itoa(rootArchive), http.StatusOK},
		// The per-task intercept list is keyed by task id outside /api/tasks:
		// the middleware must own it too.
		{"operator cannot read foreign task intercepts", aliceTok, http.MethodGet, "http://artex.local/api/intercept/task/" + itoa(rootTask.ID), http.StatusForbidden},
		{"owner reads own task intercepts", aliceTok, http.MethodGet, "http://artex.local/api/intercept/task/" + itoa(aliceTask.ID), http.StatusOK},
		{"admin reads any task intercepts", adminTok, http.MethodGet, "http://artex.local/api/intercept/task/" + itoa(bobTask.ID), http.StatusOK},
		{"operator cannot read foreign task intercepts via plus id", aliceTok, http.MethodGet, "http://artex.local/api/intercept/task/+" + itoa(rootTask.ID), http.StatusForbidden},
	}
	for _, tc := range cases {
		if got := do(tc.bearer, tc.method, tc.target); got != tc.want {
			t.Errorf("%s: status=%d want %d", tc.name, got, tc.want)
		}
	}

	// Ownership denials are recorded by the audit middleware.
	denied, err := pg.ListAudit(pgdb.AuditQuery{PathPrefix: "/api/tasks/", Status: http.StatusForbidden, Actor: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if len(denied) < 2 {
		t.Fatalf("audited ownership denials = %d, want >= 2", len(denied))
	}
	for _, e := range denied {
		if e.Role != pgdb.RoleOperator {
			t.Errorf("denied entry role = %q, want operator", e.Role)
		}
	}

	// ?task=active resolves to the process-wide active task; when that task is
	// foreign, non-admins are refused before the handler can leak its state.
	s.m.tasks = map[string]*Task{itoa(rootTask.ID): {ID: itoa(rootTask.ID)}}
	s.m.active = itoa(rootTask.ID)
	t.Cleanup(func() {
		s.m.active = ""
		s.m.tasks = nil
	})
	if got := do(aliceTok, http.MethodGet, "http://artex.local/api/exploration/findings?task=active"); got != http.StatusForbidden {
		t.Errorf("foreign active selector for operator: status=%d want %d", got, http.StatusForbidden)
	}
	if got := do(aliceTok, http.MethodGet, "http://artex.local/api/tasks?task=active"); got != http.StatusForbidden {
		t.Errorf("foreign active selector for operator (tasks): status=%d want %d", got, http.StatusForbidden)
	}
	if got := do(adminTok, http.MethodGet, "http://artex.local/api/exploration/findings?task=active"); got != http.StatusOK {
		t.Errorf("foreign active selector for admin: status=%d want %d", got, http.StatusOK)
	}
	findingDenied, err := pg.ListAudit(pgdb.AuditQuery{PathPrefix: "/api/exploration/findings/", Status: http.StatusForbidden, Actor: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if len(findingDenied) < 2 {
		t.Fatalf("audited finding ownership denials = %d, want >= 2", len(findingDenied))
	}
}

// TestTaskOwnershipBatchAndUserTransfer covers the batch access helpers, the
// delete-user guard for accounts that still own tasks, and the admin task
// transfer endpoint that unblocks deletion.
func TestTaskOwnershipBatchAndUserTransfer(t *testing.T) {
	s, pg := withUsersDB(t)
	admin, err := pg.CreateFirstAdmin("root", "Root", bcryptOrFatal(t, "rootpass123"))
	if err != nil {
		t.Fatal(err)
	}
	alice, err := pg.CreateUser("alice", "Alice", bcryptOrFatal(t, "alicepass123"), pgdb.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.CreateUser("bob", "Bob", bcryptOrFatal(t, "bobpass123"), pgdb.RoleViewer); err != nil {
		t.Fatal(err)
	}

	newTask := func(owner string) *pgdb.Task {
		t.Helper()
		tk, err := pg.CreateTaskWithOptions("ownership batch", "goal", pgdb.TaskCreateOptions{OwnerUsername: owner})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tk.ID)
			_ = pg.DeleteTask(tk.ID)
		})
		return tk
	}
	aliceTask := newTask("alice")
	rootTask := newTask("root")
	newArchive := func(taskID int64, name string) int64 {
		t.Helper()
		var id int64
		if err := pg.QueryRow(`INSERT INTO task_archives(task_id, state, task_name) VALUES ($1,'ready',$2) RETURNING id`, taskID, name).Scan(&id); err != nil {
			t.Fatalf("insert archive: %v", err)
		}
		return id
	}
	aliceArchive := newArchive(aliceTask.ID, "ownership batch alice")
	rootArchive := newArchive(rootTask.ID, "ownership batch root")

	reqAs := func(username, role string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "http://artex.local/api/tasks/control/batch", nil)
		return r.WithContext(withAuthUser(r.Context(), authUser{Username: username, Role: role}))
	}
	// Task-id batch gate: any foreign id fails the whole request; own/invalid/
	// missing ids pass so the handler can report per-item errors.
	rec := httptest.NewRecorder()
	if s.requireTaskIDsAccess(rec, reqAs("alice", pgdb.RoleOperator), []string{itoa(aliceTask.ID), itoa(rootTask.ID)}) {
		t.Fatal("operator batch passed with a foreign task id")
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("foreign batch status = %d, want 403", rec.Code)
	}
	rec = httptest.NewRecorder()
	if !s.requireTaskIDsAccess(rec, reqAs("alice", pgdb.RoleOperator), []string{itoa(aliceTask.ID), "bad", "999999999"}) {
		t.Fatalf("operator own+invalid batch rejected: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	if !s.requireTaskIDsAccess(rec, reqAs("root", pgdb.RoleAdmin), []string{itoa(aliceTask.ID), itoa(rootTask.ID)}) {
		t.Fatalf("admin batch rejected: %d", rec.Code)
	}

	// Archive-id batch gate resolves ownership through the archive's task.
	rec = httptest.NewRecorder()
	if s.requireArchiveIDsAccess(rec, reqAs("alice", pgdb.RoleOperator), []int64{aliceArchive, rootArchive}) {
		t.Fatal("operator archive batch passed with a foreign archive id")
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("foreign archive batch status = %d, want 403", rec.Code)
	}
	rec = httptest.NewRecorder()
	if !s.requireArchiveIDsAccess(rec, reqAs("alice", pgdb.RoleOperator), []int64{aliceArchive, 999999999}) {
		t.Fatalf("operator own+missing archive batch rejected: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	if !s.requireArchiveIDsAccess(rec, reqAs("root", pgdb.RoleAdmin), []int64{aliceArchive, rootArchive}) {
		t.Fatalf("admin archive batch rejected: %d", rec.Code)
	}

	// Deleting an account that still owns tasks is refused (409).
	rec = httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodDelete, "http://artex.local/api/users/"+itoa(alice.ID), nil)
	r.SetPathValue("id", itoa(alice.ID))
	s.deleteUser(rec, withAdminCtx(r, "root"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("delete owner with tasks: %d %s", rec.Code, rec.Body.String())
	}

	// Transfer to a missing account is 404; self-transfer is 400.
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "http://artex.local/api/users/"+itoa(alice.ID)+"/transfer-tasks", strings.NewReader(`{"to":"ghost"}`))
	r.SetPathValue("id", itoa(alice.ID))
	s.transferUserTasks(rec, withAdminCtx(r, "root"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("transfer to missing user: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "http://artex.local/api/users/"+itoa(alice.ID)+"/transfer-tasks", strings.NewReader(`{"to":"alice"}`))
	r.SetPathValue("id", itoa(alice.ID))
	s.transferUserTasks(rec, withAdminCtx(r, "root"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("self transfer: %d %s", rec.Code, rec.Body.String())
	}
	// Only admins may transfer (handler-level defence).
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "http://artex.local/api/users/"+itoa(alice.ID)+"/transfer-tasks", strings.NewReader(`{"to":"root"}`))
	r.SetPathValue("id", itoa(alice.ID))
	r = r.WithContext(withAuthUser(r.Context(), authUser{Username: "alice", Role: pgdb.RoleOperator}))
	s.transferUserTasks(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("operator transfer: %d %s", rec.Code, rec.Body.String())
	}

	// Admin transfers alice's tasks to root.
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "http://artex.local/api/users/"+itoa(alice.ID)+"/transfer-tasks", strings.NewReader(`{"to":"root"}`))
	r.SetPathValue("id", itoa(alice.ID))
	s.transferUserTasks(rec, withAdminCtx(r, "root"))
	if rec.Code != http.StatusOK {
		t.Fatalf("transfer tasks: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		OK    bool   `json:"ok"`
		Moved int64  `json:"moved"`
		From  string `json:"from"`
		To    string `json:"to"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || out.Moved != 1 || out.From != "alice" || out.To != "root" {
		t.Fatalf("transfer response = %+v", out)
	}
	if owner, found, err := pg.GetTaskOwner(aliceTask.ID); err != nil || !found || owner != "root" {
		t.Fatalf("task owner after transfer = %q,%v,%v", owner, found, err)
	}
	// root's existing task is untouched by the transfer.
	if owner, _, _ := pg.GetTaskOwner(rootTask.ID); owner != "root" {
		t.Fatalf("root task owner changed: %q", owner)
	}

	// Now alice owns nothing and can be deleted.
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodDelete, "http://artex.local/api/users/"+itoa(alice.ID), nil)
	r.SetPathValue("id", itoa(alice.ID))
	s.deleteUser(rec, withAdminCtx(r, "root"))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete alice after transfer: %d %s", rec.Code, rec.Body.String())
	}
	_ = admin
}

// TestTaskOwnershipNonPrefixWrites covers handlers whose task selector is not a
// task path or ?task=/?task_id=: POST /api/active (body id) and
// POST /api/chat/upload?scope=task&id=..., plus spawn_task ownership precedence
// (trusted RunInfo before parent_ref).
func TestTaskOwnershipNonPrefixWrites(t *testing.T) {
	s, pg := withUsersDB(t)
	if _, err := pg.CreateFirstAdmin("root", "Root", bcryptOrFatal(t, "rootpass123")); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.CreateUser("alice", "Alice", bcryptOrFatal(t, "alicepass123"), pgdb.RoleOperator); err != nil {
		t.Fatal(err)
	}
	newTask := func(owner string) *pgdb.Task {
		t.Helper()
		tk, err := pg.CreateTaskWithOptions("ownership non-prefix", "goal", pgdb.TaskCreateOptions{OwnerUsername: owner})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tk.ID)
			_ = pg.DeleteTask(tk.ID)
		})
		return tk
	}
	rootTask := newTask("root")
	aliceTask := newTask("alice")

	// Register both in the in-memory manager for handlers that resolve tasks by id.
	s.m.tasks = map[string]*Task{
		itoa(rootTask.ID):  {ID: itoa(rootTask.ID), Queued: true},
		itoa(aliceTask.ID): {ID: itoa(aliceTask.ID), Queued: true},
	}
	asAlice := func(method, target, body string) *http.Request {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		return r.WithContext(withAuthUser(r.Context(), authUser{Username: "alice", Role: pgdb.RoleOperator}))
	}

	// POST /api/active: body-carried id is ownership-checked.
	rec := httptest.NewRecorder()
	s.setActive(rec, asAlice(http.MethodPost, "http://artex.local/api/active", `{"id":"`+itoa(rootTask.ID)+`"}`))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("setActive foreign = %d %s", rec.Code, rec.Body.String())
	}
	if s.m.ActiveTask() != nil {
		t.Fatalf("foreign task became active")
	}
	rec = httptest.NewRecorder()
	s.setActive(rec, asAlice(http.MethodPost, "http://artex.local/api/active", `{"id":"`+itoa(aliceTask.ID)+`"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("setActive own = %d %s", rec.Code, rec.Body.String())
	}

	// POST /api/chat/upload?scope=task&id=<foreign>: refused before any upload.
	rec = httptest.NewRecorder()
	s.chatUpload(rec, asAlice(http.MethodPost, "http://artex.local/api/chat/upload?scope=task&id="+itoa(rootTask.ID), ""))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("chatUpload foreign task = %d %s", rec.Code, rec.Body.String())
	}

	// spawn_task children inherit the calling run's task owner first.
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: aliceTask.ID})
	if got := s.taskOwnerForNewChild(ctx, itoa(rootTask.ID)); got != "alice" {
		t.Fatalf("owner with RunInfo = %q, want alice", got)
	}
	if got := s.taskOwnerForNewChild(context.Background(), itoa(aliceTask.ID)); got != "alice" {
		t.Fatalf("owner from parent_ref = %q, want alice", got)
	}
	unknown := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 999999999})
	if got := s.taskOwnerForNewChild(unknown, itoa(rootTask.ID)); got != "root" {
		t.Fatalf("owner fallback to parent_ref = %q, want root", got)
	}
}
