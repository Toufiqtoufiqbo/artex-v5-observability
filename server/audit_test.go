package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
)

// TestHandlerRoutesRegisterWithoutConflict builds the full route table. The
// mux panics on a duplicate method+pattern registration (which would also crash
// the binary at startup), so this guards against adding a route that clobbers
// an existing one - e.g. GET /api/audit is the pre-existing agent tool-call feed.
func TestHandlerRoutesRegisterWithoutConflict(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Handler() panicked while registering routes: %v", r)
		}
	}()
	if h := newTestServer(t).Handler(); h == nil {
		t.Fatal("Handler() returned nil")
	}
}

// TestAuditTrailRecordsMutationsAndDenials checks the middleware end to end:
// authenticated mutations are recorded with their actor/role/outcome, denied
// mutations are recorded by requireAuth, and reads plus unauthenticated
// requests are not recorded.
func TestAuditTrailRecordsMutationsAndDenials(t *testing.T) {
	s, pg := withUsersDB(t)

	if _, err := pg.CreateFirstAdmin("root", "Root", bcryptOrFatal(t, "rootpass123")); err != nil {
		t.Fatal(err)
	}
	alice, err := pg.CreateUser("alice", "Alice", bcryptOrFatal(t, "alicepass123"), pgdb.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.CreateUser("bob", "Bob", bcryptOrFatal(t, "bobpass123"), pgdb.RoleViewer); err != nil {
		t.Fatal(err)
	}
	tok := func(username, role string) string {
		tk, err := signJWTFor(s.jwtKey, username, role)
		if err != nil {
			t.Fatal(err)
		}
		return tk
	}

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/fail":
			writeErr(w, http.StatusInternalServerError, "boom")
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			writeJSON(w, http.StatusCreated, map[string]any{"ok": true})
		default:
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		}
	})
	chain := s.requireAuth(s.auditMiddleware(inner))
	do := func(bearer, method, target string) int {
		r := httptest.NewRequest(method, target, nil)
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		chain.ServeHTTP(w, r)
		return w.Code
	}

	adminTok := tok("root", pgdb.RoleAdmin)
	opTok := tok("alice", pgdb.RoleOperator)
	viewTok := tok("bob", pgdb.RoleViewer)

	if c := do(adminTok, http.MethodPost, "http://artex.local/api/tasks?token=secret-value"); c != http.StatusCreated {
		t.Fatalf("admin POST /api/tasks: %d", c)
	}
	if c := do(opTok, http.MethodPost, "http://artex.local/api/tasks"); c != http.StatusCreated {
		t.Fatalf("operator POST /api/tasks: %d", c)
	}
	// Viewer is read-only: requireAuth rejects before the handler and records it.
	if c := do(viewTok, http.MethodPost, "http://artex.local/api/tasks"); c != http.StatusForbidden {
		t.Fatalf("viewer POST /api/tasks: %d", c)
	}
	// Reads are not audited (no state change).
	if c := do(viewTok, http.MethodGet, "http://artex.local/api/tasks"); c != http.StatusOK {
		t.Fatalf("viewer GET /api/tasks: %d", c)
	}
	// Handler failure is still recorded, with its status.
	if c := do(adminTok, http.MethodPost, "http://artex.local/api/fail"); c != http.StatusInternalServerError {
		t.Fatalf("admin POST /api/fail: %d", c)
	}
	// Unauthenticated mutations are rejected before actor resolution and not logged.
	if c := do("", http.MethodPost, "http://artex.local/api/tasks"); c != http.StatusUnauthorized {
		t.Fatalf("anonymous POST: %d", c)
	}
	// A disabled account's valid token is rejected and recorded as a 401.
	if _, err := pg.UpdateUser(alice.ID, pgdb.UserPatch{Disabled: boolPtr(true)}); err != nil {
		t.Fatal(err)
	}
	if c := do(opTok, http.MethodPost, "http://artex.local/api/tasks"); c != http.StatusUnauthorized {
		t.Fatalf("disabled operator POST: %d", c)
	}

	entries, err := pg.ListAudit(pgdb.AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 5 {
		for _, e := range entries {
			t.Logf("entry: %+v", e)
		}
		t.Fatalf("audit rows = %d, want 5", len(entries))
	}

	// Newest first: disabled-alice 401, root 500, bob 403, alice 201, root 201.
	want := []struct {
		actor, role, method, path string
		status                    int
	}{
		{"alice", pgdb.RoleOperator, http.MethodPost, "/api/tasks", http.StatusUnauthorized},
		{"root", pgdb.RoleAdmin, http.MethodPost, "/api/fail", http.StatusInternalServerError},
		{"bob", pgdb.RoleViewer, http.MethodPost, "/api/tasks", http.StatusForbidden},
		{"alice", pgdb.RoleOperator, http.MethodPost, "/api/tasks", http.StatusCreated},
		{"root", pgdb.RoleAdmin, http.MethodPost, "/api/tasks", http.StatusCreated},
	}
	for i, w := range want {
		e := entries[i]
		if e.Actor != w.actor || e.Role != w.role || e.Method != w.method || e.Path != w.path || e.Status != w.status {
			t.Errorf("entry[%d] = %+v, want %+v", i, e, w)
		}
		if e.RemoteIP == "" {
			t.Errorf("entry[%d] has empty remote_ip", i)
		}
		if strings.Contains(e.Path, "secret-value") {
			t.Errorf("entry[%d] stored the query string: %q", i, e.Path)
		}
	}
}

// TestAuditListEndpoint covers the admin-only read API: JSON shape, filters,
// cursor pagination, query validation and the admin requirement.
func TestAuditListEndpoint(t *testing.T) {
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

	seed := []pgdb.AuditEntry{
		{Actor: "root", Role: pgdb.RoleAdmin, Method: "POST", Path: "/api/tasks", Status: 201, RemoteIP: "10.0.0.1"},
		{Actor: "alice", Role: pgdb.RoleOperator, Method: "PATCH", Path: "/api/tasks/1", Status: 200, RemoteIP: "10.0.0.2"},
		{Actor: "bob", Role: pgdb.RoleViewer, Method: "POST", Path: "/api/tasks", Status: 403, RemoteIP: "10.0.0.3"},
	}
	for _, e := range seed {
		if err := pg.InsertAudit(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}

	get := func(ctxRole, query string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "http://artex.local/api/audit-log"+query, nil)
		switch ctxRole {
		case pgdb.RoleAdmin:
			r = withAdminCtx(r, "root")
		case pgdb.RoleOperator:
			r = r.WithContext(withAuthUser(r.Context(), authUser{Username: "alice", Role: pgdb.RoleOperator}))
		case pgdb.RoleViewer:
			r = r.WithContext(withAuthUser(r.Context(), authUser{Username: "bob", Role: pgdb.RoleViewer}))
		}
		s.listAudit(rec, r)
		return rec
	}

	// Admin sees newest first and gets an array in the JSON body.
	rec := get(pgdb.RoleAdmin, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("listAudit admin: %d %s", rec.Code, rec.Body.String())
	}
	var page struct {
		Entries      []pgdb.AuditEntry `json:"entries"`
		NextBeforeID int64             `json:"next_before_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Entries) != 3 || page.NextBeforeID != 0 {
		t.Fatalf("unfiltered page = %+v", page)
	}
	if page.Entries[0].Actor != "bob" || page.Entries[2].Actor != "root" {
		t.Fatalf("unexpected order: %+v", page.Entries)
	}

	// Limit + cursor: first page of 2 returns a cursor, second page returns the rest.
	rec = get(pgdb.RoleAdmin, "?limit=2")
	page = struct {
		Entries      []pgdb.AuditEntry `json:"entries"`
		NextBeforeID int64             `json:"next_before_id"`
	}{}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Entries) != 2 || page.NextBeforeID == 0 {
		t.Fatalf("first page = %+v", page)
	}
	rec = get(pgdb.RoleAdmin, "?limit=2&before_id="+itoa(page.NextBeforeID))
	page2 := struct {
		Entries      []pgdb.AuditEntry `json:"entries"`
		NextBeforeID int64             `json:"next_before_id"`
	}{}
	if err := json.Unmarshal(rec.Body.Bytes(), &page2); err != nil {
		t.Fatal(err)
	}
	if len(page2.Entries) != 1 || page2.Entries[0].Actor != "root" || page2.NextBeforeID != 0 {
		t.Fatalf("second page = %+v", page2)
	}

	// Filters reach the store.
	for _, tc := range []struct {
		query string
		want  string
	}{
		{"?actor=ALICE", "alice"},
		{"?method=patch", "alice"},
		{"?path=/api/tasks&status=403", "bob"},
	} {
		rec = get(pgdb.RoleAdmin, tc.query)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", tc.query, rec.Code, rec.Body.String())
		}
		var p struct {
			Entries []pgdb.AuditEntry `json:"entries"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
		if len(p.Entries) != 1 || p.Entries[0].Actor != tc.want {
			t.Errorf("%s: entries = %+v, want actor %s", tc.query, p.Entries, tc.want)
		}
	}

	// Invalid query parameters are 400, not a 500 from the store.
	for _, q := range []string{"?status=abc", "?before_id=-5", "?since=yesterday", "?until=bad"} {
		if rec := get(pgdb.RoleAdmin, q); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: code=%d want 400", q, rec.Code)
		}
	}

	// Handler-level defence: non-admin contexts are refused even if called directly.
	for _, role := range []string{pgdb.RoleOperator, pgdb.RoleViewer} {
		if rec := get(role, ""); rec.Code != http.StatusForbidden {
			t.Errorf("role %s: code=%d want 403", role, rec.Code)
		}
	}
}

// TestAuthEventsAudited checks that sign-in attempts and logout produce audit
// rows with the attempted actor and outcome, and that passwords are never
// stored.
func TestAuthEventsAudited(t *testing.T) {
	s, pg := withUsersDB(t)
	if _, err := pg.CreateFirstAdmin("root", "Root", bcryptOrFatal(t, "rootpass123")); err != nil {
		t.Fatal(err)
	}
	bob, err := pg.CreateUser("bob", "Bob", bcryptOrFatal(t, "bobpass123"), pgdb.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}

	login := func(username, password string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		body, _ := json.Marshal(map[string]string{"username": username, "password": password})
		r := httptest.NewRequest(http.MethodPost, "http://artex.local/api/auth/login", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		http.HandlerFunc(s.authLogin).ServeHTTP(rec, r)
		return rec
	}

	if rec := login("bob", "wrongpass123"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", rec.Code)
	}
	if rec := login("ghost", "whatever123"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown user: %d", rec.Code)
	}
	rec := login("bob", "bobpass123")
	if rec.Code != http.StatusOK {
		t.Fatalf("bob login: %d %s", rec.Code, rec.Body.String())
	}
	var sessionTok string
	for _, c := range rec.Result().Cookies() {
		if c.Name == authCookieName {
			sessionTok = c.Value
		}
	}
	if sessionTok == "" {
		t.Fatal("login did not set the session cookie")
	}

	// Logout with the session bearer token.
	out := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "http://artex.local/api/auth/logout", nil)
	r.Header.Set("Authorization", "Bearer "+sessionTok)
	http.HandlerFunc(s.authLogout).ServeHTTP(out, r)
	if out.Code != http.StatusOK {
		t.Fatalf("logout: %d", out.Code)
	}

	// Disabled account login attempt responds with the generic 401 (no
	// account-state oracle) but is still audited internally as 403.
	if _, err := pg.UpdateUser(bob.ID, pgdb.UserPatch{Disabled: boolPtr(true)}); err != nil {
		t.Fatal(err)
	}
	if rec := login("bob", "bobpass123"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled login: %d", rec.Code)
	}

	entries, err := pg.ListAudit(pgdb.AuditQuery{PathPrefix: "/api/auth/"})
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		actor, role, path string
		status            int
	}{
		{"bob", pgdb.RoleViewer, "/api/auth/login", http.StatusForbidden},
		{"bob", pgdb.RoleViewer, "/api/auth/logout", http.StatusOK},
		{"bob", pgdb.RoleViewer, "/api/auth/login", http.StatusOK},
		{"ghost", "", "/api/auth/login", http.StatusUnauthorized},
		{"bob", pgdb.RoleViewer, "/api/auth/login", http.StatusUnauthorized},
	}
	if len(entries) != len(want) {
		for _, e := range entries {
			t.Logf("entry: %+v", e)
		}
		t.Fatalf("auth audit rows = %d, want %d", len(entries), len(want))
	}
	for i, w := range want {
		e := entries[i]
		if e.Actor != w.actor || e.Role != w.role || e.Path != w.path || e.Status != w.status || e.Method != http.MethodPost {
			t.Errorf("entry[%d] = %+v, want %+v", i, e, w)
		}
		if strings.Contains(e.Actor, "pass") || strings.Contains(e.Path, "pass") {
			t.Errorf("entry[%d] looks like it contains password material: %+v", i, e)
		}
	}
}
