package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
	"golang.org/x/crypto/bcrypt"
)

// withUsersDB opens the disposable database, empties users and the legacy
// password key, and restores that neutral state on cleanup.
func withUsersDB(t *testing.T) (*Server, *pgdb.DB) {
	t.Helper()
	dsn, skip := disposableDSN(t)
	if skip {
		t.Skip("no disposable PostgreSQL available (set ARTEX_PG_DSN)")
	}
	pg, err := pgdb.Open(dsn)
	if err != nil {
		t.Skipf("disposable db unavailable: %v", err)
	}
	reset := func() {
		_, _ = pg.Exec(`DELETE FROM audit_log`)
		_, _ = pg.Exec(`DELETE FROM users`)
		_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, authPassKey)
	}
	reset()
	t.Cleanup(func() {
		reset()
		pg.Close()
	})
	s := newTestServer(t)
	s.m = &Manager{pg: pg}
	return s, pg
}

func bcryptOrFatal(t *testing.T, pw string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

func TestRolePolicyUnit(t *testing.T) {
	cases := []struct {
		role, method, path string
		want               bool
	}{
		{pgdb.RoleAdmin, http.MethodPost, "/api/users", true},
		{pgdb.RoleAdmin, http.MethodDelete, "/api/tasks/1", true},
		{pgdb.RoleAdmin, http.MethodGet, "/api/audit-log", true},
		{pgdb.RoleOperator, http.MethodPost, "/api/tasks", true},
		{pgdb.RoleOperator, http.MethodGet, "/api/users", false},
		{pgdb.RoleOperator, http.MethodPost, "/api/users", false},
		{pgdb.RoleOperator, http.MethodPatch, "/api/users/1", false},
		{pgdb.RoleOperator, http.MethodGet, "/api/audit-log", false},
		{pgdb.RoleOperator, http.MethodDelete, "/api/audit-log/1", false},
		{pgdb.RoleViewer, http.MethodGet, "/api/tasks", true},
		{pgdb.RoleViewer, http.MethodHead, "/api/tasks", true},
		{pgdb.RoleViewer, http.MethodPost, "/api/tasks", false},
		{pgdb.RoleViewer, http.MethodDelete, "/api/tasks/1", false},
		{pgdb.RoleViewer, http.MethodGet, "/api/users", false},
		{pgdb.RoleViewer, http.MethodGet, "/api/audit-log", false},
		{pgdb.RoleViewer, http.MethodGet, "/api/audit-log/1", false},
		{"", http.MethodGet, "/api/tasks", false},
		{"superuser", http.MethodGet, "/api/tasks", false},
		// Traffic reads stay role-gated (owner-scoped in the handlers), but
		// every traffic mutation is admin-only.
		{pgdb.RoleOperator, http.MethodGet, "/api/traffic", true},
		{pgdb.RoleViewer, http.MethodGet, "/api/traffic", true},
		{pgdb.RoleOperator, http.MethodDelete, "/api/traffic", false},
		{pgdb.RoleOperator, http.MethodDelete, "/api/traffic/hosts", false},
		{pgdb.RoleOperator, http.MethodDelete, "/api/traffic/all", false},
		{pgdb.RoleViewer, http.MethodDelete, "/api/traffic", false},
		{pgdb.RoleAdmin, http.MethodDelete, "/api/traffic/all", true},
		{pgdb.RoleAdmin, http.MethodDelete, "/api/traffic", true},
		// Custom tools execute code/commands on the host: defining, editing,
		// deleting or dry-running one is operator/admin only, never viewer.
		{pgdb.RoleViewer, http.MethodPost, "/api/tools/custom", false},
		{pgdb.RoleViewer, http.MethodPost, "/api/tools/custom/test", false},
		{pgdb.RoleViewer, http.MethodPut, "/api/tools/custom/x", false},
		{pgdb.RoleViewer, http.MethodDelete, "/api/tools/custom/x", false},
		{pgdb.RoleOperator, http.MethodPost, "/api/tools/custom", true},
		{pgdb.RoleOperator, http.MethodPost, "/api/tools/custom/test", true},
		// MCP server management is host configuration: admin-only writes,
		// reads (masked) stay open to every role.
		{pgdb.RoleOperator, http.MethodPost, "/api/mcp", false},
		{pgdb.RoleOperator, http.MethodDelete, "/api/mcp/1", false},
		{pgdb.RoleOperator, http.MethodPost, "/api/mcp/1/refresh", false},
		{pgdb.RoleViewer, http.MethodPost, "/api/mcp", false},
		{pgdb.RoleOperator, http.MethodGet, "/api/mcp", true},
		{pgdb.RoleViewer, http.MethodGet, "/api/mcp", true},
		{pgdb.RoleViewer, http.MethodGet, "/api/mcp/1/tools", true},
		{pgdb.RoleAdmin, http.MethodPost, "/api/mcp", true},
		{pgdb.RoleAdmin, http.MethodDelete, "/api/mcp/1", true},
		{pgdb.RoleAdmin, http.MethodPost, "/api/mcp/1/refresh", true},
		{pgdb.RoleOperator, http.MethodPost, "/api/sync/scopesentry/datasource", false},
		{pgdb.RoleOperator, http.MethodPost, "/api/sync/scopesentry/sync", true},
		{pgdb.RoleAdmin, http.MethodPost, "/api/sync/scopesentry/datasource", true},
		// Global backend log has no owner: admin-only like the audit trail.
		{pgdb.RoleOperator, http.MethodGet, "/api/logs", false},
		{pgdb.RoleOperator, http.MethodGet, "/api/logs/stream", false},
		{pgdb.RoleOperator, http.MethodGet, "/api/logs/history", false},
		{pgdb.RoleViewer, http.MethodGet, "/api/logs", false},
		{pgdb.RoleAdmin, http.MethodGet, "/api/logs/stream", true},
		// Company scope is the authorization input for future tasks:
		// management is admin-only, reads stay open.
		{pgdb.RoleOperator, http.MethodPost, "/api/companies", false},
		{pgdb.RoleOperator, http.MethodPost, "/api/companies/1/scope", false},
		{pgdb.RoleOperator, http.MethodDelete, "/api/companies/1", false},
		{pgdb.RoleOperator, http.MethodPost, "/api/companies/reattribute", false},
		{pgdb.RoleOperator, http.MethodGet, "/api/companies", true},
		{pgdb.RoleViewer, http.MethodGet, "/api/companies/1", true},
		{pgdb.RoleAdmin, http.MethodPost, "/api/companies/1/scope", true},
		// Global asset deletion is admin-only; reads/registration stay open.
		{pgdb.RoleOperator, http.MethodDelete, "/api/assets", false},
		{pgdb.RoleOperator, http.MethodGet, "/api/assets", true},
		{pgdb.RoleOperator, http.MethodPost, "/api/assets", true},
		{pgdb.RoleAdmin, http.MethodDelete, "/api/assets", true},
	}
	for _, tc := range cases {
		if got := roleAllows(tc.role, tc.method, tc.path); got != tc.want {
			t.Errorf("roleAllows(%q,%q,%q) = %v, want %v", tc.role, tc.method, tc.path, got, tc.want)
		}
	}
}

func TestUserRoleEnforcementViaMiddleware(t *testing.T) {
	s, pg := withUsersDB(t)

	root, err := pg.CreateFirstAdmin("root", "Root", bcryptOrFatal(t, "rootpass123"))
	if err != nil {
		t.Fatal(err)
	}
	alice, err := pg.CreateUser("alice", "Alice", bcryptOrFatal(t, "alicepass123"), pgdb.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := pg.CreateUser("bob", "Bob", bcryptOrFatal(t, "bobpass123"), pgdb.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}

	tok := func(username, role string) string {
		tk, err := signJWTFor(s.jwtKey, username, role)
		if err != nil {
			t.Fatal(err)
		}
		return tk
	}
	_ = root

	called := false
	handler := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	do := func(bearer, method, path string) int {
		called = false
		r := httptest.NewRequest(method, "http://artex.local"+path, nil)
		r.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}

	adminTok := tok("root", pgdb.RoleAdmin)
	opTok := tok("alice", pgdb.RoleOperator)
	viewTok := tok("bob", pgdb.RoleViewer)

	if code := do(viewTok, http.MethodGet, "/api/tasks"); code != http.StatusNoContent {
		t.Fatalf("viewer GET: %d", code)
	}
	if code := do(viewTok, http.MethodPost, "/api/tasks"); code != http.StatusForbidden || called {
		t.Fatalf("viewer POST: %d called=%v", code, called)
	}
	if code := do(viewTok, http.MethodGet, "/api/users"); code != http.StatusForbidden {
		t.Fatalf("viewer GET /api/users: %d", code)
	}
	if code := do(opTok, http.MethodPost, "/api/tasks"); code != http.StatusNoContent {
		t.Fatalf("operator POST: %d", code)
	}
	if code := do(opTok, http.MethodGet, "/api/users"); code != http.StatusForbidden {
		t.Fatalf("operator GET /api/users: %d", code)
	}
	if code := do(adminTok, http.MethodGet, "/api/users"); code != http.StatusNoContent {
		t.Fatalf("admin GET /api/users: %d", code)
	}
	if code := do("not-a-jwt", http.MethodGet, "/api/tasks"); code != http.StatusUnauthorized {
		t.Fatalf("garbage token: %d", code)
	}

	// Disabling an account cuts its existing token off immediately.
	if _, err := pg.UpdateUser(alice.ID, pgdb.UserPatch{Disabled: boolPtr(true)}); err != nil {
		t.Fatal(err)
	}
	if code := do(opTok, http.MethodPost, "/api/tasks"); code != http.StatusUnauthorized {
		t.Fatalf("disabled operator token: %d", code)
	}
	if _, err := pg.UpdateUser(alice.ID, pgdb.UserPatch{Disabled: boolPtr(false)}); err != nil {
		t.Fatal(err)
	}

	// A role change revokes existing tokens (token_version bump): the old
	// token dies instead of silently changing power, and a fresh token
	// carries the new role.
	bob2, err := pg.UpdateUser(bob.ID, pgdb.UserPatch{Role: strPtr(pgdb.RoleOperator)})
	if err != nil {
		t.Fatal(err)
	}
	if code := do(viewTok, http.MethodPost, "/api/tasks"); code != http.StatusUnauthorized {
		t.Fatalf("promoted viewer old token: %d, want 401 (revoked)", code)
	}
	freshTok, err := signJWTForUser(s.jwtKey, bob2)
	if err != nil {
		t.Fatal(err)
	}
	if code := do(freshTok, http.MethodPost, "/api/tasks"); code != http.StatusNoContent {
		t.Fatalf("promoted viewer fresh token POST: %d", code)
	}

	// Deleting an account cuts its token off too.
	if err := pg.DeleteUser(bob.ID); err != nil {
		t.Fatal(err)
	}
	if code := do(viewTok, http.MethodGet, "/api/tasks"); code != http.StatusUnauthorized {
		t.Fatalf("deleted user token: %d", code)
	}
}

func boolPtr(b bool) *bool    { return &b }
func strPtr(s string) *string { return &s }

func withAdminCtx(r *http.Request, username string) *http.Request {
	return r.WithContext(withAuthUser(r.Context(), authUser{Username: username, Role: pgdb.RoleAdmin}))
}

func TestUserManagementHandlers(t *testing.T) {
	s, pg := withUsersDB(t)
	admin, err := pg.CreateFirstAdmin("root", "Root", bcryptOrFatal(t, "rootpass123"))
	if err != nil {
		t.Fatal(err)
	}

	// Non-admin is refused defensively even if they somehow reach the handler.
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "http://artex.local/api/users", nil)
	r = r.WithContext(withAuthUser(r.Context(), authUser{Username: "bob", Role: pgdb.RoleOperator}))
	s.listUsers(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("operator listUsers: %d", rec.Code)
	}

	// Create.
	rec = httptest.NewRecorder()
	body := `{"username":"carol","display_name":"Carol","password":"carolpass123","role":"operator"}`
	r = httptest.NewRequest(http.MethodPost, "http://artex.local/api/users", strings.NewReader(body))
	s.createUser(rec, withAdminCtx(r, "root"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("createUser: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "password") {
		t.Fatalf("createUser leaked password material: %s", rec.Body.String())
	}
	var created pgdb.User
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Username != "carol" || created.Role != pgdb.RoleOperator {
		t.Fatalf("created user: %+v", created)
	}

	// Invalid inputs.
	for name, payload := range map[string]string{
		"bad username":   `{"username":"-bad","password":"carolpass123","role":"viewer"}`,
		"short password": `{"username":"dave","password":"short","role":"viewer"}`,
		"bad role":       `{"username":"dave","password":"carolpass123","role":"superuser"}`,
	} {
		rec = httptest.NewRecorder()
		r = httptest.NewRequest(http.MethodPost, "http://artex.local/api/users", strings.NewReader(payload))
		s.createUser(rec, withAdminCtx(r, "root"))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: code=%d want 400 (%s)", name, rec.Code, rec.Body.String())
		}
	}

	// Duplicate username (case-insensitive).
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "http://artex.local/api/users", strings.NewReader(`{"username":"CAROL","password":"carolpass123","role":"viewer"}`))
	s.createUser(rec, withAdminCtx(r, "root"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate createUser: %d %s", rec.Code, rec.Body.String())
	}

	// List: no password hash in the JSON.
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "http://artex.local/api/users", nil)
	s.listUsers(rec, withAdminCtx(r, "root"))
	if rec.Code != http.StatusOK {
		t.Fatalf("listUsers: %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "password") || strings.Contains(rec.Body.String(), "bcrypt") {
		t.Fatalf("listUsers leaked password material: %s", rec.Body.String())
	}

	// Patch role to viewer.
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPatch, "http://artex.local/api/users/"+itoa(created.ID), strings.NewReader(`{"role":"viewer","display_name":"Carol V"}`))
	r.SetPathValue("id", itoa(created.ID))
	s.updateUser(rec, withAdminCtx(r, "root"))
	if rec.Code != http.StatusOK {
		t.Fatalf("updateUser: %d %s", rec.Code, rec.Body.String())
	}
	if u, _ := pg.GetUserByID(created.ID); u == nil || u.Role != pgdb.RoleViewer || u.DisplayName != "Carol V" {
		t.Fatalf("role patch did not apply: %+v", u)
	}

	// Admin cannot disable or delete their own account.
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPatch, "http://artex.local/api/users/"+itoa(admin.ID), strings.NewReader(`{"disabled":true}`))
	r.SetPathValue("id", itoa(admin.ID))
	s.updateUser(rec, withAdminCtx(r, "root"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("self-disable: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodDelete, "http://artex.local/api/users/"+itoa(admin.ID), nil)
	r.SetPathValue("id", itoa(admin.ID))
	s.deleteUser(rec, withAdminCtx(r, "root"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("self-delete: %d %s", rec.Code, rec.Body.String())
	}

	// Admin resets the user's password, then deletes the user.
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "http://artex.local/api/users/"+itoa(created.ID)+"/set-password", strings.NewReader(`{"password":"newcarolpass"}`))
	r.SetPathValue("id", itoa(created.ID))
	s.setUserPassword(rec, withAdminCtx(r, "root"))
	if rec.Code != http.StatusOK {
		t.Fatalf("setUserPassword: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodDelete, "http://artex.local/api/users/"+itoa(created.ID), nil)
	r.SetPathValue("id", itoa(created.ID))
	s.deleteUser(rec, withAdminCtx(r, "root"))
	if rec.Code != http.StatusOK {
		t.Fatalf("deleteUser: %d %s", rec.Code, rec.Body.String())
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestLoginByUsernameAndAuthMe(t *testing.T) {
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

	if rec := login("bob", "wrong"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", rec.Code)
	}
	if rec := login("nobody", "whatever123"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown user: %d", rec.Code)
	}

	rec := login("bob", "bobpass123")
	if rec.Code != http.StatusOK {
		t.Fatalf("bob login: %d %s", rec.Code, rec.Body.String())
	}
	if bodyHasTokenLikeContent(rec.Body.Bytes(), "") {
		t.Fatalf("login body leaked token material: %s", rec.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == authCookieName {
			cookie = c
		}
	}
	if cookie == nil || !cookie.HttpOnly || cookie.Value == "" {
		t.Fatalf("no HttpOnly session cookie: %+v", rec.Result().Cookies())
	}
	claims, ok := parseJWT(cookie.Value, s.jwtKey)
	if !ok || claims.Subject != "bob" || claims.Role != pgdb.RoleViewer {
		t.Fatalf("token claims: ok=%v sub=%q role=%q", ok, claims.Subject, claims.Role)
	}

	// /api/auth/me resolves the account from the token; the readable cookie is
	// sent on a GET like the browser would.
	me := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "http://artex.local/api/auth/me", nil)
	r.AddCookie(&http.Cookie{Name: authCookieName, Value: cookie.Value})
	http.HandlerFunc(s.authMe).ServeHTTP(me, r)
	if me.Code != http.StatusOK {
		t.Fatalf("authMe: %d %s", me.Code, me.Body.String())
	}
	var who map[string]any
	_ = json.Unmarshal(me.Body.Bytes(), &who)
	if who["username"] != "bob" || who["role"] != pgdb.RoleViewer {
		t.Fatalf("authMe body: %v", who)
	}
	if _, has := who["password_hash"]; has {
		t.Fatal("authMe leaked password hash")
	}

	// A disabled account cannot log in, and the response is the same
	// generic 401 as a wrong password (no account-state oracle).
	if _, err := pg.UpdateUser(bob.ID, pgdb.UserPatch{Disabled: boolPtr(true)}); err != nil {
		t.Fatal(err)
	}
	if rec := login("bob", "bobpass123"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled login: %d", rec.Code)
	}

	// Unauthenticated /api/auth/me is 401.
	me2 := httptest.NewRecorder()
	http.HandlerFunc(s.authMe).ServeHTTP(me2, httptest.NewRequest(http.MethodGet, "http://artex.local/api/auth/me", nil))
	if me2.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous authMe: %d", me2.Code)
	}
}

// /api/auth/me must agree with requireAuth: once accounts exist, a disabled or
// deleted account is rejected even though its token is still validly signed.
func TestAuthMeRejectsDisabledOrDeletedAccount(t *testing.T) {
	s, pg := withUsersDB(t)
	if _, err := pg.CreateFirstAdmin("root", "Root", bcryptOrFatal(t, "rootpass123")); err != nil {
		t.Fatal(err)
	}
	bob, err := pg.CreateUser("bob", "Bob", bcryptOrFatal(t, "bobpass123"), pgdb.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := signJWTFor(s.jwtKey, "bob", pgdb.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	me := func() int {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "http://artex.local/api/auth/me", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		http.HandlerFunc(s.authMe).ServeHTTP(rec, r)
		return rec.Code
	}
	if got := me(); got != http.StatusOK {
		t.Fatalf("active account authMe: %d", got)
	}
	if _, err := pg.UpdateUser(bob.ID, pgdb.UserPatch{Disabled: boolPtr(true)}); err != nil {
		t.Fatal(err)
	}
	if got := me(); got != http.StatusUnauthorized {
		t.Fatalf("disabled account authMe: %d, want 401", got)
	}
	if _, err := pg.UpdateUser(bob.ID, pgdb.UserPatch{Disabled: boolPtr(false)}); err != nil {
		t.Fatal(err)
	}
	if err := pg.DeleteUser(bob.ID); err != nil {
		t.Fatal(err)
	}
	if got := me(); got != http.StatusUnauthorized {
		t.Fatalf("deleted account authMe: %d, want 401", got)
	}
}
