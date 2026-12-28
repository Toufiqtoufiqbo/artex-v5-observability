package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func wsAuthRequest(method string, u *authUser) *http.Request {
	r := httptest.NewRequest(method, "/api/workspace/list", nil)
	if u != nil {
		r = r.WithContext(withAuthUser(r.Context(), *u))
	}
	return r
}

// TestWorkspaceOwnerIsolation pins the workspace boundary: non-admins reach
// only their own tasks/<id> and sessions/<id> trees (ownership itself is
// resolved in PostgreSQL, so without a DB those paths fail closed with 503),
// everything else in the shared work dir is admin-only, and admins /
// actor-less legacy requests keep full access.
func TestWorkspaceOwnerIsolation(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir()}}
	operator := &authUser{Username: "op", Role: db.RoleOperator}
	viewer := &authUser{Username: "view", Role: db.RoleViewer}
	admin := &authUser{Username: "root", Role: db.RoleAdmin}

	cases := []struct {
		name   string
		actor  *authUser
		method string
		rel    string
		write  bool
		want   int // 0 = allowed
	}{
		{"operator root list", operator, http.MethodGet, "", false, 0},
		{"operator root write", operator, http.MethodPost, "", true, http.StatusForbidden},
		{"operator tasks list", operator, http.MethodGet, "tasks", false, 0},
		{"operator sessions list", operator, http.MethodGet, "sessions", false, 0},
		{"operator own task tree fails closed without db", operator, http.MethodGet, "tasks/1/report.md", false, http.StatusServiceUnavailable},
		{"operator own session tree fails closed without db", operator, http.MethodGet, "sessions/2/notes.txt", false, http.StatusServiceUnavailable},
		{"operator non-numeric task", operator, http.MethodGet, "tasks/abc/report.md", false, http.StatusForbidden},
		{"viewer drafts", viewer, http.MethodGet, "drafts/9/uploads/x.txt", false, http.StatusForbidden},
		{"viewer egress audit", viewer, http.MethodGet, "egress-audit.jsonl", false, http.StatusForbidden},
		{"operator loose file", operator, http.MethodGet, "notes.txt", false, http.StatusForbidden},
		{"operator archives", operator, http.MethodGet, "archives/tasks/1.zip", false, http.StatusForbidden},
		{"operator delete task dir", operator, http.MethodDelete, "tasks/1", true, http.StatusForbidden},
		{"operator delete session dir", operator, http.MethodDelete, "sessions/2", true, http.StatusForbidden},
		{"operator write collection root", operator, http.MethodPost, "tasks", true, http.StatusForbidden},
		{"admin drafts", admin, http.MethodGet, "drafts/9/uploads/x.txt", false, 0},
		{"admin egress audit", admin, http.MethodGet, "egress-audit.jsonl", false, 0},
		{"legacy actor-less drafts", nil, http.MethodGet, "drafts/9/uploads/x.txt", false, 0},
		{"legacy actor-less root write", nil, http.MethodPost, "notes.txt", true, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			got := s.authorizeWorkspacePath(rec, wsAuthRequest(tc.method, tc.actor), tc.rel, tc.write)
			if tc.want == 0 && !got {
				t.Fatalf("denied with %d, want allowed", rec.Code)
			}
			if tc.want != 0 && (got || rec.Code != tc.want) {
				t.Fatalf("allowed=%v code=%d, want denial %d", got, rec.Code, tc.want)
			}
		})
	}
}

// TestWorkspaceListFilterRoot checks the root listing only exposes the two
// owner-scoped collections to non-admins.
func TestWorkspaceListFilterRoot(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir()}}
	entries := []wsEntry{
		{Name: "tasks", Dir: true},
		{Name: "sessions", Dir: true},
		{Name: "drafts", Dir: true},
		{Name: "egress-audit.jsonl"},
	}
	operator := &authUser{Username: "op", Role: db.RoleOperator}
	rec := httptest.NewRecorder()
	out, ok := s.wsListFilter(rec, wsAuthRequest(http.MethodGet, operator), "", append([]wsEntry{}, entries...))
	if !ok || len(out) != 2 || out[0].Name != "tasks" || out[1].Name != "sessions" {
		t.Fatalf("operator root filter = %+v ok=%v", out, ok)
	}
	admin := &authUser{Username: "root", Role: db.RoleAdmin}
	out, ok = s.wsListFilter(httptest.NewRecorder(), wsAuthRequest(http.MethodGet, admin), "", append([]wsEntry{}, entries...))
	if !ok || len(out) != len(entries) {
		t.Fatalf("admin root filter = %+v ok=%v", out, ok)
	}
}

// TestMaskedAssetViewHidesAuthSecrets pins asset auth masking: password and
// token values never leave the server, usernames stay visible, the stored
// row is untouched, and a masked echo is dropped on write instead of being
// persisted as a credential.
func TestMaskedAssetViewHidesAuthSecrets(t *testing.T) {
	a := &db.Asset{ID: 7, Type: "service", Auth: []map[string]any{
		{"type": "basic", "username": "alice", "password": "hunter2", "token": "tok-123", "description": "vpn"},
		{"type": "bearer", "api_key": "key-456"},
	}}
	view := maskedAssetView(a)
	if view.Auth[0]["password"] != mcpEnvMask || view.Auth[0]["token"] != mcpEnvMask {
		t.Fatalf("secrets not masked: %+v", view.Auth[0])
	}
	if view.Auth[0]["username"] != "alice" || view.Auth[0]["description"] != "vpn" {
		t.Fatalf("metadata should stay visible: %+v", view.Auth[0])
	}
	if view.Auth[1]["api_key"] != mcpEnvMask {
		t.Fatalf("api_key not masked: %+v", view.Auth[1])
	}
	if a.Auth[0]["password"] != "hunter2" {
		t.Fatal("stored asset mutated by masking")
	}
	kept := stripMaskedAssetAuth([]map[string]any{
		{"username": "alice", "password": mcpEnvMask},
		{"username": "bob", "password": "real-new"},
		{"type": "none"},
	})
	if len(kept) != 2 || kept[0]["username"] != "bob" {
		t.Fatalf("stripMaskedAssetAuth = %+v", kept)
	}
}
