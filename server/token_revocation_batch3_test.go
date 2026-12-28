package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
)

// Batch 3: JWT revocation via users.token_version + uid binding.
func TestTokenRevokedForUnit(t *testing.T) {
	row := &pgdb.User{ID: 7, Username: "alice", Role: pgdb.RoleOperator, TokenVersion: 3}
	cases := []struct {
		name   string
		claims *authClaims
		want   bool
	}{
		{"current version", &authClaims{UID: 7, TokenVersion: 3}, false},
		{"stale version", &authClaims{UID: 7, TokenVersion: 2}, true},
		{"future version", &authClaims{UID: 7, TokenVersion: 4}, true},
		{"recreated account row", &authClaims{UID: 6, TokenVersion: 3}, true},
		{"pre-binding token after bump", &authClaims{UID: 0, TokenVersion: 0}, true},
	}
	for _, tc := range cases {
		if got := tokenRevokedFor(tc.claims, row); got != tc.want {
			t.Errorf("%s: tokenRevokedFor = %v, want %v", tc.name, got, tc.want)
		}
	}
	// Pre-binding tokens stay valid on a never-bumped row (upgrade does not
	// log everyone out).
	fresh := &pgdb.User{ID: 7, Username: "alice", TokenVersion: 0}
	if tokenRevokedFor(&authClaims{}, fresh) {
		t.Error("pre-binding token refused on never-bumped row")
	}
}

func TestTokenRevocationViaMiddleware(t *testing.T) {
	s, pg := withUsersDB(t)
	if _, err := pg.CreateFirstAdmin("root", "Root", bcryptOrFatal(t, "rootpass123")); err != nil {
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

	handler := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	do := func(bearer string) int {
		r := httptest.NewRequest(http.MethodGet, "http://artex.local/api/tasks", nil)
		r.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	mint := func(u *pgdb.User) string {
		t.Helper()
		tk, err := signJWTForUser(s.jwtKey, u)
		if err != nil {
			t.Fatal(err)
		}
		return tk
	}

	aliceTok, bobTok := mint(alice), mint(bob)
	if code := do(aliceTok); code != http.StatusNoContent {
		t.Fatalf("alice fresh token: %d", code)
	}

	// Logout-all style revocation kills alice's token, not bob's.
	if _, err := pg.RevokeUserTokens(alice.ID); err != nil {
		t.Fatal(err)
	}
	if code := do(aliceTok); code != http.StatusUnauthorized {
		t.Fatalf("alice revoked token: %d, want 401", code)
	}
	if code := do(bobTok); code != http.StatusNoContent {
		t.Fatalf("bob token after alice revocation: %d, want 204 (unaffected)", code)
	}

	// A fresh login (new version) works again.
	alice2, err := pg.GetUserByID(alice.ID)
	if err != nil || alice2 == nil {
		t.Fatalf("reload alice: %v", err)
	}
	aliceTok2 := mint(alice2)
	if code := do(aliceTok2); code != http.StatusNoContent {
		t.Fatalf("alice re-login token: %d", code)
	}

	// Admin password reset revokes too.
	if err := pg.SetUserPassword(alice.ID, bcryptOrFatal(t, "alicepass456")); err != nil {
		t.Fatal(err)
	}
	if code := do(aliceTok2); code != http.StatusUnauthorized {
		t.Fatalf("alice token after admin password reset: %d, want 401", code)
	}

	// Display-name-only edit does not revoke.
	bob2, err := pg.UpdateUser(bob.ID, pgdb.UserPatch{DisplayName: strPtr("Bob Renamed")})
	if err != nil {
		t.Fatal(err)
	}
	if bob2.TokenVersion != bob.TokenVersion {
		t.Fatalf("display-name edit bumped token_version %d -> %d", bob.TokenVersion, bob2.TokenVersion)
	}
	if code := do(bobTok); code != http.StatusNoContent {
		t.Fatalf("bob token after display-name edit: %d, want 204", code)
	}
}
