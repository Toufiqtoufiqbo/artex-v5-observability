package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestExtractTokenMethodScope_v863 pins the session-credential policy after the
// HttpOnly cookie migration: the cookie is accepted on safe methods and on
// same-origin unsafe methods; URL credentials only on safe methods (SSE is a
// GET); a request declaring itself cross-site is rejected even with a cookie.
// Bearer always works for API clients.
func TestExtractTokenMethodScope_v863(t *testing.T) {
	const tok = "synthetic.jwt.value"
	cases := []struct {
		name, method, header, cookie, query, origin, fetchSite, want string
	}{
		{"post bearer", http.MethodPost, "Bearer " + tok, "", "", "", "", tok},
		{"post cookie same-origin", http.MethodPost, "", tok, "", "http://artex.local", "", tok},
		// Fail-closed: a cookie with no browser evidence is not a credential.
		{"post cookie no origin", http.MethodPost, "", tok, "", "", "", ""},
		{"post cookie cross-origin", http.MethodPost, "", tok, "", "http://evil.example", "", ""},
		{"post cookie cross-site metadata", http.MethodPost, "", tok, "", "", "cross-site", ""},
		{"post query", http.MethodPost, "", "", tok, "", "", ""},
		{"patch cookie", http.MethodPatch, "", tok, "", "", "", ""},
		{"delete query", http.MethodDelete, "", "", tok, "", "", ""},
		{"put cookie", http.MethodPut, "", tok, "", "", "", ""},
		{"get cookie", http.MethodGet, "", tok, "", "", "", tok},
		// ?token= is confined to SSE stream paths; ordinary GETs refuse it.
		{"get query non-sse", http.MethodGet, "", "", tok, "", "", ""},
		{"head query non-sse", http.MethodHead, "", "", tok, "", "", ""},
		{"get bearer", http.MethodGet, "Bearer " + tok, "", "", "", "", tok},
		{"get none", http.MethodGet, "", "", "", "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "http://artex.local/api/exploration/findings/1", nil)
			if tc.header != "" {
				r.Header.Set("Authorization", tc.header)
			}
			if tc.cookie != "" {
				r.AddCookie(&http.Cookie{Name: authCookieName, Value: tc.cookie})
			}
			if tc.query != "" {
				q := r.URL.Query()
				q.Set("token", tc.query)
				r.URL.RawQuery = q.Encode()
			}
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.fetchSite != "" {
				r.Header.Set("Sec-Fetch-Site", tc.fetchSite)
			}
			if got := extractToken(r); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}

// TestExtractTokenQueryConfinedToSSE pins ?token= to the EventSource stream
// paths: accepted there, refused everywhere else.
func TestExtractTokenQueryConfinedToSSE(t *testing.T) {
	const tok = "synthetic.jwt.value"
	for _, path := range []string{"/api/logs/stream", "/api/update/stream", "/api/exploration/activity/stream", "/api/side-questions/42/events"} {
		r := httptest.NewRequest(http.MethodGet, "http://artex.local"+path+"?token="+tok, nil)
		if got := extractToken(r); got != tok {
			t.Errorf("%s: got %q want token", path, got)
		}
	}
	for _, path := range []string{"/api/tasks", "/api/assets", "/api/logs", "/api/side-questions/42", "/api/side-questions/42/events/extra", "/api/exploration/activity"} {
		r := httptest.NewRequest(http.MethodGet, "http://artex.local"+path+"?token="+tok, nil)
		if got := extractToken(r); got != "" {
			t.Errorf("%s: got %q want empty", path, got)
		}
	}
}

// TestRequireAuthCookieStateChangePolicy_v863 proves the middleware follows the
// cookie policy: a same-origin cookie mutation runs, a cross-site one is
// rejected before the handler, query credentials never authenticate mutations,
// and cookie GETs (SSE) keep working.
func TestRequireAuthCookieStateChangePolicy_v863(t *testing.T) {
	key := []byte("synthetic-test-key-0123456789abcdef")
	s := &Server{jwtKey: key}
	token, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))

	// Same-origin cookie POST is accepted.
	r := httptest.NewRequest(http.MethodPost, "http://artex.local/api/exploration/findings/1", nil)
	r.AddCookie(&http.Cookie{Name: authCookieName, Value: token})
	r.Header.Set("Origin", "http://artex.local")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent || !called {
		t.Fatalf("same-origin cookie POST code=%d called=%v", w.Code, called)
	}

	// Cross-site cookie POST is rejected before the handler runs.
	called = false
	r = httptest.NewRequest(http.MethodPost, "http://artex.local/api/exploration/findings/1", nil)
	r.AddCookie(&http.Cookie{Name: authCookieName, Value: token})
	r.Header.Set("Origin", "http://evil.example")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized || called {
		t.Fatalf("cross-site cookie POST code=%d called=%v", w.Code, called)
	}

	// Query-authenticated DELETE is likewise rejected.
	called = false
	r = httptest.NewRequest(http.MethodDelete, "/api/exploration/findings/1?token="+token, nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized || called {
		t.Fatalf("query DELETE code=%d called=%v", w.Code, called)
	}

	// Bearer POST works.
	called = false
	r = httptest.NewRequest(http.MethodPost, "/api/exploration/findings/1", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent || !called {
		t.Fatalf("bearer POST code=%d called=%v", w.Code, called)
	}

	// Cookie GET still works for SSE.
	called = false
	r = httptest.NewRequest(http.MethodGet, "/api/exploration/findings/1", nil)
	r.AddCookie(&http.Cookie{Name: authCookieName, Value: token})
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent || !called {
		t.Fatalf("cookie GET code=%d called=%v", w.Code, called)
	}
}
