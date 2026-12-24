package server

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
)

// ---------------------------------------------------------------------------
// Phase 1 — no session token in browser-readable bodies
// ---------------------------------------------------------------------------

// bodyHasTokenLikeContent fails when a response body carries something that
// looks like a session credential: a "token" field, or the literal JWT this
// server issued.
func bodyHasTokenLikeContent(body []byte, jwt string) bool {
	if len(jwt) > 0 && bytes.Contains(body, []byte(jwt)) {
		return true
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return false
	}
	if _, ok := payload["token"]; ok {
		return true
	}
	return false
}

func newTestServer(t *testing.T) *Server {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return &Server{jwtKey: key}
}

// disposableDSN returns a loopback DSN only when the operator configured one;
// tests that need a real database skip otherwise so the suite stays hermetic.
func disposableDSN(t *testing.T) (string, bool) {
	t.Helper()
	dsn, _, err := pgdb.DSN()
	if err != nil || dsn == "" {
		return "", true
	}
	if !strings.Contains(dsn, "127.0.0.1") && !strings.Contains(dsn, "localhost") {
		t.Skip("disposable DSN must be a loopback database")
	}
	return dsn, false
}

// withFreshPassword installs an uninitialised password store and returns a
// server plus a cleanup that restores the prior state.
func withFreshPassword(t *testing.T) (*Server, *pgdb.DB, func()) {
	t.Helper()
	dsn, skip := disposableDSN(t)
	if skip {
		t.Skip("no disposable PostgreSQL available (set ARTEX_PG_DSN)")
	}
	pg, err := pgdb.Open(dsn)
	if err != nil {
		t.Skipf("disposable db unavailable: %v", err)
	}
	prev, prevOK, err := pg.GetSetting(authPassKey)
	if err != nil {
		t.Skipf("settings unavailable: %v", err)
	}
	// The row must be GONE, not merely empty: authInit commits through
	// InsertSettingIfAbsent, whose ON CONFLICT DO NOTHING reports inserted=false
	// for an existing row even when its value is "". Resetting to "" would
	// therefore make every first-run test fail with 403.
	if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, authPassKey); err != nil {
		t.Skipf("cannot reset the synthetic password store: %v", err)
	}
	s := newTestServer(t)
	s.m = &Manager{pg: pg}
	cleanup := func() {
		if prevOK {
			_ = pg.SetSetting(authPassKey, prev)
		}
		pg.Close()
	}
	return s, pg, cleanup
}

// TestInitSetsCookiesAndNoTokenInBody drives a real first-run initialisation so
// the success branch (which issues the session) is covered end to end.
func TestInitSetsCookiesAndNoTokenInBody(t *testing.T) {
	s, _, cleanup := withFreshPassword(t)
	defer cleanup()

	rec := httptest.NewRecorder()
	body, _ := json.Marshal(map[string]string{"password": "synthetic-test-pass-2026"})
	r := httptest.NewRequest(http.MethodPost, "http://artex.local/api/auth/init", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	http.HandlerFunc(s.authInit).ServeHTTP(rec, r)

	if rec.Code != http.StatusOK {
		t.Fatalf("init code = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if bodyHasTokenLikeContent(rec.Body.Bytes(), "") {
		t.Fatalf("init body leaked a token: %s", rec.Body.String())
	}
	var tokCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == authCookieName {
			tokCookie = c
		}
	}
	if tokCookie == nil || tokCookie.Value == "" || !tokCookie.HttpOnly {
		t.Fatalf("init did not set an HttpOnly session cookie: %+v", rec.Result().Cookies())
	}
	if bytes.Contains(rec.Body.Bytes(), []byte(tokCookie.Value)) {
		t.Fatal("init response body contains the raw JWT")
	}
}

// TestFailedLoginIssuesNoSessionCookie proves a rejected login does not hand
// out any session credentials.
func TestFailedLoginIssuesNoSessionCookie(t *testing.T) {
	s, _, cleanup := withFreshPassword(t)
	defer cleanup()

	rec := httptest.NewRecorder()
	body, _ := json.Marshal(map[string]string{"username": "ARTEX", "password": "wrong-pass-0000"})
	r := httptest.NewRequest(http.MethodPost, "http://artex.local/api/auth/login", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	http.HandlerFunc(s.authLogin).ServeHTTP(rec, r)

	if rec.Code == http.StatusOK {
		t.Fatalf("login succeeded against an uninitialised store: %s", rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == authCookieName && c.Value != "" {
			t.Fatalf("failed login issued a session cookie: %+v", c)
		}
	}
}

// TestAuthHandlersNeverWriteTokenField is a source-level guard that complements
// the DB-dependent integration tests above: the two session-issuing handlers
// must never put a token into a browser-readable body. It runs without a
// database so the property is enforced in every environment (CI without a
// PostgreSQL service, and plain local runs), not only where the integration
// test happens to execute.
func TestAuthHandlersNeverWriteTokenField(t *testing.T) {
	src := string(readRepoFile(t, "server/auth.go"))
	if strings.Contains(src, `map[string]any{"token":`) {
		t.Error("server/auth.go still writes a token field into a response body")
	}
	// Every success response from the session-issuing handlers must be the
	// non-sensitive shape.
	count := strings.Count(src, `writeJSON(w, 200, map[string]any{"ok": true})`)
	if count < 3 {
		t.Errorf("expected at least 3 ok-only success responses (init, login, logout), found %d", count)
	}
}

// TestFailedInitIssuesNoSessionCookie rejects a malformed/weak password without
// issuing a session.
func TestFailedInitIssuesNoSessionCookie(t *testing.T) {
	s := newTestServer(t)
	rec := httptest.NewRecorder()
	body, _ := json.Marshal(map[string]string{"password": "short"})
	r := httptest.NewRequest(http.MethodPost, "http://artex.local/api/auth/init", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	http.HandlerFunc(s.authInit).ServeHTTP(rec, r)

	if rec.Code == http.StatusOK {
		t.Fatal("weak password accepted")
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == authCookieName && c.Value != "" {
			t.Fatalf("failed init issued a session cookie: %+v", c)
		}
	}
}

// ---------------------------------------------------------------------------
// Phase 2 — cookie CSRF policy, fail closed
// ---------------------------------------------------------------------------

func TestCookieUseAllowedPolicy(t *testing.T) {
	cases := []struct {
		name           string
		origin         string
		fetchSite      string
		remoteAddr     string
		forwardedProto string
		want           bool
	}{
		{"missing origin and fetch metadata", "", "", "10.9.9.9:1234", "", false},
		{"missing origin, missing fetch site, loopback peer", "", "", "127.0.0.1:5000", "", false},

		{"sec-fetch-site same-origin, no origin", "", "same-origin", "10.9.9.9:1234", "", true},
		{"sec-fetch-site same-site", "", "same-site", "10.9.9.9:1234", "", false},
		{"sec-fetch-site cross-site", "", "cross-site", "10.9.9.9:1234", "", false},
		{"sec-fetch-site none", "", "none", "10.9.9.9:1234", "", false},
		{"sec-fetch-site unexpected value", "", "bogus", "10.9.9.9:1234", "", false},

		{"exact same origin", "http://artex.local", "", "10.9.9.9:1234", "", true},
		{"same host different port", "http://artex.local:9999", "", "10.9.9.9:1234", "", false},
		{"different host same port", "http://other.local", "", "10.9.9.9:1234", "", false},
		{"different scheme", "https://artex.local", "", "10.9.9.9:1234", "", false},
		{"malformed origin", "not-a-url", "", "10.9.9.9:1234", "", false},

		// TLS terminated at a local reverse proxy: only a trusted loopback peer's
		// X-Forwarded-Proto upgrades the effective scheme.
		{"origin https behind trusted proxy", "https://artex.local", "", "127.0.0.1:5000", "https", true},
		{"origin https forged by remote peer", "https://artex.local", "", "203.0.113.9:5000", "https", false},

		{"origin ok but fetch-site cross-site", "http://artex.local", "cross-site", "10.9.9.9:1234", "", false},
		{"origin ok but fetch-site same-site", "http://artex.local", "same-site", "10.9.9.9:1234", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "http://artex.local/api/tasks", nil)
			r.RemoteAddr = tc.remoteAddr
			if tc.forwardedProto != "" {
				r.Header.Set("X-Forwarded-Proto", tc.forwardedProto)
			}
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.fetchSite != "" {
				r.Header.Set("Sec-Fetch-Site", tc.fetchSite)
			}
			if got := cookieUseAllowed(r); got != tc.want {
				t.Fatalf("cookieUseAllowed() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestLoopbackPortsAreDistinctOrigins is the explicit "different localhost
// ports are different origins" requirement.
func TestLoopbackPortsAreDistinctOrigins(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/tasks", nil)
	r.Header.Set("Origin", "http://127.0.0.1:3000") // dev frontend, other port
	if cookieUseAllowed(r) {
		t.Fatal("http://127.0.0.1:3000 must not be the same origin as :8787")
	}
	r2 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/tasks", nil)
	r2.Header.Set("Origin", "http://127.0.0.1:8787")
	if !cookieUseAllowed(r2) {
		t.Fatal("exact same origin must be allowed")
	}
	r3 := httptest.NewRequest(http.MethodPost, "http://localhost:8787/api/tasks", nil)
	r3.Header.Set("Origin", "http://127.0.0.1:8787") // same port, different host spelling
	if cookieUseAllowed(r3) {
		t.Fatal("localhost and 127.0.0.1 are different hosts for this purpose")
	}
}

// TestTrustedProxyHonoursForwardedHeadersOnlyFromLoopback pins the
// trusted-proxy configuration for X-Forwarded-*.
func TestTrustedProxyHonoursForwardedHeadersOnlyFromLoopback(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://artex.local/api/tasks", nil)
	r.RemoteAddr = "127.0.0.1:50000"
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("Origin", "https://artex.local")
	if !cookieUseAllowed(r) {
		t.Fatal("a trusted loopback proxy's X-Forwarded-Proto must be honoured")
	}
	if got := requestIsHTTPS(r); !got {
		t.Fatal("trusted proxy https must set Secure on the cookie")
	}

	u := httptest.NewRequest(http.MethodPost, "http://artex.local/api/tasks", nil)
	u.RemoteAddr = "198.51.100.44:60000"
	u.Header.Set("X-Forwarded-Proto", "https")
	u.Header.Set("Origin", "https://artex.local")
	if cookieUseAllowed(u) {
		t.Fatal("a remote peer's X-Forwarded-Proto must never be trusted")
	}
	if got := requestIsHTTPS(u); got {
		t.Fatal("forged forwarded proto must not set Secure")
	}

	// An untrusted peer cannot inject a forwarded host to make a foreign origin
	// acceptable: the header is ignored, so the origin must still match this
	// request's real Host.
	h := httptest.NewRequest(http.MethodPost, "http://artex.local/api/tasks", nil)
	h.RemoteAddr = "198.51.100.44:60000"
	h.Header.Set("X-Forwarded-Host", "evil.example")
	h.Header.Set("Origin", "http://evil.example")
	if cookieUseAllowed(h) {
		t.Fatal("untrusted X-Forwarded-Host must not redirect origin validation")
	}

	// ...while a trusted loopback proxy publishing under a different hostname
	// legitimately makes that public origin acceptable.
	p := httptest.NewRequest(http.MethodPost, "http://artex.local/api/tasks", nil)
	p.RemoteAddr = "127.0.0.1:50000"
	p.Header.Set("X-Forwarded-Host", "artex.public.example")
	p.Header.Set("Origin", "http://artex.public.example")
	if !cookieUseAllowed(p) {
		t.Fatal("a trusted proxy's X-Forwarded-Host must define the public origin")
	}
}

// TestAllowlistedOriginAccepted pins the ARTEX_AUTH_ORIGINS escape hatch for
// deployments with a genuinely cross-origin frontend.
func TestAllowlistedOriginAccepted(t *testing.T) {
	restore := authOriginAllowlist
	defer func() { authOriginAllowlist = restore }()
	authOriginAllowlist = []string{"https://frontend.example.com"}

	r := httptest.NewRequest(http.MethodPost, "http://artex.local/api/tasks", nil)
	r.Header.Set("Origin", "https://frontend.example.com")
	if !cookieUseAllowed(r) {
		t.Fatal("an explicitly allowlisted origin must be accepted")
	}
	other := httptest.NewRequest(http.MethodPost, "http://artex.local/api/tasks", nil)
	other.Header.Set("Origin", "https://frontend.example.com:8443")
	if cookieUseAllowed(other) {
		t.Fatal("a different port is not the allowlisted origin")
	}
}

// TestAuthRoutesRequireBrowserOrigin exercises the real handlers (not just the
// helper) for login / init / logout / change-password CSRF.
func TestAuthRoutesRequireBrowserOrigin(t *testing.T) {
	routes := []struct {
		name    string
		handler http.HandlerFunc
		body    string
	}{
		{"login", http.HandlerFunc(newTestServer(t).authLogin), `{"username":"ARTEX","password":"x"}`},
		{"init", http.HandlerFunc(newTestServer(t).authInit), `{"password":"x"}`},
		{"change-password", http.HandlerFunc(newTestServer(t).authChangePassword), `{"old_password":"a","new_password":"b"}`},
		{"logout", http.HandlerFunc(newTestServer(t).authLogout), ""},
	}
	for _, rt := range routes {
		t.Run(rt.name+" rejects missing origin", func(t *testing.T) {
			rec := httptest.NewRecorder()
			var r *http.Request
			if rt.body != "" {
				r = httptest.NewRequest(http.MethodPost, "http://artex.local/api/auth/"+rt.name, strings.NewReader(rt.body))
				r.Header.Set("Content-Type", "application/json")
			} else {
				r = httptest.NewRequest(http.MethodPost, "http://artex.local/api/auth/"+rt.name, nil)
			}
			rt.handler.ServeHTTP(rec, r)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s without browser evidence: code=%d want 403 (body=%s)", rt.name, rec.Code, rec.Body.String())
			}
		})
		t.Run(rt.name+" rejects cross-site", func(t *testing.T) {
			rec := httptest.NewRecorder()
			var r *http.Request
			if rt.body != "" {
				r = httptest.NewRequest(http.MethodPost, "http://artex.local/api/auth/"+rt.name, strings.NewReader(rt.body))
				r.Header.Set("Content-Type", "application/json")
			} else {
				r = httptest.NewRequest(http.MethodPost, "http://artex.local/api/auth/"+rt.name, nil)
			}
			r.Header.Set("Origin", "https://evil.example")
			r.Header.Set("Sec-Fetch-Site", "cross-site")
			rt.handler.ServeHTTP(rec, r)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s cross-site: code=%d want 403", rt.name, rec.Code)
			}
		})
	}
}

// TestBearerBypassesCookieOriginCheck keeps non-browser API clients working.
func TestBearerBypassesCookieOriginCheck(t *testing.T) {
	s := newTestServer(t)
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	handler := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))

	r := httptest.NewRequest(http.MethodPatch, "http://artex.local/api/tasks", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent || !called {
		t.Fatalf("bearer PATCH code=%d called=%v", w.Code, called)
	}

	called = false
	r2 := httptest.NewRequest(http.MethodPatch, "http://artex.local/api/tasks", nil)
	r2.AddCookie(&http.Cookie{Name: authCookieName, Value: tok})
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, r2)
	if w2.Code != http.StatusUnauthorized || called {
		t.Fatalf("cookie PATCH without evidence code=%d called=%v", w2.Code, called)
	}
}

// TestQueryTokenNeverAuthenticatesMutations is the "URL token stays GET-only"
// requirement, checked through the middleware.
func TestQueryTokenNeverAuthenticatesMutations(t *testing.T) {
	s := newTestServer(t)
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	handler := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
	for _, m := range []string{http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete} {
		r := httptest.NewRequest(m, "http://artex.local/api/tasks?token="+tok, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s with ?token= was not rejected (code=%d)", m, w.Code)
		}
	}
	if called {
		t.Fatal("a handler ran on a query-token mutation")
	}
}

// ---------------------------------------------------------------------------
// Phase 3 — cookie lifecycle
// ---------------------------------------------------------------------------

// TestLogoutClearsBothCookies checks scope/attributes symmetry on expiry.
func TestLogoutClearsBothCookies(t *testing.T) {
	s := newTestServer(t)
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "http://artex.local/api/auth/logout", nil)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	http.HandlerFunc(s.authLogout).ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout code=%d", rec.Code)
	}
	seen := map[string]*http.Cookie{}
	for _, c := range rec.Result().Cookies() {
		seen[c.Name] = c
	}
	for _, name := range []string{authCookieName, authMarkerCookie} {
		c, ok := seen[name]
		if !ok {
			t.Fatalf("logout did not clear %s (cookies=%+v)", name, seen)
		}
		if c.Value != "" || c.MaxAge >= 0 {
			t.Fatalf("%s not expired: %+v", name, c)
		}
	}
}

// TestCookieAttributes pins the flags that matter.
func TestCookieAttributes(t *testing.T) {
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "http://artex.local/api/auth/login", nil)
	setAuthCookies(rec, r, "jwt")
	var tok, marker *http.Cookie
	for _, c := range rec.Result().Cookies() {
		switch c.Name {
		case authCookieName:
			tok = c
		case authMarkerCookie:
			marker = c
		}
	}
	if tok == nil || marker == nil {
		t.Fatal("both cookies must be set")
	}
	if !tok.HttpOnly {
		t.Error("session cookie must be HttpOnly")
	}
	if marker.HttpOnly {
		t.Error("marker must stay readable for client-side routing")
	}
	if tok.SameSite != http.SameSiteLaxMode || marker.SameSite != http.SameSiteLaxMode {
		t.Error("cookies must be SameSite=Lax")
	}
	if tok.Secure {
		t.Error("Secure must not be set on a plain-HTTP request")
	}
	if got := requestIsHTTPS(r); got {
		t.Error("plain http must not report https")
	}
	tlsRec := httptest.NewRecorder()
	tlsReq := httptest.NewRequest(http.MethodPost, "https://artex.local/api/auth/login", nil)
	tlsReq.TLS = &tls.ConnectionState{}
	setAuthCookies(tlsRec, tlsReq, "jwt")
	for _, c := range tlsRec.Result().Cookies() {
		if c.Name == authCookieName && !c.Secure {
			t.Error("direct TLS must set Secure on the session cookie")
		}
	}
}

// TestInvalidSessionIsNotAuthenticated pins that the readable marker alone is
// never treated as authorization.
func TestInvalidSessionIsNotAuthenticated(t *testing.T) {
	s := newTestServer(t)
	called := false
	handler := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))

	r := httptest.NewRequest(http.MethodGet, "http://artex.local/api/tasks", nil)
	r.AddCookie(&http.Cookie{Name: authMarkerCookie, Value: "1"})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("marker-only request code=%d, want 401", w.Code)
	}
	if called {
		t.Fatal("a marker-only request reached a handler")
	}

	r2 := httptest.NewRequest(http.MethodGet, "http://artex.local/api/tasks", nil)
	r2.AddCookie(&http.Cookie{Name: authMarkerCookie, Value: "1"})
	r2.AddCookie(&http.Cookie{Name: authCookieName, Value: "not.a.jwt"})
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, r2)
	if w2.Code != http.StatusUnauthorized {
		t.Fatalf("invalid token code=%d, want 401", w2.Code)
	}
}

// ---------------------------------------------------------------------------
// Phases 3/4 — frontend transport and toolchain gates (file-level assertions)
// ---------------------------------------------------------------------------

func readRepoFile(t *testing.T, rel string) []byte {
	t.Helper()
	for _, p := range []string{rel, "../" + rel} {
		if data, err := os.ReadFile(p); err == nil {
			return data
		}
	}
	t.Fatalf("cannot read %s", rel)
	return nil
}

// TestNoTokenMaterialInJSTransport walks the frontend sources that carry the
// session, proving no JWT is ever placed in localStorage, an Authorization
// header, or an SSE query parameter.
func TestNoTokenMaterialInJSTransport(t *testing.T) {
	for _, f := range []string{
		"web/src/lib/api.ts",
		"web/src/lib/auth.ts",
		"web/src/proxy.ts",
		"web/src/app/(main)/layout.tsx",
		"web/src/lib/local-storage.client.ts",
	} {
		src := string(readRepoFile(t, f))
		if strings.Contains(src, "Bearer ${token}") {
			t.Errorf("%s attaches a bearer token to a request", f)
		}
		if strings.Contains(src, `setItem("artex_token"`) || strings.Contains(src, `getItem("artex_token"`) {
			t.Errorf("%s stores/reads the session token in localStorage", f)
		}
		if strings.Contains(src, "token=${encodeURIComponent(token)}") {
			t.Errorf("%s puts the session token in an SSE URL", f)
		}
	}
	api := string(readRepoFile(t, "web/src/lib/api.ts"))
	if strings.Contains(api, `post<{ token: string }>("/auth/login"`) ||
		strings.Contains(api, `post<{ token: string }>("/auth/init"`) {
		t.Error("api.ts still types the login/init response as carrying a token")
	}
}

// TestGoModMinimumToolchain pins the standard-library CVE fix.
func TestGoModMinimumToolchain(t *testing.T) {
	line := ""
	for _, l := range strings.Split(string(readRepoFile(t, "go.mod")), "\n") {
		if strings.HasPrefix(l, "go ") {
			line = strings.TrimSpace(strings.TrimPrefix(l, "go "))
			break
		}
	}
	if line == "" {
		t.Fatal("no go directive found")
	}
	if versionLess(line, "1.26.12") {
		t.Fatalf("go.mod declares go %s, which predates the net/http + mime/multipart security fixes", line)
	}
}

func versionLess(a, b string) bool {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		na := digitsOnly(pa[i])
		nb := digitsOnly(pb[i])
		if na != nb {
			return na < nb
		}
	}
	return len(pa) < len(pb)
}

func digitsOnly(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// TestReleaseWorkflowUsesGoMod pins that no workflow pins an older toolchain
// than go.mod.
func TestReleaseWorkflowUsesGoMod(t *testing.T) {
	data := string(readRepoFile(t, ".github/workflows/release.yml"))
	if strings.Contains(data, `go-version: "1.26"`) {
		t.Fatal("release.yml still hardcodes an unpinned Go version")
	}
	if !strings.Contains(data, "go-version-file: go.mod") {
		t.Fatal("release.yml must derive its toolchain from go.mod")
	}
}
