package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A tool result is persisted verbatim (transcript + activity row + worker trace),
// so anything a session/auth tool prints is a secret that has been written down.
// These tests pin that the credential itself never appears.

// --- Session: values must never be echoed ---

func TestSessionToolNeverEchoesHeaderValues(t *testing.T) {
	sessMu.Lock()
	sessHeaders = map[string]map[string]string{}
	sessMu.Unlock()
	t.Cleanup(func() {
		sessMu.Lock()
		sessHeaders = map[string]map[string]string{}
		sessMu.Unlock()
	})

	const secret = "Bearer synthetic-test-token-abcdef123456"
	tl := newSessionTool()
	raw, _ := json.Marshal(map[string]any{
		"action":  "set",
		"host":    "127.0.0.1:3002",
		"headers": map[string]string{"Authorization": secret, "X-API-Key": "k-98765"},
	})
	res, err := tl.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("Call set: %v", err)
	}
	if out := res.Flatten(); strings.Contains(out, "sk-live") || strings.Contains(out, "k-98765") {
		t.Fatalf("Session set echoed the credential: %s", out)
	}

	for _, action := range []string{"get", "list"} {
		raw, _ = json.Marshal(map[string]any{"action": action, "host": "127.0.0.1:3002"})
		res, err = tl.Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatalf("Call %s: %v", action, err)
		}
		out := res.Flatten()
		if strings.Contains(out, "sk-live") || strings.Contains(out, "k-98765") {
			t.Fatalf("Session %s echoed the credential: %s", action, out)
		}
		if !strings.Contains(out, "Authorization") {
			t.Fatalf("Session %s must still name what is pinned: %s", action, out)
		}
	}
}

// --- Login: no credentials in the URL, no token in the result ---

func TestLoginNeverPutsPasswordInURLOrEchoesToken(t *testing.T) {
	var gotQuery, gotBody string
	var gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotQuery = r.URL.RawQuery
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		gotBody = string(buf[:n])
		w.Header().Set("Content-Type", "application/json")
		fprint(w, `{"token":"jwt-abcdef0123456789","user":"admin"}`)
	}))
	defer srv.Close()
	seedLoopbackScope(t, srv.URL)

	tl := newLoginTool()
	raw, _ := json.Marshal(map[string]any{
		"action": "login", "url": srv.URL + "/api/login",
		"username": "admin", "password": "s3cret-passw0rd",
		"method": "GET", // deliberately: the tool must NOT honor a GET login
	})
	res, err := tl.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	out := res.Flatten()

	if strings.Contains(gotQuery, "password") || strings.Contains(gotQuery, "s3cret") {
		t.Fatalf("credentials were sent in the URL query (persisted by the traffic index): %s", gotQuery)
	}
	if gotMethod != "POST" {
		t.Fatalf("credentials must travel in the body: method=%s query=%q", gotMethod, gotQuery)
	}
	if !strings.Contains(gotBody, "s3cret-passw0rd") {
		t.Fatalf("password must be sent in the form body, got body=%q", gotBody)
	}
	if strings.Contains(out, "jwt-abcdef") || strings.Contains(out, "s3cret") {
		t.Fatalf("Login echoed a credential: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("the token-shaped body must be redacted: %s", out)
	}
	if !strings.Contains(out, "authenticated=true") {
		t.Fatalf("a good login must report success: %s", out)
	}
}

func TestRedactLoginBody(t *testing.T) {
	cases := []struct{ in, wantNot, want string }{
		{`{"token":"jwt.abcdef.0123456789"}`, "jwt.abcdef", "[REDACTED]"},
		{`{"access_token":"tok_live_123","ok":true}`, "tok_live_123", "[REDACTED]"},
		{`{"ok":true,"user":"admin"}`, "", "ok"},
	}
	for _, tc := range cases {
		got := redactLoginBody(tc.in)
		if tc.wantNot != "" && strings.Contains(got, tc.wantNot) {
			t.Errorf("redactLoginBody(%q) leaked the secret: %q", tc.in, got)
		}
		if tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("redactLoginBody(%q) = %q, must contain %q", tc.in, got, tc.want)
		}
	}
}

// A failed login that quotes a token-shaped message must not become a session.
func TestLoginDoesNotPinTokenFromFailedLogin(t *testing.T) {
	sessMu.Lock()
	sessHeaders = map[string]map[string]string{}
	sessMu.Unlock()
	t.Cleanup(func() {
		sessMu.Lock()
		sessHeaders = map[string]map[string]string{}
		sessMu.Unlock()
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		fprint(w, `{"error":"invalid credentials","token":"jwt-decoy-999"}`)
	}))
	defer srv.Close()
	seedLoopbackScope(t, srv.URL)

	tl := newLoginTool()
	raw, _ := json.Marshal(map[string]any{
		"url": srv.URL + "/api/login", "username": "admin", "password": "wrong",
	})
	res, err := tl.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	out := res.Flatten()
	if strings.Contains(out, "authenticated=true") {
		t.Fatalf("a 401 login must not report authenticated: %s", out)
	}
	if h := getSessionHeaders(sessionKey(srv.URL)); len(h) > 0 {
		t.Fatalf("a failed login pinned a session header: %v", h)
	}
}

func fprint(w http.ResponseWriter, s string) { _, _ = w.Write([]byte(s)) }