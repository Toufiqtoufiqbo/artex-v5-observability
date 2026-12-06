package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequireSameOriginJSON(t *testing.T) {
	cases := []struct {
		name       string
		ct, origin string
		fetchSite  string
		want       int
	}{
		{"json no origin", "application/json", "", "", http.StatusOK},
		{"no content-type (cli)", "", "", "", http.StatusOK},
		{"form urlencoded", "application/x-www-form-urlencoded", "", "", http.StatusUnsupportedMediaType},
		{"text plain fetch", "text/plain;charset=UTF-8", "", "", http.StatusUnsupportedMediaType},
		{"cross origin", "application/json", "http://evil.example", "", http.StatusForbidden},
		{"null origin", "application/json", "null", "", http.StatusForbidden},
		{"sec-fetch cross-site", "application/json", "", "cross-site", http.StatusForbidden},
		{"same origin", "application/json", "http://127.0.0.1:8787", "", http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "http://127.0.0.1:8787/api/auth/init", strings.NewReader(`{"password":"x"}`))
			if tc.ct != "" {
				r.Header.Set("Content-Type", tc.ct)
			}
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.fetchSite != "" {
				r.Header.Set("Sec-Fetch-Site", tc.fetchSite)
			}
			w := httptest.NewRecorder()
			if got := requireSameOriginJSON(w, r); got != (tc.want == http.StatusOK) {
				t.Fatalf("allowed=%v want=%v (status %d)", got, tc.want == http.StatusOK, w.Code)
			}
			if w.Code != 0 && w.Code != tc.want {
				t.Fatalf("status=%d want %d", w.Code, tc.want)
			}
		})
	}
}

func TestAuthInitRejectsCrossSiteBeforeDB(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := &Server{m: m}

	r := httptest.NewRequest("POST", "http://127.0.0.1:8787/api/auth/init", strings.NewReader(`{"password":"correct horse battery"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://evil.example")
	w := httptest.NewRecorder()
	s.authInit(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-site init status=%d want 403; body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "token") {
		t.Fatalf("cross-site init leaked a token: %s", w.Body.String())
	}
}

func TestLoginLockoutAfterRepeatedFailures(t *testing.T) {
	s := &Server{}
	key := "203.0.113.10"
	if _, blocked := s.loginBlocked(key); blocked {
		t.Fatal("fresh client already blocked")
	}
	for i := 0; i < loginMaxFailures; i++ {
		s.recordLoginFailure(key)
	}
	if remain, blocked := s.loginBlocked(key); !blocked || remain <= 0 {
		t.Fatalf("client not locked out after %d failures: blocked=%v remain=%v", loginMaxFailures, blocked, remain)
	}
	// A success resets the window.
	s.clearLoginFailures(key)
	if _, blocked := s.loginBlocked(key); blocked {
		t.Fatal("success did not clear the lockout")
	}
}
