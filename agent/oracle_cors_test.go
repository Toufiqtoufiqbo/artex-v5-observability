package agent

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func corsProbe(t *testing.T, srvURL string) string {
	t.Helper()
	seedLoopbackScope(t, srvURL)
	return oracleText(t, oracleCORS, probeTarget{URL: srvURL, Method: "GET", Param: "q", Timeout: 10 * time.Second})
}

// Reflected arbitrary origin + allow-credentials confirms credentialed CORS risk.
func TestCORSReflectedOriginWithCredentialsConfirms(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	out := corsProbe(t, srv.URL)
	if !strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("expected CONFIRMED, got:\n%s", out)
	}
	if !strings.Contains(out, "artex-cors-canary.invalid") {
		t.Fatalf("expected canary origin in evidence, got:\n%s", out)
	}
}

// Reflected arbitrary origin without credentials still confirms a misconfiguration.
func TestCORSReflectedOriginConfirms(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	out := corsProbe(t, srv.URL)
	if !strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("expected CONFIRMED, got:\n%s", out)
	}
}

// A static allowlisted origin is not arbitrary-origin CORS.
func TestCORSStaticAllowlistDoesNotConfirm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	out := corsProbe(t, srv.URL)
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("static allowlist must not confirm:\n%s", out)
	}
}

// No CORS headers at all is not a CORS misconfiguration.
func TestCORSNoHeadersDoesNotConfirm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer srv.Close()

	out := corsProbe(t, srv.URL)
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("no CORS headers must not confirm:\n%s", out)
	}
}
