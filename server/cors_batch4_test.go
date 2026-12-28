package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCORSOriginAllowed(t *testing.T) {
	allowed := []string{
		"http://localhost:3000",
		"http://127.0.0.1:3000",
		"https://localhost:3000",
		"http://[::1]:3000",
	}
	for _, o := range allowed {
		if !corsOriginAllowed(o) {
			t.Errorf("dev origin %q refused", o)
		}
	}
	refused := []string{
		"http://localhost:9999", // some other local service
		"http://127.0.0.1:8787", // the API itself needs no CORS
		"http://localhost",      // no port
		"https://example.com",   // remote site
		"http://192.168.1.5:3000",
		"javascript:alert(1)",
		"null",
		"",
	}
	for _, o := range refused {
		if corsOriginAllowed(o) {
			t.Errorf("origin %q allowed, want refused", o)
		}
	}
}

func TestCORSHandlerEchoesOnlyAllowedOrigins(t *testing.T) {
	h := cors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	req.Header.Set("Origin", "http://localhost:3000")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:3000" {
		t.Fatalf("dev origin not echoed: %q", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("credentials header = %q, want true", got)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/health", nil)
	req.Header.Set("Origin", "http://localhost:9999")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("other local service echoed: %q", got)
	}
}
