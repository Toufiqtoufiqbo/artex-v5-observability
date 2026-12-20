package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestExtractTokenCookiePolicy pins the CSRF rule for cookie-authenticated
// requests: the ambient cookie is accepted on safe methods and on same-origin
// unsafe ones, but never for cross-site requests. Bearer keeps working for API
// clients.
func TestExtractTokenCookiePolicy(t *testing.T) {
	const tok = "jwt-value"
	req := func(method, origin, secFetchSite string) *http.Request {
		r := httptest.NewRequest(method, "http://artex.local/api/x", nil)
		r.AddCookie(&http.Cookie{Name: authCookieName, Value: tok})
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if secFetchSite != "" {
			r.Header.Set("Sec-Fetch-Site", secFetchSite)
		}
		return r
	}

	if got := extractToken(req("GET", "", "")); got != tok {
		t.Fatalf("GET with cookie: got %q, want %q", got, tok)
	}
	if got := extractToken(req("POST", "http://artex.local", "")); got != tok {
		t.Fatalf("same-origin POST with cookie: got %q, want %q", got, tok)
	}
	if got := extractToken(req("POST", "http://evil.example", "")); got != "" {
		t.Fatalf("cross-origin POST with cookie must be rejected, got %q", got)
	}
	if got := extractToken(req("DELETE", "", "cross-site")); got != "" {
		t.Fatalf("cross-site fetch metadata must be rejected, got %q", got)
	}

	r := httptest.NewRequest("POST", "http://artex.local/api/x", nil)
	r.Header.Set("Authorization", "Bearer api-client")
	if got := extractToken(r); got != "api-client" {
		t.Fatalf("bearer: got %q", got)
	}
}

// TestAuthCookies checks the cookie attributes: the session cookie is
// HttpOnly, the marker is readable, and Secure follows the effective scheme.
func TestAuthCookies(t *testing.T) {
	cookies := func(https bool) (token, marker *http.Cookie) {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "http://artex.local/api/auth/login", nil)
		if https {
			// A loopback peer represents the local reverse proxy that
			// terminates TLS, i.e. an explicitly trusted forwarder.
			r.RemoteAddr = "127.0.0.1:50000"
			r.Header.Set("X-Forwarded-Proto", "https")
		}
		setAuthCookies(rec, r, "jwt")
		for _, c := range rec.Result().Cookies() {
			switch c.Name {
			case authCookieName:
				token = c
			case authMarkerCookie:
				marker = c
			}
		}
		return token, marker
	}

	token, marker := cookies(false)
	if token == nil || token.Value != "jwt" || !token.HttpOnly {
		t.Fatalf("token cookie = %+v", token)
	}
	if marker == nil || marker.HttpOnly {
		t.Fatalf("marker cookie must exist and be readable: %+v", marker)
	}
	if token.Secure || marker.Secure {
		t.Fatal("plain http must not set Secure")
	}
	if token, _ := cookies(true); token == nil || !token.Secure {
		t.Fatal("direct TLS must set Secure on the session cookie")
	}
}

// TestRequestIsHTTPSIgnoresForgedForwardedProto pins that the Secure flag is
// derived from the real connection, or from an explicitly trusted loopback
// proxy - never from a header any remote peer can set.
func TestRequestIsHTTPSIgnoresForgedForwardedProto(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://artex.local/api/auth/login", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	if requestIsHTTPS(r) {
		t.Fatal("a forged X-Forwarded-Proto from a non-proxy peer must not enable Secure")
	}
	r.RemoteAddr = "127.0.0.1:50000"
	if !requestIsHTTPS(r) {
		t.Fatal("a loopback proxy's X-Forwarded-Proto must enable Secure")
	}
}
