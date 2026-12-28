package mcphttp

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TLS verification is the default: a self-signed MCP endpoint must be
// rejected unless the operator explicitly opted in to insecure mode
// (ARTEX_MCP_INSECURE_HOSTS, resolved by the server package). This pins
// newHTTPClient so the bypass can never become unconditional again.
func TestNewHTTPClientTLSVerification(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Default (insecure=false): certificate verification rejects the
	// self-signed test certificate.
	resp, err := newHTTPClient(false, 5*time.Second).Get(srv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("default client accepted a self-signed certificate; TLS verification must be on by default")
	}
	if !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("default client failed for an unexpected reason: %v", err)
	}

	// Explicit opt-in (insecure=true): the same endpoint is reachable.
	resp, err = newHTTPClient(true, 5*time.Second).Get(srv.URL)
	if err != nil {
		t.Fatalf("insecure opt-in client rejected the self-signed endpoint: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("insecure opt-in client status = %d, want 200", resp.StatusCode)
	}

	// Even in insecure mode a TLS 1.2 floor applies.
	tr, ok := newHTTPClient(true, time.Second).Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil {
		t.Fatal("insecure client has no TLS config")
	}
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("insecure TLS MinVersion = %#x, want TLS 1.2", tr.TLSClientConfig.MinVersion)
	}
	// The default client must not carry a verification bypass at all.
	tr, ok = newHTTPClient(false, time.Second).Transport.(*http.Transport)
	if !ok {
		t.Fatal("default transport is not *http.Transport")
	}
	if tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("default client has InsecureSkipVerify set")
	}
}
