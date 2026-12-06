package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

func hasCredential(addr string) bool { return strings.Contains(addr, "@") }

func hasPort(addr string) bool {
	u, err := url.Parse(addr)
	if err != nil {
		return false
	}
	return strings.Contains(u.Host, ":")
}

// Manager.ProxyAddr/ProxyAuthAddr must never leak the recording proxy's
// per-run credential (Z2): only ProxyAuthAddr carries it, and only ProxyAuthAddr
// is handed to HTTP clients.
func TestManagerProxyAddrHidesCredential(t *testing.T) {
	m := &Manager{dir: t.TempDir()}

	// Capture off → global proxy, no gate, no credential.
	m.globalProxy = "http://10.9.9.9:3128"
	if got, want := m.ProxyAddr(), "http://10.9.9.9:3128"; got != want {
		t.Fatalf("ProxyAddr = %q want %q", got, want)
	}
	if got := m.ProxyAuthAddr(); got != m.ProxyAddr() {
		t.Fatalf("ProxyAuthAddr = %q, must equal ProxyAddr without a gate", got)
	}

	// Capture on → the recording proxy's per-run credential must appear ONLY on
	// ProxyAuthAddr, never on ProxyAddr (which is what logs, prompts and the API
	// report).
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Skipf("traffic store unavailable: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	m.traffic = tr
	m.trafficOn = true
	plain, auth := m.ProxyAddr(), m.ProxyAuthAddr()
	if plain == auth {
		t.Fatalf("with capture on, ProxyAuthAddr must differ from ProxyAddr (got %q)", plain)
	}
	if auth == "" || !hasCredential(auth) {
		t.Fatalf("ProxyAuthAddr = %q must carry the credential", auth)
	}
	if hasCredential(plain) {
		t.Fatalf("ProxyAddr leaks the credential: %q", plain)
	}
	// The gate is live on an ephemeral port, so the URL must name the port it
	// actually got, not the requested ":0".
	if _, err := url.Parse(plain); err != nil || !hasPort(plain) {
		t.Fatalf("ProxyAddr = %q must name the bound port", plain)
	}
}

// httpProxyTransport must accept both "host:port" and "http://host:port" proxy
// spellings (GlobalProxy settings vs. Manager.ProxyAddr) without producing the
// "http://http://host:port" form that silently breaks the client.
func TestHTTPProxyTransportNormalizesProxyURL(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir()}}
	for _, proxy := range []string{"127.0.0.1:9999", "http://127.0.0.1:9999", "http://user:token@127.0.0.1:9999"} {
		tr := s.httpProxyTransport(context.Background(), httpExec{Proxy: proxy})
		if tr == nil || tr.Proxy == nil {
			t.Fatalf("proxy %q produced no transport", proxy)
		}
		req, err := http.NewRequest("GET", "http://fixture.example/", nil)
		if err != nil {
			t.Fatal(err)
		}
		u, err := tr.Proxy(req)
		if err != nil {
			t.Fatalf("proxy %q: %v", proxy, err)
		}
		want, _ := url.Parse("http://127.0.0.1:9999")
		if proxy == "http://user:token@127.0.0.1:9999" {
			want, _ = url.Parse(proxy)
		}
		if u.String() != want.String() {
			t.Fatalf("proxy %q resolved to %q, want %q", proxy, u, want)
		}
	}
	if tr := s.httpProxyTransport(context.Background(), httpExec{Proxy: ""}); tr != nil {
		t.Fatalf("empty proxy must mean direct (nil), got %+v", tr)
	}
}
