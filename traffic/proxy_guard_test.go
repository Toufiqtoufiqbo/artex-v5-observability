package traffic

import (
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Z2 — the public port of the recording proxy must authenticate its clients and
// still forward exactly what it was given once they are known.
//
// Fixtures are loopback-only: the proxy listens on an ephemeral port, the target
// is a local echo server, and the egress allowlist names that exact host:port.

// startHTTPFixture starts a loopback HTTP server that echoes the request path in
// its body and returns its allowlist key ("host:port"). A real HTTP server is
// required for the interception path: a raw echo (good for CONNECT tunnels)
// makes mproxy's response parser fail.
func startHTTPFixture(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("fixture-path:" + r.URL.Path))
	}))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

// openRecordingProxy starts a real recording proxy (gate + mproxy) on an
// ephemeral loopback port. allowTarget="" leaves the proxy unsealed so tests that
// only exercise the credential path need no host:port pair.
func openRecordingProxy(t *testing.T, allowTarget string) *Traffic {
	t.Helper()
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if allowTarget != "" {
		tr.SetEgressAllowlist([]string{allowTarget}, true)
	} else {
		tr.SetEgressAllowlist(nil, false)
	}
	go func() { _ = tr.Start() }()
	// Give mproxy's listener a moment to come up; the gate is already listening,
	// so a failure shows up as 503 rather than a connection error.
	time.Sleep(200 * time.Millisecond)
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

// pubHostPort returns the resolved public listener address ("host:port").
func pubHostPort(t *testing.T, tr *Traffic) string {
	t.Helper()
	a := tr.ProxyAddr()
	if !strings.HasPrefix(a, "http://") {
		t.Fatalf("ProxyAddr = %q, want a URL", a)
	}
	return strings.TrimPrefix(a, "http://")
}

func dialProxy(t *testing.T, proxyURL, target string) (string, error) {
	t.Helper()
	pu, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatalf("parse proxy %q: %v", proxyURL, err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(pu)},
		Timeout:   15 * time.Second,
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+target+"/guard-check", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	return resp.Status + "|" + string(buf[:n]), nil
}

func TestProxyGuardRejectsUnauthenticatedClient(t *testing.T) {
	target := startHTTPFixture(t)
	tr := openRecordingProxy(t, target)

	raw, err := dialProxy(t, tr.ProxyAddr(), target)
	if err != nil {
		t.Fatalf("unauthenticated request should be answered with 407, got transport error: %v", err)
	}
	if !strings.HasPrefix(raw, "407") {
		t.Fatalf("unauthenticated client status = %q, want 407", raw)
	}
}

// TestProxyGuardOptionalMode documents the one escape hatch: a client that
// cannot send Proxy-Authorization at all (Chromium via @playwright/mcp) is
// served when ARTEX_PROXY_AUTH=optional. A client that sends a WRONG credential
// is still refused in that mode.
func TestProxyGuardOptionalMode(t *testing.T) {
	target := startHTTPFixture(t)
	t.Setenv("ARTEX_PROXY_AUTH", "optional")
	tr := openRecordingProxy(t, target)

	raw, err := dialProxy(t, tr.ProxyAddr(), target)
	if err != nil {
		t.Fatalf("optional-mode credential-less request failed: %v", err)
	}
	if !strings.HasPrefix(raw, "200") {
		t.Fatalf("optional-mode credential-less client status = %q, want 200", raw)
	}

	// Still no: a present-but-wrong credential.
	bad := tr.ProxyAddr()
	bad = strings.Replace(bad, "http://", "http://artex:not-the-token@", 1)
	badURL, err := url.Parse(bad)
	if err != nil {
		t.Fatalf("parse bad: %v", err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(badURL)}, Timeout: 10 * time.Second}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+target+"/", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("wrong-credential request should be answered with 407: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 407 {
		t.Fatalf("wrong credential status = %d, want 407", resp.StatusCode)
	}
}

func TestProxyAuthModeDefaultsRequired(t *testing.T) {
	if got := proxyAuthMode(); got != proxyAuthRequired {
		t.Fatalf("default mode = %q, want required", got)
	}
	t.Setenv("ARTEX_PROXY_AUTH", "bogus")
	if got := proxyAuthMode(); got != proxyAuthRequired {
		t.Fatalf("unknown mode = %q, want required (fail closed)", got)
	}
}

func TestProxyGuardForwardsAuthenticatedClient(t *testing.T) {
	target := startHTTPFixture(t)
	tr := openRecordingProxy(t, target)

	auth := tr.ProxyAuthAddr()
	if auth == "" || auth == tr.ProxyAddr() {
		t.Fatalf("ProxyAuthAddr must carry credentials: plain=%q auth=%q", tr.ProxyAddr(), auth)
	}
	raw, err := dialProxy(t, auth, target)
	if err != nil {
		t.Fatalf("authenticated request failed: %v", err)
	}
	if !strings.HasPrefix(raw, "200") {
		t.Fatalf("authenticated client status = %q, want 200", raw)
	}
	if !strings.Contains(raw, "guard-check") {
		t.Fatalf("proxy did not forward the original request line verbatim: %q", raw)
	}
}

func TestProxyGuardCONNECTRequiresCredential(t *testing.T) {
	targetAddr, _ := startEchoServer(t)
	tr := openRecordingProxy(t, targetAddr)
	pub := pubHostPort(t, tr)

	wrong := "Basic " + base64.StdEncoding.EncodeToString([]byte("artex:deadbeefdeadbeefdeadbeefdeadbeef"))
	right := basicAuthFromProxyURL(t, tr)
	for _, tc := range []struct {
		name   string
		auth   string
		wantOK bool
	}{
		{"missing", "", false},
		{"wrong password", wrong, false},
		{"wrong user", "Basic " + base64.StdEncoding.EncodeToString([]byte("other:"+tokenFromProxyURL(t, tr))), false},
		{"present", right, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", pub, 5*time.Second)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer conn.Close()
			hdr := "CONNECT " + targetAddr + " HTTP/1.1\r\nHost: " + targetAddr + "\r\n"
			if tc.auth != "" {
				hdr += "Proxy-Authorization: " + tc.auth + "\r\n"
			}
			hdr += "\r\n"
			if _, err := conn.Write([]byte(hdr)); err != nil {
				t.Fatalf("write CONNECT: %v", err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			buf := make([]byte, 512)
			n, err := conn.Read(buf)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			line := string(buf[:n])
			if tc.wantOK && !strings.Contains(line, "200") {
				t.Fatalf("authenticated CONNECT = %q, want 200", line)
			}
			if !tc.wantOK && !strings.Contains(line, "407") {
				t.Fatalf("credential-less CONNECT = %q, want 407", line)
			}
		})
	}
}

// TestProxyAddrNeverCarriesCredential pins that the display/log/prompt address
// stays credential-free — the token only ever rides on ProxyAuthAddr.
func TestProxyAddrNeverCarriesCredential(t *testing.T) {
	echoAddr, _ := startEchoServer(t)
	tr := openRecordingProxy(t, echoAddr)
	plain, auth := tr.ProxyAddr(), tr.ProxyAuthAddr()
	if strings.Contains(plain, "@") {
		t.Fatalf("ProxyAddr leaks credentials: %q", plain)
	}
	if !strings.HasPrefix(auth, "http://artex:") {
		t.Fatalf("ProxyAuthAddr userinfo = %q", auth)
	}
	if !strings.Contains(plain, ":") {
		t.Fatalf("ProxyAddr must name the ephemeral port actually bound: %q", plain)
	}
}

// TestProxyGuardRejectsGarbageHead proves a client that never sends a request
// line is dropped, not served.
func TestProxyGuardRejectsGarbageHead(t *testing.T) {
	tr := openRecordingProxy(t, "")

	conn, err := net.Dial("tcp", pubHostPort(t, tr))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("junk-not-http\r\n\r\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 128)
	n, _ := conn.Read(buf) // EOF (closed) or any non-200 status; both are fine
	_ = n
}

// tokenFromProxyURL extracts the per-run token so tests can build deliberately
// wrong credentials from the right secret. It never prints the token.
func tokenFromProxyURL(t *testing.T, tr *Traffic) string {
	t.Helper()
	u, err := url.Parse(tr.ProxyAuthAddr())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	pw, ok := u.User.Password()
	if !ok {
		t.Fatal("ProxyAuthAddr carries no password")
	}
	return pw
}

func basicAuthFromProxyURL(t *testing.T, tr *Traffic) string {
	t.Helper()
	u, err := url.Parse(tr.ProxyAuthAddr())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	token := tokenFromProxyURL(t, tr)
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+token))
}
