package traffic

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Gate A 1.5 integration tests: a real go-mitmproxy capture through the
// authenticated gate, with the per-task capability, then the real traffic
// tools under a scoped lease. No exchange is seeded by hand here.

func openCapturingTraffic(t *testing.T) *Traffic {
	t.Helper()
	tf, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if tf.proxy != nil {
			_ = tf.proxy.Close()
		}
		_ = tf.Close()
	})
	go func() { _ = tf.Start() }()
	waitProxyReady(t, tf)
	return tf
}

// waitProxyReady blocks until the recording proxy is accepting connections.
// Start() runs in a goroutine (go-mitmproxy's Start blocks until shutdown), so
// a request issued immediately can otherwise race the listener and fail with
// "Service Unavailable" on a slow runner.
func waitProxyReady(t *testing.T, tf *Traffic) {
	t.Helper()
	u, err := url.Parse(tf.ProxyAddr())
	if err != nil || u.Host == "" {
		t.Fatalf("proxy address not usable: %q (%v)", tf.ProxyAddr(), err)
	}
	if err := waitForListener(t, u.Host, 5*time.Second); err != nil {
		t.Fatal(err)
	}
}

func taskCtx(taskID int64) context.Context {
	return WithTaskContext(context.Background(), strconv.FormatInt(taskID, 10))
}

// installOwnershipLease enables the task-scoped path with an empty citation
// set, so anything the task can read must come from capture ownership alone.
func installOwnershipLease(tf *Traffic, citations ...string) {
	tf.SetRawReadAuthz(true)
	tf.SetScopedRead(func(_ context.Context, read func([]string) error) error {
		return read(append([]string{}, citations...))
	})
}

func captureClient(t *testing.T, tf *Traffic, taskID int64, target string) *http.Client {
	t.Helper()
	proxyURL, err := url.Parse(tf.ProxyAuthAddrForTask(taskID))
	if err != nil || proxyURL.Host == "" {
		t.Fatalf("proxy address for task %d: %v (%q)", taskID, err, tf.ProxyAuthAddrForTask(taskID))
	}
	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		DisableKeepAlives: true,
	}
	if strings.HasPrefix(target, "https://") {
		pem, err := os.ReadFile(tf.CACertPath())
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			t.Fatal("capture CA is not valid PEM")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool}
	}
	return &http.Client{Transport: tr, Timeout: 15 * time.Second}
}

func exchangeIDForHost(t *testing.T, tf *Traffic, host string) string {
	t.Helper()
	var id string
	if err := tf.DB().QueryRow(`SELECT id FROM exchanges WHERE host=? ORDER BY ts DESC, id DESC LIMIT 1`, host).Scan(&id); err != nil {
		t.Fatalf("captured exchange for %s: %v", host, err)
	}
	return id
}

func searchIDs(t *testing.T, tf *Traffic, taskID int64, host string) searchEnvelope {
	t.Helper()
	got, isErr := callTrafficTool(t, tf.Tools(), "traffic_search", taskCtx(taskID), map[string]any{"host": host, "limit": 10})
	if isErr {
		t.Fatalf("task %d search denied: %s", taskID, got)
	}
	if strings.Contains(got, "无匹配流量") {
		return searchEnvelope{}
	}
	var out searchEnvelope
	if err := json.Unmarshal([]byte(got), &out); err != nil {
		t.Fatalf("task %d search not JSON: %v (%q)", taskID, err, got)
	}
	return out
}

// A fresh task with zero authorized ids captures its first exchange and can
// discover it without any prior traffic_search citation. Ownership alone is
// not a citation: structured evidence binding still requires the search result.
func TestCaptureBootstrapFirstExchange(t *testing.T) {
	tf := openCapturingTraffic(t)
	var leaked bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			leaked = true
		}
		_, _ = w.Write([]byte("BOOTSTRAP-SECRET"))
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	tf.SetEgressAllowlist([]string{u.Host}, true)

	// A new task starts with zero authorized ids (empty citation set).
	installOwnershipLease(tf)
	if got := searchIDs(t, tf, 501, u.Hostname()); got.Total != 0 {
		t.Fatalf("fresh task already saw traffic: %+v", got)
	}

	// The first capture also carries forged task headers: capture ownership
	// must come from the capability alone, never from request headers.
	req, _ := http.NewRequest("GET", target.URL, nil)
	req.Header.Set("X-Task-ID", "999")
	req.Header.Set("X-Artex-Task-ID", "999")
	req.Header.Set("X-Exploration-ID", "999")
	resp, err := captureClient(t, tf, 501, target.URL).Do(req)
	if err != nil {
		t.Fatalf("capture through proxy: %v", err)
	}
	resp.Body.Close()
	if leaked {
		t.Fatal("proxy credential was forwarded to the target")
	}

	id := exchangeIDForHost(t, tf, u.Hostname())
	if owner, err := tf.captureOwner(id); err != nil || owner != 501 {
		t.Fatalf("capture owner = %d, %v; want 501", owner, err)
	}

	// Discovery with no citation at all.
	got := searchIDs(t, tf, 501, u.Hostname())
	if got.Total != 1 || len(got.Results) != 1 || got.Results[0].ID != id {
		t.Fatalf("bootstrap search = %+v, want exactly %s", got, id)
	}
	// Body full-text search stays inside the same task scope.
	if body, isErr := callTrafficTool(t, tf.Tools(), "traffic_search", taskCtx(501), map[string]any{"host": u.Hostname(), "body_contains": "BOOTSTRAP-SECRET"}); isErr || !strings.Contains(body, id) {
		t.Fatalf("owner body search: err=%v %q", isErr, body)
	}
	if body, isErr := callTrafficTool(t, tf.Tools(), "traffic_search", taskCtx(502), map[string]any{"host": u.Hostname(), "body_contains": "BOOTSTRAP-SECRET"}); isErr || strings.Contains(body, id) {
		t.Fatalf("foreign body search saw the exchange: err=%v %q", isErr, body)
	}
	if body, isErr := callTrafficTool(t, tf.Tools(), "traffic_get", taskCtx(501), map[string]any{"id": id}); isErr || !strings.Contains(body, "BOOTSTRAP-SECRET") {
		t.Fatalf("owner raw read: err=%v %q", isErr, body)
	}

	// Another task sees and reads nothing.
	other := searchIDs(t, tf, 502, u.Hostname())
	if other.Total != 0 || len(other.Results) != 0 {
		t.Fatalf("task 502 saw task 501 traffic: %+v", other)
	}
	if body, isErr := callTrafficTool(t, tf.Tools(), "traffic_get", taskCtx(502), map[string]any{"id": id}); !isErr || strings.Contains(body, "BOOTSTRAP-SECRET") {
		t.Fatalf("task 502 raw read not denied: err=%v %q", isErr, body)
	}

	// Ownership is not a citation: the PG activity ledger decides that, and the
	// traffic package exposes no way to mint a citation from ownership.
	var n int
	if err := tf.DB().QueryRow(`SELECT COUNT(*) FROM capture_ownership WHERE exchange_id=?`, id).Scan(&n); err != nil || n != 1 {
		t.Fatalf("ownership row count = %d, %v", n, err)
	}
}

// HTTPS goes through CONNECT: the credential authenticates the tunnel and the
// inner request inherits the connection's task. Ownership survives restart.
func TestCaptureHttpsConnectAttributionAndRestart(t *testing.T) {
	dir := t.TempDir()
	tf, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// A failure before the explicit Close must still release the store, or
	// TempDir cleanup cannot remove it on Windows.
	t.Cleanup(func() {
		if tf != nil {
			if tf.proxy != nil {
				_ = tf.proxy.Close()
			}
			_ = tf.Close()
		}
	})
	go func() { _ = tf.Start() }()
	waitProxyReady(t, tf)
	// Listen on all interfaces and reach it as "localhost": the MITM certificate
	// names DNS hosts, not IP literals, and localhost may resolve to ::1.
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("TLS-BOOTSTRAP"))
	}))
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = target.Listener.Close()
	target.Listener = ln
	target.StartTLS()
	defer target.Close()
	targetURL := fmt.Sprintf("https://localhost:%d", port)
	u, _ := url.Parse(targetURL)
	tf.SetEgressAllowlist([]string{u.Host}, true)

	resp, err := captureClient(t, tf, 601, targetURL).Get(targetURL)
	if err != nil {
		t.Fatalf("https capture: %v", err)
	}
	resp.Body.Close()
	id := exchangeIDForHost(t, tf, u.Hostname())
	if owner, err := tf.captureOwner(id); err != nil || owner != 601 {
		t.Fatalf("https owner = %d, %v", owner, err)
	}

	_ = tf.proxy.Close()
	if err := tf.Close(); err != nil {
		t.Fatal(err)
	}
	tf = nil

	// Restart on the same store: ownership is durable, the capability registry
	// is not (fresh process ⇒ fresh capabilities).
	tf2, err := Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer tf2.Close()
	installOwnershipLease(tf2)
	got := searchIDs(t, tf2, 601, u.Hostname())
	if got.Total != 1 || len(got.Results) != 1 || got.Results[0].ID != id {
		t.Fatalf("after restart = %+v, want %s", got, id)
	}
	if body, isErr := callTrafficTool(t, tf2.Tools(), "traffic_get", taskCtx(602), map[string]any{"id": id}); !isErr || strings.Contains(body, "TLS-BOOTSTRAP") {
		t.Fatalf("restarted store leaked to another task: err=%v %q", isErr, body)
	}
}

// Unauthenticated (process-token) captures are recorded but owned by no task;
// only the explicit operator path can read them.
func TestCaptureWithoutTaskCapabilityIsOrphaned(t *testing.T) {
	tf := openCapturingTraffic(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ORPHAN-BODY"))
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	tf.SetEgressAllowlist([]string{u.Host}, true)

	proxyURL, _ := url.Parse(tf.ProxyAuthAddr()) // process token: authenticates, no task
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}, Timeout: 15 * time.Second}
	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("uncaptured client: %v", err)
	}
	resp.Body.Close()

	id := exchangeIDForHost(t, tf, u.Hostname())
	if owner, err := tf.captureOwner(id); err != nil || owner != 0 {
		t.Fatalf("orphan owner = %d, %v; want 0", owner, err)
	}

	installOwnershipLease(tf)
	if got := searchIDs(t, tf, 701, u.Hostname()); got.Total != 0 {
		t.Fatalf("task saw unattributed traffic: %+v", got)
	}
	if body, isErr := callTrafficTool(t, tf.Tools(), "traffic_get", taskCtx(701), map[string]any{"id": id}); !isErr || strings.Contains(body, "ORPHAN-BODY") {
		t.Fatalf("task read unattributed traffic: err=%v %q", isErr, body)
	}

	// Operator-global path (rawReadAuthz off) still sees it explicitly.
	tf.SetRawReadAuthz(false)
	if body, isErr := callTrafficTool(t, tf.Tools(), "traffic_get", context.Background(), map[string]any{"id": id}); isErr || !strings.Contains(body, "ORPHAN-BODY") {
		t.Fatalf("operator read failed: err=%v %q", isErr, body)
	}
}

// An invalid capability is rejected at the gate: nothing reaches the target and
// nothing is recorded.
func TestCaptureInvalidCapabilityFailsClosed(t *testing.T) {
	tf := openCapturingTraffic(t)
	hit := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		_, _ = w.Write([]byte("SHOULD-NOT-ARRIVE"))
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	tf.SetEgressAllowlist([]string{u.Host}, true)

	proxyURL, _ := url.Parse(tf.ProxyAddr())
	proxyURL.User = url.UserPassword("artex", "deadbeefdeadbeef")
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}, Timeout: 15 * time.Second}
	resp, err := client.Get(target.URL)
	if err == nil {
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("status = %d, want 407", resp.StatusCode)
		}
		resp.Body.Close()
	}
	if hit {
		t.Fatal("invalid capability reached the target")
	}
	var n int
	if err := tf.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("recorded %d exchanges for an invalid capability (%v)", n, err)
	}
}

// Two tasks capture concurrently against the same host: no identity crossover.
func TestConcurrentCaptureIsolation(t *testing.T) {
	tf := openCapturingTraffic(t)
	var mu sync.Mutex
	hits := map[string]int{}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		_, _ = w.Write([]byte("body-" + r.URL.Path))
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	tf.SetEgressAllowlist([]string{u.Host}, true)

	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, task := range []int64{801, 802} {
		wg.Add(1)
		go func(task int64) {
			defer wg.Done()
			<-start
			// Identical host, method, path and status for both tasks: only the
			// capture capability can tell them apart.
			resp, err := captureClient(t, tf, task, target.URL+"/same").Get(target.URL + "/same")
			if err != nil {
				t.Errorf("task %d capture: %v", task, err)
				return
			}
			resp.Body.Close()
		}(task)
	}
	close(start)
	wg.Wait()

	installOwnershipLease(tf)
	seenA := searchIDs(t, tf, 801, u.Hostname())
	seenB := searchIDs(t, tf, 802, u.Hostname())
	if seenA.Total != 1 || seenB.Total != 1 {
		t.Fatalf("isolation totals A=%+v B=%+v", seenA, seenB)
	}
	if seenA.Results[0].ID == seenB.Results[0].ID {
		t.Fatalf("both tasks own the same exchange %s", seenA.Results[0].ID)
	}
	if owner, err := tf.captureOwner(seenA.Results[0].ID); err != nil || owner != 801 {
		t.Fatalf("A owner = %d, %v", owner, err)
	}
	if owner, err := tf.captureOwner(seenB.Results[0].ID); err != nil || owner != 802 {
		t.Fatalf("B owner = %d, %v", owner, err)
	}
}

// Capabilities are per task, revocable and never interchangeable.
func TestCaptureCapabilityLifecycle(t *testing.T) {
	tf, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()

	first := tf.ProxyAuthAddrForTask(1)
	again := tf.ProxyAuthAddrForTask(1)
	if first != again {
		t.Fatal("capability must be stable while the task is active")
	}
	other := tf.ProxyAuthAddrForTask(2)
	if first == other {
		t.Fatal("two tasks must not share a capability")
	}
	tok := func(addr string) string {
		u, err := url.Parse(addr)
		if err != nil || u.User == nil {
			t.Fatalf("bad proxy address %q: %v", addr, err)
		}
		pw, _ := u.User.Password()
		return pw
	}
	if task, ok := tf.captureTaskForToken(tok(first)); !ok || task != 1 {
		t.Fatalf("task 1 capability resolved to %d/%v", task, ok)
	}
	if task, ok := tf.captureTaskForToken(tok(other)); !ok || task != 2 {
		t.Fatalf("task 2 capability resolved to %d/%v", task, ok)
	}
	tf.RevokeTaskCaptureToken(1)
	if _, ok := tf.captureTaskForToken(tok(first)); ok {
		t.Fatal("revoked capability still resolves")
	}
	if _, ok := tf.captureTaskForToken(tok(other)); !ok {
		t.Fatal("revoking task 1 invalidated task 2")
	}
	reissued := tf.ProxyAuthAddrForTask(1)
	if tok(reissued) == tok(first) {
		t.Fatal("reissued capability reused the revoked secret")
	}
	// The process token authenticates the proxy but owns nothing.
	if task, ok := tf.captureTaskForToken(tf.proxyToken); !ok || task != 0 {
		t.Fatalf("process token resolved to %d/%v", task, ok)
	}
	if _, ok := tf.captureTaskForToken("not-a-token"); ok {
		t.Fatal("unknown capability accepted")
	}
}

// A capability revoked while a keep-alive proxy connection is open must stop
// being usable on that same connection (Phase 2.2): authorization is resolved
// per request at the proxy gate, not once at connection establishment. This
// supersedes the Gate A attribution-only semantics for live connections -
// historical ownership rows stay untouched either way. This is a capture-path
// test, not a helper check: the third request reuses the first connection.
func TestRevokedCapabilityDoesNotOwnExistingConnection(t *testing.T) {
	tf := openCapturingTraffic(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("KEEPALIVE-BODY"))
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	tf.SetEgressAllowlist([]string{u.Host}, true)

	proxyURL, err := url.Parse(tf.ProxyAuthAddrForTask(1))
	if err != nil || proxyURL.Host == "" {
		t.Fatalf("proxy address for task 1: %v", err)
	}
	var dials atomic.Int32
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return dialer.DialContext(ctx, network, addr)
		},
		MaxIdleConns:        1,
		MaxIdleConnsPerHost: 1,
		IdleConnTimeout:     30 * time.Second,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 15 * time.Second}

	fetch := func(path string) string {
		t.Helper()
		resp, err := client.Get(target.URL + path)
		if err != nil {
			t.Fatalf("GET %s through proxy: %v", path, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		var id string
		if err := tf.DB().QueryRow(`SELECT id FROM exchanges WHERE host=? AND url=? ORDER BY ts DESC, id DESC LIMIT 1`, u.Hostname(), target.URL+path).Scan(&id); err != nil {
			t.Fatalf("captured exchange for %s: %v", path, err)
		}
		return id
	}
	owner := func(id string) int64 {
		t.Helper()
		got, err := tf.captureOwner(id)
		if err != nil {
			t.Fatalf("owner of %s: %v", id, err)
		}
		return got
	}

	first := fetch("/active-1")
	if got := owner(first); got != 1 {
		t.Fatalf("active exchange owner = %d, want 1", got)
	}
	second := fetch("/active-2")
	if got := owner(second); got != 1 {
		t.Fatalf("second active exchange owner = %d, want 1", got)
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("expected one reused proxy connection, dials=%d", got)
	}

	tf.RevokeTaskCaptureToken(1)
	// Ownership already persisted is historical evidence and must not be
	// rewritten by revocation.
	if got := owner(first); got != 1 {
		t.Fatalf("revocation rewrote historical owner: %d", got)
	}
	if got := owner(second); got != 1 {
		t.Fatalf("revocation rewrote second historical owner: %d", got)
	}
	// The revoked capability must not be reusable on the existing connection
	// (or a redial): the proxy gate re-authorizes every request and fails
	// closed, so no new exchange is captured at all.
	resp, err := client.Get(target.URL + "/revoked-3")
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("revoked capability request status = %d, want 407 (or a transport error)", resp.StatusCode)
		}
	}
	var revokedID string
	qerr := tf.DB().QueryRow(`SELECT id FROM exchanges WHERE host=? AND url=? ORDER BY ts DESC, id DESC LIMIT 1`, u.Hostname(), target.URL+"/revoked-3").Scan(&revokedID)
	if !errors.Is(qerr, sql.ErrNoRows) {
		t.Fatalf("revoked capability produced a captured exchange (id=%q err=%v), want none", revokedID, qerr)
	}
}

// Issue and revoke may run concurrently from bundle rebuild, archive/delete and
// request-path capability lookups. A token must never remain resolvable after
// the final revoke, and the two indexes must never disagree.
func TestConcurrentCaptureCapabilityIssueRevoke(t *testing.T) {
	tf, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()

	const taskID = 1
	const iterations = 1500
	var seen sync.Map // token -> struct{}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			addr := tf.ProxyAuthAddrForTask(taskID)
			u, err := url.Parse(addr)
			if err != nil || u.User == nil {
				t.Errorf("issued capability is not a proxy URL: %q (%v)", addr, err)
				return
			}
			tok, _ := u.User.Password()
			if tok == "" {
				t.Error("issued capability has an empty token")
				return
			}
			seen.Store(tok, struct{}{})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			tf.RevokeTaskCaptureToken(taskID)
		}
	}()
	wg.Wait()
	tf.RevokeTaskCaptureToken(taskID)

	seen.Range(func(k, _ any) bool {
		if _, ok := tf.captureTaskForToken(k.(string)); ok {
			t.Fatalf("a revoked token is still authorized: %q", k.(string))
		}
		return true
	})
	if _, ok := tf.captureByTask.Load(taskID); ok {
		t.Fatal("reverse capability index survived final revoke")
	}
	tf.captureTokens.Range(func(k, v any) bool {
		if id, _ := v.(int64); id == taskID {
			t.Fatalf("forward capability index survived final revoke: %q", k.(string))
		}
		return true
	})
}

// A proxy failure must not echo the capability embedded in the proxy URL.
func TestCaptureCredentialNotInProxyError(t *testing.T) {
	tf := openCapturingTraffic(t)
	proxyURL, err := url.Parse(tf.ProxyAuthAddrForTask(1))
	if err != nil || proxyURL.User == nil {
		t.Fatalf("proxy address: %v", err)
	}
	token, _ := proxyURL.User.Password()
	if token == "" {
		t.Fatal("empty capture capability")
	}
	tf.RevokeTaskCaptureToken(1)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   10 * time.Second,
	}
	resp, err := client.Get("http://capture-error.invalid/")
	if resp != nil {
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("status = %d, want 407", resp.StatusCode)
		}
		_ = resp.Body.Close()
	}
	if err != nil && strings.Contains(err.Error(), token) {
		t.Fatalf("proxy error leaked the capability: %v", err)
	}
	var n int
	if err := tf.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("revoked capability recorded %d exchanges (%v)", n, err)
	}
}

// Capture ownership also authorizes the content-addressed blob of the owned
// exchange, and only for the owning task.
func TestCaptureOwnershipAuthorizesBlob(t *testing.T) {
	tf, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()
	content := []byte("OWNED-BLOB-CONTENT")
	hash := writeBlob(t, tf, content)
	seedBlobExchange(t, tf, "owned-blob-ex", "blob.local", hash)
	if _, err := tf.DB().Exec(`INSERT INTO capture_ownership(exchange_id,task_id,captured_at,source) VALUES('owned-blob-ex',42,1,'proxy')`); err != nil {
		t.Fatal(err)
	}
	installOwnershipLease(tf)
	tools := tf.Tools()
	if got, isErr := callTrafficTool(t, tools, "traffic_blob", taskCtx(42), map[string]any{"hash": hash}); isErr || !strings.Contains(got, string(content)) {
		t.Fatalf("owner blob read: err=%v %q", isErr, got)
	}
	if _, isErr := callTrafficTool(t, tools, "traffic_blob", taskCtx(43), map[string]any{"hash": hash}); !isErr {
		t.Fatal("non-owner read an owned blob")
	}
}

// Concurrent writers get distinct ids, and a failed ownership write rolls the
// exchange back instead of leaving an unowned or half-owned row.
func TestConcurrentRecordUniqueIDsAndOwnershipRollback(t *testing.T) {
	tf, err := Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()

	const n = 40
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tf.recordFor(newFlow("cc.local", "GET", fmt.Sprintf("/%d", i), nil, []byte("x")), 900)
		}(i)
	}
	wg.Wait()

	var exchanges, distinct, owned int
	if err := tf.DB().QueryRow(`SELECT COUNT(*), COUNT(DISTINCT id) FROM exchanges`).Scan(&exchanges, &distinct); err != nil {
		t.Fatal(err)
	}
	if exchanges != n || distinct != n {
		t.Fatalf("exchanges=%d distinct=%d, want %d", exchanges, distinct, n)
	}
	if err := tf.DB().QueryRow(`SELECT COUNT(*) FROM capture_ownership WHERE task_id=900`).Scan(&owned); err != nil || owned != n {
		t.Fatalf("owned=%d, %v; want %d", owned, err, n)
	}

	// Failure injection: the ownership insert cannot succeed, so the whole
	// record transaction must roll back.
	before := exchanges
	if _, err := tf.DB().Exec(`ALTER TABLE capture_ownership RENAME TO capture_ownership_hold`); err != nil {
		t.Fatal(err)
	}
	tf.recordFor(newFlow("cc.local", "GET", "/ownership-fails", nil, []byte("x")), 901)
	if _, err := tf.DB().Exec(`ALTER TABLE capture_ownership_hold RENAME TO capture_ownership`); err != nil {
		t.Fatal(err)
	}
	var after int
	if err := tf.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("failed ownership write left the exchange behind: %d → %d", before, after)
	}
}

// Exchange ids are unique even within one second, and a duplicate id can never
// replace an existing exchange (plain INSERT, not INSERT OR REPLACE).
func TestExchangeIdentityCollisionSafety(t *testing.T) {
	now := time.Now()
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id, err := newExchangeID(now, int64(i))
		if err != nil {
			t.Fatal(err)
		}
		if seen[id] {
			t.Fatalf("duplicate exchange id %s", id)
		}
		seen[id] = true
		if !strings.HasPrefix(id, fmt.Sprintf("%d-", now.Unix())) {
			t.Fatalf("id %s lost the unix prefix", id)
		}
	}

	tf, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()
	seedExchange(t, tf, "fixed-id", "id.local", "first", "", "")
	if _, err := tf.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('fixed-id',2,'id.local','GET','/','http://id.local/',200,'text/plain',0,0,'')`); err == nil {
		t.Fatal("duplicate exchange id was silently accepted")
	}
	var url string
	if err := tf.DB().QueryRow(`SELECT url FROM exchanges WHERE id='fixed-id'`).Scan(&url); err != nil || url != "http://id.local/" {
		t.Fatalf("existing exchange changed: %q %v", url, err)
	}

	// Ownership refers to exactly one exchange.
	if _, err := tf.DB().Exec(`INSERT INTO capture_ownership(exchange_id,task_id,captured_at,source) VALUES('fixed-id',1,1,'proxy')`); err != nil {
		t.Fatal(err)
	}
	if _, err := tf.DB().Exec(`INSERT INTO capture_ownership(exchange_id,task_id,captured_at,source) VALUES('fixed-id',2,2,'proxy')`); err == nil {
		t.Fatal("second owner for one exchange was accepted")
	}
}

// Deleting exchanges must also delete their capture ownership rows in the same
// transaction: ownership only authorizes reads of one exchange and is neither
// exported nor restored by archives, so a row for a deleted exchange is stale
// lookup metadata, not historical evidence. Rows for other hosts must survive.
func TestDeletingExchangesRemovesCaptureOwnership(t *testing.T) {
	tf, err := Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()

	seed := func(id, host string, taskID int64) {
		t.Helper()
		if _, err := tf.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`, id, 1, host, "GET", "/", "http://"+host+"/", 200, "text/plain", 0, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := tf.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,'','',NULL,'','',NULL)`, id); err != nil {
			t.Fatal(err)
		}
		if _, err := tf.DB().Exec(`INSERT INTO capture_ownership(exchange_id,task_id,captured_at,source) VALUES(?,?,1,'proxy')`, id, taskID); err != nil {
			t.Fatal(err)
		}
	}
	owners := func(id string) int {
		t.Helper()
		var n int
		if err := tf.DB().QueryRow(`SELECT COUNT(*) FROM capture_ownership WHERE exchange_id=?`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	seed("del-a", "a.local", 11)
	seed("del-b", "a.local", 11)
	seed("keep-c", "c.local", 22)

	if n, err := tf.DeleteHost("a.local"); err != nil || n != 2 {
		t.Fatalf("DeleteHost=(%d,%v), want (2,nil)", n, err)
	}
	if owners("del-a") != 0 || owners("del-b") != 0 {
		t.Fatalf("capture ownership of deleted exchanges survived")
	}
	if owners("keep-c") != 1 {
		t.Fatalf("capture ownership of an unrelated exchange was deleted")
	}

	if _, _, err := tf.DeleteAll(); err != nil {
		t.Fatal(err)
	}
	if owners("keep-c") != 0 {
		t.Fatalf("DeleteAll left capture ownership behind")
	}
}
