package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

// newCaptureLifecycleFixture starts a real recording proxy backed by the
// manager, with the archive worker stopped so the test controls job execution.
func newCaptureLifecycleFixture(t *testing.T) (*Server, *traffic.Traffic) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	tf, err := traffic.Open(filepath.Join(m.dir, "traffic"), "127.0.0.1:0")
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	m.traffic = tf
	// Flip the in-memory toggle only. SetTrafficEnabled persists a global
	// setting and rewrites the seeded browser-MCP row, which would leak into
	// other tests sharing this PostgreSQL database.
	m.mu.Lock()
	m.trafficOn = true
	m.mu.Unlock()
	t.Cleanup(func() {
		// Leave the shared test database in its default capture-off state.
		_ = m.SetTrafficEnabled(false)
		_ = tf.Close()
		_ = m.Close()
	})
	go func() { _ = tf.Start() }()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.archiveWG.Wait()
	<-s.side.done
	s.ctx = context.Background()
	return s, tf
}

func captureProxyURL(t *testing.T, tf *traffic.Traffic, taskID int64) *url.URL {
	t.Helper()
	proxyURL, err := url.Parse(tf.ProxyAuthAddrForTask(taskID))
	if err != nil || proxyURL.Host == "" {
		t.Fatalf("proxy address for task %d: %v", taskID, err)
	}
	return proxyURL
}

func captureWithProxyURL(t *testing.T, proxyURL *url.URL, target string) *http.Response {
	t.Helper()
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   15 * time.Second,
	}
	resp, err := client.Get(target)
	if err != nil {
		t.Fatalf("GET through capture proxy: %v", err)
	}
	return resp
}

func captureOwnerForURL(t *testing.T, tf *traffic.Traffic, target string) (int64, string) {
	t.Helper()
	var owner int64
	var id string
	err := tf.DB().QueryRow(`SELECT e.id, o.task_id FROM exchanges e
		JOIN capture_ownership o ON o.exchange_id=e.id
		WHERE e.url=? ORDER BY e.ts DESC, e.id DESC LIMIT 1`, target).Scan(&id, &owner)
	if err != nil {
		t.Fatalf("capture ownership for %s: %v", target, err)
	}
	return owner, id
}

func countExchangesForURL(t *testing.T, tf *traffic.Traffic, target string) int {
	t.Helper()
	var n int
	if err := tf.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE url=?`, target).Scan(&n); err != nil {
		t.Fatalf("count exchanges for %s: %v", target, err)
	}
	return n
}

func assertCapabilityRejected(t *testing.T, tf *traffic.Traffic, proxyURL *url.URL, target string) {
	t.Helper()
	resp := captureWithProxyURL(t, proxyURL, target)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("revoked capability status = %d, want 407", resp.StatusCode)
	}
	if n := countExchangesForURL(t, tf, target); n != 0 {
		t.Fatalf("revoked capability recorded %d exchanges", n)
	}
	var owners int
	if err := tf.DB().QueryRow(`SELECT COUNT(*) FROM capture_ownership o
		JOIN exchanges e ON e.id=o.exchange_id WHERE e.url=?`, target).Scan(&owners); err != nil {
		t.Fatalf("ownership count for %s: %v", target, err)
	}
	if owners != 0 {
		t.Fatalf("revoked capability owned %d exchanges", owners)
	}
}

// Archiving a task must revoke its capture capability at the real proxy gate,
// so a credential left in a stale worker environment cannot keep owning new
// traffic for the archived task id.
func TestArchiveRevokesCaptureCapabilityAtProxy(t *testing.T) {
	s, tf := newCaptureLifecycleFixture(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ARCHIVE-LIFECYCLE"))
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	tf.SetEgressAllowlist([]string{u.Host}, true)

	task, err := s.m.CreateTask("archive capture lifecycle", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() {
		_, _ = s.m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = s.m.pg.DeleteTask(tid)
	}()

	proxyURL := captureProxyURL(t, tf, tid)
	resp := captureWithProxyURL(t, proxyURL, target.URL+"/active")
	_ = resp.Body.Close()
	if owner, _ := captureOwnerForURL(t, tf, target.URL+"/active"); owner != tid {
		t.Fatalf("active capture owner = %d, want %d", owner, tid)
	}

	if err := s.m.SetTaskPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.QueueTaskArchive(tid); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("run archive job: %v", err)
	}
	assertCapabilityRejected(t, tf, proxyURL, target.URL+"/after-archive")
}

// Deleting a task through the real API handler must revoke its capability too.
func TestDeleteRevokesCaptureCapabilityAtProxy(t *testing.T) {
	s, tf := newCaptureLifecycleFixture(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("DELETE-LIFECYCLE"))
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	tf.SetEgressAllowlist([]string{u.Host}, true)

	task, err := s.m.CreateTask("delete capture lifecycle", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() {
		_ = s.m.pg.DeleteTask(tid)
	}()

	proxyURL := captureProxyURL(t, tf, tid)
	resp := captureWithProxyURL(t, proxyURL, target.URL+"/active")
	_ = resp.Body.Close()
	if owner, _ := captureOwnerForURL(t, tf, target.URL+"/active"); owner != tid {
		t.Fatalf("active capture owner = %d, want %d", owner, tid)
	}

	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodDelete, "/api/tasks/"+task.ID, strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	assertCapabilityRejected(t, tf, proxyURL, target.URL+"/after-delete")
}
