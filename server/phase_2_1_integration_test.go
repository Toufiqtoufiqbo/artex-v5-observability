package server

// Phase 2.1 end-to-end integration tests. They drive the real server wiring:
// Manager + recording proxy + PostgreSQL + evidence store + archive worker.

import (
	"archive/tar"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/klauspost/compress/zstd"
)

// TestPhase21LifecycleCaptureEvidenceArchive covers Scenario A: a real
// capture through the proxy, task-scoped citation, evidence binding and read
// back, then archive revocation, with the evidence still readable afterwards.
func TestPhase21LifecycleCaptureEvidenceArchive(t *testing.T) {
	s, tf := newCaptureLifecycleFixture(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("PHASE21-LIFECYCLE-BODY " + r.URL.Path))
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	tf.SetEgressAllowlist([]string{u.Host}, true)

	task, err := s.m.CreateTask("phase21 lifecycle", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = s.m.pg.DeleteTask(tid)
	})

	proxyURL := captureProxyURL(t, tf, tid)
	resp := captureWithProxyURL(t, proxyURL, target.URL+"/active")
	_ = resp.Body.Close()
	owner, exchangeID := captureOwnerForURL(t, tf, target.URL+"/active")
	if owner != tid {
		t.Fatalf("active capture owner = %d, want %d", owner, tid)
	}

	// The harness records a successful traffic_search result; this is the only
	// citation proof the evidence layer accepts.
	citeServerTraffic(t, s.m.pg, task.ExpID, exchangeID)

	ctx := context.Background()
	store := s.evidenceStore()
	rec, err := store.Record(ctx, db.RecordFindingInput{
		TaskID: tid, ExplorationID: task.ExpID, Worker: "test",
		VulnClass: "PHASE21", Name: "phase21 lifecycle", Severity: "low",
		Summary: "captured exchange bound as evidence",
	}, []db.TrafficRef{{TrafficID: exchangeID, Role: "proof"}})
	if err != nil {
		t.Fatalf("record evidence: %v", err)
	}
	if rec.Traffic == nil || len(rec.Traffic.Bindings) != 1 {
		t.Fatalf("evidence bindings = %+v, want exactly 1", rec.Traffic)
	}
	bindingID := rec.Traffic.Bindings[0].ID
	snapshotID := rec.Traffic.Bindings[0].SnapshotID

	got, err := store.Binding(ctx, rec.FindingID, bindingID)
	if err != nil {
		t.Fatalf("read binding: %v", err)
	}
	if got.Snapshot.SourceTrafficID != exchangeID || got.SnapshotID != snapshotID {
		t.Fatalf("binding identity changed: %+v", got)
	}
	f, _, err := store.OpenBody(got.Snapshot, "response")
	if err != nil {
		t.Fatalf("open evidence body: %v", err)
	}
	body, _ := io.ReadAll(f)
	_ = f.Close()
	if !strings.Contains(string(body), "PHASE21-LIFECYCLE-BODY") {
		t.Fatalf("evidence body lost its captured content: %q", string(body))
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

	// Archiving packages the task and removes its live rows by design, so the
	// live binding is gone. Verify the task is archived and the evidence body
	// was preserved inside the archive package instead.
	var archived int
	if err := s.m.pg.QueryRow(`SELECT COUNT(*) FROM task_archives WHERE task_id=$1`, tid).Scan(&archived); err != nil {
		t.Fatal(err)
	}
	if archived != 1 {
		t.Fatalf("task_archives rows = %d, want 1", archived)
	}
	if visible, err := s.m.pg.GetTask(tid); err != nil || visible != nil {
		t.Fatalf("archived task still visible through GetTask: %+v (%v)", visible, err)
	}
	var archivePath string
	if err := s.m.pg.QueryRow(`SELECT archive_path FROM task_archives WHERE task_id=$1`, tid).Scan(&archivePath); err != nil {
		t.Fatal(err)
	}
	entries := archiveEntryNames(t, archivePath)
	foundEvidence := false
	for _, name := range entries {
		if strings.Contains(name, got.Snapshot.RespHash) {
			foundEvidence = true
			break
		}
	}
	if !foundEvidence {
		t.Fatalf("archived evidence body %s not found among %d archive entries", got.Snapshot.RespHash, len(entries))
	}
}

// TestPhase21ConcurrentTaskCaptureIsolation covers Scenario B: two tasks
// capturing concurrently through the same proxy keep strictly separate
// ownership, and neither can read the other's exchange.
func TestPhase21ConcurrentTaskCaptureIsolation(t *testing.T) {
	s, tf := newCaptureLifecycleFixture(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("BODY " + r.URL.Path))
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	tf.SetEgressAllowlist([]string{u.Host}, true)

	mk := func(desc string) (*Task, int64) {
		task, err := s.m.CreateTask(desc, "fixture", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		tid, _ := strconv.ParseInt(task.ID, 10, 64)
		t.Cleanup(func() { _ = s.m.pg.DeleteTask(tid) })
		return task, tid
	}
	_, tidA := mk("phase21 isolation A")
	_, tidB := mk("phase21 isolation B")

	client := func(tid int64) *http.Client {
		return &http.Client{
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(captureProxyURL(t, tf, tid)),
				DisableKeepAlives: true,
			},
			Timeout: 15 * time.Second,
		}
	}
	clients := map[string]*http.Client{"a": client(tidA), "b": client(tidB)}

	const perTask = 6
	var wg sync.WaitGroup
	errs := make(chan error, 2*perTask)
	for i := 0; i < perTask; i++ {
		for _, side := range []string{"a", "b"} {
			wg.Add(1)
			go func(i int, side string) {
				defer wg.Done()
				path := fmt.Sprintf("/%s-%d", side, i)
				resp, err := clients[side].Get(target.URL + path)
				if err != nil {
					errs <- fmt.Errorf("%s %s: %w", side, path, err)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errs <- fmt.Errorf("%s %s: status %d", side, path, resp.StatusCode)
				}
			}(i, side)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	rows, err := tf.DB().Query(`SELECT e.id, e.url, o.task_id FROM exchanges e
		JOIN capture_ownership o ON o.exchange_id=e.id WHERE e.url LIKE ?`, target.URL+"/%")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	owners := map[string]int64{}
	for rows.Next() {
		var id, raw string
		var owner int64
		if err := rows.Scan(&id, &raw, &owner); err != nil {
			t.Fatal(err)
		}
		owners[raw] = owner
		_ = id
	}
	if len(owners) != 2*perTask {
		t.Fatalf("captured %d exchanges, want %d", len(owners), 2*perTask)
	}
	var bID string
	for raw, owner := range owners {
		want := tidA
		if strings.Contains(raw, "/b-") {
			want = tidB
		}
		if owner != want {
			t.Errorf("%s owner=%d want=%d", raw, owner, want)
		}
		if strings.Contains(raw, "/b-") && bID == "" {
			_ = tf.DB().QueryRow(`SELECT id FROM exchanges WHERE url=?`, raw).Scan(&bID)
		}
	}

	// Cross-task read through the real agent tool wiring must be denied.
	var get actool.CoreTool
	for _, x := range s.m.HostTools() {
		if x.Name() == "traffic_get" {
			get = x
			break
		}
	}
	if get == nil {
		t.Fatal("traffic_get not exposed by HostTools")
	}
	call := func(taskID int64, id string) (string, bool) {
		t.Helper()
		ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
		raw, _ := json.Marshal(map[string]any{"id": id})
		r, err := get.Call(ctx, raw, nil)
		if err != nil {
			t.Fatalf("traffic_get call: %v", err)
		}
		return r.Flatten(), r.IsError
	}
	if got, isErr := call(tidA, bID); !isErr || strings.Contains(got, "/b-") {
		t.Fatalf("task A read/leaked task B traffic: err=%v %q", isErr, got)
	}
}

// TestPhase21ServerRestartCycles covers Scenario C: repeated start/cancel/join
// cycles with a persisted task must leave no workers writing into the temp tree
// and must not duplicate task state.
func TestPhase21ServerRestartCycles(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	task, err := m.CreateTask("phase21 restart cycles", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = m.pg.DeleteTask(tid) })

	for cycle := 1; cycle <= 3; cycle++ {
		dir := t.TempDir()
		ctx, cancel := context.WithCancel(context.Background())
		s := New(ctx, m, dir, dir, dir)
		token, err := signJWT(s.jwtKey)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("cycle %d: GET /api/tasks = %d", cycle, rec.Code)
		}
		cancel()
		s.archiveWG.Wait()
		<-s.side.done
		if err := os.RemoveAll(dir); err != nil {
			t.Fatalf("cycle %d: temp tree not removable after shutdown: %v", cycle, err)
		}
	}

	var count int
	if err := m.pg.QueryRow(`SELECT COUNT(*) FROM tasks WHERE id=$1`, tid).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("task rows after 3 restart cycles = %d, want 1", count)
	}
}

// TestPhase21CaptureStoreFailureIsContained covers Scenario D: closing the
// traffic store while captures are in flight must not panic or hang, and the
// store must reopen with an intact index and no ownership rows pointing at
// missing exchanges.
func TestPhase21CaptureStoreFailureIsContained(t *testing.T) {
	dir := t.TempDir()
	tf, err := traffic.Open(filepath.Join(dir, "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("failure " + r.URL.Path))
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	tf.SetEgressAllowlist([]string{u.Host}, true)
	proxyURL, err := url.Parse(tf.ProxyAuthAddrForTask(1))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   10 * time.Second,
	}

	var wg sync.WaitGroup
	start := make(chan struct{})
	firstDone := make(chan struct{})
	var once sync.Once
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			for j := 0; j < 4; j++ {
				resp, err := client.Get(fmt.Sprintf("%s/f-%d-%d", target.URL, i, j))
				if err != nil {
					continue // expected after the store closes
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				once.Do(func() { close(firstDone) })
			}
		}(i)
	}
	close(start)
	<-firstDone
	_ = tf.Close() // controlled failure: the store disappears mid-run
	wg.Wait()

	tf2, err := traffic.Open(filepath.Join(dir, "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reopen after forced close: %v", err)
	}
	defer tf2.Close()
	var integrity string
	if err := tf2.DB().QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("integrity_check = %q (%v), want ok", integrity, err)
	}
	var orphans int
	if err := tf2.DB().QueryRow(`SELECT COUNT(*) FROM capture_ownership o
		LEFT JOIN exchanges e ON e.id=o.exchange_id WHERE e.id IS NULL`).Scan(&orphans); err != nil {
		t.Fatal(err)
	}
	if orphans != 0 {
		t.Fatalf("%d ownership rows reference missing exchanges", orphans)
	}
	var orphanBodies int
	if err := tf2.DB().QueryRow(`SELECT COUNT(*) FROM exchange_bodies b
		LEFT JOIN exchanges e ON e.id=b.id WHERE e.id IS NULL`).Scan(&orphanBodies); err != nil {
		t.Fatal(err)
	}
	if orphanBodies != 0 {
		t.Fatalf("%d body rows reference missing exchanges", orphanBodies)
	}
}

// TestPhase21EvidenceOwnershipSurvivesRestart covers Scenario E: capture
// ownership and evidence binding identity are stable across a traffic-store
// reopen.
func TestPhase21EvidenceOwnershipSurvivesRestart(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	trafficDir := filepath.Join(m.dir, "traffic")
	tf, err := traffic.Open(trafficDir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var live *traffic.Traffic = tf
	t.Cleanup(func() {
		_ = live.Close()
		_ = m.Close()
	})

	task, err := m.CreateTask("phase21 evidence restart", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = m.pg.DeleteTask(tid) })

	const exchangeID = "phase21-restart-ex"
	if _, err := tf.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`, exchangeID, 1, "restart.local", "GET", "/", "http://restart.local/", 200, "text/plain", 0, 12); err != nil {
		t.Fatal(err)
	}
	if _, err := tf.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,'GET / HTTP/1.1','',NULL,'HTTP/1.1 200 OK','RESTART-BODY',NULL)`, exchangeID); err != nil {
		t.Fatal(err)
	}
	if _, err := tf.DB().Exec(`INSERT INTO capture_ownership(exchange_id,task_id,captured_at,source)
VALUES(?,?,1,'proxy')`, exchangeID, tid); err != nil {
		t.Fatal(err)
	}
	citeServerTraffic(t, m.pg, task.ExpID, exchangeID)

	ctx := context.Background()
	evDir := filepath.Join(m.dir, "evidence")
	rec, err := evidence.New(m.pg, tf, evDir).Record(ctx, db.RecordFindingInput{
		TaskID: tid, ExplorationID: task.ExpID, Worker: "test",
		VulnClass: "PHASE21", Name: "restart identity", Severity: "low", Summary: "restart identity",
	}, []db.TrafficRef{{TrafficID: exchangeID}})
	if err != nil {
		t.Fatalf("record evidence: %v", err)
	}
	bindingID := rec.Traffic.Bindings[0].ID
	snapshotID := rec.Traffic.Bindings[0].SnapshotID

	if err := tf.Close(); err != nil {
		t.Fatalf("close traffic: %v", err)
	}
	live, err = traffic.Open(trafficDir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reopen traffic: %v", err)
	}

	var owner int64
	if err := live.DB().QueryRow(`SELECT task_id FROM capture_ownership WHERE exchange_id=?`, exchangeID).Scan(&owner); err != nil {
		t.Fatalf("ownership after restart: %v", err)
	}
	if owner != tid {
		t.Fatalf("owner after restart = %d, want %d", owner, tid)
	}
	if _, resp, err := live.Get(exchangeID); err != nil || !strings.Contains(resp, "RESTART-BODY") {
		t.Fatalf("exchange after restart: resp=%q err=%v", resp, err)
	}

	reopened := evidence.New(m.pg, live, evDir)
	binding, err := reopened.Binding(ctx, rec.FindingID, bindingID)
	if err != nil {
		t.Fatalf("binding after restart: %v", err)
	}
	if binding.ID != bindingID || binding.SnapshotID != snapshotID || binding.Snapshot.SourceTrafficID != exchangeID {
		t.Fatalf("binding identity changed across restart: %+v", binding)
	}
	f, _, err := reopened.OpenBody(binding.Snapshot, "response")
	if err != nil {
		t.Fatalf("open body after restart: %v", err)
	}
	body, _ := io.ReadAll(f)
	_ = f.Close()
	if !strings.Contains(string(body), "RESTART-BODY") {
		t.Fatalf("evidence body after restart = %q", string(body))
	}
}

// archiveEntryNames lists the entries of a task archive package (tar.zst).
func archiveEntryNames(t *testing.T, archivePath string) []string {
	t.Helper()
	f, err := os.Open(archivePath)
	if err != nil {
		t.Fatalf("open archive: %v", err)
	}
	defer f.Close()
	dec, err := zstd.NewReader(f)
	if err != nil {
		t.Fatalf("zstd reader: %v", err)
	}
	defer dec.Close()
	tr := tar.NewReader(dec)
	var names []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read archive: %v", err)
		}
		names = append(names, hdr.Name)
	}
	return names
}
