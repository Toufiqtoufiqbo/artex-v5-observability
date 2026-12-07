package server

// Phase 2.1 end-to-end integration tests. They drive the real server wiring:
// Manager + recording proxy + PostgreSQL + evidence store + archive worker.

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/klauspost/compress/zstd"
)

// phase21NewManager keeps a missing local PostgreSQL an explicit skip, but a
// configured ARTEX_PG_DSN that cannot be opened is a failure: the Phase 2.1
// PostgreSQL-backed tests must never report success after silently skipping in
// CI.
func phase21NewManager(t *testing.T, dataDir, proxyAddr string) *Manager {
	t.Helper()
	m, err := NewManager(dataDir, proxyAddr)
	if err != nil {
		if os.Getenv("ARTEX_PG_DSN") == "" {
			t.Skipf("postgres unavailable (%v) - skipping", err)
		}
		t.Fatalf("ARTEX_PG_DSN is set but postgres is unavailable: %v", err)
	}
	return m
}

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
	// The archived payload itself must be intact: read the entry whose name
	// carries the snapshot hash, require the exact captured body and a matching
	// SHA-256. A missing, truncated or corrupted entry fails here.
	entryName, archivedBody := archiveEntry(t, archivePath, got.Snapshot.RespHash)
	expectedBody := "PHASE21-LIFECYCLE-BODY /active"
	if string(archivedBody) != expectedBody {
		t.Fatalf("archived entry %s body = %q, want %q", entryName, string(archivedBody), expectedBody)
	}
	sum := sha256.Sum256(archivedBody)
	if hex.EncodeToString(sum[:]) != got.Snapshot.RespHash {
		t.Fatalf("archived entry %s sha256 = %s, want %s", entryName, hex.EncodeToString(sum[:]), got.Snapshot.RespHash)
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

// TestPhase21ServerReconstructionCycles covers Scenario C: repeated start/cancel/join
// cycles with a persisted task must leave no workers writing into the temp tree
// and must not duplicate task state.
func TestPhase21ServerReconstructionCycles(t *testing.T) {
	m := phase21NewManager(t, t.TempDir(), "")
	t.Cleanup(func() { _ = m.Close() })

	task, err := m.CreateTask("phase21 reconstruction cycles", "fixture", nil, 0, 0)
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
		t.Fatalf("task rows after 3 reconstruction cycles = %d, want 1", count)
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
	// Deterministic barrier: the target handler holds every request until
	// release. Once at least 3 requests are parked there, the proxy has 3
	// captures in flight (requests forwarded, responses not yet recorded), so
	// closing the store at that point is guaranteed to hit active operations.
	const wantInFlight = 3
	const total = 8
	inFlight := make(chan struct{}, total)
	release := make(chan struct{})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inFlight <- struct{}{}
		<-release
		_, _ = w.Write([]byte("failure " + r.URL.Path))
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	tf.SetEgressAllowlist([]string{u.Host}, true)
	go func() { _ = tf.Start() }()
	proxyURL, err := url.Parse(tf.ProxyAuthAddrForTask(1))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   15 * time.Second,
	}

	var wg sync.WaitGroup
	var delivered atomic.Int32
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, err := client.Get(fmt.Sprintf("%s/f-%d", target.URL, i))
			if err != nil {
				return // connection errors are possible once the store closes
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			delivered.Add(1)
		}(i)
	}
	for i := 0; i < wantInFlight; i++ {
		select {
		case <-inFlight:
		case <-time.After(20 * time.Second):
			t.Fatalf("only %d requests reached the target; capture barrier not established", i)
		}
	}

	closeErr := tf.Close() // controlled failure while captures are active
	t.Logf("traffic.Close() returned: %v", closeErr)
	close(release)

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("requests did not finish within 60s after the store closed (hang)")
	}
	if delivered.Load() == 0 {
		t.Fatal("no response was delivered to any client; cannot prove the capture failure")
	}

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
	// Every target handler was parked until after the store closed, so no
	// response could have been persisted: any recorded exchange would mean the
	// injection did not hit an active capture.
	var recorded int
	if err := tf2.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&recorded); err != nil {
		t.Fatal(err)
	}
	if recorded != 0 {
		t.Fatalf("recorded %d exchanges after closing mid-flight, want 0", recorded)
	}
}

// TestPhase21EvidenceOwnershipSurvivesStoreReopen covers Scenario E: capture
// ownership and evidence binding identity are stable across a traffic-store
// reopen.
func TestPhase21EvidenceOwnershipSurvivesStoreReopen(t *testing.T) {
	m := phase21NewManager(t, t.TempDir(), "")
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
		t.Fatalf("binding identity changed across store reopen: %+v", binding)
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
// archiveEntry returns the name and content of the first entry whose name
// contains needle. It fails the test when the entry is absent or unreadable, so
// a missing or truncated payload cannot silently pass.
func archiveEntry(t *testing.T, archivePath, needle string) (string, []byte) {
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
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read archive: %v", err)
		}
		if strings.Contains(hdr.Name, needle) {
			data, err := io.ReadAll(tr)
			if err != nil {
				t.Fatalf("read archive entry %s: %v", hdr.Name, err)
			}
			return hdr.Name, data
		}
	}
	t.Fatalf("archive entry containing %q not found in %s", needle, archivePath)
	return "", nil
}

// TestPhase21ManagerAndStoresReopenRecoversState closes the Manager (and its
// PostgreSQL pool and traffic store), then reopens everything against the same
// database and data directory. It is a full in-process reconstruction of the
// application state, not a process restart (that is covered by
// TestPhase21ProcessRestartRecoversState).
func TestPhase21ManagerAndStoresReopenRecoversState(t *testing.T) {
	dataDir := t.TempDir()
	m := phase21NewManager(t, dataDir, "")
	trafficDir := filepath.Join(dataDir, "traffic")
	tf, err := traffic.Open(trafficDir, "127.0.0.1:0")
	if err != nil {
		_ = m.Close()
		t.Fatal(err)
	}
	m.traffic = tf
	m.mu.Lock()
	m.trafficOn = true
	m.mu.Unlock()

	const expectedBody = "PHASE21-REOPEN-BODY /persisted"
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("PHASE21-REOPEN-BODY " + r.URL.Path))
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	tf.SetEgressAllowlist([]string{u.Host}, true)
	go func() { _ = tf.Start() }()

	task, err := m.CreateTask("phase21 manager reopen", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)

	proxyURL := captureProxyURL(t, tf, tid)
	resp := captureWithProxyURL(t, proxyURL, target.URL+"/persisted")
	_ = resp.Body.Close()
	owner, exchangeID := captureOwnerForURL(t, tf, target.URL+"/persisted")
	if owner != tid {
		t.Fatalf("capture owner = %d, want %d", owner, tid)
	}
	citeServerTraffic(t, m.pg, task.ExpID, exchangeID)

	evDir := filepath.Join(dataDir, "evidence")
	ctx := context.Background()
	rec, err := evidence.New(m.pg, tf, evDir).Record(ctx, db.RecordFindingInput{
		TaskID: tid, ExplorationID: task.ExpID, Worker: "test",
		VulnClass: "PHASE21", Name: "reopen", Severity: "low", Summary: "reopen",
	}, []db.TrafficRef{{TrafficID: exchangeID}})
	if err != nil {
		t.Fatalf("record evidence: %v", err)
	}
	bindingID := rec.Traffic.Bindings[0].ID
	snapshotID := rec.Traffic.Bindings[0].SnapshotID

	// Full shutdown: traffic store and PostgreSQL pool.
	if err := m.Close(); err != nil {
		t.Fatalf("manager close: %v", err)
	}

	// Reconstruct from the same persistent locations.
	m2, err := NewManager(dataDir, "")
	if err != nil {
		t.Fatalf("manager reopen: %v", err)
	}
	t.Cleanup(func() { _ = m2.Close() })
	tf2, err := traffic.Open(trafficDir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("traffic reopen: %v", err)
	}
	t.Cleanup(func() { _ = tf2.Close() })
	t.Cleanup(func() { _ = m2.pg.DeleteTask(tid) })

	gotTask, err := m2.pg.GetTask(tid)
	if err != nil || gotTask == nil {
		t.Fatalf("task lost after reopen: %+v (%v)", gotTask, err)
	}
	var taskRows int
	if err := m2.pg.QueryRow(`SELECT COUNT(*) FROM tasks WHERE id=$1`, tid).Scan(&taskRows); err != nil || taskRows != 1 {
		t.Fatalf("task rows after reopen = %d (%v), want 1", taskRows, err)
	}
	var ownerRows int
	if err := tf2.DB().QueryRow(`SELECT COUNT(*) FROM capture_ownership WHERE exchange_id=? AND task_id=?`, exchangeID, tid).Scan(&ownerRows); err != nil || ownerRows != 1 {
		t.Fatalf("ownership rows after reopen = %d (%v), want 1", ownerRows, err)
	}
	if _, body, err := tf2.Get(exchangeID); err != nil || !strings.Contains(body, expectedBody) {
		t.Fatalf("exchange body after reopen: %q (%v)", body, err)
	}
	reopened := evidence.New(m2.pg, tf2, evDir)
	binding, err := reopened.Binding(ctx, rec.FindingID, bindingID)
	if err != nil {
		t.Fatalf("binding after reopen: %v", err)
	}
	if binding.ID != bindingID || binding.SnapshotID != snapshotID || binding.Snapshot.SourceTrafficID != exchangeID {
		t.Fatalf("binding identity changed after reopen: %+v", binding)
	}
	f, _, err := reopened.OpenBody(binding.Snapshot, "response")
	if err != nil {
		t.Fatalf("open body after reopen: %v", err)
	}
	body, _ := io.ReadAll(f)
	_ = f.Close()
	if string(body) != expectedBody {
		t.Fatalf("evidence body after reopen = %q, want %q", string(body), expectedBody)
	}
}

// TestPhase21ProxyStartupFailureIsClean pins the behavior when the public proxy
// port is already taken: traffic.Open must fail, a later open must still work,
// and a Manager that could not open the store must not report traffic as active.
func TestPhase21ProxyStartupFailureIsClean(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := occupied.Addr().String()

	if _, err := traffic.Open(t.TempDir(), addr); err == nil {
		_ = occupied.Close()
		t.Fatalf("traffic.Open succeeded on occupied address %s", addr)
	} else {
		t.Logf("traffic.Open on occupied %s: %v", addr, err)
	}

	m, err := NewManager(t.TempDir(), addr)
	if err != nil {
		_ = occupied.Close()
		t.Fatalf("NewManager with occupied proxy address: %v", err)
	}
	if m.traffic != nil {
		_ = m.Close()
		_ = occupied.Close()
		t.Fatal("traffic store is active despite the bind failure")
	}
	// The persisted preference may be off in this shared test database; force
	// it on in memory so the bind-failure state must distinguish requested from
	// effective capture. This is the regression guard for the 2.1.2 fix: the
	// old TrafficEnabled returned the preference even with no proxy/store.
	m.mu.Lock()
	m.trafficOn = true
	m.mu.Unlock()
	if m.TrafficEnabled() {
		_ = m.Close()
		_ = occupied.Close()
		t.Fatal("Manager reports traffic enabled with no traffic store")
	}
	if !m.TrafficCaptureRequested() {
		_ = m.Close()
		_ = occupied.Close()
		t.Fatal("forced capture preference was not reported as requested")
	}
	if degraded, detail := m.TrafficCaptureDegraded(); !degraded || detail == "" {
		_ = m.Close()
		_ = occupied.Close()
		t.Fatalf("degraded = %v detail = %q, want true with the startup error", degraded, detail)
	}
	if err := m.SetTrafficEnabled(true); err == nil {
		_ = m.Close()
		_ = occupied.Close()
		t.Fatal("enabling capture succeeded without a traffic store")
	}
	if _, err := m.CreateTask("startup failure", "still usable", nil, 0, 0); err != nil {
		_ = m.Close()
		_ = occupied.Close()
		t.Fatalf("task creation after proxy bind failure: %v", err)
	}
	_ = m.Close()
	if err := occupied.Close(); err != nil {
		t.Fatalf("release occupied port: %v", err)
	}

	tf, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fresh open after failed open: %v", err)
	}
	if err := tf.Close(); err != nil {
		t.Fatalf("close fresh store: %v", err)
	}
}

// tcpFaultProxy forwards TCP to target and can sever every live connection on
// demand, for deterministic database-connection-loss injection.
type tcpFaultProxy struct {
	ln     net.Listener
	target string
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
}

func newTCPFaultProxy(t *testing.T, target string) *tcpFaultProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &tcpFaultProxy{ln: ln, target: target, conns: map[net.Conn]struct{}{}}
	go p.accept()
	t.Cleanup(func() {
		p.closeAll()
		_ = ln.Close()
	})
	return p
}

func (p *tcpFaultProxy) addr() string { return p.ln.Addr().String() }

func (p *tcpFaultProxy) accept() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		up, err := net.Dial("tcp", p.target)
		if err != nil {
			_ = c.Close()
			continue
		}
		p.track(c)
		p.track(up)
		go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
		go func() { _, _ = io.Copy(c, up); _ = c.Close() }()
	}
}

func (p *tcpFaultProxy) track(c net.Conn) {
	p.mu.Lock()
	p.conns[c] = struct{}{}
	p.mu.Unlock()
}

func (p *tcpFaultProxy) closeAll() {
	p.mu.Lock()
	conns := make([]net.Conn, 0, len(p.conns))
	for c := range p.conns {
		conns = append(conns, c)
	}
	p.conns = map[net.Conn]struct{}{}
	p.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// TestPhase21PostgresConnectionLossRollsBack severs the database connection
// while an uncommitted transaction is open, through a loopback TCP fault proxy
// (the real PostgreSQL server is never touched). The commit must fail, no
// partial row may persist, and reconnecting must work.
func TestPhase21PostgresConnectionLossRollsBack(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("needs ARTEX_PG_DSN")
	}
	u, err := url.Parse(dsn)
	if err != nil || u.Host == "" {
		t.Fatalf("unparseable ARTEX_PG_DSN: %v", err)
	}
	proxy := newTCPFaultProxy(t, u.Host)
	faulty := *u
	faulty.Host = proxy.addr()
	faultyDSN := faulty.String()

	d, err := db.Open(faultyDSN)
	if err != nil {
		t.Fatalf("open through fault proxy: %v", err)
	}
	defer d.Close()

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("phase21-connloss-%d", time.Now().UnixNano())
	if _, err := tx.Exec(`INSERT INTO companies(name,nkey) VALUES($1,$1)`, name); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	proxy.closeAll() // deterministic connection loss with the transaction open
	commitErr := tx.Commit()
	if commitErr == nil {
		t.Fatal("commit succeeded after the database connection was severed")
	}
	t.Logf("commit after connection loss: %v", commitErr)

	d2, err := db.Open(faultyDSN)
	if err != nil {
		t.Fatalf("reconnect through fault proxy: %v", err)
	}
	defer d2.Close()
	var n int
	if err := d2.QueryRow(`SELECT COUNT(*) FROM companies WHERE name=$1`, name).Scan(&n); err != nil {
		t.Fatalf("read after reconnect: %v", err)
	}
	if n != 0 {
		t.Fatalf("partial transaction persisted %d rows after connection loss", n)
	}
}

// TestPhase21ProcessRestartRecoversState runs the state-creating part in a real
// child process (this test binary re-executed), lets it exit, and then verifies
// the persisted state from the parent. This is an actual process termination
// and recovery, unlike the in-process reconstruction tests above.
func TestPhase21ProcessRestartRecoversState(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("needs ARTEX_PG_DSN")
	}
	u, err := url.Parse(dsn)
	if err != nil || u.Path == "" {
		t.Fatalf("unparseable ARTEX_PG_DSN: %v", err)
	}
	baseDB := strings.TrimPrefix(u.Path, "/")
	childDB := fmt.Sprintf("%s_child_%d", baseDB, time.Now().UnixNano()%1e9)
	if len(childDB) > 60 {
		childDB = childDB[:60]
	}
	admin := *u
	admin.Path = "/postgres"
	adm, err := sql.Open("pgx", admin.String())
	if err != nil {
		t.Fatal(err)
	}
	defer adm.Close()
	if _, err := adm.Exec(`CREATE DATABASE "` + childDB + `"`); err != nil {
		t.Fatalf("cannot create child database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = adm.Exec(`DROP DATABASE IF EXISTS "` + childDB + `" WITH (FORCE)`)
	})
	child := *u
	child.Path = "/" + childDB

	dataDir := t.TempDir()
	marker := fmt.Sprintf("phase21-proc-%d", time.Now().UnixNano())
	var env []string
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "ARTEX_PG_DSN=") || strings.HasPrefix(e, "PHASE21_") {
			continue
		}
		env = append(env, e)
	}
	env = append(env,
		"ARTEX_PG_DSN="+child.String(),
		"PHASE21_CHILD=1",
		"PHASE21_DATA_DIR="+dataDir,
		"PHASE21_MARKER="+marker,
	)
	cmd := exec.Command(os.Args[0], "-test.run=^TestPhase21ProcessChild$", "-test.v")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child process failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "PHASE21_CHILD_OK") {
		t.Fatalf("child did not report success:\n%s", out)
	}

	raw, err := os.ReadFile(filepath.Join(dataDir, "child.json"))
	if err != nil {
		t.Fatalf("child metadata: %v", err)
	}
	var meta struct {
		TaskID     int64  `json:"task_id"`
		Exchange   string `json:"exchange"`
		FindingID  int64  `json:"finding_id"`
		BindingID  int64  `json:"binding_id"`
		SnapshotID string `json:"snapshot_id"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatalf("child metadata json: %v", err)
	}

	d, err := db.Open(child.String())
	if err != nil {
		t.Fatalf("reopen child database: %v", err)
	}
	defer d.Close()
	task, err := d.GetTask(meta.TaskID)
	if err != nil || task == nil {
		t.Fatalf("task lost after process restart: %+v (%v)", task, err)
	}
	var taskRows int
	if err := d.QueryRow(`SELECT COUNT(*) FROM tasks WHERE id=$1`, meta.TaskID).Scan(&taskRows); err != nil || taskRows != 1 {
		t.Fatalf("task rows after process restart = %d (%v), want 1", taskRows, err)
	}
	tf, err := traffic.Open(filepath.Join(dataDir, "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("traffic reopen after process restart: %v", err)
	}
	defer tf.Close()
	var owner int64
	if err := tf.DB().QueryRow(`SELECT task_id FROM capture_ownership WHERE exchange_id=?`, meta.Exchange).Scan(&owner); err != nil || owner != meta.TaskID {
		t.Fatalf("ownership after process restart = %d (%v), want %d", owner, err, meta.TaskID)
	}
	if _, body, err := tf.Get(meta.Exchange); err != nil || !strings.Contains(body, "PHASE21-PROC-BODY") {
		t.Fatalf("exchange body after process restart: %q (%v)", body, err)
	}
	store := evidence.New(d, tf, filepath.Join(dataDir, "evidence"))
	binding, err := store.Binding(context.Background(), meta.FindingID, meta.BindingID)
	if err != nil {
		t.Fatalf("binding after process restart: %v", err)
	}
	if binding.SnapshotID != meta.SnapshotID || binding.Snapshot.SourceTrafficID != meta.Exchange {
		t.Fatalf("binding identity changed across process restart: %+v", binding)
	}
	f, _, err := store.OpenBody(binding.Snapshot, "response")
	if err != nil {
		t.Fatalf("open evidence body after process restart: %v", err)
	}
	body, _ := io.ReadAll(f)
	_ = f.Close()
	if !strings.Contains(string(body), "PHASE21-PROC-BODY") {
		t.Fatalf("evidence body after process restart = %q", string(body))
	}
}

// TestPhase21ProcessChild is the subprocess half of
// TestPhase21ProcessRestartRecoversState. It is skipped unless re-executed by
// the parent with PHASE21_CHILD=1.
func TestPhase21ProcessChild(t *testing.T) {
	if os.Getenv("PHASE21_CHILD") != "1" {
		t.Skip("subprocess helper; run only as a child of TestPhase21ProcessRestartRecoversState")
	}
	dataDir := os.Getenv("PHASE21_DATA_DIR")
	marker := os.Getenv("PHASE21_MARKER")
	if dataDir == "" || marker == "" {
		t.Fatal("child environment is incomplete")
	}
	m, err := NewManager(dataDir, "")
	if err != nil {
		t.Fatalf("child manager: %v", err)
	}
	tf, err := traffic.Open(filepath.Join(dataDir, "traffic"), "127.0.0.1:0")
	if err != nil {
		_ = m.Close()
		t.Fatalf("child traffic: %v", err)
	}
	m.traffic = tf

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("PHASE21-PROC-BODY " + r.URL.Path))
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	tf.SetEgressAllowlist([]string{u.Host}, true)
	go func() { _ = tf.Start() }()

	task, err := m.CreateTask(marker, "child process", nil, 0, 0)
	if err != nil {
		t.Fatalf("child task: %v", err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	proxyURL := captureProxyURL(t, tf, tid)
	resp := captureWithProxyURL(t, proxyURL, target.URL+"/child")
	_ = resp.Body.Close()
	owner, exchangeID := captureOwnerForURL(t, tf, target.URL+"/child")
	if owner != tid {
		t.Fatalf("child capture owner = %d, want %d", owner, tid)
	}
	citeServerTraffic(t, m.pg, task.ExpID, exchangeID)
	rec, err := evidence.New(m.pg, tf, filepath.Join(dataDir, "evidence")).Record(context.Background(), db.RecordFindingInput{
		TaskID: tid, ExplorationID: task.ExpID, Worker: "test",
		VulnClass: "PHASE21", Name: "process child", Severity: "low", Summary: "process child",
	}, []db.TrafficRef{{TrafficID: exchangeID}})
	if err != nil {
		t.Fatalf("child evidence: %v", err)
	}
	meta, _ := json.Marshal(map[string]any{
		"task_id":     tid,
		"exchange":    exchangeID,
		"finding_id":  rec.FindingID,
		"binding_id":  rec.Traffic.Bindings[0].ID,
		"snapshot_id": rec.Traffic.Bindings[0].SnapshotID,
	})
	if err := os.WriteFile(filepath.Join(dataDir, "child.json"), meta, 0o600); err != nil {
		t.Fatalf("child metadata write: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("child manager close: %v", err)
	}
	fmt.Println("PHASE21_CHILD_OK")
}
