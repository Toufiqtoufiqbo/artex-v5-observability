package server

// Phase 2.1.2 full server-process lifecycle. A child test binary starts the real
// Manager + Server + HTTP handler + background workers, reports readiness, runs a
// real HTTP-driven task archive, then shuts down gracefully. A second fresh child
// process reopens the same database/data directory and verifies the persisted
// state through the HTTP handler.

import (
	"bytes"
	"context"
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
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/traffic"
)

const (
	phase212ServerModeEnv       = "PHASE212_SERVER_MODE"
	phase212ServerDataEnv       = "PHASE212_SERVER_DATA_DIR"
	phase212ServerReadyEnv      = "PHASE212_SERVER_READY"
	phase212ServerStopEnv       = "PHASE212_SERVER_STOP"
	phase212ServerVerifyEnv     = "PHASE212_SERVER_VERIFY"
	phase212ServerVerifyTaskEnv = "PHASE212_SERVER_VERIFY_TASK"
)

type phase212ServerReady struct {
	Addr         string `json:"addr"`
	Token        string `json:"token"`
	TaskID       int64  `json:"task_id"`
	ExchangeID   string `json:"exchange_id"`
	FindingID    int64  `json:"finding_id"`
	BindingID    int64  `json:"binding_id"`
	SnapshotID   string `json:"snapshot_id"`
	ExpectedBody string `json:"expected_body"`
	TaskFileName string `json:"task_file_name"`
	TaskFileBody string `json:"task_file_body"`
}

type phase212ServerVerify struct {
	HandlerOK    bool `json:"handler_ok"`
	ArchiveReady bool `json:"archive_ready"`
	TaskVisible  bool `json:"task_visible"`
	WorkerLive   bool `json:"worker_live"`
}

// TestPhase212ServerProcessAbruptKill kills a real server process at the
// deterministic "package published, DB not completed" checkpoint. Unlike the
// graceful test above, no shutdown code runs in the child: the parent must
// recover from the on-disk and PostgreSQL state the dead process left behind.
func TestPhase212ServerProcessAbruptKill(t *testing.T) {
	dsn := createPhase212ChildDB(t)
	t.Setenv("ARTEX_PG_DSN", dsn)
	dataDir := t.TempDir()

	child := startPhase212ServerChild(t, dsn, dataDir, "abrupt", 0)
	ready := waitPhase212ServerReady(t, child.readyPath, 30*time.Second)
	markerPath := phase212AbruptMarker(dataDir)
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, err := os.Stat(markerPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("abrupt child never reached checkpoint %q\n%s", phase212CheckpointD, child.output.String())
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err := child.cmd.Process.Kill(); err != nil {
		t.Fatalf("kill abrupt server child: %v", err)
	}
	if err := child.cmd.Wait(); err == nil {
		t.Fatal("abrupt server child exited cleanly; forced termination was not exercised")
	}

	m, err := NewManager(dataDir, "")
	if err != nil {
		t.Fatalf("manager after abrupt kill: %v", err)
	}
	archive, err := m.pg.GetTaskArchiveByTask(ready.TaskID)
	if err != nil || archive == nil {
		_ = m.Close()
		t.Fatalf("archive after abrupt kill: %+v (%v)", archive, err)
	}
	if archive.State != db.Archiving {
		_ = m.Close()
		t.Fatalf("archive state after abrupt kill = %q, want %q", archive.State, db.Archiving)
	}
	pkgPath := taskArchivePath(dataDir, archive.ID, strconv.FormatInt(ready.TaskID, 10))
	if _, err := os.Stat(pkgPath); err != nil {
		_ = m.Close()
		t.Fatalf("published package missing after abrupt kill: %v", err)
	}
	tf, err := traffic.Open(filepath.Join(dataDir, "traffic"), "127.0.0.1:0")
	if err != nil {
		_ = m.Close()
		t.Fatalf("traffic reopen after abrupt kill: %v", err)
	}
	m.traffic = tf
	m.trafficOn = true

	// A real Server startup (New) runs the same recovery that a restarted
	// production process would run. The context is cancelled so the archive
	// worker stops after recovery; the retry below is executed explicitly.
	recoveryCtx, recoveryCancel := context.WithCancel(context.Background())
	s := New(recoveryCtx, m, dataDir, dataDir, dataDir)
	recoveryCancel()
	s.Wait()

	archive, err = m.pg.GetTaskArchiveByTask(ready.TaskID)
	if err != nil || archive == nil || archive.State != db.ArchiveFailed {
		_ = m.Close()
		t.Fatalf("archive after abrupt-kill recovery = %+v (%v), want %q", archive, err, db.ArchiveFailed)
	}
	for _, leftover := range []string{
		pkgPath, pkgPath + ".partial",
		filepath.Join(taskArchiveRoot(dataDir), ".staging", strconv.FormatInt(archive.ID, 10)),
	} {
		if _, err := os.Stat(leftover); err == nil {
			_ = m.Close()
			t.Fatalf("abrupt-kill recovery left artifact behind: %s", leftover)
		} else if !os.IsNotExist(err) {
			_ = m.Close()
			t.Fatalf("stat %s: %v", leftover, err)
		}
	}
	if task, err := m.pg.GetTask(ready.TaskID); err != nil || task == nil {
		_ = m.Close()
		t.Fatalf("task lost by abrupt-kill recovery: %+v (%v)", task, err)
	}

	retryCtx, retryCancel := context.WithCancel(context.Background())
	retryServer := &Server{ctx: retryCtx, m: m, engine: NewEngine(m)}
	retryServer.startTaskArchiveWorker()
	retried, err := m.pg.QueueTaskArchive(ready.TaskID)
	if err != nil || retried.ID != archive.ID {
		retryCancel()
		retryServer.archiveWG.Wait()
		_ = m.Close()
		t.Fatalf("retry queue = %+v (%v), want archive %d", retried, err, archive.ID)
	}
	readyArchive := waitPhase212ArchiveReady(t, m.pg, archive.ID, 20*time.Second)
	retryCancel()
	retryServer.archiveWG.Wait()
	meta := phase212ArchiveMeta{
		TaskID: ready.TaskID, ArchiveID: readyArchive.ID, ExchangeID: ready.ExchangeID,
		FindingID: ready.FindingID, BindingID: ready.BindingID, SnapshotID: ready.SnapshotID,
		ExpectedBody: ready.ExpectedBody, TaskFileName: ready.TaskFileName, TaskFileBody: ready.TaskFileBody,
	}
	assertPhase212ArchiveIntegrity(t, readyArchive, meta)
	if task, err := m.pg.GetTask(ready.TaskID); err != nil || task != nil {
		_ = m.Close()
		t.Fatalf("task still hot after abrupt-kill retry: %+v (%v)", task, err)
	}
	var readyRows int
	if err := m.pg.QueryRow(`SELECT COUNT(*) FROM task_archives WHERE task_id=$1 AND state='ready'`, ready.TaskID).Scan(&readyRows); err != nil || readyRows != 1 {
		_ = m.Close()
		t.Fatalf("ready archive rows after abrupt-kill retry = %d (%v), want 1", readyRows, err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("manager close after abrupt-kill test: %v", err)
	}
}

func phase212AbruptMarker(dataDir string) string {
	return filepath.Join(dataDir, "abrupt-checkpoint.txt")
}

func TestPhase212FullServerProcessLifecycle(t *testing.T) {
	dsn := createPhase212ChildDB(t)
	t.Setenv("ARTEX_PG_DSN", dsn)
	dataDir := t.TempDir()

	first := startPhase212ServerChild(t, dsn, dataDir, "main", 0)
	ready := waitPhase212ServerReady(t, first.readyPath, 30*time.Second)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()

	if status, body := phase212HTTP(t, client, http.MethodGet, "http://"+ready.Addr+"/api/health", ready.Token, ""); status != http.StatusOK {
		t.Fatalf("health status=%d body=%s", status, body)
	}
	status, body := phase212HTTP(t, client, http.MethodGet, "http://"+ready.Addr+"/api/tasks", ready.Token, "")
	if status != http.StatusOK || !strings.Contains(string(body), fmt.Sprintf(`"id":"%d"`, ready.TaskID)) {
		t.Fatalf("task list status=%d body=%s", status, body)
	}
	status, body = phase212HTTP(t, client, http.MethodPost, fmt.Sprintf("http://%s/api/tasks/%d/archive", ready.Addr, ready.TaskID), ready.Token, "{}")
	if status != http.StatusAccepted {
		t.Fatalf("archive queue status=%d body=%s", status, body)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		status, body = phase212HTTP(t, client, http.MethodGet,
			fmt.Sprintf("http://%s/api/task-archives?page=1&size=10&q=%d", ready.Addr, ready.TaskID), ready.Token, "")
		if status == http.StatusOK && bytes.Contains(body, []byte(`"state":"ready"`)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("archive did not become ready through the live HTTP handler: status=%d body=%s", status, body)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := os.WriteFile(first.stopPath, []byte("stop"), 0o600); err != nil {
		t.Fatalf("write stop marker: %v", err)
	}
	if err := first.cmd.Wait(); err != nil {
		t.Fatalf("graceful server child exit: %v\n%s", err, first.output.String())
	}
	if _, err := os.Stat(first.stoppedPath); err != nil {
		t.Fatalf("child did not report a joined graceful shutdown: %v", err)
	}

	m, err := NewManager(dataDir, "")
	if err != nil {
		t.Fatalf("parent manager reopen: %v", err)
	}
	archive, err := m.pg.GetTaskArchiveByTask(ready.TaskID)
	if err != nil || archive == nil || archive.State != db.ArchiveReady {
		_ = m.Close()
		t.Fatalf("persisted archive after graceful process exit = %+v (%v)", archive, err)
	}
	meta := phase212ArchiveMeta{
		TaskID: ready.TaskID, ArchiveID: archive.ID, ExchangeID: ready.ExchangeID,
		FindingID: ready.FindingID, BindingID: ready.BindingID, SnapshotID: ready.SnapshotID,
		ExpectedBody: ready.ExpectedBody, TaskFileName: ready.TaskFileName, TaskFileBody: ready.TaskFileBody,
	}
	assertPhase212ArchiveIntegrity(t, archive, meta)
	if task, err := m.pg.GetTask(ready.TaskID); err != nil || task != nil {
		_ = m.Close()
		t.Fatalf("archived task visible after graceful process exit: %+v (%v)", task, err)
	}
	if _, err := os.Stat(filepath.Join(taskArchiveRoot(dataDir), ".staging", strconv.FormatInt(archive.ID, 10))); !os.IsNotExist(err) {
		_ = m.Close()
		t.Fatalf("staging survived graceful shutdown: %v", err)
	}
	_ = m.Close()

	// A fresh full server process must reopen the same store and expose the
	// archived state through its HTTP handler.
	second := startPhase212ServerChild(t, dsn, dataDir, "verify", ready.TaskID)
	verify := waitPhase212ServerVerify(t, second.verifyPath, 30*time.Second)
	if !verify.HandlerOK || !verify.ArchiveReady || verify.TaskVisible || verify.WorkerLive {
		t.Fatalf("fresh server verification = %+v", verify)
	}
	if err := os.WriteFile(second.stopPath, []byte("stop"), 0o600); err != nil {
		t.Fatalf("write second stop marker: %v", err)
	}
	if err := second.cmd.Wait(); err != nil {
		t.Fatalf("fresh server child exit: %v\n%s", err, second.output.String())
	}
}

func phase212HTTP(t *testing.T, client *http.Client, method, target, token, body string) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, target, reader)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, target, err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

type phase212ServerChild struct {
	cmd         *exec.Cmd
	readyPath   string
	stopPath    string
	stoppedPath string
	verifyPath  string
	output      *bytes.Buffer
}

func startPhase212ServerChild(t *testing.T, dsn, dataDir, mode string, verifyTask int64) *phase212ServerChild {
	t.Helper()
	readyPath := filepath.Join(dataDir, "ready-"+mode+".json")
	stopPath := filepath.Join(dataDir, "stop-"+mode+".txt")
	stoppedPath := filepath.Join(dataDir, "stopped-"+mode+".txt")
	verifyPath := filepath.Join(dataDir, "verify-"+mode+".json")
	cmd := exec.Command(os.Args[0], "-test.run=^TestPhase212ServerProcessChild$", "-test.v")
	env := make([]string, 0, len(os.Environ())+7)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "ARTEX_PG_DSN=") || strings.HasPrefix(entry, "PHASE212_") {
			continue
		}
		env = append(env, entry)
	}
	cmd.Env = append(env,
		"ARTEX_PG_DSN="+dsn,
		phase212ServerModeEnv+"="+mode,
		phase212ServerDataEnv+"="+dataDir,
		phase212ServerReadyEnv+"="+readyPath,
		phase212ServerStopEnv+"="+stopPath,
		phase212ServerVerifyEnv+"="+verifyPath,
		fmt.Sprintf("%s=%d", phase212ServerVerifyTaskEnv, verifyTask),
	)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatalf("start server child: %v", err)
	}
	child := &phase212ServerChild{cmd: cmd, readyPath: readyPath, stopPath: stopPath, stoppedPath: stoppedPath, verifyPath: verifyPath, output: &output}
	t.Cleanup(func() {
		if cmd.Process != nil && cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})
	return child
}

func waitPhase212ServerReady(t *testing.T, path string, timeout time.Duration) phase212ServerReady {
	t.Helper()
	var ready phase212ServerReady
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil && json.Unmarshal(raw, &ready) == nil && ready.Addr != "" {
			return ready
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("server child readiness file %s not produced within %s", path, timeout)
	return ready
}

func waitPhase212ServerVerify(t *testing.T, path string, timeout time.Duration) phase212ServerVerify {
	t.Helper()
	var verify phase212ServerVerify
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil && json.Unmarshal(raw, &verify) == nil && verify.HandlerOK {
			return verify
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("fresh server verification file %s not produced within %s", path, timeout)
	return verify
}

// TestPhase212ServerProcessChild is the subprocess half of the full lifecycle
// test. mode=main creates and archives a task; mode=verify reopens and checks it.
func TestPhase212ServerProcessChild(t *testing.T) {
	mode := os.Getenv(phase212ServerModeEnv)
	if mode == "" {
		t.Skip("subprocess helper only")
	}
	dataDir := os.Getenv(phase212ServerDataEnv)
	readyPath := os.Getenv(phase212ServerReadyEnv)
	stopPath := os.Getenv(phase212ServerStopEnv)
	verifyPath := os.Getenv(phase212ServerVerifyEnv)
	if dataDir == "" || readyPath == "" || stopPath == "" || verifyPath == "" {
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
	m.trafficOn = true

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, dataDir, dataDir, dataDir)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		_ = m.Close()
		t.Fatalf("child HTTP listener: %v", err)
	}
	httpSrv := &http.Server{Handler: s.Handler()}
	go func() { _ = httpSrv.Serve(ln) }()
	shutdown := func() {
		shutdownCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		_ = httpSrv.Shutdown(shutdownCtx)
		stop()
		cancel()
		s.Wait()
		_ = m.Close()
	}

	if mode == "main" || mode == "abrupt" {
		const marker = "PHASE212-SERVER"
		expectedBody := marker + "-BODY"
		taskFileBody := marker + "-FILE"
		taskFileName := "artifact.txt"
		target := httptestHandlerBody(expectedBody)
		defer target.Close()
		u, _ := url.Parse(target.URL)
		tf.SetEgressAllowlist([]string{u.Host}, true)
		go func() { _ = tf.Start() }()

		task, err := m.CreateTask(marker, "full server lifecycle", nil, 0, 0)
		if err != nil {
			shutdown()
			t.Fatalf("child task: %v", err)
		}
		tid, _ := strconv.ParseInt(task.ID, 10, 64)
		taskDir := filepath.Join(dataDir, "tasks", task.ID, "workspace")
		if err := os.MkdirAll(taskDir, 0o755); err != nil {
			shutdown()
			t.Fatalf("task workspace: %v", err)
		}
		if err := os.WriteFile(filepath.Join(taskDir, taskFileName), []byte(taskFileBody), 0o600); err != nil {
			shutdown()
			t.Fatalf("task file: %v", err)
		}
		if _, err := m.assets.UpsertIP(db.UpsertIPReq{IP: "127.0.0.1", TaskID: tid}); err != nil {
			shutdown()
			t.Fatalf("link captured IP asset: %v", err)
		}
		proxyURL := captureProxyURL(t, tf, tid)
		resp := captureWithProxyURL(t, proxyURL, target.URL+"/phase212")
		_ = resp.Body.Close()
		owner, exchangeID := captureOwnerForURL(t, tf, target.URL+"/phase212")
		if owner != tid {
			shutdown()
			t.Fatalf("child capture owner = %d, want %d", owner, tid)
		}
		citeServerTraffic(t, m.pg, task.ExpID, exchangeID)
		rec, err := evidence.New(m.pg, tf, filepath.Join(dataDir, "evidence")).Record(context.Background(), db.RecordFindingInput{
			TaskID: tid, ExplorationID: task.ExpID, Worker: "test",
			VulnClass: "PHASE212", Name: "server lifecycle", Severity: "low", Summary: "server lifecycle",
		}, []db.TrafficRef{{TrafficID: exchangeID}})
		if err != nil {
			shutdown()
			t.Fatalf("child evidence: %v", err)
		}
		if err := m.pg.SetPaused(tid, true); err != nil {
			shutdown()
			t.Fatalf("pause task: %v", err)
		}
		ready := phase212ServerReady{
			Addr: ln.Addr().String(), Token: mustPhase212Token(t, s),
			TaskID: tid, ExchangeID: exchangeID, FindingID: rec.FindingID,
			BindingID: rec.Traffic.Bindings[0].ID, SnapshotID: rec.Traffic.Bindings[0].SnapshotID,
			ExpectedBody: expectedBody, TaskFileName: taskFileName, TaskFileBody: taskFileBody,
		}
		raw, _ := json.Marshal(ready)
		if err := os.WriteFile(readyPath, raw, 0o600); err != nil {
			shutdown()
			t.Fatalf("write ready file: %v", err)
		}
		if mode == "abrupt" {
			// The hook blocks with the package already published but the archive
			// still in "archiving". The parent kills this process here, so none of
			// the defers in archiveTask or the server shutdown path can run.
			taskArchiveCheckpointHook = func(point string) error {
				if point != phase212CheckpointD {
					return nil
				}
				if err := os.WriteFile(phase212AbruptMarker(dataDir), []byte(point), 0o600); err != nil {
					return err
				}
				select {}
			}
			if _, err := m.pg.QueueTaskArchive(tid); err != nil {
				shutdown()
				t.Fatalf("queue archive for abrupt kill: %v", err)
			}
			s.notifyTaskArchiveWorker()
			select {}
		}
		if !waitPhase212Stop(stopPath, 90*time.Second) {
			shutdown()
			t.Fatal("parent did not request shutdown")
		}
		shutdown()
		if err := os.WriteFile(filepath.Join(filepath.Dir(stopPath), "stopped-"+mode+".txt"), []byte("joined"), 0o600); err != nil {
			t.Logf("write stopped marker: %v", err)
		}
		return
	}

	if mode == "verify" {
		tidRaw := os.Getenv(phase212ServerVerifyTaskEnv)
		tid, _ := strconv.ParseInt(tidRaw, 10, 64)
		if tid <= 0 {
			shutdown()
			t.Fatal("missing verify task id")
		}
		token := mustPhase212Token(t, s)
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
		defer client.CloseIdleConnections()
		healthStatus, _ := phase212HTTP(t, client, http.MethodGet, "http://"+ln.Addr().String()+"/api/health", token, "")
		archivesStatus, archivesBody := phase212HTTP(t, client, http.MethodGet,
			fmt.Sprintf("http://%s/api/task-archives?page=1&size=10&q=%d", ln.Addr().String(), tid), token, "")
		tasksStatus, tasksBody := phase212HTTP(t, client, http.MethodGet, "http://"+ln.Addr().String()+"/api/tasks", token, "")
		archive, err := m.pg.GetTaskArchiveByTask(tid)
		if err != nil {
			shutdown()
			t.Fatalf("verify archive row: %v", err)
		}
		verify := phase212ServerVerify{
			HandlerOK:    healthStatus == http.StatusOK && archivesStatus == http.StatusOK && tasksStatus == http.StatusOK,
			ArchiveReady: archive != nil && archive.State == db.ArchiveReady && bytes.Contains(archivesBody, []byte(`"state":"ready"`)),
			TaskVisible:  bytes.Contains(tasksBody, []byte(fmt.Sprintf(`"id":"%d"`, tid))),
			WorkerLive:   s.engine.Started(strconv.FormatInt(tid, 10)),
		}
		raw, _ := json.Marshal(verify)
		if err := os.WriteFile(verifyPath, raw, 0o600); err != nil {
			shutdown()
			t.Fatalf("write verify file: %v", err)
		}
		if !waitPhase212Stop(stopPath, 90*time.Second) {
			shutdown()
			t.Fatal("parent did not request second shutdown")
		}
		shutdown()
		return
	}
	shutdown()
	t.Fatalf("unknown child mode %q", mode)
}

func mustPhase212Token(t *testing.T, s *Server) string {
	t.Helper()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign child JWT: %v", err)
	}
	return token
}

func waitPhase212Stop(path string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func httptestHandlerBody(body string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
}
