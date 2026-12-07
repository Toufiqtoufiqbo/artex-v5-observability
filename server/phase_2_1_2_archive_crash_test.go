package server

// Phase 2.1.2 archive crash-consistency tests. A child test process runs the
// real archive pipeline and exits abruptly at a named checkpoint (no defers, no
// cleanup), then the parent restarts the real startup recovery against the same
// PostgreSQL database and data directory.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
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
	phase212CrashEnv    = "PHASE212_ARCHIVE_CRASH"
	phase212DataDirEnv  = "PHASE212_ARCHIVE_DATA_DIR"
	phase212CrashAtEnv  = "PHASE212_ARCHIVE_CRASH_AT"
	phase212MetaEnv     = "PHASE212_ARCHIVE_META"
	phase212CrashExit   = 17
	phase212CheckpointA = "archive_staging"
	phase212CheckpointB = "archive_partial_written"
	phase212CheckpointC = "archive_published"
	phase212CheckpointD = "archive_published_before_db"
)

type phase212ArchiveMeta struct {
	TaskID       int64  `json:"task_id"`
	ArchiveID    int64  `json:"archive_id"`
	ExchangeID   string `json:"exchange_id"`
	FindingID    int64  `json:"finding_id"`
	BindingID    int64  `json:"binding_id"`
	SnapshotID   string `json:"snapshot_id"`
	ExpectedBody string `json:"expected_body"`
	TaskFileName string `json:"task_file_name"`
	TaskFileBody string `json:"task_file_body"`
}

// TestPhase212ArchiveCrashConsistency interrupts the archive pipeline at four
// deterministic points and restarts the real server recovery.
func TestPhase212ArchiveCrashConsistency(t *testing.T) {
	for _, tc := range []struct {
		name       string
		checkpoint string
	}{
		{"staging-before-complete", phase212CheckpointA},
		{"partial-written-before-publish", phase212CheckpointB},
		{"staging-to-publication", phase212CheckpointC},
		{"published-before-db-complete", phase212CheckpointD},
	} {
		t.Run(tc.name, func(t *testing.T) {
			childDSN := createPhase212ChildDB(t)
			t.Setenv("ARTEX_PG_DSN", childDSN)

			dataDir := t.TempDir()
			metaPath := filepath.Join(dataDir, "child-meta.json")
			markerPath := filepath.Join(dataDir, "checkpoint.txt")

			cmd := exec.Command(os.Args[0], "-test.run=^TestPhase212ArchiveCrashChild$", "-test.v")
			cmd.Env = phase212ChildEnv(childDSN, dataDir, tc.checkpoint, metaPath)
			out, runErr := cmd.CombinedOutput()
			if runErr == nil {
				t.Fatalf("child completed without an abrupt checkpoint exit:\n%s", out)
			}
			exit, ok := runErr.(*exec.ExitError)
			if !ok || exit.ExitCode() != phase212CrashExit {
				t.Fatalf("child exit = %v, want %d:\n%s", runErr, phase212CrashExit, out)
			}
			rawMeta, err := os.ReadFile(metaPath)
			if err != nil {
				t.Fatalf("child metadata: %v\n%s", err, out)
			}
			var meta phase212ArchiveMeta
			if err := json.Unmarshal(rawMeta, &meta); err != nil {
				t.Fatalf("child metadata json: %v", err)
			}
			marker, err := os.ReadFile(markerPath)
			if err != nil || string(marker) != tc.checkpoint {
				t.Fatalf("checkpoint marker = %q (%v), want %q", marker, err, tc.checkpoint)
			}

			pkgPath := taskArchivePath(dataDir, meta.ArchiveID, strconv.FormatInt(meta.TaskID, 10))
			stagingRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", strconv.FormatInt(meta.ArchiveID, 10))
			if _, err := os.Stat(stagingRoot); err != nil {
				t.Fatalf("staging root missing before recovery: %v", err)
			}
			switch tc.checkpoint {
			case phase212CheckpointB:
				if _, err := os.Stat(pkgPath + ".partial"); err != nil {
					t.Fatalf("partial package missing before recovery: %v", err)
				}
			case phase212CheckpointC, phase212CheckpointD:
				if _, err := os.Stat(pkgPath); err != nil {
					t.Fatalf("published package missing before recovery: %v", err)
				}
			}

			// Real manager reopen + real server startup recovery.
			m, err := NewManager(dataDir, "")
			if err != nil {
				t.Fatalf("manager reopen: %v", err)
			}
			t.Cleanup(func() { _ = m.Close() })
			tf, err := traffic.Open(filepath.Join(dataDir, "traffic"), "127.0.0.1:0")
			if err != nil {
				t.Fatalf("traffic reopen: %v", err)
			}
			m.traffic = tf
			m.trafficOn = true

			archive, err := m.pg.GetTaskArchive(meta.ArchiveID)
			if err != nil {
				t.Fatalf("archive row after crash: %v", err)
			}
			if archive == nil || archive.State != db.Archiving {
				t.Fatalf("archive state before recovery = %+v, want archiving", archive)
			}

			recoveryCtx, recoveryCancel := context.WithCancel(context.Background())
			recoveryServer := &Server{ctx: recoveryCtx, m: m, engine: NewEngine(m)}
			recoveryServer.startTaskArchiveWorker()
			recoveryCancel()
			recoveryServer.archiveWG.Wait()

			archive, err = m.pg.GetTaskArchive(meta.ArchiveID)
			if err != nil || archive == nil {
				t.Fatalf("archive row after recovery: %+v (%v)", archive, err)
			}
			if archive.State != db.ArchiveFailed {
				t.Fatalf("archive state after recovery = %q, want %q", archive.State, db.ArchiveFailed)
			}
			for _, leftover := range []string{stagingRoot, pkgPath, pkgPath + ".partial"} {
				if _, err := os.Stat(leftover); err == nil {
					t.Fatalf("recovery left archive artifact behind: %s", leftover)
				} else if !os.IsNotExist(err) {
					t.Fatalf("stat %s: %v", leftover, err)
				}
			}
			taskFilePath := filepath.Join(dataDir, "tasks", strconv.FormatInt(meta.TaskID, 10), "workspace", meta.TaskFileName)
			if body, err := os.ReadFile(taskFilePath); err != nil || string(body) != meta.TaskFileBody {
				t.Fatalf("staged task file was not restored by recovery: %q (%v)", body, err)
			}
			var readyRows int
			if err := m.pg.QueryRow(`SELECT COUNT(*) FROM task_archives WHERE task_id=$1 AND state='ready'`, meta.TaskID).Scan(&readyRows); err != nil {
				t.Fatal(err)
			}
			if readyRows != 0 {
				t.Fatalf("recovery falsely marked %d archive(s) ready", readyRows)
			}

			// Manual retry must succeed on the recovered staging tree.
			retried, err := m.pg.QueueTaskArchive(meta.TaskID)
			if err != nil {
				t.Fatalf("retry queue: %v", err)
			}
			if retried.ID != meta.ArchiveID {
				t.Fatalf("retry reused id %d, want %d", retried.ID, meta.ArchiveID)
			}
			retryCtx, retryCancel := context.WithCancel(context.Background())
			retryServer := &Server{ctx: retryCtx, m: m, engine: NewEngine(m)}
			retryServer.startTaskArchiveWorker()
			ready := waitPhase212ArchiveReady(t, m.pg, meta.ArchiveID, 20*time.Second)
			retryCancel()
			retryServer.archiveWG.Wait()

			if ready == nil || ready.State != db.ArchiveReady {
				t.Fatalf("archive after retry = %+v", ready)
			}
			if ready.ArchivePath == "" || ready.SHA256 == "" {
				t.Fatalf("archive path/checksum not recorded: %+v", ready)
			}
			if filepath.Clean(ready.ArchivePath) != filepath.Clean(pkgPath) {
				t.Fatalf("archive path = %s, want %s", ready.ArchivePath, pkgPath)
			}
			assertPhase212ArchiveIntegrity(t, ready, meta)
			if err := m.pg.QueryRow(`SELECT COUNT(*) FROM task_archives WHERE task_id=$1 AND state='ready'`, meta.TaskID).Scan(&readyRows); err != nil || readyRows != 1 {
				t.Fatalf("ready archive rows = %d (%v), want 1", readyRows, err)
			}
			matches, err := filepath.Glob(filepath.Join(taskArchiveRoot(dataDir), fmt.Sprintf("task-%d-%d.tar.zst", meta.TaskID, meta.ArchiveID)))
			if err != nil || len(matches) != 1 {
				t.Fatalf("archive package copies = %v (%v), want exactly one", matches, err)
			}
			if _, err := os.Stat(filepath.Join(taskArchiveRoot(dataDir), ".staging", strconv.FormatInt(meta.ArchiveID, 10))); !os.IsNotExist(err) {
				t.Fatalf("staging root survived successful retry: %v", err)
			}
			if task, err := m.pg.GetTask(meta.TaskID); err != nil || task != nil {
				t.Fatalf("archived task still hot after retry: %+v (%v)", task, err)
			}
		})
	}
}

func waitPhase212ArchiveReady(t *testing.T, pg *db.DB, archiveID int64, timeout time.Duration) *db.TaskArchive {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		item, err := pg.GetTaskArchive(archiveID)
		if err != nil {
			t.Fatalf("poll archive: %v", err)
		}
		if item != nil && item.State == db.ArchiveReady {
			return item
		}
		if item != nil && item.State == db.ArchiveFailed {
			t.Fatalf("archive retry failed: %s", item.Error)
		}
		time.Sleep(25 * time.Millisecond)
	}
	item, _ := pg.GetTaskArchive(archiveID)
	t.Fatalf("archive %d did not become ready within %s: %+v", archiveID, timeout, item)
	return nil
}

func assertPhase212ArchiveIntegrity(t *testing.T, archive *db.TaskArchive, meta phase212ArchiveMeta) {
	t.Helper()
	f, err := os.Open(archive.ArchivePath)
	if err != nil {
		t.Fatalf("open archive: %v", err)
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		_ = f.Close()
		t.Fatalf("hash archive: %v", err)
	}
	_ = f.Close()
	if got := hex.EncodeToString(hasher.Sum(nil)); got != strings.ToLower(archive.SHA256) {
		t.Fatalf("archive sha256 = %s, want %s", got, archive.SHA256)
	}
	dest := t.TempDir()
	if err := extractTaskArchivePackage(archive.ArchivePath, archive.SHA256, dest); err != nil {
		t.Fatalf("extract archive: %v", err)
	}
	manifestRaw, err := os.ReadFile(filepath.Join(dest, "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var manifest db.TaskArchiveSnapshot
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatalf("manifest json: %v", err)
	}
	if manifest.TaskID != meta.TaskID || manifest.DataCounts["traffic"] < 1 {
		t.Fatalf("manifest task/traffic counts = %+v", manifest)
	}
	if len(manifest.Hosts) == 0 {
		t.Fatal("manifest has no captured host")
	}

	taskFile := filepath.Join(dest, "files", "tasks", strconv.FormatInt(meta.TaskID, 10), "workspace", meta.TaskFileName)
	if body, err := os.ReadFile(taskFile); err != nil || !bytes.Equal(body, []byte(meta.TaskFileBody)) {
		t.Fatalf("task file bytes = %q (%v), want %q", body, err, meta.TaskFileBody)
	}
	if !phase212TreeContainsExact(t, filepath.Join(dest, "evidence"), []byte(meta.ExpectedBody)) {
		t.Fatalf("extracted evidence tree does not contain the exact expected payload bytes")
	}
	trafficManifest, err := os.ReadFile(filepath.Join(dest, "traffic", "traffic.json"))
	if err != nil {
		t.Fatalf("traffic manifest: %v", err)
	}
	var exported struct {
		Exchanges []struct {
			ID       string `json:"id"`
			URL      string `json:"url"`
			RespBody []byte `json:"resp_body"`
			RespBlob string `json:"resp_blob"`
		} `json:"exchanges"`
	}
	if err := json.Unmarshal(trafficManifest, &exported); err != nil {
		t.Fatalf("traffic manifest json: %v", err)
	}
	foundExchange := false
	for _, exchange := range exported.Exchanges {
		if exchange.ID != meta.ExchangeID {
			continue
		}
		foundExchange = true
		if !strings.Contains(exchange.URL, "/phase212") {
			t.Fatalf("archived exchange url = %q", exchange.URL)
		}
		body := exchange.RespBody
		if len(body) == 0 && exchange.RespBlob != "" {
			body, err = os.ReadFile(filepath.Join(dest, "traffic", "blobs", exchange.RespBlob+".bin"))
			if err != nil {
				t.Fatalf("archived traffic blob %s: %v", exchange.RespBlob, err)
			}
		}
		if !bytes.Equal(body, []byte(meta.ExpectedBody)) {
			t.Fatalf("archived traffic response body = %q, want %q", body, meta.ExpectedBody)
		}
	}
	if !foundExchange {
		t.Fatalf("archived traffic manifest does not contain exchange %s", meta.ExchangeID)
	}
}

func phase212TreeContainsExact(t *testing.T, root string, want []byte) bool {
	t.Helper()
	found := false
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if found || entry.IsDir() {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Equal(raw, want) {
			found = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return found
}

// TestPhase212ArchiveCrashChild is the subprocess half of the crash tests.
func TestPhase212ArchiveCrashChild(t *testing.T) {
	if os.Getenv(phase212CrashEnv) != "1" {
		t.Skip("subprocess helper only")
	}
	dataDir := os.Getenv(phase212DataDirEnv)
	crashAt := os.Getenv(phase212CrashAtEnv)
	metaPath := os.Getenv(phase212MetaEnv)
	if dataDir == "" || crashAt == "" || metaPath == "" {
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

	const marker = "PHASE212-ARCHIVE"
	expectedBody := marker + "-EVIDENCE-BODY"
	taskFileBody := marker + "-TASK-FILE"
	taskFileName := "artifact.txt"
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(expectedBody))
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	tf.SetEgressAllowlist([]string{u.Host}, true)
	go func() { _ = tf.Start() }()

	task, err := m.CreateTask(marker, "archive crash consistency", nil, 0, 0)
	if err != nil {
		t.Fatalf("child task: %v", err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	taskDir := filepath.Join(dataDir, "tasks", task.ID, "workspace")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatalf("task workspace: %v", err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, taskFileName), []byte(taskFileBody), 0o600); err != nil {
		t.Fatalf("task file: %v", err)
	}
	// Archive host selection is asset-driven; link the captured loopback host so
	// the package includes the traffic store (and not just evidence snapshots).
	if _, err := m.assets.UpsertIP(db.UpsertIPReq{IP: "127.0.0.1", TaskID: tid}); err != nil {
		t.Fatalf("link captured IP asset: %v", err)
	}
	proxyURL := captureProxyURL(t, tf, tid)
	resp := captureWithProxyURL(t, proxyURL, target.URL+"/phase212")
	_ = resp.Body.Close()
	owner, exchangeID := captureOwnerForURL(t, tf, target.URL+"/phase212")
	if owner != tid {
		t.Fatalf("child capture owner = %d, want %d", owner, tid)
	}
	citeServerTraffic(t, m.pg, task.ExpID, exchangeID)
	rec, err := evidence.New(m.pg, tf, filepath.Join(dataDir, "evidence")).Record(context.Background(), db.RecordFindingInput{
		TaskID: tid, ExplorationID: task.ExpID, Worker: "test",
		VulnClass: "PHASE212", Name: "archive crash", Severity: "low", Summary: "archive crash",
	}, []db.TrafficRef{{TrafficID: exchangeID}})
	if err != nil {
		t.Fatalf("child evidence: %v", err)
	}
	if err := m.pg.SetPaused(tid, true); err != nil {
		t.Fatalf("pause task: %v", err)
	}
	archive, err := m.pg.QueueTaskArchive(tid)
	if err != nil {
		t.Fatalf("queue archive: %v", err)
	}
	meta := phase212ArchiveMeta{
		TaskID: tid, ArchiveID: archive.ID, ExchangeID: exchangeID,
		FindingID: rec.FindingID, BindingID: rec.Traffic.Bindings[0].ID,
		SnapshotID:   rec.Traffic.Bindings[0].SnapshotID,
		ExpectedBody: expectedBody, TaskFileName: taskFileName, TaskFileBody: taskFileBody,
	}
	rawMeta, _ := json.Marshal(meta)
	if err := os.WriteFile(metaPath, rawMeta, 0o600); err != nil {
		t.Fatalf("child metadata write: %v", err)
	}

	taskArchiveCheckpointHook = func(point string) error {
		if point != crashAt {
			return nil
		}
		_ = os.WriteFile(filepath.Join(dataDir, "checkpoint.txt"), []byte(point), 0o600)
		os.Exit(phase212CrashExit)
		return nil
	}
	s := &Server{ctx: context.Background(), m: m, engine: NewEngine(m)}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("child archive job: %v", err)
	}
	t.Fatalf("child archive completed without reaching checkpoint %q", crashAt)
}

func phase212ChildEnv(dsn, dataDir, crashAt, metaPath string) []string {
	env := make([]string, 0, len(os.Environ())+5)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "ARTEX_PG_DSN=") || strings.HasPrefix(entry, "PHASE212_") {
			continue
		}
		env = append(env, entry)
	}
	return append(env,
		"ARTEX_PG_DSN="+dsn,
		phase212CrashEnv+"=1",
		phase212DataDirEnv+"="+dataDir,
		phase212CrashAtEnv+"="+crashAt,
		phase212MetaEnv+"="+metaPath,
	)
}

func createPhase212ChildDB(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("needs ARTEX_PG_DSN")
	}
	u, err := url.Parse(dsn)
	if err != nil || u.Host == "" || u.Path == "" {
		t.Fatalf("unparseable ARTEX_PG_DSN: %v", err)
	}
	base := strings.TrimPrefix(u.Path, "/")
	name := fmt.Sprintf("%s_p212_%d", base, time.Now().UnixNano()%1e9)
	if len(name) > 60 {
		name = name[:60]
	}
	admin := *u
	admin.Path = "/postgres"
	adm, err := sql.Open("pgx", admin.String())
	if err != nil {
		t.Fatalf("open admin database: %v", err)
	}
	if _, err := adm.Exec(`CREATE DATABASE "` + name + `"`); err != nil {
		_ = adm.Close()
		t.Fatalf("create child database %s: %v", name, err)
	}
	t.Cleanup(func() {
		_, _ = adm.Exec(`DROP DATABASE IF EXISTS "` + name + `" WITH (FORCE)`)
		_ = adm.Close()
	})
	child := *u
	child.Path = "/" + name
	return child.String()
}

// phase212NewManager keeps a missing local PostgreSQL an explicit skip, but a
// configured ARTEX_PG_DSN that cannot be opened is a failure: CI must never
// report these crash/worker tests as passing when they silently skipped.
func phase212NewManager(t *testing.T, dataDir string) *Manager {
	t.Helper()
	m, err := NewManager(dataDir, "")
	if err != nil {
		if os.Getenv("ARTEX_PG_DSN") == "" {
			t.Skipf("postgres unavailable (%v) - skipping", err)
		}
		t.Fatalf("ARTEX_PG_DSN is set but postgres is unavailable: %v", err)
	}
	return m
}
