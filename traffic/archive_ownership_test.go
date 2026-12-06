package traffic

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Gate A 1.6 archive policy: an archive carries exchange content but NOT
// capture ownership. Restored exchanges are unowned and operator-only until a
// trusted citation authorizes them. A tampered manifest cannot mint ownership
// because the importer has no ownership field to read.
func TestArchiveRestoreLeavesExchangesUnowned(t *testing.T) {
	src, err := Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	seedExchange(t, src, "arch-owned", "arch.local", "ARCHIVED-BODY", "", "")
	if _, err := src.DB().Exec(`INSERT INTO capture_ownership(exchange_id,task_id,captured_at,source) VALUES('arch-owned',77,1,'proxy')`); err != nil {
		t.Fatal(err)
	}
	archiveDir := filepath.Join(t.TempDir(), "traffic")
	if _, err := src.ExportHosts([]string{"arch.local"}, archiveDir); err != nil {
		t.Fatal(err)
	}

	// Tamper: try to smuggle ownership fields into the manifest. Unknown JSON
	// fields are ignored by the typed decoder, so they have no effect.
	manifest := filepath.Join(archiveDir, "traffic.json")
	raw, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if ex, ok := doc["exchanges"].([]any); ok && len(ex) > 0 {
		if m, ok := ex[0].(map[string]any); ok {
			m["task_id"] = 77
			m["owner_task_id"] = 77
		}
	}
	tampered, _ := json.Marshal(doc)
	if err := os.WriteFile(manifest, tampered, 0o600); err != nil {
		t.Fatal(err)
	}

	dst, err := Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if _, err := dst.ImportArchive(archiveDir); err != nil {
		t.Fatal(err)
	}
	var owners int
	if err := dst.DB().QueryRow(`SELECT COUNT(*) FROM capture_ownership`).Scan(&owners); err != nil || owners != 0 {
		t.Fatalf("restored ownership rows = %d, %v; want 0", owners, err)
	}
	installOwnershipLease(dst)
	if got := searchIDs(t, dst, 77, "arch.local"); got.Total != 0 {
		t.Fatalf("restored archive visible to a task: %+v", got)
	}
	if body, isErr := callTrafficTool(t, dst.Tools(), "traffic_get", taskCtx(77), map[string]any{"id": "arch-owned"}); !isErr || strings.Contains(body, "ARCHIVED-BODY") {
		t.Fatalf("restored archive readable by a task: err=%v %q", isErr, body)
	}
	// The explicit operator path still sees the restored content.
	dst.SetRawReadAuthz(false)
	if body, isErr := callTrafficTool(t, dst.Tools(), "traffic_get", context.Background(), map[string]any{"id": "arch-owned"}); isErr || !strings.Contains(body, "ARCHIVED-BODY") {
		t.Fatalf("operator restore read: err=%v %q", isErr, body)
	}

	// Re-import is idempotent: existing ids are never replaced.
	if _, err := dst.ImportArchive(archiveDir); err != nil {
		t.Fatal(err)
	}
	var exchanges int
	if err := dst.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE id='arch-owned'`).Scan(&exchanges); err != nil || exchanges != 1 {
		t.Fatalf("duplicate import created %d rows, %v", exchanges, err)
	}
}

// A model-supplied task id argument cannot change the trusted context.
func TestModelSuppliedTaskIDIgnored(t *testing.T) {
	tf, err := Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()
	seedExchange(t, tf, "ctx-owned", "ctx.local", "CTX-BODY", "", "")
	installOwnershipLease(tf)
	// Task 2 is not the owner; the extra argument claims to be task 1.
	got, isErr := callTrafficTool(t, tf.Tools(), "traffic_get", taskCtx(2), map[string]any{"id": "ctx-owned", "task_id": 1, "taskID": "1"})
	if !isErr || strings.Contains(got, "CTX-BODY") {
		t.Fatalf("model-supplied task id changed authorization: err=%v %q", isErr, got)
	}
}
