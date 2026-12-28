package backup

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/jackc/pgx/v5"
)

// TestPGExportConfiguredDB exports the configured database (read-only
// snapshot) and verifies the archive. Skips cleanly when no database is
// configured; a configured-but-broken database fails (batch-4 pattern).
func TestPGExportConfiguredDB(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	archive := filepath.Join(t.TempDir(), "pg-backup.tar.gz")
	res, err := Create(context.Background(), CreateOptions{
		OutputPath: archive,
		Exporter:   &PG{DSN: dsn},
	})
	if err != nil {
		t.Fatalf("export configured database: %v", err)
	}
	m, err := Verify(archive)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tb := range m.Tables {
		names[tb.Name] = true
	}
	for _, want := range []string{"users", "settings", "tasks", "schema_version", "llm_records", "llm_usage"} {
		if !names[want] {
			t.Errorf("archive missing table %s (has %d tables)", want, len(m.Tables))
		}
	}
	if m.SchemaVersion > db.CurrentSchemaVersion {
		t.Errorf("archive schema_version %d newer than binary %d", m.SchemaVersion, db.CurrentSchemaVersion)
	}
	_ = res
}

// TestPGRestoreRoundTripScratchDB exercises a full export/restore cycle
// against a scratch database named by ARTEX_TEST_RESTORE_DSN. It truncates
// that database's tables (force restore), so it never runs against the
// configured production DSN by accident.
func TestPGRestoreRoundTripScratchDB(t *testing.T) {
	dsn := os.Getenv("ARTEX_TEST_RESTORE_DSN")
	if dsn == "" {
		t.Skip("ARTEX_TEST_RESTORE_DSN not set — skipping destructive restore round-trip")
	}
	ctx := context.Background()
	pg := &PG{DSN: dsn}
	if err := pg.Prepare(ctx); err != nil {
		t.Fatalf("prepare scratch db: %v", err)
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	// Simulate a database the server has started against (schema version
	// recorded by db.Open; Prepare alone deliberately does not write it).
	if _, err := conn.Exec(ctx, `INSERT INTO schema_version(id, version) VALUES (1, $1)
		ON CONFLICT (id) DO UPDATE SET version=EXCLUDED.version`, db.CurrentSchemaVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO settings(key, value) VALUES ('backup_test_marker','present')
		ON CONFLICT (key) DO UPDATE SET value='present'`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO users(username, password_hash, role) VALUES ('backup_test_user','x','viewer')
		ON CONFLICT (lower(username)) DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	var userID int64
	if err := conn.QueryRow(ctx, `SELECT id FROM users WHERE username='backup_test_user'`).Scan(&userID); err != nil {
		t.Fatal(err)
	}

	archive := filepath.Join(t.TempDir(), "scratch.tar.gz")
	if _, err := Create(ctx, CreateOptions{OutputPath: archive, Exporter: pg}); err != nil {
		t.Fatal(err)
	}
	// Destroy the marker state, then force-restore over it.
	if _, err := conn.Exec(ctx, `DELETE FROM settings WHERE key='backup_test_marker'`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `DELETE FROM users WHERE username='backup_test_user'`); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(t.TempDir(), "data")
	if _, err := Restore(ctx, RestoreOptions{
		ArchivePath: archive,
		DataDir:     dataDir,
		Confirm:     true,
		Force:       true,
		Importer:    pg,
	}); err != nil {
		t.Fatal(err)
	}
	var value string
	if err := conn.QueryRow(ctx, `SELECT value FROM settings WHERE key='backup_test_marker'`).Scan(&value); err != nil || value != "present" {
		t.Fatalf("marker after restore = %q, %v", value, err)
	}
	var restoredID int64
	if err := conn.QueryRow(ctx, `SELECT id FROM users WHERE username='backup_test_user'`).Scan(&restoredID); err != nil {
		t.Fatal(err)
	}
	if restoredID != userID {
		t.Fatalf("user id after restore = %d, want %d (ids must round-trip)", restoredID, userID)
	}
	// Sequence state: the next inserted user must not collide with restored ids.
	var nextID int64
	if err := conn.QueryRow(ctx, `INSERT INTO users(username, password_hash, role)
		VALUES ('backup_test_user2','x','viewer') RETURNING id`).Scan(&nextID); err != nil {
		t.Fatalf("insert after restore (sequence state): %v", err)
	}
	if nextID <= userID {
		t.Fatalf("next id %d <= restored id %d", nextID, userID)
	}
	// Schema version record restored and compatible.
	var version int
	if err := conn.QueryRow(ctx, `SELECT version FROM schema_version WHERE id=1`).Scan(&version); err != nil {
		t.Fatalf("schema_version row after restore: %v", err)
	}
	if version > db.CurrentSchemaVersion {
		t.Fatalf("restored schema_version %d > binary %d", version, db.CurrentSchemaVersion)
	}
}
