package server

// Phase 2.1.2 negative archive-integrity checks: a missing, truncated or
// corrupted package must never be accepted as a complete archive.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestPhase212ArchiveIntegrityNegativeCases(t *testing.T) {
	payload := t.TempDir()
	if err := os.WriteFile(filepath.Join(payload, "artifact.txt"), []byte("PHASE212-NEGATIVE-BODY"), 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot := &db.TaskArchiveSnapshot{
		FormatVersion: 3,
		TaskID:        212,
		Tables:        map[string]json.RawMessage{"tasks": json.RawMessage(`[]`)},
		DataCounts:    map[string]int64{"tasks": 1},
	}
	base := t.TempDir()
	packagePath := filepath.Join(base, "task-212-1.tar.zst")
	_, _, checksum, err := writeTaskArchivePackage(packagePath, payload, snapshot)
	if err != nil {
		t.Fatalf("build package fixture: %v", err)
	}
	raw, err := os.ReadFile(packagePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 64 {
		t.Fatalf("package fixture too small: %d bytes", len(raw))
	}

	t.Run("missing", func(t *testing.T) {
		if err := extractTaskArchivePackage(filepath.Join(base, "missing.tar.zst"), checksum, t.TempDir()); err == nil {
			t.Fatal("missing package was accepted")
		}
	})
	t.Run("truncated", func(t *testing.T) {
		truncated := filepath.Join(base, "truncated.tar.zst")
		if err := os.WriteFile(truncated, raw[:len(raw)/2], 0o600); err != nil {
			t.Fatal(err)
		}
		if err := extractTaskArchivePackage(truncated, checksum, t.TempDir()); err == nil {
			t.Fatal("truncated package was accepted")
		}
	})
	t.Run("corrupt", func(t *testing.T) {
		corrupt := append([]byte(nil), raw...)
		corrupt[len(corrupt)-1] ^= 0xff
		corruptPath := filepath.Join(base, "corrupt.tar.zst")
		if err := os.WriteFile(corruptPath, corrupt, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := extractTaskArchivePackage(corruptPath, checksum, t.TempDir()); err == nil {
			t.Fatal("corrupted package was accepted")
		}
	})
	t.Run("empty", func(t *testing.T) {
		empty := filepath.Join(base, "empty.tar.zst")
		if err := os.WriteFile(empty, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := extractTaskArchivePackage(empty, checksum, t.TempDir()); err == nil {
			t.Fatal("empty package was accepted")
		}
	})
}
