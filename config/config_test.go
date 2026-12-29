package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)

	// no env DSN → built from config file fields
	t.Setenv("ARTEX_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("ARTEX_PG_DSN", "postgres://envwins/x")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file → error (no built-in default)
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

func TestLoadEMalformedConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	t.Setenv("ARTEX_CONFIG", cfgPath)
	t.Setenv("ARTEX_PG_DSN", "")

	// Missing file: zero config, no error; DSN error says "not found".
	if _, err := LoadE(); err != nil {
		t.Fatalf("missing file LoadE: %v", err)
	}

	// Malformed JSON: parse error naming the path, from both LoadE and
	// PostgresDSN (not the misleading "no database config" message).
	os.WriteFile(cfgPath, []byte(`{"database": {"host": "h",}}`), 0o644)
	if _, err := LoadE(); err == nil {
		t.Fatal("malformed config should error")
	}
	if _, _, err := PostgresDSN(); err == nil || !strings.Contains(err.Error(), "parse config") {
		t.Fatalf("PostgresDSN malformed: %v", err)
	}

	// Unknown (typo'd) key is reported instead of silently ignored.
	os.WriteFile(cfgPath, []byte(`{"databse": {"host": "h"}}`), 0o644)
	if _, err := LoadE(); err == nil {
		t.Fatal("unknown key should error")
	}

	// Load() still falls back to zero (defaults) without panicking.
	if got := Load(); got.Database.Host != "" {
		t.Fatalf("Load fallback: %+v", got)
	}
}
