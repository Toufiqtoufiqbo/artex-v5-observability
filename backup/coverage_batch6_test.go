package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Batch 6 coverage additions for the pure/temp-dir backup paths that the
// round-trip tests do not reach (pg.go still needs a scratch Postgres).

func validManifest() *Manifest {
	return &Manifest{
		FormatVersion: FormatVersion,
		SchemaVersion: 1,
		Tables: []TableEntry{
			{Name: "users", Entry: "db/users.copy", Columns: []string{"id", "name"}, Rows: 1, Size: 3, SHA256: "aa"},
		},
	}
}

func entriesFor(m *Manifest) map[string]scannedEntry {
	out := map[string]scannedEntry{manifestEntry: {size: 1, sha256: "mm"}}
	for _, t := range m.Tables {
		out[t.Entry] = scannedEntry{size: t.Size, sha256: t.SHA256}
	}
	for _, f := range m.Files {
		if !f.Dir {
			out[f.Entry] = scannedEntry{size: f.Size, sha256: f.SHA256}
		}
	}
	return out
}

func TestValidateManifestRejects(t *testing.T) {
	if err := validateManifest(validManifest(), entriesFor(validManifest())); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(m *Manifest)
	}{
		{"wrong format version", func(m *Manifest) { m.FormatVersion = FormatVersion + 1 }},
		{"negative schema version", func(m *Manifest) { m.SchemaVersion = -1 }},
		{"unsafe table name", func(m *Manifest) { m.Tables[0].Name = "users; DROP TABLE x" }},
		{"wrong table entry", func(m *Manifest) { m.Tables[0].Entry = "db/other.copy" }},
		{"no columns", func(m *Manifest) { m.Tables[0].Columns = nil }},
		{"unsafe column", func(m *Manifest) { m.Tables[0].Columns = []string{"id", "x y"} }},
		{"duplicate column", func(m *Manifest) { m.Tables[0].Columns = []string{"id", "id"} }},
		{"negative rows", func(m *Manifest) { m.Tables[0].Rows = -1 }},
		{"unsafe sequence", func(m *Manifest) { m.Sequences = []SequenceEntry{{Name: "seq;--"}} }},
		{"unknown file kind", func(m *Manifest) {
			m.Files = []FileEntry{{Entry: "data/x", Kind: "bogus", Size: 1, SHA256: "bb"}}
		}},
		{"kind/entry mismatch", func(m *Manifest) {
			m.Files = []FileEntry{{Entry: "data/jwt.key", Kind: "jwt_key", Size: 1, SHA256: "bb"}}
		}},
		{"dir of wrong kind", func(m *Manifest) {
			m.Files = []FileEntry{{Entry: "secrets/jwt.key", Kind: "jwt_key", Dir: true}}
		}},
		{"duplicate entry", func(m *Manifest) {
			m.Files = []FileEntry{{Entry: "db/users.copy", Kind: "data", Size: 3, SHA256: "aa"}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := validManifest()
			tc.mutate(m)
			if err := validateManifest(m, entriesFor(m)); err == nil {
				t.Fatalf("validateManifest accepted %s", tc.name)
			}
		})
	}
	// Archive entry not listed in the manifest.
	m := validManifest()
	entries := entriesFor(m)
	entries["data/extra"] = scannedEntry{size: 1, sha256: "cc"}
	if err := validateManifest(m, entries); err == nil {
		t.Fatal("unlisted archive entry accepted")
	}
	// Checksum mismatch.
	entries = entriesFor(m)
	entries["db/users.copy"] = scannedEntry{size: 3, sha256: "zz"}
	if err := validateManifest(m, entries); err == nil {
		t.Fatal("checksum mismatch accepted")
	}
}

func TestCheckDestinations(t *testing.T) {
	full := RestoreOptions{DataDir: "d", SkillsDir: "s", JWTKeyPath: "j", ConfigPath: "c"}
	cases := []struct {
		name string
		inc  Includes
		opts RestoreOptions
	}{
		{"data", Includes{DataDir: true}, RestoreOptions{SkillsDir: "s", JWTKeyPath: "j", ConfigPath: "c"}},
		{"skills", Includes{Skills: true}, RestoreOptions{DataDir: "d", JWTKeyPath: "j", ConfigPath: "c"}},
		{"jwt", Includes{JWTKey: true}, RestoreOptions{DataDir: "d", SkillsDir: "s", ConfigPath: "c"}},
		{"config", Includes{Config: true}, RestoreOptions{DataDir: "d", SkillsDir: "s", JWTKeyPath: "j"}},
	}
	for _, tc := range cases {
		if err := checkDestinations(&Manifest{Includes: tc.inc}, tc.opts); err == nil {
			t.Errorf("missing %s destination accepted", tc.name)
		}
	}
	all := Includes{DataDir: true, Skills: true, JWTKey: true, Config: true}
	if err := checkDestinations(&Manifest{Includes: all}, full); err != nil {
		t.Fatalf("full destinations rejected: %v", err)
	}
	if err := checkDestinations(&Manifest{}, RestoreOptions{}); err != nil {
		t.Fatalf("empty archive needs no destinations: %v", err)
	}
}

func TestMoveFileSafety(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.txt")
	if err := os.WriteFile(src, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Destination is a directory: refuse.
	destDir := filepath.Join(dir, "destdir")
	if err := os.Mkdir(destDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := moveFile(src, destDir, 0o600); err == nil {
		t.Fatal("move onto directory accepted")
	}
	// Destination symlink is replaced, never followed.
	outside := filepath.Join(dir, "outside.txt")
	if err := os.WriteFile(outside, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := moveFile(src, link, 0o600); err != nil {
		t.Fatalf("move onto symlink: %v", err)
	}
	if b, _ := os.ReadFile(outside); string(b) != "original" {
		t.Fatalf("symlink target overwritten: %q", b)
	}
	fi, err := os.Lstat(link)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("destination still a symlink: %v %v", fi, err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode not forced: %o", fi.Mode().Perm())
	}
	if b, _ := os.ReadFile(link); string(b) != "payload" {
		t.Fatalf("moved content: %q", b)
	}
}

func TestManifestSummaryNoSecrets(t *testing.T) {
	m := validManifest()
	m.CreatedAt = time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	m.ArtexVersion = "v0.1.0"
	m.SourceDatabase = "postgres://artex:•••@127.0.0.1:5432/artex"
	m.Files = []FileEntry{{Entry: "secrets/jwt.key", Kind: "jwt_key", Size: 32, SHA256: "dd"}}
	s := m.Summary()
	for _, want := range []string{"tables: 1", "sequences: 0", "jwt_key"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "dd") && strings.Contains(s, "sha") {
		t.Errorf("summary leaks checksums:\n%s", s)
	}
}

func TestCreateGuards(t *testing.T) {
	if _, err := Create(context.Background(), CreateOptions{Exporter: &fakeExporter{}}); err == nil {
		t.Fatal("empty output path accepted")
	}
	if _, err := Create(context.Background(), CreateOptions{OutputPath: filepath.Join(t.TempDir(), "x.tar.gz")}); err == nil {
		t.Fatal("nil exporter accepted")
	}
}
