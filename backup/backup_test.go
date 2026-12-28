package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// fakeExporter emits two tables with COPY-shaped payloads.
type fakeExporter struct {
	schemaVersion int
}

func (f fakeExporter) Export(ctx context.Context, sink tableSink) (exportMeta, error) {
	tables := []struct {
		name    string
		columns []string
		data    string
		rows    int64
	}{
		{"users", []string{"id", "username"}, "1\tARTEX\n2\top\n", 2},
		{"settings", []string{"key", "value"}, "k\tv\n", 1},
		{"schema_version", []string{"id", "version"}, "1\t1\n", 1},
	}
	for _, tb := range tables {
		err := sink(tb.name, tb.columns, func(w io.Writer) (int64, error) {
			if _, err := io.WriteString(w, tb.data); err != nil {
				return 0, err
			}
			return tb.rows, nil
		})
		if err != nil {
			return exportMeta{}, err
		}
	}
	last := int64(2)
	return exportMeta{
		schemaVersion: f.schemaVersion,
		sequences:     []SequenceEntry{{Name: "users_id_seq", LastValue: &last, IsCalled: true, StartValue: 1}},
	}, nil
}

// fakeImporter records restore calls and captures imported table payloads.
type fakeImporter struct {
	nonEmpty   []string
	prepareErr error
	importErr  error

	prepared  bool
	imported  map[string]string
	forceSeen bool
}

func (f *fakeImporter) Prepare(ctx context.Context) error {
	f.prepared = true
	return f.prepareErr
}

func (f *fakeImporter) NonEmptyTables(ctx context.Context) ([]string, error) {
	return f.nonEmpty, nil
}

func (f *fakeImporter) Import(ctx context.Context, m *Manifest, openEntry func(string) (io.ReadCloser, error), force bool) ([]string, error) {
	f.forceSeen = force
	f.imported = map[string]string{}
	for _, tb := range m.Tables {
		rc, err := openEntry(tb.Entry)
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return nil, err
		}
		f.imported[tb.Name] = string(raw)
	}
	return nil, f.importErr
}

// makeFixture builds a data dir + skills + jwt.key + config and backs it up.
func makeFixture(t *testing.T, schemaVersion int) (archive string, manifest *Manifest) {
	t.Helper()
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	skillsDir := filepath.Join(root, "skills")
	write := func(p, content string, mode os.FileMode) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dataDir, "tasks", "1", "notes.txt"), "hello", 0o644)
	write(filepath.Join(dataDir, "traffic", "_blobs", "abc.bin"), "\x00\x01\x02", 0o600)
	write(filepath.Join(dataDir, "egress-audit.jsonl"), "{}\n", 0o644)
	if err := os.MkdirAll(filepath.Join(dataDir, "empty-dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(dataDir, ".delete-staging", "gone.txt"), "transient", 0o644)
	// Symlink escaping the data dir must be skipped, never followed.
	if err := os.Symlink("/etc/hostname", filepath.Join(dataDir, "escape")); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(skillsDir, "mine", "SKILL.md"), "# mine", 0o644)
	write(filepath.Join(root, "jwt.key"), strings.Repeat("k", 32), 0o600)
	write(filepath.Join(root, "config.json"), `{"database":{"password":"secret"}}`, 0o600)

	archive = filepath.Join(root, "backup.tar.gz")
	res, err := Create(context.Background(), CreateOptions{
		OutputPath:        archive,
		DataDir:           dataDir,
		SkillsDir:         skillsDir,
		JWTKeyPath:        filepath.Join(root, "jwt.key"),
		ConfigPath:        filepath.Join(root, "config.json"),
		ArtexVersion:      "test",
		SourceDSNRedacted: "postgres://artex:****@db:5432/artex",
		Exporter:          fakeExporter{schemaVersion: schemaVersion},
	})
	if err != nil {
		t.Fatal(err)
	}
	return archive, res.Manifest
}

func restoreOpts(archive, root string, imp *fakeImporter) RestoreOptions {
	return RestoreOptions{
		ArchivePath: archive,
		DataDir:     filepath.Join(root, "data"),
		SkillsDir:   filepath.Join(root, "skills"),
		JWTKeyPath:  filepath.Join(root, "jwt.key"),
		ConfigPath:  filepath.Join(root, "config.json"),
		Confirm:     true,
		Importer:    imp,
	}
}

func TestCreateVerifyRestoreRoundTrip(t *testing.T) {
	archive, m := makeFixture(t, db.CurrentSchemaVersion)
	if m.SchemaVersion != db.CurrentSchemaVersion || len(m.Tables) != 3 {
		t.Fatalf("manifest = %+v", m)
	}
	if !m.Includes.DataDir || !m.Includes.Skills || !m.Includes.JWTKey || !m.Includes.Config {
		t.Fatalf("includes = %+v", m.Includes)
	}
	skipped := strings.Join(m.Skipped, "\n")
	if !strings.Contains(skipped, "escape") || !strings.Contains(skipped, ".delete-staging") {
		t.Fatalf("skipped = %v", m.Skipped)
	}
	if info, err := os.Stat(archive); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("archive mode = %v, err = %v; want 0600", info.Mode().Perm(), err)
	}
	verified, err := Verify(archive)
	if err != nil {
		t.Fatal(err)
	}
	if verified.SchemaVersion != m.SchemaVersion || len(verified.Files) != len(m.Files) {
		t.Fatalf("verified manifest differs: %+v", verified)
	}

	root := t.TempDir()
	imp := &fakeImporter{}
	res, err := Restore(context.Background(), restoreOpts(archive, root, imp))
	if err != nil {
		t.Fatal(err)
	}
	_ = res
	if imp.imported["users"] != "1\tARTEX\n2\top\n" {
		t.Fatalf("imported users = %q", imp.imported["users"])
	}
	check := func(p, want string) {
		raw, err := os.ReadFile(p)
		if err != nil || string(raw) != want {
			t.Fatalf("%s = %q, %v; want %q", p, raw, err, want)
		}
	}
	check(filepath.Join(root, "data", "tasks", "1", "notes.txt"), "hello")
	check(filepath.Join(root, "skills", "mine", "SKILL.md"), "# mine")
	check(filepath.Join(root, "jwt.key"), strings.Repeat("k", 32))
	check(filepath.Join(root, "config.json"), `{"database":{"password":"secret"}}`)
	if _, err := os.Stat(filepath.Join(root, "data", "empty-dir")); err != nil {
		t.Fatalf("empty dir not restored: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "data", "escape")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("symlink must not be restored, stat err = %v", err)
	}
	if info, _ := os.Stat(filepath.Join(root, "jwt.key")); info.Mode().Perm() != 0o600 {
		t.Fatalf("jwt.key mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestCreateRefusesExistingOutput(t *testing.T) {
	archive, _ := makeFixture(t, db.CurrentSchemaVersion)
	_, err := Create(context.Background(), CreateOptions{
		OutputPath: archive,
		Exporter:   fakeExporter{schemaVersion: 1},
	})
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("err = %v", err)
	}
}

// rewriteArchive rebuilds an archive applying mutate to entry contents;
// entries returned with keep=false are dropped, extra entries can be added.
func rewriteArchive(t *testing.T, src string, mutate func(name string, data []byte) ([]byte, bool), extra map[string]string) string {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	gz, err := gzip.NewReader(in)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	out := filepath.Join(t.TempDir(), "rewritten.tar.gz")
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	ogz := gzip.NewWriter(f)
	tw := tar.NewWriter(ogz)
	writeEntry := func(name string, data []byte) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if data, keep := mutate(hdr.Name, raw); keep {
			writeEntry(hdr.Name, data)
		}
	}
	for name, data := range extra {
		writeEntry(name, []byte(data))
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ogz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVerifyRejectsTamperedEntry(t *testing.T) {
	archive, _ := makeFixture(t, db.CurrentSchemaVersion)
	tampered := rewriteArchive(t, archive, func(name string, data []byte) ([]byte, bool) {
		if name == "db/users.copy" {
			data[0] = '9' // same length, different content
		}
		return data, true
	}, nil)
	if _, err := Verify(tampered); !errors.Is(err, ErrArchiveInvalid) {
		t.Fatalf("err = %v, want ErrArchiveInvalid", err)
	}
	// Restore must refuse before touching the importer.
	imp := &fakeImporter{}
	if _, err := Restore(context.Background(), restoreOpts(tampered, t.TempDir(), imp)); !errors.Is(err, ErrArchiveInvalid) {
		t.Fatalf("restore err = %v", err)
	}
	if imp.prepared || imp.imported != nil {
		t.Fatal("importer touched despite tampered archive")
	}
}

func TestVerifyRejectsExtraMissingAndTraversalEntries(t *testing.T) {
	archive, _ := makeFixture(t, db.CurrentSchemaVersion)
	identity := func(name string, data []byte) ([]byte, bool) { return data, true }

	extra := rewriteArchive(t, archive, identity, map[string]string{"files/data/evil.txt": "x"})
	if _, err := Verify(extra); !errors.Is(err, ErrArchiveInvalid) {
		t.Fatalf("extra entry err = %v", err)
	}
	missing := rewriteArchive(t, archive, func(name string, data []byte) ([]byte, bool) {
		return data, name != "db/settings.copy"
	}, nil)
	if _, err := Verify(missing); !errors.Is(err, ErrArchiveInvalid) {
		t.Fatalf("missing entry err = %v", err)
	}
	traversal := rewriteArchive(t, archive, identity, map[string]string{"../escape.txt": "x"})
	if _, err := Verify(traversal); !errors.Is(err, ErrArchiveInvalid) {
		t.Fatalf("traversal entry err = %v", err)
	}
	noManifest := rewriteArchive(t, archive, func(name string, data []byte) ([]byte, bool) {
		return data, name != manifestEntry
	}, nil)
	if _, err := Verify(noManifest); !errors.Is(err, ErrArchiveInvalid) {
		t.Fatalf("no-manifest err = %v", err)
	}
}

func TestRestoreRefusesNewerSchema(t *testing.T) {
	archive, _ := makeFixture(t, db.CurrentSchemaVersion+1)
	m, err := Verify(archive) // archive itself is well-formed
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckSchemaCompat(m); !errors.Is(err, db.ErrSchemaTooNew) {
		t.Fatalf("compat err = %v", err)
	}
	imp := &fakeImporter{}
	if _, err := Restore(context.Background(), restoreOpts(archive, t.TempDir(), imp)); !errors.Is(err, db.ErrSchemaTooNew) {
		t.Fatalf("restore err = %v", err)
	}
	if imp.prepared || imp.imported != nil {
		t.Fatal("importer touched despite newer schema")
	}
}

func TestRestoreRequiresConfirmation(t *testing.T) {
	archive, _ := makeFixture(t, db.CurrentSchemaVersion)
	imp := &fakeImporter{}
	opts := restoreOpts(archive, t.TempDir(), imp)
	opts.Confirm = false
	if _, err := Restore(context.Background(), opts); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("err = %v", err)
	}
	if imp.prepared || imp.imported != nil {
		t.Fatal("importer touched without confirmation")
	}
}

func TestRestoreRefusesNonEmptyTargetsWithoutForce(t *testing.T) {
	archive, _ := makeFixture(t, db.CurrentSchemaVersion)

	// Non-empty data dir.
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "data", "existing.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	imp := &fakeImporter{}
	if _, err := Restore(context.Background(), restoreOpts(archive, root, imp)); !errors.Is(err, ErrTargetNotEmpty) {
		t.Fatalf("data dir err = %v", err)
	}
	if imp.prepared {
		t.Fatal("prepared despite non-empty data dir")
	}

	// Existing jwt.key.
	root2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(root2, "jwt.key"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(context.Background(), restoreOpts(archive, root2, &fakeImporter{})); !errors.Is(err, ErrTargetNotEmpty) {
		t.Fatalf("jwt.key err = %v", err)
	}

	// Non-empty database tables.
	imp3 := &fakeImporter{nonEmpty: []string{"users"}}
	if _, err := Restore(context.Background(), restoreOpts(archive, t.TempDir(), imp3)); !errors.Is(err, ErrTargetNotEmpty) {
		t.Fatalf("db err = %v", err)
	}
	if imp3.imported != nil {
		t.Fatal("imported despite non-empty database")
	}
}

func TestRestoreForceOverwritesAndKeepsExtras(t *testing.T) {
	archive, _ := makeFixture(t, db.CurrentSchemaVersion)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "data", "tasks", "1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "data", "tasks", "1", "notes.txt"), []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "data", "extra.txt"), []byte("extra"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "jwt.key"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	imp := &fakeImporter{nonEmpty: []string{"users", "some_future_table"}}
	opts := restoreOpts(archive, root, imp)
	opts.Force = true
	res, err := Restore(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !imp.forceSeen {
		t.Fatal("importer did not see force")
	}
	raw, _ := os.ReadFile(filepath.Join(root, "data", "tasks", "1", "notes.txt"))
	if string(raw) != "hello" {
		t.Fatalf("notes = %q, want overwritten", raw)
	}
	raw, _ = os.ReadFile(filepath.Join(root, "data", "extra.txt"))
	if string(raw) != "extra" {
		t.Fatalf("extra file = %q, want kept", raw)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "some_future_table") {
		t.Fatalf("warnings = %v, want extra-table warning", res.Warnings)
	}
}

func TestRestoreImportFailureLeavesFilesUntouched(t *testing.T) {
	archive, _ := makeFixture(t, db.CurrentSchemaVersion)
	root := t.TempDir()
	imp := &fakeImporter{importErr: errors.New("copy failed")}
	if _, err := Restore(context.Background(), restoreOpts(archive, root, imp)); err == nil {
		t.Fatal("expected import failure")
	}
	if _, err := os.Stat(filepath.Join(root, "data")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("data dir created despite failed import: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "jwt.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("jwt.key written despite failed import: %v", err)
	}
}
