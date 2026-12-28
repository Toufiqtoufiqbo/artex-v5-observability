// Package backup implements ARTEX backup archives and guarded restore.
//
// An archive is a gzip-compressed tar with a manifest:
//
//	manifest.json          format/schema versions, per-entry SHA-256 + size
//	db/<table>.copy        PostgreSQL COPY text format, one file per table
//	files/data/<rel>       data directory (tasks, transcripts, traffic store
//	                       incl. its SQLite index and blobs, evidence,
//	                       archives, uploads, egress audit log)
//	files/skills/<rel>     skills directory (user-created skills)
//	secrets/jwt.key        JWT signing key (sessions survive a restore)
//	config/config.json     only with explicit opt-in (contains the DB password)
//
// The database export runs in one REPEATABLE READ snapshot transaction via
// COPY, so table data is internally consistent and type-faithful (arrays,
// jsonb, bytea, inet/cidr all round-trip through PostgreSQL itself; no
// pg_dump binary is needed). Files are copied after the database snapshot;
// for an exact database/file match, stop the server first.
//
// SECURITY: an archive contains secrets — password hashes, LLM API keys,
// MCP/tool credentials, captured traffic bodies, and (by default) jwt.key.
// It is written mode 0600 and is NOT encrypted; store it like a credential
// and encrypt it externally (e.g. age/gpg) before it leaves the host.
// Checksums detect corruption/tampering of entries relative to the
// manifest; they do not authenticate the archive's origin.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// FormatVersion is the archive format version. Restore refuses other values.
const FormatVersion = 1

const manifestEntry = "manifest.json"

// maxManifestBytes caps the manifest read during verification so a hostile
// archive cannot exhaust memory with a giant manifest.json.
const maxManifestBytes = 64 << 20

var (
	// ErrNotConfirmed: restore was called without explicit confirmation.
	ErrNotConfirmed = errors.New("restore not confirmed")
	// ErrTargetNotEmpty: restore target holds data and force was not given.
	ErrTargetNotEmpty = errors.New("restore target is not empty")
	// ErrArchiveInvalid: checksum/manifest/structure verification failed.
	ErrArchiveInvalid = errors.New("backup archive failed verification")
)

// Manifest describes one archive. It is stored as manifest.json inside the
// archive and returned by Create/Verify for reporting.
type Manifest struct {
	FormatVersion  int             `json:"format_version"`
	CreatedAt      time.Time       `json:"created_at"`
	ArtexVersion   string          `json:"artex_version,omitempty"`
	SchemaVersion  int             `json:"schema_version"`            // 0 = pre-versioning database
	SourceDatabase string          `json:"source_database,omitempty"` // redacted DSN, never a password
	Tables         []TableEntry    `json:"tables"`
	Sequences      []SequenceEntry `json:"sequences,omitempty"`
	Files          []FileEntry     `json:"files,omitempty"`
	Skipped        []string        `json:"skipped,omitempty"`
	Includes       Includes        `json:"includes"`
}

// Includes records which optional parts the archive carries.
type Includes struct {
	DataDir bool `json:"data_dir"`
	Skills  bool `json:"skills"`
	JWTKey  bool `json:"jwt_key"`
	Config  bool `json:"config"`
}

// TableEntry is one exported table: COPY text data plus its column list, so
// restore can name columns explicitly and tolerate columns added (with
// defaults) by a newer schema.
type TableEntry struct {
	Name    string   `json:"name"`
	Entry   string   `json:"entry"`
	Columns []string `json:"columns"`
	Rows    int64    `json:"rows"`
	Size    int64    `json:"size"`
	SHA256  string   `json:"sha256"`
}

// SequenceEntry restores sequence state so serial ids continue where the
// backup left off instead of colliding with restored rows.
type SequenceEntry struct {
	Name       string `json:"name"`
	LastValue  *int64 `json:"last_value,omitempty"` // nil = never called
	IsCalled   bool   `json:"is_called"`
	StartValue int64  `json:"start_value"`
}

// FileEntry is one file (or directory, Dir=true with no tar entry) in the
// archive. Kind selects the restore destination: data, skills, jwt_key,
// config.
type FileEntry struct {
	Entry  string `json:"entry"`
	Kind   string `json:"kind"`
	Dir    bool   `json:"dir,omitempty"`
	Size   int64  `json:"size,omitempty"`
	Mode   uint32 `json:"mode"`
	SHA256 string `json:"sha256,omitempty"`
}

// tableSink receives one table export during Create. write streams the COPY
// data and reports the row count; the sink hashes and archives it.
type tableSink func(name string, columns []string, write func(w io.Writer) (rows int64, err error)) error

type exportMeta struct {
	schemaVersion int
	sequences     []SequenceEntry
}

// dbExporter abstracts the PostgreSQL export so archive logic is testable
// without a database. PG (pg.go) is the real implementation.
type dbExporter interface {
	Export(ctx context.Context, sink tableSink) (exportMeta, error)
}

// dbImporter abstracts the PostgreSQL side of restore.
type dbImporter interface {
	// Prepare applies the current schema (no seeding) so an empty target
	// database has the tables the archive loads into.
	Prepare(ctx context.Context) error
	// NonEmptyTables lists public tables holding at least one row.
	NonEmptyTables(ctx context.Context) ([]string, error)
	// Import loads the archive tables and sequences in one transaction.
	// With force it truncates the archive's tables first. openEntry streams
	// a verified archive entry by name.
	Import(ctx context.Context, m *Manifest, openEntry func(string) (io.ReadCloser, error), force bool) (warnings []string, err error)
}

// CreateOptions controls Create. Empty path fields skip that part.
type CreateOptions struct {
	OutputPath        string // required; must not exist
	DataDir           string // "" = no files (database only)
	SkillsDir         string // "" = skip skills
	JWTKeyPath        string // "" = skip; missing file is a warning, not an error
	ConfigPath        string // "" = skip (opt-in: contains the DB password)
	ArtexVersion      string
	SourceDSNRedacted string
	Exporter          dbExporter // required
}

// CreateResult reports a finished backup.
type CreateResult struct {
	Path     string
	Manifest *Manifest
	Warnings []string
}

// Create writes a backup archive. The output is assembled in a temp file in
// the destination directory (mode 0600) and linked into place only when
// complete, so a failed backup never leaves a partial archive at the
// requested path and an existing file is never overwritten.
func Create(ctx context.Context, opts CreateOptions) (*CreateResult, error) {
	if opts.OutputPath == "" {
		return nil, errors.New("backup: output path is required")
	}
	if opts.Exporter == nil {
		return nil, errors.New("backup: database exporter is required")
	}
	if _, err := os.Lstat(opts.OutputPath); err == nil {
		return nil, fmt.Errorf("backup: output %s already exists, refusing to overwrite", opts.OutputPath)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	outAbs, err := filepath.Abs(opts.OutputPath)
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(outAbs), ".artex-backup-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("backup: create temp archive: %w", err)
	}
	tmpPath := tmp.Name()
	// The archive contains secrets; keep it owner-only from the first byte.
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return nil, err
	}
	res, err := writeArchive(ctx, tmp, opts, outAbs)
	closeErr := tmp.Close()
	if err != nil {
		os.Remove(tmpPath)
		return nil, err
	}
	if closeErr != nil {
		os.Remove(tmpPath)
		return nil, closeErr
	}
	// Link (not rename) so an output created concurrently still wins.
	if err := os.Link(tmpPath, outAbs); err != nil {
		os.Remove(tmpPath)
		return nil, fmt.Errorf("backup: publish archive: %w", err)
	}
	os.Remove(tmpPath)
	res.Path = opts.OutputPath
	return res, nil
}

func writeArchive(ctx context.Context, out io.Writer, opts CreateOptions, outAbs string) (*CreateResult, error) {
	gz, err := gzip.NewWriterLevel(out, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(gz)
	m := &Manifest{
		FormatVersion:  FormatVersion,
		CreatedAt:      time.Now().UTC(),
		ArtexVersion:   opts.ArtexVersion,
		SourceDatabase: opts.SourceDSNRedacted,
	}
	var warnings []string

	// 1. Database snapshot first: the export transaction pins a consistent
	// view; files copied afterwards may be newer (stop the server for an
	// exact match).
	sink := func(name string, columns []string, write func(w io.Writer) (int64, error)) error {
		entry := "db/" + name + ".copy"
		// COPY size is unknown until streamed; spool through a temp file so
		// the tar header can carry the exact size and hash.
		spool, err := os.CreateTemp("", "artex-backup-table-*.tmp")
		if err != nil {
			return err
		}
		defer os.Remove(spool.Name())
		defer spool.Close()
		if err := spool.Chmod(0o600); err != nil {
			return err
		}
		h := sha256.New()
		cw := &countingWriter{w: io.MultiWriter(spool, h)}
		rows, err := write(cw)
		if err != nil {
			return fmt.Errorf("export table %s: %w", name, err)
		}
		if _, err := spool.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if err := writeTarEntry(tw, entry, cw.n, 0o600, spool); err != nil {
			return err
		}
		m.Tables = append(m.Tables, TableEntry{
			Name: name, Entry: entry, Columns: columns, Rows: rows,
			Size: cw.n, SHA256: hex.EncodeToString(h.Sum(nil)),
		})
		return nil
	}
	meta, err := opts.Exporter.Export(ctx, sink)
	if err != nil {
		return nil, err
	}
	m.SchemaVersion = meta.schemaVersion
	m.Sequences = meta.sequences
	if m.SchemaVersion == 0 {
		warnings = append(warnings, "database has no schema_version record (pre-versioning install); archive schema_version=0")
	}

	// 2. Files.
	addTree := func(root, kind, prefix string, exclude map[string]bool) error {
		return walkTree(root, func(rel string, d fs.DirEntry) error {
			abs := filepath.Join(root, rel)
			if exclude != nil {
				if a, err := filepath.Abs(abs); err == nil && exclude[a] {
					m.Skipped = append(m.Skipped, kind+"/"+filepath.ToSlash(rel)+" (the backup archive itself)")
					return nil
				}
			}
			// Transient in-flight delete staging is not state worth restoring.
			if kind == "data" && rel == ".delete-staging" && d.IsDir() {
				m.Skipped = append(m.Skipped, "data/.delete-staging (transient delete staging)")
				return filepath.SkipDir
			}
			entry := prefix + filepath.ToSlash(rel)
			info, err := d.Info()
			if err != nil {
				return err
			}
			if d.IsDir() {
				m.Files = append(m.Files, FileEntry{Entry: entry, Kind: kind, Dir: true, Mode: uint32(info.Mode().Perm())})
				return nil
			}
			if !info.Mode().IsRegular() {
				// Never follow symlinks: a workspace symlink could point at
				// host files outside the data dir and leak them into the
				// archive. Devices/sockets/pipes are not restorable state.
				m.Skipped = append(m.Skipped, kind+"/"+filepath.ToSlash(rel)+" ("+info.Mode().Type().String()+", not followed)")
				return nil
			}
			fe, err := addFile(tw, abs, entry, kind, info)
			if err != nil {
				return err
			}
			m.Files = append(m.Files, fe)
			return nil
		})
	}
	exclude := map[string]bool{outAbs: true}
	if opts.DataDir != "" {
		if err := addTree(opts.DataDir, "data", "files/data/", exclude); err != nil {
			return nil, fmt.Errorf("backup data dir: %w", err)
		}
		m.Includes.DataDir = true
	}
	if opts.SkillsDir != "" {
		if _, err := os.Stat(opts.SkillsDir); err == nil {
			if err := addTree(opts.SkillsDir, "skills", "files/skills/", exclude); err != nil {
				return nil, fmt.Errorf("backup skills dir: %w", err)
			}
			m.Includes.Skills = true
		} else {
			warnings = append(warnings, "skills dir "+opts.SkillsDir+" not found, skipped")
		}
	}
	if opts.JWTKeyPath != "" {
		if info, err := os.Stat(opts.JWTKeyPath); err == nil && info.Mode().IsRegular() {
			fe, err := addFile(tw, opts.JWTKeyPath, "secrets/jwt.key", "jwt_key", info)
			if err != nil {
				return nil, err
			}
			fe.Mode = 0o600
			m.Files = append(m.Files, fe)
			m.Includes.JWTKey = true
		} else {
			warnings = append(warnings, "jwt.key not found at "+opts.JWTKeyPath+"; restored sessions will be invalidated")
		}
	}
	if opts.ConfigPath != "" {
		info, err := os.Stat(opts.ConfigPath)
		if err != nil {
			return nil, fmt.Errorf("backup config (explicitly requested): %w", err)
		}
		fe, err := addFile(tw, opts.ConfigPath, "config/config.json", "config", info)
		if err != nil {
			return nil, err
		}
		fe.Mode = 0o600
		m.Files = append(m.Files, fe)
		m.Includes.Config = true
	}

	// 3. Manifest last: it carries the checksums of everything above.
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeTarEntry(tw, manifestEntry, int64(len(raw)), 0o600, strings.NewReader(string(raw))); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return &CreateResult{Manifest: m, Warnings: warnings}, nil
}

// walkTree visits root's contents (not root itself) in lexical order.
func walkTree(root string, fn func(rel string, d fs.DirEntry) error) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		return fn(rel, d)
	})
}

// addFile streams one regular file into the archive, hashing as it goes, and
// fails if the file changed size while being read (a torn copy must not be
// archived as if it were consistent).
func addFile(tw *tar.Writer, absPath, entry, kind string, info fs.FileInfo) (FileEntry, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return FileEntry{}, err
	}
	defer f.Close()
	h := sha256.New()
	// Spool via hash+count first? Tar needs the size up front; the stat size
	// is used and the copy is verified against it. If the file grows or
	// shrinks mid-read the byte count mismatches and the backup fails
	// instead of archiving a torn file.
	if err := tw.WriteHeader(&tar.Header{
		Name: entry, Mode: 0o600, Size: info.Size(), ModTime: info.ModTime(),
		Typeflag: tar.TypeReg, Format: tar.FormatPAX,
	}); err != nil {
		return FileEntry{}, err
	}
	n, err := io.Copy(io.MultiWriter(tw, h), f)
	if err != nil {
		return FileEntry{}, fmt.Errorf("read %s: %w", absPath, err)
	}
	if n != info.Size() {
		return FileEntry{}, fmt.Errorf("%s changed size during backup (%d -> %d bytes); stop the server and retry", absPath, info.Size(), n)
	}
	return FileEntry{
		Entry: entry, Kind: kind, Size: n,
		Mode: uint32(info.Mode().Perm()), SHA256: hex.EncodeToString(h.Sum(nil)),
	}, nil
}

func writeTarEntry(tw *tar.Writer, name string, size int64, mode int64, r io.Reader) error {
	if err := tw.WriteHeader(&tar.Header{
		Name: name, Mode: mode, Size: size, ModTime: time.Now().UTC(),
		Typeflag: tar.TypeReg, Format: tar.FormatPAX,
	}); err != nil {
		return err
	}
	_, err := io.Copy(tw, r)
	return err
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// Verify reads an archive end to end and checks structure, manifest
// consistency, and every entry's size and SHA-256. It writes nothing.
// Schema compatibility with this binary is checked separately by Restore
// (Verify also reports a too-new archive via CheckSchemaCompat).
func Verify(archivePath string) (*Manifest, error) {
	entries, manifestRaw, err := scanArchive(archivePath)
	if err != nil {
		return nil, err
	}
	if manifestRaw == nil {
		return nil, fmt.Errorf("%w: %s missing", ErrArchiveInvalid, manifestEntry)
	}
	var m Manifest
	if err := json.Unmarshal(manifestRaw, &m); err != nil {
		return nil, fmt.Errorf("%w: parse manifest: %v", ErrArchiveInvalid, err)
	}
	if err := validateManifest(&m, entries); err != nil {
		return nil, err
	}
	return &m, nil
}

// CheckSchemaCompat refuses archives from a newer schema than this binary
// supports. SchemaVersion 0 (pre-versioning database) is accepted with the
// understanding that restore prepares the current schema first.
func CheckSchemaCompat(m *Manifest) error {
	if m.SchemaVersion > db.CurrentSchemaVersion {
		return fmt.Errorf("%w: archive is at schema version %d, this binary supports up to %d — restore with a newer binary",
			db.ErrSchemaTooNew, m.SchemaVersion, db.CurrentSchemaVersion)
	}
	return nil
}

type scannedEntry struct {
	size   int64
	sha256 string
}

// scanArchive hashes every tar entry and captures the manifest bytes.
func scanArchive(archivePath string) (map[string]scannedEntry, []byte, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: not a gzip archive: %v", ErrArchiveInvalid, err)
	}
	tr := tar.NewReader(gz)
	entries := map[string]scannedEntry{}
	var manifestRaw []byte
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%w: read tar: %v", ErrArchiveInvalid, err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != 0 { // 0 = legacy TypeRegA
			return nil, nil, fmt.Errorf("%w: entry %q is not a regular file", ErrArchiveInvalid, hdr.Name)
		}
		if err := validateEntryName(hdr.Name); err != nil {
			return nil, nil, err
		}
		if _, dup := entries[hdr.Name]; dup {
			return nil, nil, fmt.Errorf("%w: duplicate entry %q", ErrArchiveInvalid, hdr.Name)
		}
		h := sha256.New()
		var sink io.Writer = h
		var buf strings.Builder
		if hdr.Name == manifestEntry {
			if hdr.Size > maxManifestBytes {
				return nil, nil, fmt.Errorf("%w: manifest too large (%d bytes)", ErrArchiveInvalid, hdr.Size)
			}
			sink = io.MultiWriter(h, &buf)
		}
		n, err := io.Copy(sink, tr)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: read entry %q: %v", ErrArchiveInvalid, hdr.Name, err)
		}
		if n != hdr.Size {
			return nil, nil, fmt.Errorf("%w: entry %q truncated", ErrArchiveInvalid, hdr.Name)
		}
		entries[hdr.Name] = scannedEntry{size: n, sha256: hex.EncodeToString(h.Sum(nil))}
		if hdr.Name == manifestEntry {
			manifestRaw = []byte(buf.String())
		}
	}
	return entries, manifestRaw, nil
}

// validateEntryName rejects absolute, traversing, or non-clean archive paths.
func validateEntryName(name string) error {
	if name == "" || strings.Contains(name, "\\") || path.IsAbs(name) ||
		path.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../") {
		return fmt.Errorf("%w: unsafe entry name %q", ErrArchiveInvalid, name)
	}
	return nil
}

var identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// validateManifest cross-checks the manifest against the scanned entries:
// exact set equality (no missing, no extra), sizes, and checksums.
func validateManifest(m *Manifest, entries map[string]scannedEntry) error {
	if m.FormatVersion != FormatVersion {
		return fmt.Errorf("%w: format_version %d, this binary supports %d", ErrArchiveInvalid, m.FormatVersion, FormatVersion)
	}
	if m.SchemaVersion < 0 {
		return fmt.Errorf("%w: negative schema_version", ErrArchiveInvalid)
	}
	want := map[string]scannedEntry{}
	claim := func(entry string, size int64, sha string) error {
		if err := validateEntryName(entry); err != nil {
			return err
		}
		if _, dup := want[entry]; dup {
			return fmt.Errorf("%w: manifest lists %q twice", ErrArchiveInvalid, entry)
		}
		want[entry] = scannedEntry{size: size, sha256: sha}
		return nil
	}
	for _, t := range m.Tables {
		if !identRe.MatchString(t.Name) {
			return fmt.Errorf("%w: unsafe table name %q", ErrArchiveInvalid, t.Name)
		}
		if t.Entry != "db/"+t.Name+".copy" {
			return fmt.Errorf("%w: table %q has unexpected entry %q", ErrArchiveInvalid, t.Name, t.Entry)
		}
		if len(t.Columns) == 0 {
			return fmt.Errorf("%w: table %q lists no columns", ErrArchiveInvalid, t.Name)
		}
		seen := map[string]bool{}
		for _, c := range t.Columns {
			if !identRe.MatchString(c) || seen[c] {
				return fmt.Errorf("%w: table %q has unsafe/duplicate column %q", ErrArchiveInvalid, t.Name, c)
			}
			seen[c] = true
		}
		if t.Rows < 0 || t.Size < 0 {
			return fmt.Errorf("%w: table %q has negative rows/size", ErrArchiveInvalid, t.Name)
		}
		if err := claim(t.Entry, t.Size, t.SHA256); err != nil {
			return err
		}
	}
	for _, s := range m.Sequences {
		if !identRe.MatchString(s.Name) {
			return fmt.Errorf("%w: unsafe sequence name %q", ErrArchiveInvalid, s.Name)
		}
	}
	for _, fe := range m.Files {
		prefix, ok := kindPrefix(fe.Kind)
		if !ok {
			return fmt.Errorf("%w: file %q has unknown kind %q", ErrArchiveInvalid, fe.Entry, fe.Kind)
		}
		if fe.Kind == "jwt_key" && fe.Entry != "secrets/jwt.key" ||
			fe.Kind == "config" && fe.Entry != "config/config.json" ||
			(fe.Kind == "data" || fe.Kind == "skills") && !strings.HasPrefix(fe.Entry, prefix) {
			return fmt.Errorf("%w: file %q does not match kind %q", ErrArchiveInvalid, fe.Entry, fe.Kind)
		}
		if fe.Dir {
			if fe.Kind != "data" && fe.Kind != "skills" {
				return fmt.Errorf("%w: directory entry %q of kind %q", ErrArchiveInvalid, fe.Entry, fe.Kind)
			}
			if err := validateEntryName(fe.Entry); err != nil {
				return err
			}
			continue
		}
		if err := claim(fe.Entry, fe.Size, fe.SHA256); err != nil {
			return err
		}
	}
	// Exact set equality between manifest and archive (plus manifest.json).
	for name, got := range entries {
		if name == manifestEntry {
			continue
		}
		exp, ok := want[name]
		if !ok {
			return fmt.Errorf("%w: entry %q not listed in manifest", ErrArchiveInvalid, name)
		}
		if got.size != exp.size || got.sha256 != exp.sha256 {
			return fmt.Errorf("%w: entry %q checksum/size mismatch (archive corrupted or tampered)", ErrArchiveInvalid, name)
		}
	}
	for name := range want {
		if _, ok := entries[name]; !ok {
			return fmt.Errorf("%w: manifest entry %q missing from archive", ErrArchiveInvalid, name)
		}
	}
	return nil
}

func kindPrefix(kind string) (string, bool) {
	switch kind {
	case "data":
		return "files/data/", true
	case "skills":
		return "files/skills/", true
	case "jwt_key":
		return "secrets/", true
	case "config":
		return "config/", true
	}
	return "", false
}

// openEntry streams one entry from a verified archive. The archive is
// re-opened per entry so restore never holds the whole file in memory.
func openEntry(archivePath, entry string) (io.ReadCloser, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err != nil {
			f.Close()
			if errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("entry %q not found in archive", entry)
			}
			return nil, err
		}
		if hdr.Name == entry {
			return &entryReader{Reader: tr, closer: f}, nil
		}
	}
}

type entryReader struct {
	io.Reader
	closer io.Closer
}

func (e *entryReader) Close() error { return e.closer.Close() }

// Summary renders a human-readable manifest summary for CLI output. It never
// includes secret values, only counts and names.
func (m *Manifest) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "created: %s\n", m.CreatedAt.Format(time.RFC3339))
	if m.ArtexVersion != "" {
		fmt.Fprintf(&b, "artex version: %s\n", m.ArtexVersion)
	}
	fmt.Fprintf(&b, "format version: %d, schema version: %d (binary supports %d)\n",
		m.FormatVersion, m.SchemaVersion, db.CurrentSchemaVersion)
	if m.SourceDatabase != "" {
		fmt.Fprintf(&b, "source database: %s\n", m.SourceDatabase)
	}
	var rows, tableBytes int64
	for _, t := range m.Tables {
		rows += t.Rows
		tableBytes += t.Size
	}
	fmt.Fprintf(&b, "tables: %d (%d rows, %d bytes COPY data), sequences: %d\n",
		len(m.Tables), rows, tableBytes, len(m.Sequences))
	counts := map[string]int{}
	var fileBytes int64
	for _, fe := range m.Files {
		if !fe.Dir {
			counts[fe.Kind]++
			fileBytes += fe.Size
		}
	}
	kinds := make([]string, 0, len(counts))
	for k := range counts {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		fmt.Fprintf(&b, "files[%s]: %d\n", k, counts[k])
	}
	fmt.Fprintf(&b, "file bytes: %d, skipped: %d\n", fileBytes, len(m.Skipped))
	fmt.Fprintf(&b, "includes: data_dir=%v skills=%v jwt_key=%v config=%v\n",
		m.Includes.DataDir, m.Includes.Skills, m.Includes.JWTKey, m.Includes.Config)
	return b.String()
}
