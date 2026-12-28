package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// RestoreOptions controls Restore. Destination paths for parts the archive
// does not include are ignored; a part the archive includes but whose
// destination is empty is an error (never silently dropped).
type RestoreOptions struct {
	ArchivePath string
	DataDir     string
	SkillsDir   string
	JWTKeyPath  string
	ConfigPath  string
	// Confirm is the explicit operator acknowledgement (CLI -yes). Without
	// it Restore verifies the archive and refuses before writing anything.
	Confirm bool
	// Force allows overwriting a non-empty target: database tables in the
	// archive are truncated and reloaded, files are overwritten in place
	// (extra files not in the archive are left alone).
	Force    bool
	Importer dbImporter
}

// RestoreResult reports a finished restore.
type RestoreResult struct {
	Manifest *Manifest
	Warnings []string
}

// Restore verifies the archive, checks schema compatibility and target
// emptiness, then restores database (single transaction) and files
// (staged, then moved into place). Nothing is written before verification,
// compatibility, confirmation, and emptiness checks pass — except the
// additive schema preparation of the target database, which is the same
// DDL server startup applies and is required to inspect the target.
func Restore(ctx context.Context, opts RestoreOptions) (*RestoreResult, error) {
	if opts.Importer == nil {
		return nil, errors.New("restore: database importer is required")
	}
	m, err := Verify(opts.ArchivePath)
	if err != nil {
		return nil, err
	}
	if err := CheckSchemaCompat(m); err != nil {
		return nil, err
	}
	if err := checkDestinations(m, opts); err != nil {
		return nil, err
	}
	if !opts.Confirm {
		return nil, fmt.Errorf("%w: re-run with explicit confirmation (CLI: -yes) after reviewing the archive summary", ErrNotConfirmed)
	}
	var warnings []string
	if m.SchemaVersion == 0 {
		warnings = append(warnings, "archive has schema_version=0 (pre-versioning database); restoring into current schema")
	}
	if !m.Includes.DataDir {
		warnings = append(warnings, "archive contains no data directory; existing files are left untouched")
	}
	if !m.Includes.JWTKey {
		warnings = append(warnings, "archive contains no jwt.key; existing sessions will be invalidated unless the current key is kept")
	}

	// Target emptiness guards, before any data write.
	if !opts.Force {
		if err := guardFileTargets(m, opts); err != nil {
			return nil, err
		}
	}
	if err := opts.Importer.Prepare(ctx); err != nil {
		return nil, fmt.Errorf("restore: prepare target schema: %w", err)
	}
	nonEmpty, err := opts.Importer.NonEmptyTables(ctx)
	if err != nil {
		return nil, fmt.Errorf("restore: inspect target database: %w", err)
	}
	if len(nonEmpty) > 0 {
		sort.Strings(nonEmpty)
		if !opts.Force {
			return nil, fmt.Errorf("%w: target database tables hold data (%s); restore into an empty database or pass force (CLI: -force) to truncate and reload",
				ErrTargetNotEmpty, strings.Join(nonEmpty, ", "))
		}
		inArchive := map[string]bool{}
		for _, t := range m.Tables {
			inArchive[t.Name] = true
		}
		var extra []string
		for _, name := range nonEmpty {
			if !inArchive[name] {
				extra = append(extra, name)
			}
		}
		if len(extra) > 0 {
			warnings = append(warnings, "target tables not in archive keep their data: "+strings.Join(extra, ", "))
		}
	}

	// Stage files first (hash-verified extraction), then load the database
	// transaction, then move files into place. If the database load fails,
	// no file has been touched; if the move fails, the staging directory is
	// kept and named in the error for manual recovery.
	staging, err := stageFiles(opts.ArchivePath, m)
	if err != nil {
		return nil, err
	}
	importWarnings, err := opts.Importer.Import(ctx, m, func(entry string) (io.ReadCloser, error) {
		return openEntry(opts.ArchivePath, entry)
	}, opts.Force)
	warnings = append(warnings, importWarnings...)
	if err != nil {
		os.RemoveAll(staging)
		return nil, fmt.Errorf("restore: database load failed, rolled back, files untouched: %w", err)
	}
	if err := moveStaged(staging, m, opts); err != nil {
		return nil, fmt.Errorf("restore: database restored but file placement failed; staged files kept at %s for manual recovery: %w", staging, err)
	}
	os.RemoveAll(staging)
	return &RestoreResult{Manifest: m, Warnings: warnings}, nil
}

func checkDestinations(m *Manifest, opts RestoreOptions) error {
	if m.Includes.DataDir && opts.DataDir == "" {
		return errors.New("restore: archive contains a data directory but no destination was given")
	}
	if m.Includes.Skills && opts.SkillsDir == "" {
		return errors.New("restore: archive contains skills but no destination was given")
	}
	if m.Includes.JWTKey && opts.JWTKeyPath == "" {
		return errors.New("restore: archive contains jwt.key but no destination was given")
	}
	if m.Includes.Config && opts.ConfigPath == "" {
		return errors.New("restore: archive contains config.json but no destination was given")
	}
	return nil
}

// guardFileTargets refuses to overwrite existing files without force.
func guardFileTargets(m *Manifest, opts RestoreOptions) error {
	if m.Includes.DataDir {
		if entries, err := os.ReadDir(opts.DataDir); err == nil && len(entries) > 0 {
			return fmt.Errorf("%w: data directory %s is not empty (%d entries); pass force (CLI: -force) to overwrite files in place",
				ErrTargetNotEmpty, opts.DataDir, len(entries))
		} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	for _, fe := range m.Files {
		if fe.Dir || fe.Kind == "data" {
			continue // data dir covered above as a whole
		}
		dest, err := fileDestination(fe, opts)
		if err != nil {
			return err
		}
		if _, err := os.Lstat(dest); err == nil {
			return fmt.Errorf("%w: %s already exists; pass force (CLI: -force) to overwrite", ErrTargetNotEmpty, dest)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// fileDestination maps an archive file entry to its restore path.
func fileDestination(fe FileEntry, opts RestoreOptions) (string, error) {
	switch fe.Kind {
	case "data":
		return joinUnder(opts.DataDir, strings.TrimPrefix(fe.Entry, "files/data/"))
	case "skills":
		return joinUnder(opts.SkillsDir, strings.TrimPrefix(fe.Entry, "files/skills/"))
	case "jwt_key":
		return opts.JWTKeyPath, nil
	case "config":
		return opts.ConfigPath, nil
	}
	return "", fmt.Errorf("unknown file kind %q", fe.Kind)
}

// joinUnder joins a slash-separated archive relative path under root,
// refusing anything that escapes root.
func joinUnder(root, rel string) (string, error) {
	if rel == "" || strings.Contains(rel, "\\") {
		return "", fmt.Errorf("%w: unsafe relative path %q", ErrArchiveInvalid, rel)
	}
	dest := filepath.Join(root, filepath.FromSlash(rel))
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	absDest, err := filepath.Abs(dest)
	if err != nil {
		return "", err
	}
	if absDest != absRoot && !strings.HasPrefix(absDest, absRoot+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: path %q escapes destination", ErrArchiveInvalid, rel)
	}
	return dest, nil
}

// stageFiles extracts every file entry into a fresh staging directory,
// verifying hashes again during extraction, and returns its path. Layout:
// staging/<kind>/<rel> for data/skills, staging/jwt.key, staging/config.json.
func stageFiles(archivePath string, m *Manifest) (string, error) {
	staging, err := os.MkdirTemp("", "artex-restore-stage-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(staging, 0o700); err != nil {
		os.RemoveAll(staging)
		return "", err
	}
	fail := func(err error) (string, error) {
		os.RemoveAll(staging)
		return "", err
	}
	// Directories first so empty dirs and modes are preserved.
	for _, fe := range m.Files {
		if !fe.Dir {
			continue
		}
		dest, err := stagedPath(staging, fe)
		if err != nil {
			return fail(err)
		}
		if err := os.MkdirAll(dest, 0o755); err != nil {
			return fail(err)
		}
	}
	for _, fe := range m.Files {
		if fe.Dir {
			continue
		}
		dest, err := stagedPath(staging, fe)
		if err != nil {
			return fail(err)
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return fail(err)
		}
		if err := extractEntry(archivePath, fe, dest); err != nil {
			return fail(err)
		}
	}
	// Directory modes last (a read-only dir must not block extraction).
	for _, fe := range m.Files {
		if !fe.Dir {
			continue
		}
		dest, err := stagedPath(staging, fe)
		if err != nil {
			return fail(err)
		}
		mode := os.FileMode(fe.Mode & 0o777)
		if mode == 0 {
			mode = 0o755
		}
		// Keep owner access so the operator can always inspect/repair.
		if err := os.Chmod(dest, mode|0o700); err != nil {
			return fail(err)
		}
	}
	return staging, nil
}

func stagedPath(staging string, fe FileEntry) (string, error) {
	switch fe.Kind {
	case "data":
		return joinUnder(filepath.Join(staging, "data"), strings.TrimPrefix(fe.Entry, "files/data/"))
	case "skills":
		return joinUnder(filepath.Join(staging, "skills"), strings.TrimPrefix(fe.Entry, "files/skills/"))
	case "jwt_key":
		return filepath.Join(staging, "jwt.key"), nil
	case "config":
		return filepath.Join(staging, "config.json"), nil
	}
	return "", fmt.Errorf("unknown file kind %q", fe.Kind)
}

func extractEntry(archivePath string, fe FileEntry, dest string) error {
	rc, err := openEntry(archivePath, fe.Entry)
	if err != nil {
		return err
	}
	defer rc.Close()
	mode := os.FileMode(fe.Mode & 0o777)
	if fe.Kind == "jwt_key" || fe.Kind == "config" || mode == 0 {
		mode = 0o600
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), rc)
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n != fe.Size || hex.EncodeToString(h.Sum(nil)) != fe.SHA256 {
		return fmt.Errorf("%w: entry %q changed between verification and extraction", ErrArchiveInvalid, fe.Entry)
	}
	return os.Chmod(dest, mode)
}

// moveStaged places staged files at their destinations. Whole-tree rename
// when the destination is absent/empty; per-file overwrite merge otherwise
// (force restore). Extra destination files are never deleted.
func moveStaged(staging string, m *Manifest, opts RestoreOptions) error {
	if m.Includes.DataDir {
		if err := moveTree(filepath.Join(staging, "data"), opts.DataDir); err != nil {
			return fmt.Errorf("data directory: %w", err)
		}
	}
	if m.Includes.Skills {
		if err := moveTree(filepath.Join(staging, "skills"), opts.SkillsDir); err != nil {
			return fmt.Errorf("skills directory: %w", err)
		}
	}
	if m.Includes.JWTKey {
		if err := moveFile(filepath.Join(staging, "jwt.key"), opts.JWTKeyPath, 0o600); err != nil {
			return fmt.Errorf("jwt.key: %w", err)
		}
	}
	if m.Includes.Config {
		if err := moveFile(filepath.Join(staging, "config.json"), opts.ConfigPath, 0o600); err != nil {
			return fmt.Errorf("config.json: %w", err)
		}
	}
	return nil
}

func moveTree(src, dest string) error {
	if _, err := os.Stat(src); errors.Is(err, fs.ErrNotExist) {
		// Archive declared the tree but held no entries: create empty dest.
		return os.MkdirAll(dest, 0o755)
	}
	entries, err := os.ReadDir(dest)
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		if err := os.Rename(src, dest); err == nil {
			return nil
		}
		// Cross-device: fall through to merge copy.
	} else if err != nil {
		return err
	} else if len(entries) == 0 {
		// Empty destination dir: replace it wholesale when possible.
		if err := os.Remove(dest); err == nil {
			if err := os.Rename(src, dest); err == nil {
				return nil
			}
			_ = os.MkdirAll(dest, 0o755)
		}
	}
	// Merge: overwrite same-path files, keep extras.
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil || rel == "." {
			return err
		}
		target := filepath.Join(dest, rel)
		if d.IsDir() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			return os.MkdirAll(target, info.Mode().Perm()|0o700)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return moveFile(p, target, info.Mode().Perm())
	})
}

// moveFile renames, falling back to copy across devices, and forces mode.
func moveFile(src, dest string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	// Remove an existing destination first: rename onto an existing file is
	// fine on Unix but not Windows, and a destination symlink must never be
	// followed (writing through it could escape the data dir).
	if fi, err := os.Lstat(dest); err == nil {
		if fi.IsDir() {
			return fmt.Errorf("%s is a directory, refusing to overwrite with a file", dest)
		}
		if err := os.Remove(dest); err != nil {
			return err
		}
	}
	if err := os.Rename(src, dest); err == nil {
		return os.Chmod(dest, mode)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(dest, mode)
}
