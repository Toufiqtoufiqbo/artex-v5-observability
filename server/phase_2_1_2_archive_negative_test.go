package server

// Phase 2.1.2 negative archive-integrity checks: a missing, truncated or
// corrupted package must never be accepted as a complete archive.

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/klauspost/compress/zstd"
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

type phase212RawEntry struct {
	name     string
	body     string
	typeflag byte
	linkname string
	mode     int64
}

// writePhase212RawPackage builds a zstd-compressed tar with arbitrary headers.
// The checksum argument of the extractor is left empty by callers: these tests
// exercise entry-name/type validation, not package authentication, which the
// checksum cases above cover.
func writePhase212RawPackage(t *testing.T, path string, entries []phase212RawEntry) {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		typ := e.typeflag
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Mode: 0o600, Size: int64(len(e.body)), Typeflag: typ, Linkname: e.linkname}
		if e.mode != 0 {
			hdr.Mode = e.mode
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write header %q: %v", e.name, err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("write body %q: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestPhase212ArchiveExtractorRejectsUnsafeEntries pins the path and link
// containment of the production extractor used by restore: a package may only
// create regular files/directories strictly below the destination, with no
// duplicate names and no link entries.
func TestPhase212ArchiveExtractorRejectsUnsafeEntries(t *testing.T) {
	base := t.TempDir()
	escapeTarget := filepath.Join(base, "phase212-escape.txt")
	absoluteName := "/phase212-absolute.txt"
	if runtime.GOOS == "windows" {
		absoluteName = `C:\phase212-absolute.txt`
	}
	cases := []struct {
		name    string
		entries []phase212RawEntry
		wantErr bool
	}{
		{"parent-traversal", []phase212RawEntry{{name: "../phase212-escape.txt", body: "escape"}}, true},
		{"nested-traversal", []phase212RawEntry{{name: "nested/../../phase212-escape.txt", body: "escape"}}, true},
		{"absolute-name", []phase212RawEntry{{name: absoluteName, body: "escape"}}, true},
		{"symlink-entry", []phase212RawEntry{{name: "link", typeflag: tar.TypeSymlink, linkname: escapeTarget}}, true},
		{"hardlink-entry", []phase212RawEntry{{name: "link", typeflag: tar.TypeLink, linkname: escapeTarget}}, true},
		{"duplicate-entry", []phase212RawEntry{{name: "dup.txt", body: "first"}, {name: "dup.txt", body: "second"}}, true},
		{"safe-nested", []phase212RawEntry{{name: "a/b.txt", body: "safe"}}, false},
	}
	if runtime.GOOS == "windows" {
		cases = append(cases, struct {
			name    string
			entries []phase212RawEntry
			wantErr bool
		}{"backslash-traversal", []phase212RawEntry{{name: `..\..\phase212-escape.txt`, body: "escape"}}, true})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkg := filepath.Join(base, tc.name+".tar.zst")
			writePhase212RawPackage(t, pkg, tc.entries)
			dest := t.TempDir()
			err := extractTaskArchivePackage(pkg, "", dest)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("unsafe package %q was accepted", tc.name)
				}
				if _, statErr := os.Stat(escapeTarget); !os.IsNotExist(statErr) {
					t.Fatalf("extraction created a file outside the destination: %v", statErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("safe package %q rejected: %v", tc.name, err)
			}
			body, err := os.ReadFile(filepath.Join(dest, "a", "b.txt"))
			if err != nil || string(body) != "safe" {
				t.Fatalf("safe nested entry = %q (%v), want %q", body, err, "safe")
			}
		})
	}
}
