package traffic

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// setUpTree writes one legitimate legacy exchange under rel and returns the
// traffic root. rel is always inside the recording directory.
func setUpTree(t *testing.T, rel string) (*Traffic, string) {
	t.Helper()
	tr, dir := openTraffic(t)
	if err := os.MkdirAll(filepath.Join(dir, rel), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, rel, "request.http"), []byte("GET /legacy HTTP/1.1\r\nHost: x\r\n\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, rel, "response.http"), []byte("HTTP/1.1 200 OK\r\n\r\nlegacy-body"), 0o600); err != nil {
		t.Fatal(err)
	}
	return tr, dir
}

// indexLegacy inserts one legacy index row so Get() takes the on-disk path.
func indexLegacy(t *testing.T, tr *Traffic, id, rel string) {
	t.Helper()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,1,'h','GET','http://h/','http://h/',200,'text/plain',0,0,?)`, id, rel); err != nil {
		t.Fatal(err)
	}
}

// Lexical confinement (runs everywhere): absolute paths and ../ escapes must be
// refused, and a legitimate in-root legacy capture must still be served.
func TestLegacyPathLexicalConfinement(t *testing.T) {
	for _, id := range []string{"abs", "dots"} {
		tr, dir := setUpTree(t, "legacy-ok")
		outside := t.TempDir()
		for _, n := range []string{"request.http", "response.http"} {
			if err := os.WriteFile(filepath.Join(outside, n), []byte("SECRET-"+n), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		rel := outside
		if id == "dots" {
			rel = "../" + filepath.Base(outside)
		}
		indexLegacy(t, tr, id, rel)
		req, resp, err := tr.Get(id)
		if err == nil {
			t.Fatalf("Get() accepted legacy path %q (req=%q resp=%q)", rel, req, resp)
		}
		if !errors.Is(err, ErrLegacyPathEscape) {
			t.Fatalf("Get() error = %v, want ErrLegacyPathEscape", err)
		}
		if strings.Contains(req+resp, "SECRET-") {
			t.Fatal("content of an escaping path was returned")
		}
		_ = dir
	}
}

func TestLegacyPathInRootStillServed(t *testing.T) {
	tr, dir := setUpTree(t, "legacy-ok")
	defer tr.Close()
	indexLegacy(t, tr, "in-root", "legacy-ok")
	req, resp, err := tr.Get("in-root")
	if err != nil {
		t.Fatalf("in-root legacy path refused: %v", err)
	}
	if !strings.Contains(req, "GET /legacy") || !strings.Contains(resp, "legacy-body") {
		t.Fatalf("legacy content wrong: req=%q resp=%q", req, resp)
	}
	_ = dir
}

// A symlink inside the recording directory that resolves outside it must be
// refused: IsLocal() alone says nothing about symlinks, which is why the read
// goes through a rooted handle.
func TestLegacyPathSymlinkEscapeIsRefused(t *testing.T) {
	tr, dir := setUpTree(t, "legacy-ok")
	defer tr.Close()

	outside := t.TempDir()
	for _, n := range []string{"request.http", "response.http"} {
		if err := os.WriteFile(filepath.Join(outside, n), []byte("SYMLINK-"+n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// legacy-link/ points at a directory outside the recording root.
	linkDir := filepath.Join(dir, "legacy-link")
	if err := os.Symlink(outside, linkDir); err != nil {
		t.Skipf("platform cannot create symlinks: %v", err)
	}
	indexLegacy(t, tr, "symlink-escape", "legacy-link")
	req, resp, err := tr.Get("symlink-escape")
	if err == nil {
		t.Fatalf("Get() served a symlink escaping the recording root (req=%q resp=%q)", req, resp)
	}
	if strings.Contains(req+resp, "SYMLINK-") {
		t.Fatal("content from outside the recording root was returned")
	}
	// A symlinked file (rather than directory) must be refused too.
	fileLink := filepath.Join(dir, "legacy-ok", "request.http")
	if err := os.Remove(fileLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "request.http"), fileLink); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	indexLegacy(t, tr, "symlink-file", "legacy-ok")
	req, resp, err = tr.Get("symlink-file")
	if err == nil {
		t.Fatalf("Get() followed a symlinked legacy file out of the root (req=%q resp=%q)", req, resp)
	}
	if strings.Contains(req+resp, "SYMLINK-") {
		t.Fatal("content from a symlinked legacy file escaped the root")
	}
}

// Missing files must be reported as failures, never as empty content.
func TestLegacyPathMissingFilesAreErrors(t *testing.T) {
	tr, dir := setUpTree(t, "legacy-gone")
	defer tr.Close()
	if err := os.Remove(filepath.Join(dir, "legacy-gone", "response.http")); err != nil {
		t.Fatal(err)
	}
	indexLegacy(t, tr, "missing", "legacy-gone")
	req, resp, err := tr.Get("missing")
	if err == nil {
		t.Fatalf("missing legacy capture returned empty content without an error: %q %q", req, resp)
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("error = %v, want ErrNotExist", err)
	}
}

// The archive export must apply the same confinement: an escaping legacy row
// must fail the export rather than copy arbitrary files into the archive.
func TestArchiveExportRefusesEscapingLegacyPath(t *testing.T) {
	tr, _ := setUpTree(t, "legacy-ok")
	defer tr.Close()

	outside := t.TempDir()
	for _, n := range []string{"request.http", "response.http"} {
		if err := os.WriteFile(filepath.Join(outside, n), []byte("ARCHIVE-"+n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	indexLegacy(t, tr, "archive-escape", outside)
	dest := filepath.Join(t.TempDir(), "out")
	if _, err := tr.ExportHosts([]string{"h"}, dest); err == nil {
		t.Fatal("archive export accepted an escaping legacy path")
	}
	// Nothing from outside the recording root may appear in the archive.
	var leaked bool
	_ = filepath.WalkDir(dest, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		if strings.Contains(string(b), "ARCHIVE-") {
			leaked = true
		}
		return nil
	})
	if leaked {
		t.Fatal("archive contains files from outside the recording root")
	}
}

// A rooted handle must be closed: leak-checked by running the read many times.
func TestLegacyPathRootedHandlesDoNotLeak(t *testing.T) {
	tr, _ := setUpTree(t, "legacy-ok")
	defer tr.Close()
	indexLegacy(t, tr, "leak", "legacy-ok")
	for i := 0; i < 200; i++ {
		if _, _, err := tr.Get("leak"); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
	}
}
