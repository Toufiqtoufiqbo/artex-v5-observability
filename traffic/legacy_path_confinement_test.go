package traffic

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The legacy `path` column is data, not a path chosen by this process. Before
// readEvidence gained an IsLocal check, an index row could point Get (and the
// archive export) at any file on disk — the index sits in the same data
// directory as the CA key and jwt.key, so the confinement is defense in depth.
func TestLegacyPathCannotEscapeTheRecordingDirectory(t *testing.T) {
	tr, dir := openTraffic(t)

	secretDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(secretDir, "request.http"), []byte("GET /stolen HTTP/1.1\r\nHost: x\r\n\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secretDir, "response.http"), []byte("HTTP/1.1 200 OK\r\n\r\nsecret"), 0o600); err != nil {
		t.Fatal(err)
	}

	escapes := []struct{ id, rel string }{
		{"esc_abs", filepath.Join(secretDir)},           // absolute path outside t.dir
		{"esc_dots", "../" + filepath.Base(secretDir)},  // relative escape
	}
	for _, e := range escapes {
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,1,'h','GET','http://h/','http://h/',200,'text/plain',0,0,?)`, e.id, e.rel); err != nil {
			t.Fatal(err)
		}
		req, resp, err := tr.Get(e.id)
		if err == nil {
			t.Fatalf("Get() accepted legacy path %q (req=%q resp=%q)", e.rel, req, resp)
		}
		if req != "" || resp != "" {
			t.Fatalf("Get() returned content for a refused legacy path: %q %q", req, resp)
		}
	}

	// Sanity: the same reader still serves an in-tree legacy row, so the
	// confinement is a boundary and not a blanket refusal.
	inside := "legacy-ok"
	if err := os.MkdirAll(filepath.Join(dir, inside), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, inside, "request.http"), []byte("GET /ok HTTP/1.1\r\n\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, inside, "response.http"), []byte("HTTP/1.1 200 OK\r\n\r\nbody"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`UPDATE exchanges SET path=? WHERE id='esc_abs'`, inside); err != nil {
		t.Fatal(err)
	}
	req, resp, err := tr.Get("esc_abs")
	if err != nil {
		t.Fatalf("in-tree legacy path refused: %v", err)
	}
	if req == "" || resp == "" {
		t.Fatalf("in-tree legacy path empty: %q %q", req, resp)
	}
}

// A legacy row whose files are gone must fail loudly: returning ("", "", nil)
// makes a failed read indistinguishable from an empty exchange.
func TestGetReportsUnreadableLegacyCapture(t *testing.T) {
	tr, _ := openTraffic(t)
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES('gone',1,'h','GET','http://h/','http://h/',200,'text/plain',0,0,'legacy-missing')`); err != nil {
		t.Fatal(err)
	}
	req, resp, err := tr.Get("gone")
	if err == nil {
		t.Fatalf("Get() hid a missing legacy capture: req=%q resp=%q", req, resp)
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Get() error is not the underlying read error: %v", err)
	}
}