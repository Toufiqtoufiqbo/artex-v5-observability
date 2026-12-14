package evidence

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// End-to-end: a credential carried in the URL (query OR fragment) must not
// survive into the portable evidence snapshot, the serialized finding, or the
// export directory. The raw traffic copy keeps the original URL, because the
// recorder is the operator's own record.
//
// Runs against a disposable PostgreSQL database (CI provides one); it skips
// locally when ARTEX_PG_DSN is not set.
func TestSnapshotsScrubCredentialsFromURLQueryAndFragment(t *testing.T) {
	cases := []struct{ name, url string }{
		{"query", "http://127.0.0.1:19007/api/account?password=URLSECRET123"},
		{"fragment", "http://127.0.0.1:19007/callback#access_token=URLSECRET123"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			store, in, dir := evidenceFixture(t)
			id := "url-scrub-" + c.name
			body := []byte(`{"id":1,"role":"admin","user":"nora"}`)
			if _, err := store.Traffic.DB().Exec(
				`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,'127.0.0.1','GET','/api/account',?,200,'application/json',0,?,'')`,
				id, time.Now().Unix(), c.url, len(body)); err != nil {
				t.Fatal(err)
			}
			if _, err := store.Traffic.DB().Exec(
				`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
				id, "GET /api/account HTTP/1.1\nHost: 127.0.0.1\n", []byte(""), "HTTP 200\n", body); err != nil {
				t.Fatal(err)
			}
			citeTraffic(t, store, in.ExplorationID, id)
			in.Name = t.Name()
			in.Evidence = "GET " + c.url + " -> HTTP 200"
			got, err := store.Record(context.Background(), in, []db.TrafficRef{{TrafficID: id, Role: "proof"}})
			if err != nil {
				t.Fatalf("Record: %v", err)
			}
			if len(got.Traffic.Bindings) != 1 {
				t.Fatalf("expected one binding, got %+v", got.Traffic.Bindings)
			}
			snap := got.Traffic.Bindings[0].Snapshot

			// 1. The normalized snapshot itself.
			if strings.Contains(snap.URL, "URLSECRET123") {
				t.Fatalf("credential left in the evidence snapshot URL: %q", snap.URL)
			}
			// 2. Serialized finding output (the JSON every API/export consumer sees).
			if blob, err := json.Marshal(snap); err != nil {
				t.Fatal(err)
			} else if strings.Contains(string(blob), "URLSECRET123") {
				t.Fatalf("credential left in the serialized snapshot: %s", blob)
			}
			// 3. The export copy of the portable evidence: the snapshot metadata
			// and the bodies are what an archive ships.
			dest := dir + "/export"
			snaps := make([]db.TrafficEvidenceSnapshot, 0, len(got.Traffic.Bindings))
			for _, b := range got.Traffic.Bindings {
				snaps = append(snaps, b.Snapshot)
			}
			if err := store.CopySnapshots(context.Background(), snaps, dest); err != nil {
				t.Fatalf("CopySnapshots: %v", err)
			}
			if secret := findInTree(t, dest, "URLSECRET123"); secret != "" {
				t.Fatalf("credential present in exported evidence: %s", secret)
			}
			// 4. The raw recorder copy is untouched (operator's own record).
			var raw string
			if err := store.Traffic.DB().QueryRow(`SELECT url FROM exchanges WHERE id=?`, id).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(raw, "URLSECRET123") {
				t.Fatalf("traffic recorder URL was modified: %q", raw)
			}
			// Non-secret parts of the URL survive.
			if !strings.Contains(snap.URL, "/api/account") && !strings.Contains(snap.URL, "/callback") {
				t.Fatalf("URL path lost: %q", snap.URL)
			}
		})
	}
}

// findInTree reports the first path under root whose bytes contain needle.
func findInTree(t *testing.T, root, needle string) string {
	t.Helper()
	var hit string
	if err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		if strings.Contains(string(b), needle) {
			hit = path
		}
		return nil
	}); err != nil && !os.IsNotExist(err) {
		t.Fatalf("walk %s: %v", root, err)
	}
	return hit
}
