package evidence

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestScrubSecrets(t *testing.T) {
	cases := []struct{ in, wantNot, wantKeep string }{
		{`{"api_token":"LAB2_IDOR_TOKEN_C41D","role":"admin"}`, "LAB2_IDOR_TOKEN_C41D", `"role":"admin"`},
		{`{"token":"LAB_ADMIN_TOKEN"}`, "LAB_ADMIN_TOKEN", ""},
		{`{"id":1,"user":"nora","email":"nora@lab2.local","role":"user"}`, "zzz-not-present", `"role":"user"`},
		{`{"password":"hunter2","ok":true}`, "hunter2", `"ok":true`},
		{`password=hunter2&x=1`, "hunter2", "x=1"},
		{`Authorization: Bearer abc.def.ghi`, "abc.def.ghi", ""},
		{`Cookie: session=abc123`, "abc123", ""},
		{`Set-Cookie: session=def456; HttpOnly`, "def456", ""},
		{`{"access_token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"}`, "eyJhbGciOiJIUzI1NiJ9", ""},
		{`Basic dXNlcjpwYXNz`, "dXNlcjpwYXNz", ""},
	}
	for _, c := range cases {
		got := scrubString(c.in)
		if c.wantNot != "" && strings.Contains(got, c.wantNot) {
			t.Fatalf("secret not scrubbed: %q -> %q (still contains %q)", c.in, got, c.wantNot)
		}
		if c.wantKeep != "" && !strings.Contains(got, c.wantKeep) {
			t.Fatalf("non-secret content lost: %q -> %q (want %q)", c.in, got, c.wantKeep)
		}
	}
	// A JWT anywhere in text is redacted even without a key.
	jwt := `Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c`
	if strings.Contains(scrubString(jwt), "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c") {
		t.Fatal("JWT signature not scrubbed")
	}
}

// Bound snapshots must not persist credentials, and scrubbing must not break
// the content-addressed hash/length verification of the stored body.
func TestBoundSnapshotScrubsSecrets(t *testing.T) {
	store, in, _ := evidenceFixture(t)
	id := "scrub-secret"
	reqHead := "GET /api/account HTTP/1.1\nHost: 127.0.0.1\nAuthorization: Bearer SECRETTOKEN123\nCookie: session=abc123\n"
	respHead := "HTTP 200\nContent-Type: application/json\nSet-Cookie: session=def456; HttpOnly\n"
	body := []byte(`{"id":1,"api_token":"SECRETTOKEN123","role":"admin","user":"nora"}`)
	_, err := store.Traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,'127.0.0.1','GET','/api/account',?,200,'application/json',0,?,'')`, id, time.Now().Unix(), "http://127.0.0.1:19006/api/account", len(body))
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`, id, reqHead, []byte(""), respHead, body)
	if err != nil {
		t.Fatal(err)
	}
	citeTraffic(t, store, in.ExplorationID, id)

	in.Name = t.Name()
	in.Evidence = "GET http://127.0.0.1:19006/api/account -> HTTP/1.1 200"
	got, err := store.Record(context.Background(), in, []db.TrafficRef{{TrafficID: id, Role: "proof"}})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if len(got.Traffic.Bindings) != 1 {
		t.Fatalf("expected one binding, got %+v", got.Traffic.Bindings)
	}
	snap := got.Traffic.Bindings[0].Snapshot

	// Header secrets are redacted in the portable snapshot.
	for _, hay := range []string{snap.ReqHead, snap.RespHead} {
		if strings.Contains(hay, "SECRETTOKEN123") || strings.Contains(hay, "abc123") || strings.Contains(hay, "def456") {
			t.Fatalf("credential left in snapshot headers: %q", hay)
		}
	}
	// Body secrets are redacted on disk; non-secret proof content remains.
	f, _, err := store.OpenBody(snap, "response")
	if err != nil {
		t.Fatalf("OpenBody: %v", err)
	}
	defer f.Close()
	stored, _ := io.ReadAll(f)
	if strings.Contains(string(stored), "SECRETTOKEN123") {
		t.Fatalf("credential left in stored evidence body: %s", stored)
	}
	if !strings.Contains(string(stored), `"role":"admin"`) || !strings.Contains(string(stored), `"user":"nora"`) {
		t.Fatalf("non-secret proof content lost: %s", stored)
	}
	// The hash/length still verify against the scrubbed bytes.
	if v := store.validateBindings(got.FindingID, got.Traffic.Version, got.Traffic.Bindings); v.State != EvidenceValid {
		t.Fatalf("evidence invalid after scrubbing: %+v", v)
	}
	// The raw traffic copy is untouched; only the portable evidence is scrubbed.
	var raw []byte
	if err := store.Traffic.DB().QueryRow(`SELECT resp_body FROM exchange_bodies WHERE id=?`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "SECRETTOKEN123") {
		t.Fatalf("traffic store raw body was modified: %s", raw)
	}
}

func TestScrubDoesNotPanicOnEmpty(t *testing.T) {
	if len(ScrubSecrets(nil)) != 0 {
		t.Fatal("nil input must stay empty")
	}
	if scrubString("") != "" {
		t.Fatal("empty string must stay empty")
	}
}
