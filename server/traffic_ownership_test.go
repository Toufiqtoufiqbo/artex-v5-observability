package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// TestTrafficOwnershipHandlers drives the traffic HTTP handlers with a real
// traffic store: the list / host picker / exchange read / blob read are scoped
// to the exchanges captured under the caller's own tasks, and unattributed
// exchanges stay admin-only.
func TestTrafficOwnershipHandlers(t *testing.T) {
	s, pg := withUsersDB(t)
	if _, err := pg.CreateFirstAdmin("root", "Root", bcryptOrFatal(t, "rootpass123")); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.CreateUser("alice", "Alice", bcryptOrFatal(t, "alicepass123"), pgdb.RoleOperator); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.CreateUser("bob", "Bob", bcryptOrFatal(t, "bobpass123"), pgdb.RoleViewer); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	tr, err := traffic.Open(dir, ":0")
	if err != nil {
		t.Fatalf("open traffic store: %v", err)
	}
	defer tr.Close()
	s.m.traffic = tr

	aliceTask, err := pg.CreateTaskWithOptions("traf-own-alice", "goal", pgdb.TaskCreateOptions{OwnerUsername: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	bobTask, err := pg.CreateTaskWithOptions("traf-own-bob", "goal", pgdb.TaskCreateOptions{OwnerUsername: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pg.DeleteTask(aliceTask.ID)
		_ = pg.DeleteTask(bobTask.ID)
	})

	seed := func(id, host string) {
		t.Helper()
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,'GET','/','http://'||?||'/',200,'text/plain',0,0,'')`, id, 1, host, host); err != nil {
			t.Fatalf("seed exchange %s: %v", id, err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,'','',NULL,'','',NULL)`, id); err != nil {
			t.Fatalf("seed body %s: %v", id, err)
		}
	}
	seed("ex-alice", "a.local")
	seed("ex-bob", "b.local")
	seed("ex-none", "c.local")
	for exID, taskID := range map[string]int64{"ex-alice": aliceTask.ID, "ex-bob": bobTask.ID} {
		if _, err := tr.DB().Exec(`INSERT INTO capture_ownership(exchange_id,task_id,captured_at,source) VALUES(?,?,1,'proxy')`, exID, taskID); err != nil {
			t.Fatalf("seed ownership %s: %v", exID, err)
		}
	}

	// A real content-addressed blob owned by alice's exchange.
	body := []byte("blob-body")
	sum := sha256.Sum256(body)
	blobHash := hex.EncodeToString(sum[:])
	blobDir := filepath.Join(dir, "_blobs", "sha256", blobHash[:2])
	if err := os.MkdirAll(blobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blobDir, blobHash+".bin"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`UPDATE exchange_bodies SET req_blob=? WHERE id='ex-alice'`, blobHash); err != nil {
		t.Fatal(err)
	}

	asAlice := func(method, target string) *http.Request {
		return findingsTestReq(method, target, "", "alice", pgdb.RoleOperator)
	}
	asBob := func(method, target string) *http.Request {
		return findingsTestReq(method, target, "", "bob", pgdb.RoleViewer)
	}
	asAdmin := func(method, target string) *http.Request {
		return findingsTestReq(method, target, "", "root", pgdb.RoleAdmin)
	}

	type listResp struct {
		Exchanges []struct {
			ID string `json:"id"`
		} `json:"exchanges"`
		Count int `json:"count"`
		Total int `json:"total"`
	}
	listIDs := func(t *testing.T, rec *httptest.ResponseRecorder) []string {
		t.Helper()
		var resp listResp
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("list json: %v body=%s", err, rec.Body.String())
		}
		out := make([]string, len(resp.Exchanges))
		for i, e := range resp.Exchanges {
			out[i] = e.ID
		}
		return out
	}

	rec := httptest.NewRecorder()
	s.getTraffic(rec, asAlice(http.MethodGet, "/api/traffic"))
	if rec.Code != http.StatusOK {
		t.Fatalf("alice list: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := listIDs(t, rec); len(got) != 1 || got[0] != "ex-alice" {
		t.Fatalf("alice traffic list = %v", got)
	}
	var cnt listResp
	if err := json.Unmarshal(rec.Body.Bytes(), &cnt); err != nil || cnt.Count != 1 || cnt.Total != 1 {
		t.Fatalf("alice traffic counts = %+v", cnt)
	}
	rec = httptest.NewRecorder()
	s.getTraffic(rec, asBob(http.MethodGet, "/api/traffic"))
	if rec.Code != http.StatusOK {
		t.Fatalf("bob list: status=%d", rec.Code)
	}
	if got := listIDs(t, rec); len(got) != 1 || got[0] != "ex-bob" {
		t.Fatalf("bob traffic list = %v", got)
	}
	rec = httptest.NewRecorder()
	s.getTraffic(rec, asAdmin(http.MethodGet, "/api/traffic"))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin list: status=%d", rec.Code)
	}
	if got := listIDs(t, rec); len(got) != 3 {
		t.Fatalf("admin traffic list = %v", got)
	}

	type hostsResp struct {
		Hosts []struct {
			Host  string `json:"host"`
			Count int    `json:"count"`
		} `json:"hosts"`
	}
	rec = httptest.NewRecorder()
	s.getTrafficHosts(rec, asAlice(http.MethodGet, "/api/traffic/hosts"))
	if rec.Code != http.StatusOK {
		t.Fatalf("alice hosts: status=%d", rec.Code)
	}
	var hr hostsResp
	if err := json.Unmarshal(rec.Body.Bytes(), &hr); err != nil {
		t.Fatal(err)
	}
	if len(hr.Hosts) != 1 || hr.Hosts[0].Host != "a.local" {
		t.Fatalf("alice hosts = %+v", hr.Hosts)
	}

	// Exchange reads: foreign / unattributed exchanges are refused.
	exchangeCases := []struct {
		name string
		id   string
		req  *http.Request
		want int
	}{
		{"alice foreign", "ex-bob", asAlice(http.MethodGet, "/api/traffic/exchange?id=ex-bob"), http.StatusForbidden},
		{"alice unattributed", "ex-none", asAlice(http.MethodGet, "/api/traffic/exchange?id=ex-none"), http.StatusForbidden},
		{"alice own", "ex-alice", asAlice(http.MethodGet, "/api/traffic/exchange?id=ex-alice"), http.StatusOK},
		{"bob unattributed", "ex-none", asBob(http.MethodGet, "/api/traffic/exchange?id=ex-none"), http.StatusForbidden},
		{"admin unattributed", "ex-none", asAdmin(http.MethodGet, "/api/traffic/exchange?id=ex-none"), http.StatusOK},
		{"admin foreign", "ex-bob", asAdmin(http.MethodGet, "/api/traffic/exchange?id=ex-bob"), http.StatusOK},
		{"missing", "ex-missing", asAdmin(http.MethodGet, "/api/traffic/exchange?id=ex-missing"), http.StatusNotFound},
	}
	for _, tc := range exchangeCases {
		rec = httptest.NewRecorder()
		s.getTrafficExchange(rec, tc.req)
		if rec.Code != tc.want {
			t.Errorf("getTrafficExchange %s: status=%d want %d body=%s", tc.name, rec.Code, tc.want, rec.Body.String())
		}
	}

	// Blob reads: ownership of ANY referencing exchange is sufficient.
	blobCases := []struct {
		name string
		hash string
		req  *http.Request
		want int
	}{
		{"alice own blob", blobHash, asAlice(http.MethodGet, "/api/traffic/blob?hash="+blobHash), http.StatusOK},
		{"alice unknown blob", "0000000000000000000000000000000000000000000000000000000000000000", asAlice(http.MethodGet, "/api/traffic/blob?hash=0000000000000000000000000000000000000000000000000000000000000000"), http.StatusForbidden},
		{"admin unknown blob", "0000000000000000000000000000000000000000000000000000000000000000", asAdmin(http.MethodGet, "/api/traffic/blob?hash=0000000000000000000000000000000000000000000000000000000000000000"), http.StatusNotFound},
	}
	for _, tc := range blobCases {
		rec = httptest.NewRecorder()
		s.getTrafficBlob(rec, tc.req)
		if rec.Code != tc.want {
			t.Errorf("getTrafficBlob %s: status=%d want %d body=%s", tc.name, rec.Code, tc.want, rec.Body.String())
		}
	}
	rec = httptest.NewRecorder()
	s.getTrafficBlob(rec, asAlice(http.MethodGet, "/api/traffic/blob?hash="+blobHash))
	if rec.Code != http.StatusOK || string(rec.Body.Bytes()) != string(body) {
		t.Fatalf("alice blob body: status=%d body=%q", rec.Code, rec.Body.String())
	}
}

// TestTrafficAuthzFailsClosedWithoutRegistry verifies the exchange/blob
// ownership checks fail closed (503) when the PostgreSQL task registry is
// unavailable: serving foreign traffic without being able to resolve its owner
// is not an option.
func TestTrafficAuthzFailsClosedWithoutRegistry(t *testing.T) {
	dir := t.TempDir()
	tr, err := traffic.Open(dir, ":0")
	if err != nil {
		t.Fatalf("open traffic store: %v", err)
	}
	defer tr.Close()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('ex-1',1,'a.local','GET','/','http://a.local/',200,'text/plain',0,0,'')`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO capture_ownership(exchange_id,task_id,captured_at,source) VALUES('ex-1',7,1,'proxy')`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES('ex-1','','',NULL,'','',NULL)`); err != nil {
		t.Fatal(err)
	}

	// A server without a task registry: ownership cannot be resolved.
	s := &Server{m: &Manager{traffic: tr}}
	rec := httptest.NewRecorder()
	s.getTrafficExchange(rec, findingsTestReq(http.MethodGet, "/api/traffic/exchange?id=ex-1", "", "alice", pgdb.RoleOperator))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("exchange authz without registry: status=%d want 503 body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.getTrafficBlob(rec, findingsTestReq(http.MethodGet, "/api/traffic/blob?hash=abc", "", "alice", pgdb.RoleOperator))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("blob authz without registry: status=%d want 503 body=%s", rec.Code, rec.Body.String())
	}
	// Admins and actor-less requests are unaffected by the missing registry.
	rec = httptest.NewRecorder()
	s.getTrafficExchange(rec, findingsTestReq(http.MethodGet, "/api/traffic/exchange?id=ex-1", "", "", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("actor-less exchange read: status=%d want 200 body=%s", rec.Code, rec.Body.String())
	}
}
