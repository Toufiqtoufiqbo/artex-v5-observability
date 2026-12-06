package evidence

import (
	"context"
	"strings"
	"testing"
	"time"
)

func seedAutobindExchange(t *testing.T, s *Store, id string, status int) {
	t.Helper()
	_, err := s.Traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,'127.0.0.1','GET','/api/products',?,?,?,0,64,'')`,
		id, time.Now().Unix(), "http://127.0.0.1:3000/api/products", status, "application/json")
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		id, "GET /api/products HTTP/1.1\nHost: 127.0.0.1:3000\n", []byte(""), "HTTP 401\n", []byte(`{"error":"UnauthorizedError: No Authorization header was found"}`))
	if err != nil {
		t.Fatal(err)
	}
}

func seedAutobindExchangeAt(t *testing.T, s *Store, id, method, rawURL, host, path string, status, respLen int) {
	t.Helper()
	_, err := s.Traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,0,?,'')`,
		id, time.Now().Unix(), host, method, path, rawURL, status, "text/html", respLen)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		id, method+" "+path+" HTTP/1.1\nHost: "+host+"\n", []byte(""), "HTTP 201\n", []byte(strings.Repeat("x", respLen)))
	if err != nil {
		t.Fatal(err)
	}
}

func seedAutobindExchangeLen(t *testing.T, s *Store, id, rawURL string, status, respLen int) {
	t.Helper()
	_, err := s.Traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,'127.0.0.1','GET','/rest/products/search',?,?,?,0,?,'')`,
		id, time.Now().Unix(), rawURL, status, "application/json", respLen)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		id, "GET /rest/products/search HTTP/1.1\nHost: 127.0.0.1:3000\n", []byte(""), "HTTP 200\n", []byte(strings.Repeat("x", respLen)))
	if err != nil {
		t.Fatal(err)
	}
}

// A differential probe records baseline, true and false payloads with the same
// method/path/status. Binding must not fall back to "newest" and attach the
// false-payload exchange; it must prefer the exchange whose measured response
// length matches the proof length cited in the evidence.
func TestAutoBindPrefersMeasuredProofLength(t *testing.T) {
	store, in, _ := evidenceFixture(t)
	store.AutoBind = true
	seedAutobindExchangeLen(t, store, "ab-base", "http://127.0.0.1:3000/rest/products/search?q=1", 200, 12805)
	seedAutobindExchangeLen(t, store, "ab-true", "http://127.0.0.1:3000/rest/products/search?q=%27+OR+%271%27%3D%271", 200, 26978)
	seedAutobindExchangeLen(t, store, "ab-false", "http://127.0.0.1:3000/rest/products/search?q=%27+AND+%271%27%3D%272", 200, 30)
	citeTraffic(t, store, in.ExplorationID, "ab-base", "ab-true", "ab-false")

	in.Name = t.Name()
	in.Evidence = "ARTEX Probe oracle=sqli_boolean CONFIRMED on GET http://127.0.0.1:3000/rest/products/search param=q -> HTTP/1.1 200. Measurements: baseline(1): status=200 len=12805; true(' OR '1'='1): status=200 len=26978; false(' AND '1'='2): status=200 len=30."
	got, err := store.Record(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if len(got.Traffic.Bindings) != 1 {
		t.Fatalf("want 1 binding, got %d", len(got.Traffic.Bindings))
	}
	if got.Traffic.Bindings[0].Snapshot.SourceTrafficID != "ab-true" {
		t.Fatalf("bound wrong exchange: %s (want ab-true)", got.Traffic.Bindings[0].Snapshot.SourceTrafficID)
	}
}

func TestAutoBindFromEvidenceExactMatch(t *testing.T) {
	store, in, _ := evidenceFixture(t)
	store.AutoBind = true
	seedAutobindExchange(t, store, "autobind-exact-1", 401)
	citeTraffic(t, store, in.ExplorationID, "autobind-exact-1")
	in.Name = t.Name()
	// The evidence names its own target by absolute URL: that host is the
	// attribution boundary (the recorder is process-wide, so host-less evidence
	// has nothing to bind to).
	in.Evidence = "HTTP 401 response: 'UnauthorizedError: No Authorization header was found' from GET http://127.0.0.1:3000/api/products"

	got, err := store.Record(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if len(got.Traffic.Bindings) != 1 {
		t.Fatalf("want 1 auto-bound exchange, got %d", len(got.Traffic.Bindings))
	}
	if got.Traffic.Bindings[0].Snapshot.SourceTrafficID != "autobind-exact-1" {
		t.Fatalf("bound wrong exchange: %s", got.Traffic.Bindings[0].Snapshot.SourceTrafficID)
	}
}

// TestAutoBindOracleStoredXSSEvidence pins the exact evidence shape the stored
// XSS oracle writes: a POST write line and a separate GET read-back line on the
// same host. Both exchanges must bind when auto-binding is enabled — this is
// the case that produced traffic_count=0 in the lab campaign, where capture was
// on but the operator switch was off.
func TestAutoBindOracleStoredXSSEvidence(t *testing.T) {
	store, in, _ := evidenceFixture(t)
	store.AutoBind = true
	seedAutobindExchangeAt(t, store, "xss-write", "POST", "http://127.0.0.1:19005/comment", "127.0.0.1", "/comment", 201, 5)
	seedAutobindExchangeAt(t, store, "xss-read", "GET", "http://127.0.0.1:19005/comments", "127.0.0.1", "/comments", 200, 144)
	citeTraffic(t, store, in.ExplorationID, "xss-write", "xss-read")

	in.Name = t.Name()
	in.Evidence = "ARTEX Probe oracle=xss_stored returned CONFIRMED (verdict computed in Go) on POST http://127.0.0.1:19005/comment param=body -> HTTP/1.1 201. Measurements: read_url=http://127.0.0.1:19005/comments; read_status=200 read_len=144; evidence: POST http://127.0.0.1:19005/comment param=body -> GET http://127.0.0.1:19005/comments returned the unchanged payload (status 200)."
	got, err := store.Record(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	ids := map[string]bool{}
	for _, b := range got.Traffic.Bindings {
		ids[b.Snapshot.SourceTrafficID] = true
	}
	if !ids["xss-write"] || !ids["xss-read"] {
		t.Fatalf("expected both the write and read-back exchanges to bind, got %v", ids)
	}
}

func TestAutoBindSkippedWhenDisabledOrAmbiguous(t *testing.T) {
	store, in, _ := evidenceFixture(t)
	seedAutobindExchange(t, store, "autobind-exact-2", 401)

	// Switch off: no refs may be invented from free text.
	in.Name = t.Name() + "-disabled"
	in.Evidence = "HTTP 401 response from GET /api/products"
	got, err := store.Record(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("Record(disabled): %v", err)
	}
	if len(got.Traffic.Bindings) != 0 {
		t.Fatalf("AutoBind off must not bind, got %d", len(got.Traffic.Bindings))
	}

	// Switch on but no status code in the evidence: never guess by path alone.
	store.AutoBind = true
	in.Name = t.Name() + "-ambiguous"
	in.Evidence = "GET /api/products returned an error"
	got, err = store.Record(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("Record(ambiguous): %v", err)
	}
	if len(got.Traffic.Bindings) != 0 {
		t.Fatalf("ambiguous evidence must not bind, got %d", len(got.Traffic.Bindings))
	}
}

func TestProbesFromEvidenceStatusBeforeRequest(t *testing.T) {
	// Real reporter wording: "HTTP 200 response from POST /path ... baseline
	// returns HTTP 401". The nearest status is 200, not the later baseline 401.
	text := "HTTP 200 response from POST http://127.0.0.1:3000/rest/user/login with email payload; wrong credentials return HTTP 401"
	probes := probesFromEvidence(text)
	if len(probes) != 1 || probes[0].Status != "200" || probes[0].Path != "/rest/user/login" {
		t.Fatalf("wrong probe: %+v", probes)
	}
}

func TestProbesFromEvidence(t *testing.T) {
	probes := probesFromEvidence("Baseline: GET /api/products -> HTTP 200\nInjection: POST /login -> status=401")
	if len(probes) != 2 {
		t.Fatalf("want 2 probes, got %+v", probes)
	}
	if probes[0].Method != "GET" || probes[0].Path != "/api/products" || probes[0].Status != "200" {
		t.Fatalf("bad first probe: %+v", probes[0])
	}
	if probes[1].Method != "POST" || probes[1].Status != "401" {
		t.Fatalf("bad second probe: %+v", probes[1])
	}
	if got := probesFromEvidence("vulnerability looks likely but nothing was triggered"); got != nil {
		t.Fatalf("suspicion-only text produced probes: %+v", got)
	}
}

// The recorder is process-wide, so an unrestricted method/path/status search used
// to bind a finding in one task to an exchange recorded by another (identical path
// on a different host = fabricated proof). Auto-binding must now refuse evidence
// that names another host, or names none at all.
func TestAutoBindRefusesForeignHost(t *testing.T) {
	store, in, _ := evidenceFixture(t)
	store.AutoBind = true
	seedAutobindExchange(t, store, "ab-foreign", 401)

	in.Name = t.Name()
	in.Evidence = "HTTP 401 from GET http://some-other-host.example/api/products (no exchange recorded here)"
	got, err := store.Record(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if len(got.Traffic.Bindings) != 0 {
		t.Fatalf("evidence naming another host must not bind: %d binding(s)", len(got.Traffic.Bindings))
	}
}

func TestAutoBindRefusesHostlessEvidence(t *testing.T) {
	store, in, _ := evidenceFixture(t)
	store.AutoBind = true
	seedAutobindExchange(t, store, "ab-hostless", 401)

	in.Name = t.Name()
	in.Evidence = "HTTP 401 response from GET /api/products"
	got, err := store.Record(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if len(got.Traffic.Bindings) != 0 {
		t.Fatalf("host-less evidence has no attribution boundary and must not bind: %d binding(s)", len(got.Traffic.Bindings))
	}
}
