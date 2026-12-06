package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// Oracle precision: a CONFIRMED verdict must come from a reproducible
// differential, never from a single coincidence (a varying response body, a
// coincidental "49", a JSON API echoing the payload, or a slow-but-uniformly-slow
// endpoint). Each pair below pins one side of that line, so neither a hardening
// regression nor a silent "everything confirms" failure can slip in.

// runOracle executes one oracle in-process with a loopback-scoped target (the
// oracles go through doHTTP, which enforces task scope).
func runOracle(t *testing.T, kind, url, readURL, param string) string {
	t.Helper()
	seedLoopbackScope(t, url)
	in := map[string]any{"kind": kind, "url": url, "param": param}
	if readURL != "" {
		in["read_url"] = readURL
	}
	return probe(t, in)
}

func oracleText(t *testing.T, fn func(context.Context, probeTarget) (actool.Result, error), tg probeTarget) string {
	t.Helper()
	res, err := fn(context.Background(), tg)
	if err != nil {
		t.Fatalf("oracle: %v", err)
	}
	return res.Flatten()
}

// --- sqli_boolean: a per-request varying body must not confirm ---

func TestSQLiBooleanNonDeterministicBodyDoesNotConfirm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Every response differs: this is what a nonce/CSRF-bearing page or a
		// verbose SQL error page looks like. The old rule ("true body is not in
		// the false set") confirmed injection here.
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html>token=%d random=%.9f id=1</html>", time.Now().UnixNano(), float64(time.Now().UnixNano()%100000000)/1e8)
	}))
	defer srv.Close()

	out := runOracle(t, "sqli_boolean", srv.URL+"/search", "", "q")
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("varying responses must not confirm SQLi: %s", out)
	}
	if !strings.Contains(out, "not reproducible") {
		t.Fatalf("verdict should explain WHY (non-determinism): %s", out)
	}
}

func TestSQLiBooleanDeterministicDifferentialStillConfirms(t *testing.T) {
	// Truth table driven only by the payload's SQL effect: the oracle MUST still
	// confirm a real boolean-based difference, so the determinism gate did not
	// disable the oracle.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		switch {
		case strings.Contains(q, "1'='1") || strings.Contains(q, "1=1"):
			fmt.Fprint(w, "<html>Welcome, admin</html>")
		case strings.Contains(q, "1'='2") || strings.Contains(q, "1=2"):
			fmt.Fprint(w, "<html>invalid credentials</html>")
		default:
			fmt.Fprint(w, "<html>search results</html>")
		}
	}))
	defer srv.Close()

	out := runOracle(t, "sqli_boolean", srv.URL+"/search", "", "q")
	if !strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("a real boolean differential must still confirm: %s", out)
	}
}

// --- sqli_time: uniformly slow endpoint must not confirm, real SLEEP must ---

func TestSQLiTimeUniformlySlowEndpointDoesNotConfirm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Second) // always slow, never because of the payload
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	out := runOracle(t, "sqli_time", srv.URL+"/search", "", "q")
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("a uniformly slow endpoint must not confirm injected SLEEP: %s", out)
	}
	if !strings.Contains(out, "baseline itself is that slow") {
		t.Fatalf("verdict should explain the noise-margin rejection: %s", out)
	}
}

func TestSQLiTimePayloadDelayConfirms(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "SLEEP") {
			time.Sleep(3 * time.Second)
		}
		fmt.Fprint(w, "ok") // fast baseline
	}))
	defer srv.Close()

	out := runOracle(t, "sqli_time", srv.URL+"/search", "", "q")
	if !strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("a real payload delay must still confirm: %s", out)
	}
}

// --- ssti_eval: a coincidental "49" must not confirm ---

func TestSSTICoincidentalNumberDoesNotConfirm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// A page that happens to contain 49 (price/count/length) but never
		// evaluates anything: the old oracle confirmed on 49 alone.
		fmt.Fprint(w, "<html>record 49 of 1337 rows loaded</html>")
	}))
	defer srv.Close()

	out := runOracle(t, "ssti_eval", srv.URL+"/render", "", "tpl")
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("a coincidental 49 must not confirm SSTI: %s", out)
	}
}

func TestSSTIRealEvaluationConfirms(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch v := r.URL.Query().Get("tpl"); v {
		case "${7*7}", "{{7*7}}", "<%= 7*7 %>":
			fmt.Fprint(w, "<html>rendered: 49</html>")
		case "${1337*1337}", "{{1337*1337}}", "<%= 1337*1337 %>":
			fmt.Fprint(w, "<html>rendered: 1787569</html>")
		default:
			fmt.Fprint(w, "<html>rendered: "+v+"</html>")
		}
	}))
	defer srv.Close()

	out := runOracle(t, "ssti_eval", srv.URL+"/render", "", "tpl")
	if !strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("a real double evaluation must confirm: %s", out)
	}
}

// --- path_traversal: a target-specific sentinel must confirm, an echo must not ---

func TestTraversalSentinelConfirms(t *testing.T) {
	// A fixture that serves its own canary instead of /etc/passwd used to be a
	// false negative: the oracle only knew system-file signatures.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("file")
		if strings.Contains(name, "..") {
			fmt.Fprint(w, "LAB_TRAVERSAL_SENTINEL_7F3A9C\n")
			return
		}
		fmt.Fprint(w, "safe file: "+name)
	}))
	defer srv.Close()

	out := runOracle(t, "path_traversal", srv.URL+"/file", "", "file")
	if !strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("a reproducible sentinel leak must confirm: %s", out)
	}
	if !strings.Contains(out, "leak_marker:LAB_TRAVERSAL_SENTINEL_7F3A9C") {
		t.Fatalf("the sentinel should be named in the evidence: %s", out)
	}
}

func TestTraversalEchoDoesNotConfirm(t *testing.T) {
	// The endpoint reflects the parameter. The body carries the payload, so the
	// path was not dereferenced and this is not a leak.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "serving: "+r.URL.Query().Get("file"))
	}))
	defer srv.Close()

	out := runOracle(t, "path_traversal", srv.URL+"/file", "", "file")
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("an echoed payload must not confirm traversal: %s", out)
	}
}

func TestTraversalStaticTokenDoesNotConfirm(t *testing.T) {
	// A page that always renders an API_TOKEN-like banner must not confirm: the
	// marker is present for the benign baseline too.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "welcome API_TOKEN_ABC123")
	}))
	defer srv.Close()

	out := runOracle(t, "path_traversal", srv.URL+"/file", "", "file")
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("a static page token must not confirm traversal: %s", out)
	}
}

// --- xss_stored: a non-HTML read-back must not confirm ---

func TestXSSStoredNonHTMLReadBackDoesNotConfirm(t *testing.T) {
	var stored atomic.Value
	stored.Store("")
	mux := http.NewServeMux()
	mux.HandleFunc("/write", func(w http.ResponseWriter, r *http.Request) {
		stored.Store(r.URL.Query().Get("q"))
		fmt.Fprint(w, "stored")
	})
	mux.HandleFunc("/read", func(w http.ResponseWriter, r *http.Request) {
		// JSON API / log endpoint: the marker round-trips, but nothing executes.
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"entry":"%s"}`, stored.Load())
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	out := runOracle(t, "xss_stored", srv.URL+"/write", srv.URL+"/read", "q")
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("non-HTML read-back must not confirm stored XSS: %s", out)
	}
}

func TestHTMLExecutableContext(t *testing.T) {
	cases := map[string]bool{
		"text/html": true, "text/html; charset=utf-8": true,
		"application/xhtml+xml": true, "TEXT/HTML": true,
		"application/json": false, "text/plain": false,
		"application/rss+xml": false, "": false,
	}
	for ct, want := range cases {
		h := http.Header{}
		if ct != "" {
			h.Set("Content-Type", ct)
		}
		if got := htmlExecutableContext(h); got != want {
			t.Errorf("htmlExecutableContext(%q) = %v, want %v", ct, got, want)
		}
		if got := htmlExecutableContext(nil); got {
			t.Error("nil header must not be HTML")
		}
	}
}
