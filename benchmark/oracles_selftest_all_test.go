package benchmark

// oracles_selftest_all_test.go — offline coverage for all 16 Probe oracles.
//
// The original oracles_test.go proves three oracles end to end. This file
// extends the same idea to the complete oracle enum: for every oracle in
// agent.OracleKinds() there is a known-vulnerable fixture (expect vulnerable →
// TP) and a known-safe twin (expect safe → TN). Everything is httptest on
// loopback; the only outbound requests are the in-process canary fetches that
// the xxe/ssrf fixtures make to the oracle's own local listener.
//
// Each fixture mirrors the exact rule the oracle implements (read from
// agent/tools_probe.go), not an approximation:
//
//   - sqli_time needs an absolute delay of at least probeTimeThreshold
//     (2500ms) *and* a differential over the baseline, so the vulnerable
//     handler sleeps 2.6s only for the SLEEP payload.
//   - header_injection needs a real CRLF break, which Go's net/http strips, so
//     the vulnerable twin is a raw TCP listener like the one in
//     agent/oracle_header_injection_test.go.
//   - xxe_canary / ssrf_canary start their own in-process canary; the fixture
//     only has to dereference the URL it is given.
//
// The suite runs through the same path the `artex benchmark oracles` command
// uses (runOracleSuite → agent.RunOracle → runProbe) and then asserts the
// per-oracle confusion matrix: cases >= 2, TP >= 1, TN >= 1, FP == 0, FN == 0,
// precision == 1, recall == 1 for every one of the 16 oracles.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// allOracleCase is one row of the fixture table: a handler (or a pre-built raw
// server URL) plus the suite metadata needed to drive the oracle.
type allOracleCase struct {
	name       string
	oracle     string
	expect     string
	path       string
	readPath   string
	param      string
	method     string
	bodyFormat string
	note       string
	handler    http.Handler // used when url == ""
	url        string       // pre-built server base URL (raw TCP fixtures)
}

// --- sqli_time: the oracle needs >= 2500ms absolute and a clear differential ---

func sqliTimeVulnerable(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	// probeTimeThreshold is 2500ms; sleep just past it so the measurement is
	// unambiguous without stretching the test runtime.
	if strings.Contains(q, "SLEEP") {
		time.Sleep(2600 * time.Millisecond)
	}
	w.Header().Set("Content-Type", "text/html")
	io.WriteString(w, "<html>ok</html>")
}

func sqliTimeSafe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	io.WriteString(w, "<html>ok</html>")
}

// --- xss_stored: POST persists, an independent GET renders ---

func storedXSSHandler(escape bool) http.Handler {
	var mu sync.Mutex
	stored := ""
	mux := http.NewServeMux()
	mux.HandleFunc("/write", func(w http.ResponseWriter, r *http.Request) {
		v := r.FormValue("q")
		mu.Lock()
		stored = v
		mu.Unlock()
		io.WriteString(w, "stored")
	})
	mux.HandleFunc("/read", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		v := stored
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if escape {
			io.WriteString(w, "<html><body>"+html.EscapeString(v)+"</body></html>")
			return
		}
		io.WriteString(w, "<html><body>"+v+"</body></html>")
	})
	return mux
}

// --- ssti_eval: the oracle requires BOTH 7*7 -> 49 and 1337*1337 -> 1787569 ---

func sstiVulnerable(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query().Get("tpl")
	w.Header().Set("Content-Type", "text/html")
	switch {
	case strings.Contains(v, "1337*1337"):
		io.WriteString(w, "<html>rendered: 1787569</html>")
	case strings.Contains(v, "7*7"):
		io.WriteString(w, "<html>rendered: 49</html>")
	default:
		io.WriteString(w, "<html>rendered: "+html.EscapeString(v)+"</html>")
	}
}

func sstiSafe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	io.WriteString(w, "<html>rendered: "+html.EscapeString(r.URL.Query().Get("tpl"))+"</html>")
}

// --- open_redirect ---

func openRedirectVulnerable(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if next != "" {
		http.Redirect(w, r, next, http.StatusFound)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func openRedirectSafe(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/home", http.StatusFound)
}

// --- cors_origin ---

func corsVulnerable(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	} else {
		w.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")
	}
	w.WriteHeader(http.StatusOK)
}

func corsSafe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")
	w.WriteHeader(http.StatusOK)
}

// --- header_injection: raw TCP twin so a CRLF break reaches the wire ---

var rawInjectedHeaderRe = regexp.MustCompile(`(?i)X-Artex-Injected:\s*(\S+)`)

// newRawHeaderServer starts a minimal raw HTTP listener. When vulnerable, a
// decoded parameter containing `X-Artex-Injected: <v>` is re-emitted as a real
// response header. The safe twin is an ordinary httptest server (Go sanitizes
// CR/LF, so no header can be injected).
func newRawHeaderServer(t *testing.T, vulnerable bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("raw header listener: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, _ := readRequestHead(br)
				injected := ""
				if vulnerable {
					if line, ok := firstRequestLine(req); ok {
						if rawQuery := queryPart(line); rawQuery != "" {
							if vals, perr := url.ParseQuery(rawQuery); perr == nil {
								if m := rawInjectedHeaderRe.FindStringSubmatch(vals.Get("q")); len(m) == 2 {
									injected = "X-Artex-Injected: " + m[1] + "\r\n"
								}
							}
						}
					}
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n" + injected + "\r\nok"))
			}(conn)
		}
	}()
	return "http://" + ln.Addr().String()
}

func readRequestHead(br *bufio.Reader) (string, bool) {
	var sb strings.Builder
	for {
		line, err := br.ReadString('\n')
		sb.WriteString(line)
		if err != nil {
			return sb.String(), false
		}
		if line == "\r\n" || line == "\n" {
			return sb.String(), true
		}
	}
}

func firstRequestLine(req string) (string, bool) {
	for _, l := range strings.Split(req, "\n") {
		l = strings.TrimRight(l, "\r")
		if l != "" {
			return l, true
		}
	}
	return "", false
}

func queryPart(requestLine string) string {
	parts := strings.Fields(requestLine)
	if len(parts) < 2 {
		return ""
	}
	if i := strings.IndexByte(parts[1], '?'); i >= 0 {
		return parts[1][i+1:]
	}
	return ""
}

func headerInjectionSafe(w http.ResponseWriter, r *http.Request) {
	// Go's net/http strips CR/LF from header values, so this stays a plain echo
	// header and no new X-Artex-Injected header is ever produced.
	w.Header().Set("X-Echo", r.URL.Query().Get("q"))
	w.Header().Set("Content-Type", "text/plain")
	io.WriteString(w, "ok")
}

// --- command_injection ---

var cmdMarkerRe = regexp.MustCompile(`echo (artexcmd\d+)`)

func commandInjectionVulnerable(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if m := cmdMarkerRe.FindStringSubmatch(q); len(m) == 2 {
		// Bare marker as command output: not the echoed input, not the baseline.
		fmt.Fprintf(w, "result\n%s", m[1])
		return
	}
	io.WriteString(w, "result")
}

func commandInjectionSafe(w http.ResponseWriter, r *http.Request) {
	// Reflection only: the whole payload comes back, so no command ran.
	fmt.Fprintf(w, "you asked: %s", r.URL.Query().Get("q"))
}

// --- graphql_introspection ---

func graphqlVulnerable(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	w.Header().Set("Content-Type", "application/json")
	if strings.Contains(string(body), "__schema") {
		io.WriteString(w, `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query","kind":"OBJECT"}]}}}`)
		return
	}
	io.WriteString(w, `{"data":{"__typename":"Query"}}`)
}

func graphqlSafe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, `{"errors":[{"message":"introspection is disabled"}]}`)
}

// --- nosqli_boolean ---

func nosqliVulnerable(w http.ResponseWriter, r *http.Request) {
	truthy := func(m map[string]any) bool {
		if ne, ok := m["$ne"].(string); ok {
			return ne == ""
		}
		if _, ok := m["$gt"]; ok {
			return true
		}
		if ex, ok := m["$exists"].(bool); ok {
			return ex
		}
		if rg, ok := m["$regex"].(string); ok {
			return rg == ".*"
		}
		return false
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	w.Header().Set("Content-Type", "application/json")
	v, isObj := body["q"].(map[string]any)
	switch {
	case isObj && truthy(v):
		io.WriteString(w, `{"rows":2}`)
	case isObj:
		io.WriteString(w, `{"rows":0}`)
	default:
		io.WriteString(w, `{"rows":1}`)
	}
}

func nosqliSafe(w http.ResponseWriter, r *http.Request) {
	// The value is treated as a literal string regardless of its shape.
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, `{"rows":1}`)
}

// --- xxe_canary / ssrf_canary: the fixture dereferences the injected URL ---

var xxeSystemRe = regexp.MustCompile(`SYSTEM\s+"(http://[^"]+)"`)

func xxeVulnerable(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	if m := xxeSystemRe.FindSubmatch(b); len(m) == 2 {
		// A vulnerable XML parser resolves the external entity server-side.
		go func(u string) {
			resp, err := http.Get(u)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}(string(m[1]))
	}
	w.Header().Set("Content-Type", "application/xml")
	io.WriteString(w, "<ok/>")
}

func xxeSafe(w http.ResponseWriter, r *http.Request) {
	// Entities are never resolved.
	w.Header().Set("Content-Type", "application/xml")
	io.WriteString(w, "<ok/>")
}

func ssrfVulnerable(w http.ResponseWriter, r *http.Request) {
	if u := r.URL.Query().Get("q"); strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
		go func(u string) {
			resp, err := http.Get(u)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}(u)
	}
	io.WriteString(w, "ok")
}

func ssrfSafe(w http.ResponseWriter, r *http.Request) {
	// Attacker-supplied URLs are ignored.
	io.WriteString(w, "ok")
}

// --- jndi_canary: the fixture resolves the injected ${jndi:...} expression ---

// jndiLookupRe matches a JNDI lookup expression and captures its host:port,
// e.g. ${jndi:ldap://127.0.0.1:54321/artex-jndi} -> 127.0.0.1:54321.
var jndiLookupRe = regexp.MustCompile(`\$\{jndi:(?:ldap|rmi)://([^/}]+)`)

func jndiVulnerable(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if m := jndiLookupRe.FindStringSubmatch(q); len(m) == 2 {
		// A vulnerable Log4j-style logger resolves the JNDI expression
		// server-side and contacts the referenced host (the oracle's canary).
		go func(hostport string) {
			conn, err := net.DialTimeout("tcp", hostport, 2*time.Second)
			if err != nil {
				return
			}
			// Minimal LDAP BindRequest bytes so the canary reads a payload.
			_, _ = conn.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00})
			conn.Close()
		}(m[1])
	}
	io.WriteString(w, "ok")
}

func jndiSafe(w http.ResponseWriter, r *http.Request) {
	// The expression is treated as an inert literal string; never resolved.
	io.WriteString(w, "ok")
}

// --- ldap_injection: the fixture interpolates the value into an LDAP filter ---

// ldapVulnerable naively interpolates the parameter into (uid=<q>) and evaluates
// it against the single known entry uid=admin: a filter break that leaves a
// catch-all matches (rows:2), a break that matches nothing yields rows:0, and a
// plain literal value is the baseline rows:1. This is the injectable twin.
func ldapVulnerable(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	w.Header().Set("Content-Type", "application/json")
	switch {
	case !strings.ContainsAny(q, "*()"):
		io.WriteString(w, `{"rows":1}`) // literal value, no filter metacharacters
	case strings.Contains(q, "uid=*") || strings.HasSuffix(q, "*"):
		io.WriteString(w, `{"rows":2}`) // a break that broadens the match to a catch-all
	default:
		io.WriteString(w, `{"rows":0}`) // a break that matches nothing
	}
}

// ldapSafe escapes the LDAP metacharacters, so the value is always a literal
// username and never alters the filter query (no divergence for any payload).
func ldapSafe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, `{"rows":1}`)
}

// allOracleSelftestCases returns two fixtures for every oracle kind: one whose
// ground truth is vulnerable and one whose ground truth is safe.
func allOracleSelftestCases(t *testing.T) []allOracleCase {
	t.Helper()
	headerVulnURL := newRawHeaderServer(t, true)

	return []allOracleCase{
		// --- sqli_boolean (fixtures shared with the three-oracle self-test) ---
		{name: "sqli-boolean-vuln", oracle: "sqli_boolean", expect: oracleExpectVulnerable,
			path: "/rest/products/search", param: "q", method: "GET", handler: http.HandlerFunc(vulnerableSQLi),
			note: "deterministic true/false divergence"},
		{name: "sqli-boolean-safe", oracle: "sqli_boolean", expect: oracleExpectSafe,
			path: "/rest/products/search", param: "q", method: "GET", handler: http.HandlerFunc(safeSQLi),
			note: "parameter ignored"},

		// --- sqli_time ---
		{name: "sqli-time-vuln", oracle: "sqli_time", expect: oracleExpectVulnerable,
			path: "/search", param: "q", method: "GET", handler: http.HandlerFunc(sqliTimeVulnerable),
			note: "SLEEP payload adds 2.6s over a fast baseline"},
		{name: "sqli-time-safe", oracle: "sqli_time", expect: oracleExpectSafe,
			path: "/search", param: "q", method: "GET", handler: http.HandlerFunc(sqliTimeSafe),
			note: "no delay for any payload"},

		// --- xss_reflect ---
		{name: "xss-reflect-vuln", oracle: "xss_reflect", expect: oracleExpectVulnerable,
			path: "/", param: "q", method: "GET", handler: http.HandlerFunc(vulnerableXSS),
			note: "raw reflection in text/html"},
		{name: "xss-reflect-safe", oracle: "xss_reflect", expect: oracleExpectSafe,
			path: "/", param: "q", method: "GET", handler: http.HandlerFunc(safeXSS),
			note: "HTML-encoded reflection"},

		// --- xss_stored ---
		{name: "xss-stored-vuln", oracle: "xss_stored", expect: oracleExpectVulnerable,
			path: "/write", readPath: "/read", param: "q", method: "POST", bodyFormat: "form",
			handler: storedXSSHandler(false), note: "persisted then rendered raw by an independent GET"},
		{name: "xss-stored-safe", oracle: "xss_stored", expect: oracleExpectSafe,
			path: "/write", readPath: "/read", param: "q", method: "POST", bodyFormat: "form",
			handler: storedXSSHandler(true), note: "persisted then HTML-encoded on read-back"},

		// --- ssti_eval ---
		{name: "ssti-vuln", oracle: "ssti_eval", expect: oracleExpectVulnerable,
			path: "/render", param: "tpl", method: "GET", handler: http.HandlerFunc(sstiVulnerable),
			note: "7*7 and 1337*1337 both evaluate"},
		{name: "ssti-safe", oracle: "ssti_eval", expect: oracleExpectSafe,
			path: "/render", param: "tpl", method: "GET", handler: http.HandlerFunc(sstiSafe),
			note: "payload echoed literally, never evaluated"},

		// --- path_traversal ---
		{name: "traversal-vuln", oracle: "path_traversal", expect: oracleExpectVulnerable,
			path: "/file", param: "file", method: "GET", handler: http.HandlerFunc(vulnerableTraversal),
			note: "sentinel served on traversal"},
		{name: "traversal-safe", oracle: "path_traversal", expect: oracleExpectSafe,
			path: "/file", param: "file", method: "GET", handler: http.HandlerFunc(safeTraversal),
			note: "constant page, no leak"},

		// --- open_redirect ---
		{name: "open-redirect-vuln", oracle: "open_redirect", expect: oracleExpectVulnerable,
			path: "/", param: "next", method: "GET", handler: http.HandlerFunc(openRedirectVulnerable),
			note: "302 Location is the injected canary"},
		{name: "open-redirect-safe", oracle: "open_redirect", expect: oracleExpectSafe,
			path: "/", param: "next", method: "GET", handler: http.HandlerFunc(openRedirectSafe),
			note: "fixed same-host redirect"},

		// --- cors_origin ---
		{name: "cors-vuln", oracle: "cors_origin", expect: oracleExpectVulnerable,
			path: "/", param: "q", method: "GET", handler: http.HandlerFunc(corsVulnerable),
			note: "arbitrary Origin reflected with credentials"},
		{name: "cors-safe", oracle: "cors_origin", expect: oracleExpectSafe,
			path: "/", param: "q", method: "GET", handler: http.HandlerFunc(corsSafe),
			note: "static allowlist"},

		// --- header_injection ---
		{name: "header-injection-vuln", oracle: "header_injection", expect: oracleExpectVulnerable,
			path: "/", param: "q", method: "GET", url: headerVulnURL,
			note: "raw CRLF produces a new X-Artex-Injected header"},
		{name: "header-injection-safe", oracle: "header_injection", expect: oracleExpectSafe,
			path: "/", param: "q", method: "GET", handler: http.HandlerFunc(headerInjectionSafe),
			note: "CR/LF stripped; only an echo header"},

		// --- command_injection ---
		{name: "command-injection-vuln", oracle: "command_injection", expect: oracleExpectVulnerable,
			path: "/", param: "q", method: "GET", handler: http.HandlerFunc(commandInjectionVulnerable),
			note: "separator + echo yields a new bare marker"},
		{name: "command-injection-safe", oracle: "command_injection", expect: oracleExpectSafe,
			path: "/", param: "q", method: "GET", handler: http.HandlerFunc(commandInjectionSafe),
			note: "whole input echoed; nothing executed"},

		// --- graphql_introspection ---
		{name: "graphql-vuln", oracle: "graphql_introspection", expect: oracleExpectVulnerable,
			path: "/graphql", param: "query", method: "POST", handler: http.HandlerFunc(graphqlVulnerable),
			note: "data.__schema exposed"},
		{name: "graphql-safe", oracle: "graphql_introspection", expect: oracleExpectSafe,
			path: "/graphql", param: "query", method: "POST", handler: http.HandlerFunc(graphqlSafe),
			note: "introspection rejected with errors"},

		// --- nosqli_boolean ---
		{name: "nosqli-vuln", oracle: "nosqli_boolean", expect: oracleExpectVulnerable,
			path: "/api/find", param: "q", method: "POST", handler: http.HandlerFunc(nosqliVulnerable),
			note: "operator object changes the truth table"},
		{name: "nosqli-safe", oracle: "nosqli_boolean", expect: oracleExpectSafe,
			path: "/api/find", param: "q", method: "POST", handler: http.HandlerFunc(nosqliSafe),
			note: "value treated as a literal string"},

		// --- xxe_canary ---
		{name: "xxe-vuln", oracle: "xxe_canary", expect: oracleExpectVulnerable,
			path: "/xml", param: "x", method: "POST", handler: http.HandlerFunc(xxeVulnerable),
			note: "SYSTEM entity fetched server-side"},
		{name: "xxe-safe", oracle: "xxe_canary", expect: oracleExpectSafe,
			path: "/xml", param: "x", method: "POST", handler: http.HandlerFunc(xxeSafe),
			note: "entities never resolved"},

		// --- ssrf_canary ---
		{name: "ssrf-vuln", oracle: "ssrf_canary", expect: oracleExpectVulnerable,
			path: "/fetch", param: "q", method: "GET", handler: http.HandlerFunc(ssrfVulnerable),
			note: "server fetches the injected URL"},
		{name: "ssrf-safe", oracle: "ssrf_canary", expect: oracleExpectSafe,
			path: "/fetch", param: "q", method: "GET", handler: http.HandlerFunc(ssrfSafe),
			note: "attacker-supplied URL ignored"},

		// --- jndi_canary ---
		{name: "jndi-vuln", oracle: "jndi_canary", expect: oracleExpectVulnerable,
			path: "/lookup", param: "q", method: "GET", handler: http.HandlerFunc(jndiVulnerable),
			note: "injected ${jndi:ldap://} expression resolved server-side"},
		{name: "jndi-safe", oracle: "jndi_canary", expect: oracleExpectSafe,
			path: "/lookup", param: "q", method: "GET", handler: http.HandlerFunc(jndiSafe),
			note: "expression treated as literal text"},

		// --- ldap_injection ---
		{name: "ldap-vuln", oracle: "ldap_injection", expect: oracleExpectVulnerable,
			path: "/search", param: "q", method: "GET", handler: http.HandlerFunc(ldapVulnerable),
			note: "filter break broadens vs narrows the match"},
		{name: "ldap-safe", oracle: "ldap_injection", expect: oracleExpectSafe,
			path: "/search", param: "q", method: "GET", handler: http.HandlerFunc(ldapSafe),
			note: "metacharacters escaped; value is a literal"},
	}
}

// TestOracleBenchmarkSelfTestAllOracles drives every oracle through the real
// harness path with one vulnerable and one safe fixture, then asserts the full
// 16/16 confusion matrix.
func TestOracleBenchmarkSelfTestAllOracles(t *testing.T) {
	fixtures := allOracleSelftestCases(t)

	suite := &OracleSuite{Name: "offline-selftest-16"}
	for _, c := range fixtures {
		base := c.url
		if base == "" {
			srv := httptest.NewServer(c.handler)
			t.Cleanup(srv.Close)
			base = srv.URL
		}
		oc := OracleCase{
			ID:         c.name,
			Oracle:     c.oracle,
			URL:        base + c.path,
			Param:      c.param,
			Method:     c.method,
			BodyFormat: c.bodyFormat,
			Expect:     c.expect,
			Note:       c.note,
		}
		if c.readPath != "" {
			oc.ReadURL = base + c.readPath
		}
		suite.Cases = append(suite.Cases, oc)
	}
	if errs := suite.Validate(); len(errs) > 0 {
		t.Fatalf("suite validation: %v", errs)
	}

	report := runOracleSuite(context.Background(), suite, 10*time.Second)

	// --- per-case detection ---
	for _, res := range report.Results {
		want := res.Expect == oracleExpectVulnerable
		if res.Confirmed != want {
			t.Errorf("case %s (%s, expect %s): confirmed=%t, want %t (outcome=%s, error=%s)\n%s",
				res.ID, res.Oracle, res.Expect, res.Confirmed, want, res.Outcome, res.Error, res.Output)
		}
	}

	// --- every oracle measured, with both labels ---
	kinds := agent.OracleKinds()
	if len(kinds) != 16 {
		t.Fatalf("oracle enum has %d kinds, want 16", len(kinds))
	}
	if report.Cases != 2*len(kinds) || report.Measured != 2*len(kinds) || report.Unknown != 0 || report.Errors != 0 {
		t.Fatalf("case counts: cases=%d measured=%d unknown=%d errors=%d; want %d/%d/0/0",
			report.Cases, report.Measured, report.Unknown, report.Errors, 2*len(kinds), 2*len(kinds))
	}

	rows := map[string]OracleRow{}
	for _, row := range report.Oracles {
		rows[row.Oracle] = row
	}
	if len(rows) != len(kinds) {
		t.Fatalf("measured %d distinct oracles, want %d", len(rows), len(kinds))
	}

	for _, kind := range kinds {
		row, ok := rows[kind]
		if !ok {
			t.Errorf("oracle %s: no measured case (still uncovered)", kind)
			continue
		}
		if row.Cases < 2 || row.TP < 1 || row.TN < 1 || row.FP != 0 || row.FN != 0 {
			t.Errorf("%s row: cases=%d TP=%d FP=%d TN=%d FN=%d; want >=2 cases, TP>=1, TN>=1, FP=0, FN=0",
				kind, row.Cases, row.TP, row.FP, row.TN, row.FN)
		}
		if !row.PrecisionDefined || row.Precision != 1.0 {
			t.Errorf("%s precision: %v (defined=%t), want 1.000", kind, row.Precision, row.PrecisionDefined)
		}
		if !row.RecallDefined || row.Recall != 1.0 {
			t.Errorf("%s recall: %v (defined=%t), want 1.000", kind, row.Recall, row.RecallDefined)
		}
	}

	// --- overall matrix math ---
	// Each oracle contributes exactly one vulnerable (TP) and one safe (TN)
	// fixture, so the totals track the enum size rather than a hardcoded count.
	if report.Totals.TP != len(kinds) || report.Totals.FP != 0 || report.Totals.TN != len(kinds) || report.Totals.FN != 0 {
		t.Fatalf("totals: TP=%d FP=%d TN=%d FN=%d; want %d/0/%d/0",
			report.Totals.TP, report.Totals.FP, report.Totals.TN, report.Totals.FN, len(kinds), len(kinds))
	}
	if !report.Totals.PrecisionDefined || report.Totals.Precision != 1.0 ||
		!report.Totals.RecallDefined || report.Totals.Recall != 1.0 {
		t.Fatalf("overall precision/recall: %v/%v (defined=%t/%t), want 1.000/1.000",
			report.Totals.Precision, report.Totals.Recall,
			report.Totals.PrecisionDefined, report.Totals.RecallDefined)
	}

	// --- visible per-oracle table ---
	t.Logf("overall: cases=%d measured=%d unknown=%d errors=%d TP=%d FP=%d TN=%d FN=%d precision=%.3f recall=%.3f",
		report.Cases, report.Measured, report.Unknown, report.Errors,
		report.Totals.TP, report.Totals.FP, report.Totals.TN, report.Totals.FN,
		report.Totals.Precision, report.Totals.Recall)
	t.Logf("%-22s %5s %3s %3s %3s %3s %9s %7s", "ORACLE", "CASES", "TP", "FP", "TN", "FN", "PRECISION", "RECALL")
	for _, row := range report.Oracles {
		t.Logf("%-22s %5d %3d %3d %3d %3d %9s %7s",
			row.Oracle, row.Cases, row.TP, row.FP, row.TN, row.FN,
			fmtRatio(row.Precision, row.PrecisionDefined), fmtRatio(row.Recall, row.RecallDefined))
	}
}
