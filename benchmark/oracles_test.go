package benchmark

// oracles_test.go — offline end-to-end proof of the oracle benchmark.
//
// Everything here runs against httptest servers on loopback: no network egress
// and no external target. The test builds known-vulnerable and known-safe twins
// for three oracles, runs them through the real exported bridge
// (agent.RunOracle), and checks both the per-case detections and the confusion
// matrix math. It also pins the rule that a confirmed *safe* case is an FP and
// that unknown/errored cases never move precision or recall.

import (
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func oracleTestServer(h http.HandlerFunc) *httptest.Server { return httptest.NewServer(h) }

// vulnerableSQLi only changes the response for a boolean-true payload; the
// baseline, the false payload and an ordinary query all return the same body.
func vulnerableSQLi(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	q := r.URL.Query().Get("q")
	switch {
	case strings.Contains(q, "1'='1") || strings.Contains(q, "1=1"):
		io.WriteString(w, "<html>welcome admin — 42 results</html>")
	default:
		io.WriteString(w, "<html>no results</html>")
	}
}

// safeSQLi ignores the parameter entirely: no truth-table divergence.
func safeSQLi(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	io.WriteString(w, "<html>no results</html>")
}

func vulnerableXSS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprintf(w, "<html><body>%s</body></html>", r.URL.Query().Get("q"))
}

func safeXSS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprintf(w, "<html><body>%s</body></html>", html.EscapeString(r.URL.Query().Get("q")))
}

// vulnerableTraversal serves a target-specific sentinel when the name traverses.
// The sentinel is absent from the benign baseline and stable across repeats, so
// the oracle's differential (not a hard-coded /etc/passwd signature) confirms it.
func vulnerableTraversal(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	if strings.Contains(name, "..") {
		io.WriteString(w, "ARTEX_TRAVERSAL_SENTINEL_7F3A9C\n")
		return
	}
	io.WriteString(w, "safe file: "+name)
}

func safeTraversal(w http.ResponseWriter, r *http.Request) {
	io.WriteString(w, "no such file")
}

func safeCORS(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, "ok")
}

func TestOracleBenchmarkSelfTest(t *testing.T) {
	sqliVuln := oracleTestServer(vulnerableSQLi)
	defer sqliVuln.Close()
	sqliSafe := oracleTestServer(safeSQLi)
	defer sqliSafe.Close()
	xssVuln := oracleTestServer(vulnerableXSS)
	defer xssVuln.Close()
	xssSafe := oracleTestServer(safeXSS)
	defer xssSafe.Close()
	travVuln := oracleTestServer(vulnerableTraversal)
	defer travVuln.Close()
	travSafe := oracleTestServer(safeTraversal)
	defer travSafe.Close()
	corsSafe := oracleTestServer(safeCORS)
	defer corsSafe.Close()

	suite := &OracleSuite{
		Name: "offline-selftest",
		Cases: []OracleCase{
			{ID: "sqli-vuln", Oracle: "sqli_boolean", URL: sqliVuln.URL + "/rest/products/search", Param: "q", Method: "GET", Expect: "vulnerable", Note: "deterministic true/false divergence"},
			{ID: "sqli-safe", Oracle: "sqli_boolean", URL: sqliSafe.URL + "/rest/products/search", Param: "q", Method: "GET", Expect: "safe", Note: "parameter ignored"},
			{ID: "xss-vuln", Oracle: "xss_reflect", URL: xssVuln.URL + "/", Param: "q", Method: "GET", Expect: "vulnerable", Note: "raw reflection in text/html"},
			{ID: "xss-safe", Oracle: "xss_reflect", URL: xssSafe.URL + "/", Param: "q", Method: "GET", Expect: "safe", Note: "HTML-encoded reflection"},
			{ID: "trav-vuln", Oracle: "path_traversal", URL: travVuln.URL + "/file", Param: "file", Method: "GET", Expect: "vulnerable", Note: "sentinel served on traversal"},
			{ID: "trav-safe", Oracle: "path_traversal", URL: travSafe.URL + "/file", Param: "file", Method: "GET", Expect: "safe", Note: "constant page, no leak"},
			{ID: "cors-unknown", Oracle: "cors_origin", URL: corsSafe.URL + "/", Param: "q", Method: "GET", Expect: "unknown", Note: "no defensible ground truth; must be excluded"},
		},
	}
	if errs := suite.Validate(); len(errs) > 0 {
		t.Fatalf("suite validation: %v", errs)
	}

	report := runOracleSuite(context.Background(), suite, 2*time.Second)

	// --- end-to-end detection per oracle ---
	wantConfirmed := map[string]bool{
		"sqli-vuln": true, "sqli-safe": false,
		"xss-vuln": true, "xss-safe": false,
		"trav-vuln": true, "trav-safe": false,
	}
	for _, res := range report.Results {
		want, ok := wantConfirmed[res.ID]
		if !ok {
			continue
		}
		if res.Confirmed != want {
			t.Errorf("case %s: confirmed=%t, want %t (outcome=%s, error=%s)\n%s",
				res.ID, res.Confirmed, want, res.Outcome, res.Error, res.Output)
		}
	}

	// --- matrix math ---
	if report.Cases != 7 || report.Measured != 6 || report.Unknown != 1 || report.Errors != 0 {
		t.Fatalf("case counts: cases=%d measured=%d unknown=%d errors=%d; want 7/6/1/0",
			report.Cases, report.Measured, report.Unknown, report.Errors)
	}
	if report.Totals.TP != 3 || report.Totals.FP != 0 || report.Totals.TN != 3 || report.Totals.FN != 0 {
		t.Fatalf("totals: TP=%d FP=%d TN=%d FN=%d; want 3/0/3/0 (unknown must be excluded)",
			report.Totals.TP, report.Totals.FP, report.Totals.TN, report.Totals.FN)
	}
	if !report.Totals.PrecisionDefined || report.Totals.Precision != 1.0 {
		t.Fatalf("overall precision: %v (defined=%t), want 1.000", report.Totals.Precision, report.Totals.PrecisionDefined)
	}
	if !report.Totals.RecallDefined || report.Totals.Recall != 1.0 {
		t.Fatalf("overall recall: %v (defined=%t), want 1.000", report.Totals.Recall, report.Totals.RecallDefined)
	}
	for _, row := range report.Oracles {
		if row.Oracle == "cors_origin" {
			if row.Cases != 0 || row.Unknown != 1 {
				t.Errorf("cors_origin row: cases=%d unknown=%d; want 0 measured and 1 unknown", row.Cases, row.Unknown)
			}
			continue
		}
		if row.TP != 1 || row.TN != 1 || row.FP != 0 || row.FN != 0 {
			t.Errorf("%s row: TP=%d FP=%d TN=%d FN=%d; want 1/0/1/0", row.Oracle, row.TP, row.FP, row.TN, row.FN)
		}
		if !row.PrecisionDefined || row.Precision != 1.0 || !row.RecallDefined || row.Recall != 1.0 {
			t.Errorf("%s row ratios: precision=%v recall=%v", row.Oracle, row.Precision, row.Recall)
		}
	}

	t.Logf("overall: cases=%d measured=%d unknown=%d errors=%d TP=%d FP=%d TN=%d FN=%d precision=%.3f recall=%.3f",
		report.Cases, report.Measured, report.Unknown, report.Errors,
		report.Totals.TP, report.Totals.FP, report.Totals.TN, report.Totals.FN,
		report.Totals.Precision, report.Totals.Recall)
	for _, row := range report.Oracles {
		t.Logf("oracle=%-20s cases=%d TP=%d FP=%d TN=%d FN=%d precision=%s recall=%s unknown=%d errors=%d",
			row.Oracle, row.Cases, row.TP, row.FP, row.TN, row.FN,
			fmtRatio(row.Precision, row.PrecisionDefined), fmtRatio(row.Recall, row.RecallDefined), row.Unknown, row.Errors)
	}

	// --- artifacts ---
	dir := t.TempDir()
	jsonPath, mdPath, err := writeOracleArtifacts(dir, report)
	if err != nil {
		t.Fatalf("write artifacts: %v", err)
	}
	for _, p := range []string{jsonPath, mdPath} {
		if fi, err := os.Stat(p); err != nil || fi.Size() == 0 {
			t.Fatalf("artifact %s missing or empty: %v", p, err)
		}
	}
	md, _ := os.ReadFile(mdPath)
	for _, want := range []string{"sqli_boolean", "xss_reflect", "path_traversal", "precision", "recall"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("markdown report missing %q", want)
		}
	}
}

// TestOracleMatrixFalsePositive is the safety pin: a confirmed safe case is an
// FP, precision drops accordingly, and unknown/errored cases do not silently
// become TN.
func TestOracleMatrixFalsePositive(t *testing.T) {
	results := []OracleCaseResult{
		{ID: "v-hit", Oracle: "demo", Expect: "vulnerable", Confirmed: true},
		{ID: "v-miss", Oracle: "demo", Expect: "vulnerable", Confirmed: false},
		{ID: "safe-confirmed", Oracle: "demo", Expect: "safe", Confirmed: true},
		{ID: "safe-clean", Oracle: "demo", Expect: "safe", Confirmed: false},
		{ID: "unknown-hit", Oracle: "demo", Expect: "unknown", Confirmed: true},
		{ID: "errored", Oracle: "demo", Expect: "safe", Confirmed: false},
	}
	for i := range results {
		failed := results[i].ID == "errored"
		results[i].Outcome = classifyOracleCase(results[i].Expect, results[i].Confirmed, failed)
	}
	if got := results[2].Outcome; got != oracleOutcomeFP {
		t.Fatalf("safe+confirmed outcome = %q, want %q", got, oracleOutcomeFP)
	}
	rows, totals := summarizeOracleResults(results)
	if len(rows) != 1 {
		t.Fatalf("rows=%d, want 1", len(rows))
	}
	if totals.TP != 1 || totals.FN != 1 || totals.FP != 1 || totals.TN != 1 {
		t.Fatalf("totals: TP=%d FP=%d TN=%d FN=%d; want 1/1/1/1", totals.TP, totals.FP, totals.TN, totals.FN)
	}
	if totals.Cases != 4 || totals.Unknown != 1 || totals.Errors != 1 {
		t.Fatalf("case accounting: cases=%d unknown=%d errors=%d; want 4/1/1", totals.Cases, totals.Unknown, totals.Errors)
	}
	if !totals.PrecisionDefined || totals.Precision != 0.5 {
		t.Fatalf("precision=%v (defined=%t), want 0.500", totals.Precision, totals.PrecisionDefined)
	}
	if !totals.RecallDefined || totals.Recall != 0.5 {
		t.Fatalf("recall=%v (defined=%t), want 0.500", totals.Recall, totals.RecallDefined)
	}
	t.Logf("FP math: TP=%d FP=%d TN=%d FN=%d precision=%.3f recall=%.3f (unknown=%d excluded, errors=%d excluded)",
		totals.TP, totals.FP, totals.TN, totals.FN, totals.Precision, totals.Recall, totals.Unknown, totals.Errors)

	// No positives: recall is undefined (n/a), not 1.000.
	_, safeOnly := summarizeOracleResults([]OracleCaseResult{
		{ID: "s1", Oracle: "demo", Expect: "safe", Outcome: oracleOutcomeTN},
		{ID: "s2", Oracle: "demo", Expect: "safe", Outcome: oracleOutcomeTN},
	})
	if safeOnly.RecallDefined {
		t.Fatalf("recall with no vulnerable cases must be undefined, got %.3f", safeOnly.Recall)
	}
	if fmtRatio(safeOnly.Recall, safeOnly.RecallDefined) != "n/a" {
		t.Fatalf("undefined recall must render as n/a")
	}
}

func TestOracleSuiteValidation(t *testing.T) {
	suite := &OracleSuite{
		Name: "",
		Cases: []OracleCase{
			{ID: "dup", Oracle: "sqli_boolean", URL: "http://127.0.0.1:1/", Param: "q", Expect: "vulnerable"},
			{ID: "dup", Oracle: "not_an_oracle", URL: "not-a-url", Param: "", Method: "PUT", BodyFormat: "xml", Expect: "maybe"},
		},
	}
	errs := strings.Join(suite.Validate(), "\n")
	for _, want := range []string{"suite name is required", "duplicate id", "unknown oracle", "must be absolute http(s)", "param is required", "method must be GET or POST", "body_format must be form or json", "expect must be vulnerable, safe or unknown"} {
		if !strings.Contains(errs, want) {
			t.Errorf("validation missing %q; got:\n%s", want, errs)
		}
	}
}
