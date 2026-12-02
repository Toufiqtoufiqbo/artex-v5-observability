package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
)

// ---------------------------------------------------------------------------
// Parser tests — the report must classify text it did not generate.
// ---------------------------------------------------------------------------

func TestParseProbeResultText(t *testing.T) {
	cases := []struct {
		name        string
		detail      string
		isError     bool
		wantOracle  string
		wantVerdict string
	}{
		{
			name: "sqli confirmed",
			detail: "oracle=sqli_boolean param=q repeats=3\n" +
				"baseline(1):          status=200 len=100 fp=aa\n" +
				"VERDICT: CONFIRMED — some true response differs from every false and baseline response.\n" +
				"evidence: GET param=q baseline=100 bytes / true=90 bytes / false=100 bytes\n",
			wantOracle:  "sqli_boolean",
			wantVerdict: probeVerdictConfirmed,
		},
		{
			name: "not confirmed is negative, not confirmed-prefix confusion",
			detail: "oracle=open_redirect param=next status=302\n" +
				"VERDICT: NOT CONFIRMED — no reproducible redirect to the injected canary.\n",
			wantOracle:  "open_redirect",
			wantVerdict: probeVerdictNegative,
		},
		{
			name: "crlf output",
			detail: "oracle=xss_reflect param=q status=200 len=10\r\n" +
				"VERDICT: CONFIRMED — payload returned unencoded.\r\n",
			wantOracle:  "xss_reflect",
			wantVerdict: probeVerdictConfirmed,
		},
		{
			name: "endpoint-only title",
			detail: "oracle=graphql_introspection endpoint=http://t.test/graphql\n" +
				"VERDICT: NOT CONFIRMED — no exposed __schema.\n",
			wantOracle:  "graphql_introspection",
			wantVerdict: probeVerdictNegative,
		},
		{
			name:        "tool error forces error even with text",
			detail:      "oracle=ssrf_canary param=u\nVERDICT: CONFIRMED — target fetched the canary.",
			isError:     true,
			wantOracle:  "ssrf_canary",
			wantVerdict: probeVerdictError,
		},
		{
			name:        "no verdict line is error",
			detail:      "oracle=sqli_time param=q\nnote: request failed: dial tcp: timeout",
			wantOracle:  "sqli_time",
			wantVerdict: probeVerdictError,
		},
		{
			name:        "malformed garbage does not panic",
			detail:      "%%% not a probe \x00\noracle=\nVERDICT: CONFIRMEDish",
			wantOracle:  "",
			wantVerdict: probeVerdictError, // not an exact verdict token, so not trusted
		},
		{
			name:        "empty",
			detail:      "",
			wantOracle:  "",
			wantVerdict: probeVerdictError,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			oracle, verdict := parseProbeResultText(tc.detail, tc.isError)
			if oracle != tc.wantOracle || verdict != tc.wantVerdict {
				t.Fatalf("parseProbeResultText() = (%q,%q), want (%q,%q)", oracle, verdict, tc.wantOracle, tc.wantVerdict)
			}
		})
	}
}

func TestProbeResultParam(t *testing.T) {
	if got := probeResultParam("oracle=sqli_boolean param=q repeats=3\n"); got != "q" {
		t.Fatalf("param=%q want q", got)
	}
	if got := probeResultParam("oracle=xxe_canary endpoint=http://t/x canary=http://c/1\n"); got != "" {
		t.Fatalf("endpoint-only oracle should have no param, got %q", got)
	}
	if got := probeResultParam("garbage"); got != "" {
		t.Fatalf("garbage param=%q want empty", got)
	}
}

func TestSanitizeProbeURLDropsSecrets(t *testing.T) {
	got := sanitizeProbeURL("http://user:pass@target.test:8080/search?q=1&token=SECRET#frag")
	if got != "http://target.test:8080/search" {
		t.Fatalf("sanitized url=%q", got)
	}
	if got := sanitizeProbeURL("target.test/no-scheme"); got != "" {
		t.Fatalf("relative url must not be emitted, got %q", got)
	}
	if got := sanitizeProbeURL("  "); got != "" {
		t.Fatalf("blank url=%q", got)
	}
}

// ---------------------------------------------------------------------------
// PG-backed handler test
// ---------------------------------------------------------------------------

func TestTaskProbeCoveragePG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("probe coverage", "probe coverage", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	if task.Store == nil {
		t.Fatal("task has no exploration store")
	}

	appendRow := func(a pgdb.Activity) {
		t.Helper()
		if _, err := task.Store.AppendActivity(a); err != nil {
			t.Fatalf("append activity: %v", err)
		}
	}
	seedProbe := func(id, input, output string, isError bool) {
		t.Helper()
		appendRow(pgdb.Activity{Kind: "tool_use", Tool: "Probe", ToolUseID: id, Summary: "Probe", Detail: input})
		appendRow(pgdb.Activity{Kind: "tool_result", Tool: "Probe", ToolUseID: id, IsError: isError, Summary: "Probe result", Detail: output})
	}

	seedProbe("tu-1",
		`{"kind":"sqli_boolean","url":"http://target.test/search?q=1&token=SECRET","param":"q","method":"GET"}`,
		"oracle=sqli_boolean param=q repeats=3\nVERDICT: CONFIRMED — some true response differs from every false and baseline response.\n",
		false)
	seedProbe("tu-2",
		`{"kind":"sqli_boolean","url":"http://target.test/login","param":"user","method":"POST","extra":{"password":"x"}}`,
		"oracle=sqli_boolean param=user repeats=3\nVERDICT: NOT CONFIRMED — no true response separated from false/baseline.\n",
		false)
	// No method in the input (defaults to GET); query/fragment must be stripped.
	seedProbe("tu-3",
		`{"kind":"xss_reflect","url":"http://target.test/p?token=SECRET#frag","param":"q"}`,
		"oracle=xss_reflect param=q status=200 len=10\nVERDICT: NOT CONFIRMED — payload not reflected.\n",
		false)
	// Tool-level error: oracle comes from the request, verdict must be error.
	seedProbe("tu-4",
		`{"kind":"ssrf_canary","url":"http://target.test/fetch","param":"u","method":"GET"}`,
		"Probe: url and param are required",
		true)
	// Malformed input + garbage output: still counted, attributed to "unknown".
	seedProbe("tu-5", `{not json`, "boom: unexpected failure", true)

	// A non-Probe tool result that happens to mention a verdict must be ignored.
	appendRow(pgdb.Activity{Kind: "tool_result", Tool: "HTTP", ToolUseID: "tu-http",
		Summary: "HTTP", Detail: "oracle=sqli_boolean param=q\nVERDICT: CONFIRMED — not a probe row\n"})

	s := New(t.Context(), m, t.TempDir(), t.TempDir(), t.TempDir())
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) (int, probeCoverageDTO, string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out probeCoverageDTO
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatalf("decode %s: %v body=%s", path, err, rec.Body.String())
			}
		}
		return rec.Code, out, rec.Body.String()
	}

	code, report, body := get("/api/tasks/" + task.ID + "/probe-coverage")
	if code != http.StatusOK {
		t.Fatalf("status=%d body=%s", code, body)
	}
	if report.TaskID != taskID {
		t.Fatalf("task_id=%d want %d", report.TaskID, taskID)
	}
	if report.TotalProbes != 5 {
		t.Fatalf("total_probes=%d want 5 (report=%s)", report.TotalProbes, body)
	}
	if report.Truncated {
		t.Fatal("truncated must be false under the cap")
	}
	t.Logf("GET /api/tasks/%s/probe-coverage -> %s", task.ID, body)

	stats := map[string]probeOracleStatDTO{}
	for _, st := range report.ByOracle {
		stats[st.Oracle] = st
	}
	wantStats := map[string]probeOracleStatDTO{
		"sqli_boolean": {Oracle: "sqli_boolean", Attempted: 2, Confirmed: 1, Negative: 1, Error: 0},
		"xss_reflect":  {Oracle: "xss_reflect", Attempted: 1, Confirmed: 0, Negative: 1, Error: 0},
		"ssrf_canary":  {Oracle: "ssrf_canary", Attempted: 1, Confirmed: 0, Negative: 0, Error: 1},
		"unknown":      {Oracle: "unknown", Attempted: 1, Confirmed: 0, Negative: 0, Error: 1},
	}
	for k, want := range wantStats {
		if got := stats[k]; got != want {
			t.Fatalf("by_oracle[%s]=%+v want %+v (all=%s)", k, got, want, body)
		}
	}
	if len(stats) != len(wantStats) {
		t.Fatalf("by_oracle has %d buckets want %d: %s", len(stats), len(wantStats), body)
	}

	// Newest first.
	if len(report.Probes) != 5 {
		t.Fatalf("probes=%d want 5", len(report.Probes))
	}
	if report.Probes[0].Oracle != "unknown" {
		t.Fatalf("probes[0].oracle=%q want unknown (newest first)", report.Probes[0].Oracle)
	}
	if report.Probes[0].Verdict != probeVerdictError {
		t.Fatalf("probes[0].verdict=%q want error", report.Probes[0].Verdict)
	}

	byOracle := map[string][]probeAttemptDTO{}
	for _, p := range report.Probes {
		byOracle[p.Oracle] = append(byOracle[p.Oracle], p)
	}
	sqli := byOracle["sqli_boolean"]
	if len(sqli) != 2 {
		t.Fatalf("sqli probes=%d want 2", len(sqli))
	}
	for _, p := range sqli {
		if p.Param == "q" {
			if p.Verdict != probeVerdictConfirmed || p.Method != "GET" {
				t.Fatalf("confirmed sqli attempt=%+v", p)
			}
			if p.URL != "http://target.test/search" {
				t.Fatalf("url not sanitized: %q", p.URL)
			}
		}
		if p.Param == "user" && p.Method != "POST" {
			t.Fatalf("POST attempt method=%q", p.Method)
		}
		if p.At.IsZero() {
			t.Fatalf("attempt has zero timestamp: %+v", p)
		}
	}
	xss := byOracle["xss_reflect"][0]
	if xss.Method != "GET" || xss.URL != "http://target.test/p" {
		t.Fatalf("xss attempt method/url = %q/%q", xss.Method, xss.URL)
	}

	// Oracle-level honesty: xxe/xxe-like never attempted must be listed; the
	// three attempted canonical oracles must not be.
	unprobed := map[string]bool{}
	for _, k := range report.UnprobedOracles {
		unprobed[k] = true
	}
	for _, attempted := range []string{"sqli_boolean", "xss_reflect", "ssrf_canary"} {
		if unprobed[attempted] {
			t.Fatalf("%s attempted but listed unprobed: %s", attempted, body)
		}
	}
	for _, never := range []string{"xxe_canary", "ssti_eval", "header_injection"} {
		if !unprobed[never] {
			t.Fatalf("%s never attempted but missing from unprobed_oracles: %s", never, body)
		}
	}
	if len(report.UnprobedOracles) != len(agent.ProbeOracleKinds())-3 {
		t.Fatalf("unprobed count=%d want %d: %s", len(report.UnprobedOracles), len(agent.ProbeOracleKinds())-3, body)
	}

	// Truncation: lower only the list cap. Aggregates must remain exact.
	oldCap := probeCoverageProbeCap
	probeCoverageProbeCap = 2
	defer func() { probeCoverageProbeCap = oldCap }()
	code, report, body = get("/api/tasks/" + task.ID + "/probe-coverage")
	if code != http.StatusOK {
		t.Fatalf("truncated status=%d body=%s", code, body)
	}
	if !report.Truncated || report.TotalProbes != 5 || len(report.Probes) != 2 {
		t.Fatalf("truncation: truncated=%v total=%d probes=%d body=%s", report.Truncated, report.TotalProbes, len(report.Probes), body)
	}
	stats = map[string]probeOracleStatDTO{}
	for _, st := range report.ByOracle {
		stats[st.Oracle] = st
	}
	if got := stats["sqli_boolean"]; got.Attempted != 2 || got.Confirmed != 1 {
		t.Fatalf("truncated report must keep exact aggregates, sqli=%+v body=%s", got, body)
	}
	unprobed = map[string]bool{}
	for _, k := range report.UnprobedOracles {
		unprobed[k] = true
	}
	if unprobed["sqli_boolean"] {
		t.Fatalf("truncated report falsely marks sqli_boolean unprobed: %s", body)
	}

	// Unknown task stays the standard 404.
	if code, _, _ := get("/api/tasks/999999999/probe-coverage"); code != http.StatusNotFound {
		t.Fatalf("missing task status=%d want 404", code)
	}
}
