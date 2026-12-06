package agent

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Oracle quality harness (Phase 1): a labeled corpus of constructed positive
// ("vulnerable") and negative ("safe") twins for the safe differential oracles.
// It measures recall (positives confirmed) and precision (no safe twin
// confirmed) and FAILS on any regression — so "more capable" cannot silently
// become "more false positives". Counts are printed. This is a constructed
// corpus, NOT a measurement on real-world apps; it complements the unit tests.
func TestOracleQualityCorpus(t *testing.T) {
	type result struct {
		oracle      string
		name        string
		wantConfirm bool
		confirmed   bool
	}
	var results []result
	add := func(oracle, name string, want, confirmed bool) {
		results = append(results, result{oracle, name, want, confirmed})
	}

	// --- open_redirect ---
	{
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if n := r.URL.Query().Get("next"); n != "" {
				http.Redirect(w, r, n, http.StatusFound)
				return
			}
			w.WriteHeader(200)
		}))
		defer srv.Close()
		out := runOracle(t, "open_redirect", srv.URL, "", "next")
		add("open_redirect", "vuln-reflect-location", true, strings.Contains(out, "VERDICT: CONFIRMED"))
	}
	{
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/home", 302) }))
		defer srv.Close()
		out := runOracle(t, "open_redirect", srv.URL, "", "next")
		add("open_redirect", "safe-fixed", false, strings.Contains(out, "VERDICT: CONFIRMED"))
	}

	// --- cors_origin ---
	{
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.WriteHeader(200)
		}))
		defer srv.Close()
		out := runOracle(t, "cors_origin", srv.URL, "", "q")
		add("cors_origin", "vuln-reflect+creds", true, strings.Contains(out, "VERDICT: CONFIRMED"))
	}
	{
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")
			w.WriteHeader(200)
		}))
		defer srv.Close()
		out := runOracle(t, "cors_origin", srv.URL, "", "q")
		add("cors_origin", "safe-static-allowlist", false, strings.Contains(out, "VERDICT: CONFIRMED"))
	}

	// --- command_injection (simulated shell; we never actually exec a shell) ---
	{
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query().Get("q")
			if m := cmdMarkerRe.FindStringSubmatch(q); len(m) == 2 {
				fmt.Fprintf(w, "result\n%s", m[1])
				return
			}
			fmt.Fprint(w, "result")
		}))
		defer srv.Close()
		out := runOracle(t, "command_injection", srv.URL, "", "q")
		add("command_injection", "vuln-separator", true, strings.Contains(out, "VERDICT: CONFIRMED"))
	}
	{
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
		defer srv.Close()
		out := runOracle(t, "command_injection", srv.URL, "", "q")
		add("command_injection", "safe-noop", false, strings.Contains(out, "VERDICT: CONFIRMED"))
	}

	// --- graphql_introspection ---
	{
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			buf := make([]byte, 4096)
			n, _ := r.Body.Read(buf)
			if strings.Contains(string(buf[:n]), "__schema") {
				w.Write([]byte(`{"data":{"__schema":{"types":[{"name":"Query"}]}}}`))
				return
			}
			w.Write([]byte(`{"data":{"__typename":"Query"}}`))
		}))
		defer srv.Close()
		out := runOracle(t, "graphql_introspection", srv.URL, "", "query")
		add("graphql_introspection", "vuln-schema-exposed", true, strings.Contains(out, "VERDICT: CONFIRMED"))
	}
	{
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"data":{"__typename":"Query"}}`))
		}))
		defer srv.Close()
		out := runOracle(t, "graphql_introspection", srv.URL, "", "query")
		add("graphql_introspection", "safe-disabled", false, strings.Contains(out, "VERDICT: CONFIRMED"))
	}

	// --- score ---
	var tp, fn, tn, fp int
	for _, r := range results {
		switch {
		case r.wantConfirm && r.confirmed:
			tp++
		case r.wantConfirm && !r.confirmed:
			fn++
			t.Errorf("FN %s/%s", r.oracle, r.name)
		case !r.wantConfirm && r.confirmed:
			fp++
			t.Errorf("FP %s/%s", r.oracle, r.name)
		default:
			tn++
		}
	}
	recall := ratio(tp, tp+fn)
	precision := ratio(tp, tp+fp)
	t.Logf("corpus=%d TP=%d FN=%d TN=%d FP=%d recall=%.3f precision=%.3f", len(results), tp, fn, tn, fp, recall, precision)
	if recall != 1.0 || precision != 1.0 {
		t.Fatalf("quality regression: recall=%.3f precision=%.3f", recall, precision)
	}
}

func ratio(num, den int) float64 {
	if den == 0 {
		return 1.0
	}
	return float64(num) / float64(den)
}
