package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Simulated NoSQL app (no real database): an operator object as the parameter
// value changes the truth table. This proves the oracle logic; it is NOT a
// measurement against a real NoSQL DB.
func nosqlSimServer() *httptest.Server {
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
		if _, ok := m["$eq"]; ok {
			return false
		}
		if _, ok := m["$lt"]; ok {
			return false
		}
		return false
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		v, isObj := body["q"].(map[string]any)
		if isObj && truthy(v) {
			w.Write([]byte(`{"rows":2}`))
			return
		}
		if isObj {
			w.Write([]byte(`{"rows":0}`))
			return
		}
		w.Write([]byte(`{"rows":1}`))
	}))
}

func nosqlProbe(t *testing.T, srvURL string) string {
	t.Helper()
	seedLoopbackScope(t, srvURL)
	return oracleText(t, oracleNoSQLiBoolean, probeTarget{URL: srvURL, Method: "POST", Param: "q", Timeout: 10 * time.Second})
}

func TestNoSQLiBooleanConfirmsOperatorInjection(t *testing.T) {
	srv := nosqlSimServer()
	defer srv.Close()
	out := nosqlProbe(t, srv.URL)
	if !strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("expected CONFIRMED, got:\n%s", out)
	}
}

func TestNoSQLiBooleanNotConfirmedWhenSafe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"rows":1}`))
	}))
	defer srv.Close()
	out := nosqlProbe(t, srv.URL)
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("safe endpoint must not confirm:\n%s", out)
	}
}
