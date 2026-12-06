package agent

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func gqlProbe(t *testing.T, srvURL string) string {
	t.Helper()
	seedLoopbackScope(t, srvURL)
	return oracleText(t, oracleGraphQLIntrospection, probeTarget{URL: srvURL, Method: "POST", Param: "query", Timeout: 10 * time.Second})
}

func TestGraphQLIntrospectionConfirmsSchemaExposed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body := make([]byte, 0)
		_ = body
		// read query to branch
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		q := string(buf[:n])
		if strings.Contains(q, "__schema") {
			w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query","kind":"OBJECT"}]}}}`))
			return
		}
		w.Write([]byte(`{"data":{"__typename":"Query"}}`))
	}))
	defer srv.Close()

	out := gqlProbe(t, srv.URL)
	if !strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("expected CONFIRMED, got:\n%s", out)
	}
	if !strings.Contains(out, "read_only=true") {
		t.Fatalf("expected read-only marker, got:\n%s", out)
	}
}

func TestGraphQLIntrospectionNotConfirmedWhenDisabled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"data":{"__typename":"Query"}}`))
	}))
	defer srv.Close()

	out := gqlProbe(t, srv.URL)
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("introspection-disabled must not confirm:\n%s", out)
	}
}
