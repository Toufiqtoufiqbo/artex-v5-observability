package agent

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Simulated SSRF-vulnerable app: fetches the URL supplied in the parameter.
func ssrfSimVuln() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u := r.URL.Query().Get("q"); strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
			go func() {
				resp, err := http.Get(u)
				if err == nil {
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
			}()
		}
		fmt.Fprint(w, "ok")
	}))
}

func ssrfProbe(t *testing.T, srvURL string) string {
	t.Helper()
	seedLoopbackScope(t, srvURL)
	return oracleText(t, oracleSSRFCanary, probeTarget{URL: srvURL, Method: "GET", Param: "q", Timeout: 10 * time.Second})
}

func TestSSRFCanaryConfirmsOOB(t *testing.T) {
	srv := ssrfSimVuln()
	defer srv.Close()
	out := ssrfProbe(t, srv.URL)
	if !strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("expected CONFIRMED, got:\n%s", out)
	}
}

func TestSSRFCanaryNotConfirmedSafe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer srv.Close()
	out := ssrfProbe(t, srv.URL)
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("non-fetching endpoint must not confirm:\n%s", out)
	}
}
