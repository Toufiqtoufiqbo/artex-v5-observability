package agent

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

var xxeSystemRe = regexp.MustCompile(`SYSTEM\s+"(http://[^"]+)"`)

// Simulated vulnerable XML app: it resolves an external SYSTEM entity by
// fetching the canary. (Go's own XML parser would NOT do this; this simulates a
// vulnerable backend.) The oracle's canary is in-process loopback.
func xxeSimVuln(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if m := xxeSystemRe.FindSubmatch(b); len(m) == 2 {
			// fetch external entity like a vulnerable parser would
			go func() {
				resp, err := http.Get(string(m[1]))
				if err == nil {
					resp.Body.Close()
				}
			}()
		}
		w.Header().Set("Content-Type", "application/xml")
		w.Write([]byte("<ok/>"))
	}))
	return srv
}

func xxeProbe(t *testing.T, srvURL string) string {
	t.Helper()
	seedLoopbackScope(t, srvURL)
	return oracleText(t, oracleXXECanary, probeTarget{URL: srvURL, Method: "POST", Param: "x", Timeout: 10 * time.Second})
}

func TestXXECanaryConfirmsOOB(t *testing.T) {
	srv := xxeSimVuln(t)
	defer srv.Close()
	out := xxeProbe(t, srv.URL)
	if !strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("expected CONFIRMED, got:\n%s", out)
	}
}

func TestXXECanaryNotConfirmedSafe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.Write([]byte("<ok/>"))
	}))
	defer srv.Close()
	out := xxeProbe(t, srv.URL)
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("safe XML parser must not confirm:\n%s", out)
	}
}
