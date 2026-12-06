package agent

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

var cmdMarkerRe = regexp.MustCompile(`echo (artexcmd\d+)`)

func cmdProbe(t *testing.T, srvURL string) string {
	t.Helper()
	seedLoopbackScope(t, srvURL)
	return oracleText(t, oracleCommandInjection, probeTarget{URL: srvURL, Method: "GET", Param: "q", Timeout: 10 * time.Second})
}

// Simulated vulnerable shell: a separator + `echo <marker>` produces a new bare
// marker in output. (We simulate; we never run a shell ourselves.) Only the
// canary `echo` is injected, nothing harmful.
func TestCommandInjectionConfirmsOnSeparator(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if m := cmdMarkerRe.FindStringSubmatch(q); len(m) == 2 {
			fmt.Fprintf(w, "result\n%s", m[1]) // marker as command output, not echoing input
			return
		}
		fmt.Fprint(w, "result")
	}))
	defer srv.Close()

	out := cmdProbe(t, srv.URL)
	if !strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("expected CONFIRMED, got:\n%s", out)
	}
	if !strings.Contains(out, "nondestructive=true") {
		t.Fatalf("expected non-destructive marker, got:\n%s", out)
	}
}

// A server that merely reflects the input does not confirm command injection.
func TestCommandInjectionNotConfirmedOnReflection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "you asked: %s", r.URL.Query().Get("q"))
	}))
	defer srv.Close()

	out := cmdProbe(t, srv.URL)
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("reflection must not confirm command injection:\n%s", out)
	}
}

// No separator effect at all is not injection.
func TestCommandInjectionNotConfirmedWhenSafe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer srv.Close()

	out := cmdProbe(t, srv.URL)
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("safe endpoint must not confirm:\n%s", out)
	}
}
