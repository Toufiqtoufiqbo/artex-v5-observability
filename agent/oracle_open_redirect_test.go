package agent

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func redirectProbe(t *testing.T, srvURL, param string) string {
	t.Helper()
	seedLoopbackScope(t, srvURL)
	return oracleText(t, oracleOpenRedirect, probeTarget{URL: srvURL, Method: "GET", Param: param, Timeout: 10 * time.Second})
}

// A parameter that controls a 3xx Location target confirms; the canary host is
// never requested and redirects are not followed.
func TestOpenRedirectConfirmsWhenParamControlsLocation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if next != "" {
			http.Redirect(w, r, next, http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	out := redirectProbe(t, srv.URL, "next")
	if !strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("expected CONFIRMED, got:\n%s", out)
	}
	if !strings.Contains(out, "artex-openredirect-canary.invalid") {
		t.Fatalf("expected canary host in evidence, got:\n%s", out)
	}
}

// A redirect to a fixed, non-attacker-controlled destination is not open redirect.
func TestOpenRedirectNotConfirmedFixedLocation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/home", http.StatusFound)
	}))
	defer srv.Close()

	out := redirectProbe(t, srv.URL, "next")
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("fixed redirect must not confirm:\n%s", out)
	}
}

// Echoing the payload in a 200 body is reflection, not an open redirect.
func TestOpenRedirectNotConfirmedBodyEcho(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "you asked for %s", r.URL.Query().Get("next"))
	}))
	defer srv.Close()

	out := redirectProbe(t, srv.URL, "next")
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("200 body echo must not confirm open redirect:\n%s", out)
	}
}

// Reflecting the param into a same-origin Location path is not an external host.
func TestOpenRedirectNotConfirmedSameOriginLocation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/go?to="+r.URL.Query().Get("next"), http.StatusFound)
	}))
	defer srv.Close()

	out := redirectProbe(t, srv.URL, "next")
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("same-origin Location must not confirm:\n%s", out)
	}
}

func TestLocationHostMatches(t *testing.T) {
	host := "artex-openredirect-canary.invalid"
	yes := []string{
		"https://" + host + "/x", "http://" + host, "//" + host + "/x",
		"https://" + host + ":443/x", `https:\` + host + `\x`, "HTTPS://" + host + "/x",
	}
	no := []string{"", "/home", "https://example.com/x", "https://" + host + ".evil.com/x", "/go?to=https://" + host, "https://x" + host + "/y"}
	for _, l := range yes {
		if !locationHostMatches(l, host) {
			t.Fatalf("expected match: %q", l)
		}
	}
	for _, l := range no {
		if locationHostMatches(l, host) {
			t.Fatalf("expected no match: %q", l)
		}
	}
}
