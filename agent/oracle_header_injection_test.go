package agent

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

var injectedHeaderRe = regexp.MustCompile(`(?i)X-Artex-Injected:\s*(\S+)`)

// rawVulnServer is a minimal raw HTTP server that actually reflects a CRLF
// header break back into a real response header when its query param contains
// `CRLF X-Artex-Injected: v`. Go's net/http would sanitize this; raw bytes let
// us exercise the vulnerable case and a controlled safe case.
func rawVulnServer(t *testing.T, vuln bool) (srvURL string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, _ := readHTTPRequestHead(br)
				injected := ""
				if vuln {
					if line, ok := firstReqLine(req); ok {
						if q := queryOf(line); q != "" {
							if vals, perr := url.ParseQuery(q); perr == nil {
								raw := vals.Get("q")
								if m := injectedHeaderRe.FindStringSubmatch(raw); len(m) == 2 {
									injected = "X-Artex-Injected: " + m[1] + "\r\n"
								}
							}
						}
					}
				}
				c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n" + injected + "\r\nok"))
			}(conn)
		}
	}()
	addr := "http://" + ln.Addr().String()
	return addr, func() { ln.Close() }
}

func readHTTPRequestHead(br *bufio.Reader) (string, bool) {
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

func firstReqLine(req string) (string, bool) {
	for _, l := range strings.Split(req, "\n") {
		l = strings.TrimRight(l, "\r")
		if l != "" {
			return l, true
		}
	}
	return "", false
}

func queryOf(requestLine string) string {
	parts := strings.Fields(requestLine)
	if len(parts) < 2 {
		return ""
	}
	target := parts[1]
	if i := strings.IndexByte(target, '?'); i >= 0 {
		return target[i+1:]
	}
	return ""
}

func headerInjectionProbe(t *testing.T, srvURL string) string {
	t.Helper()
	seedLoopbackScope(t, srvURL)
	return oracleText(t, oracleHeaderInjection, probeTarget{URL: srvURL, Method: "GET", Param: "q", Timeout: 10 * time.Second})
}

func TestHeaderInjectionConfirmsOnRawCRLF(t *testing.T) {
	srvURL, closeFn := rawVulnServer(t, true)
	defer closeFn()

	out := headerInjectionProbe(t, srvURL)
	if !strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("expected CONFIRMED, got:\n%s", out)
	}
	if !strings.Contains(out, "X-Artex-Injected") {
		t.Fatalf("expected injected header in evidence, got:\n%s", out)
	}
}

func TestHeaderInjectionNotConfirmedWhenSafe(t *testing.T) {
	// Go's net/http sanitizes header values; this is a genuinely safe server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo", r.URL.Query().Get("q"))
		io.WriteString(w, "ok")
	}))
	defer srv.Close()

	out := headerInjectionProbe(t, srv.URL)
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("safe server must not confirm:\n%s", out)
	}
}
