package traffic

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// Phase 2.2.1 — the guard must reject ambiguous HTTP/1.x framing before
// forwarding any of it, so a downstream parser can never disagree about where a
// request ends. The table below covers the classic request-smuggling shapes
// (duplicate Content-Length, Content-Length with Transfer-Encoding, bare line
// endings, obs-fold, whitespace before a field colon) plus malformed chunked
// framing and trailers.

const framingAuth = "Proxy-Authorization: Bearer run-token\r\n"

// framingBackend counts only requests whose body it read to completion, so a
// truncated or malformed request is never counted.
type framingBackend struct {
	ln    net.Listener
	mu    sync.Mutex
	count int
	done  chan struct{}
}

func startFramingBackend(t *testing.T) *framingBackend {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("framing backend listen: %v", err)
	}
	b := &framingBackend{ln: ln, done: make(chan struct{}, 8)}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go b.serve(conn)
		}
	}()
	return b
}

func (b *framingBackend) serve(conn net.Conn) {
	defer conn.Close()
	defer func() {
		select {
		case b.done <- struct{}{}:
		default:
		}
	}()
	br := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_, cerr := io.Copy(io.Discard, req.Body)
		_ = req.Body.Close()
		if cerr != nil {
			return
		}
		b.mu.Lock()
		b.count++
		b.mu.Unlock()
		if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); err != nil {
			return
		}
	}
}

func (b *framingBackend) requests() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.count
}

func waitFramingDone(t *testing.T, b *framingBackend) {
	t.Helper()
	select {
	case <-b.done:
	case <-time.After(5 * time.Second):
		t.Fatal("backend connection did not close")
	}
}

func newFramingGuard(t *testing.T, backendAddr string) *proxyGuard {
	t.Helper()
	guard, err := newProxyGuard("127.0.0.1:0", backendAddr, "run-token", true, nil)
	if err != nil {
		t.Fatalf("newProxyGuard: %v", err)
	}
	t.Cleanup(func() { _ = guard.Close() })
	return guard
}

func writeHeadRejected(t *testing.T, guard *proxyGuard, raw string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", guard.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial guard: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, raw)
	if _, err := brReadOne(conn); err == nil {
		t.Fatal("guard kept the connection open for ambiguous framing")
	}
}

func TestProxyGuardRejectsAmbiguousRequestFraming(t *testing.T) {
	const getHead = "GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n" + framingAuth
	const postHead = "POST http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n" + framingAuth
	const chunkedHead = postHead + "Transfer-Encoding: chunked\r\n\r\n"

	cases := []struct {
		name string
		raw  string
	}{
		{"duplicate-content-length-identical", postHead + "Content-Length: 5\r\nContent-Length: 5\r\n\r\nhello"},
		{"duplicate-content-length-conflicting", postHead + "Content-Length: 5\r\nContent-Length: 6\r\n\r\nhello"},
		{"content-length-with-transfer-encoding", postHead + "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
		{"transfer-encoding-not-chunked", postHead + "Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"},
		{"duplicate-transfer-encoding", postHead + "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
		{"duplicate-host", "GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: 127.0.0.1\r\n" + framingAuth + "\r\n"},
		{"lf-only-head", "GET http://127.0.0.1/ HTTP/1.1\nHost: 127.0.0.1\nProxy-Authorization: Bearer run-token\n\n"},
		{"bare-cr-in-header", getHead + "X-Test: a\rb\r\n\r\n"},
		{"obsolete-line-folding", getHead + "X-Test: a\r\n b\r\n\r\n"},
		{"whitespace-before-colon", "GET http://127.0.0.1/ HTTP/1.1\r\nHost : 127.0.0.1\r\n" + framingAuth + "\r\n"},
		{"nul-in-header-value", getHead + "X-Test: a\x00b\r\n\r\n"},
		{"http-1.0-with-transfer-encoding", "POST http://127.0.0.1/ HTTP/1.0\r\nHost: 127.0.0.1\r\n" + framingAuth + "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
		{"connect-with-content-length", "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n" + framingAuth + "Content-Length: 0\r\n\r\n"},
		{"connect-with-transfer-encoding", "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n" + framingAuth + "Transfer-Encoding: chunked\r\n\r\n"},
		{"malformed-chunk-size", chunkedHead + "ZZ\r\n"},
		{"lf-only-chunk-size", chunkedHead + "5\nhello\r\n0\r\n\r\n"},
		{"chunk-data-not-crlf", chunkedHead + "5\r\nhelloXX\r\n0\r\n\r\n"},
		{"oversized-chunk-line", chunkedHead + strings.Repeat("a", proxyGuardMaxChunkLine+1) + "\r\n"},
		{"folded-trailer", chunkedHead + "0\r\nX-Trailer: a\r\n b\r\n\r\n"},
		{"malformed-trailer", chunkedHead + "0\r\nnot-a-header\r\n\r\n"},
		{"trailer-content-length", chunkedHead + "0\r\nContent-Length: 5\r\n\r\n"},
		{"trailer-transfer-encoding", chunkedHead + "0\r\nTransfer-Encoding: chunked\r\n\r\n"},
		{"trailer-host", chunkedHead + "0\r\nHost: 127.0.0.1\r\n\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			backend := startFramingBackend(t)
			guard := newFramingGuard(t, backend.ln.Addr().String())
			writeHeadRejected(t, guard, tc.raw)
			if got := backend.requests(); got != 0 {
				t.Fatalf("backend completed %d requests for ambiguous framing, want 0", got)
			}
		})
	}
}

func TestProxyGuardForwardsWellFormedChunkedBody(t *testing.T) {
	backend := startFramingBackend(t)
	guard := newFramingGuard(t, backend.ln.Addr().String())

	conn, err := net.DialTimeout("tcp", guard.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial guard: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	body := "5;foo=bar\r\nhello\r\n0\r\nX-Trailer: yes\r\n\r\n"
	_, _ = io.WriteString(conn, "POST http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n"+framingAuth+"Transfer-Encoding: chunked\r\n\r\n"+body)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := backend.requests(); got != 1 {
		t.Fatalf("backend completed %d requests, want 1", got)
	}
}

// TestProxyGuardForwardsLongHeaderLine pins the declared head bound: a single
// header line larger than the bufio buffer (4 KiB) but well under
// proxyGuardMaxHead must be forwarded, not dropped.
func TestProxyGuardForwardsLongHeaderLine(t *testing.T) {
	backend := startFramingBackend(t)
	guard := newFramingGuard(t, backend.ln.Addr().String())

	conn, err := net.DialTimeout("tcp", guard.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial guard: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	long := strings.Repeat("a", 8<<10)
	_, _ = io.WriteString(conn, "GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n"+framingAuth+"X-Long: "+long+"\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := backend.requests(); got != 1 {
		t.Fatalf("backend completed %d requests, want 1", got)
	}
}

func TestProxyGuardValidatesEachPipelinedRequest(t *testing.T) {
	backend := startFramingBackend(t)
	guard := newFramingGuard(t, backend.ln.Addr().String())

	conn, err := net.DialTimeout("tcp", guard.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial guard: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	get := "GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n" + framingAuth + "\r\n"
	ambiguous := "GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n" + framingAuth +
		"Content-Length: 5\r\nContent-Length: 6\r\n\r\n"
	// First request is well formed; the pipelined second one is ambiguous and
	// must not be forwarded, while the first must still complete.
	_, _ = io.WriteString(conn, get+ambiguous)
	br := bufio.NewReader(conn)
	// The first request must reach the backend and its response must still be
	// delivered; only the ambiguous pipelined head is rejected.
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read first response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("first status = %d, want 200", resp.StatusCode)
	}
	if got := backend.requests(); got != 1 {
		t.Fatalf("backend completed %d requests, want 1", got)
	}
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("connection stayed open after ambiguous pipelined head")
	}
}

func TestValidateRequestHeadAcceptsStrictCRLF(t *testing.T) {
	heads := []string{
		"GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
		"POST http://127.0.0.1/ HTTP/1.0\r\nContent-Length: 0\r\n\r\n",
		"POST http://127.0.0.1/ HTTP/1.1\r\nTransfer-Encoding: Chunked\r\n\r\n",
		"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n",
		"GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		"PRI * HTTP/2.0\r\n\r\n",
	}
	for _, head := range heads {
		if err := validateRequestHead([]byte(head)); err != nil {
			t.Errorf("validateRequestHead(%q) = %v, want nil", head, err)
		}
	}
}
