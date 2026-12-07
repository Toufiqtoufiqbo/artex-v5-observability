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

// Phase 2.2 — authorization must be resolved per request, not once at
// connection establishment. A capture capability revoked after (or during) a
// keep-alive connection must stop working on that same connection.

// countingBackend is a loopback HTTP/1.1 keep-alive server that counts every
// request head it receives.
type countingBackend struct {
	ln    net.Listener
	mu    sync.Mutex
	count int
}

func startCountingBackend(t *testing.T) *countingBackend {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("backend listen: %v", err)
	}
	b := &countingBackend{ln: ln}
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

func (b *countingBackend) serve(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		_ = req.Body.Close()
		b.mu.Lock()
		b.count++
		b.mu.Unlock()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	}
}

func (b *countingBackend) requests() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.count
}

// captureCapabilities is a mutable revocation set behind the guard resolver.
type captureCapabilities struct {
	mu   sync.Mutex
	live map[string]int64
}

func (c *captureCapabilities) resolve(tok string) (int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id, ok := c.live[tok]
	return id, ok
}

func (c *captureCapabilities) revoke(tok string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.live, tok)
}

func proxyRequestHead(method, authHeader string) string {
	var b strings.Builder
	b.WriteString(method + " http://127.0.0.1/guarded HTTP/1.1\r\n")
	b.WriteString("Host: 127.0.0.1\r\n")
	if authHeader != "" {
		b.WriteString("Proxy-Authorization: " + authHeader + "\r\n")
	}
	return b.String()
}

func readProxyResponse(t *testing.T, br *bufio.Reader) int {
	t.Helper()
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return -1
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestProxyGuardReauthorizesKeepAliveRequestsAfterRevocation(t *testing.T) {
	backend := startCountingBackend(t)
	caps := &captureCapabilities{live: map[string]int64{"capture-1": 7}}
	guard, err := newProxyGuard("127.0.0.1:0", backend.ln.Addr().String(), "run-token", true, caps.resolve)
	if err != nil {
		t.Fatalf("newProxyGuard: %v", err)
	}
	defer guard.Close()

	conn, err := net.DialTimeout("tcp", guard.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial guard: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Request 1: capability live — forwarded.
	if _, err := io.WriteString(conn, proxyRequestHead("GET", "Bearer capture-1")+"\r\n"); err != nil {
		t.Fatalf("write request 1: %v", err)
	}
	if status := readProxyResponse(t, br); status != 200 {
		t.Fatalf("request 1 status = %d, want 200", status)
	}
	if got := backend.requests(); got != 1 {
		t.Fatalf("backend saw %d requests after request 1, want 1", got)
	}

	// Revoke, then reuse the same keep-alive connection.
	caps.revoke("capture-1")
	_, _ = io.WriteString(conn, proxyRequestHead("GET", "Bearer capture-1")+"\r\n")

	// Whatever the client observes (407 or a closed connection), the revoked
	// request must never reach the backend.
	_ = readProxyResponse(t, br)
	if got := backend.requests(); got != 1 {
		t.Fatalf("revoked capability reused on keep-alive connection: backend saw %d requests, want 1", got)
	}
}

func TestProxyGuardKeepAliveStillWorksWhileCapabilityIsLive(t *testing.T) {
	backend := startCountingBackend(t)
	caps := &captureCapabilities{live: map[string]int64{"capture-1": 7}}
	guard, err := newProxyGuard("127.0.0.1:0", backend.ln.Addr().String(), "run-token", true, caps.resolve)
	if err != nil {
		t.Fatalf("newProxyGuard: %v", err)
	}
	defer guard.Close()

	conn, err := net.DialTimeout("tcp", guard.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial guard: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// GET with no body, then POST with a Content-Length body, then a chunked
	// POST — all on one connection, all forwarded while the capability lives.
	if _, err := io.WriteString(conn, proxyRequestHead("GET", "Bearer capture-1")+"\r\n"); err != nil {
		t.Fatalf("write GET: %v", err)
	}
	if status := readProxyResponse(t, br); status != 200 {
		t.Fatalf("GET status = %d, want 200", status)
	}

	post := proxyRequestHead("POST", "Bearer capture-1") + "Content-Length: 5\r\n\r\nhello"
	if _, err := io.WriteString(conn, post); err != nil {
		t.Fatalf("write POST: %v", err)
	}
	if status := readProxyResponse(t, br); status != 200 {
		t.Fatalf("POST status = %d, want 200", status)
	}

	chunked := proxyRequestHead("POST", "Bearer capture-1") +
		"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
	if _, err := io.WriteString(conn, chunked); err != nil {
		t.Fatalf("write chunked POST: %v", err)
	}
	if status := readProxyResponse(t, br); status != 200 {
		t.Fatalf("chunked POST status = %d, want 200", status)
	}

	if got := backend.requests(); got != 3 {
		t.Fatalf("backend saw %d requests, want 3", got)
	}
}
