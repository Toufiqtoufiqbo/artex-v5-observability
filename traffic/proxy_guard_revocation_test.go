package traffic

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// Phase 2.2.1 — revoking a task capture capability must terminate every proxy
// connection whose continuation depends on it, including an established CONNECT
// tunnel, while leaving other tasks and the process-wide token untouched.
//
// Fixtures are loopback-only. Synchronization is channel-based; deadlines only
// bound how long a failing test may hang.

// tunnelBackend accepts CONNECT requests, answers 200 and echoes tunnel bytes.
// It counts accepted tunnels and reports when a served connection ends.
type tunnelBackend struct {
	ln       net.Listener
	mu       sync.Mutex
	accepted int
	ended    int
	endedCh  chan struct{}
}

func startTunnelBackend(t *testing.T) *tunnelBackend {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tunnel backend listen: %v", err)
	}
	b := &tunnelBackend{ln: ln, endedCh: make(chan struct{}, 16)}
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

func (b *tunnelBackend) serve(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	for {
		next, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if next == "\r\n" {
			break
		}
	}
	if !strings.HasPrefix(line, "CONNECT ") {
		_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
		return
	}
	b.mu.Lock()
	b.accepted++
	b.mu.Unlock()
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	buf := make([]byte, 4096)
	for {
		n, err := br.Read(buf)
		if n > 0 {
			if _, werr := conn.Write(buf[:n]); werr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	b.mu.Lock()
	b.ended++
	b.mu.Unlock()
	select {
	case b.endedCh <- struct{}{}:
	default:
	}
}

func (b *tunnelBackend) acceptedCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.accepted
}

func waitTunnelEnded(t *testing.T, b *tunnelBackend) {
	t.Helper()
	select {
	case <-b.endedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("backend connection did not close after revocation")
	}
}

// dialTunnel opens a CONNECT tunnel through the guard with the given credential.
func dialTunnel(t *testing.T, guardAddr, credential, target string) (net.Conn, *bufio.Reader, int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", guardAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial guard: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", target, target, credential)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read CONNECT response: %v", err)
	}
	_ = resp.Body.Close()
	_ = conn.SetDeadline(time.Time{})
	return conn, br, resp.StatusCode
}

func echoThroughTunnel(t *testing.T, conn net.Conn, br *bufio.Reader, payload string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatalf("tunnel write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("tunnel echo read: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("tunnel echo = %q, want %q", got, payload)
	}
	_ = conn.SetDeadline(time.Time{})
}

func assertTunnelClosed(t *testing.T, conn net.Conn, br *bufio.Reader) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("tunnel still delivered a byte after revocation")
	}
}

func newTestGuard(t *testing.T, backendAddr string, caps *captureCapabilities) *proxyGuard {
	t.Helper()
	guard, err := newProxyGuard("127.0.0.1:0", backendAddr, "run-token", true, caps.resolve)
	if err != nil {
		t.Fatalf("newProxyGuard: %v", err)
	}
	t.Cleanup(func() { _ = guard.Close() })
	return guard
}

func TestProxyGuardRevocationClosesEstablishedConnectTunnel(t *testing.T) {
	backend := startTunnelBackend(t)
	caps := &captureCapabilities{live: map[string]int64{"capture-a": 7}}
	guard := newTestGuard(t, backend.ln.Addr().String(), caps)

	conn, br, status := dialTunnel(t, guard.Addr(), "Bearer capture-a", "example.test:443")
	if status != 200 {
		t.Fatalf("CONNECT status = %d, want 200", status)
	}
	defer conn.Close()
	echoThroughTunnel(t, conn, br, "ping")

	guard.revokeCaptureToken("capture-a")
	assertTunnelClosed(t, conn, br)
	waitTunnelEnded(t, backend)
}

func TestProxyGuardRevocationIsScopedToExactCapability(t *testing.T) {
	backend := startTunnelBackend(t)
	caps := &captureCapabilities{live: map[string]int64{
		"capture-a": 7,
		"capture-b": 8,
	}}
	guard := newTestGuard(t, backend.ln.Addr().String(), caps)

	connA, brA, statusA := dialTunnel(t, guard.Addr(), "Bearer capture-a", "a.test:443")
	if statusA != 200 {
		t.Fatalf("CONNECT A status = %d, want 200", statusA)
	}
	defer connA.Close()
	connB, brB, statusB := dialTunnel(t, guard.Addr(), "Bearer capture-b", "b.test:443")
	if statusB != 200 {
		t.Fatalf("CONNECT B status = %d, want 200", statusB)
	}
	defer connB.Close()
	echoThroughTunnel(t, connA, brA, "a-live")
	echoThroughTunnel(t, connB, brB, "b-live")

	guard.revokeCaptureToken("capture-a")
	assertTunnelClosed(t, connA, brA)
	echoThroughTunnel(t, connB, brB, "b-still-live")

	guard.revokeCaptureToken("capture-b")
	assertTunnelClosed(t, connB, brB)
}

func TestProxyGuardTaskRevocationLeavesProcessTokenTunnelAlive(t *testing.T) {
	backend := startTunnelBackend(t)
	caps := &captureCapabilities{live: map[string]int64{"capture-a": 7}}
	guard := newTestGuard(t, backend.ln.Addr().String(), caps)

	process, processBR, status := dialTunnel(t, guard.Addr(), "Bearer run-token", "operator.test:443")
	if status != 200 {
		t.Fatalf("process-token CONNECT status = %d, want 200", status)
	}
	defer process.Close()
	echoThroughTunnel(t, process, processBR, "operator-live")

	guard.revokeCaptureToken("capture-a")
	echoThroughTunnel(t, process, processBR, "operator-still-live")
}

// hookedCapabilities lets a test pause the guard's bind-time re-resolution. The
// second resolve call is the bind performed while the guard lock is held; the
// test removes the capability before releasing it, which is exactly the
// revoke-before-bind ordering the guard must linearize against.
type hookedCapabilities struct {
	mu         sync.Mutex
	live       map[string]int64
	calls      int
	bindPaused chan struct{}
	release    chan struct{}
}

func (c *hookedCapabilities) resolve(tok string) (int64, bool) {
	c.mu.Lock()
	c.calls++
	n := c.calls
	c.mu.Unlock()
	if n == 2 {
		close(c.bindPaused)
		<-c.release
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	id, ok := c.live[tok]
	return id, ok
}

func (c *hookedCapabilities) revoke(tok string) {
	c.mu.Lock()
	delete(c.live, tok)
	c.mu.Unlock()
}

func TestProxyGuardRevocationRacingBindNeverForwards(t *testing.T) {
	backend := startTunnelBackend(t)
	caps := &hookedCapabilities{
		live:       map[string]int64{"capture-a": 7},
		bindPaused: make(chan struct{}),
		release:    make(chan struct{}),
	}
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
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\nProxy-Authorization: Bearer capture-a\r\n\r\n")
	br := bufio.NewReader(conn)

	select {
	case <-caps.bindPaused:
	case <-time.After(5 * time.Second):
		t.Fatal("bind-time resolver was not reached")
	}
	caps.revoke("capture-a")
	close(caps.release)

	// The re-resolution now fails, so the CONNECT is refused and no tunnel is
	// established. Whatever the client observes, the backend must never be
	// dialed.
	if resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("revoked capability still established a CONNECT tunnel")
		}
	}
	if got := backend.acceptedCount(); got != 0 {
		t.Fatalf("backend accepted %d tunnels after revoke-before-bind, want 0", got)
	}
}

// bodyBackend accepts one POST, reports that the head arrived, then reads the
// declared body until EOF and reports how many body bytes arrived.
type bodyBackend struct {
	ln      net.Listener
	gotHead chan struct{}
	bodyN   chan int64
}

func startBodyBackend(t *testing.T) *bodyBackend {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("body backend listen: %v", err)
	}
	b := &bodyBackend{ln: ln, gotHead: make(chan struct{}), bodyN: make(chan int64, 1)}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		close(b.gotHead)
		n, _ := io.Copy(io.Discard, req.Body)
		_ = req.Body.Close()
		b.bodyN <- n
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	}()
	return b
}

// Mid-body revocation semantics: the connection is terminated, so a request
// already being forwarded is truncated at the backend and can never complete.
// No new request can be forwarded on the connection afterwards.
func TestProxyGuardMidBodyRevocationTerminatesConnection(t *testing.T) {
	backend := startBodyBackend(t)
	caps := &captureCapabilities{live: map[string]int64{"capture-a": 7}}
	guard := newTestGuard(t, backend.ln.Addr().String(), caps)

	conn, err := net.DialTimeout("tcp", guard.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial guard: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn,
		"POST http://127.0.0.1/upload HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Authorization: Bearer capture-a\r\nContent-Length: 10\r\n\r\nabc")
	select {
	case <-backend.gotHead:
	case <-time.After(5 * time.Second):
		t.Fatal("backend did not receive the request head")
	}

	guard.revokeCaptureToken("capture-a")

	var got int64
	select {
	case got = <-backend.bodyN:
	case <-time.After(5 * time.Second):
		t.Fatal("backend body read did not finish after revocation")
	}
	if got >= 10 {
		t.Fatalf("backend received the full %d-byte body after mid-body revocation", got)
	}
	if _, err := brReadOne(conn); err == nil {
		t.Fatal("client connection still readable after mid-body revocation")
	}
}

func brReadOne(conn net.Conn) (byte, error) {
	var b [1]byte
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := conn.Read(b[:])
	if n == 0 {
		return 0, err
	}
	return b[0], err
}
