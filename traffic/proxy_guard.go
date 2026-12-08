package traffic

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Z2 — authenticated front door for the recording proxy.
//
// go-mitmproxy v1.9.2 binds its own listener and exposes no request hook that
// runs before it answers (its internal authProxy field has no setter), so the
// public port is served here and every client request is forwarded to mproxy on
// a private loopback listener.
//
// Why authentication at all, when the proxy already binds loopback:
//
//   - The proxy is a MITM holding the operator's CA: any client connecting to it
//     gets a certificate for whatever host it asks for, signed by ARTEX's CA.
//     Any local program that trusts that CA file (the ARTEX toolchain does, for
//     its own traffic) can therefore be transparently intercepted by anything
//     else that reaches the port.
//   - The proxy is also an egress amplifier: it forwards to the operator's
//     allowlisted destinations with the proxy's own identity.
//   - On a single-user host, "loopback only" still means "every other process of
//     that user" — another app, a hook script, a malicious package post-install.
//   - Port squatting: anything binding 8788 before ARTEX boots would receive the
//     agents' traffic (and the CA) instead of the real proxy.
//
// The credential is generated per process run and delivered to the runtime
// through ProxyAuthAddr (in-process HTTP clients via http.ProxyURL, bash env via
// HTTP_PROXY userinfo — both understood without extra configuration). It is only
// presented on authenticated client connections; it is never logged, never placed
// in agent prompts, and never returned by the API.

// proxyAuthUser is the fixed, non-secret username the ARTEX runtime presents.
const proxyAuthUser = "artex"

// ProxyAuthMode selects how strictly the gate enforces the credential.
//
// ARTEX_PROXY_AUTH=required (default) — every client must present the per-run
// credential. This is what the in-process HTTP clients and the agents' bash
// subprocesses do automatically (Go's transport reads the credential out of the
// proxy URL's userinfo; curl/python/node read it out of HTTP_PROXY).
//
// ARTEX_PROXY_AUTH=optional — accept authenticated and unauthenticated clients
// alike. Required for clients that cannot send a Proxy-Authorization header at
// all: @playwright/mcp hands its --proxy-server to Chromium, which has no way to
// carry proxy credentials. An operator who turns that seeded MCP on needs this
// mode; the exposure is then bounded by the per-run ephemeral port.
//
// ARTEX_PROXY_AUTH=off — no gate; the proxy answers directly on its public port
// (legacy behavior, for regression bisecting only).
const (
	proxyAuthEnv      = "ARTEX_PROXY_AUTH"
	proxyAuthRequired = "required"
	proxyAuthOptional = "optional"
	proxyAuthOff      = "off"
)

// proxyAuthMode reads ARTEX_PROXY_AUTH, defaulting to required. An unknown value
// fails closed (required), never open.
func proxyAuthMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(proxyAuthEnv))) {
	case proxyAuthOptional:
		return proxyAuthOptional
	case proxyAuthOff:
		return proxyAuthOff
	default:
		return proxyAuthRequired
	}
}

// proxyAuthUser is the fixed, non-secret username the ARTEX runtime presents.

// proxyGuardMaxHead bounds the first request head read from a client. A proxy
// client always opens with one request line; a head that never terminates is
// garbage (or an attack), not a client to serve.
const proxyGuardMaxHead = 64 << 10

// proxyGuardReadTimeout bounds how long a client may take to send its first
// request head, so idle connections cannot pin a goroutine forever.
const proxyGuardReadTimeout = 30 * time.Second

// proxyDialTimeout bounds the connect to the private mproxy listener.
const proxyDialTimeout = 10 * time.Second

type proxyGuard struct {
	pub       net.Listener
	backend   string                     // "host:port" mproxy actually listens on (loopback, private)
	token     string                     // per-run secret, compared in constant time
	require   bool                       // false = ARTEX_PROXY_AUTH=optional (clients that cannot authenticate)
	resolve   func(string) (int64, bool) // Gate A 1.5: per-task capture capabilities
	closeOnce sync.Once
	closed    chan struct{}

	// Phase 2.2.1 — active-connection revocation. Every accepted connection is
	// in active; a connection that authenticated with a task capability is also
	// in byToken under that exact secret. bind re-resolves the secret while
	// holding mu, so a capability cannot be revoked and then have a connection
	// register after the revocation (the resolver is already empty at that
	// point). Revoking a secret closes only the connections bound to it; the
	// process-wide token is never bound and is unaffected.
	mu      sync.Mutex
	active  map[*proxyConn]struct{}
	byToken map[string]map[*proxyConn]struct{}
}

// proxyConn is one accepted client connection. client/backend/token/closed are
// protected by proxyGuard.mu.
type proxyConn struct {
	client  net.Conn
	backend net.Conn
	token   string // current task capability; "" = process token / optional / revoked
	closed  bool
}

// newProxyGuard serves pubAddr and forwards authenticated requests to backend.
// It returns the guard already accepting, so callers can learn the resolved
// address (":0" / empty host → OS-chosen port) before mproxy starts. resolve,
// when non-nil, accepts additional opaque capabilities (Gate A 1.5) without
// teaching the gate which task they belong to.
func newProxyGuard(pubAddr, backend, token string, require bool, resolve func(string) (int64, bool)) (*proxyGuard, error) {
	if pubAddr == "" {
		return nil, errors.New("proxy guard: empty public address")
	}
	ln, err := net.Listen("tcp", pubAddr)
	if err != nil {
		return nil, err
	}
	g := &proxyGuard{
		pub:     ln,
		backend: backend,
		token:   token,
		require: require,
		resolve: resolve,
		closed:  make(chan struct{}),
		active:  make(map[*proxyConn]struct{}),
		byToken: make(map[string]map[*proxyConn]struct{}),
	}
	go g.serve()
	return g, nil
}

// Addr returns the resolved public address ("host:port"). With pubAddr
// ":0"-style the kernel chose the port; this is what makes the per-run
// ephemeral-port default possible.
func (g *proxyGuard) Addr() string { return g.pub.Addr().String() }

// Close stops accepting new proxy connections. Established connections are not
// torn down here (they may still be delivering responses to already-forwarded
// requests); terminating a capability's connections is revokeCaptureToken's
// job, and the process exits after Close.
func (g *proxyGuard) Close() error {
	g.closeOnce.Do(func() {
		close(g.closed)
		_ = g.pub.Close()
	})
	return nil
}

// addConn registers a newly accepted connection. It fails once Close has begun,
// so a connection accepted concurrently with shutdown cannot escape the sweep.
func (g *proxyGuard) addConn(gc *proxyConn) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	select {
	case <-g.closed:
		return false
	default:
	}
	g.active[gc] = struct{}{}
	return true
}

// unbindLocked drops the connection's current capability association. The
// connection stays in active until handle returns.
func (g *proxyGuard) unbindLocked(gc *proxyConn) {
	if gc.token == "" {
		return
	}
	if set := g.byToken[gc.token]; set != nil {
		delete(set, gc)
		if len(set) == 0 {
			delete(g.byToken, gc.token)
		}
	}
	gc.token = ""
}

// closeConnLocked marks the connection closed and returns its live sockets for
// the caller to close outside g.mu.
func (g *proxyGuard) closeConnLocked(gc *proxyConn) []net.Conn {
	if gc.closed {
		return nil
	}
	gc.closed = true
	g.unbindLocked(gc)
	conns := make([]net.Conn, 0, 2)
	if gc.client != nil {
		conns = append(conns, gc.client)
	}
	if gc.backend != nil {
		conns = append(conns, gc.backend)
	}
	return conns
}

// bind associates the connection with a task capability. It re-resolves the
// secret under g.mu: revokeCaptureToken removes the secret from the resolver
// before it takes g.mu, so either bind wins (and the subsequent revocation sees
// and closes this connection) or revocation wins (and bind refuses to register
// it). There is no window in which a tunnel becomes active after its capability
// was revoked.
func (g *proxyGuard) bind(gc *proxyConn, token string) bool {
	if token == "" || g.resolve == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if gc.closed {
		return false
	}
	if _, ok := g.resolve(token); !ok {
		return false
	}
	g.unbindLocked(gc)
	gc.token = token
	set := g.byToken[token]
	if set == nil {
		set = make(map[*proxyConn]struct{})
		g.byToken[token] = set
	}
	set[gc] = struct{}{}
	return true
}

// unbind removes a connection from the active/revocation registries.
func (g *proxyGuard) unbind(gc *proxyConn) {
	g.mu.Lock()
	g.unbindLocked(gc)
	delete(g.active, gc)
	g.mu.Unlock()
}

// attachBackend publishes the backend socket so revocation can close it even
// while the proxy is still dialing/starting the tunnel.
func (g *proxyGuard) attachBackend(gc *proxyConn, backend net.Conn) bool {
	g.mu.Lock()
	if gc.closed {
		g.mu.Unlock()
		_ = backend.Close()
		return false
	}
	gc.backend = backend
	g.mu.Unlock()
	return true
}

// revokeCaptureToken terminates every connection bound to token. It is
// idempotent and only affects that exact capability: a reissued capability is a
// new secret, and the process-wide token is not tracked here.
func (g *proxyGuard) revokeCaptureToken(token string) {
	if token == "" {
		return
	}
	g.mu.Lock()
	set := g.byToken[token]
	delete(g.byToken, token)
	var conns []net.Conn
	for gc := range set {
		conns = append(conns, g.closeConnLocked(gc)...)
	}
	g.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (g *proxyGuard) serve() {
	for {
		c, err := g.pub.Accept()
		if err != nil {
			select {
			case <-g.closed:
				return
			default:
				continue // transient accept error; keep serving
			}
		}
		go g.handle(c)
	}
}

// handle reads the client's first request head, checks the proxy credential,
// and then forwards the client stream request by request. Authorization is
// resolved for *every* request on the connection, not only the first: a
// capability revoked after connection establishment (task archived/deleted)
// must fail closed on the next keep-alive request instead of riding the
// already-authorized connection. Request heads and bodies are replayed
// verbatim (no re-encoding). CONNECT tunnels, protocol upgrades and the
// HTTP/2 client preface become opaque after their head; the tunnel is bound to
// the task capability that established it and revokeCaptureToken closes it.
func (g *proxyGuard) handle(client net.Conn) {
	defer client.Close()

	// A proxy client always opens by sending a request head; request bodies and
	// tunneled data follow only after it is accepted.
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.SetReadDeadline(time.Now().Add(proxyGuardReadTimeout))
	}
	br := bufio.NewReader(client)
	head, err := readRequestHead(br)
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.SetReadDeadline(time.Time{})
	}
	if err != nil {
		// Anything that is not a complete request head is not a proxy client.
		return
	}
	if err := validateRequestHead(head); err != nil {
		return // ambiguous framing: forward nothing
	}
	token, scoped, ok := g.authorized(head)
	if !ok {
		writeProxyAuthRequired(client)
		return
	}
	gc := &proxyConn{client: client}
	if !g.addConn(gc) {
		return
	}
	defer g.unbind(gc)
	if scoped && !g.bind(gc, token) {
		// The capability was revoked between header parsing and registration.
		writeProxyAuthRequired(client)
		return
	}
	backend, err := net.DialTimeout("tcp", g.backend, proxyDialTimeout)
	if err != nil {
		// The proxy is starting up or dying; say so without leaking internals.
		writeProxyUnavailable(client)
		return
	}
	if !g.attachBackend(gc, backend) {
		return // revoked while dialing; attachBackend closed the backend
	}
	defer backend.Close()
	reqDone := make(chan struct{})
	respDone := make(chan struct{})
	go func() {
		g.forwardClientRequests(gc, backend, br, head) // br owns bytes buffered past the head
		if tc, ok := backend.(*net.TCPConn); ok {
			_ = tc.CloseWrite() // let mproxy observe client EOF and finish accepted requests
		}
		close(reqDone)
	}()
	go func() {
		_, _ = io.Copy(client, backend)
		close(respDone)
	}()
	select {
	case <-reqDone:
		// No more requests will be forwarded. Draining the response direction
		// lets responses to already-forwarded requests reach the client; the
		// backend closes after observing EOF. Revocation/shutdown closes both
		// sockets, which ends the drain immediately.
		<-respDone
	case <-respDone:
		// The backend or client is gone; closing the sockets in the deferred
		// calls unblocks the request-copy goroutine.
	}
}

// forwardClientRequests writes the already-authorized first head, then loops:
// copy one request body per its framing, read the next head, re-authorize it,
// and only then forward it. An unauthorized later head ends the connection
// without the request ever reaching the backend. A later request that presents
// the process token releases the task binding; a later task capability rebinds
// the connection (and is re-resolved atomically with registration).
func (g *proxyGuard) forwardClientRequests(gc *proxyConn, dst net.Conn, br *bufio.Reader, firstHead []byte) {
	head := firstHead
	for {
		contentLength, chunked, opaque, err := requestFraming(head)
		if err != nil {
			return
		}
		if _, err := dst.Write(head); err != nil {
			return
		}
		if opaque {
			_, _ = io.Copy(dst, br)
			return
		}
		if err := copyRequestBody(dst, br, contentLength, chunked); err != nil {
			return
		}
		next, err := readRequestHead(br)
		if err != nil {
			return
		}
		if err := validateRequestHead(next); err != nil {
			return // ambiguous framing on a kept-alive connection
		}
		token, scoped, ok := g.authorized(next)
		if !ok {
			return // revoked/expired capability: fail closed, forward nothing
		}
		if scoped {
			if !g.bind(gc, token) {
				return // revoked while the previous request was in flight
			}
		} else {
			g.unbind(gc)
		}
		head = next
	}
}

// requestFraming reports how to forward the body that follows a request head.
// opaque is true for CONNECT tunnels, protocol upgrades and the HTTP/2 client
// preface, after which the byte stream is no longer HTTP/1.1 requests.
//
// The head is validated against ambiguous framing before it can be forwarded:
// bare line endings, obs-fold, whitespace before a field colon, duplicate
// Content-Length, Content-Length together with Transfer-Encoding, and any
// transfer coding other than a single chunked are rejected. The validator never
// rewrites bytes; rejection closes the connection.
func requestFraming(head []byte) (contentLength int64, chunked, opaque bool, err error) {
	if err := validateRequestHead(head); err != nil {
		return 0, false, false, err
	}
	req, perr := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
	if perr != nil {
		return 0, false, false, perr
	}
	if req.Method == http.MethodConnect || req.Method == "PRI" || req.Header.Get("Upgrade") != "" {
		return 0, false, true, nil
	}
	for _, enc := range req.TransferEncoding {
		if strings.EqualFold(enc, "chunked") {
			chunked = true
		}
	}
	return req.ContentLength, chunked, false, nil
}

// validateRequestHead rejects request heads whose framing an upstream parser
// could interpret differently. It operates on the raw bytes (the same bytes
// that would be forwarded) and only accepts strictly CRLF-framed HTTP/1.x
// heads; the HTTP/2 client preface is accepted verbatim as an opaque stream.
func validateRequestHead(head []byte) error {
	lines, err := splitCRLFHead(head)
	if err != nil {
		return err
	}
	if len(lines) == 0 {
		return fmt.Errorf("proxy guard: empty request head")
	}
	parts := bytes.Split(lines[0], []byte(" "))
	if len(parts) != 3 || len(parts[0]) == 0 || len(parts[1]) == 0 || len(parts[2]) == 0 {
		return fmt.Errorf("proxy guard: malformed request line")
	}
	method, target, version := parts[0], parts[1], parts[2]
	if !isHTTPToken(method) || !isHTTPTarget(target) {
		return fmt.Errorf("proxy guard: malformed request line")
	}
	if string(method) == "PRI" {
		// RFC 9113 client preface: exactly "PRI * HTTP/2.0" and a blank line.
		if string(target) != "*" || string(version) != "HTTP/2.0" || len(lines) != 1 {
			return fmt.Errorf("proxy guard: malformed HTTP/2 preface")
		}
		return nil
	}
	if v := string(version); v != "HTTP/1.1" && v != "HTTP/1.0" {
		return fmt.Errorf("proxy guard: unsupported HTTP version %q", v)
	}

	var contentLengths, transferEncodings, hosts int
	for _, line := range lines[1:] {
		if len(line) == 0 {
			return fmt.Errorf("proxy guard: empty header line")
		}
		if line[0] == ' ' || line[0] == '\t' {
			return fmt.Errorf("proxy guard: obsolete header line folding")
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			return fmt.Errorf("proxy guard: malformed header line")
		}
		name, value := line[:colon], line[colon+1:]
		if !isHTTPToken(name) {
			// Also rejects whitespace before the colon, a parser differential.
			return fmt.Errorf("proxy guard: malformed header name %q", name)
		}
		for _, b := range value {
			if !isHTTPFieldValueByte(b) {
				return fmt.Errorf("proxy guard: control byte in header %q", name)
			}
		}
		switch strings.ToLower(string(name)) {
		case "content-length":
			contentLengths++
			v := strings.TrimSpace(string(value))
			if v == "" {
				return fmt.Errorf("proxy guard: empty Content-Length")
			}
			for _, c := range []byte(v) {
				if c < '0' || c > '9' {
					return fmt.Errorf("proxy guard: malformed Content-Length")
				}
			}
		case "transfer-encoding":
			transferEncodings++
			// Any transfer coding other than exactly "chunked" is ambiguous at
			// this hop and is rejected rather than forwarded.
			if !strings.EqualFold(strings.TrimSpace(string(value)), "chunked") {
				return fmt.Errorf("proxy guard: unsupported transfer encoding")
			}
		case "host":
			hosts++
		}
	}
	if hosts > 1 {
		return fmt.Errorf("proxy guard: duplicate Host header")
	}
	if contentLengths > 1 {
		return fmt.Errorf("proxy guard: duplicate Content-Length header")
	}
	if transferEncodings > 1 {
		return fmt.Errorf("proxy guard: duplicate Transfer-Encoding header")
	}
	if contentLengths > 0 && transferEncodings > 0 {
		return fmt.Errorf("proxy guard: Content-Length with Transfer-Encoding")
	}
	if string(version) == "HTTP/1.0" && transferEncodings > 0 {
		// A 1.0 parser may ignore Transfer-Encoding (Go does), while another
		// reads a chunked body: the two would disagree about where the body ends.
		return fmt.Errorf("proxy guard: Transfer-Encoding on an HTTP/1.0 request")
	}
	if string(method) == http.MethodConnect && (contentLengths > 0 || transferEncodings > 0) {
		return fmt.Errorf("proxy guard: CONNECT with a message body")
	}
	return nil
}

// splitCRLFHead splits a request head into lines, requiring every line to end
// in CRLF and the head to end with a blank CRLF line. Bare CR/LF, including the
// LF-only form some parsers tolerate, is rejected.
func splitCRLFHead(head []byte) ([][]byte, error) {
	var lines [][]byte
	rest := head
	for len(rest) > 0 {
		idx := bytes.IndexByte(rest, '\n')
		if idx < 0 {
			return nil, fmt.Errorf("proxy guard: unterminated request line")
		}
		if idx == 0 || rest[idx-1] != '\r' {
			return nil, fmt.Errorf("proxy guard: bare LF in request head")
		}
		line := rest[:idx-1]
		if bytes.IndexByte(line, '\r') >= 0 {
			return nil, fmt.Errorf("proxy guard: bare CR in request head")
		}
		lines = append(lines, line)
		rest = rest[idx+1:]
	}
	if len(lines) == 0 || len(lines[len(lines)-1]) != 0 {
		return nil, fmt.Errorf("proxy guard: request head not terminated by a blank line")
	}
	return lines[:len(lines)-1], nil
}

// isHTTPToken reports whether b is a non-empty RFC 9110 token (tchar+).
func isHTTPToken(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)):
		default:
			return false
		}
	}
	return true
}

// isHTTPTarget accepts visible request-target bytes only; spaces are already
// impossible because the request line was split on them.
func isHTTPTarget(b []byte) bool {
	for _, c := range b {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return len(b) > 0
}

// isHTTPFieldValueByte allows HTAB, visible ASCII and obs-text; every other
// control byte (including NUL) is rejected.
func isHTTPFieldValueByte(b byte) bool {
	return b == '\t' || (b >= 0x20 && b != 0x7f)
}

func copyRequestBody(dst io.Writer, src *bufio.Reader, contentLength int64, chunked bool) error {
	if chunked {
		return copyChunkedBody(dst, src)
	}
	if contentLength < 0 {
		return fmt.Errorf("proxy guard: request without a bounded body")
	}
	if contentLength == 0 {
		return nil
	}
	_, err := io.CopyN(dst, src, contentLength)
	return err
}

// maxGuardTrailerBytes bounds the total trailer section forwarded after a
// zero-length chunk, so a stream of tiny trailer lines cannot grow unbounded.
const maxGuardTrailerBytes = 64 << 10

// copyChunkedBody forwards a chunked request body verbatim, chunk by chunk,
// including extensions and trailers, without buffering it. Framing lines are
// validated before they are written: a malformed size (or a chunk extension
// that is not visible ASCII) never reaches the backend.
func copyChunkedBody(dst io.Writer, src *bufio.Reader) error {
	for {
		line, err := readGuardCRLFLine(src)
		if err != nil {
			return err
		}
		size, err := parseChunkSize(line)
		if err != nil {
			return err
		}
		if _, err := dst.Write(line); err != nil {
			return err
		}
		if size == 0 {
			trailerBytes := 0
			for {
				trailer, terr := readGuardCRLFLine(src)
				if terr != nil {
					return terr
				}
				trailerBytes += len(trailer)
				if trailerBytes > maxGuardTrailerBytes {
					return fmt.Errorf("proxy guard: trailers exceed %d bytes", maxGuardTrailerBytes)
				}
				body := trailer[:len(trailer)-2]
				if len(body) > 0 {
					if body[0] == ' ' || body[0] == '\t' {
						return fmt.Errorf("proxy guard: obsolete trailer line folding")
					}
					colon := bytes.IndexByte(body, ':')
					if colon <= 0 || !isHTTPToken(body[:colon]) {
						return fmt.Errorf("proxy guard: malformed trailer line")
					}
					switch strings.ToLower(string(body[:colon])) {
					case "content-length", "transfer-encoding", "host":
						// Framing fields in a trailer are forbidden; a downstream
						// parser that merges trailers into headers would otherwise
						// see a second, conflicting framing decision.
						return fmt.Errorf("proxy guard: forbidden trailer field %q", body[:colon])
					}
					for _, b := range body[colon+1:] {
						if !isHTTPFieldValueByte(b) {
							return fmt.Errorf("proxy guard: control byte in trailer")
						}
					}
				}
				if _, werr := dst.Write(trailer); werr != nil {
					return werr
				}
				if len(body) == 0 {
					return nil
				}
			}
		}
		if _, err := io.CopyN(dst, src, size); err != nil {
			return err
		}
		var crlf [2]byte
		if _, err := io.ReadFull(src, crlf[:]); err != nil {
			return err
		}
		if crlf != [2]byte{'\r', '\n'} {
			return fmt.Errorf("proxy guard: chunk data not CRLF-terminated")
		}
		if _, err := dst.Write(crlf[:]); err != nil {
			return err
		}
	}
}

// parseChunkSize parses one CRLF-terminated chunk-size line, including optional
// chunk extensions. The size must be a bare hexadecimal number; whitespace,
// signs and empty sizes are rejected.
func parseChunkSize(line []byte) (int64, error) {
	body := line[:len(line)-2]
	sizePart := body
	if semi := bytes.IndexByte(body, ';'); semi >= 0 {
		sizePart = body[:semi]
		for _, b := range body[semi+1:] {
			if b < 0x20 || b > 0x7e {
				return 0, fmt.Errorf("proxy guard: malformed chunk extension")
			}
		}
	}
	if len(sizePart) == 0 {
		return 0, fmt.Errorf("proxy guard: empty chunk size")
	}
	for _, b := range sizePart {
		if !isHexDigit(b) {
			return 0, fmt.Errorf("proxy guard: malformed chunk size")
		}
	}
	size, err := strconv.ParseInt(string(sizePart), 16, 64)
	if err != nil || size < 0 {
		return 0, fmt.Errorf("proxy guard: malformed chunk size")
	}
	return size, nil
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

const proxyGuardMaxChunkLine = 8 << 10

// readGuardCRLFLine reads one chunk framing line (size or trailer), requiring a
// strict CRLF terminator. It fails closed on bare LF/CR and oversized lines.
func readGuardCRLFLine(br *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		fragment, err := br.ReadSlice('\n')
		line = append(line, fragment...)
		if len(line) > proxyGuardMaxChunkLine {
			return nil, fmt.Errorf("proxy guard: chunk line exceeds %d bytes", proxyGuardMaxChunkLine)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return nil, err
		}
		break
	}
	if len(line) < 2 || line[len(line)-1] != '\n' || line[len(line)-2] != '\r' {
		return nil, fmt.Errorf("proxy guard: chunk line not CRLF-terminated")
	}
	if bytes.IndexByte(line[:len(line)-2], '\r') >= 0 {
		return nil, fmt.Errorf("proxy guard: bare CR in chunk line")
	}
	return line, nil
}

// readRequestHead reads one request head, terminated by a blank line, without
// consuming anything past it. It fails closed on an unterminated or oversized
// head. Long header lines are read to the declared bound instead of being cut
// off at the bufio buffer size.
func readRequestHead(br *bufio.Reader) ([]byte, error) {
	var head []byte
	for {
		line, err := br.ReadSlice('\n')
		head = append(head, line...)
		if len(head) > proxyGuardMaxHead {
			return nil, fmt.Errorf("request head exceeds %d bytes", proxyGuardMaxHead)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return nil, err
		}
		if strings.TrimRight(string(line), "\r\n") == "" {
			return head, nil
		}
	}
}

// authorized parses the head and validates Proxy-Authorization against the
// per-run token or an issued capture capability. Both the Basic and Bearer
// schemes are accepted: Basic is what bash tools send when the proxy URL carries
// user:pass@host, Bearer is what in-process clients that set the header directly
// use. A guard configured with require=false accepts any credential-less client
// (see proxyAuthMode).
//
// The credential identity is returned alongside the verdict: scoped=true means
// the request authenticated with a task capture capability, and token is that
// exact secret, which the caller binds the connection to for revocation. The
// process-wide token and credential-less optional-mode clients are never scoped.
func (g *proxyGuard) authorized(head []byte) (token string, scoped, ok bool) {
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
	if err != nil {
		return "", false, false
	}
	header := req.Header.Get("Proxy-Authorization")
	// The process-wide token is checked first and never resolves as a task
	// capability, even if the same bytes were somehow issued as one.
	if proxyCredentialOK(header, g.token) {
		return "", false, true
	}
	if tok, ok := proxyCredentialToken(header); ok && g.resolve != nil {
		if _, ok := g.resolve(tok); ok {
			return tok, true, true
		}
	}
	return "", false, !g.require && strings.TrimSpace(header) == ""
}

// proxyCredentialToken extracts the presented secret from a Proxy-Authorization
// header (Basic user:pass or Bearer token). The username of Basic must be the
// fixed ARTEX runtime user; anything else is not a credential we issued.
func proxyCredentialToken(header string) (string, bool) {
	v := strings.TrimSpace(header)
	if v == "" {
		return "", false
	}
	if rest, ok := strings.CutPrefix(v, "Bearer "); ok {
		rest = strings.TrimSpace(rest)
		return rest, rest != ""
	}
	if rest, ok := strings.CutPrefix(v, "Basic "); ok {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
		if err != nil {
			return "", false
		}
		user, pass, found := strings.Cut(string(raw), ":")
		if !found || !constEq(user, proxyAuthUser) || pass == "" {
			return "", false
		}
		return pass, true
	}
	return "", false
}

func proxyCredentialOK(header, token string) bool {
	got, ok := proxyCredentialToken(header)
	return ok && token != "" && constEq(got, token)
}

func constEq(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func writeProxyAuthRequired(c net.Conn) {
	_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n"+
		"Proxy-Authenticate: Basic realm=\"artex-recording-proxy\"\r\n"+
		"Content-Length: 0\r\n"+
		"Connection: close\r\n\r\n")
}

func writeProxyUnavailable(c net.Conn) {
	_, _ = io.WriteString(c, "HTTP/1.1 503 Service Unavailable\r\n"+
		"Content-Length: 0\r\n"+
		"Connection: close\r\n\r\n")
}

// newProxyToken returns a 128-bit per-run secret in hex (URL- and header-safe:
// no escaping is needed when it appears in HTTP_PROXY userinfo).
func newProxyToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// proxyAuthAddr returns addr with the credential embedded as proxy-URL userinfo
// (http://user:token@host:port). Empty addr → empty result.
func proxyAuthAddr(addr, token string) string {
	if strings.TrimSpace(addr) == "" {
		return ""
	}
	if token == "" {
		return addr
	}
	u, err := url.Parse(addr)
	if err != nil {
		return addr
	}
	if u.User != nil {
		return addr
	}
	u.User = url.UserPassword(proxyAuthUser, token)
	return u.String()
}
