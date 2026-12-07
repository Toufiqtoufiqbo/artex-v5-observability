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
	g := &proxyGuard{pub: ln, backend: backend, token: token, require: require, resolve: resolve, closed: make(chan struct{})}
	go g.serve()
	return g, nil
}

// Addr returns the resolved public address ("host:port"). With pubAddr
// ":0"-style the kernel chose the port; this is what makes the per-run
// ephemeral-port default possible.
func (g *proxyGuard) Addr() string { return g.pub.Addr().String() }

// Close stops accepting and drops idle connections. The listener lives for the
// whole process, so this only runs at shutdown.
func (g *proxyGuard) Close() error {
	g.closeOnce.Do(func() {
		close(g.closed)
		_ = g.pub.Close()
	})
	return nil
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
// HTTP/2 client preface become opaque after their head - tunneled bytes
// cannot be re-authorized per message, so the tunnel is bound by the
// authorization of the request that established it.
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
	if !g.authorized(head) {
		writeProxyAuthRequired(client)
		return
	}
	backend, err := net.DialTimeout("tcp", g.backend, proxyDialTimeout)
	if err != nil {
		// The proxy is starting up or dying; say so without leaking internals.
		writeProxyUnavailable(client)
		return
	}
	defer backend.Close()
	done := make(chan struct{}, 2)
	go func() {
		g.forwardClientRequests(backend, br, head) // br owns bytes buffered past the head
		done <- struct{}{}
		if tc, ok := backend.(*net.TCPConn); ok {
			_ = tc.CloseWrite() // let mproxy observe client EOF
		}
	}()
	go func() {
		_, _ = io.Copy(client, backend)
		done <- struct{}{}
	}()
	<-done
}

// forwardClientRequests writes the already-authorized first head, then loops:
// copy one request body per its framing, read the next head, re-authorize it,
// and only then forward it. An unauthorized later head ends the connection
// without the request ever reaching the backend.
func (g *proxyGuard) forwardClientRequests(dst net.Conn, br *bufio.Reader, firstHead []byte) {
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
		if !g.authorized(next) {
			return // revoked/expired capability: fail closed, forward nothing
		}
		head = next
	}
}

// requestFraming reports how to forward the body that follows a request head.
// opaque is true for CONNECT tunnels, protocol upgrades and the HTTP/2 client
// preface, after which the byte stream is no longer HTTP/1.1 requests.
func requestFraming(head []byte) (contentLength int64, chunked, opaque bool, err error) {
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

// copyChunkedBody forwards a chunked request body verbatim, chunk by chunk,
// including extensions and trailers, without buffering it.
func copyChunkedBody(dst io.Writer, src *bufio.Reader) error {
	for {
		line, err := readGuardLine(src)
		if err != nil {
			return err
		}
		if _, err := dst.Write(line); err != nil {
			return err
		}
		sizeText := strings.TrimRight(string(line), "\r\n")
		if ext := strings.Index(sizeText, ";"); ext >= 0 {
			sizeText = sizeText[:ext]
		}
		size, perr := strconv.ParseInt(strings.TrimSpace(sizeText), 16, 64)
		if perr != nil || size < 0 {
			return fmt.Errorf("proxy guard: malformed chunk size")
		}
		if size == 0 {
			// Trailers follow until the blank line.
			for {
				trailer, terr := readGuardLine(src)
				if terr != nil {
					return terr
				}
				if _, werr := dst.Write(trailer); werr != nil {
					return werr
				}
				if strings.TrimRight(string(trailer), "\r\n") == "" {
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
		if _, err := dst.Write(crlf[:]); err != nil {
			return err
		}
	}
}

const proxyGuardMaxChunkLine = 8 << 10

func readGuardLine(br *bufio.Reader) ([]byte, error) {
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
		return line, nil
	}
}

// readRequestHead reads one request head, terminated by a blank line, without
// consuming anything past it. It fails closed on an unterminated or oversized
// head.
func readRequestHead(br *bufio.Reader) ([]byte, error) {
	var head []byte
	for {
		line, err := br.ReadSlice('\n')
		if err != nil {
			return nil, err
		}
		head = append(head, line...)
		if len(head) > proxyGuardMaxHead {
			return nil, fmt.Errorf("request head exceeds %d bytes", proxyGuardMaxHead)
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
func (g *proxyGuard) authorized(head []byte) bool {
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
	if err != nil {
		return false
	}
	header := req.Header.Get("Proxy-Authorization")
	if proxyCredentialOK(header, g.token) {
		return true
	}
	if tok, ok := proxyCredentialToken(header); ok && g.resolve != nil {
		if _, ok := g.resolve(tok); ok {
			return true
		}
	}
	return !g.require && strings.TrimSpace(header) == ""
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
