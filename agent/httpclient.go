package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/textproto"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	httpMaxReadBytes   = 2 << 20 // 2 MiB per response
	httpDefaultTimeout = 30 * time.Second
	httpMaxTimeout     = 120 * time.Second
)

// ---------------------------------------------------------------------------
// Session state
//
// Two layers, deliberately separate:
//   - a cookie jar: Set-Cookie from any call is replayed automatically on
//     later calls to the same host, so one login authenticates everything after.
//   - a per-host header store: lets an agent pin Authorization / X-API-Key once
//     instead of threading it through every probe.
//
// Both layers are keyed by the run that owns them — one task, or one chat
// conversation — mirroring the per-task scope store (scopecheck.go). A task is
// one engagement, one identity; two concurrent tasks (possibly different
// owners) against the same target must never inherit each other's cookies or
// pinned Authorization. Callers with no task/conversation identity (tests,
// non-worker paths) share the legacy "" bucket, exactly like the scope store.
// ---------------------------------------------------------------------------

// targetSession is one run's cookie jar + pinned per-host headers.
type targetSession struct {
	jar     http.CookieJar
	headers map[string]map[string]string // host -> header -> value
}

var (
	sessMu   sync.RWMutex
	sessions = map[string]*targetSession{} // owner key -> session
)

// sessionOwnerKey resolves which run's session a call belongs to from the
// RunInfo on ctx: task runs key by task id, chat runs by conversation
// session id, everything else falls into the legacy "" bucket.
func sessionOwnerKey(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	ri := RunInfoFrom(ctx)
	if ri.TaskID > 0 {
		return "task:" + strconv.FormatInt(ri.TaskID, 10)
	}
	if id := strings.TrimSpace(ri.SessionID); id != "" {
		return "chat:" + id
	}
	return ""
}

// sessionFor returns (creating on first use) the session for an owner key.
// Callers must hold sessMu for writing, or use sessionJarFor / the header
// accessors below which lock correctly.
func sessionFor(owner string) *targetSession {
	s, ok := sessions[owner]
	if !ok {
		jar, _ := cookiejar.New(nil)
		s = &targetSession{jar: jar, headers: map[string]map[string]string{}}
		sessions[owner] = s
	}
	return s
}

func sessionJarFor(ctx context.Context) http.CookieJar {
	sessMu.Lock()
	defer sessMu.Unlock()
	return sessionFor(sessionOwnerKey(ctx)).jar
}

// ClearTargetSessionForTask drops a task's cookies and pinned headers. It is
// called when the task's scope is cleared (task done/deleted), so a later
// task can never inherit a finished engagement's identity.
func ClearTargetSessionForTask(taskID int64) {
	if taskID <= 0 {
		return
	}
	sessMu.Lock()
	delete(sessions, "task:"+strconv.FormatInt(taskID, 10))
	sessMu.Unlock()
}

// ClearTargetSessionForChat drops a conversation's cookies and pinned
// headers (conversation deleted). sessionID is the chat session id
// ("conv-<id>") carried in RunInfo.
func ClearTargetSessionForChat(sessionID string) {
	id := strings.TrimSpace(sessionID)
	if id == "" {
		return
	}
	sessMu.Lock()
	delete(sessions, "chat:"+id)
	sessMu.Unlock()
}

func sessionKey(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return strings.TrimSpace(rawURL)
	}
	return strings.ToLower(u.Host)
}

func setSessionHeaders(ctx context.Context, host string, h map[string]string) {
	sessMu.Lock()
	defer sessMu.Unlock()
	s := sessionFor(sessionOwnerKey(ctx))
	if h == nil {
		delete(s.headers, host)
		return
	}
	s.headers[host] = h
}

// clearSessionHeaders drops every pinned header of the caller's own session
// (Session tool "clear" without a host) — never another run's.
func clearSessionHeaders(ctx context.Context) {
	sessMu.Lock()
	defer sessMu.Unlock()
	if s, ok := sessions[sessionOwnerKey(ctx)]; ok {
		s.headers = map[string]map[string]string{}
	}
}

func getSessionHeaders(ctx context.Context, host string) map[string]string {
	sessMu.RLock()
	defer sessMu.RUnlock()
	s, ok := sessions[sessionOwnerKey(ctx)]
	if !ok {
		return nil
	}
	src := s.headers[host]
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// sessionHeaderNames copies only the header NAMES of a host's pinned session.
// Values are secrets (Bearer tokens, API keys, cookies): the Session tool can
// report what is pinned without ever echoing the credential into a transcript,
// an activity row, or a worker trace — where the LLM could not un-read it.
func sessionHeaderNames(h map[string]string) []string {
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// allSessionHostNames maps host → sorted pinned header names (never values)
// for the caller's own session only.
func allSessionHostNames(ctx context.Context) map[string][]string {
	sessMu.RLock()
	defer sessMu.RUnlock()
	out := map[string][]string{}
	if s, ok := sessions[sessionOwnerKey(ctx)]; ok {
		for k, v := range s.headers {
			out[k] = sessionHeaderNames(v)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// HTTP client
// ---------------------------------------------------------------------------

type httpMultipartFile struct {
	Field       string
	Filename    string
	Content     []byte
	ContentType string
}

type httpCall struct {
	Method          string
	URL             string
	Headers         map[string]string
	Body            string
	BodyReader      io.Reader
	ContentLength   int64
	MultipartFields map[string]string
	MultipartFiles  []httpMultipartFile
	ContentType     string
	Timeout         time.Duration
	Insecure        bool
	FollowRedirects bool
	NoJar           bool
	// NoSessionHeaders suppresses the per-host pinned session headers. Tools
	// that compare explicit identities (AuthzMatrix) must not inherit a token
	// pinned by an earlier Session/Login call, or every identity would carry it.
	NoSessionHeaders bool
}

type httpResult struct {
	Status    int
	Proto     string
	Header    http.Header
	Body      []byte
	Elapsed   time.Duration
	Truncated bool
}

// doHTTP is the single transport used by HTTPRequest, the differential oracles
// and the crawler. Centralising it is what makes the per-run session apply
// everywhere instead of only to tools that remembered to wire a jar.
// dialFn is the process dial function used by the transport (VIII.2.2 network
// boundary accounting). Tests replace it to count attempted connections —
// the dial layer is the layer where "no unauthorized connection" must hold.
var dialFn = defaultDialContext

func defaultDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, network, addr)
}

// resolvePinnedIP resolves host and returns the first address that is
// address-authorized (VIII.4.5). Resolver errors and empty answers are
// failures; unauthorizable answers are ErrScopeDenied.
// selectAuthorizedIP applies the request-scoped DNS policy (VIII.4.5.5):
// an empty answer, any prohibited answer, or a resolver error fails closed;
// only when every answer is authorized is the first one selected. There is no
// filtering or fallback. No global state is used.
func selectAuthorizedIP(key, host string, addrs []net.IPAddr) (net.IP, error) {
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%w: empty DNS answer for %q", ErrScopeDenied, host)
	}
	var selected net.IP
	for _, a := range addrs {
		if !addressAuthorized(key, a.IP, host) {
			return nil, fmt.Errorf("%w: DNS answer %s for %q is not authorized", ErrScopeDenied, a.IP, host)
		}
		if selected == nil {
			selected = a.IP
		}
	}
	return selected, nil
}

func resolvePinnedIP(ctx context.Context, key, host string) (net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("%w: DNS resolution failed for %q: %v", ErrScopeDenied, host, err)
	}
	return selectAuthorizedIP(key, host, addrs)
}

// dialPinnedContext validates the destination and dials the validated IP
// (VIII.4.5). The caller's URL host is preserved for Host/TLS; the actual TCP
// connection goes to the validated address.
func dialPinnedContext(ctx context.Context, network, addr string) (net.Conn, error) {
	key := scopeKeyFromContext(ctx)
	host, port := splitHostPort(addr)
	if ip := net.ParseIP(host); ip != nil {
		if !addressAuthorized(key, ip, host) {
			return nil, fmt.Errorf("%w: literal destination %q is not authorized", ErrScopeDenied, addr)
		}
		return dialFn(ctx, network, addr)
	}
	ip, err := resolvePinnedIP(ctx, key, host)
	if err != nil {
		return nil, err
	}
	return dialFn(ctx, network, net.JoinHostPort(ip.String(), port))
}

func splitHostPort(addr string) (string, string) {
	if h, p, err := net.SplitHostPort(addr); err == nil {
		return h, p
	}
	return addr, ""
}

// captureProxyDial pins the transport's dial to the trusted loopback proxy.
// The target URL itself was already authorized by scopeGuard in doHTTP, and
// the proxy enforces the operator's sealed egress allowlist on the upstream
// dial. Only the proxy hop is dialed here; no other address is reachable.
func captureProxyDial(proxy *url.URL) func(context.Context, string, string) (net.Conn, error) {
	want := proxy.Host
	if proxy.Port() == "" {
		want = net.JoinHostPort(proxy.Hostname(), map[string]string{"http": "80", "https": "443"}[proxy.Scheme])
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !strings.EqualFold(addr, want) {
			return nil, fmt.Errorf("%w: transport dial %q is not the configured capture proxy", ErrScopeDenied, addr)
		}
		return dialFn(ctx, network, addr)
	}
}

func doHTTP(ctx context.Context, c httpCall) (*httpResult, error) {
	method := strings.ToUpper(strings.TrimSpace(c.Method))
	if method == "" {
		method = "GET"
	}
	rawURL := strings.TrimSpace(c.URL)
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid url %q (need absolute http(s):// URL)", rawURL)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme %q (only http/https)", u.Scheme)
	}
	// VIII.4.3 — Hard floor (Phase 7): no request is sent if the host is out of scope.
	if err := scopeGuard(ctx, rawURL); err != nil {
		emitEgressEvent(EgressEventForURL(EgressTargetAssessment, int64(RunInfoFrom(ctx).TaskID), rawURL, EgressDecisionDeny, err.Error()))
		return nil, err
	}
	emitEgressEvent(EgressEventForURL(EgressTargetAssessment, int64(RunInfoFrom(ctx).TaskID), rawURL, EgressDecisionAllow, "scope-checked"))

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = httpDefaultTimeout
	}
	if timeout > httpMaxTimeout {
		timeout = httpMaxTimeout
	}

	var bodyReader io.Reader
	if c.BodyReader != nil {
		bodyReader = c.BodyReader
	} else if len(c.MultipartFiles) > 0 || len(c.MultipartFields) > 0 {
		pr, pw := io.Pipe()
		mw := multipart.NewWriter(pw)
		go func() {
			var err error
			defer func() {
				if err != nil {
					_ = pw.CloseWithError(err)
					return
				}
				_ = pw.Close()
			}()
			for k, v := range c.MultipartFields {
				if err = mw.WriteField(k, v); err != nil {
					return
				}
			}
			for _, f := range c.MultipartFiles {
				name := strings.TrimSpace(f.Field)
				if name == "" {
					err = fmt.Errorf("multipart file field is required")
					return
				}
				filename := f.Filename
				if strings.TrimSpace(filename) == "" {
					filename = "upload.bin"
				}
				h := make(textproto.MIMEHeader)
				dispName := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(name)
				dispFile := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(filename)
				h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, dispName, dispFile))
				if ct := strings.TrimSpace(f.ContentType); ct != "" {
					h.Set("Content-Type", ct)
				}
				part, err := mw.CreatePart(h)
				if err != nil {
					return
				}
				if _, err = part.Write(f.Content); err != nil {
					return
				}
			}
			err = mw.Close()
		}()
		bodyReader = pr
		if c.ContentType == "" {
			c.ContentType = mw.FormDataContentType()
		}
	} else if c.Body != "" {
		bodyReader = strings.NewReader(c.Body)
	}

	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	if c.ContentLength > 0 {
		req.ContentLength = c.ContentLength
	}

	req.Header.Set("User-Agent", "artex/0.3.15 (+authorized-assessment)")
	req.Header.Set("Accept", "*/*")
	if c.Body != "" && c.BodyReader == nil && len(c.MultipartFiles) == 0 && len(c.MultipartFields) == 0 && c.ContentType == "" {
		if looksLikeJSON(c.Body) {
			req.Header.Set("Content-Type", "application/json")
		} else {
			req.Header.Set("Content-Type", "text/plain; charset=utf-8")
		}
	}
	if c.ContentType != "" {
		req.Header.Set("Content-Type", c.ContentType)
	}

	// Session defaults first (per host), then explicit call headers override them.
	if !c.NoSessionHeaders {
		for k, v := range getSessionHeaders(ctx, sessionKey(rawURL)) {
			if k == "" {
				continue
			}
			req.Header.Set(k, v)
		}
	}
	for k, v := range c.Headers {
		if strings.TrimSpace(k) == "" {
			continue
		}
		req.Header.Set(k, v)
	}

	proxy := captureProxyFor(ctx)
	dial := dialPinnedContext
	if proxy != nil {
		// The logical target already passed scopeGuard; the transport dials the
		// trusted, loopback recording proxy instead. Verify the dial address is
		// exactly that proxy so redirect or retry logic cannot turn it into an
		// arbitrary destination bypassing the scope check.
		dial = captureProxyDial(proxy)
	}
	tlsCfg := &tls.Config{InsecureSkipVerify: c.Insecure}
	if !c.Insecure {
		_, roots := captureProxyConfig()
		if roots != nil {
			tlsCfg.RootCAs = roots
		}
	}
	tr := &http.Transport{
		// VIII.4.3 (Phase B): environment proxies do not authorize target
		// destinations; the logical destination passed scopeGuard above.
		// Only the trusted recording proxy (SetCaptureProxy) can be used.
		Proxy:               egressHTTPProxyPolicy,
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: 15 * time.Second,
		// VIII.4.5.4 — no connection reuse: every request must pass through
		// dialPinnedContext so the destination is re-authorized on every dial.
		DisableKeepAlives: true,
		MaxIdleConns:      0,
		// VIII.4.5.5: no HTTP/2 multiplexing on scoped target requests.
		ForceAttemptHTTP2: false,
		TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
		// VIII.4.5 — direct dials are bound to a validated IP; proxied dials
		// are pinned to the trusted loopback proxy.
		DialContext: dial,
	}
	client := &http.Client{Transport: tr, Timeout: timeout}
	if !c.NoJar {
		client.Jar = sessionJarFor(ctx)
	}
	if !c.FollowRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		// VIII.2.1 P0: revalidate EVERY redirect destination. Authorization
		// is never inherited across origins, and credentials are stripped
		// before following a cross-origin hop.
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("redirect limit exceeded (10)")
			}
			if err := scopeGuard(ctx, req.URL.String()); err != nil {
				emitEgressEvent(EgressEventForURL(EgressTargetAssessment, int64(RunInfoFrom(ctx).TaskID), req.URL.String(), EgressDecisionDeny, err.Error()))
				return err
			}
			if len(via) > 0 {
				prev := via[len(via)-1]
				if !strings.EqualFold(prev.URL.Hostname(), req.URL.Hostname()) {
					req.Header.Del("Authorization")
					req.Header.Del("Cookie")
				}
			}
			return nil
		}
	}

	start := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		return nil, fmt.Errorf("%s %s failed after %s: %w", method, rawURL, elapsed.Round(time.Millisecond), err)
	}
	defer resp.Body.Close()

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, httpMaxReadBytes))
	return &httpResult{
		Status:    resp.StatusCode,
		Proto:     fmt.Sprintf("HTTP/%d.%d", resp.ProtoMajor, resp.ProtoMinor),
		Header:    resp.Header,
		Body:      raw,
		Elapsed:   elapsed,
		Truncated: readErr != nil,
	}, nil
}

func looksLikeJSON(s string) bool {
	t := strings.TrimSpace(s)
	return strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")
}

// injectParam returns rawURL with param=value applied to the query string.
func injectQuery(rawURL, param, value string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set(param, value)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// injectForm returns an application/x-www-form-urlencoded body with the
// parameter set, preserving any extra pairs.
func injectForm(extra map[string]string, param, value string) string {
	v := url.Values{}
	for k, val := range extra {
		v.Set(k, val)
	}
	v.Set(param, value)
	return v.Encode()
}

// injectJSON returns a JSON object body with the parameter set, preserving any
// scalar extra fields.
func injectJSON(extra map[string]string, param, value string) string {
	obj := map[string]any{}
	for k, v := range extra {
		obj[k] = v
	}
	obj[param] = value
	b, _ := json.Marshal(obj)
	return string(b)
}
