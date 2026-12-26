// Package traffic implements the request-recording subsystem (docs §10): an
// embedded go-mitmproxy proxy whose addon writes every target HTTP exchange into
// a human-browsable file tree, with a sidecar SQLite index for paged queries.
// Full capture, plaintext (no redaction), target HTTP only.
package traffic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	_ "modernc.org/sqlite"
)

const indexSchema = `
CREATE TABLE IF NOT EXISTS exchanges (
  id           TEXT PRIMARY KEY,
  ts           INTEGER,
  host         TEXT,
  method       TEXT,
  url_template TEXT,
  url          TEXT,
  status       INTEGER,
  content_type TEXT,
  req_len      INTEGER,
  resp_len     INTEGER,
  path         TEXT
);
CREATE INDEX IF NOT EXISTS idx_ex_host ON exchanges(host);
CREATE INDEX IF NOT EXISTS idx_ex_tmpl ON exchanges(host, url_template);
CREATE INDEX IF NOT EXISTS idx_ex_ts   ON exchanges(ts);
CREATE INDEX IF NOT EXISTS idx_ex_status ON exchanges(status);
CREATE INDEX IF NOT EXISTS idx_ex_resp   ON exchanges(resp_len);

CREATE TABLE IF NOT EXISTS exchange_bodies (
  id        TEXT PRIMARY KEY,
  req_head  TEXT NOT NULL DEFAULT '',
  req_body  BLOB,
  req_blob  TEXT,
  resp_head TEXT NOT NULL DEFAULT '',
  resp_body BLOB,
  resp_blob TEXT
);

CREATE TABLE IF NOT EXISTS blob_refs (
  hash        TEXT NOT NULL,
  exchange_id TEXT NOT NULL,
  PRIMARY KEY (hash, exchange_id)
);
CREATE INDEX IF NOT EXISTS idx_blob_refs_ex ON blob_refs(exchange_id);

-- Gate A 1.5: durable capture-time ownership. One exchange has at most one
-- owner, and the row is written in the same SQLite transaction as the exchange
-- itself, so an exchange can never exist with a half-written owner. Historical
-- exchanges have no row here: they stay agent-inaccessible (operator-only)
-- until a trusted citation authorizes them.
CREATE TABLE IF NOT EXISTS capture_ownership (
  exchange_id TEXT PRIMARY KEY,
  task_id     INTEGER NOT NULL,
  captured_at INTEGER NOT NULL,
  source      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_capture_ownership_task ON capture_ownership(task_id, exchange_id);
`

// ftsSchema is applied separately from indexSchema: a driver build without FTS5
// must degrade to "no full-text search" rather than take the whole recorder down.
// trigram (not the default unicode61) is required for two reasons this subsystem
// depends on: it matches arbitrary substrings — "ssw0r" finds "P@ssw0rd" — and it
// handles CJK, which unicode61 does not tokenize. Contentless (content=”) keeps
// only the index, since the text itself lives in exchange_bodies; contentless_delete
// lets rows be deleted without replaying the original text back in.
const ftsSchema = `CREATE VIRTUAL TABLE IF NOT EXISTS ex_fts USING fts5(
  content, tokenize='trigram', content='', contentless_delete=1
);`

const (
	// maxInlineBody is the cutoff between a body stored inline (SQLite column) and
	// one spilled to the content-addressed blob store.
	maxInlineBody = 256 * 1024
	// blobPreview is how much of a spilled body stays inline so readers can tell
	// what it is (JSON shape, SQL dump header, ZIP magic) without fetching it.
	blobPreview = 8 * 1024
	// maxIndexBody caps a single body's contribution to the full-text index. Text
	// is indexed in full below this; binary never reaches the index at all.
	maxIndexBody = 4 * 1024 * 1024
	// minTrigram is the shortest term the trigram tokenizer can match; shorter
	// queries fall back to metadata LIKE.
	minTrigram = 3
	// maxBlobRead caps one traffic_blob read so paging through a large body never
	// floods the agent's context.
	maxBlobRead = 8 * 1024
	// autoVacuumIncremental is SQLite's numeric value for auto_vacuum=incremental.
	autoVacuumIncremental = 2
	// reclaimChunkPages bounds how much index space one locked step returns to the
	// filesystem (pages are 4KiB, so ~32MB). Reclamation holds the write lock, and
	// record() runs before go-mitmproxy replies to the client, so an unbounded
	// pass would stall the very requests being recorded.
	reclaimChunkPages = 8192
	// reclaimMergePages bounds the full-text merge done alongside each chunk.
	// Deleting from a contentless_delete index only writes tombstones; merging is
	// what discards them, and left undone the index grows on every deletion.
	reclaimMergePages = 256
	// reclaimMergeSteps bounds how many merges one reclamation performs. fts5
	// offers no way to ask whether an index has settled — its special INSERT
	// registers a row change of its own, so change counting cannot tell a real
	// merge from a no-op — so the budget is simply spent down, and whatever is
	// left over falls to the next deletion.
	reclaimMergeSteps = 16
	// reclaimMaxSteps backstops the loop. Both merging and incremental_vacuum are
	// documented to stop making progress eventually, but a reclamation that cannot
	// converge must give up rather than spin holding the write lock.
	reclaimMaxSteps = 512
	// reclaimBudget caps one background reclamation. Deleting a busy host can free
	// gigabytes, and the next deletion resumes wherever this one stopped.
	reclaimBudget = 5 * time.Minute
)

// TrafficSearchDescription is persisted into the tool catalog for new and
// upgraded installations. Keep it in the traffic package so the runtime tool
// and the catalog migration cannot drift apart.
const TrafficSearchDescription = "查询记录代理已抓取的目标流量（必须指定 host；支持裸主机、主机:端口或完整 URL，可再按 URL 子串或正文关键词过滤）。指定端口时只返回该服务的流量，避免同一 IP 的不同端口串包。body_contains 会在已抓取的请求/响应头与正文中做全文搜索，支持任意子串和中文（至少 3 个字符）。仅返回极轻量索引(id/method/url/status/resp_len)，不含响应内容；结果非空后必须用 traffic_get 逐条核实请求/响应，再把确实支持当前漏洞的 ID 交给 bind_finding_traffic。默认只返回 3 条、每页最多 10 条；结果多时用 page 翻页。"

// Traffic runs the recording proxy and owns the file tree + index.
type Traffic struct {
	dir   string
	addr  string
	db    *sql.DB
	wmu   sync.RWMutex // record()/DeleteHost take Lock; scoped reads take RLock
	seq   atomic.Int64
	proxy *mproxy.Proxy
	// fts reports whether the full-text index is available. False on a driver
	// build without FTS5: recording and metadata search still work, body search
	// degrades to unsupported rather than erroring.
	fts bool
	// reaping tracks background reclamation of legacy trees and index space, so
	// shutdown and tests can wait for it instead of racing it.
	reaping sync.WaitGroup
	// incrementalVacuum reports whether the index can return freed pages to the
	// filesystem on its own. False on a database created before this was the
	// default: PRAGMA incremental_vacuum is a silent no-op there, so deletions
	// reclaim nothing until an explicit full compaction converts the file.
	incrementalVacuum bool
	// reclaiming keeps a single background reclamation in flight. Concurrent ones
	// would only contend for wmu, never finish sooner.
	reclaiming atomic.Bool
	// closed is shut by Close so a reclamation abandons its remaining budget
	// instead of holding shutdown open for minutes. Nil on the zero value, which
	// stopping() treats as "not closing".
	closed    chan struct{}
	closeOnce sync.Once
	// pass is the set of hosts whose MITM interception failed for a proxy/protocol
	// reason; connections to them are tunneled transparently (fail-open) so the
	// request still reaches the target — unrecorded — instead of being killed.
	pass sync.Map // hostname(string) -> struct{}
	// upstream is the global egress proxy every captured request is forwarded
	// through (nil = dial targets directly). Both the intercepted and the
	// transparent-passthrough paths honor it (go-mitmproxy's getUpstreamConn),
	// so no host escapes it. Hot-swappable at runtime via SetUpstreamProxy.
	upstream atomic.Pointer[url.URL]
	// egressPolicy is the current outbound policy as one immutable,
	// atomically published snapshot (allowlist + sealed + generation). Every
	// read loads a single pointer, so no reader can observe a mixed state, and
	// a scoped lease can tell whether the policy it installed is still current.
	egressPolicy atomic.Pointer[EgressPolicy]
	// egressWriteMu serializes policy publication (short critical sections
	// only, so an operator update never blocks behind a scoped lease).
	egressWriteMu sync.Mutex
	// scopedMu provides exclusive scoped-policy ownership. It is separate from
	// egressWriteMu so an operator policy update can land while a lease is held.
	scopedMu sync.Mutex
	// egressGen is the monotonic publication counter behind EgressPolicy.generation.
	egressGen atomic.Uint64
	// VIII.4.6 Gate D — optional address-prefix policy and the loopback
	// forwarder that performs the pinned upstream dial when sealed.
	egressPrefixes atomic.Value // []netip.Prefix
	forwarder      *egressForwarder

	// Z2 — authenticated public gate. publicAddr is the RESOLVED public listen
	// address (matters when the configured addr is ":0"-style ephemeral);
	// proxyAddr() below reports it instead of the configured value. proxyToken
	// never leaves this process unauthenticated (see ProxyAuthAddr).
	guard      *proxyGuard
	publicAddr string
	proxyToken string
	// ownershipVerifier gates agent raw reads (Gate A 1.3). nil + rawReadAuthz=
	// agent mode → fail closed. rawReadAuthz=false preserves operator-global.
	ownershipVerifier atomic.Value // stores OwnershipVerifier
	// scopedRead is the Gate A 1.4 cross-store authorization lease installed by
	// the server. It enumerates the exact ids the current task may read under a
	// PG transaction and runs the SQLite read before that transaction commits.
	scopedRead   atomic.Value // stores ScopedRead
	rawReadAuthz atomic.Bool

	// blobVerified caches content-hash verification by (size, mtime). Blobs are
	// content-addressed and written once, so one full read per file per process
	// is enough; the cache is bounded and reset when full.
	blobVerifiedMu sync.Mutex
	blobVerified   map[string]blobVerifyEntry

	// Gate A 1.5 capture attribution. captureTokens maps an opaque capability to
	// its task id; captureByTask is the reverse index used for reissue/revoke;
	// captureConns stores the capability authenticated on a proxy connection, so
	// inner (CONNECT-tunnelled) requests can be resolved again at response time.
	// Attribution is per connection and the most recently presented capability
	// wins: this assumes one credential per connection, which holds because each
	// task's client process/transport carries exactly one capability (scoped
	// in-process clients also disable keep-alive). A client that deliberately
	// interleaved two valid capabilities on one connection would need to hold
	// both already, so it gains no privilege, but its exchanges could be
	// misattributed between those two tasks.
	// captureMu serializes issue/revoke so a token can never be published after
	// its revocation; response-time resolution makes revocation effective on
	// already-open connections too.
	captureMu     sync.Mutex
	captureTokens sync.Map // string token -> int64 task id
	captureByTask sync.Map // int64 task id -> string token
	captureConns  sync.Map // connection id (uuid.UUID) -> string token
}

type blobVerifyEntry struct {
	size  int64
	mtime int64
}

// freeLoopbackAddr returns an OS-chosen loopback "host:port". The socket is
// closed immediately: it only needs to reserve a port for mproxy's own bind a
// moment later, which — together with the gate already holding the public port
// — keeps the proxy off any interface the operator did not name.
func freeLoopbackAddr() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		return "", err
	}
	return addr, nil
}

// Open initializes the traffic tree, blob store and SQLite index under dir.
func Open(dir, addr string) (*Traffic, error) {
	for _, d := range []string{dir, filepath.Join(dir, "_index"), filepath.Join(dir, "_blobs"), filepath.Join(dir, "_ca")} {
		// The blob store root is created owner-only: it holds captured bodies.
		mode := os.FileMode(0o755)
		if d == filepath.Join(dir, "_blobs") {
			mode = 0o700
		}
		if err := os.MkdirAll(d, mode); err != nil {
			return nil, err
		}
	}
	// MkdirAll cannot repair a pre-existing directory's mode, so the store is
	// hardened explicitly before anything can read from it. Fail closed: an
	// existing store that cannot be made owner-only must not be served.
	if err := HardenBlobStore(dir); err != nil {
		return nil, err
	}
	// busy_timeout is a per-connection setting, so it belongs in the DSN rather
	// than in a one-off Exec: the pool opens connections on demand, and an Exec
	// only configures whichever one happened to serve it — leaving every other
	// connection to fail instantly the moment a writer holds the database.
	// The driver splits the DSN at the first '?', so a data directory containing
	// one would silently name a different file; that path falls back to a bare
	// DSN, where initIndex still applies the pragmas to its own connection.
	index := filepath.Join(dir, "_index", "index.sqlite")
	dsn := index
	if !strings.ContainsRune(index, '?') {
		dsn = "file:" + index + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	t := &Traffic{dir: dir, addr: addr, db: db, closed: make(chan struct{})}
	// VIII.4.4.1 — fail-closed production default: the proxy starts sealed.
	// An empty/absent allowlist denies all upstream destinations until
	// SetEgressAllowlist is called by the trusted runtime configuration.
	// The initial snapshot is published (generation 1) so a lease taken before
	// any operator update still has a well-defined "previous" state.
	t.egressPolicy.Store(&EgressPolicy{
		allowlist:  map[string]struct{}{},
		sealed:     true,
		generation: t.egressGen.Add(1),
	})
	if err := t.initIndex(); err != nil {
		db.Close()
		return nil, err
	}

	// Z2 — the public port is served by the authenticated gate (proxy_guard.go);
	// mproxy listens on a private loopback listener so nothing else can reach it
	// directly, and the gate binds the public port before mproxy starts, so a
	// squatter cannot hold it while ARTEX is down.
	mproxyAddr := addr
	if addr != "" {
		mproxyAddr, err = freeLoopbackAddr()
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("traffic proxy: private listener: %w", err)
		}
	}
	// SslInsecure stays true on purpose: this proxy intercepts ASSESSED targets,
	// which routinely present self-signed/expired certificates, and refusing to
	// connect would silently exclude exactly the systems an engagement covers. The
	// attacks that setting opens (a third party impersonating a target to the
	// proxy) are bounded instead by: the authenticated gate (proxy_guard.go), the
	// sealed egress allowlist, the pinned dialer that rejects mixed/metadata DNS
	// answers (egress_dial.go), and the private mproxy listener only the gate can
	// reach. A deployment that needs upstream verification should get an env
	// switch, not a flipped default.
	p, err := mproxy.NewProxy(&mproxy.Options{
		Addr:        mproxyAddr,
		SslInsecure: true,
		CaRootPath:  filepath.Join(dir, "_ca"),
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	// Upstream selection. By default (no global egress proxy set) targets are
	// dialed DIRECTLY: go-mitmproxy's own default upstream uses
	// http.ProxyFromEnvironment, so an HTTP_PROXY/HTTPS_PROXY in the environment
	// (a VPN/system proxy) would make it forward target requests through that
	// external proxy — which can't reach the target → 502. Returning nil forces
	// a direct dial. When a global egress proxy IS configured (SetUpstreamProxy),
	// every captured request — intercepted AND transparently tunneled — is
	// forwarded through it instead, so no host leaks the real source IP.
	// VIII.4.3 — explicit outbound-destination allowlist. When set, every
	// upstream dial (intercepted, CONNECT-tunneled and transparent-passthrough)
	// is checked against the allowlist before it happens; unknown destinations
	// are denied. Empty/nil restores the previous unrestricted behavior.
	// VIII.4.3 Phase I: decisions are emitted as structured audit events.
	// VIII.4.6 Gate D: when sealed, upstream connections are dialed by the
	// loopback forwarder so the destination is resolved, validated and pinned
	// at the actual TCP dial (go-mitmproxy exposes no dialer hook).
	fwd, ferr := newEgressForwarder(&egressDialer{
		allowed:  t.EgressAllowedAddr,
		prefixes: t.egressPrefixValues,
	})
	if ferr != nil {
		db.Close()
		return nil, ferr
	}
	t.forwarder = fwd
	p.SetUpstreamProxy(t.upstreamProxyFor)
	// Fail-open: MITM every host by default, EXCEPT ones a prior request proved we
	// can't intercept without breaking (see maybePassthrough). Those are tunneled
	// transparently so the request still reaches the target instead of being killed.
	p.SetShouldInterceptRule(func(req *http.Request) bool {
		_, tunnel := t.pass.Load(hostOnly(req.Host))
		return !tunnel
	})
	p.AddAddon(&sink{t: t})
	t.proxy = p
	if addr == "" {
		// No public port requested: the gate and the private listener both go
		// away with the caller's decision not to open a proxy.
		return t, nil
	}
	// Z2 — public port served by the authenticated gate.
	token, err := newProxyToken()
	if err != nil {
		db.Close()
		return nil, err
	}
	require := proxyAuthMode() == proxyAuthRequired
	gate, err := newProxyGuard(addr, mproxyAddr, token, require, t.captureTaskForToken)
	if err != nil {
		db.Close()
		return nil, err
	}
	t.guard = gate
	t.publicAddr = gate.Addr()
	t.proxyToken = token
	return t, nil
}

// initIndex applies the schema on a single pinned connection. Pinning is what
// makes auto_vacuum reliable: it can only be set while the database still holds
// no tables, and only the VACUUM that follows writes it into the file header —
// two steps a pooled *sql.DB is free to route to different connections, which
// would silently drop the setting.
//
// auto_vacuum=incremental is what lets a deletion hand freed pages back to the
// filesystem. Without it SQLite merely chains them onto its freelist, so the
// index file never shrinks no matter how much traffic is deleted — and since
// every body below maxInlineBody lives in that file, plus a trigram index
// roughly twice the size of the text it covers, a capture-heavy install ends up
// holding gigabytes for traffic it no longer has. On a database that already has
// tables the pragma is a documented no-op, so installs created before this keep
// auto_vacuum=0 until a full compaction converts the file; incrementalVacuum
// records that so reclaim can say so instead of pretending to reclaim.
func (t *Traffic) initIndex() error {
	ctx := context.Background()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Re-applied rather than left to the DSN so the bare-DSN fallback in Open is
	// still correct: journal_mode persists in the file header, which is what every
	// later connection reads.
	for _, p := range []string{`PRAGMA journal_mode=WAL`, `PRAGMA busy_timeout=5000`} {
		if _, err := conn.ExecContext(ctx, p); err != nil {
			return err
		}
	}
	var tables int
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table'`).Scan(&tables); err != nil {
		return err
	}
	if tables == 0 {
		for _, p := range []string{`PRAGMA auto_vacuum=incremental`, `VACUUM`} {
			if _, err := conn.ExecContext(ctx, p); err != nil {
				return err
			}
		}
	}
	var mode int
	if err := conn.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return err
	}
	t.incrementalVacuum = mode == autoVacuumIncremental
	if !t.incrementalVacuum {
		log.Printf("[traffic] 索引库未启用增量回收（auto_vacuum=%d）：删除流量不会缩小 index.sqlite，需要执行一次存储压缩来转换", mode)
	}
	if _, err := conn.ExecContext(ctx, indexSchema); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, ftsSchema); err != nil {
		log.Printf("[traffic] 全文索引不可用，正文搜索将被禁用（元数据搜索不受影响）：%v", err)
		return nil
	}
	t.fts = true
	return nil
}

// hostOnly strips an optional :port, so passthrough keys match whether the host
// arrives as "example.com:443" (CONNECT) or "example.com" (request URL).
func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// ProxyAddr returns the address (URL form, no credentials) that is safe to
// display, log, and put in agent prompts: it is where the recording proxy
// listens, not how to authenticate to it. A bare ":port" means "bind all
// interfaces", so map it to loopback; a resolved gate address wins over the
// configured one because it reflects the port actually chosen for an ephemeral
// ("…:0") request.
func (t *Traffic) ProxyAddr() string {
	addr := t.publicAddr
	if addr == "" {
		addr = t.addr
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	if addr == "" {
		return ""
	}
	return "http://" + addr
}

// ProxyAuthAddr returns ProxyAddr with the per-run proxy credential embedded as
// proxy-URL userinfo (http://user:token@host:port). Give this — and only this —
// to HTTP clients and subprocesses that talk to the proxy: Go's http.Transport
// turns the userinfo into Proxy-Authorization on both the plain and the CONNECT
// path, and curl/python/node do the same for HTTP_PROXY. Never log it, never put
// it in a prompt, never return it from an API.
func (t *Traffic) ProxyAuthAddr() string {
	return proxyAuthAddr(t.ProxyAddr(), t.proxyToken)
}

// proxyTokenRequired reports whether unauthenticated clients are rejected. It is
// true only for a live gate, so a Traffic that was opened without a public port
// (or in a unit test constructed directly) keeps working without credentials.
// SetUpstreamProxy points every captured request at a global egress proxy
// (http/https/socks5, optional user:pass in the URL). An empty raw string clears
// it, restoring direct dialing. The change is atomic and takes effect on the next
// connection — no restart, no proxy rebuild. go-mitmproxy dials all three schemes
// itself, so socks5 works uniformly here regardless of the target tool.
func (t *Traffic) SetUpstreamProxy(raw string) error {
	if strings.TrimSpace(raw) == "" {
		t.upstream.Store(nil)
		return nil
	}
	u, err := ValidateProxyURL(raw)
	if err != nil {
		return err
	}
	t.upstream.Store(u)
	return nil
}

// ValidateProxyURL parses and checks a proxy URL (http/https/socks5, optional
// user:pass), returning the parsed URL. Exposed so callers can validate a global
// proxy before persisting it even when the traffic proxy itself is disabled.
func ValidateProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("解析代理地址 %q: %w", raw, err)
	}
	switch u.Scheme {
	case "http", "https", "socks5":
	case "":
		return nil, fmt.Errorf("代理 %q 缺少协议(用 http://、https:// 或 socks5://)", raw)
	default:
		return nil, fmt.Errorf("不支持的代理协议 %q(用 http、https 或 socks5)", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("代理 %q 缺少主机地址", raw)
	}
	return u, nil
}

// CACertPath returns the PEM CA cert clients must trust to verify HTTPS through
// the MITM proxy (go-mitmproxy writes it here on first start).
func (t *Traffic) CACertPath() string {
	return filepath.Join(t.dir, "_ca", "mitmproxy-ca-cert.pem")
}

// Start runs the proxy (blocking); run in a goroutine.
func (t *Traffic) Start() error { return t.proxy.Start() }

// Close waits for background tree reclamation to finish before closing the
// index, so shutdown never leaves a goroutine unlinking files out from under a
// removed data directory. Index-space reclamation is signalled to stop first:
// it holds a whole minutes-long budget, and finishing it is never worth delaying
// shutdown for — the next deletion resumes it.
func (t *Traffic) Close() error {
	// Z2 — stop accepting public connections first, so no half-served client
	// outlives the index it would be recording into.
	if t.guard != nil {
		_ = t.guard.Close()
	}
	if t.forwarder != nil {
		_ = t.forwarder.close()
	}
	if t.closed != nil {
		t.closeOnce.Do(func() { close(t.closed) })
	}
	t.reaping.Wait()
	return t.db.Close()
}

// stopping reports whether Close has been called. A nil channel (the zero value)
// is never ready, so this reads as "not closing" without a separate guard.
func (t *Traffic) stopping() bool {
	select {
	case <-t.closed:
		return true
	default:
		return false
	}
}
func (t *Traffic) DB() *sql.DB { return t.db }

// sink is the go-mitmproxy addon that records completed exchanges.
type sink struct {
	mproxy.BaseAddon
	t *Traffic
}

// Requestheaders runs before mproxy forwards a request upstream. It resolves
// the proxy credential to a trusted task id (Gate A 1.5) and remembers the
// capability for the connection: a CONNECT request authenticates once, and
// every inner HTTPS request on that connection inherits the same identity.
// The credential itself is always stripped so it can never reach the target.
func (s *sink) Requestheaders(f *mproxy.Flow) {
	if f == nil || f.Request == nil {
		return
	}
	if f.ConnContext != nil && f.ConnContext.ClientConn != nil {
		if tok, ok := s.t.captureCredentialFromHeader(f.Request.Header); ok {
			s.t.captureConns.Store(f.ConnContext.Id(), tok)
		} else if strings.TrimSpace(f.Request.Header.Get("Proxy-Authorization")) != "" {
			// A credential that was presented but is no longer valid (revoked or
			// unknown) must not inherit the connection's previous identity.
			s.t.captureConns.Delete(f.ConnContext.Id())
		}
	}
	f.Request.Header.Del("Proxy-Authorization")
}

// ClientDisconnected drops the connection's attribution so a reused connection
// id can never inherit a task.
func (s *sink) ClientDisconnected(c *mproxy.ClientConn) {
	if c != nil {
		s.t.captureConns.Delete(c.Id)
	}
}

func (s *sink) Response(f *mproxy.Flow) {
	if f.Request == nil || f.Response == nil {
		return
	}
	var taskID int64
	if f.ConnContext != nil && f.ConnContext.ClientConn != nil {
		if v, ok := s.t.captureConns.Load(f.ConnContext.Id()); ok {
			// Resolve the capability again at response time. Revoking a token
			// therefore stops owning new exchanges even on a keep-alive
			// connection that authenticated before the revocation.
			if tok, _ := v.(string); tok != "" {
				taskID, _ = s.t.captureTaskForToken(tok)
			}
		}
	}
	s.t.recordFor(f, taskID)
}

// RequestError fires when a request through an established MITM tunnel fails. If
// the failure looks proxy/protocol-caused (h2 quirks, HEAD-with-body, protocol
// errors) — not a plain target-unreachable error — we flag the host for
// transparent passthrough so future requests to it succeed instead of dying.
func (s *sink) RequestError(f *mproxy.Flow, err error) { s.t.maybePassthrough(f, err) }

// maybePassthrough marks a host to be tunneled transparently on the next
// connection, but only for errors the proxy itself caused — a target that is
// simply down/filtered would fail without us too, and must stay MITM'd+recorded.
func (t *Traffic) maybePassthrough(f *mproxy.Flow, err error) {
	if err == nil || f == nil || f.Request == nil || f.Request.URL == nil || !proxyCausedErr(err) {
		return
	}
	host := f.Request.URL.Hostname()
	if host == "" {
		return
	}
	if _, loaded := t.pass.LoadOrStore(host, struct{}{}); !loaded {
		log.Printf("[traffic] 与 %s 的 MITM 出错，改为透传（该 host 后续直连目标、不再记录，但请求照常）：%v", host, err)
	}
}

// proxyCausedErr reports whether err indicates the interception layer (not the
// target) is at fault — HTTP/2 handling, HEAD-with-body, or a protocol violation.
func proxyCausedErr(err error) bool {
	s := strings.ToLower(err.Error())
	for _, p := range []string{"head request", "http2", "http/2", "protocol error", "protocol_error", "malformed"} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// record persists one exchange with no capture owner. It is kept for tests and
// for call sites that have no trusted task identity; production capture goes
// through recordFor from the addon.
func (t *Traffic) record(f *mproxy.Flow) { t.recordFor(f, 0) }

// recordFor persists one exchange entirely in SQLite: metadata, bodies, the
// full-text index and (Gate A 1.5) the capture owner. The exchange id is
// collision-resistant and inserted with a plain INSERT, so a duplicate can
// never silently replace another exchange. When taskID > 0 the ownership row is
// written in the SAME transaction: either both exist or neither does.
func (t *Traffic) recordFor(f *mproxy.Flow, taskID int64) {
	// The write lock covers blob + index writes, so DeleteHost (and its blob GC)
	// can run under the same lock without racing a concurrent record.
	t.wmu.Lock()
	defer t.wmu.Unlock()
	host := f.Request.URL.Hostname()
	method := f.Request.Method
	tmpl := db.TemplatePath(f.Request.URL.EscapedPath())
	n := t.seq.Add(1)
	now := time.Now()
	id, err := newExchangeID(now, n)
	if err != nil {
		log.Printf("[traffic] 记录 %s 失败（生成唯一 id）：%v", f.Request.URL, err)
		return
	}

	ct := f.Response.Header.Get("Content-Type")
	url := f.Request.URL.String()
	reqHead := fmt.Sprintf("%s %s %s\n%s", method, f.Request.URL.RequestURI(), f.Request.Proto, requestHeaderLines(f.Request))
	respHead := fmt.Sprintf("HTTP %d\n%s", f.Response.StatusCode, headerLines(f.Response.Header))
	// Bodies are spilled before the transaction opens: blob writes are filesystem
	// work and must not sit inside the SQLite write lock.
	reqB := t.spill(f.Request.Body, f.Request.Header.Get("Content-Type"))
	respB := t.spill(f.Response.Body, ct)

	tx, err := t.db.Begin()
	if err != nil {
		log.Printf("[traffic] 记录 %s 失败（开启事务）：%v", url, err)
		return
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed

	// path stays empty for db-resident exchanges; a non-empty path marks a legacy
	// row whose bodies still live in the old on-disk tree (see Get).
	res, err := tx.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`,
		id, now.Unix(), host, method, tmpl, url, f.Response.StatusCode, ct,
		len(f.Request.Body), len(f.Response.Body))
	if err != nil {
		log.Printf("[traffic] 记录 %s 失败（写索引）：%v", url, err)
		return
	}
	rowid, err := res.LastInsertId()
	if err != nil {
		log.Printf("[traffic] 记录 %s 失败（取 rowid）：%v", url, err)
		return
	}

	if _, err := tx.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`,
		id, reqHead, reqB.inline, nullIfEmpty(reqB.hash), respHead, respB.inline, nullIfEmpty(respB.hash)); err != nil {
		log.Printf("[traffic] 记录 %s 失败（写正文）：%v", url, err)
		return
	}

	for _, h := range []string{reqB.hash, respB.hash} {
		if h == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, h, id); err != nil {
			log.Printf("[traffic] 记录 %s 失败（登记 blob 引用）：%v", url, err)
			return
		}
	}

	// Gate A 1.5: the owner is persisted atomically with the exchange. An
	// unauthenticated capture (taskID 0) writes no row and stays operator-only.
	if taskID > 0 {
		if _, err := tx.Exec(`INSERT INTO capture_ownership(exchange_id,task_id,captured_at,source)
VALUES(?,?,?,'proxy')`, id, taskID, now.Unix()); err != nil {
			log.Printf("[traffic] 记录 %s 失败（写捕获归属）：%v", url, err)
			return
		}
	}

	if t.fts {
		// The index is fed from memory, so a body that spilled to _blobs is still
		// fully searchable even though only its preview is stored inline.
		idx := strings.Join([]string{url, reqHead, reqB.index, respHead, respB.index}, "\n")
		if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, idx); err != nil {
			log.Printf("[traffic] 记录 %s 失败（写全文索引）：%v", url, err)
			return
		}
	}

	if err := tx.Commit(); err != nil {
		log.Printf("[traffic] 记录 %s 失败（提交）：%v", url, err)
	}
}

// newExchangeID returns a collision-resistant exchange id that keeps the
// historical "unix-<suffix>" shape (so archives and evidence bindings stay
// opaque strings) but uses 128 random bits. A duplicate is caught by the
// exchanges primary key: recordFor uses INSERT, so the transaction fails
// instead of overwriting another exchange.
func newExchangeID(now time.Time, _ int64) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d-%s", now.Unix(), hex.EncodeToString(b[:])), nil
}

// ErrInsecureBlobStore marks a blob store that could not be made owner-only.
// Callers must treat it as "do not serve captured bodies", not as a warning.
var ErrInsecureBlobStore = errors.New("traffic: blob store could not be secured")

// HardenBlobStore enforces owner-only permissions on an existing blob store.
//
// New writes are already restrictive (0600 files, 0700 directories), but a store
// created by an earlier build — or repaired by hand — can still hold
// world-readable captures, and neither MkdirAll nor the "file exists" fast path
// repairs modes. This runs at Open(), before any blob is served or exported, so
// an installation never keeps serving readable credentials.
//
// Semantics:
//   - POSIX: directories become 0700 and files 0600. Traversal uses Lstat
//     (filepath.WalkDir does not follow symlinks), and a symlink or any other
//     non-regular entry anywhere in the store is refused rather than chmod'ed
//     through — following it could hit a file outside the blob store.
//   - Windows: mode bits are not an isolation control (the POSIX owner-only
//     bits are emulated, not enforced), so nothing is attempted here. The store
//     inherits the ACL of its parent directory under %LOCALAPPDATA% by default,
//     which is per-user; an operator who moves the data directory elsewhere must
//     ensure that location is not readable by other principals. This is a
//     documented limitation, not a guarantee: Windows ACL isolation is not
//     verified by this function.
//   - The migration is idempotent and cheap: it only chmod'fs, never rewrites
//     or deletes content, and it is safe to run on every start.
func HardenBlobStore(dir string) error {
	root := filepath.Join(dir, "_blobs")
	// Structural checks are platform-independent: a symlinked or non-directory
	// blob store root, or a symlink anywhere inside the tree, is refused
	// everywhere. chmod would follow those links and harden files outside the
	// store, and blob paths are content-addressed regular files by construction.
	st, err := os.Lstat(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // nothing to migrate (fresh install)
		}
		return fmt.Errorf("%w: %v", ErrInsecureBlobStore, err)
	}
	if st.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%w: blob store root %s is a symlink", ErrInsecureBlobStore, root)
	}
	if !st.IsDir() {
		return fmt.Errorf("%w: blob store root %s is not a directory", ErrInsecureBlobStore, root)
	}

	var unsafe []string
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			if errors.Is(werr, os.ErrNotExist) {
				return nil // removed concurrently; nothing to secure
			}
			return werr
		}
		// WalkDir reports Lstat metadata, so d.Type() is the entry's own type
		// and a symlink is never traversed.
		if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() && !d.IsDir() {
			unsafe = append(unsafe, path)
			return nil
		}
		// Mode repair is POSIX-only: on Windows the mode bits are not an
		// isolation control (documented above).
		if runtime.GOOS == "windows" {
			return nil
		}
		mode := os.FileMode(0o600)
		if d.IsDir() {
			mode = 0o700
		}
		return os.Chmod(path, mode)
	})
	if walkErr != nil {
		return fmt.Errorf("%w: %v", ErrInsecureBlobStore, walkErr)
	}
	if len(unsafe) > 0 {
		return fmt.Errorf("%w: non-regular entries in blob store: %s", ErrInsecureBlobStore, strings.Join(unsafe, ", "))
	}
	if runtime.GOOS == "windows" {
		// ACL model; nothing safe to do with mode bits. Documented above.
		return nil
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return fmt.Errorf("%w: root %s: %v", ErrInsecureBlobStore, root, err)
	}
	return nil
}

// storedBody is one body after the inline/spill decision: inline is what goes in
// the SQLite column (the whole body, or a preview when spilled), hash names the
// blob when it spilled, and index is the text handed to FTS (empty for binary).
type storedBody struct {
	inline []byte
	hash   string
	index  string
}

// spill decides where one body lives. Small bodies stay inline. Large ones are
// written to the content-addressed store and keep a readable preview inline so a
// reader can identify them without fetching the blob. Either way, text bodies
// are handed to the full-text index in full (up to maxIndexBody) — indexing is
// independent of where the bytes end up.
func (t *Traffic) spill(body []byte, contentType string) storedBody {
	if len(body) == 0 {
		return storedBody{}
	}
	text := !isBinaryBody(contentType, body)
	indexText := func() string {
		if !text {
			return ""
		}
		return string(clipBytes(body, maxIndexBody))
	}
	if len(body) <= maxInlineBody {
		return storedBody{inline: body, index: indexText()}
	}

	sum := sha256.Sum256(body)
	h := hex.EncodeToString(sum[:])
	// One bucket level (256 buckets) is enough to keep any single directory small;
	// the store only ever holds bodies above maxInlineBody, deduplicated by hash.
	// Captured bodies are target credentials (session cookies, tokens, PII):
	// owner-only, matching the export path in archive.go and the import test.
	// A world-readable blob would expose them to every local user for the life
	// of the recording — the same threat model that forces 0600 on the JWT key.
	// Captured bodies are target credentials (session cookies, tokens, PII):
	// owner-only, matching the export path in archive.go and the import test.
	// A world-readable blob would expose them to every local user for the life
	// of the recording — the same threat model that forces 0600 on the JWT key.
	//
	// os.MkdirAll does not repair the mode of a directory that already exists,
	// and the "file exists" branch below would leave an older, wider mode in
	// place, so both are chmod'ed explicitly after creation. HardenBlobStore
	// repairs pre-existing stores at Open().
	blobDir := filepath.Join(t.dir, "_blobs", "sha256", h[:2])
	if err := os.MkdirAll(blobDir, 0o700); err != nil {
		log.Printf("[traffic] 创建 blob 目录失败：%v", err)
		return storedBody{inline: clipBytes(body, blobPreview), index: indexText()}
	}
	if err := os.Chmod(blobDir, 0o700); err != nil {
		log.Printf("[traffic] 加固 blob 目录失败：%v", err)
		return storedBody{inline: clipBytes(body, blobPreview), index: indexText()}
	}
	blobPath := filepath.Join(blobDir, h+".bin")
	// Written unconditionally when absent, then chmod'ed either way: a file left
	// over from an older build (0644) must not keep its mode just because it
	// exists. Content is immutable by hash, so rewriting it is safe.
	write := true
	if _, err := os.Stat(blobPath); err == nil {
		write = false
	} else if !errors.Is(err, os.ErrNotExist) {
		log.Printf("[traffic] 检查 blob %s 失败：%v", h, err)
		return storedBody{inline: clipBytes(body, blobPreview), index: indexText()}
	}
	if write {
		if err := os.WriteFile(blobPath, body, 0o600); err != nil {
			log.Printf("[traffic] 写 blob %s 失败：%v", h, err)
			return storedBody{inline: clipBytes(body, blobPreview), index: indexText()}
		}
	}
	if err := os.Chmod(blobPath, 0o600); err != nil {
		log.Printf("[traffic] 加固 blob %s 失败：%v", h, err)
		return storedBody{inline: clipBytes(body, blobPreview), index: indexText()}
	}
	sb := storedBody{hash: h, index: indexText()}
	if text {
		sb.inline = []byte(truncateUTF8(body, blobPreview))
	} else {
		sb.inline = []byte(binaryTag(contentType, body))
	}
	return sb
}

// binaryTypes are content-type prefixes whose bodies are never worth indexing or
// previewing as text. Anything not listed is treated as text (with a NUL-byte
// check as backstop), so unusual-but-searchable types like application/sql or a
// bare text/* are not silently dropped from the index.
var binaryTypes = []string{
	"image/", "audio/", "video/", "font/",
	"application/octet-stream", "application/zip", "application/gzip",
	"application/x-gzip", "application/x-tar", "application/x-7z-compressed",
	"application/x-rar", "application/pdf", "application/x-msdownload",
	"application/vnd.android.package-archive", "application/java-archive",
	"application/wasm", "application/x-shockwave-flash",
}

func isBinaryBody(contentType string, body []byte) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	for _, p := range binaryTypes {
		if strings.HasPrefix(ct, p) {
			return true
		}
	}
	// Backstop for mislabeled or absent content types: real text does not carry
	// NUL bytes, so a NUL in the head of the body means binary regardless.
	return bytes.IndexByte(clipBytes(body, 512), 0) >= 0
}

// binaryTag describes a spilled binary body in one line, including the leading
// magic bytes so a reader can recognize the format without downloading it.
func binaryTag(contentType string, body []byte) string {
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	magic := hex.EncodeToString(clipBytes(body, 4))
	return fmt.Sprintf("[binary %s, %d bytes, magic=%s]", ct, len(body), magic)
}

func clipBytes(b []byte, n int) []byte {
	if len(b) <= n {
		return b
	}
	return b[:n]
}

// truncateUTF8 cuts b to at most n bytes without splitting a multi-byte rune,
// so a preview never ends in half a CJK character.
func truncateUTF8(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	b = b[:n]
	// A rune is at most 4 bytes, so backing off 3 bytes always finds the boundary
	// (unless the input was already invalid UTF-8, in which case we keep the cut).
	for i := 0; i < utf8.UTFMax-1 && len(b) > 0; i++ {
		if r, size := utf8.DecodeLastRune(b); r != utf8.RuneError || size != 1 {
			break
		}
		b = b[:len(b)-1]
	}
	return string(b)
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func headerLines(h map[string][]string) string {
	var b strings.Builder
	for k, vs := range h {
		for _, v := range vs {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// requestHeaderLines restores the HTTP Host header, which net/http stores on
// Request.Host rather than in Header. Keeping it in request.http makes the raw
// capture complete and directly replayable.
func requestHeaderLines(req *mproxy.Request) string {
	headers := req.Header.Clone()
	headers.Del("Host")
	host := req.URL.Host
	if raw := req.Raw(); raw != nil && strings.TrimSpace(raw.Host) != "" {
		host = raw.Host
	}
	var b strings.Builder
	if host = strings.TrimSpace(host); host != "" {
		b.WriteString("Host: ")
		b.WriteString(host)
		b.WriteByte('\n')
	}
	b.WriteString(headerLines(headers))
	return b.String()
}

func sanitize(s string) string {
	r := strings.NewReplacer("/", "_", "\\", "_", ":", "_", "?", "_", "*", "_", "\"", "_", "<", "_", ">", "_", "|", "_")
	out := r.Replace(s)
	if out == "" || out == "_" {
		return "root"
	}
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}

var blobHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// blobPath locates a stored blob. Current writes use one bucket level; blobs
// written before that change used two, so both layouts are probed rather than
// migrated.
func (t *Traffic) blobPath(hash string) (string, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	// Validated as pure hex before touching the filesystem, so a crafted hash can
	// never traverse out of the blob directory.
	if !blobHashRe.MatchString(hash) {
		return "", fmt.Errorf("非法的 blob hash")
	}
	for _, p := range []string{
		filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash+".bin"),
		filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash[2:4], hash+".bin"),
	} {
		// Lstat, not Stat: a symlink planted at a blob path must not be
		// followed (it could point anywhere). Only regular files are blobs.
		if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() {
			return p, nil
		}
	}
	return "", fmt.Errorf("blob %s 不存在", hash)
}

// Blob opens a spilled body for streaming; the caller must close the file.
// Streaming matters here: the driver exposes no incremental BLOB API, so keeping
// large bodies on disk is what lets them be served without loading them whole.
func (t *Traffic) Blob(hash string) (*os.File, int64, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	p, err := t.blobPath(hash)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	// A blob that is not owner-only must not be served: the migration at Open()
	// is the normal path, and this is the backstop for a file that appeared or
	// was relaxed afterwards (POSIX only — Windows has no mode bits to check).
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		f.Close()
		return nil, 0, fmt.Errorf("%w: blob %s mode %o", ErrInsecureBlobStore, hash, st.Mode().Perm())
	}
	if err := t.verifyBlob(f, hash, st); err != nil {
		f.Close()
		return nil, 0, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, st.Size(), nil
}

// verifyBlob checks that the bytes on disk still hash to their content address
// before any of them are returned. A blob is written once and named by its
// digest, but on-disk corruption or an out-of-band edit must not be served as
// authenticated traffic. The digest is computed once per (size, mtime) and
// cached, so paging through a large body does not re-hash it on every call.
func (t *Traffic) verifyBlob(f *os.File, hash string, st os.FileInfo) error {
	size, mtime := st.Size(), st.ModTime().UnixNano()
	t.blobVerifiedMu.Lock()
	if v, ok := t.blobVerified[hash]; ok && v.size == size && v.mtime == mtime {
		t.blobVerifiedMu.Unlock()
		return nil
	}
	t.blobVerifiedMu.Unlock()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, hash) {
		return fmt.Errorf("blob %s 校验失败（内容哈希 %s）", hash, got)
	}
	t.blobVerifiedMu.Lock()
	if t.blobVerified == nil || len(t.blobVerified) >= 1024 {
		t.blobVerified = map[string]blobVerifyEntry{}
	}
	t.blobVerified[hash] = blobVerifyEntry{size: size, mtime: mtime}
	t.blobVerifiedMu.Unlock()
	return nil
}

// BlobRange reads at most length bytes of a blob from offset, and reports the
// blob's total size. Used by the agent tool to page through a large body without
// pulling all of it into the model's context.
func (t *Traffic) BlobRange(hash string, offset, length int64) (data []byte, total int64, err error) {
	f, size, err := t.Blob(hash)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	if offset < 0 {
		offset = 0
	}
	if offset >= size {
		return nil, size, nil
	}
	if length <= 0 || offset+length > size {
		length = size - offset
	}
	buf := make([]byte, length)
	n, err := f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, size, err
	}
	return buf[:n], size, nil
}

// ExchangeMeta is one row of the index (returned by Search).
type ExchangeMeta struct {
	ID          string `json:"id"`
	TS          int64  `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URLTemplate string `json:"url_template"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	RespLen     int    `json:"resp_len"`
	Path        string `json:"path"`
}

// Search returns paged exchange metadata (never bodies).
func (t *Traffic) Search(host string, page, size int) ([]ExchangeMeta, error) {
	if size <= 0 || size > 500 {
		size = 100
	}
	q := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges`
	args := []any{}
	if host != "" {
		q += ` WHERE host=?`
		args = append(args, host)
	}
	q += ` ORDER BY ts DESC LIMIT ? OFFSET ?`
	args = append(args, size, page*size)
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExchangeMeta
	for rows.Next() {
		var m ExchangeMeta
		if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ftsFilter builds the SQL condition restricting rows to those whose indexed
// text matches term. ok is false when full-text search cannot serve the term —
// no FTS index on this build, or fewer than three characters, which the trigram
// tokenizer cannot match — leaving callers to fall back to metadata matching.
func (t *Traffic) ftsFilter(term string) (cond string, arg any, ok bool) {
	term = strings.TrimSpace(term)
	if !t.fts || utf8.RuneCountInString(term) < minTrigram {
		return "", nil, false
	}
	return `exchanges.rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)`, ftsQuote(term), true
}

// ftsQuote wraps a term as an FTS5 string literal so that punctuation and query
// operators inside it (quotes, AND/OR/NEAR, *, ^) are matched literally instead
// of being parsed as query syntax.
func ftsQuote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// PageQuery bundles the optional filters and sort order for Page. Every filter
// is combined with AND; an empty string skips that filter, and RespMin/RespMax
// of -1 skip the response-size bounds. An empty Sort/Order defaults to
// newest-first by timestamp.
type PageQuery struct {
	Host    string // host substring
	Method  string // exact method (case-insensitive)
	Query   string // broad search box: metadata columns OR captured text
	Body    string // content box: captured request/response text only (full-text)
	Path    string // url_template substring - the vulnerability's path
	Status  string // exact code ("404") or class bucket ("4xx")
	RespMin int64  // minimum resp_len, or -1 when unset
	RespMax int64  // maximum resp_len, or -1 when unset
	Sort    string // ts | status | resp_len (default ts)
	Order   string // asc | desc (default desc)
	// Tasks restricts the result to exchanges captured under these task ids
	// (capture_ownership). nil = unrestricted (admin view); a non-nil empty
	// list matches nothing, so a caller owning no task sees no exchanges.
	// Unattributed exchanges (no ownership row) are excluded by any filter.
	Tasks []int64
}

// tasksCond builds the capture_ownership restriction for PageQuery.Tasks.
// nil tasks = unrestricted; otherwise the exchange must have an ownership row
// for one of the listed tasks (an empty list matches nothing).
func tasksCond(tasks []int64) (string, []any) {
	if tasks == nil {
		return "", nil
	}
	if len(tasks) == 0 {
		return "1=0", nil
	}
	ph := make([]string, len(tasks))
	args := make([]any, len(tasks))
	for i, id := range tasks {
		ph[i] = "?"
		args[i] = id
	}
	return "EXISTS (SELECT 1 FROM capture_ownership co WHERE co.exchange_id=exchanges.id AND co.task_id IN (" +
		strings.Join(ph, ",") + "))", args
}

// sortColumns whitelists the columns Page may order by, so the caller-supplied
// Sort can never reach the SQL as anything but one of these fixed names.
var sortColumns = map[string]string{"ts": "ts", "status": "status", "resp_len": "resp_len"}

// statusFilter turns a status token into a SQL condition: an exact code ("404")
// matches that status, an "Nxx" class ("4xx") matches the whole hundreds band.
// ok is false for an empty or unrecognized token.
func statusFilter(s string) (cond string, args []any, ok bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "", nil, false
	}
	if len(s) == 3 && s[0] >= '1' && s[0] <= '5' && s[1] == 'x' && s[2] == 'x' {
		base := int(s[0]-'0') * 100
		return "status>=? AND status<?", []any{base, base + 100}, true
	}
	if n, err := strconv.Atoi(s); err == nil {
		return "status=?", []any{n}, true
	}
	return "", nil, false
}

// Page returns one page of exchange metadata for the traffic list, filtered by
// the criteria in f (all optional, combined with AND) and ordered by the
// requested column. Query is the broad search box (metadata columns OR, when the
// term is long enough for the trigram index, captured request/response text);
// Body narrows to exchanges whose captured text matches, via that same index.
// Also returns the total number of rows matching the filter (for the UI's
// pagination). Bodies are never included in the rows.
func (t *Traffic) Page(f PageQuery, page, size int) (rows []ExchangeMeta, total int, err error) {
	if size <= 0 || size > 500 {
		size = 100
	}
	if page < 0 {
		page = 0
	}
	where := ""
	var args []any
	add := func(cond string, vs ...any) {
		if where == "" {
			where = " WHERE "
		} else {
			where += " AND "
		}
		where += cond
		args = append(args, vs...)
	}
	if h := strings.TrimSpace(f.Host); h != "" {
		add("host LIKE ? ESCAPE '\\'", likeSubstring(h))
	}
	if m := strings.TrimSpace(f.Method); m != "" {
		add("method=?", strings.ToUpper(m))
	}
	if p := strings.TrimSpace(f.Path); p != "" {
		// ESCAPE '\' + escaped wildcards: a literal '%' or '_' in a filter is a
		// search term, not a wildcard — otherwise a filter that should match
		// nothing silently returns everything (and DeleteHost-style paths would
		// act on the widened set).
		add("url_template LIKE ? ESCAPE '\\'", likeSubstring(p))
	}
	if cond, sargs, ok := statusFilter(f.Status); ok {
		add(cond, sargs...)
	}
	if f.RespMin >= 0 {
		add("resp_len>=?", f.RespMin)
	}
	if f.RespMax >= 0 {
		add("resp_len<=?", f.RespMax)
	}
	if s := strings.TrimSpace(f.Query); s != "" {
		like := likeSubstring(s)
		const meta = "host LIKE ? ESCAPE '\\' OR url LIKE ? ESCAPE '\\' OR url_template LIKE ? ESCAPE '\\' OR method LIKE ? ESCAPE '\\' OR content_type LIKE ? ESCAPE '\\' OR CAST(status AS TEXT) LIKE ? ESCAPE '\\'"
		// Metadata match OR full-text match: one search box, widest recall. Terms
		// too short for trigram silently fall back to metadata only.
		if cond, arg, ok := t.ftsFilter(s); ok {
			add("(("+meta+") OR "+cond+")", like, like, like, like, like, like, arg)
		} else {
			add("("+meta+")", like, like, like, like, like, like)
		}
	}
	// Body is the dedicated content box: it only searches captured request/response
	// text, so it goes straight to the full-text index with no metadata fallback. A
	// term too short for the trigram tokenizer cannot be served and is skipped
	// rather than guessed at — the UI hints at the three-character minimum.
	if b := strings.TrimSpace(f.Body); b != "" {
		if cond, arg, ok := t.ftsFilter(b); ok {
			add(cond, arg)
		}
	}
	if cond, cargs := tasksCond(f.Tasks); f.Tasks != nil {
		add(cond, cargs...)
	}
	if err = t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	col := sortColumns[strings.ToLower(strings.TrimSpace(f.Sort))]
	if col == "" {
		col = "ts"
	}
	dir := "DESC"
	if strings.EqualFold(strings.TrimSpace(f.Order), "asc") {
		dir = "ASC"
	}
	// id embeds capture timestamp + sequence, so a trailing id DESC makes the order
	// total and pagination stable even when the sort column has many ties.
	sel := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges` +
		where + ` ORDER BY ` + col + ` ` + dir + `, id DESC LIMIT ? OFFSET ?`
	qargs := append(append([]any{}, args...), size, page*size)
	rs, err := t.db.Query(sel, qargs...)
	if err != nil {
		return nil, 0, err
	}
	defer rs.Close()
	for rs.Next() {
		var m ExchangeMeta
		if err := rs.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			return nil, 0, err
		}
		rows = append(rows, m)
	}
	return rows, total, rs.Err()
}

// Get returns the full request/response text of one exchange. Bodies come from
// the database; rows recorded before bodies moved into SQLite carry a non-empty
// path and are read from the legacy on-disk tree instead, so history stays
// readable without being migrated.
func (t *Traffic) Get(id string) (req, resp string, err error) {
	var reqHead, respHead string
	var reqBody, respBody []byte
	var reqBlob, respBlob sql.NullString
	var reqLen, respLen int
	err = t.db.QueryRow(`SELECT b.req_head,b.req_body,b.req_blob,b.resp_head,b.resp_body,b.resp_blob,e.req_len,e.resp_len
FROM exchange_bodies b JOIN exchanges e ON e.id=b.id WHERE b.id=?`, id).
		Scan(&reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob, &reqLen, &respLen)
	if err == nil {
		return assembleRaw(reqHead, reqBody, reqBlob, reqLen), assembleRaw(respHead, respBody, respBlob, respLen), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}

	var rel string
	if err = t.db.QueryRow(`SELECT path FROM exchanges WHERE id=?`, id).Scan(&rel); err != nil {
		return "", "", err
	}
	if strings.TrimSpace(rel) == "" {
		return "", "", fmt.Errorf("exchange %s 无正文记录", id)
	}
	// The legacy path comes from the index, not from this process: it is read
	// through a handle rooted at the recording directory, so neither a lexical
	// escape nor a symlink out of the tree can hand out another file (the index
	// sits beside the CA key and jwt.key in the data directory).
	rb, pb, rerr := t.readLegacyExchange(rel)
	if rerr != nil {
		return "", "", fmt.Errorf("exchange %s: %w", id, rerr)
	}
	return string(rb), string(pb), nil
}

// ErrLegacyPathEscape marks a legacy capture path that is not confined to the
// recording directory. Index rows carry this path, and the index is data an
// operator or a compromised writer controls, so a read that escapes would hand
// out arbitrary files (the data directory also holds the CA key and jwt.key).
var ErrLegacyPathEscape = errors.New("traffic: legacy path escapes the recording directory")

// readLegacyExchange reads one legacy request/response pair from the recording
// directory.
//
// Confinement is a rooted file handle (os.OpenRoot), not a path check: the
// operation is performed relative to a handle rooted at the recording
// directory, so neither a lexical "../" nor a symlink that resolves outside the
// root can reach another file. filepath.IsLocal is kept as a cheap pre-filter,
// but the root is the security boundary — IsLocal alone says nothing about
// symlinks. Rooted handles are closed before returning and their close errors
// are reported.
func (t *Traffic) readLegacyExchange(rel string) (req []byte, resp []byte, err error) {
	if strings.TrimSpace(rel) == "" {
		return nil, nil, fmt.Errorf("traffic: empty legacy path")
	}
	if !filepath.IsLocal(rel) {
		return nil, nil, fmt.Errorf("%w: %q", ErrLegacyPathEscape, rel)
	}
	root, err := os.OpenRoot(t.dir)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if cerr := root.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	req, reqErr := readRootedLegacy(root, rel, "request.http")
	resp, respErr := readRootedLegacy(root, rel, "response.http")
	// Never report a half-read exchange as complete: a missing file is a real
	// failure (and an attacker could hide one half of a legacy pair).
	if reqErr != nil || respErr != nil {
		return nil, nil, errors.Join(reqErr, respErr)
	}
	return req, resp, nil
}

// readRootedLegacy reads one file of a legacy exchange through a rooted handle.
func readRootedLegacy(root *os.Root, rel, name string) ([]byte, error) {
	f, err := root.Open(filepath.Join(rel, name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("traffic: legacy %s/%s is not a regular file", rel, name)
	}
	return io.ReadAll(f)
}

// assembleRaw rebuilds one side's raw HTTP text: head, blank line, body. A body
// that spilled to the blob store shows its inline preview followed by the blob
// pointer, so the reader can see what it is and fetch the rest by hash.
func assembleRaw(head string, body []byte, blob sql.NullString, total int) string {
	var b strings.Builder
	b.WriteString(head)
	b.WriteByte('\n')
	b.Write(body)
	if blob.Valid && blob.String != "" {
		fmt.Fprintf(&b, "\n…[truncated] @blob sha256:%s (len=%d)", blob.String, total)
	}
	return b.String()
}

// HostCount is one distinct recorded host plus its exchange count.
type HostCount struct {
	Host  string `json:"host"`
	Count int    `json:"count"`
}

// Hosts returns distinct recorded hosts with exchange counts, most recent
// activity first — powers the page's target picker.
func (t *Traffic) Hosts() ([]HostCount, error) {
	return t.HostsForTasks(nil)
}

// HostsForTasks is Hosts restricted to exchanges captured under the given task
// ids (see PageQuery.Tasks); nil = unrestricted.
func (t *Traffic) HostsForTasks(tasks []int64) ([]HostCount, error) {
	q := `SELECT host, COUNT(*) AS n, MAX(ts) AS last FROM exchanges`
	var args []any
	if cond, cargs := tasksCond(tasks); tasks != nil {
		q += " WHERE " + cond
		args = cargs
	}
	q += ` GROUP BY host ORDER BY last DESC`
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostCount
	for rows.Next() {
		var h HostCount
		var last int64
		if err := rows.Scan(&h.Host, &h.Count, &last); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// Count returns total recorded exchanges.
func (t *Traffic) Count() (int, error) {
	return t.CountTasks(nil)
}

// CountTasks is Count restricted to exchanges captured under the given task ids
// (see PageQuery.Tasks); nil = unrestricted.
func (t *Traffic) CountTasks(tasks []int64) (int, error) {
	q := `SELECT COUNT(*) FROM exchanges`
	var args []any
	if cond, cargs := tasksCond(tasks); tasks != nil {
		q += " WHERE " + cond
		args = cargs
	}
	var n int
	err := t.db.QueryRow(q, args...).Scan(&n)
	return n, err
}

// CaptureOwner returns the task id that captured an exchange (0 when the
// exchange has no ownership row). It backs HTTP-level ownership authorization:
// the caller resolves the task id to an account owner in the task registry.
func (t *Traffic) CaptureOwner(id string) (int64, error) { return t.captureOwner(id) }

// BlobExchangeIDs resolves a content-addressed blob hash to the exchange ids
// whose request/response bodies reference it. It backs HTTP-level blob
// authorization: ownership of ANY referencing exchange is sufficient.
func (t *Traffic) BlobExchangeIDs(hash string) ([]string, error) { return t.exchangeIDsForBlob(hash) }

// likeSubstring builds a LIKE pattern whose input is treated literally. SQLite
// treats % and _ as wildcards in LIKE, so a host filter containing either could
// match (and, in DeleteHost, remove) unrelated hosts. ESCAPE '\' makes those
// characters ordinary text; the backslash is escaped first so it cannot act as
// the escape itself.
func likeSubstring(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
	return "%" + s + "%"
}

// DeleteHost removes every recorded exchange whose host contains the given
// literal substring — mirroring the UI's host filter, so what you filtered is
// what gets deleted. Everything lives in SQLite, so the deletion is one
// transaction across the index, bodies, full-text index and blob references.
// Content-addressed blobs are shared across hosts and so are garbage-collected
// afterwards rather than deleted by host. Returns rows deleted.
func (t *Traffic) DeleteHost(host string) (int64, error) {
	like := likeSubstring(strings.TrimSpace(host))
	t.wmu.Lock()
	defer t.wmu.Unlock()
	// Resolved before the rows go away: with a substring match, the index is the
	// only record of which host directories the filter actually hit.
	legacy, err := t.hostTrees(`host LIKE ? ESCAPE '\'`, like)
	if err != nil {
		return 0, err
	}
	tx, err := t.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	n, err := t.deleteWhere(tx, `host LIKE ? ESCAPE '\'`, like)
	if err != nil {
		return 0, err
	}
	// Staged before the commit so a filesystem failure can still abort the whole
	// deletion, and before gcBlobs so reference collection sees the correct live
	// set — a staged tree is invisible to it.
	stageDir, moves, err := t.stageTrees(legacy)
	if err != nil {
		return 0, errors.Join(err, restoreTrees(stageDir, moves))
	}
	if err := tx.Commit(); err != nil {
		return 0, errors.Join(fmt.Errorf("提交流量索引删除: %w", err), restoreTrees(stageDir, moves))
	}
	t.reapStage(stageDir)
	if n > 0 {
		t.reclaim()
		if err := t.gcBlobs(); err != nil {
			return n, err
		}
	}
	return n, nil
}

// DeleteAll removes every recorded exchange — the page's clear-everything
// action. It differs from the host-scoped deletions in two ways. It sweeps host
// directories without consulting the index, because "clear everything" should
// leave nothing behind and a directory whose rows are already gone would
// otherwise survive. And it ends with a full compaction: VACUUM costs what it
// keeps, so an emptied index is the one moment it is free, and it is also the
// only way to switch on auto_vacuum for a database created without it.
//
// Evidence already bound to a finding is untouched. Those bodies were copied
// into the evidence store when they were bound, precisely so that disposable
// traffic could be cleared without taking proof with it.
//
// Returns the number of exchanges deleted and how many bytes of index the
// compaction handed back.
func (t *Traffic) DeleteAll() (deleted int64, reclaimed int64, err error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	before := t.indexBytes()
	trees, err := t.allHostTrees()
	if err != nil {
		return 0, 0, err
	}
	tx, err := t.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	if deleted, err = t.deleteWhere(tx, `1=1`); err != nil {
		return 0, 0, err
	}
	// Staged before the commit so a filesystem failure can still abort the whole
	// deletion, exactly as in DeleteHost.
	stageDir, moves, err := t.stageTrees(trees)
	if err != nil {
		return 0, 0, errors.Join(err, restoreTrees(stageDir, moves))
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, errors.Join(fmt.Errorf("提交流量索引删除: %w", err), restoreTrees(stageDir, moves))
	}
	t.reapStage(stageDir)
	if err := t.gcBlobs(); err != nil {
		return deleted, 0, err
	}
	if err := t.compactIndex(); err != nil {
		// The deletion is already durable; compaction is disk space, not
		// correctness, so it must not turn a completed purge into a failed one.
		log.Printf("[traffic] 压实索引失败：%v", err)
		return deleted, 0, nil
	}
	return deleted, before - t.indexBytes(), nil
}

// allHostTrees lists every host directory left by the pre-SQLite layout. Unlike
// hostTrees it does not go through the index, so it also finds directories whose
// rows are already gone. Underscore-prefixed entries are the store's own
// (_index, _blobs, _ca, _delete_staging) and are never hosts.
func (t *Traffic) allHostTrees() ([]string, error) {
	entries, err := os.ReadDir(t.dir)
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), "_") {
			dirs = append(dirs, filepath.Join(t.dir, e.Name()))
		}
	}
	return dirs, nil
}

// compactIndex rewrites the index into a fresh file, which is what actually
// returns its pages to the filesystem. VACUUM's runtime and temporary space
// scale with the content it keeps, so this is only reached right after DeleteAll
// has emptied the index — never as a routine step. It doubles as the conversion
// path for a database created before auto_vacuum=incremental: that pragma only
// takes effect through the VACUUM that follows it, and both must run on the same
// connection. Callers must hold wmu.
func (t *Traffic) compactIndex() error {
	ctx := context.Background()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if t.fts {
		// A full merge, not the bounded one reclaim uses: with the index emptied
		// there is nothing left to merge, so this only discards the tombstones.
		if _, err := conn.ExecContext(ctx, `INSERT INTO ex_fts(ex_fts) VALUES('optimize')`); err != nil {
			return fmt.Errorf("合并全文索引: %w", err)
		}
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA auto_vacuum=incremental`); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("压实索引: %w", err)
	}
	var mode int
	if err := conn.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return err
	}
	// A legacy database has just been converted, so later deletions can reclaim
	// space on their own instead of waiting for another purge.
	t.incrementalVacuum = mode == autoVacuumIncremental
	if _, err := conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return fmt.Errorf("截断 WAL: %w", err)
	}
	return nil
}

// deleteWhere removes every trace of the exchanges matching the condition:
// full-text index rows, bodies, blob references, capture ownership, and finally
// the index rows. Order matters — each sub-select reads exchanges, so that table
// is emptied last. Ownership is deleted in the same transaction: it authorizes
// reads of one exchange and has no meaning (or audit value) once that exchange
// is gone; a rollback restores both together.
func (t *Traffic) deleteWhere(tx *sql.Tx, where string, args ...any) (int64, error) {
	if t.fts {
		// ex_fts is contentless and addressed by rowid, hence the rowid sub-select.
		if _, err := tx.Exec(`DELETE FROM ex_fts WHERE rowid IN (SELECT rowid FROM exchanges WHERE `+where+`)`, args...); err != nil {
			return 0, fmt.Errorf("删除全文索引: %w", err)
		}
	}
	if _, err := tx.Exec(`DELETE FROM exchange_bodies WHERE id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("删除正文: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM blob_refs WHERE exchange_id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("删除 blob 引用: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM capture_ownership WHERE exchange_id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("删除捕获归属: %w", err)
	}
	res, err := tx.Exec(`DELETE FROM exchanges WHERE `+where, args...)
	if err != nil {
		return 0, fmt.Errorf("删除索引行: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// hostTrees returns the on-disk directory of every host matching the condition.
// Exchanges recorded since bodies moved into SQLite have no directory at all, so
// most of these paths simply will not exist — staging skips those. The lookup is
// deliberately not restricted to rows with a path: a host whose index rows are
// already gone can still have an orphaned directory, and deleting the host should
// take that with it.
func (t *Traffic) hostTrees(where string, args ...any) ([]string, error) {
	rows, err := t.db.Query(`SELECT DISTINCT host FROM exchanges WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var dirs []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		dirs = append(dirs, filepath.Join(t.dir, sanitize(h)))
	}
	return dirs, rows.Err()
}

type stagedTrafficPath struct {
	source string
	staged string
}

type hostDeleteStageJournal struct {
	Version   int                   `json:"version"`
	ArchiveID int64                 `json:"archive_id,omitempty"`
	TaskID    int64                 `json:"task_id,omitempty"`
	Hosts     []string              `json:"hosts,omitempty"`
	Moves     []hostDeleteStageMove `json:"moves"`
}

type hostDeleteStageMove struct {
	Source string `json:"source"`
	Staged string `json:"staged"`
}

const hostDeleteStageJournalName = "journal.json"

// stageTrees moves host directories aside onto the same filesystem. The rename is
// atomic and instant, which buys two things the unlink cannot: the deletion stays
// reversible until the transaction commits, and the tree stops being visible to
// blob reference collection right away (legacyBlobRefs skips underscore-prefixed
// directories, so anything under _delete_staging is already out of the live set).
// An empty stageDir is returned when there was nothing to stage.
func (t *Traffic) stageTrees(dirs []string) (stageDir string, moves []stagedTrafficPath, err error) {
	return t.stageTreesForArchive(dirs, nil, 0, 0)
}

func (t *Traffic) stageTreesForArchive(dirs, hosts []string, archiveID, taskID int64) (stageDir string, moves []stagedTrafficPath, err error) {
	seen := make(map[string]struct{}, len(dirs))
	planned := make([]stagedTrafficPath, 0, len(dirs))
	for _, source := range dirs {
		if _, dup := seen[source]; dup {
			continue
		}
		seen[source] = struct{}{}
		if _, err := os.Lstat(source); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return stageDir, moves, fmt.Errorf("检查历史流量目录 %s: %w", source, err)
		}
		planned = append(planned, stagedTrafficPath{source: source})
	}
	// 归档路径即使一个历史 host 目录都没有(新装机的流量只落在 SQLite + _blobs)
	// 也必须留下 journal：崩溃点若落在 PostgreSQL 提交与 SQLite 提交之间，重启后
	// SQLite 事务被回滚，只有这份 journal 能让恢复流程补做 host 行的删除。少了它，
	// 已转冷任务的独占流量会永久留在热库里。
	uniqueHosts := uniqueArchiveHosts(hosts)
	if len(planned) == 0 && len(uniqueHosts) == 0 {
		return "", nil, nil
	}
	parent := filepath.Join(t.dir, "_delete_staging")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", nil, fmt.Errorf("创建流量暂存目录: %w", err)
	}
	if stageDir, err = os.MkdirTemp(parent, "hosts-"); err != nil {
		return "", nil, fmt.Errorf("创建流量暂存目录: %w", err)
	}
	journal := hostDeleteStageJournal{Version: 1, ArchiveID: archiveID, TaskID: taskID, Hosts: uniqueHosts}
	for i := range planned {
		planned[i].staged = filepath.Join(stageDir, fmt.Sprintf("%d-%s", i, filepath.Base(planned[i].source)))
		journal.Moves = append(journal.Moves, hostDeleteStageMove{Source: planned[i].source, Staged: planned[i].staged})
	}
	if err := writeHostDeleteStageJournal(filepath.Join(stageDir, hostDeleteStageJournalName), journal); err != nil {
		_ = os.RemoveAll(stageDir)
		return "", nil, err
	}
	for _, move := range planned {
		source, staged := move.source, move.staged
		if err := os.Rename(source, staged); err != nil {
			return stageDir, moves, fmt.Errorf("移出历史流量目录 %s: %w", source, err)
		}
		moves = append(moves, stagedTrafficPath{source: source, staged: staged})
	}
	return stageDir, moves, nil
}

func writeHostDeleteStageJournal(path string, journal hostDeleteStageJournal) error {
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

// restoreTrees puts staged directories back where they came from, newest move
// first, and drops the staging directory once everything is home.
func restoreTrees(stageDir string, moves []stagedTrafficPath) error {
	var errs []error
	for i := len(moves) - 1; i >= 0; i-- {
		move := moves[i]
		if _, err := os.Lstat(move.source); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", move.source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.source, err))
			continue
		}
		if err := os.Rename(move.staged, move.source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.source, err))
		}
	}
	if len(errs) == 0 && stageDir != "" {
		if err := os.RemoveAll(stageDir); err != nil {
			errs = append(errs, fmt.Errorf("remove traffic stage: %w", err))
		}
	}
	return errors.Join(errs...)
}

// reapStage unlinks a committed staging directory in the background. This is the
// step that used to stall the recorder: a legacy tree mirrors the URL path per
// request and can hold hundreds of thousands of small files, and the whole unlink
// ran while the write lock was held. The rows are already gone by now, so losing
// this to a shutdown leaves garbage under _delete_staging, never inconsistent
// state.
func (t *Traffic) reapStage(stageDir string) {
	if stageDir == "" {
		return
	}
	t.reaping.Go(func() {
		if err := os.RemoveAll(stageDir); err != nil {
			log.Printf("[traffic] 清理历史流量目录 %s 失败：%v", stageDir, err)
		}
	})
}

// DeleteHostsExact removes recorded exchanges for a set of EXACT hosts (the
// batch path for the page's multi-select delete): index rows + each host's file
// tree, then one blob-GC pass. Exact match — unlike DeleteHost's substring —
// so picking "api.example.com" never sweeps "api.example.com.cn". Returns rows
// deleted. Duplicate hosts are harmless (idempotent deletes, single tree pass).
func (t *Traffic) DeleteHostsExact(hosts []string) (int64, error) {
	stage, err := t.StageDeleteHostsExact(hosts)
	if err != nil {
		return 0, err
	}
	deleted := stage.Deleted()
	if err := stage.Commit(); err != nil {
		return deleted, err
	}
	return deleted, nil
}

// HostDeleteStage keeps the SQLite delete transaction open so a task deletion
// can be coordinated with PostgreSQL: the traffic side is staged here and only
// committed once the caller's own transaction has succeeded. The Traffic write
// lock is held until Commit or Rollback, so no recorder can add rows or a blob
// reference for a host that is mid-deletion. Rolling back is just a transaction
// rollback now that nothing is moved on disk.
type HostDeleteStage struct {
	traffic  *Traffic
	tx       *sql.Tx
	stageDir string
	moves    []stagedTrafficPath
	deleted  int64
	done     bool
}

// Deleted reports the number of exchange rows selected by this stage.
func (s *HostDeleteStage) Deleted() int64 {
	if s == nil {
		return 0
	}
	return s.deleted
}

// StageDeleteHostsExact prepares a reversible exact-host deletion. Callers must
// finish every successful stage with Commit or Rollback.
func (t *Traffic) StageDeleteHostsExact(hosts []string) (*HostDeleteStage, error) {
	return t.stageDeleteHostsExact(hosts, 0, 0)
}

// StageDeleteHostsExactForArchive ties the reversible traffic deletion to a
// persistent task archive. Startup recovery uses archiveCommitted to decide
// whether an interrupted stage must be completed or rolled back.
func (t *Traffic) StageDeleteHostsExactForArchive(hosts []string, archiveID, taskID int64) (*HostDeleteStage, error) {
	if archiveID <= 0 || taskID <= 0 {
		return nil, errors.New("archive and task ids must be positive")
	}
	return t.stageDeleteHostsExact(hosts, archiveID, taskID)
}

func (t *Traffic) stageDeleteHostsExact(hosts []string, archiveID, taskID int64) (*HostDeleteStage, error) {
	t.wmu.Lock()
	stage := &HostDeleteStage{traffic: t}
	fail := func(cause error) (*HostDeleteStage, error) {
		if rollbackErr := stage.rollbackLocked(); rollbackErr != nil {
			return nil, errors.Join(cause, fmt.Errorf("回滚流量删除: %w", rollbackErr))
		}
		return nil, cause
	}
	abort := func(cause error) (*HostDeleteStage, error) {
		t.wmu.Unlock()
		stage.done = true
		return nil, cause
	}

	unique := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		unique = append(unique, host)
	}

	// Exact hosts are known up front, so their directories are derived directly
	// rather than looked up: a host whose index rows are already gone can still
	// own an orphaned directory that this deletion should take with it.
	legacy := make([]string, 0, len(unique))
	for _, h := range unique {
		legacy = append(legacy, filepath.Join(t.dir, sanitize(h)))
	}

	tx, err := t.db.Begin()
	if err != nil {
		return abort(err)
	}
	stage.tx = tx
	for _, h := range unique {
		n, err := t.deleteWhere(tx, `host=?`, h)
		if err != nil {
			return fail(err)
		}
		stage.deleted += n
	}

	stage.stageDir, stage.moves, err = t.stageTreesForArchive(legacy, unique, archiveID, taskID)
	if err != nil {
		return fail(err)
	}
	return stage, nil
}

// RecoverHostDeleteStages resolves filesystem moves left by a process exit.
// SQLite rolls open transactions back on restart, while the supplied callback
// identifies task archives whose PostgreSQL compaction already committed.
func (t *Traffic) RecoverHostDeleteStages(archiveCommitted func(int64, int64) (bool, error)) error {
	if t == nil {
		return nil
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	parent := filepath.Join(t.dir, "_delete_staging")
	entries, err := os.ReadDir(parent)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	needsGC := false
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		stageDir := filepath.Join(parent, entry.Name())
		raw, err := os.ReadFile(filepath.Join(stageDir, hostDeleteStageJournalName))
		if os.IsNotExist(err) {
			// Older versions did not persist enough information for lossless
			// recovery. Keep the directory for manual inspection.
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var journal hostDeleteStageJournal
		if err := json.Unmarshal(raw, &journal); err != nil {
			errs = append(errs, fmt.Errorf("读取流量暂存日志 %s: %w", stageDir, err))
			continue
		}
		if journal.Version != 1 {
			errs = append(errs, fmt.Errorf("流量暂存日志 %s 的版本 %d 不受支持", stageDir, journal.Version))
			continue
		}
		moves := make([]stagedTrafficPath, 0, len(journal.Moves))
		for _, move := range journal.Moves {
			if !pathWithin(t.dir, move.Source) || !pathWithin(stageDir, move.Staged) {
				errs = append(errs, fmt.Errorf("流量暂存日志包含越界路径: %s", stageDir))
				moves = nil
				break
			}
			if _, err := os.Lstat(move.Staged); err == nil {
				moves = append(moves, stagedTrafficPath{source: move.Source, staged: move.Staged})
			} else if !os.IsNotExist(err) {
				errs = append(errs, err)
				moves = nil
				break
			}
		}
		if moves == nil {
			continue
		}
		committed := false
		if journal.ArchiveID > 0 {
			if archiveCommitted == nil {
				errs = append(errs, fmt.Errorf("流量归档 %d 无状态解析器", journal.ArchiveID))
				continue
			}
			committed, err = archiveCommitted(journal.ArchiveID, journal.TaskID)
			if err != nil {
				errs = append(errs, err)
				continue
			}
		} else if len(journal.Hosts) > 0 {
			committed, err = t.hostsHaveNoExchanges(journal.Hosts)
			if err != nil {
				errs = append(errs, err)
				continue
			}
		}
		if !committed {
			if err := restoreTrees(stageDir, moves); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err := t.deleteArchivedHosts(journal.Hosts); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.RemoveAll(stageDir); err != nil {
			errs = append(errs, err)
			continue
		}
		needsGC = true
	}
	if needsGC {
		t.reclaim()
		if err := t.gcBlobs(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (t *Traffic) hostsHaveNoExchanges(hosts []string) (bool, error) {
	for _, host := range hosts {
		var count int
		if err := t.db.QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&count); err != nil {
			return false, err
		}
		if count > 0 {
			return false, nil
		}
	}
	return true, nil
}

func (t *Traffic) deleteArchivedHosts(hosts []string) error {
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, host := range hosts {
		if _, err := t.deleteWhere(tx, `host=?`, host); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func pathWithin(root, candidate string) bool {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	candidateAbs, err := filepath.Abs(candidate)
	if err != nil {
		return false
	}
	relative, err := filepath.Rel(rootAbs, candidateAbs)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

// Rollback discards the staged deletion, leaving the traffic store untouched.
func (s *HostDeleteStage) Rollback() error {
	if s == nil || s.done {
		return nil
	}
	return s.rollbackLocked()
}

func (s *HostDeleteStage) rollbackLocked() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	if s.tx != nil {
		if err := s.tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			errs = append(errs, fmt.Errorf("回滚流量索引: %w", err))
		}
	}
	if err := restoreTrees(s.stageDir, s.moves); err != nil {
		errs = append(errs, err)
	}
	s.done = true
	s.traffic.wmu.Unlock()
	return errors.Join(errs...)
}

// Commit makes the staged deletion permanent. SQLite is committed only after
// the caller has committed its PostgreSQL task deletion.
func (s *HostDeleteStage) Commit() error {
	if s == nil || s.done {
		return nil
	}
	if err := s.tx.Commit(); err != nil {
		// A failed SQLite commit normally rolls the transaction back. Restore the
		// trees so the traffic store remains internally consistent and recoverable.
		restoreErr := restoreTrees(s.stageDir, s.moves)
		s.done = true
		s.traffic.wmu.Unlock()
		return errors.Join(fmt.Errorf("提交流量索引删除: %w", err), restoreErr)
	}
	// Unlinking the staged trees is what used to hold the write lock for hours;
	// it now runs in the background, while collection below only needs them to be
	// out of the live tree — which the staging rename already guaranteed.
	s.traffic.reapStage(s.stageDir)
	s.traffic.reclaim()
	var errs []error
	if err := s.traffic.gcBlobs(); err != nil {
		errs = append(errs, fmt.Errorf("回收流量 blob: %w", err))
	}
	s.done = true
	s.traffic.wmu.Unlock()
	return errors.Join(errs...)
}

// indexBytes is the index's real footprint on disk: the database plus its
// write-ahead log and shared-memory file, since those are what an operator sees
// the data directory holding.
func (t *Traffic) indexBytes() int64 {
	base := filepath.Join(t.dir, "_index", "index.sqlite")
	var total int64
	for _, p := range []string{base, base + "-wal", base + "-shm"} {
		if st, err := os.Stat(p); err == nil {
			total += st.Size()
		}
	}
	return total
}

// reclaim hands space freed by a deletion back to the filesystem. Deleting rows
// only makes them invisible: SQLite chains their pages onto a freelist, and
// deleting from the contentless_delete full-text index writes tombstones rather
// than removing the postings they hide. Neither shrinks a single byte on disk,
// and since bodies below maxInlineBody live in that same file, an install that
// captures heavily ends up holding far more than the traffic it still has.
//
// The work is done in the background, in bounded steps that drop the write lock
// between them, because it is proportional to what was deleted — freeing several
// gigabytes under one lock would stall record(), which go-mitmproxy calls before
// it replies to the client, and so would stall the requests being recorded.
// Safe to call with wmu held: the background pass simply waits for it.
//
// Best-effort throughout. Failing to reclaim costs disk space, never
// correctness, so errors are logged and the next deletion resumes the work.
func (t *Traffic) reclaim() {
	if !t.reclaiming.CompareAndSwap(false, true) {
		return // one pass at a time; a second would only contend for the lock
	}
	t.reaping.Go(func() {
		defer t.reclaiming.Store(false)
		// One pinned connection for the whole pass: a long reclamation issues
		// hundreds of statements, and letting the pool hand each one a different
		// connection would both churn connections and split the freelist readings
		// that decide when to stop away from the vacuum they measure.
		ctx := context.Background()
		conn, err := t.db.Conn(ctx)
		if err != nil {
			log.Printf("[traffic] 回收索引空间失败（获取连接）：%v", err)
			return
		}
		defer conn.Close()
		deadline := time.Now().Add(reclaimBudget)
		merges := reclaimMergeSteps
		for step := 0; ; step++ {
			t.wmu.Lock()
			progressed, err := t.reclaimChunk(ctx, conn, &merges)
			t.wmu.Unlock()
			if err != nil {
				log.Printf("[traffic] 回收索引空间失败：%v", err)
				return
			}
			if !progressed {
				break
			}
			if t.stopping() {
				return // shutdown must not wait out the remaining budget
			}
			if step+1 >= reclaimMaxSteps {
				log.Printf("[traffic] 索引空间回收未做完（已用满 %d 步上限），下次删除时继续", reclaimMaxSteps)
				return
			}
			if time.Now().After(deadline) {
				log.Printf("[traffic] 索引空间回收未做完（已用满 %s 预算），下次删除时继续", reclaimBudget)
				return
			}
		}
		// Truncating the log is what makes the reclamation visible on disk: in WAL
		// mode the freed pages are recorded there first, and a PASSIVE checkpoint
		// would leave the log itself sitting at its high-water mark.
		t.wmu.Lock()
		defer t.wmu.Unlock()
		if _, err := conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			log.Printf("[traffic] 截断 WAL 失败：%v", err)
		}
	})
}

// reclaimChunk does one bounded step and reports whether it made progress, which
// is what the caller loops on. merges carries the remaining full-text merge
// budget and is spent down here. Callers must hold wmu.
func (t *Traffic) reclaimChunk(ctx context.Context, conn *sql.Conn, merges *int) (bool, error) {
	progressed := false
	if t.fts && *merges > 0 {
		// A negative rank is fts5's page budget for one incremental merge.
		if _, err := conn.ExecContext(ctx, `INSERT INTO ex_fts(ex_fts, rank) VALUES('merge', ?)`, -reclaimMergePages); err != nil {
			return false, fmt.Errorf("合并全文索引: %w", err)
		}
		*merges--
		progressed = true
	}
	if !t.incrementalVacuum {
		// incremental_vacuum is a silent no-op on a database created with
		// auto_vacuum=0; only a full compaction can convert one. Merging the
		// full-text index above still pays off, so stop here rather than earlier.
		return progressed, nil
	}
	var before, after int
	if err := conn.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&before); err != nil {
		return false, err
	}
	if before == 0 {
		return progressed, nil
	}
	// The budget is a constant and PRAGMA arguments cannot be bound as parameters.
	if _, err := conn.ExecContext(ctx, fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, reclaimChunkPages)); err != nil {
		return false, fmt.Errorf("回收索引空闲页: %w", err)
	}
	if err := conn.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&after); err != nil {
		return false, err
	}
	// Progress, not an empty freelist, is the right stopping condition:
	// incremental_vacuum can only release pages it manages to move to the end of
	// the file, so a residual freelist it cannot shrink is a normal outcome.
	return progressed || after < before, nil
}

// gcBlobs removes blobs that no remaining exchange references. Live references
// come from blob_refs, so collection is one query plus a sweep of the blob
// directory — no exchange body is ever read. Emptied bucket directories are
// removed as well; the previous file-scanning collector deleted only files and
// left the buckets behind permanently. Best-effort: walk errors only skip the
// affected entries. Callers must hold wmu so this never races a concurrent
// record() writing a fresh blob + reference.
func (t *Traffic) gcBlobs() error {
	refs := make(map[string]struct{})
	rows, err := t.db.Query(`SELECT DISTINCT hash FROM blob_refs`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			return err
		}
		refs[h] = struct{}{}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if err := t.legacyBlobRefs(refs); err != nil {
		return err
	}

	root := filepath.Join(t.dir, "_blobs", "sha256")
	var buckets []string
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil
		}
		if d.IsDir() {
			if p != root {
				buckets = append(buckets, p)
			}
			return nil
		}
		h := strings.TrimSuffix(d.Name(), ".bin")
		if _, ok := refs[h]; !ok {
			os.Remove(p)
		}
		return nil
	}); err != nil {
		return err
	}
	// Deepest first, so a two-level bucket left by the old layout collapses fully.
	// Remove fails harmlessly on a non-empty directory — exactly the guard needed
	// to avoid deleting a bucket that still holds live blobs.
	sort.Slice(buckets, func(i, j int) bool { return len(buckets[i]) > len(buckets[j]) })
	for _, b := range buckets {
		os.Remove(b)
	}
	return nil
}

// legacyBlobRefs adds hashes referenced by pre-SQLite exchanges, whose bodies are
// still .http files on disk holding "@blob sha256:<hex>" pointers. Without this
// the first collection after the upgrade would delete blobs that history still
// points at. Skipped entirely once no legacy rows remain — the steady state — so
// the tree walk is transitional rather than a permanent cost.
func (t *Traffic) legacyBlobRefs(refs map[string]struct{}) error {
	var n int
	if err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges WHERE path<>''`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	blobRe := regexp.MustCompile(`@blob sha256:([0-9a-f]{64})`)
	return filepath.WalkDir(t.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil // skip unreadable entries
		}
		if d.IsDir() {
			// _blobs/_index/_ca never contain references; skip their subtrees.
			if p != t.dir && strings.HasPrefix(d.Name(), "_") {
				return filepath.SkipDir
			}
			return nil
		}
		if nm := d.Name(); nm != "request.http" && nm != "response.http" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		for _, m := range blobRe.FindAllSubmatch(b, -1) {
			refs[string(m[1])] = struct{}{}
		}
		return nil
	})
}

// query returns one page of exchange metadata filtered by host and/or a url
// substring. Default page size is intentionally small (3) to keep tool results
// lightweight and capped at 10; page is 0-based (page*limit offset).
func (t *Traffic) query(host, contains, bodyContains string, page, limit int) ([]ExchangeMeta, error) {
	rows, _, err := t.queryScoped(context.Background(), host, contains, bodyContains, page, limit, nil, 0)
	return rows, err
}

// queryScoped is query with an optional exact-id scope. A nil scope means
// operator-global (no filter). A non-nil scope is applied BEFORE COUNT, LIMIT
// and OFFSET via a per-connection temp table, so pagination and the reported
// total describe only the authorized set. When ownedBy > 0 the task's durable
// capture ownership rows join the same temp table, so a task can discover the
// traffic it captured without a prior search citation. An empty authorized set
// short-circuits without touching exchanges, which also avoids revealing
// whether a host exists.
func (t *Traffic) queryScoped(ctx context.Context, host, contains, bodyContains string, page, limit int, scope []string, ownedBy int64) ([]ExchangeMeta, int, error) {
	if limit <= 0 {
		limit = 3
	}
	if limit > 10 {
		limit = 10
	}
	if page < 0 {
		page = 0
	}
	if scope != nil && len(scope) == 0 && ownedBy <= 0 {
		return nil, 0, nil
	}
	where := ""
	var args []any
	add := func(cond string, vs ...any) {
		if where == "" {
			where = " WHERE "
		} else {
			where += " AND "
		}
		where += cond
		args = append(args, vs...)
	}
	if host != "" {
		hostName, port, err := normalizeSearchHost(host)
		if err != nil {
			return nil, 0, err
		}
		add(`host=?`, hostName)
		if port != "" {
			// Recorded rows historically store URL.Hostname() (without the port),
			// so constrain the original URL authority as a compatibility fallback.
			// New and old captures therefore share the same search contract.
			authority := net.JoinHostPort(hostName, port)
			add(`(url LIKE ? OR url LIKE ? OR url LIKE ?)`,
				"%://"+authority+"/%",
				"%://"+authority+"?%",
				"%://"+authority,
			)
		}
	}
	if contains != "" {
		add(`(url LIKE ? OR url_template LIKE ?)`, "%"+contains+"%", "%"+contains+"%")
	}
	if b := strings.TrimSpace(bodyContains); b != "" {
		cond, arg, ok := t.ftsFilter(b)
		if !ok {
			if !t.fts {
				return nil, 0, fmt.Errorf("当前实例未启用全文索引，无法按正文搜索")
			}
			return nil, 0, fmt.Errorf("正文搜索关键词至少需要 %d 个字符（当前 %d 个）", minTrigram, utf8.RuneCountInString(b))
		}
		add(cond, arg)
	}

	conn, err := t.db.Conn(ctx)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	join := ""
	if scope != nil {
		if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE IF NOT EXISTS traffic_scope(traffic_id TEXT PRIMARY KEY)`); err != nil {
			return nil, 0, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM traffic_scope`); err != nil {
			return nil, 0, err
		}
		for start := 0; start < len(scope); start += 200 {
			end := start + 200
			if end > len(scope) {
				end = len(scope)
			}
			chunk := scope[start:end]
			placeholders := strings.TrimSuffix(strings.Repeat("(?),", len(chunk)), ",")
			insertArgs := make([]any, len(chunk))
			for i, id := range chunk {
				insertArgs[i] = id
			}
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO traffic_scope(traffic_id) VALUES `+placeholders, insertArgs...); err != nil {
				return nil, 0, err
			}
		}
		if ownedBy > 0 {
			// Gate A 1.5: durable capture ownership is part of the same scope,
			// still applied before COUNT/LIMIT/OFFSET.
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO traffic_scope(traffic_id)
SELECT exchange_id FROM capture_ownership WHERE task_id=?`, ownedBy); err != nil {
				return nil, 0, err
			}
		}
		var scoped int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic_scope`).Scan(&scoped); err != nil {
			return nil, 0, err
		}
		if scoped == 0 {
			return nil, 0, nil
		}
		join = ` JOIN traffic_scope s ON s.traffic_id=exchanges.id`
	}
	var total int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM exchanges`+join+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	q := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges` + join + where +
		` ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`
	qargs := append(append([]any{}, args...), limit, page*limit)
	rows, err := tx.QueryContext(ctx, q, qargs...)
	if err != nil {
		return nil, 0, err
	}
	var out []ExchangeMeta
	for rows.Next() {
		var m ExchangeMeta
		if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			rows.Close()
			return nil, 0, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, 0, err
	}
	if err := rows.Close(); err != nil {
		return nil, 0, err
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// normalizeSearchHost accepts the forms agents commonly have at hand while
// keeping the stored host (URL.Hostname()) as the canonical host key. A port,
// when supplied, is applied to the URL authority so captures from different
// services on the same IP cannot be mixed.
func normalizeSearchHost(raw string) (host, port string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("host 为必填参数")
	}
	if strings.Contains(raw, "://") {
		u, parseErr := url.Parse(raw)
		if parseErr != nil || u.Host == "" {
			return "", "", fmt.Errorf("无法解析 host：%q", raw)
		}
		host, port = u.Hostname(), u.Port()
	} else if h, p, splitErr := net.SplitHostPort(raw); splitErr == nil {
		host, port = h, p
	} else if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	} else {
		host = raw
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return "", "", fmt.Errorf("无法解析 host：%q", raw)
	}
	if port != "" {
		p, parseErr := strconv.Atoi(port)
		if parseErr != nil || p < 1 || p > 65535 {
			return "", "", fmt.Errorf("端口无效：%q", port)
		}
		port = strconv.Itoa(p)
	}
	return strings.ToLower(host), port, nil
}

// Tools exposes traffic lookup to work agents so they query already-captured
// traffic instead of re-curling the same resource (token + dedup win).
func (t *Traffic) Tools() []actool.CoreTool {
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	ro := func(json.RawMessage) bool { return true }

	search := actool.Build(actool.Spec{
		Name:        "traffic_search",
		Description: TrafficSearchDescription,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":          map[string]any{"type": "string", "description": "按主机过滤（必填；如 '107.172.96.177'、'107.172.96.177:8082' 或 'http://107.172.96.177:8082/path'）"},
				"contains":      map[string]any{"type": "string", "description": "URL 子串过滤（可选，如 'api' / 'login'）"},
				"body_contains": map[string]any{"type": "string", "description": "正文全文搜索（可选，至少 3 个字符），匹配请求/响应的头与正文，如 'password' / 'root:x:0' / '内网测试'"},
				"limit":         map[string]any{"type": "integer", "description": "每页条数，默认 3，最大 10"},
				"page":          map[string]any{"type": "integer", "description": "页码，从 0 开始，默认 0（按 ts 倒序分页）"},
			},
			"required": []any{"host"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Host, Contains string
				BodyContains   string `json:"body_contains"`
				Limit          int
				Page           int
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Host) == "" {
				return actool.Errorf("host 为必填参数：请指定裸主机、主机:端口或完整 URL，避免全库扫描。"), nil
			}
			limit, page := a.Limit, a.Page
			if limit <= 0 {
				limit = 3
			}
			if limit > 10 {
				limit = 10
			}
			if page < 0 {
				page = 0
			}
			var rows []ExchangeMeta
			var total int
			var err error
			// Gate A 1.5: capture ownership is part of the task scope. The id is
			// the trusted context value, never a tool argument.
			ownerID, _ := strconv.ParseInt(strings.TrimSpace(trafficTaskIDFromCtx(ctx)), 10, 64)
			switch {
			case !t.rawReadAuthz.Load():
				// Operator-authorised global path: no task scope.
				rows, total, err = t.queryScoped(ctx, a.Host, a.Contains, a.BodyContains, page, limit, nil, 0)
			case t.hasScopedRead():
				// Task-scoped path: the trusted lease enumerates the exact ids
				// this task may see and holds the PG+SQLite lease while the
				// scoped query runs. Scoping happens in SQL before COUNT/LIMIT,
				// so pagination and total describe only the authorized set.
				err = t.withScopedLease(ctx, func(ids []string) error {
					if ids == nil {
						return ErrTrafficNotAuthorized
					}
					if len(ids) == 0 && ownerID <= 0 {
						rows, total = nil, 0
						return nil
					}
					var qerr error
					rows, total, qerr = t.queryScoped(ctx, a.Host, a.Contains, a.BodyContains, page, limit, ids, ownerID)
					return qerr
				})
			default:
				// Legacy 1.3 wiring without a cross-store lease: output
				// filtering only (pagination remains incomplete). Production
				// installs ScopedRead via HostTools.
				if err := t.authzReady(ctx); err != nil {
					return actool.Errorf(ErrTrafficNotAuthorized.Error()), nil
				}
				rows, err = t.query(a.Host, a.Contains, a.BodyContains, page, limit)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				owned := rows[:0]
				for _, r := range rows {
					if err := t.rawReadAuthorized(ctx, r.ID); err == nil {
						owned = append(owned, r)
					}
				}
				rows, total = owned, len(owned)
			}
			if err != nil {
				if errors.Is(err, ErrTrafficNotAuthorized) {
					return actool.Errorf(ErrTrafficNotAuthorized.Error()), nil
				}
				return actool.Errorf(err.Error()), nil
			}
			if total == 0 {
				return actool.Text("无匹配流量。"), nil
			}
			// 精简为最小索引：仅保留定位所需字段 + 响应码/长度，不带任何响应内容。
			type liteRow struct {
				ID      string `json:"id"`
				Method  string `json:"method"`
				URL     string `json:"url"`
				Status  int    `json:"status"`
				RespLen int    `json:"resp_len"`
			}
			lite := make([]liteRow, 0, len(rows))
			for _, r := range rows {
				lite = append(lite, liteRow{ID: r.ID, Method: r.Method, URL: r.URL, Status: r.Status, RespLen: r.RespLen})
			}
			b, _ := json.Marshal(struct {
				Total   int       `json:"total"`
				Page    int       `json:"page"`
				Limit   int       `json:"limit"`
				Results []liteRow `json:"results"`
			}{total, page, limit, lite})
			return actool.Text(string(b)), nil
		},
	})

	get := actool.Build(actool.Spec{
		Name:        "traffic_get",
		Description: "按 id 取一条已抓流量的请求/响应原文（过大会截断）。配合 traffic_search 用，避免重复 curl。",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"id": map[string]any{"type": "string", "description": "traffic_search 返回的 id"}},
			"required":   []any{"id"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct{ ID string }
			_ = json.Unmarshal(in, &a)
			id := strings.TrimSpace(a.ID)
			var req, resp string
			read := func() error {
				var rerr error
				req, resp, rerr = t.Get(id)
				return rerr
			}
			var err error
			if t.rawReadAuthz.Load() && t.hasScopedRead() {
				// The trusted lease locks the task/activity rows in PG, proves
				// this exact id is in the task's structured citation set or was
				// captured by it (Gate A 1.5), then reads SQLite under the
				// traffic read lock; commit only after the read succeeds. No
				// cross-store atomicity is claimed.
				err = t.withScopedLease(ctx, func(ids []string) error {
					if !trafficIDIn(ids, id) {
						owned, oerr := t.captureOwnedByTask(ctx, id)
						if oerr != nil {
							return oerr
						}
						if !owned {
							return ErrTrafficNotAuthorized
						}
					}
					return read()
				})
			} else {
				// Legacy 1.3 wiring or operator-global path.
				if err := t.rawReadAuthorized(ctx, id); err != nil {
					return actool.Errorf(ErrTrafficNotAuthorized.Error()), nil
				}
				err = t.withReadLease(read)
			}
			if err != nil {
				if errors.Is(err, ErrTrafficNotAuthorized) {
					return actool.Errorf(ErrTrafficNotAuthorized.Error()), nil
				}
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("=== REQUEST ===\n" + clip(req, 2500) + "\n\n=== RESPONSE ===\n" + clip(resp, 4000)), nil
		},
	})

	blob := actool.Build(actool.Spec{
		Name:        "traffic_blob",
		Description: "分段读取超大请求/响应体的原文。traffic_get 里显示为 '…[truncated] @blob sha256:<hash>' 的部分即存放于此，把该 hash 传进来即可取完整内容。单次最多返回 8KB，用 offset 继续往后读（返回结果会给出总长度）。适合翻阅备份文件、源码泄露、大 JSON 导出等超过内联阈值的响应。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"hash":   map[string]any{"type": "string", "description": "traffic_get 中 @blob sha256: 后面的 64 位十六进制值"},
				"offset": map[string]any{"type": "integer", "description": "起始字节偏移，默认 0"},
				"length": map[string]any{"type": "integer", "description": "本次读取字节数，默认且最大 8192"},
			},
			"required": []any{"hash"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Hash   string
				Offset int64
				Length int64
			}
			_ = json.Unmarshal(in, &a)
			hash := strings.ToLower(strings.TrimSpace(a.Hash))
			if a.Length <= 0 || a.Length > maxBlobRead {
				a.Length = maxBlobRead
			}
			var data []byte
			var total int64
			read := func() error {
				var rerr error
				data, total, rerr = t.BlobRange(hash, a.Offset, a.Length)
				return rerr
			}
			var err error
			if t.rawReadAuthz.Load() && t.hasScopedRead() {
				// A blob hash is content-addressed: resolve it to the exchanges
				// that reference it, then require at least one to be in this
				// task's authorized set. Resolution and the read happen inside
				// the same lease, so a concurrent delete cannot swap the blob
				// between the ownership decision and the bytes returned.
				err = t.withScopedLease(ctx, func(ids []string) error {
					refs, rerr := t.exchangeIDsForBlob(hash)
					if rerr != nil {
						return rerr
					}
					allowed := false
					for _, id := range refs {
						if trafficIDIn(ids, id) {
							allowed = true
							break
						}
						owned, oerr := t.captureOwnedByTask(ctx, id)
						if oerr != nil {
							return oerr
						}
						if owned {
							allowed = true
							break
						}
					}
					if !allowed {
						return ErrTrafficNotAuthorized
					}
					return read()
				})
			} else {
				// Legacy 1.3 wiring or operator-global path.
				if err := t.blobReadAuthorized(ctx, hash); err != nil {
					return actool.Errorf(ErrTrafficNotAuthorized.Error()), nil
				}
				err = t.withReadLease(read)
			}
			if err != nil {
				if errors.Is(err, ErrTrafficNotAuthorized) {
					return actool.Errorf(ErrTrafficNotAuthorized.Error()), nil
				}
				return actool.Errorf(err.Error()), nil
			}
			if len(data) == 0 {
				return actool.Text(fmt.Sprintf("偏移 %d 已超出内容长度（总长 %d 字节）。", a.Offset, total)), nil
			}
			head := fmt.Sprintf("[offset=%d 本次=%d 总长=%d]\n", a.Offset, len(data), total)
			if isBinaryBody("", data) {
				return actool.Text(head + "二进制内容，以十六进制展示前 512 字节：\n" + hex.EncodeToString(clipBytes(data, 512))), nil
			}
			return actool.Text(head + truncateUTF8(data, len(data))), nil
		},
	})

	return []actool.CoreTool{search, get, blob}
}

// SeedToolMetas returns the traffic tools built on a ZERO receiver, for seeding the
// tools catalog (metadata only — Name/Description/InputSchema). The handlers close
// over the nil receiver but are never invoked on this instance, so it is safe.
func SeedToolMetas() []actool.CoreTool { return (&Traffic{}).Tools() }

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + fmt.Sprintf("\n... [截断，共 %d 字节；完整在流量文件树] ...", len(s))
}

// ---------------------------------------------------------------------------
// Task-scoped traffic read authorization (Gate A 1.3)
// ---------------------------------------------------------------------------

// trafficTaskCtxKey is an unexported context key for trusted task identity.
type trafficTaskCtxKey int

const trafficTaskIDKey trafficTaskCtxKey = 1

// WithTaskContext injects a TRUSTED task identifier. It must only be called by
// the trusted server/agent execution layer; it is never derived from
// model-generated tool arguments. An empty/absent value means no trusted task
// context, which authorization layers treat as fail-closed.
func WithTaskContext(ctx context.Context, taskID string) context.Context {
	return context.WithValue(ctx, trafficTaskIDKey, taskID)
}

func trafficTaskIDFromCtx(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(trafficTaskIDKey).(string); ok {
		return v
	}
	return ""
}

// TaskIDFromContext exposes the trusted task id to the server's authorization
// lease without exporting the context key itself.
func TaskIDFromContext(ctx context.Context) string { return trafficTaskIDFromCtx(ctx) }

// ScopedRead is the Gate A 1.4 cross-store authorization lease. The trusted
// server implementation must, before invoking read, hold a PostgreSQL
// transaction that locks the task row and the citing activity rows FOR SHARE and
// enumerate the exact traffic ids the task may read. read then runs the SQLite
// query under the traffic read lock, and the transaction commits only after read
// returns nil. This orders PG before traffic (matching record/DeleteHost's
// traffic-only lock order) and prevents a concurrent activity/task delete from
// removing the authorization while the bytes are read. It is a lease, not
// distributed atomicity: a crash between stores is still possible.
type ScopedRead func(ctx context.Context, read func(authorized []string) error) error

// SetScopedRead installs the trusted cross-store read lease. A nil lease leaves
// the legacy per-id verifier path in place (and fails closed when authz is on
// but no verifier exists).
func (t *Traffic) SetScopedRead(s ScopedRead) {
	if s != nil {
		t.scopedRead.Store(s)
	}
}

func (t *Traffic) hasScopedRead() bool {
	_, ok := t.scopedRead.Load().(ScopedRead)
	return ok
}

// withReadLease excludes record/DeleteHost/DeleteAll for the duration of a read.
// Callers must not already hold wmu and must not acquire PG locks inside fn
// unless they entered through withScopedLease (PG-before-traffic order).
func (t *Traffic) withReadLease(fn func() error) error {
	t.wmu.RLock()
	defer t.wmu.RUnlock()
	return fn()
}

// withScopedLease runs fn inside the server-provided PG+traffic lease. It fails
// closed when the trusted task id or lease is missing, and treats a nil
// authorized set as a wiring error rather than "unscoped".
func (t *Traffic) withScopedLease(ctx context.Context, fn func(authorized []string) error) error {
	if trafficTaskIDFromCtx(ctx) == "" {
		return ErrTrafficNotAuthorized
	}
	s, _ := t.scopedRead.Load().(ScopedRead)
	if s == nil {
		return ErrTrafficNotAuthorized
	}
	return s(ctx, func(ids []string) error {
		if ids == nil {
			return ErrTrafficNotAuthorized
		}
		return t.withReadLease(func() error { return fn(ids) })
	})
}

func trafficIDIn(ids []string, id string) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	for _, v := range ids {
		if v == id {
			return true
		}
	}
	return false
}

// OwnershipVerifier reports whether the exact Traffic ID is recorded in the
// trusted task's activity ledger. It is provided by the trusted layer that has
// access to the activity store; traffic itself stays separate from PostgreSQL.
// A nil verifier on an agent-scoped path means NO authorization is possible and
// raw reads must fail closed.
type OwnershipVerifier func(ctx context.Context, taskID, trafficID string) (bool, error)

// ErrTrafficNotAuthorized is returned when a task may not read a traffic id.
var ErrTrafficNotAuthorized = errors.New("traffic id is not authorized for this task")

// ownershipVerifier, when non-nil, gates raw traffic reads. authzRequired when
// true makes raw reads fail closed even if verifier is nil (agent mode).
// SetOwnershipVerifier installs the trusted ownership check for raw reads.
func (t *Traffic) SetOwnershipVerifier(v OwnershipVerifier) { t.ownershipVerifier.Store(v) }

// SetRawReadAuthz enables fail-closed agent raw-read authorization. When true,
// raw reads require a trusted task id + a verifier that proves ownership. When
// false, raw reads are operator-global (explicitly authorized path).
func (t *Traffic) SetRawReadAuthz(on bool) { t.rawReadAuthz.Store(on) }

func (t *Traffic) rawReadAuthorized(ctx context.Context, id string) error {
	if !t.rawReadAuthz.Load() {
		return nil // operator-authorized global path
	}
	taskID := trafficTaskIDFromCtx(ctx)
	if taskID == "" {
		return ErrTrafficNotAuthorized // missing trusted task: fail closed
	}
	v, _ := t.ownershipVerifier.Load().(OwnershipVerifier)
	if v == nil {
		return ErrTrafficNotAuthorized // no verifier: fail closed
	}
	ok, err := v(ctx, taskID, id)
	if err != nil {
		return err // ownership lookup failed: fail closed
	}
	if !ok {
		return ErrTrafficNotAuthorized // not owned / unknown / foreign: safe
	}
	return nil
}

// authzReady reports whether the fail-closed preconditions for a scoped read
// hold: operator mode passes; agent mode requires a trusted task id AND a
// verifier. It lets list/search operations deny uniformly before returning
// anything, even an empty result.
func (t *Traffic) authzReady(ctx context.Context) error {
	if !t.rawReadAuthz.Load() {
		return nil
	}
	if trafficTaskIDFromCtx(ctx) == "" {
		return ErrTrafficNotAuthorized
	}
	if v, _ := t.ownershipVerifier.Load().(OwnershipVerifier); v == nil {
		return ErrTrafficNotAuthorized
	}
	return nil
}

// exchangeIDsForBlob resolves a content-addressed blob hash to the exchange
// ids whose request/response bodies reference it.
func (t *Traffic) exchangeIDsForBlob(hash string) ([]string, error) {
	rows, err := t.db.Query(`SELECT id FROM exchange_bodies WHERE req_blob=? OR resp_blob=? ORDER BY id`, hash, hash)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]struct{}{}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// blobReadAuthorized authorizes a blob read by mapping the content-addressed
// hash back to the exchanges that reference it. Ownership of ANY referencing
// exchange is sufficient because the bytes are identical to what that owned
// exchange already exposes. An unknown hash (no referencing exchange) is
// denied, so blob reads cannot be used as an existence oracle.
func (t *Traffic) blobReadAuthorized(ctx context.Context, hash string) error {
	if !t.rawReadAuthz.Load() {
		return nil
	}
	if err := t.authzReady(ctx); err != nil {
		return err
	}
	if strings.TrimSpace(hash) == "" {
		return ErrTrafficNotAuthorized
	}
	ids, err := t.exchangeIDsForBlob(hash)
	if err != nil {
		return err
	}
	var lookupErr error
	for _, id := range ids {
		if err := t.rawReadAuthorized(ctx, id); err == nil {
			return nil
		} else if err != ErrTrafficNotAuthorized {
			lookupErr = err // remember a real backend error
		}
	}
	if lookupErr != nil {
		return lookupErr
	}
	return ErrTrafficNotAuthorized
}
