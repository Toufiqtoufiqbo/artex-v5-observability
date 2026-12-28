package server

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	jwtKeyFilename = "jwt.key"
	// authPassKey is the legacy single-admin settings key. It is no longer
	// written; it is kept for the migration marker and for tests that reset
	// the legacy state.
	authPassKey = "auth.password_hash"
	jwtTTL      = 7 * 24 * time.Hour
	keyChars    = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// 下限与 setup 页的前端校验一致——校验只放在前端等于没放，直接打 API 就能
	// 绕过。上限是 bcrypt 的硬限制：超过 72 字节 GenerateFromPassword 会返回
	// ErrPasswordTooLong，提前挡掉好过让用户收到一句含义不明的「密码加密失败」。
	minPasswordRunes = 8
	maxPasswordBytes = 72
)

// errDataSourceUnavailable 是密码相关读操作失败时统一的回复。这些 handler 绝不能
// 把"读不到"当成"没有设置"：authInit 曾因此在数据库报错时放行，让未认证请求覆盖
// 掉已有的管理员密码。
const errDataSourceUnavailable = "数据源暂时不可用，请稍后重试"

// validatePassword 返回空串表示通过，否则返回可直接展示给用户的中文原因。
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("密码长度至少 %d 位", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("密码长度不能超过 %d 字节", maxPasswordBytes)
	}
	return ""
}

// enforceJWTKeyPerms makes an existing signing key owner-only. Passing a key
// whose mode is group/world readable would let any local user forge admin
// tokens. On Windows os.Chmod cannot express NTFS ACLs, so the best available
// approximation is applied and startup continues (ACLs are managed by the OS).
// Error messages intentionally omit the absolute path.
func enforceJWTKeyPerms(path string) error {
	if runtime.GOOS == "windows" {
		_ = os.Chmod(path, 0o600)
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("jwt key stat failed: %w", err)
	}
	if info.Mode().Perm()&0o077 == 0 {
		return nil
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("jwt key permissions cannot be restricted to owner-only: %w", err)
	}
	info, err = os.Stat(path)
	if err != nil {
		return fmt.Errorf("jwt key stat failed after chmod: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("jwt key is group/world accessible after chmod")
	}
	return nil
}

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir) — the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted. Paths are never logged: they may disclose the
// installation layout to anyone reading /logs.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil {
				if werr := os.WriteFile(path, data, 0o600); werr == nil {
					if perr := enforceJWTKeyPerms(path); perr != nil {
						return nil, perr
					}
					_ = os.Remove(legacy)
					log.Printf("[auth] JWT key 已迁移出可浏览工作区（路径已省略）")
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		if perr := enforceJWTKeyPerms(path); perr != nil {
			return nil, perr
		}
		return []byte(strings.TrimSpace(string(data))), nil
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := os.WriteFile(path, buf, 0o600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	if perr := enforceJWTKeyPerms(path); perr != nil {
		return nil, perr
	}
	log.Printf("[auth] 已生成新的 JWT signing key（路径已省略）")
	return buf, nil
}

// authClaims is the JWT payload. Subject is the username; Role is one of
// admin / operator / viewer. The role is resolved from the users table on each
// request while accounts exist (see requireAuth), so this claim is only the
// fallback for deployments and tests without an account row.
//
// UID + TokenVersion are the revocation binding: while accounts exist, a
// token is accepted only for the exact account row it was issued to and only
// while its version still matches users.token_version. Password, role and
// disabled changes bump the version (db/users.go), as do logout-all and the
// admin revoke-sessions endpoint, so a stolen 7-day token dies with the
// first credential change instead of living out its TTL. Tokens issued
// before this binding existed carry uid=0/tv=0 and stay valid until the
// account's first bump — upgrading does not log everyone out.
type authClaims struct {
	Role         string `json:"role,omitempty"`
	UID          int64  `json:"uid,omitempty"`
	TokenVersion int64  `json:"tv,omitempty"`
	jwt.RegisteredClaims
}

// signJWT issues the legacy admin token (username ARTEX, role admin). Kept for
// the many existing callers and tests; new code should use signJWTFor.
func signJWT(key []byte) (string, error) {
	return signJWTFor(key, "ARTEX", db.RoleAdmin)
}

// signJWTFor issues a 7-day HS256 token for one named user with a role,
// without the revocation binding (legacy token and tests).
func signJWTFor(key []byte, username, role string) (string, error) {
	return signJWTClaims(key, username, role, 0, 0)
}

// signJWTForUser issues a token bound to one account row and its current
// token_version; see authClaims.
func signJWTForUser(key []byte, u *db.User) (string, error) {
	return signJWTClaims(key, u.Username, u.Role, u.ID, u.TokenVersion)
}

func signJWTClaims(key []byte, username, role string, uid, tokenVersion int64) (string, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		username = "ARTEX"
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, authClaims{
		Role:         role,
		UID:          uid,
		TokenVersion: tokenVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   username,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(jwtTTL)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}).SignedString(key)
}

// tokenRevokedFor reports whether claims no longer match the account row:
// issued to a different row (deleted + recreated username) or superseded by
// a token_version bump. Pre-binding tokens (uid=0, tv=0) match a row that
// has never been bumped.
func tokenRevokedFor(claims *authClaims, u *db.User) bool {
	if claims.UID != 0 && claims.UID != u.ID {
		return true
	}
	return claims.TokenVersion != u.TokenVersion
}

// parseJWT validates the signature, algorithm and expiry and returns the claims.
func parseJWT(tokenStr string, key []byte) (*authClaims, bool) {
	if strings.TrimSpace(tokenStr) == "" {
		return nil, false
	}
	c := &authClaims{}
	t, err := jwt.ParseWithClaims(tokenStr, c, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	}, jwt.WithValidMethods([]string{"HS256"})) // pin HS256; reject alg confusion / none
	if err != nil || !t.Valid {
		return nil, false
	}
	return c, true
}

// verifyJWT returns true when tokenStr is a valid, non-expired HS256 token.
func verifyJWT(tokenStr string, key []byte) bool {
	_, ok := parseJWT(tokenStr, key)
	return ok
}

// authUser is the authenticated principal carried through request context.
type authUser struct {
	Username string
	Role     string
}

type authUserKey struct{}

func withAuthUser(ctx context.Context, u authUser) context.Context {
	return context.WithValue(ctx, authUserKey{}, u)
}

// authUserFrom returns the authenticated user placed on the context by
// requireAuth. ok=false means the request did not go through requireAuth.
func authUserFrom(r *http.Request) (authUser, bool) {
	u, ok := r.Context().Value(authUserKey{}).(authUser)
	return u, ok
}

// roleAllows enforces the role policy on a non-exempt API path:
//   - viewer   is read-only: only GET/HEAD.
//   - operator may do everything except user management, the audit trail,
//     the global backend log, traffic deletion, MCP server management (host
//     configuration: a stdio MCP row is a local command, a remote one holds
//     credentials), company/scope management (scope is the authorization
//     input for future tasks) and global asset deletion.
//   - admin    may do everything.
//
// An unknown role is denied outright.
func roleAllows(role, method, path string) bool {
	switch role {
	case db.RoleAdmin:
		return true
	case db.RoleOperator:
		return !isAdminOnlyPath(path) && !isTrafficDelete(method, path) && !isMCPManagement(method, path) && !isCompanyManagement(method, path) && !isAssetDelete(method, path)
	case db.RoleViewer:
		if isAdminOnlyPath(path) || isTrafficDelete(method, path) || isMCPManagement(method, path) || isCompanyManagement(method, path) || isAssetDelete(method, path) {
			return false
		}
		return method == http.MethodGet || method == http.MethodHead
	}
	return false
}

// isTrafficDelete reports whether the request mutates the traffic store.
// Deleting recorded traffic is admin-only: a host delete can sweep exchanges
// captured under other accounts' tasks, and purge-all is cross-tenant by
// definition. Reads stay role-gated but owner-scoped (see trafficTaskScope).
func isTrafficDelete(method, path string) bool {
	if method != http.MethodDelete {
		return false
	}
	return path == "/api/traffic" || strings.HasPrefix(path, "/api/traffic/")
}

// isMCPManagement reports whether the request creates, updates, deletes or
// re-discovers an MCP server. Reads (list, cached tools) stay available to
// every role — the payload is masked (see maskedMCPServer) — but writing
// host configuration is admin-only, so an operator can run tasks with the
// configured servers without being able to redefine them.
func isMCPManagement(method, path string) bool {
	switch {
	case method == http.MethodPost && path == "/api/mcp":
		return true
	case method == http.MethodDelete && strings.HasPrefix(path, "/api/mcp/"):
		return true
	case method == http.MethodPost && strings.HasPrefix(path, "/api/mcp/") && strings.HasSuffix(path, "/refresh"):
		return true
	case method == http.MethodPost && path == "/api/sync/scopesentry/datasource":
		// Writes the ScopeSentry MCP row (URL + API key): MCP management
		// by another name. Running a sync stays operator-allowed.
		return true
	}
	return false
}

// isAdminOnlyPath reports whether path belongs to an admin-only surface:
// user management (/api/users ...), the audit trail (/api/audit-log ...) and
// the global backend log (/api/logs ...). Log lines carry no owner — they mix
// every account's task activity and host diagnostics — so, like the audit
// trail, they are admin-only rather than owner-scoped. The legacy
// single-user token and the first account are admin, so single-user mode
// keeps its logs.
func isAdminOnlyPath(path string) bool {
	return path == "/api/users" || strings.HasPrefix(path, "/api/users/") ||
		path == "/api/audit-log" || strings.HasPrefix(path, "/api/audit-log/") ||
		path == "/api/logs" || strings.HasPrefix(path, "/api/logs/")
}

// isCompanyManagement reports whether the request creates/deletes a company,
// edits its scope, or recomputes attribution. Company scope is the
// authorization input future tasks derive their target scope from, so
// widening it is admin-only; reads stay open (the asset inventory is a
// shared surface, with auth secrets masked — see maskedAssetView).
func isCompanyManagement(method, path string) bool {
	switch {
	case method == http.MethodPost && path == "/api/companies":
		return true
	case method == http.MethodPost && path == "/api/companies/reattribute":
		return true
	case method == http.MethodDelete && strings.HasPrefix(path, "/api/companies/"):
		return true
	case method == http.MethodPost && strings.HasPrefix(path, "/api/companies/") && strings.HasSuffix(path, "/scope"):
		return true
	}
	return false
}

// isAssetDelete reports whether the request hard-deletes global assets.
// Assets are shared across tasks/accounts, so deletion is admin-only like
// traffic deletion; operators register assets against their own tasks.
func isAssetDelete(method, path string) bool {
	return method == http.MethodDelete && path == "/api/assets"
}

// extractToken reads the JWT from Authorization: Bearer (API clients), from the
// HttpOnly session cookie, or from ?token= on the SSE stream paths only.
// EventSource cannot set a header, so those GET streams may use the query
// form; every other path must use the header or cookie, so a 7-day token
// never rides in ordinary URLs (logs, history, referers). No state-changing
// request may authenticate from ambient cookie/URL credentials unless the
// browser proves it is same-origin (VIII.6.3 F-E2/N1 hardening, extended for
// the HttpOnly cookie login).
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	safe := r.Method == http.MethodGet || r.Method == http.MethodHead
	if c, err := r.Cookie(authCookieName); err == nil && c.Value != "" && (safe || cookieUseAllowed(r)) {
		return c.Value
	}
	if safe && isSSEStreamPath(r.URL.Path) {
		return r.URL.Query().Get("token")
	}
	return ""
}

// isSSEStreamPath reports whether path is one of the Server-Sent Events
// streams whose EventSource client may authenticate with ?token=.
func isSSEStreamPath(path string) bool {
	switch path {
	case "/api/logs/stream", "/api/update/stream", "/api/exploration/activity/stream":
		return true
	}
	// /api/side-questions/{id}/events
	if strings.HasPrefix(path, "/api/side-questions/") && strings.HasSuffix(path, "/events") {
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/api/side-questions/"), "/events")
		return id != "" && !strings.Contains(id, "/")
	}
	return false
}

// authCookieName is the HttpOnly session cookie; authMarkerCookie is its
// non-sensitive, JS-readable companion ("1" = a session exists) used by the
// statically exported UI to route between /login and the app shell without
// ever seeing the token.
const (
	authCookieName   = "artex_token"
	authMarkerCookie = "artex_auth"
)

// cookieUseAllowed reports whether an unsafe (state-changing) request may
// authenticate from the ambient session cookie. It fails closed:
//
//   - No Origin and no Fetch Metadata (a non-browser client, e.g. curl) → denied.
//     Such clients must authenticate with Authorization: Bearer instead.
//   - Sec-Fetch-Site present → it is authoritative: only "same-origin" passes.
//     "same-site" (another port/scheme on the same site), "cross-site", "none"
//     (user-initiated navigation) and any unexpected value are denied, because
//     they are exactly how a browser's cookie can be driven from a page that is
//     not this API.
//   - Origin present without Fetch Metadata → the origin must match this
//     request exactly on scheme, host and port, or be on the explicit operator
//     allowlist.
//   - Both present → they must not contradict each other.
//
// SameSite=Lax is defence in depth; this policy is the authoritative gate.
func cookieUseAllowed(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	fetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))

	if fetchSite != "" {
		switch fetchSite {
		case "same-origin":
			// Consistent Origin, when sent alongside, must still match.
			if origin != "" {
				return originAllowed(origin, r)
			}
			return true
		default:
			// same-site / cross-site / none / unknown → deny.
			return false
		}
	}
	if origin == "" {
		// No browser evidence at all: never spend ambient credentials on it.
		return false
	}
	return originAllowed(origin, r)
}

// authOriginAllowlist is the operator-configured list of browser origins
// permitted to use cookie authentication on state-changing requests
// (ARTEX_AUTH_ORIGINS, comma-separated absolute origins). The default is empty:
// the API's own origin always works, nothing else does.
var authOriginAllowlist = parseOriginAllowlist(os.Getenv("ARTEX_AUTH_ORIGINS"))

func parseOriginAllowlist(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// originAllowed reports whether origin is this request's own origin or an
// explicitly allowlisted deployment origin. Comparison is on the full origin
// tuple (scheme + host + port): http://localhost:3000 and
// http://localhost:8787 are different origins, and http://x and https://x are
// different origins.
func originAllowed(origin string, r *http.Request) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if strings.EqualFold(u.Scheme, effectiveScheme(r)) && strings.EqualFold(u.Host, effectiveHost(r)) {
		return true
	}
	canon := canonicalOrigin(u)
	if canon == "" {
		return false
	}
	for _, allowed := range authOriginAllowlist {
		if allowed == canon {
			return true
		}
	}
	return false
}

// canonicalOrigin renders u as the comparable "<scheme>://<host>" form used by
// the allowlist (default port omitted).
func canonicalOrigin(u *url.URL) string {
	if u.Scheme == "" || u.Host == "" {
		return ""
	}
	host := u.Hostname()
	if port := u.Port(); port != "" {
		if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
			return u.Scheme + "://" + host
		}
		return u.Scheme + "://" + net.JoinHostPort(host, port)
	}
	return u.Scheme + "://" + host
}

// trustedProxyPeers lists the reverse-proxy peers whose X-Forwarded-* headers
// may be honoured (ARTEX_TRUSTED_PROXY_PEERS, comma-separated IPs or CIDRs).
// Loopback is the default: a reverse proxy on the same host is the standard
// self-hosted topology, and a remote peer's headers are then never trusted.
// Empty means "trust no peer" (fail closed for forwarded headers).
var trustedProxyPeers = parseProxyPeers(func() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_TRUSTED_PROXY_PEERS")); v != "" {
		return v
	}
	return "127.0.0.1,::1"
}())

func parseProxyPeers(raw string) []*net.IPNet {
	var out []*net.IPNet
	for _, part := range strings.Split(raw, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		if _, ipnet, err := net.ParseCIDR(s); err == nil {
			out = append(out, ipnet)
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return out
}

// trustedProxyPeer reports whether r's direct peer is a configured trusted
// proxy, i.e. whether its X-Forwarded-* headers may be honoured.
func trustedProxyPeer(r *http.Request) bool {
	if len(trustedProxyPeers) == 0 {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, n := range trustedProxyPeers {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// effectiveHost is the origin host to compare a browser Origin against. It is
// r.Host unless a trusted proxy supplied X-Forwarded-Host; an untrusted peer's
// header is ignored, so origin validation cannot be redirected by an attacker
// who can reach the port directly.
func effectiveHost(r *http.Request) string {
	if trustedProxyPeer(r) {
		if fh := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); fh != "" {
			return fh
		}
	}
	return strings.TrimSpace(r.Host)
}

// effectiveScheme is the request's scheme. X-Forwarded-Proto is honoured only
// from a trusted proxy; direct (or untrusted) plain-HTTP requests stay http so
// a forged header cannot upgrade a request to "https" for policy purposes.
func effectiveScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	if trustedProxyPeer(r) {
		if p := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))); p == "https" {
			return "https"
		}
	}
	return "http"
}

// requestIsHTTPS reports whether the session cookie should carry Secure. It
// uses the same trusted-proxy rule as origin validation, so a client cannot
// make us set Secure locally, and a TLS-terminating proxy still works when
// configured in ARTEX_TRUSTED_PROXY_PEERS.
func requestIsHTTPS(r *http.Request) bool {
	return r.TLS != nil || (trustedProxyPeer(r) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https"))
}

// setAuthCookies stores the session as HttpOnly + SameSite=Lax (plus the
// readable marker). Secure is only set for https so plain-HTTP lab installs
// keep working.
func setAuthCookies(w http.ResponseWriter, r *http.Request, token string) {
	secure := requestIsHTTPS(r)
	maxAge := int(jwtTTL.Seconds())
	http.SetCookie(w, &http.Cookie{
		Name: authCookieName, Value: token, Path: "/", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure,
	})
	http.SetCookie(w, &http.Cookie{
		Name: authMarkerCookie, Value: "1", Path: "/", MaxAge: maxAge,
		SameSite: http.SameSiteLaxMode, Secure: secure,
	})
}

// clearAuthCookies expires both session cookies.
func clearAuthCookies(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: authCookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	http.SetCookie(w, &http.Cookie{Name: authMarkerCookie, Value: "", Path: "/", MaxAge: -1})
}

// authLogout clears the session cookies. It is exempt from the JWT check (an
// expired session must still be able to log out cleanly).
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	// Logout CSRF: a third party must not be able to force a logged-out state.
	// Bearer callers pass through (no ambient credential to abuse).
	if !requireBrowserOrigin(w, r) {
		return
	}
	// Best effort: attribute the logout to the session that was present.
	actor, role := "", ""
	if claims, ok := parseJWT(extractToken(r), s.jwtKey); ok {
		actor = strings.TrimSpace(claims.Subject)
		role = strings.TrimSpace(claims.Role)
	}
	clearAuthCookies(w)
	writeJSON(w, 200, map[string]any{"ok": true})
	s.writeAudit(r, actor, role, http.StatusOK)
}

// POST /api/auth/logout-all — revokes every session of the caller's account
// (token_version bump), including this one, and clears the cookies. This is
// the "my token may be stolen" button: afterwards only a fresh password
// login mints a working token. Exempt from requireAuth like the rest of
// /api/auth/*, so the token is validated here.
func (s *Server) authLogoutAll(w http.ResponseWriter, r *http.Request) {
	if !requireBrowserOrigin(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	claims, ok := parseJWT(extractToken(r), s.jwtKey)
	if !ok {
		writeErr(w, 401, "未授权")
		return
	}
	username := strings.TrimSpace(claims.Subject)
	if username == "" {
		username = "ARTEX"
	}
	u, err := pg.GetUserByUsername(username)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if u == nil || u.Disabled || tokenRevokedFor(claims, u) {
		writeErr(w, 401, "用户不存在或已停用")
		return
	}
	if _, err := pg.RevokeUserTokens(u.ID); err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	clearAuthCookies(w)
	writeJSON(w, 200, map[string]any{"ok": true})
	s.writeAudit(r, u.Username, u.Role, http.StatusOK)
}

// requireAuth wraps h with JWT validation, resolves the principal and enforces
// the role policy (see roleAllows). /api/auth/* and /api/health are exempt.
//
// While the users table has at least one account, the account row is
// authoritative: a disabled or deleted user is rejected immediately and a role
// change takes effect on the next request. With no accounts (a test database
// with no auth rows, or before first-run setup) the token's own claims are
// used, which keeps legacy tokens and callers working.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" {
			h.ServeHTTP(w, r)
			return
		}
		claims, ok := parseJWT(extractToken(r), s.jwtKey)
		if !ok {
			writeErr(w, 401, "未授权或 token 无效")
			return
		}
		username := strings.TrimSpace(claims.Subject)
		if username == "" {
			username = "ARTEX"
		}
		role := strings.TrimSpace(claims.Role)
		if role == "" {
			// Tokens issued before roles existed carry no role claim.
			if strings.EqualFold(username, "ARTEX") {
				role = db.RoleAdmin
			} else {
				role = db.RoleViewer
			}
		}
		if s.m != nil && s.m.pg != nil {
			u, err := resolveAuthAccount(s.m.pg, username, claims)
			if errors.Is(err, errAccountBlocked) {
				s.writeAudit(r, username, role, http.StatusUnauthorized)
				writeErr(w, 401, "用户不存在或已停用")
				return
			}
			if err != nil {
				writeErr(w, 503, errDataSourceUnavailable)
				return
			}
			if u != nil {
				username, role = u.Username, u.Role
			}
		}
		if !roleAllows(role, r.Method, p) {
			s.writeAudit(r, username, role, http.StatusForbidden)
			writeErr(w, 403, "权限不足")
			return
		}
		h.ServeHTTP(w, r.WithContext(withAuthUser(r.Context(), authUser{Username: username, Role: role})))
	})
}

// errAccountBlocked means accounts exist and this principal's row is missing or
// disabled; the caller must answer 401.
var errAccountBlocked = errors.New("account missing or disabled")

// resolveAuthAccount resolves the token's username against the users table.
//
//   - Accounts exist and the row is enabled → return that row (authoritative
//     role/display name), unless the token was revoked (stale token_version
//     or issued to a previous row with this username).
//   - Accounts exist and the row is missing, disabled or revoked →
//     errAccountBlocked.
//   - No accounts exist at all → (nil, nil), so callers fall back to the token's
//     own claims (legacy tokens, and tests whose database has no auth rows).
//
// It looks the row up first and only counts when that lookup misses, so the
// common authenticated request costs one query instead of two.
func resolveAuthAccount(pg *db.DB, username string, claims *authClaims) (*db.User, error) {
	u, err := pg.GetUserByUsername(username)
	if err != nil {
		return nil, err
	}
	if u != nil {
		if u.Disabled || tokenRevokedFor(claims, u) {
			return nil, errAccountBlocked
		}
		return u, nil
	}
	n, err := pg.CountUsers()
	if err != nil {
		return nil, err
	}
	if n > 0 {
		return nil, errAccountBlocked
	}
	return nil, nil
}

// GET /api/auth/status — reports whether the admin password has been initialised.
// 读失败必须回 503 而不是 initialized:false：前端在 initialized:false 时会把用户
// 送到 /setup 去设置密码（login/page.tsx），把数据库故障包装成 200 等于把用户往
// 覆盖已有密码的路上推。
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	n, err := pg.CountUsers()
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": n > 0})
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	// This route is unauthenticated by design (first-run setup). Without a
	// same-origin/JSON check a malicious page could win the race and set the
	// admin password before the operator does (login CSRF / pre-hijack).
	if !requireBrowserOrigin(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	n, err := pg.CountUsers()
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if n > 0 {
		writeErr(w, 403, "密码已设置")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "密码不能为空")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" {
		username = "ARTEX"
	}
	if !validUsername(username) {
		writeErr(w, 400, "用户名格式无效")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	// Only-first guarantee: the insert runs under a table lock and re-checks
	// the count inside the transaction (bcrypt above takes long enough that a
	// concurrent init could otherwise win the race).
	u, err := pg.CreateFirstAdmin(username, "Administrator", string(hash))
	if errors.Is(err, db.ErrAlreadyInitialized) {
		writeErr(w, 403, "密码已设置")
		return
	}
	if err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	tok, err := signJWTForUser(s.jwtKey, u)
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	setAuthCookies(w, r, tok)
	// The token is delivered only as an HttpOnly cookie: it must never appear
	// in a browser-readable body (see Phase 1 of the security closure).
	writeJSON(w, 200, map[string]any{"ok": true})
	s.writeAudit(r, u.Username, u.Role, http.StatusOK)
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	if !requireBrowserOrigin(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	claims, ok := parseJWT(extractToken(r), s.jwtKey)
	if !ok {
		writeErr(w, 401, "未授权")
		return
	}
	username := strings.TrimSpace(claims.Subject)
	if username == "" {
		username = "ARTEX"
	}
	u, err := pg.GetUserByUsername(username)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if u == nil || u.Disabled || tokenRevokedFor(claims, u) {
		writeErr(w, 401, "用户不存在或已停用")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "新密码不能为空")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.OldPassword)); err != nil {
		s.writeAudit(r, u.Username, u.Role, http.StatusUnauthorized)
		writeErr(w, 401, "当前密码错误")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	// Compare-and-swap so a concurrent password change cannot be silently
	// overwritten by a check-then-write race.
	newVersion, swapped, err := pg.SetUserOwnPassword(u.ID, u.PasswordHash, string(newHash))
	if err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	if !swapped {
		s.writeAudit(r, u.Username, u.Role, http.StatusConflict)
		writeErr(w, 409, "密码已被并发修改，请重新登录")
		return
	}
	// The change revoked every other session; re-issue this one at the new
	// version so the user who just proved the old password stays logged in.
	u.TokenVersion = newVersion
	if tok, err := signJWTForUser(s.jwtKey, u); err == nil {
		setAuthCookies(w, r, tok)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
	s.writeAudit(r, u.Username, u.Role, http.StatusOK)
}

// GET /api/auth/me — the authenticated principal. /api/auth/* is exempt from
// requireAuth, so this validates the token itself (read-only, no CSRF gate
// needed for a GET).
func (s *Server) authMe(w http.ResponseWriter, r *http.Request) {
	claims, ok := parseJWT(extractToken(r), s.jwtKey)
	if !ok {
		writeErr(w, 401, "未授权")
		return
	}
	username := strings.TrimSpace(claims.Subject)
	if username == "" {
		username = "ARTEX"
	}
	role := strings.TrimSpace(claims.Role)
	display := ""
	if s.m != nil && s.m.pg != nil {
		u, err := resolveAuthAccount(s.m.pg, username, claims)
		if errors.Is(err, errAccountBlocked) {
			writeErr(w, 401, "用户不存在或已停用")
			return
		}
		if err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		if u != nil {
			username, role, display = u.Username, u.Role, u.DisplayName
		}
	}
	if role == "" {
		role = db.RoleViewer
	}
	writeJSON(w, 200, map[string]any{
		"username":     username,
		"role":         role,
		"display_name": display,
	})
}

// POST /api/auth/login — validates username/password and sets the session
// cookies. Login CSRF is a real attack (an attacker forcing the victim's
// browser to log in as the attacker to capture subsequent actions), so this
// route carries the same browser-origin gate as the rest of the auth surface.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	if !requireBrowserOrigin(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	key := loginClientKey(r)
	if remain, blocked := s.loginBlocked(key); blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(remain.Seconds())+1))
		writeErr(w, http.StatusTooManyRequests, "尝试次数过多，请稍后再试")
		return
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" {
		username = "ARTEX"
	}
	// Per-account bucket: rotating source IPs does not reset the count for
	// one targeted account. A request from the account's last known-good
	// login IP bypasses this bucket (the per-IP bucket above still applies),
	// so an attacker elsewhere cannot lock the owner out of their own
	// account — the classic account-lockout DoS.
	if remain, blocked := s.accountLoginBlocked(username, key); blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(remain.Seconds())+1))
		writeErr(w, http.StatusTooManyRequests, "尝试次数过多，请稍后再试")
		return
	}
	u, err := pg.GetUserByUsername(username)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if u == nil {
		// Compare against a dummy hash so an unknown username takes the same
		// time as a wrong password and does not confirm which accounts exist.
		_ = bcrypt.CompareHashAndPassword(dummyPasswordHash, []byte(req.Password))
		s.recordLoginFailure(key)
		s.recordAccountLoginFailure(username)
		s.writeAudit(r, username, "", http.StatusUnauthorized)
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	if u.Disabled {
		// Indistinguishable from a wrong password (dummy bcrypt + generic
		// 401 + failure counting): a distinct "disabled" answer is an
		// account-enumeration oracle.
		_ = bcrypt.CompareHashAndPassword(dummyPasswordHash, []byte(req.Password))
		s.recordLoginFailure(key)
		s.recordAccountLoginFailure(username)
		s.writeAudit(r, u.Username, u.Role, http.StatusUnauthorized)
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Password)); err != nil {
		s.recordLoginFailure(key)
		s.recordAccountLoginFailure(username)
		s.writeAudit(r, u.Username, u.Role, http.StatusUnauthorized)
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	s.clearLoginFailures(key)
	s.clearAccountLoginFailures(username, key)
	_ = pg.TouchUserLogin(u.ID)
	tok, err := signJWTForUser(s.jwtKey, u)
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	setAuthCookies(w, r, tok)
	// Browser response carries no token: the session is the HttpOnly cookie.
	// (Non-browser clients must authenticate with Bearer; there is deliberately
	// no second endpoint that hands out tokens over JSON.)
	writeJSON(w, 200, map[string]any{"ok": true})
	s.writeAudit(r, u.Username, u.Role, http.StatusOK)
}

// ---------- unauthenticated / state-changing route hardening ----------

// requireBrowserOrigin is the CSRF gate for state-changing routes that cannot
// rely on the JWT middleware: /api/auth/init, /api/auth/login and
// /api/auth/logout. Being exempt from the JWT check does not exempt a route
// from origin protection — login CSRF and logout CSRF are real attacks.
//
// The policy is identical to cookieUseAllowed: fetch metadata is authoritative
// when present (only "same-origin" passes), otherwise an Origin header must
// match this API exactly on scheme+host+port, or be on the explicit
// ARTEX_AUTH_ORIGINS allowlist. Missing evidence fails closed. Requests that
// authenticate with Authorization: Bearer are not subject to this check,
// because a bearer credential cannot be attached ambiently by a browser.
//
// It also enforces a JSON content type when one is sent: an HTML form can only
// produce urlencoded/multipart/text-plain bodies, so this blocks the classic
// form-POST variant outright. Non-browser clients that send no Content-Type
// (and no Origin/forged metadata) are rejected too — they must use Bearer.
func requireBrowserOrigin(w http.ResponseWriter, r *http.Request) bool {
	if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
		mt := strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
		if mt != "application/json" {
			writeErr(w, 415, "Content-Type 必须为 application/json")
			return false
		}
	}
	// Bearer-authenticated callers are not browser requests: skip the browser
	// evidence requirement for them.
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		return true
	}
	if !cookieUseAllowed(r) {
		writeErr(w, 403, "跨站请求被拒绝")
		return false
	}
	return true
}

const (
	loginMaxFailures = 5
	loginLockout     = 30 * time.Second
)

type loginAttempt struct {
	count    int
	until    time.Time
	lockouts int       // consecutive lockouts (account bucket backoff)
	lastFail time.Time // last recorded failure (account bucket window)
}

func loginClientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host == "" {
		return r.RemoteAddr
	}
	// Behind a reverse proxy on this same machine every request shares the
	// loopback peer address, which would turn the per-key lockout into a
	// platform-wide DoS (one attacker locks everyone out). When - and only
	// when - the direct peer is loopback, account the lockout to the closest
	// X-Forwarded-For hop: the rightmost entry is the one the local proxy
	// appended, so a client cannot forge it. A direct remote client never has
	// a loopback peer and therefore cannot spoof its key through the header.
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			last := strings.TrimSpace(parts[len(parts)-1])
			if net.ParseIP(last) != nil {
				return last
			}
		}
	}
	return host
}

// loginBlocked reports whether key is inside an active lockout window.
func (s *Server) loginBlocked(key string) (time.Duration, bool) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	a, ok := s.authFails[key]
	if !ok || a.until.IsZero() {
		return 0, false
	}
	if remain := time.Until(a.until); remain > 0 {
		return remain, true
	}
	delete(s.authFails, key)
	return 0, false
}

// recordLoginFailure counts one failed attempt and opens a lockout once the
// threshold is reached. Expired windows restart from zero.
func (s *Server) recordLoginFailure(key string) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.authFails == nil {
		s.authFails = make(map[string]loginAttempt)
	}
	a := s.authFails[key]
	if !a.until.IsZero() && !time.Now().Before(a.until) {
		a = loginAttempt{}
	}
	a.count++
	if a.count >= loginMaxFailures {
		a.until = time.Now().Add(loginLockout)
	}
	s.authFails[key] = a
	if len(s.authFails) > 4096 {
		now := time.Now()
		for k, v := range s.authFails {
			if !v.until.IsZero() && now.After(v.until) {
				delete(s.authFails, k)
			}
		}
	}
}

func (s *Server) clearLoginFailures(key string) {
	s.authMu.Lock()
	delete(s.authFails, key)
	s.authMu.Unlock()
}

// Per-account login throttling. The per-IP bucket alone is defeated by
// rotating source addresses against one account (the admin username is
// guessable), so failures also count against the account name itself,
// from any source. Design choices against the lockout-DoS this creates:
//
//   - Higher threshold than per-IP (10 vs 5) and a short first lockout
//     (60s), doubling per consecutive lockout up to 10 minutes: a distributed
//     guessing run slows to a crawl, while a fat-fingered owner waits a
//     minute, not an hour.
//   - Attempts during a lockout are rejected without extending it, so the
//     window always ends on schedule.
//   - The account's last known-good login IP bypasses the account bucket
//     (never the per-IP one): an attacker on other addresses cannot keep
//     the owner locked out from the address they normally log in from. If
//     the owner's address changes mid-attack they wait out at most the
//     current window.
//   - Any successful login resets the bucket and re-anchors the known-good
//     IP. State is in-memory: a restart clears it, which is acceptable for
//     a throttle (the per-IP floor and bcrypt cost remain).
const (
	accountLoginMaxFailures = 10
	accountLoginBaseLockout = 60 * time.Second
	accountLoginMaxLockout  = 10 * time.Minute
	accountLoginWindow      = 15 * time.Minute
)

func accountLoginKey(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}

// accountLoginBlocked reports whether username is inside an account lockout
// window for a request from clientKey.
func (s *Server) accountLoginBlocked(username, clientKey string) (time.Duration, bool) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	k := accountLoginKey(username)
	if good, ok := s.accountGoodIPs[k]; ok && good == clientKey {
		return 0, false
	}
	a, ok := s.accountFails[k]
	if !ok || a.until.IsZero() {
		return 0, false
	}
	if remain := time.Until(a.until); remain > 0 {
		return remain, true
	}
	// Window over: keep count/lockouts for backoff until the failure window
	// itself goes quiet (see recordAccountLoginFailure).
	a.until = time.Time{}
	s.accountFails[k] = a
	return 0, false
}

// recordAccountLoginFailure counts one failed attempt against the account
// and opens a progressively longer lockout at the threshold.
func (s *Server) recordAccountLoginFailure(username string) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.accountFails == nil {
		s.accountFails = make(map[string]loginAttempt)
	}
	k := accountLoginKey(username)
	now := time.Now()
	a := s.accountFails[k]
	if !a.lastFail.IsZero() && now.Sub(a.lastFail) > accountLoginWindow {
		a = loginAttempt{} // quiet window: forget history and backoff
	}
	a.count++
	a.lastFail = now
	if a.count >= accountLoginMaxFailures {
		a.lockouts++
		d := accountLoginBaseLockout << (a.lockouts - 1)
		if d > accountLoginMaxLockout || d <= 0 {
			d = accountLoginMaxLockout
		}
		a.until = now.Add(d)
		a.count = 0
	}
	s.accountFails[k] = a
	if len(s.accountFails) > 4096 {
		for key, v := range s.accountFails {
			if now.Sub(v.lastFail) > accountLoginWindow {
				delete(s.accountFails, key)
			}
		}
	}
}

// clearAccountLoginFailures resets the account bucket after a successful
// login and anchors clientKey as the account's known-good address.
func (s *Server) clearAccountLoginFailures(username, clientKey string) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	k := accountLoginKey(username)
	delete(s.accountFails, k)
	if s.accountGoodIPs == nil {
		s.accountGoodIPs = make(map[string]string)
	}
	s.accountGoodIPs[k] = clientKey
}
