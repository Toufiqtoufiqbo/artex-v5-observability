package server

import (
	"crypto/rand"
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

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	jwtKeyFilename = "jwt.key"
	authPassKey    = "auth.password_hash"
	jwtTTL         = 7 * 24 * time.Hour
	keyChars       = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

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

// signJWT issues a 7-day HS256 token for user ARTEX.
func signJWT(key []byte) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "ARTEX",
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(jwtTTL)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}).SignedString(key)
}

// verifyJWT returns true when tokenStr is a valid, non-expired HS256 token.
func verifyJWT(tokenStr string, key []byte) bool {
	t, err := jwt.Parse(tokenStr, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	}, jwt.WithValidMethods([]string{"HS256"})) // pin HS256; reject alg confusion / none
	return err == nil && t.Valid
}

// extractToken reads the JWT from Authorization: Bearer (API clients), from the
// HttpOnly session cookie, or from ?token= on safe methods. EventSource cannot
// set a header, so SSE (a GET) may use the query form; no state-changing request
// may authenticate from ambient cookie/URL credentials unless the browser
// proves it is same-origin (VIII.6.3 F-E2/N1 hardening, extended for the
// HttpOnly cookie login).
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	safe := r.Method == http.MethodGet || r.Method == http.MethodHead
	if c, err := r.Cookie(authCookieName); err == nil && c.Value != "" && (safe || cookieUseAllowed(r)) {
		return c.Value
	}
	if safe {
		return r.URL.Query().Get("token")
	}
	return ""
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
// authenticate from the ambient cookie. SameSite=Lax already stops browsers
// from attaching it to cross-site POSTs; this rejects anything that still
// declares itself cross-site and pins a present Origin to this host.
func cookieUseAllowed(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		return false
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		return originAllowedForHost(origin, r.Host)
	}
	return true
}

// requestIsHTTPS reports whether the effective scheme is https, including
// behind a TLS-terminating reverse proxy.
func requestIsHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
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
	clearAuthCookies(w)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// requireAuth wraps h with JWT validation.
// /api/auth/* and /api/health are exempt.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" {
			h.ServeHTTP(w, r)
			return
		}
		tok := extractToken(r)
		if tok == "" {
			writeErr(w, 401, "未授权")
			return
		}
		if !verifyJWT(tok, s.jwtKey) {
			writeErr(w, 401, "token 无效或已过期")
			return
		}
		h.ServeHTTP(w, r)
	})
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
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": hash != ""})
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	// This route is unauthenticated by design (first-run setup). Without a
	// same-origin/JSON check a malicious page could win the race and set the
	// admin password before the operator does (login CSRF / pre-hijack).
	if !requireSameOriginJSON(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if existing != "" {
		writeErr(w, 403, "密码已设置")
		return
	}
	var req struct {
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
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	// 用 INSERT ... ON CONFLICT DO NOTHING 而不是 upsert：上面那次 GetSetting 只是
	// 快速失败路径，真正"仅首次可设"的保证落在主键约束上。bcrypt 要跑几十毫秒，
	// 这期间别的请求完全可能先把密码设好，而读检查本身也可能因故障而失效。
	inserted, err := pg.InsertSettingIfAbsent(authPassKey, string(hash))
	if err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	if !inserted {
		writeErr(w, 403, "密码已设置")
		return
	}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	setAuthCookies(w, r, tok)
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !verifyJWT(extractToken(r), s.jwtKey) {
		writeErr(w, 401, "未授权")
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
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "密码未初始化，请先设置密码")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); err != nil {
		writeErr(w, 401, "当前密码错误")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	if err := pg.SetSetting(authPassKey, string(newHash)); err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/login — validates username/password and returns a JWT.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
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
	if req.Username != "ARTEX" {
		s.recordLoginFailure(key)
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "密码未初始化，请先设置密码")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
		s.recordLoginFailure(key)
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	s.clearLoginFailures(key)
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	setAuthCookies(w, r, tok)
	writeJSON(w, 200, map[string]any{"token": tok})
}

// ---------- unauthenticated-route hardening ----------

// requireSameOriginJSON defends unauthenticated state-changing endpoints from
// browser CSRF. HTML forms can only send urlencoded/multipart/text-plain bodies,
// so requiring JSON blocks them outright; Origin and Sec-Fetch-Site catch the
// fetch()-based variant. Non-browser clients that send no Content-Type stay
// supported. Loopback origins are tolerated for local dev (different port).
func requireSameOriginJSON(w http.ResponseWriter, r *http.Request) bool {
	if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
		mt := strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
		if mt != "application/json" {
			writeErr(w, 415, "Content-Type 必须为 application/json")
			return false
		}
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		writeErr(w, 403, "跨站请求被拒绝")
		return false
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if !originAllowedForHost(origin, r.Host) {
			writeErr(w, 403, "跨站请求被拒绝")
			return false
		}
	}
	return true
}

func originAllowedForHost(origin, reqHost string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, reqHost) {
		return true
	}
	switch strings.ToLower(u.Hostname()) {
	case "127.0.0.1", "localhost", "::1":
		return true
	}
	return false
}

const (
	loginMaxFailures = 5
	loginLockout     = 30 * time.Second
)

type loginAttempt struct {
	count int
	until time.Time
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
