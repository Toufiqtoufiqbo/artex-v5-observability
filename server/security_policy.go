package server

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Operator-controlled egress/destination policy for the two server-side
// features that hold credentials: custom-tool HTTP dry runs and remote MCP
// connections. None of these knobs are writable through the API — a user who
// can edit a tool row must not be able to turn a saved API key into an SSRF
// against cloud metadata or loopback services.

const (
	envCustomToolHTTPTestHosts = "ARTEX_CUSTOM_TOOL_HTTP_TEST_HOSTS"
	envMCPAllowedHosts         = "ARTEX_MCP_ALLOWED_HOSTS"
	envMCPInsecureHosts        = "ARTEX_MCP_INSECURE_HOSTS"

	// mcpEnvMask is what GET /api/mcp returns for an env/header value. It is
	// also accepted on write as "keep the stored value" so the edit form can
	// round-trip without clobbering a secret it never saw.
	mcpEnvMask = "********"
)

// sanitizeHTTPTestBody strips control characters (terminal/JSON escape tricks)
// and caps the bytes returned by an HTTP dry run.
func sanitizeHTTPTestBody(body string, max int) string {
	clean := strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r < ' ' || r == 0x7f:
			return ' '
		default:
			return r
		}
	}, body)
	if max > 0 && len(clean) > max {
		return clean[:max] + "\n…(已截断)"
	}
	return clean
}

func operatorHostList(name string) []string {
	var out []string
	for _, part := range strings.Split(os.Getenv(name), ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, strings.ToLower(s))
		}
	}
	return out
}

var forbiddenPolicyPrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("192.0.0.192/32"),
}

func policyIPForbidden(ip netip.Addr) bool {
	a := ip.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsPrivate() {
		return true
	}
	for _, p := range forbiddenPolicyPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// policyHostParts parses an operator-controlled URL without ever echoing its
// userinfo (credentials in URLs are rejected outright).
func policyHostParts(raw string) (host, port, scheme string, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", "", "", err
	}
	scheme = strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", "", fmt.Errorf("unsupported scheme %q", scheme)
	}
	if u.User != nil {
		return "", "", "", fmt.Errorf("credentials in URL are not allowed")
	}
	host = strings.ToLower(u.Hostname())
	port = u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return host, port, scheme, nil
}

func policyHostForbidden(host string) bool {
	name := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	switch name {
	case "", "localhost", "localhost.localdomain", "metadata", "metadata.google.internal",
		"instance-data", "metadata.goog", "metadata.azure.com":
		return true
	}
	if ip, err := netip.ParseAddr(name); err == nil {
		return policyIPForbidden(ip)
	}
	return false
}

func hostInOperatorList(list []string, host, port string) bool {
	for _, entry := range list {
		if entry == host || entry == net.JoinHostPort(host, port) {
			return true
		}
	}
	return false
}

// checkCustomToolHTTPTestTarget gates the HTTP dry-run endpoint. With no
// operator allowlist every dry run is denied: the request can carry the saved
// tool's headers (API keys) and must never be aimed at an arbitrary URL.
func checkCustomToolHTTPTestTarget(rawURL string) error {
	hosts := operatorHostList(envCustomToolHTTPTestHosts)
	if len(hosts) == 0 {
		return fmt.Errorf("HTTP 测试未配置允许的目标主机（%s）", envCustomToolHTTPTestHosts)
	}
	host, port, _, err := policyHostParts(rawURL)
	if err != nil || policyHostForbidden(host) {
		return fmt.Errorf("HTTP 测试目标不被允许")
	}
	if !hostInOperatorList(hosts, host, port) {
		return fmt.Errorf("HTTP 测试目标不被允许")
	}
	return nil
}

// operatorMCPInsecure derives TLS-verification bypass solely from operator
// configuration. The stored `insecure` column is never trusted: it is writable
// from the UI and from an agent tool.
func operatorMCPInsecure(m *db.MCPServer) bool {
	if m == nil || m.Transport == "stdio" {
		return false
	}
	host, port, scheme, err := policyHostParts(m.URL)
	if err != nil || scheme != "https" {
		return false
	}
	return hostInOperatorList(operatorHostList(envMCPInsecureHosts), host, port)
}

// maskedMCPServer is the API view of an MCP row. Env keys stay visible so the
// edit form can show which headers are configured, but values are replaced by
// a fixed sentinel. Args and URL get the same treatment: args routinely carry
// --api-key values (and the seeded browser MCP persists the proxy address in
// --proxy-server), and a remote URL may embed credentials or a token query
// parameter. Insecure reflects the operator's effective setting.
func maskedMCPServer(m *db.MCPServer) *db.MCPServer {
	if m == nil {
		return nil
	}
	cp := *m
	cp.Insecure = operatorMCPInsecure(m)
	cp.Args = maskMCPArgs(m.Args)
	cp.URL = maskSensitiveURL(m.URL)
	cp.Env = json.RawMessage(`{}`)
	var kv map[string]string
	if json.Unmarshal(m.Env, &kv) == nil && len(kv) > 0 {
		masked := make(map[string]string, len(kv))
		for k := range kv {
			masked[k] = mcpEnvMask
		}
		if b, err := json.Marshal(masked); err == nil {
			cp.Env = b
		}
	}
	return &cp
}

// mergeMaskedMCPEnv keeps stored values for fields the client echoed back as
// the mask sentinel. A genuinely new value overwrites the stored one.
func mergeMaskedMCPEnv(existing, incoming json.RawMessage) json.RawMessage {
	var in map[string]string
	if err := json.Unmarshal(incoming, &in); err != nil || len(in) == 0 {
		return incoming
	}
	var old map[string]string
	_ = json.Unmarshal(existing, &old)
	out := make(map[string]string, len(in))
	for k, v := range in {
		if v == mcpEnvMask {
			if stored, ok := old[k]; ok {
				out[k] = stored
			}
			continue
		}
		out[k] = v
	}
	b, err := json.Marshal(out)
	if err != nil {
		return incoming
	}
	return b
}

// maskedToolView is the API view of a tool row. An http custom tool's exec
// spec carries request headers (typically an API key or bearer token) and
// may carry proxy credentials, so — exactly like MCP env values — those
// secrets are never returned to the browser, not even to a read-only viewer
// listing tools. Header names stay visible so the edit form shows what is
// configured; mergeMaskedToolExec restores the stored values on save.
func maskedToolView(t *db.Tool) *db.Tool {
	if t == nil {
		return nil
	}
	cp := *t
	if cp.Kind == "http" {
		cp.Exec = maskedHTTPToolExec(cp.Exec)
	}
	return &cp
}

func maskedHTTPToolExec(exec json.RawMessage) json.RawMessage {
	var spec map[string]json.RawMessage
	if json.Unmarshal(exec, &spec) != nil || spec == nil {
		// Fail closed: an unparseable exec spec could still embed a secret.
		return json.RawMessage(`{}`)
	}
	if raw, ok := spec["headers"]; ok {
		var headers map[string]string
		if json.Unmarshal(raw, &headers) != nil {
			spec["headers"] = json.RawMessage(`{}`)
		} else {
			for k := range headers {
				headers[k] = mcpEnvMask
			}
			if b, err := json.Marshal(headers); err == nil {
				spec["headers"] = b
			}
		}
	}
	if raw, ok := spec["proxy"]; ok {
		var proxy string
		if json.Unmarshal(raw, &proxy) == nil && proxy != "" {
			if b, err := json.Marshal(maskProxyCredentials(proxy)); err == nil {
				spec["proxy"] = b
			}
		}
	}
	b, err := json.Marshal(spec)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}

// maskedAssetView is the API/LLM view of an asset row. The auth array holds
// target credentials (username/password/token) gathered during testing;
// those secrets are never returned to the browser or injected into a chat
// snapshot, for any role — the inventory itself is a shared surface, the
// credentials in it are not. Entry shape and usernames stay visible so the
// UI can show that credentials exist. The stored row is not mutated.
func maskedAssetView(a *db.Asset) *db.Asset {
	if a == nil {
		return nil
	}
	cp := *a
	if len(a.Auth) > 0 {
		auth := make([]map[string]any, 0, len(a.Auth))
		for _, entry := range a.Auth {
			masked := make(map[string]any, len(entry))
			for k, v := range entry {
				if isAssetAuthSecretKey(k) {
					if str, ok := v.(string); ok && str != "" {
						masked[k] = mcpEnvMask
						continue
					}
					if v != nil {
						masked[k] = mcpEnvMask
						continue
					}
				}
				masked[k] = v
			}
			auth = append(auth, masked)
		}
		cp.Auth = auth
	}
	return &cp
}

func maskedAssetViews(assets []*db.Asset) []*db.Asset {
	out := make([]*db.Asset, 0, len(assets))
	for _, a := range assets {
		out = append(out, maskedAssetView(a))
	}
	return out
}

// isAssetAuthSecretKey reports whether an auth-entry key carries a credential
// value (password/token/secret/api-key shaped), as opposed to metadata such
// as type/username/description.
func isAssetAuthSecretKey(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	for _, frag := range []string{"password", "passwd", "token", "secret", "api_key", "apikey", "credential", "private_key"} {
		if strings.Contains(lk, frag) {
			return true
		}
	}
	return lk == "key" || lk == "auth"
}

// stripMaskedAssetAuth drops auth entries echoed back with the mask sentinel
// so the sentinel is never persisted as a credential. Asset auth is
// union-merged on upsert, so dropping the echoed entry keeps the stored
// credential intact.
func stripMaskedAssetAuth(auth []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(auth))
	for _, entry := range auth {
		masked := false
		for k, v := range entry {
			if isAssetAuthSecretKey(k) {
				if str, ok := v.(string); ok && str == mcpEnvMask {
					masked = true
					break
				}
			}
		}
		if !masked {
			out = append(out, entry)
		}
	}
	return out
}

// maskProxyCredentials hides the userinfo of a proxy URL
// ("user:pass@host:port", with or without a scheme), keeping the host
// visible for the edit form.
func maskProxyCredentials(proxy string) string {
	prefix, rest := "", proxy
	if i := strings.Index(proxy, "://"); i >= 0 {
		prefix, rest = proxy[:i+3], proxy[i+3:]
	}
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return proxy
	}
	userinfo := rest[:at]
	if i := strings.Index(userinfo, ":"); i >= 0 {
		userinfo = userinfo[:i+1] + mcpEnvMask
	} else {
		userinfo = mcpEnvMask
	}
	return prefix + userinfo + rest[at:]
}

// mergeMaskedToolExec is the write-side counterpart of maskedToolView: a
// header value (or proxy credential) echoed back as the mask sentinel keeps
// the stored secret, a genuinely new value overwrites it, and a mask with
// no stored counterpart is dropped so the sentinel itself is never stored
// as a credential. Non-http exec specs have no headers/proxy keys and pass
// through unchanged.
func mergeMaskedToolExec(existing, incoming json.RawMessage) json.RawMessage {
	var in map[string]json.RawMessage
	if json.Unmarshal(incoming, &in) != nil || in == nil {
		return incoming
	}
	var old map[string]json.RawMessage
	_ = json.Unmarshal(existing, &old)
	changed := false
	if raw, ok := in["headers"]; ok {
		var headers map[string]string
		if json.Unmarshal(raw, &headers) == nil {
			var oldHeaders map[string]string
			if old != nil {
				_ = json.Unmarshal(old["headers"], &oldHeaders)
			}
			for k, v := range headers {
				if v != mcpEnvMask {
					continue
				}
				changed = true
				if stored, ok := oldHeaders[k]; ok {
					headers[k] = stored
				} else {
					delete(headers, k)
				}
			}
			if changed {
				if b, err := json.Marshal(headers); err == nil {
					in["headers"] = b
				}
			}
		}
	}
	if raw, ok := in["proxy"]; ok {
		var proxy string
		if json.Unmarshal(raw, &proxy) == nil && strings.Contains(proxy, mcpEnvMask) {
			changed = true
			restored := ""
			if old != nil {
				_ = json.Unmarshal(old["proxy"], &restored)
			}
			if b, err := json.Marshal(restored); err == nil {
				in["proxy"] = b
			}
		}
	}
	if !changed {
		return incoming
	}
	b, err := json.Marshal(in)
	if err != nil {
		return incoming
	}
	return b
}

// ---- proxy / URL / MCP-args secret masking (sibling leaks of /api/tools) ----
//
// Proxy URLs are documented to carry optional user:pass credentials, yet they
// were returned raw by GET /api/settings, /api/llm, /api/llm/profiles and
// /api/traffic — all readable by a viewer. The mask/merge pair below follows
// the MCP-env pattern: reads show the sentinel, a save that echoes the
// sentinel keeps the stored secret, a genuinely new value overwrites it, and
// a sentinel with no stored counterpart is dropped so it is never persisted
// as a credential.

// splitURLUserinfo splits "scheme://userinfo@rest" (scheme optional) into its
// parts. ok=false when there is no userinfo.
func splitURLUserinfo(raw string) (prefix, userinfo, rest string, ok bool) {
	rest = raw
	if i := strings.Index(raw, "://"); i >= 0 {
		prefix, rest = raw[:i+3], raw[i+3:]
	}
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return "", "", "", false
	}
	// An "@" in the path/query is not userinfo.
	if slash := strings.IndexAny(rest, "/?#"); slash >= 0 && slash < at {
		return "", "", "", false
	}
	return prefix, rest[:at], rest[at:], true
}

// mergeMaskedProxy is the write-side counterpart of maskProxyCredentials.
func mergeMaskedProxy(existing, incoming string) string {
	if !strings.Contains(incoming, mcpEnvMask) {
		return incoming
	}
	if incoming == maskProxyCredentials(existing) {
		return existing
	}
	prefix, userinfo, rest, ok := splitURLUserinfo(incoming)
	if !ok {
		// Mask somewhere unexpected: keep the stored value rather than
		// persisting the sentinel.
		return existing
	}
	_, oldUserinfo, _, oldOK := splitURLUserinfo(existing)
	switch {
	case userinfo == mcpEnvMask:
		if !oldOK {
			return prefix + strings.TrimPrefix(rest, "@")
		}
		return prefix + oldUserinfo + rest
	case strings.HasSuffix(userinfo, ":"+mcpEnvMask):
		user := strings.TrimSuffix(userinfo, ":"+mcpEnvMask)
		if oldOK {
			if i := strings.Index(oldUserinfo, ":"); i >= 0 {
				return prefix + user + ":" + oldUserinfo[i+1:] + rest
			}
		}
		return prefix + user + rest
	default:
		return existing
	}
}

// sensitiveQueryKey reports whether a URL query parameter name looks like it
// carries a credential.
func sensitiveQueryKey(key string) bool {
	k := strings.ToLower(key)
	for _, marker := range []string{"api_key", "apikey", "api-key", "token", "secret", "password", "passwd", "auth", "credential"} {
		if strings.Contains(k, marker) {
			return true
		}
	}
	return k == "key"
}

// maskSensitiveURL hides URL userinfo credentials and sensitive query values,
// keeping scheme/host/path and parameter names visible for the edit form.
func maskSensitiveURL(raw string) string {
	out := maskProxyCredentials(raw)
	q := strings.Index(out, "?")
	if q < 0 {
		return out
	}
	base, query := out[:q], out[q+1:]
	frag := ""
	if i := strings.Index(query, "#"); i >= 0 {
		query, frag = query[:i], query[i:]
	}
	pairs := strings.Split(query, "&")
	for i, pair := range pairs {
		k, v, hasEq := strings.Cut(pair, "=")
		if hasEq && v != "" && sensitiveQueryKey(k) {
			pairs[i] = k + "=" + mcpEnvMask
		}
	}
	return base + "?" + strings.Join(pairs, "&") + frag
}

// mergeMaskedURL is the write-side counterpart of maskSensitiveURL: masked
// query values are restored by parameter name from the stored URL, masked
// userinfo via mergeMaskedProxy.
func mergeMaskedURL(existing, incoming string) string {
	if !strings.Contains(incoming, mcpEnvMask) {
		return incoming
	}
	if incoming == maskSensitiveURL(existing) {
		return existing
	}
	out := incoming
	if q := strings.Index(out, "?"); q >= 0 {
		base, query := out[:q], out[q+1:]
		frag := ""
		if i := strings.Index(query, "#"); i >= 0 {
			query, frag = query[:i], query[i:]
		}
		stored := map[string]string{}
		if eq := strings.Index(existing, "?"); eq >= 0 {
			for _, pair := range strings.Split(existing[eq+1:], "&") {
				if k, v, hasEq := strings.Cut(pair, "="); hasEq {
					stored[k] = strings.SplitN(v, "#", 2)[0]
				}
			}
		}
		pairs := []string{}
		for _, pair := range strings.Split(query, "&") {
			k, v, hasEq := strings.Cut(pair, "=")
			if hasEq && v == mcpEnvMask && sensitiveQueryKey(k) {
				if sv, ok := stored[k]; ok {
					pairs = append(pairs, k+"="+sv)
				}
				continue // no stored counterpart: drop, never persist sentinel
			}
			pairs = append(pairs, pair)
		}
		out = base
		if len(pairs) > 0 {
			out += "?" + strings.Join(pairs, "&")
		}
		out += frag
	}
	return mergeMaskedProxy(existing, out)
}

// sensitiveArgName reports whether a CLI flag / env-style key name looks like
// it carries a credential (--api-key, --token, FOO_SECRET, ...).
func sensitiveArgName(name string) bool {
	n := strings.ToLower(strings.TrimLeft(name, "-"))
	for _, marker := range []string{"api-key", "apikey", "api_key", "token", "secret", "password", "passwd", "credential", "private-key", "auth"} {
		if strings.Contains(n, marker) {
			return true
		}
	}
	return strings.HasSuffix(n, "_key") || n == "key"
}

// maskArgSlice masks credential-bearing values in an MCP stdio args list:
// --flag=value and --flag value for sensitive flags, KEY=value env style,
// "Header: value" pairs, and credentials embedded in any URL argument
// (e.g. --proxy-server http://user:pass@host).
func maskArgSlice(args []string) []string {
	out := make([]string, len(args))
	maskNext := false
	for i, arg := range args {
		switch {
		case maskNext:
			out[i] = mcpEnvMask
			maskNext = false
		case strings.HasPrefix(arg, "-"):
			name, value, hasEq := strings.Cut(arg, "=")
			switch {
			case hasEq && sensitiveArgName(name):
				out[i] = name + "=" + mcpEnvMask
			case hasEq && strings.Contains(value, "://"):
				out[i] = name + "=" + maskSensitiveURL(value)
			case !hasEq && sensitiveArgName(name):
				out[i] = arg
				maskNext = true
			default:
				out[i] = arg
			}
		default:
			if k, _, hasEq := strings.Cut(arg, "="); hasEq && sensitiveArgName(k) && !strings.Contains(k, " ") {
				out[i] = k + "=" + mcpEnvMask
			} else if name, _, hasColon := strings.Cut(arg, ":"); hasColon && sensitiveArgName(strings.TrimSpace(name)) && !strings.Contains(arg, "://") {
				out[i] = name + ": " + mcpEnvMask
			} else if strings.Contains(arg, "://") {
				out[i] = maskSensitiveURL(arg)
			} else {
				out[i] = arg
			}
		}
	}
	return out
}

// maskMCPArgs is maskArgSlice over the JSON-encoded args column. An
// unparseable args value fails closed to an empty list.
func maskMCPArgs(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	var args []string
	if json.Unmarshal(raw, &args) != nil {
		return json.RawMessage(`[]`)
	}
	b, err := json.Marshal(maskArgSlice(args))
	if err != nil {
		return json.RawMessage(`[]`)
	}
	return b
}

// mergeMaskedMCPArgs restores stored secrets for args echoed back masked
// (matched by position against the masked form of the stored args). A masked
// arg with no stored counterpart is dropped so the sentinel is never stored.
func mergeMaskedMCPArgs(existing, incoming json.RawMessage) json.RawMessage {
	var in []string
	if json.Unmarshal(incoming, &in) != nil {
		return incoming
	}
	var old []string
	_ = json.Unmarshal(existing, &old)
	maskedOld := maskArgSlice(old)
	out := make([]string, 0, len(in))
	changed := false
	for i, arg := range in {
		if !strings.Contains(arg, mcpEnvMask) {
			out = append(out, arg)
			continue
		}
		changed = true
		if i < len(old) && arg == maskedOld[i] {
			out = append(out, old[i])
		}
		// else: drop — a sentinel must never be persisted as a credential.
	}
	if !changed {
		return incoming
	}
	b, err := json.Marshal(out)
	if err != nil {
		return incoming
	}
	return b
}
