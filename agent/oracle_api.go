package agent

// oracle_api.go — the benchmark-facing bridge to the Probe oracles.
//
// The Probe tool (tools_probe.go) is the agent's production entry point: it
// takes a JSON argument blob, enforces target scope through doHTTP and returns a
// text verdict. The benchmark package needs the same measurements without
// reshaping the Probe schema or duplicating any oracle logic. RunOracle is that
// bridge: it validates a typed spec, temporarily authorises exactly the target
// host(s) the caller named, dispatches to the *existing* unexported oracle
// functions via runProbe, and reports the computed verdict.
//
// It exists for benchmarking. Production code should keep using the Probe tool,
// where the target scope comes from the task and is never widened by a tool
// argument.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// oracleKinds is the single source of truth for the Probe oracle enum. The
// Probe tool schema and the exported helpers below both read it, so an oracle
// cannot be advertised to the agent without also being callable by the
// benchmark (and vice versa).
var oracleKinds = []string{
	"sqli_boolean", "sqli_time", "xss_reflect", "xss_stored", "ssti_eval",
	"path_traversal", "open_redirect", "cors_origin", "header_injection",
	"command_injection", "graphql_introspection", "nosqli_boolean",
	"xxe_canary", "ssrf_canary", "jndi_canary", "ldap_injection",
}

// OracleKinds returns the supported oracle kinds. The slice is a copy; callers
// may sort or modify it freely.
func OracleKinds() []string {
	return append([]string(nil), oracleKinds...)
}

// IsKnownOracleKind reports whether kind is one of the Probe oracles (the
// oracleKinds enum above). The match is exact (surrounding whitespace is
// ignored) because the Probe dispatch is exact too; guessing is not accepted.
func IsKnownOracleKind(kind string) bool {
	kind = strings.TrimSpace(kind)
	for _, k := range oracleKinds {
		if kind == k {
			return true
		}
	}
	return false
}

// OracleSpec describes one oracle measurement. It mirrors the Probe tool's
// inputs but is typed and does not require the caller to know the JSON schema.
type OracleSpec struct {
	Kind       string
	URL        string
	Param      string
	Method     string            // GET (default) or POST
	ReadURL    string            // xss_stored: endpoint that renders the stored value
	BodyFormat string            // form (default) or json (POST only)
	Extra      map[string]string // other parameters sent unchanged
	Headers    map[string]string // extra request headers
	Timeout    time.Duration     // per-request timeout; 0 = 30s, capped at 60s
	Insecure   bool              // skip TLS verification
}

// OracleResult is the computed outcome. Output is the oracle's full text
// verdict plus the measurements that produced it; Confirmed is derived from the
// "VERDICT: CONFIRMED" line and never inferred by the caller.
type OracleResult struct {
	Kind      string
	Confirmed bool
	Output    string
}

const (
	// oracleMaxRequestTimeout bounds one HTTP request made by an oracle.
	oracleMaxRequestTimeout = 60 * time.Second
	// oracleMaxRunTimeout bounds the whole oracle (an SQLi run makes dozens of
	// requests), so a slow or hanging target cannot hold the benchmark forever.
	oracleMaxRunTimeout = 5 * time.Minute
)

// oracleRunMu serialises RunOracle calls while the process-wide legacy scope
// store is temporarily narrowed to the suite-declared host(s). The benchmark
// runs cases sequentially; the mutex makes that a guarantee rather than an
// assumption if a caller ever parallelises.
var oracleRunMu sync.Mutex

// RunOracle executes one Probe oracle against spec and returns its verdict.
//
// The spec's URL (and ReadURL) is the authorization for this measurement: the
// benchmark suite is a list of explicitly authorised targets. RunOracle saves
// the current legacy scope, seeds exactly those hosts, runs the oracle and
// restores the previous scope. Unknown kinds are rejected before any request.
func RunOracle(ctx context.Context, spec OracleSpec) (OracleResult, error) {
	kind := strings.TrimSpace(spec.Kind)
	if !IsKnownOracleKind(kind) {
		return OracleResult{}, fmt.Errorf("agent: unknown oracle kind %q (see OracleKinds)", kind)
	}
	if strings.TrimSpace(spec.URL) == "" {
		return OracleResult{}, fmt.Errorf("agent: oracle %s requires a URL", kind)
	}
	if strings.TrimSpace(spec.Param) == "" {
		return OracleResult{}, fmt.Errorf("agent: oracle %s requires a parameter name", kind)
	}

	reqTimeout := spec.Timeout
	if reqTimeout <= 0 {
		reqTimeout = probeDefaultTimeout
	}
	if reqTimeout > oracleMaxRequestTimeout {
		reqTimeout = oracleMaxRequestTimeout
	}

	// A whole oracle sends several requests (the SQLi truth table sends dozens).
	// Bound the run relative to the per-request timeout, then hard-cap it.
	runTimeout := reqTimeout * 20
	if runTimeout < 10*time.Second {
		runTimeout = 10 * time.Second
	}
	if runTimeout > oracleMaxRunTimeout {
		runTimeout = oracleMaxRunTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	args := map[string]any{
		"kind":        kind,
		"url":         spec.URL,
		"param":       spec.Param,
		"method":      spec.Method,
		"body_format": spec.BodyFormat,
		"extra":       spec.Extra,
		"headers":     spec.Headers,
		"timeout_ms":  int(reqTimeout / time.Millisecond),
		"insecure":    spec.Insecure,
	}
	if spec.ReadURL != "" {
		args["read_url"] = spec.ReadURL
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return OracleResult{}, fmt.Errorf("agent: encode oracle spec: %w", err)
	}

	entries := benchmarkScopeEntries(spec.URL, spec.ReadURL)
	oracleRunMu.Lock()
	prior, hadPrior := getScope("")
	if len(entries) > 0 {
		SetTaskScope(entries)
	}
	res, runErr := runProbe(ctx, raw)
	restoreScope("", prior, hadPrior)
	oracleRunMu.Unlock()

	out := res.Flatten()
	result := OracleResult{Kind: kind, Confirmed: strings.Contains(out, "VERDICT: CONFIRMED"), Output: out}
	if runErr != nil {
		return result, fmt.Errorf("agent: oracle %s: %w", kind, runErr)
	}
	if res.IsError {
		return result, fmt.Errorf("agent: oracle %s: %s", kind, strings.TrimSpace(out))
	}
	return result, nil
}

// restoreScope puts the legacy scope store back exactly as it was. Unlike
// setScope it preserves the "seeded" bit, so a caller that never seeded a scope
// does not accidentally leave one behind after benchmarking.
func restoreScope(key string, st taskScopeState, ok bool) {
	scopeMu.Lock()
	defer scopeMu.Unlock()
	if ok {
		scopes[key] = st
		return
	}
	delete(scopes, key)
}

// benchmarkScopeEntries derives the minimal fail-closed scope for the targets a
// single suite case names. An IP literal becomes a host route; loopback
// hostnames get the loopback routes (dialing pins them); any other hostname
// becomes a root_domain entry. Unknown/empty hosts yield no entries, and
// doHTTP then denies the request.
func benchmarkScopeEntries(rawURLs ...string) []db.TaskScope {
	seen := map[string]bool{}
	var out []db.TaskScope
	add := func(e db.TaskScope) {
		key := e.Kind + "|" + e.Domain + "|" + e.Net
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, e)
	}
	addIP := func(host string) {
		if ip := net.ParseIP(host); ip != nil {
			bits := 128
			if ip.To4() != nil {
				bits = 32
			}
			add(db.TaskScope{Kind: "ip", Net: fmt.Sprintf("%s/%d", ip.String(), bits)})
		}
	}
	for _, raw := range rawURLs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if ip := net.ParseIP(host); ip != nil {
			addIP(host)
			continue
		}
		if host == "localhost" {
			add(db.TaskScope{Kind: "ip", Net: "127.0.0.1/32"})
			add(db.TaskScope{Kind: "ip", Net: "::1/128"})
			continue
		}
		add(db.TaskScope{Kind: "root_domain", Domain: host})
	}
	return out
}
