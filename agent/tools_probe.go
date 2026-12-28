package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/html"

	actool "github.com/Autumn-27/norma/tool"
)

// ---------------------------------------------------------------------------
// Probe — differential vulnerability oracles
//
// The problem this solves: an LLM reading a page can only *guess* that a
// parameter is injectable ("it looks unsanitised"), and guessing is exactly how
// a report fills with unconfirmed findings. Each oracle here replaces the guess
// with a measurement — it sends a baseline, a true-payload and a false-payload
// (or a reflection/timing/canary test) and reports the observed difference. The
// verdict is computed in Go, not by the model.
// ---------------------------------------------------------------------------

const (
	probeDefaultTimeout = 30 * time.Second
	probeTimeThreshold  = 2500 * time.Millisecond
)

type probeTarget struct {
	URL        string
	ReadURL    string // xss_stored: separate GET endpoint that renders the stored value
	Method     string
	Param      string
	BodyFormat string // form | json
	Extra      map[string]string
	Headers    map[string]string
	Timeout    time.Duration
	Insecure   bool
}

// readBackURL returns the endpoint used to observe a stored value. When the
// caller does not supply one, re-read the write URL with the injected parameter
// removed — otherwise a GET-based writer would reflect the payload in the read
// phase and a stored-XSS verdict would be indistinguishable from reflection.
func (p probeTarget) readBackURL() string {
	if strings.TrimSpace(p.ReadURL) != "" {
		return strings.TrimSpace(p.ReadURL)
	}
	u, err := url.Parse(p.URL)
	if err != nil {
		return p.URL
	}
	q := u.Query()
	q.Del(p.Param)
	u.RawQuery = q.Encode()
	return u.String()
}

func (p probeTarget) call(value string) httpCall {
	c := httpCall{
		Method:   p.Method,
		Headers:  p.Headers,
		Timeout:  p.Timeout,
		Insecure: p.Insecure,
	}
	if p.Method == "POST" {
		if strings.EqualFold(p.BodyFormat, "json") {
			c.URL = p.URL
			c.Body = injectJSON(p.Extra, p.Param, value)
			c.ContentType = "application/json"
		} else {
			c.URL = p.URL
			c.Body = injectForm(p.Extra, p.Param, value)
			c.ContentType = "application/x-www-form-urlencoded"
		}
		return c
	}
	u, err := injectQuery(p.URL, p.Param, value)
	if err != nil {
		c.URL = p.URL
	} else {
		c.URL = u
	}
	return c
}

func bodyFingerprint(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// ProbeOracleKinds returns a copy of the canonical oracle kind list. The list
// itself lives in oracle_api.go (oracleKinds) so the Probe schema, the
// probe-coverage denominator and the benchmark bridge share one source of
// truth: an oracle cannot be advertised without also being countable.
func ProbeOracleKinds() []string {
	return OracleKinds()
}

func newProbeTool() actool.CoreTool {
	schema := obj(map[string]any{
		"kind": map[string]any{
			"type": "string",
			"enum": ProbeOracleKinds(),
			"description": "Oracle to run. sqli_boolean: true/false payload differential. sqli_time: delay-based. " +
				"xss_reflect: does the payload come back unencoded. xss_stored: write a unique marker via url/param, then re-read read_url (or url with the param removed) and require the unchanged marker to be rendered raw. " +
				"ssti_eval: does 7*7 evaluate to 49. path_traversal: does a known file leak, or does a traversal path return a reproducible canary that a benign name does not. " +
				"open_redirect: is a 3xx Location target controllable by this parameter; a canary host is injected but never requested, redirects are not followed, and it is not confused with a 200 echo. " +
				"cors_origin: is an arbitrary Origin reflected in Access-Control-Allow-Origin; a canary origin is sent but never contacted, credentialed risk requires Access-Control-Allow-Credentials:true, and a static allowlist does not confirm. " +
				"header_injection: does CRLF in a parameter create a new response header; a canary X-Artex-Injected header is injected (inert), redirects are not followed, and mere reflection does not confirm. " +
				"command_injection: can OS shell separators execute a non-destructive `echo <marker>`; only a NEW bare marker (not reflected input, not baseline) confirms; no harmful payload, no writes, no exfiltration, no chaining. " +
				"graphql_introspection: does the endpoint expose `data.__schema` to a read-only introspection query; no mutation is sent. " +
				"nosqli_boolean: NoSQL operator injection truth table; inject {\"$ne\":\"\"}/{\"$gt\":\"\"}/{\"$exists\":true}/{\"$regex\":\".*\"} vs false twins as the parameter value on a JSON body; confirm only a reproducible true-vs-false divergence not matching baseline; non-destructive. " +
				"xxe_canary: XML external entity; a local in-scope canary listener is injected as a SYSTEM entity and confirms if the target fetches it; no external exfiltration, no writes; safe XML parsers do not confirm. " +
				"ssrf_canary: server-side request forgery; a local in-scope canary URL is injected into the parameter and confirms if the target makes a server-side request to it; no external exfiltration, no writes. " +
				"jndi_canary: JNDI injection (Log4Shell-style); a local in-scope canary is injected as a `${jndi:ldap://...}` expression and confirms if the target resolves it and contacts the canary server-side; no external exfiltration, no writes; a target that treats the expression as literal text does not confirm. " +
				"ldap_injection: LDAP filter injection; a baseline plus true/false filter-break pairs (a break that broadens the match vs one that matches nothing) are sent as the parameter and only a reproducible true-vs-false divergence that also differs from baseline confirms; non-destructive, no writes; an endpoint that escapes the metacharacters does not confirm.",
		},
		"url":         str("Absolute target URL (without the parameter under test is fine)."),
		"read_url":    str("xss_stored only: endpoint that renders the stored value. Defaults to url with the injected parameter removed."),
		"param":       str("Parameter name to inject."),
		"method":      map[string]any{"type": "string", "enum": []string{"GET", "POST"}, "description": "Default GET."},
		"body_format": map[string]any{"type": "string", "enum": []string{"form", "json"}, "description": "POST body format (default form)."},
		"extra":       map[string]any{"type": "object", "description": "Other parameters to send unchanged.", "additionalProperties": map[string]any{"type": "string"}},
		"headers":     map[string]any{"type": "object", "description": "Extra request headers.", "additionalProperties": map[string]any{"type": "string"}},
		"timeout_ms":  intp("Per-request timeout in ms (default 30000)."),
		"insecure":    map[string]any{"type": "boolean", "description": "Skip TLS verification."},
	}, "kind", "url", "param")

	desc := "Run a differential vulnerability oracle against one parameter and return a computed verdict (CONFIRMED / NOT CONFIRMED) with the measurements behind it. Use it instead of guessing whether a parameter is injectable: it sends a baseline plus a true and a false payload (or a reflection/timing/canary test) and compares responses in code. When the verdict is CONFIRMED, cite its measured numbers as the finding proof."
	return writeTool("Probe", desc, schema, runProbe)
}

func runProbe(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	var a struct {
		Kind       string            `json:"kind"`
		URL        string            `json:"url"`
		ReadURL    string            `json:"read_url"`
		Param      string            `json:"param"`
		Method     string            `json:"method"`
		BodyFormat string            `json:"body_format"`
		Extra      map[string]string `json:"extra"`
		Headers    map[string]string `json:"headers"`
		TimeoutMS  int               `json:"timeout_ms"`
		Insecure   bool              `json:"insecure"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("Probe: " + err.Error()), nil
	}
	if strings.TrimSpace(a.Param) == "" || strings.TrimSpace(a.URL) == "" {
		return actool.Errorf("Probe: url and param are required"), nil
	}
	method := strings.ToUpper(strings.TrimSpace(a.Method))
	if method == "" {
		method = "GET"
	}
	if method == "POST" && a.BodyFormat == "" {
		a.BodyFormat = "form"
	}
	timeout := probeDefaultTimeout
	if a.TimeoutMS > 0 {
		timeout = time.Duration(a.TimeoutMS) * time.Millisecond
	}
	t := probeTarget{
		URL: a.URL, ReadURL: a.ReadURL, Method: method, Param: a.Param, BodyFormat: a.BodyFormat,
		Extra: a.Extra, Headers: a.Headers, Timeout: timeout, Insecure: a.Insecure,
	}

	switch a.Kind {
	case "sqli_boolean":
		return oracleSQLiBoolean(ctx, t)
	case "sqli_time":
		return oracleSQLiTime(ctx, t)
	case "xss_reflect":
		return oracleXSSReflect(ctx, t)
	case "xss_stored":
		return oracleXSSStored(ctx, t)
	case "ssti_eval":
		return oracleSSTI(ctx, t)
	case "path_traversal":
		return oracleTraversal(ctx, t)
	case "open_redirect":
		return oracleOpenRedirect(ctx, t)
	case "cors_origin":
		return oracleCORS(ctx, t)
	case "header_injection":
		return oracleHeaderInjection(ctx, t)
	case "command_injection":
		return oracleCommandInjection(ctx, t)
	case "xxe_canary":
		return oracleXXECanary(ctx, t)
	case "ssrf_canary":
		return oracleSSRFCanary(ctx, t)
	case "jndi_canary":
		return oracleJNDICanary(ctx, t)
	case "ldap_injection":
		return oracleLDAPInjection(ctx, t)
	case "nosqli_boolean":
		return oracleNoSQLiBoolean(ctx, t)
	case "graphql_introspection":
		return oracleGraphQLIntrospection(ctx, t)
	default:
		return actool.Errorf(fmt.Sprintf("Probe: unknown kind %q", a.Kind)), nil
	}
}

type observation struct {
	Status  int
	Len     int
	FP      string
	Elapsed time.Duration
	Snippet string
	Body    []byte
}

func observe(res *httpResult, err error) observation {
	if err != nil {
		return observation{Status: 0, Snippet: err.Error()}
	}
	snippet := string(res.Body)
	if len(snippet) > 160 {
		snippet = snippet[:160]
	}
	return observation{
		Status:  res.Status,
		Len:     len(res.Body),
		FP:      bodyFingerprint(res.Body),
		Elapsed: res.Elapsed,
		Snippet: strings.ReplaceAll(snippet, "\n", " "),
		Body:    res.Body,
	}
}

func runOne(ctx context.Context, t probeTarget, value string) observation {
	res, err := doHTTP(ctx, t.call(value))
	return observe(res, err)
}

// probeSQLiRepeats is the number of measurements the SQLi oracles take.
// Repeats + normalization + false-positive suppression is Phase 2's
// "repeated baseline and control measurements, response normalization,
// differential analysis, false-positive detection".
const probeSQLiRepeats = 3

func observeRepeat(ctx context.Context, t probeTarget, value string, n int) []observation {
	out := make([]observation, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, runOne(ctx, t, value))
	}
	return out
}

func normBody(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Join(strings.Fields(s), " ")
	return s
}

// normSet returns the set of distinct normalized response bodies in observations.
func normSet(os []observation) map[string]bool {
	out := map[string]bool{}
	for _, o := range os {
		if o.Status == 0 {
			continue
		}
		out[normBody(string(o.Body))] = true
	}
	return out
}

func oracleSQLiBoolean(ctx context.Context, t probeTarget) (actool.Result, error) {
	base := observeRepeat(ctx, t, "1", probeSQLiRepeats)
	baseSet := normSet(base)
	baseObs := last(base)

	type payloadPair struct{ tru, fal string }
	// Original pair first (fast path). No single payload shape is universal:
	// AND binds tighter than OR, and a trailing clause (e.g. `AND password=...`)
	// defeats `' OR '1'='1`. Comment-terminated variants are tried only if the
	// fast path does not confirm, keeping the measurement conservative.
	pairs := []payloadPair{
		{"' OR '1'='1", "' AND '1'='2"},
		{"' OR 1=1--", "' AND 1=2--"},
		{"' OR '1'='1'--", "' AND '1'='2'--"},
		{"' OR 1=1#", "' AND 1=2#"},
		{"' OR '1'='1'#", "' AND '1'='2'#"},
	}

	// FP suppression: if true runs look like baseline runs (and are also the
	// only shape — the endpoint ignores the parameter), we say NOT CONFIRMED.
	// If the true body is NOT what false bodies return, the parameter changes
	// SQL logic — signal.
	confirmed := false
	trObs, faObs := observation{}, observation{}
	truShown, falShown := pairs[0].tru, pairs[0].fal
	nTrue, nFalse := 0, 0
	nondeterministic := ""
	for i, p := range pairs {
		tr := observeRepeat(ctx, t, p.tru, probeSQLiRepeats)
		fa := observeRepeat(ctx, t, p.fal, probeSQLiRepeats)
		trueSet := normSet(tr)
		falseSet := normSet(fa)
		if i == 0 {
			trObs, faObs = last(tr), last(fa)
			nTrue, nFalse = len(trueSet), len(falseSet)
		}
		hit := false
		for tb := range trueSet {
			if _, inFalse := falseSet[tb]; !inFalse {
				if _, inBase := baseSet[tb]; !inBase {
					hit = true
				}
			}
		}
		if hit {
			// A differential is only meaningful on reproducible responses: a
			// target that varies per request (nonce/timestamp/CSRF token) or
			// echoes the offending query in an error page yields several distinct
			// true bodies, any one of which trivially "is not in the false set".
			// That used to read as CONFIRMED injection; now it cannot.
			if len(trueSet) == 1 && len(falseSet) == 1 && len(baseSet) == 1 {
				confirmed = true
				trObs, faObs = last(tr), last(fa)
				truShown, falShown = p.tru, p.fal
				nTrue, nFalse = len(trueSet), len(falseSet)
				break
			}
		}
		if nondeterministic == "" {
			switch {
			case len(trueSet) > 1:
				nondeterministic = fmt.Sprintf("true responses are not reproducible (%d distinct bodies in %d runs)", len(trueSet), probeSQLiRepeats)
			case len(falseSet) > 1:
				nondeterministic = fmt.Sprintf("false responses are not reproducible (%d distinct bodies in %d runs)", len(falseSet), probeSQLiRepeats)
			}
		}
	}
	if len(baseSet) > 1 && nondeterministic == "" {
		nondeterministic = fmt.Sprintf("baseline responses are not reproducible (%d distinct bodies in %d runs)", len(baseSet), probeSQLiRepeats)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "oracle=sqli_boolean param=%s repeats=%d\n", t.Param, probeSQLiRepeats)
	fmt.Fprintf(&b, "baseline(1):          status=%d len=%d fp=%s\n", baseObs.Status, baseObs.Len, baseObs.FP)
	fmt.Fprintf(&b, "true(%s):    status=%d len=%d fp=%s\n", truShown, trObs.Status, trObs.Len, trObs.FP)
	fmt.Fprintf(&b, "false(%s):  status=%d len=%d fp=%s\n", falShown, faObs.Status, faObs.Len, faObs.FP)
	fmt.Fprintf(&b, "distinct_responses: baseline=%d true=%d false=%d\n", len(baseSet), nTrue, nFalse)
	if trObs.Status == 0 {
		fmt.Fprintf(&b, "note: true-payload request failed: %s\n", trObs.Snippet)
	}
	if !confirmed && nondeterministic != "" {
		fmt.Fprintf(&b, "note: %s; a differential over varying responses proves nothing, so this is not reported as injection.\n", nondeterministic)
	}
	if confirmed {
		fmt.Fprintf(&b, "VERDICT: CONFIRMED — some true response differs from every false and baseline response (SQL logic changes with this input).\n")
		fmt.Fprintf(&b, "evidence: %s param=%s baseline=%d bytes / true=%d bytes / false=%d bytes, distinct true=%d distinct false=%d\n",
			t.Method, t.Param, baseObs.Len, trObs.Len, faObs.Len, nTrue, nFalse)
	} else {
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — no true response separated from false/baseline.\n")
	}
	return actool.Text(b.String()), nil
}

func last(os []observation) observation {
	if len(os) == 0 {
		return observation{}
	}
	return os[len(os)-1]
}

func oracleSQLiTime(ctx context.Context, t probeTarget) (actool.Result, error) {
	base := runOne(ctx, t, "1")
	// The baseline is measured the same number of times as the payload: an
	// absolute "slow = injected SLEEP" threshold fires on any slow endpoint
	// (big page, cold cache, overloaded target), and on a target whose NORMAL
	// response time is already above the threshold. The verdict is therefore a
	// DIFFERENTIAL that must clear the baseline's own noise floor.
	const reps = 3
	baseObs := observeRepeat(ctx, t, "1", reps)
	base = last(baseObs)
	var minElapsed, maxBaseElapsed time.Duration
	for i, o := range baseObs {
		if i == 0 || o.Elapsed < minElapsed {
			minElapsed = o.Elapsed
		}
		if o.Elapsed > maxBaseElapsed {
			maxBaseElapsed = o.Elapsed
		}
	}
	jitter := maxBaseElapsed - minElapsed
	margin := probeTimeThreshold / 2
	if jitter*3 > margin {
		margin = jitter * 3
	}

	payloadObs := make([]observation, 0, reps)
	for i := 0; i < reps; i++ {
		payloadObs = append(payloadObs, runOne(ctx, t, "' OR SLEEP(3)-- -"))
	}

	var maxElapsed time.Duration
	for _, o := range payloadObs {
		if o.Elapsed > maxElapsed {
			maxElapsed = o.Elapsed
		}
	}
	delay := maxElapsed - minElapsed
	// Both must hold: an absolute floor (so a 3s injection on a 100ms endpoint
	// still qualifies) AND a differential above baseline noise (so a flat 3s
	// endpoint cannot confirm itself).
	confirmed := base.Status > 0 && len(payloadObs) > 0 && payloadObs[0].Status > 0 &&
		maxElapsed >= probeTimeThreshold && delay >= margin

	var b strings.Builder
	fmt.Fprintf(&b, "oracle=sqli_time param=%s baseline_status=%d\n", t.Param, base.Status)
	fmt.Fprintf(&b, "baseline(1):     status=%d elapsed=%s\n", base.Status, base.Elapsed.Round(time.Millisecond))
	for i, o := range payloadObs {
		fmt.Fprintf(&b, "SLEEP(3) payload#%d: status=%d elapsed=%s\n", i+1, o.Status, o.Elapsed.Round(time.Millisecond))
	}
	fmt.Fprintf(&b, "max_payload_elapsed=%s threshold=%s delay=%s margin=%s baseline_jitter=%s\n",
		maxElapsed.Round(time.Millisecond), probeTimeThreshold, delay.Round(time.Millisecond), margin.Round(time.Millisecond), jitter.Round(time.Millisecond))
	if !confirmed && maxElapsed >= probeTimeThreshold {
		fmt.Fprintf(&b, "note: the payload run was slow, but the baseline itself is that slow (delay %s < margin %s) — a flat wall-clock threshold is not evidence of injected SLEEP.\n",
			delay.Round(time.Millisecond), margin.Round(time.Millisecond))
	}
	if confirmed {
		fmt.Fprintf(&b, "VERDICT: CONFIRMED — a payload run added %s over baseline, consistent with injected SLEEP.\n", delay.Round(time.Millisecond))
		fmt.Fprintf(&b, "evidence: %s %s param=%s baseline=%s payload=%s\n", t.Method, t.URL, t.Param, base.Elapsed.Round(time.Millisecond), maxElapsed.Round(time.Millisecond))
	} else {
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — no delay beyond threshold.\n")
	}
	return actool.Text(b.String()), nil
}

func oracleXSSReflect(ctx context.Context, t probeTarget) (actool.Result, error) {
	marker := "artex" + fmt.Sprintf("%d", time.Now().UnixNano()%1000000)
	payload := `"><svg/onload=` + marker + `>`
	res, err := doHTTP(ctx, t.call(payload))
	if err != nil {
		return actool.Errorf("Probe xss_reflect: " + err.Error()), nil
	}
	body := string(res.Body)
	reflectedRaw := strings.Contains(body, payload)
	partialHit := strings.Contains(body, marker)
	encoded := !reflectedRaw && strings.Contains(body, htmlEscape(payload))
	// Only confirm when the raw payload comes back in an HTML-executable context.
	// Reflection into JSON / text/plain / other non-HTML is not XSS in an HTML context.
	htmlCtx := htmlExecutableContext(res.Header)
	rawHit := reflectedRaw && htmlCtx

	var b strings.Builder
	fmt.Fprintf(&b, "oracle=xss_reflect param=%s status=%d len=%d\n", t.Param, res.Status, len(res.Body))
	fmt.Fprintf(&b, "payload=%s\n", payload)
	fmt.Fprintf(&b, "raw_reflected=%t marker_present=%t html_encoded=%t html_context=%t\n", reflectedRaw, partialHit, encoded, htmlCtx)
	if rawHit {
		fmt.Fprintf(&b, "VERDICT: CONFIRMED — the payload returned unencoded, so it executes in an HTML context.\n")
		fmt.Fprintf(&b, "evidence: %s %s param=%s reflected payload=%s (status %d)\n", t.Method, t.URL, t.Param, payload, res.Status)
	} else if partialHit {
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — marker present but the JavaScript-bearing part was altered/filtered. Inspect the context before reporting.\n")
	} else {
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — payload not reflected.\n")
	}
	return actool.Text(b.String()), nil
}

// oracleXSSStored verifies STORED (persistent) XSS, not reflection. It writes a
// unique marker through the target parameter, then fetches an independent read
// endpoint (with the injected parameter removed) and requires the *unchanged*
// script-bearing payload to come back in a fresh response. The read phase uses
// the shared cookie jar, so a login or session established during probing is
// retained, but no payload is ever sent on the read request. A raw marker that
// only appears in the write response is NOT stored XSS and is rejected.
// oracleOpenRedirect verifies OPEN REDIRECT: a parameter that controls the
// redirect target. The canary destination is NEVER requested — only the
// response status and Location header are inspected, and redirects are not
// followed — so probing cannot itself contact an out-of-scope host. A verdict
// requires a 3xx response whose Location resolves to the injected canary host,
// not present in the benign baseline, and not merely echoed in a 200 body.
func oracleOpenRedirect(ctx context.Context, t probeTarget) (actool.Result, error) {
	markerHost := "artex-openredirect-canary.invalid"
	marker := "artex" + fmt.Sprintf("%d", time.Now().UnixNano()%1000000)
	canary := "https://" + markerHost + "/" + marker

	baselineLoc := ""
	if baseRes, berr := doHTTP(ctx, t.call("artex-baseline")); berr == nil && baseRes != nil {
		baselineLoc = baseRes.Header.Get("Location")
	}

	res, err := doHTTP(ctx, t.call(canary))
	if err != nil {
		return actool.Errorf("Probe open_redirect: " + err.Error()), nil
	}
	loc := strings.TrimSpace(res.Header.Get("Location"))
	status3xx := res.Status >= 300 && res.Status < 400
	hostMatch := locationHostMatches(loc, markerHost)
	notBaseline := !strings.EqualFold(loc, baselineLoc) && !locationHostMatches(baselineLoc, markerHost)
	bodyEchoOnly := !status3xx && strings.Contains(string(res.Body), canary)
	confirmed := status3xx && hostMatch && notBaseline && !bodyEchoOnly

	var b strings.Builder
	fmt.Fprintf(&b, "oracle=open_redirect param=%s status=%d\n", t.Param, res.Status)
	fmt.Fprintf(&b, "location=%s\n", loc)
	fmt.Fprintf(&b, "baseline_location=%s\n", baselineLoc)
	fmt.Fprintf(&b, "status_3xx=%t host_match=%t not_baseline=%t body_echo_only=%t\n", status3xx, hostMatch, notBaseline, bodyEchoOnly)
	if confirmed {
		fmt.Fprintf(&b, "VERDICT: CONFIRMED — injected canary is the redirect target (Location points to %s).\n", markerHost)
		fmt.Fprintf(&b, "evidence: %s %s param=%s -> HTTP/1.1 %d Location %s\n", t.Method, t.URL, t.Param, res.Status, loc)
	} else {
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — no reproducible redirect to the injected canary.\n")
	}
	return actool.Text(b.String()), nil
}

// locationHostMatches reports whether a Location value (absolute, scheme-
// relative, or backslash-mixed) resolves to exactly host. No request is made.
// schemeSlashes restores `scheme://` after backslashes are normalized to `/`.
var schemeSlashes = regexp.MustCompile(`^(https?):/{1,2}`)

func locationHostMatches(loc, host string) bool {
	loc = strings.TrimSpace(loc)
	if loc == "" || host == "" {
		return false
	}
	norm := strings.ReplaceAll(loc, "\\", "/")
	norm = schemeSlashes.ReplaceAllString(norm, `${1}://`)
	if strings.HasPrefix(norm, "//") {
		norm = "https:" + norm
	}
	u, err := url.Parse(norm)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Hostname(), host)
}

// oracleCORS verifies a CORS misconfiguration. It sends a canary Origin that
// is never contacted and requires the server to REFLECT it in
// Access-Control-Allow-Origin. Credentialed risk requires
// Access-Control-Allow-Credentials: true. A wildcard (*) alone confirms a
// misconfiguration only when paired with allow-credentials. A static allowlisted
// origin, no ACAO header, or a baseline that already matches does not confirm.
func oracleCORS(ctx context.Context, t probeTarget) (actool.Result, error) {
	canaryOrigin := "https://artex-cors-canary.invalid"

	call := t.call("artex-baseline")
	// Clone headers: never mutate the caller's header map.
	hdr := map[string]string{}
	for k, v := range t.Headers {
		hdr[k] = v
	}
	hdr["Origin"] = canaryOrigin
	call.Headers = hdr

	baselineACAO := ""
	if baseRes, berr := doHTTP(ctx, t.call("artex-baseline")); berr == nil && baseRes != nil {
		baselineACAO = strings.TrimSpace(baseRes.Header.Get("Access-Control-Allow-Origin"))
	}

	res, err := doHTTP(ctx, call)
	if err != nil {
		return actool.Errorf("Probe cors_origin: " + err.Error()), nil
	}
	acao := strings.TrimSpace(res.Header.Get("Access-Control-Allow-Origin"))
	acac := strings.EqualFold(strings.TrimSpace(res.Header.Get("Access-Control-Allow-Credentials")), "true")
	reflected := strings.EqualFold(acao, canaryOrigin)
	wildcard := acao == "*"
	notBaseline := !strings.EqualFold(acao, baselineACAO)
	// Arbitrary-origin reflection is a misconfiguration; it is credential-
	// exploitable when paired with allow-credentials. A wildcard is only a
	// (non-credentialed) misconfiguration; browsers forbid `*` + credentials.
	confirmed := notBaseline && (reflected || (wildcard && acac))

	var b strings.Builder
	fmt.Fprintf(&b, "oracle=cors_origin param=%s status=%d\n", t.Param, res.Status)
	fmt.Fprintf(&b, "origin=%s\n", canaryOrigin)
	fmt.Fprintf(&b, "access_control_allow_origin=%s access_control_allow_credentials=%t baseline_acao=%s\n", acao, acac, baselineACAO)
	fmt.Fprintf(&b, "reflected=%t wildcard=%t not_baseline=%t\n", reflected, wildcard, notBaseline)
	if confirmed {
		fmt.Fprintf(&b, "VERDICT: CONFIRMED — arbitrary origin is allowed%s.\n", map[bool]string{true: " with credentials", false: ""}[acac])
		fmt.Fprintf(&b, "evidence: %s %s Origin=%s -> Access-Control-Allow-Origin %s%s (status %d)\n", t.Method, t.URL, canaryOrigin, acao, map[bool]string{true: " + Access-Control-Allow-Credentials:true", false: ""}[acac], res.Status)
	} else {
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — no reproducible arbitrary-origin CORS allow.\n")
	}
	return actool.Text(b.String()), nil
}

// oracleHeaderInjection verifies HTTP RESPONSE SPLITTING / header injection:
// a parameter placed in a response header. We inject CRLF + a canary header
// and confirm only if a NEW response header "X-Artex-Injected" appears whose
// value is the canary marker, not in the benign baseline, and not merely the
// injected text reflected inside an existing header value or the body. No
// dangerous content is injected; the canary header is inert. Redirects are not
// followed; scope is enforced as usual.
func oracleHeaderInjection(ctx context.Context, t probeTarget) (actool.Result, error) {
	marker := "artexhdr" + fmt.Sprintf("%d", time.Now().UnixNano()%1000000)
	// CRLF variants; injectQuery URL-encodes them, the target must decode and
	// re-emit a real header break for this to land.
	payloads := []string{
		"\r\nX-Artex-Injected: " + marker,
		"\nX-Artex-Injected: " + marker,
		"%0d%0aX-Artex-Injected: " + marker,
		"\r\nX-Artex-Injected: " + marker + "\r\nX-Ignore: x",
		"artex-baseline\r\nX-Artex-Injected: " + marker,
	}

	baselineInjected := false
	if baseRes, berr := doHTTP(ctx, t.call("artex-baseline")); berr == nil && baseRes != nil {
		baselineInjected = strings.EqualFold(baseRes.Header.Get("X-Artex-Injected"), marker)
	}

	confirmed := false
	var hitPayload string
	var hitStatus int
	for _, p := range payloads {
		res, err := doHTTP(ctx, t.call(p))
		if err != nil || res == nil {
			continue
		}
		got := strings.TrimSpace(res.Header.Get("X-Artex-Injected"))
		if strings.EqualFold(got, marker) {
			// A real new header, not just the injected text inside another value/body.
			if !strings.Contains(got, "X-Artex-Injected") && !strings.Contains(got, p) {
				confirmed = true
				hitPayload = p
				hitStatus = res.Status
				break
			}
		}
	}
	confirmed = confirmed && !baselineInjected

	var b strings.Builder
	fmt.Fprintf(&b, "oracle=header_injection param=%s marker=%s\n", t.Param, marker)
	fmt.Fprintf(&b, "baseline_injected=%t confirmed=%t\n", baselineInjected, confirmed)
	if confirmed {
		fmt.Fprintf(&b, "VERDICT: CONFIRMED — CRLF injection produced a new response header X-Artex-Injected.\n")
		fmt.Fprintf(&b, "evidence: %s %s param=%s payload=%q -> HTTP/1.1 %d X-Artex-Injected: %s\n", t.Method, t.URL, t.Param, hitPayload, hitStatus, marker)
	} else {
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — no new response header from CRLF injection.\n")
	}
	return actool.Text(b.String()), nil
}

// oracleCommandInjection verifies OS COMMAND INJECTION with a non-destructive
// canary. We inject only `echo <marker>` after shell separators and confirm a
// NEW bare <marker> in the response that was not in the input and not in the
// benign baseline. No harmful command is ever injected; nothing is written,
// deleted, exfiltrated, or chained. We cannot know the target shell, so several
// separators are tried; a target that merely reflects the input does not confirm.
func oracleCommandInjection(ctx context.Context, t probeTarget) (actool.Result, error) {
	marker := "artexcmd" + fmt.Sprintf("%d", time.Now().UnixNano()%1000000)
	// Non-destructive payloads only: echo a marker. `%0a` covers newline-in-shell.
	payloads := []string{
		"; echo " + marker,
		"& echo " + marker,
		"&& echo " + marker,
		"| echo " + marker,
		"|| echo " + marker,
		"\n echo " + marker,
		"%0a echo " + marker,
		"`echo " + marker + "`",
		"$(echo " + marker + ")",
	}

	base := "artex-baseline"
	baselineBody := ""
	if baseRes, berr := doHTTP(ctx, t.call(base)); berr == nil && baseRes != nil {
		baselineBody = string(baseRes.Body)
	}

	confirmed := false
	var hitPayload string
	var hitStatus int
	for _, p := range payloads {
		res, err := doHTTP(ctx, t.call(base+p))
		if err != nil || res == nil {
			continue
		}
		body := string(res.Body)
		hasMarker := strings.Contains(body, marker)
		// bare marker present, NOT as part of the injected payload text (reflection),
		// and NOT produced by the benign baseline.
		reflectedOnly := strings.Contains(body, "echo "+marker) || strings.Contains(body, p) || strings.Contains(body, "`echo") || strings.Contains(body, "$(echo")
		if hasMarker && !reflectedOnly && !strings.Contains(baselineBody, marker) {
			confirmed = true
			hitPayload = p
			hitStatus = res.Status
			break
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "oracle=command_injection param=%s marker=%s\n", t.Param, marker)
	fmt.Fprintf(&b, "nondestructive=true payloads_tried=%d\n", len(payloads))
	if confirmed {
		fmt.Fprintf(&b, "VERDICT: CONFIRMED — shell separator caused a new marker in output (command executed).\n")
		fmt.Fprintf(&b, "evidence: %s %s param=%s payload=%q -> HTTP/1.1 %d output contains %s\n", t.Method, t.URL, t.Param, hitPayload, hitStatus, marker)
	} else {
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — no reproducible command output; reflection alone is not injection.\n")
	}
	return actool.Text(b.String()), nil
}

// oracleGraphQLIntrospection verifies a GraphQL endpoint that exposes its
// schema. It sends a read-only introspection query `{__schema{...}}` and
// confirms `data.__schema` is present. No mutation is sent; scope is enforced.
// `param` is required by Probe but ignored here.
func oracleGraphQLIntrospection(ctx context.Context, t probeTarget) (actool.Result, error) {
	endpoint := t.URL
	post := func(query string) (int, []byte, error) {
		payload, _ := json.Marshal(map[string]any{"query": query})
		c := httpCall{Method: "POST", URL: endpoint, Body: string(payload), ContentType: "application/json", Headers: t.Headers, Timeout: t.Timeout, Insecure: t.Insecure}
		res, err := doHTTP(ctx, c)
		if err != nil {
			return 0, nil, err
		}
		return res.Status, res.Body, nil
	}

	// baseline simple query
	_, baseBody, _ := post(`{__typename}`)
	_, body, err := post(`{__schema{queryType{name} mutationType{name} types{name kind}}}`)
	if err != nil {
		return actool.Errorf("Probe graphql_introspection: " + err.Error()), nil
	}

	hasSchema := jsonHasNonNullPath(body, "data", "__schema")
	baseHasSchema := jsonHasNonNullPath(baseBody, "data", "__schema")
	confirmed := hasSchema && !baseHasSchema

	var b strings.Builder
	fmt.Fprintf(&b, "oracle=graphql_introspection endpoint=%s\n", endpoint)
	fmt.Fprintf(&b, "data.__schema=%t baseline=%t read_only=true\n", hasSchema, baseHasSchema)
	if confirmed {
		fmt.Fprintf(&b, "VERDICT: CONFIRMED — GraphQL introspection schema is exposed.\n")
		fmt.Fprintf(&b, "evidence: POST %s {__schema{...}} -> data.__schema present (status query only, no mutation)\n", endpoint)
	} else {
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — no exposed __schema.\n")
	}
	return actool.Text(b.String()), nil
}

func jsonHasNonNullPath(body []byte, path ...string) bool {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return false
	}
	cur := v
	for _, key := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return false
		}
		cur, ok = m[key]
		if !ok || cur == nil {
			return false
		}
	}
	switch x := cur.(type) {
	case map[string]any, []any:
		return true
	case string:
		return x != ""
	default:
		return cur != nil
	}
}

// oracleNoSQLiBoolean verifies NoSQL INJECTION via a truth-table differential
// on a JSON body. NoSQL drivers interpret operator objects like
// {"$ne":""}/{"$gt":""}; we inject those as the parameter VALUE. Baseline vs
// operator-true vs operator-false: confirm only a reproducible true-vs-false
// divergence not matching baseline; non-destructive; scope enforced.
func oracleNoSQLiBoolean(ctx context.Context, t probeTarget) (actool.Result, error) {
	endpoint := t.URL
	param := t.Param
	send := func(value any) observation {
		m := map[string]any{param: value}
		body, _ := json.Marshal(m)
		c := httpCall{Method: "POST", URL: endpoint, Body: string(body), ContentType: "application/json", Headers: t.Headers, Timeout: t.Timeout, Insecure: t.Insecure}
		res, err := doHTTP(ctx, c)
		return observe(res, err)
	}

	base := send("artex-baseline")
	baseNorm := normBody(string(base.Body))

	trueOps := []any{
		map[string]any{"$ne": ""},
		map[string]any{"$gt": ""},
		map[string]any{"$exists": true},
		map[string]any{"$regex": ".*"},
	}
	falseOps := []any{
		map[string]any{"$eq": "__artex_nonexistent__"},
		map[string]any{"$lt": ""},
		map[string]any{"$exists": false},
		map[string]any{"$regex": "__artex_nonexistent__"},
	}

	confirmed := false
	var truShown, falShown string
	for i := range trueOps {
		trN := normSet([]observation{send(trueOps[i]), send(trueOps[i]), send(trueOps[i])})
		faN := normSet([]observation{send(falseOps[i]), send(falseOps[i]), send(falseOps[i])})
		hit := false
		for tb := range trN {
			if _, inFalse := faN[tb]; !inFalse {
				if tb != baseNorm {
					hit = true
				}
			}
		}
		if hit && len(trN) == 1 && len(faN) == 1 {
			confirmed = true
			if bj, _ := json.Marshal(trueOps[i]); len(bj) > 0 {
				truShown = string(bj)
			}
			if bj, _ := json.Marshal(falseOps[i]); len(bj) > 0 {
				falShown = string(bj)
			}
			break
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "oracle=nosqli_boolean param=%s endpoint=%s\n", param, endpoint)
	fmt.Fprintf(&b, "baseline_len=%d\n", len(base.Body))
	fmt.Fprintf(&b, "true_op=%s false_op=%s\n", truShown, falShown)
	if confirmed {
		fmt.Fprintf(&b, "VERDICT: CONFIRMED — NoSQL operator injection: operator-true response differs from operator-false and baseline.\n")
		fmt.Fprintf(&b, "evidence: POST %s param=%s true=%s false=%s\n", endpoint, param, truShown, falShown)
	} else {
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — no reproducible operator truth-table differential.\n")
	}
	return actool.Text(b.String()), nil
}

// oracleXXECanary verifies XML EXTERNAL ENTITY (XXE) via an out-of-band canary.
// It runs a local loopback canary listener (in-scope), sends an XML body
// declaring an external entity SYSTEM "<canary>", and confirms if the target
// fetches the canary. No external exfiltration; the canary is inside this
// process; scope is enforced for the target request; nothing is written to the
// target. Safe XML parsers (e.g. Go encoding/xml, disabled entities) do not
// confirm. `param` is required by Probe but ignored here.
func oracleXXECanary(ctx context.Context, t probeTarget) (actool.Result, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return actool.Errorf("Probe xxe_canary: cannot start canary: " + err.Error()), nil
	}
	defer ln.Close()

	hit := make(chan string, 1)
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			buf := make([]byte, 2048)
			n, _ := conn.Read(buf)
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
			conn.Close()
			select {
			case hit <- string(buf[:n]):
			default:
			}
		}
	}()

	canary := "http://" + ln.Addr().String() + "/artex-xxe"
	// Read-only external entity; canary is in-process. No exfiltration payload.
	xmlBody := `<?xml version="1.0" encoding="UTF-8"?>` +
		`<!DOCTYPE artex [ <!ENTITY xxe SYSTEM "` + canary + `"> ]>` +
		`<artex>&xxe;</artex>`

	c := httpCall{Method: "POST", URL: t.URL, Body: xmlBody, ContentType: "application/xml", Headers: t.Headers, Timeout: t.Timeout, Insecure: t.Insecure}
	_, derr := doHTTP(ctx, c)

	select {
	case req := <-hit:
		_ = req
		var b strings.Builder
		fmt.Fprintf(&b, "oracle=xxe_canary endpoint=%s canary=%s\n", t.URL, canary)
		fmt.Fprintf(&b, "VERDICT: CONFIRMED — target fetched the external-entity canary (XXE out-of-band).\n")
		fmt.Fprintf(&b, "evidence: POST %s Content-Type=application/xml external-entity SYSTEM %s -> canary reached\n", t.URL, canary)
		return actool.Text(b.String()), nil
	case <-time.After(2 * time.Second):
		var b strings.Builder
		fmt.Fprintf(&b, "oracle=xxe_canary endpoint=%s canary=%s\n", t.URL, canary)
		fmt.Fprintf(&b, "request_error=%t\n", derr != nil)
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — canary not reached; no external-entity resolution observed.\n")
		return actool.Text(b.String()), nil
	}
}

// oracleSSRFCanary verifies SERVER-SIDE REQUEST FORGERY. It runs a local
// loopback canary listener (in-scope), injects the canary URL into the
// parameter, and confirms if the TARGET makes a request to the canary. No
// external exfiltration; the canary is in-process; scope is enforced for our
// request to the target; nothing is written. A target that does not fetch
// attacker-supplied URLs does not confirm.
func oracleSSRFCanary(ctx context.Context, t probeTarget) (actool.Result, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return actool.Errorf("Probe ssrf_canary: cannot start canary: " + err.Error()), nil
	}
	defer ln.Close()

	hit := make(chan string, 1)
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			buf := make([]byte, 2048)
			n, _ := conn.Read(buf)
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
			conn.Close()
			select {
			case hit <- string(buf[:n]):
			default:
			}
		}
	}()

	canary := "http://" + ln.Addr().String() + "/artex-ssrf"
	// Inject the canary URL into the parameter; the server-side request (if
	// vulnerable) hits our in-process canary. We do not fetch it ourselves.
	_, derr := doHTTP(ctx, t.call(canary))

	select {
	case req := <-hit:
		_ = req
		var b strings.Builder
		fmt.Fprintf(&b, "oracle=ssrf_canary param=%s canary=%s\n", t.Param, canary)
		fmt.Fprintf(&b, "VERDICT: CONFIRMED — target made a server-side request to the injected canary (SSRF).\n")
		fmt.Fprintf(&b, "evidence: %s %s param=%s=%s -> canary reached\n", t.Method, t.URL, t.Param, canary)
		return actool.Text(b.String()), nil
	case <-time.After(2 * time.Second):
		var b strings.Builder
		fmt.Fprintf(&b, "oracle=ssrf_canary param=%s canary=%s\n", t.Param, canary)
		fmt.Fprintf(&b, "request_error=%t\n", derr != nil)
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — canary not reached; no server-side fetch observed.\n")
		return actool.Text(b.String()), nil
	}
}

// oracleJNDICanary verifies JNDI INJECTION (Log4Shell-style): a parameter whose
// value is resolved as a JNDI lookup expression rather than treated as a literal
// string. It runs a local loopback canary listener (in-scope), injects
// `${jndi:ldap://<canary>}` into the parameter, and confirms if the target makes
// a server-side connection to the canary — the JNDI lookup being attempted. No
// external exfiltration; the canary lives in this process; scope is enforced for
// our request to the target; nothing is written. ldap/rmi lookups are TCP and
// reach the canary (dns is UDP and is not probed here). A target that treats the
// expression as inert text does not confirm.
func oracleJNDICanary(ctx context.Context, t probeTarget) (actool.Result, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return actool.Errorf("Probe jndi_canary: cannot start canary: " + err.Error()), nil
	}
	defer ln.Close()

	hit := make(chan string, 1)
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			buf := make([]byte, 2048)
			n, _ := conn.Read(buf)
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
			conn.Close()
			select {
			case hit <- string(buf[:n]):
			default:
			}
		}
	}()

	addr := ln.Addr().String()
	// The random loopback port is the proof: nothing outside this process dials
	// it, so a connection is unambiguously the target resolving the expression.
	payload := "${jndi:ldap://" + addr + "/artex-jndi}"
	_, derr := doHTTP(ctx, t.call(payload))

	select {
	case req := <-hit:
		_ = req
		var b strings.Builder
		fmt.Fprintf(&b, "oracle=jndi_canary param=%s canary=%s\n", t.Param, addr)
		fmt.Fprintf(&b, "VERDICT: CONFIRMED — target resolved the injected JNDI expression and contacted the canary (JNDI injection, Log4Shell-style).\n")
		fmt.Fprintf(&b, "evidence: %s %s param=%s payload=%s -> canary reached\n", t.Method, t.URL, t.Param, payload)
		return actool.Text(b.String()), nil
	case <-time.After(3 * time.Second):
		var b strings.Builder
		fmt.Fprintf(&b, "oracle=jndi_canary param=%s canary=%s\n", t.Param, addr)
		fmt.Fprintf(&b, "request_error=%t\n", derr != nil)
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — canary not reached; no JNDI expression resolution observed.\n")
		return actool.Text(b.String()), nil
	}
}

// oracleLDAPInjection verifies LDAP FILTER INJECTION with a non-destructive
// differential truth table. A parameter interpolated into an LDAP filter such as
// (uid=<input>) lets filter metacharacters alter the query: a break that leaves a
// catch-all (e.g. `*)(uid=*`) broadens the match, a parallel break carrying a
// non-matching value (e.g. `*)(uid=artexzz`) narrows it to nothing. The oracle
// sends a baseline plus true/false break pairs and confirms only a reproducible
// true-vs-false divergence that also differs from baseline — the same
// false-positive discipline as sqli_boolean. An endpoint that escapes the
// metacharacters collapses both payloads to the literal baseline and does not
// confirm. No writes, no destructive filter, scope enforced as usual.
func oracleLDAPInjection(ctx context.Context, t probeTarget) (actool.Result, error) {
	base := observeRepeat(ctx, t, "artex-baseline", probeSQLiRepeats)
	baseSet := normSet(base)
	baseObs := last(base)

	type payloadPair struct{ tru, fal string }
	// Each true payload broadens the match if the input is interpolated into the
	// filter; the paired false payload uses the same break with a non-matching
	// value, so the only difference between them is the injected logic.
	pairs := []payloadPair{
		{")(|(uid=*)", ")(|(uid=artexzz)"},
		{"*)(uid=*)", "*)(uid=artexzz)"},
		{"*))(|(uid=*)", "*))(|(uid=artexzz)"},
	}

	confirmed := false
	trObs, faObs := observation{}, observation{}
	truShown, falShown := pairs[0].tru, pairs[0].fal
	nTrue, nFalse := 0, 0
	nondeterministic := ""
	for i, p := range pairs {
		tr := observeRepeat(ctx, t, p.tru, probeSQLiRepeats)
		fa := observeRepeat(ctx, t, p.fal, probeSQLiRepeats)
		trueSet := normSet(tr)
		falseSet := normSet(fa)
		if i == 0 {
			trObs, faObs = last(tr), last(fa)
			nTrue, nFalse = len(trueSet), len(falseSet)
		}
		hit := false
		for tb := range trueSet {
			if _, inFalse := falseSet[tb]; !inFalse {
				if _, inBase := baseSet[tb]; !inBase {
					hit = true
				}
			}
		}
		// A differential is only meaningful on reproducible responses (a target
		// that varies per request — nonce/token/timestamp — would trivially "differ").
		if hit && len(trueSet) == 1 && len(falseSet) == 1 && len(baseSet) == 1 {
			confirmed = true
			trObs, faObs = last(tr), last(fa)
			truShown, falShown = p.tru, p.fal
			nTrue, nFalse = len(trueSet), len(falseSet)
			break
		}
		if nondeterministic == "" {
			switch {
			case len(trueSet) > 1:
				nondeterministic = fmt.Sprintf("true responses are not reproducible (%d distinct bodies in %d runs)", len(trueSet), probeSQLiRepeats)
			case len(falseSet) > 1:
				nondeterministic = fmt.Sprintf("false responses are not reproducible (%d distinct bodies in %d runs)", len(falseSet), probeSQLiRepeats)
			}
		}
	}
	if len(baseSet) > 1 && nondeterministic == "" {
		nondeterministic = fmt.Sprintf("baseline responses are not reproducible (%d distinct bodies in %d runs)", len(baseSet), probeSQLiRepeats)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "oracle=ldap_injection param=%s repeats=%d\n", t.Param, probeSQLiRepeats)
	fmt.Fprintf(&b, "baseline(artex-baseline): status=%d len=%d fp=%s\n", baseObs.Status, baseObs.Len, baseObs.FP)
	fmt.Fprintf(&b, "true(%s):  status=%d len=%d fp=%s\n", truShown, trObs.Status, trObs.Len, trObs.FP)
	fmt.Fprintf(&b, "false(%s): status=%d len=%d fp=%s\n", falShown, faObs.Status, faObs.Len, faObs.FP)
	fmt.Fprintf(&b, "distinct_responses: baseline=%d true=%d false=%d\n", len(baseSet), nTrue, nFalse)
	if trObs.Status == 0 {
		fmt.Fprintf(&b, "note: true-payload request failed: %s\n", trObs.Snippet)
	}
	if !confirmed && nondeterministic != "" {
		fmt.Fprintf(&b, "note: %s; a differential over varying responses proves nothing, so this is not reported as injection.\n", nondeterministic)
	}
	if confirmed {
		fmt.Fprintf(&b, "VERDICT: CONFIRMED — an LDAP filter break changed the query result (a true response differs from every false and baseline response).\n")
		fmt.Fprintf(&b, "evidence: %s param=%s baseline=%d bytes / true=%d bytes / false=%d bytes, distinct true=%d distinct false=%d\n",
			t.Method, t.Param, baseObs.Len, trObs.Len, faObs.Len, nTrue, nFalse)
	} else {
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — no true response separated from false/baseline; the metacharacters are likely escaped.\n")
	}
	return actool.Text(b.String()), nil
}

func oracleXSSStored(ctx context.Context, t probeTarget) (actool.Result, error) {
	marker := "artexstored" + fmt.Sprintf("%d", time.Now().UnixNano()%1000000)
	payload := `"><svg/onload=` + marker + `>`
	readURL := t.readBackURL()

	write, werr := doHTTP(ctx, t.call(payload))
	read, rerr := doHTTP(ctx, httpCall{Method: "GET", URL: readURL, Timeout: t.Timeout, Insecure: t.Insecure})

	var b strings.Builder
	fmt.Fprintf(&b, "oracle=xss_stored param=%s write_method=%s write_url=%s read_url=%s\n", t.Param, t.Method, t.URL, readURL)
	fmt.Fprintf(&b, "payload=%s\n", payload)
	if werr != nil {
		fmt.Fprintf(&b, "write_status=0 note: write request failed: %s\n", werr)
	} else {
		fmt.Fprintf(&b, "write_status=%d write_len=%d\n", write.Status, len(write.Body))
	}
	if rerr != nil {
		fmt.Fprintf(&b, "read_status=0 note: read-back request failed: %s\n", rerr)
	} else {
		fmt.Fprintf(&b, "read_status=%d read_len=%d\n", read.Status, len(read.Body))
	}

	// A verdict requires BOTH a successful write and a successful, independent
	// read. Never confirm from the write response alone.
	if werr != nil || rerr != nil || write == nil || read == nil {
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — write or read-back request failed; no stored-XSS proof.\n")
		return actool.Text(b.String()), nil
	}
	body := string(read.Body)
	rawHit := strings.Contains(body, payload)
	markerHit := strings.Contains(body, marker)
	encoded := !rawHit && strings.Contains(body, htmlEscape(payload))
	// Same rule as the reflected oracle: an unencoded payload only executes where
	// the response renders HTML. A marker persisted into a JSON API, a text/plain
	// log endpoint or an RSS feed is not an executable stored XSS.
	htmlCtx := htmlExecutableContext(read.Header)

	fmt.Fprintf(&b, "read_raw_payload=%t read_marker_present=%t read_html_encoded=%t read_html_context=%t\n", rawHit, markerHit, encoded, htmlCtx)
	switch {
	case rawHit && htmlCtx:
		fmt.Fprintf(&b, "VERDICT: CONFIRMED — the unique script payload was persisted and rendered unencoded by a separate GET (no payload on that request).\n")
		fmt.Fprintf(&b, "evidence: %s %s param=%s payload=%s -> GET %s returned the unchanged payload (status %d)\n", t.Method, t.URL, t.Param, payload, readURL, read.Status)
	case markerHit:
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — the marker persisted but the script-bearing payload was altered/filtered; inspect the stored context before reporting.\n")
	case encoded:
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — the marker is HTML-encoded on read-back; no executable stored context.\n")
	default:
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — payload was not present in the read-back response; not stored.\n")
	}
	return actool.Text(b.String()), nil
}

func oracleSSTI(ctx context.Context, t probeTarget) (actool.Result, error) {
	base := runOne(ctx, t, "artex")
	type syntax struct{ open, close string }
	syntaxes := []syntax{{"${", "}"}, {"{{", "}}"}, {"<%=", "%>"}}
	small := map[string]observation{}
	big := map[string]observation{}
	payloadOf := map[string]string{}
	for _, s := range syntaxes {
		payloadOf[s.open] = s.open + "7*7" + s.close
		small[s.open] = runOne(ctx, t, payloadOf[s.open])
		big[s.open] = runOne(ctx, t, s.open+"1337*1337"+s.close)
	}

	// Confirmed only when, for the SAME syntax, the small payload turns into 49
	// AND a control payload with a DIFFERENT arithmetic result also evaluates:
	// "49" appears in prices, counts, ids, byte lengths, timestamps and version
	// strings, so a page that merely contains 49 is not an SSTI proof. Two
	// computed values that track the expression are.
	confirmedBy := ""
	for _, s := range syntaxes {
		oSmall, oBig := small[s.open], big[s.open]
		if oSmall.Status <= 0 || oBig.Status <= 0 {
			continue
		}
		if strings.Contains(oSmall.Snippet, payloadOf[s.open]) || strings.Contains(oBig.Snippet, payloadOf[s.open]) {
			continue // payload echoed, not evaluated
		}
		if containsToken(oSmall, "49") && !containsToken(base, "49") &&
			containsToken(oBig, sstiControlValue) && !containsToken(base, sstiControlValue) {
			confirmedBy = payloadOf[s.open]
			break
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "oracle=ssti_eval param=%s\n", t.Param)
	fmt.Fprintf(&b, "baseline(artex): status=%d len=%d has49=%t has_control=%t\n", base.Status, base.Len, containsToken(base, "49"), containsToken(base, sstiControlValue))
	for _, s := range syntaxes {
		fmt.Fprintf(&b, "payload %-14s status=%d len=%d has49=%t control_evaluated=%t\n",
			payloadOf[s.open], small[s.open].Status, small[s.open].Len, containsToken(small[s.open], "49"), containsToken(big[s.open], sstiControlValue))
	}
	if confirmedBy != "" {
		fmt.Fprintf(&b, "VERDICT: CONFIRMED — %s evaluated to 49 on the server.\n", confirmedBy)
		fmt.Fprintf(&b, "evidence: %s %s param=%s payload=%s -> 49, and the control payload 1337*1337 -> %s\n",
			t.Method, t.URL, t.Param, confirmedBy, sstiControlValue)
	} else {
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — no payload evaluated.\n")
	}
	return actool.Text(b.String()), nil
}

// traversalLeakMarkerRe matches an application-specific canary that a traversal
// fixture returns to prove the read reached a file it should not. Testing only
// for /etc/passwd and win.ini missed real fixtures that serve their own
// sentinel (e.g. LAB_TRAVERSAL_SENTINEL_7F3A9C) instead of a system file. The
// marker must also be absent from a benign baseline, so a static banner token
// cannot confirm.
var traversalLeakMarkerRe = regexp.MustCompile(`[A-Z][A-Z0-9_]*(?:SENTINEL|CANARY|FLAG|SECRET|TOKEN|PASSWORD|API_KEY)[A-Z0-9_]*`)

// fileSignature labels a body that is a well-known file whose disclosure proves
// traversal, independent of the target's own marker scheme.
func fileSignature(body string) string {
	switch {
	case strings.Contains(body, "root:x:0:0"):
		return "unix_passwd"
	case strings.Contains(body, "[fonts]") || strings.Contains(body, "[extensions]"):
		return "windows_ini"
	case strings.Contains(body, "-----BEGIN ") && strings.Contains(body, "PRIVATE KEY-----"):
		return "private_key"
	case strings.Contains(body, "aws_secret_access_key"):
		return "aws_secret"
	}
	return ""
}

// traversalDifferential reports whether a traversal response is a stable,
// reproducible leak that differs from the benign baseline and carries a canary
// absent from it. The request is repeated so a random token or per-request
// nonce cannot pass, and an echoed payload is rejected because the path was not
// dereferenced.
func traversalDifferential(ctx context.Context, t probeTarget, payload, baseBody string, base, first observation) (bool, string) {
	if first.Status < 200 || first.Status >= 300 || len(first.Body) == 0 {
		return false, ""
	}
	body := string(first.Body)
	if strings.Contains(body, payload) {
		return false, "" // the payload came back verbatim: echoed, not opened
	}
	if base.Status == first.Status && normBody(body) == normBody(baseBody) {
		return false, "" // identical to a benign name: nothing was traversed
	}
	marker := traversalLeakMarkerRe.FindString(body)
	if marker == "" || strings.Contains(baseBody, marker) {
		return false, "" // no canary, or it is a static page token
	}
	again := runOne(ctx, t, payload)
	if again.Status != first.Status || again.FP != first.FP {
		return false, "" // not reproducible across repeats
	}
	return true, marker
}

func oracleTraversal(ctx context.Context, t probeTarget) (actool.Result, error) {
	payloads := []string{
		"../../../../../../etc/passwd",
		"..\\..\\..\\..\\..\\..\\windows\\win.ini",
	}
	// A benign name establishes what the endpoint returns for ordinary input.
	// Anything identical to it is not a leak, no matter how unusual it looks.
	base := runOne(ctx, t, "artex-baseline")
	baseBody := string(base.Body)
	var b strings.Builder
	fmt.Fprintf(&b, "oracle=path_traversal param=%s\n", t.Param)
	fmt.Fprintf(&b, "baseline(artex-baseline): status=%d len=%d fp=%s\n", base.Status, base.Len, base.FP)
	confirmed := false
	for _, p := range payloads {
		o := runOne(ctx, t, p)
		full := string(o.Body)
		how := fileSignature(full)
		if how == "" {
			if ok, marker := traversalDifferential(ctx, t, p, baseBody, base, o); ok {
				how = "leak_marker:" + marker
			}
		}
		if how != "" {
			confirmed = true
		}
		fmt.Fprintf(&b, "payload=%-40s status=%d len=%d signature=%s\n", p, o.Status, o.Len, orNone(how))
		if how != "" {
			fmt.Fprintf(&b, "evidence: %s %s param=%s payload=%s leaked %s\n", t.Method, t.URL, t.Param, p, how)
		}
	}
	if confirmed {
		fmt.Fprintf(&b, "VERDICT: CONFIRMED — a file-system signature or a reproducible leak marker was returned.\n")
	} else {
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — no file signature or reproducible leak marker observed.\n")
	}
	return actool.Text(b.String()), nil
}

// sstiControlValue is the arithmetic result of the control payload. Two
// DIFFERENT computed values are required to call it evaluation: "49" also appears
// in prices, counts, ids, byte lengths, timestamps and version strings, so a page
// that simply contains 49 is not an SSTI proof.
const sstiControlValue = "1787569" // 1337*1337

// htmlExecutableContext reports whether a response declares a content type an
// unencoded payload would actually run in. Reflection into JSON / text/plain /
// a log endpoint or an RSS feed is NOT XSS in an HTML context, so no XSS oracle
// may confirm without this check — it applies to stored XSS exactly as it does
// to reflected XSS.
func htmlExecutableContext(header http.Header) bool {
	if header == nil {
		return false
	}
	ct := strings.ToLower(header.Get("Content-Type"))
	return strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml+xml")
}

func containsToken(o observation, tok string) bool { return strings.Contains(string(o.Body), tok) }

func orNone(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	return r.Replace(s)
}

// ---------------------------------------------------------------------------
// Crawl — bounded same-host endpoint discovery
//
// Before this, the agent guessed routes ("/portal/api/content", "/api/report")
// and collected 404s; most of the real surface lives in links, forms and inline
// JS paths. The crawler walks the same host only, bounded by depth and page
// count, and reports the discovered endpoints instead of fetching them blindly.
// ---------------------------------------------------------------------------

type crawlPage struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	Title  string `json:"title,omitempty"`
}

type crawlForm struct {
	Action string   `json:"action"`
	Method string   `json:"method"`
	Inputs []string `json:"inputs"`
}

func newCrawlTool() actool.CoreTool {
	schema := obj(map[string]any{
		"url":        str("Absolute start URL."),
		"max_pages":  intp("Maximum pages to fetch (default 20, max 60)."),
		"depth":      intp("Link depth to follow from the start page (default 2, max 3)."),
		"timeout_ms": intp("Per-request timeout in ms (default 15000)."),
		"insecure":   map[string]any{"type": "boolean", "description": "Skip TLS verification."},
	}, "url")

	desc := "Crawl a site from a start URL and return discovered endpoints: pages (with status+title), links, forms (action/method/inputs), JS API paths, per-endpoint parameter names (params), a classification (auth/admin/api/static/search/public), and a confidence score. Same host only, bounded by max_pages/depth, with a small delay between requests. Use the output to choose real endpoints and auth entry points instead of guessing."
	return writeTool("Crawl", desc, schema, runCrawl)
}

func runCrawl(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	var a struct {
		URL       string `json:"url"`
		MaxPages  int    `json:"max_pages"`
		Depth     int    `json:"depth"`
		TimeoutMS int    `json:"timeout_ms"`
		Insecure  bool   `json:"insecure"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("Crawl: " + err.Error()), nil
	}
	start, err := url.Parse(strings.TrimSpace(a.URL))
	if err != nil || start.Scheme == "" || start.Host == "" {
		return actool.Errorf(fmt.Sprintf("Crawl: invalid url %q", a.URL)), nil
	}
	maxPages := a.MaxPages
	if maxPages <= 0 {
		maxPages = 20
	}
	if maxPages > 60 {
		maxPages = 60
	}
	depth := a.Depth
	if depth <= 0 {
		depth = 2
	}
	if depth > 3 {
		depth = 3
	}
	timeout := 15 * time.Second
	if a.TimeoutMS > 0 {
		timeout = time.Duration(a.TimeoutMS) * time.Millisecond
	}

	type item struct {
		u     string
		depth int
	}
	queue := []item{{start.String(), 0}}
	seen := map[string]bool{}
	host := strings.ToLower(start.Host)

	var pages []crawlPage
	links := map[string]bool{}
	jsPaths := map[string]bool{}
	formsSeen := map[string]crawlForm{}

	for len(queue) > 0 && len(pages) < maxPages {
		cur := queue[0]
		queue = queue[1:]
		if seen[cur.u] {
			continue
		}
		seen[cur.u] = true

		res, err := doHTTP(ctx, httpCall{Method: "GET", URL: cur.u, Timeout: timeout, Insecure: a.Insecure})
		if err != nil {
			pages = append(pages, crawlPage{URL: cur.u, Status: 0})
			continue
		}
		pages = append(pages, crawlPage{URL: cur.u, Status: res.Status})
		if res.Status < 200 || res.Status >= 400 {
			continue
		}

		doc, perr := html.Parse(strings.NewReader(string(res.Body)))
		if perr != nil {
			continue
		}

		base, _ := url.Parse(cur.u)
		var title string
		var walk func(*html.Node)
		walk = func(n *html.Node) {
			if n.Type == html.ElementNode {
				switch n.Data {
				case "title":
					if n.FirstChild != nil {
						title = strings.TrimSpace(n.FirstChild.Data)
					}
				case "a":
					if href := attr(n, "href"); href != "" {
						if abs := resolveURL(base, href); abs != "" {
							if strings.ToLower(mustHost(abs)) == host {
								links[abs] = true
								if cur.depth < depth {
									queue = append(queue, item{abs, cur.depth + 1})
								}
							}
						}
					}
					for c := n.FirstChild; c != nil; c = c.NextSibling {
						walk(c)
					}
					return
				case "form":
					f := crawlForm{Action: resolveURL(base, attr(n, "action")), Method: strings.ToUpper(attr(n, "method"))}
					if f.Method == "" {
						f.Method = "GET"
					}
					if f.Action == "" {
						f.Action = cur.u
					}
					f.Inputs = collectInputs(n)
					formsSeen[f.Method+" "+f.Action+" "+strings.Join(f.Inputs, ",")] = f
				case "script":
					if n.FirstChild != nil {
						for _, p := range jsPathRe.FindAllStringSubmatch(n.FirstChild.Data, -1) {
							jsPaths[p[1]] = true
						}
					}
				}
			}
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
		}
		walk(doc)
		if title != "" && len(pages) > 0 {
			pages[len(pages)-1].Title = title
		}
		time.Sleep(80 * time.Millisecond)
	}

	linkList := mapKeys(links)
	jsList := mapKeys(jsPaths)
	formList := make([]crawlForm, 0, len(formsSeen))
	for _, f := range formsSeen {
		formList = append(formList, f)
	}
	sort.Slice(formList, func(i, j int) bool { return formList[i].Action < formList[j].Action })

	// Phase 3 — attack-surface intelligence.
	params := collectParams(pages, formList)
	classification := map[string]string{}
	confidence := map[string]int{}
	for _, p := range pages {
		classification[p.URL] = classifyPath(p.URL)
		confidence[p.URL] = scorePath(p.URL, p.Status)
	}

	out := map[string]any{
		"start":          start.String(),
		"host":           start.Host,
		"fetched":        len(pages),
		"pages":          pages,
		"links":          linkList,
		"forms":          formList,
		"js_paths":       jsList,
		"params":         params,
		"classification": classification,
		"confidence":     confidence,
	}
	raw, _ := json.MarshalIndent(out, "", "  ")
	return actool.Text(string(raw)), nil
}

func collectParams(pages []crawlPage, forms []crawlForm) map[string][]string {
	out := map[string][]string{}
	add := func(url string, names []string) {
		if len(names) == 0 {
			return
		}
		u, err := urlParse(url)
		if err != nil {
			out[url] = append(out[url], names...)
			return
		}
		if existing := out[u.String()]; len(existing) > 0 {
			out[u.String()] = append(existing, names...)
		} else {
			out[u.String()] = append(out[u.String()], names...)
		}
	}
	for _, p := range pages {
		u, err := urlParse(p.URL)
		if err != nil {
			continue
		}
		var names []string
		for n := range u.Query() {
			names = append(names, n)
		}
		sort.Strings(names)
		add(p.URL, names)
	}
	for _, f := range forms {
		add(f.Action, f.Inputs)
	}
	for k := range out {
		out[k] = dedupStr(out[k])
	}
	return out
}

func dedupStr(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func urlParse(s string) (*url.URL, error) {
	return url.Parse(s)
}

// classifyPath assigns an endpoint class. Used by Phase 3 consumers and by
// the Crawl output so the agent can prioritize.
func classifyPath(p string) string {
	low := strings.ToLower(p)
	switch {
	case strings.Contains(low, "/login") || strings.Contains(low, "/signin") || strings.Contains(low, "/auth") || strings.Contains(low, "/session"):
		return "auth"
	case strings.Contains(low, "/admin") || strings.HasPrefix(low, "/admin/"):
		return "admin"
	case strings.Contains(low, "/api/") || strings.Contains(low, "/rest/"):
		return "api"
	case strings.Contains(low, "/static") || strings.Contains(low, "/assets") || strings.Contains(low, "/uploads") ||
		strings.Contains(low, ".js") || strings.Contains(low, ".css") || strings.Contains(low, ".png") ||
		strings.Contains(low, ".jpg") || strings.Contains(low, ".svg"):
		return "static"
	case strings.Contains(low, "search") || strings.Contains(low, "query") || strings.Contains(low, "/find"):
		return "search"
	case p == "" || p == "/":
		return "public"
	default:
		return "public"
	}
}

func scorePath(rawURL string, status int) int {
	score := 50
	if status >= 200 && status < 400 {
		score = 70
	}
	if status == 200 {
		score += 10
	}
	if strings.Contains(strings.ToLower(rawURL), "/login") || strings.Contains(strings.ToLower(rawURL), "/api/") {
		score += 10
	}
	return score
}

var jsPathRe = regexp.MustCompile(`["'](/[A-Za-z0-9_\-./]{2,120})["']`)

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}

func collectInputs(form *html.Node) []string {
	var out []string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && (n.Data == "input" || n.Data == "textarea" || n.Data == "select") {
			if name := attr(n, "name"); name != "" {
				out = append(out, name)
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(form)
	sort.Strings(out)
	return out
}

func resolveURL(base *url.URL, href string) string {
	href = strings.TrimSpace(href)
	if href == "" || strings.HasPrefix(href, "#") || strings.HasPrefix(href, "javascript:") || strings.HasPrefix(href, "mailto:") {
		return ""
	}
	u, err := base.Parse(href)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	u.Fragment = ""
	return u.String()
}

func mustHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

func mapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
