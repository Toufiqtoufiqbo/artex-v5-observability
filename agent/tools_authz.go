package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// ---------------------------------------------------------------------------
// AuthzMatrix — read-only authorization matrix.
//
// IdorDiff varies the OBJECT ID under one identity. AuthzMatrix varies the
// IDENTITY against one object: it sends the same request once per identity
// (twice, for reproducibility) and compares status/body against a baseline
// control. That answers a different question — "can identity B read what the
// baseline identity cannot?" — without ever writing, mutating or exploiting.
//
// The verdict is a measured control differential, not proof of impact: the
// tool cannot know whether the non-baseline identity owns the object, so a
// CONFIRMED result still needs the operator to establish ownership and the
// sensitivity of the exposed fields.
// ---------------------------------------------------------------------------

const (
	authzMinIdentities = 2
	authzMaxIdentities = 8
	authzRepeats       = 2
)

var (
	authzNumericSegment = regexp.MustCompile(`^\d+$`)
	authzUUIDSegment    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// authzDefaultSensitiveFields is used when the caller does not name fields. It
// mirrors the account-level fields IdorDiff treats as sensitive; a differing
// body alone is not enough (a public catalog differs per object too).
var authzDefaultSensitiveFields = []string{"email", "role", "password", "api_key", "phone", "address", "ssn"}

type authzIdentity struct {
	Name    string            `json:"name"`
	Headers map[string]string `json:"headers"`
}

type authzRow struct {
	Name      string
	Headers   map[string]string
	Obs       []observation
	Stable    bool
	Candidate bool
	IDEcho    bool
	Field     string
	Match     string
}

func newAuthzMatrixTool() actool.CoreTool {
	schema := obj(map[string]any{
		"url":     str("Absolute read-only endpoint containing the object id (e.g. http://127.0.0.1:3000/api/Users/1)."),
		"method":  map[string]any{"type": "string", "enum": []string{"GET", "HEAD"}, "description": "Read-only methods only (default GET). POST/PUT/PATCH/DELETE are rejected before any request is sent."},
		"headers": map[string]any{"type": "object", "description": "Constant request headers applied to every identity (e.g. Accept). Identity headers override these.", "additionalProperties": map[string]any{"type": "string"}},
		"identities": map[string]any{
			"type":     "array",
			"minItems": authzMinIdentities,
			"maxItems": authzMaxIdentities,
			"description": "2-8 identities. Each is sent the same request; header values are secrets and are never emitted (shown as <redacted>). " +
				"At least one identity must have no auth headers, unless baseline_identity names an explicit control.",
			"items": obj(map[string]any{
				"name": str("Unique identity label (e.g. anon, userA, userB)."),
				"headers": map[string]any{
					"type":                 "object",
					"description":          "Headers for this identity (Authorization, Cookie, X-API-Key, ...).",
					"additionalProperties": map[string]any{"type": "string"},
				},
			}, "name"),
		},
		"baseline_identity": str("Name of the identity used as the control. Defaults to the first identity that carries no auth headers."),
		"sensitive_fields": map[string]any{
			"type":        "array",
			"items":       map[string]any{"type": "string"},
			"description": "Field names whose presence in a differing body counts as sensitive (default: email, role, password, api_key, phone, address, ssn).",
		},
		"timeout_ms": intp("Per-request timeout in ms (default 30000)."),
	})

	desc := "Read-only authorization matrix (BOLA/BFLA-style control differential). Sends the SAME GET/HEAD request once per identity, twice for stability, and compares status + body fingerprint against the baseline identity. " +
		"CONFIRMED only when a non-baseline identity gets a stable HTTP 200 whose body differs from the baseline body AND either echoes the object id in the URL path or contains one of sensitive_fields. " +
		"If every body matches the control, or the other identities are denied (401/403), the verdict is NOT CONFIRMED with the measurement table. " +
		"No writes, no state changes, no redirect following; credential values are never emitted (header names only, values <redacted>). " +
		"A CONFIRMED verdict is a measured control differential, not proof that the identity does not own the object — verify ownership and field sensitivity before reporting impact."
	return writeTool("AuthzMatrix", desc, schema, runAuthzMatrix)
}

// authzHasAuthHeaders reports whether an identity actually carries a credential.
func authzHasAuthHeaders(h map[string]string) bool {
	for k, v := range h {
		if strings.TrimSpace(v) == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "authorization", "cookie", "x-api-key", "x-auth-token", "proxy-authorization":
			return true
		}
	}
	return false
}

// authzObjectID returns the last numeric or UUID path segment of rawURL.
func authzObjectID(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	for i := len(segs) - 1; i >= 0; i-- {
		s := segs[i]
		if authzNumericSegment.MatchString(s) || authzUUIDSegment.MatchString(s) {
			return s
		}
	}
	return ""
}

// authzBodyEchoesID matches the object id as a standalone token. The numeric
// boundary keeps id "1" from matching "10"/"100" or a timestamp.
func authzBodyEchoesID(body, id string) bool {
	if id == "" {
		return false
	}
	if authzNumericSegment.MatchString(id) {
		re := regexp.MustCompile(`(^|[^0-9])` + regexp.QuoteMeta(id) + `([^0-9]|$)`)
		return re.MatchString(body)
	}
	re := regexp.MustCompile(`(?i)(^|[^0-9a-z-])` + regexp.QuoteMeta(id) + `([^0-9a-z-]|$)`)
	return re.MatchString(body)
}

// authzFieldPresent matches a sensitive field name as a JSON-ish key token.
func authzFieldPresent(body, field string) bool {
	field = strings.TrimSpace(field)
	if field == "" {
		return false
	}
	re := regexp.MustCompile(`(?i)(^|[^a-z0-9_])` + regexp.QuoteMeta(field) + `([^a-z0-9_]|$)`)
	return re.MatchString(body)
}

// authzHeaderSummary lists header NAMES only; every value is replaced so a
// token can never reach the transcript, an activity row or a trace.
func authzHeaderSummary(h map[string]string) string {
	if len(h) == 0 {
		return "-"
	}
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, k := range names {
		parts = append(parts, k+"=<redacted>")
	}
	return strings.Join(parts, ", ")
}

// authzRedact is a final safety net: no identity header value may survive in
// the result text even if an error message or a response body were to echo it.
func authzRedact(s string, secrets []string) string {
	for _, sec := range secrets {
		if len(strings.TrimSpace(sec)) >= 4 {
			s = strings.ReplaceAll(s, sec, "<redacted>")
		}
	}
	return s
}

func runAuthzMatrix(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	var a struct {
		URL              string            `json:"url"`
		Method           string            `json:"method"`
		Headers          map[string]string `json:"headers"`
		Identities       []authzIdentity   `json:"identities"`
		BaselineIdentity string            `json:"baseline_identity"`
		SensitiveFields  []string          `json:"sensitive_fields"`
		TimeoutMS        int               `json:"timeout_ms"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("AuthzMatrix: " + err.Error()), nil
	}
	if strings.TrimSpace(a.URL) == "" {
		return actool.Errorf("AuthzMatrix: url is required"), nil
	}
	method := strings.ToUpper(strings.TrimSpace(a.Method))
	if method == "" {
		method = "GET"
	}
	// Read-only enforcement happens before any scope check or request.
	if method != "GET" && method != "HEAD" {
		return actool.Errorf("AuthzMatrix is read-only (GET/HEAD only)"), nil
	}
	if len(a.Identities) < authzMinIdentities || len(a.Identities) > authzMaxIdentities {
		return actool.Errorf(fmt.Sprintf("AuthzMatrix: identities must contain %d-%d entries (got %d)", authzMinIdentities, authzMaxIdentities, len(a.Identities))), nil
	}
	seen := map[string]bool{}
	for i := range a.Identities {
		name := strings.TrimSpace(a.Identities[i].Name)
		if name == "" {
			return actool.Errorf("AuthzMatrix: every identity needs a non-empty unique name"), nil
		}
		if seen[name] {
			return actool.Errorf(fmt.Sprintf("AuthzMatrix: duplicate identity name %q", name)), nil
		}
		seen[name] = true
		a.Identities[i].Name = name
	}

	baselineIdx := -1
	if b := strings.TrimSpace(a.BaselineIdentity); b != "" {
		for i := range a.Identities {
			if a.Identities[i].Name == b {
				baselineIdx = i
				break
			}
		}
		if baselineIdx < 0 {
			return actool.Errorf(fmt.Sprintf("AuthzMatrix: baseline_identity %q does not match any identity name", b)), nil
		}
	} else {
		for i := range a.Identities {
			if !authzHasAuthHeaders(a.Identities[i].Headers) {
				baselineIdx = i
				break
			}
		}
		if baselineIdx < 0 {
			return actool.Errorf("AuthzMatrix: no unauthenticated identity; add one with no auth headers or set baseline_identity"), nil
		}
	}

	fields := make([]string, 0, len(a.SensitiveFields))
	for _, f := range a.SensitiveFields {
		if t := strings.TrimSpace(f); t != "" {
			fields = append(fields, t)
		}
	}
	if len(fields) == 0 {
		fields = append(fields, authzDefaultSensitiveFields...)
	}

	timeout := 30 * time.Second
	if a.TimeoutMS > 0 {
		timeout = time.Duration(a.TimeoutMS) * time.Millisecond
	}

	secrets := make([]string, 0)
	for _, id := range a.Identities {
		for _, v := range id.Headers {
			secrets = append(secrets, v)
		}
	}

	objID := authzObjectID(a.URL)
	rows := make([]*authzRow, len(a.Identities))
	for i, ident := range a.Identities {
		r := &authzRow{Name: ident.Name, Headers: ident.Headers}
		for rep := 0; rep < authzRepeats; rep++ {
			callHeaders := map[string]string{}
			for k, v := range a.Headers {
				callHeaders[k] = v
			}
			for k, v := range ident.Headers {
				callHeaders[k] = v
			}
			c := httpCall{
				Method: method, URL: a.URL, Headers: callHeaders, Timeout: timeout,
				// Each identity must stand alone: no shared cookie jar and no
				// per-host pinned session headers from an earlier login.
				NoJar: true, NoSessionHeaders: true,
			}
			res, err := doHTTP(ctx, c)
			r.Obs = append(r.Obs, observe(res, err))
		}
		if len(r.Obs) >= 2 && r.Obs[0].Status != 0 &&
			r.Obs[0].Status == r.Obs[1].Status && r.Obs[0].FP == r.Obs[1].FP {
			r.Stable = true
		}
		rows[i] = r
	}

	base := rows[baselineIdx]
	baseObs := observation{}
	if len(base.Obs) > 0 {
		baseObs = base.Obs[0]
	}
	base.Match = "baseline/control"
	if !base.Stable {
		base.Match += " (not reproducible)"
	}

	for _, r := range rows {
		if r == base {
			continue
		}
		o := observation{}
		if len(r.Obs) > 0 {
			o = r.Obs[0]
		}
		switch {
		case !r.Stable:
			r.Match = "unstable across repeats (different status/fingerprint)"
		case o.Status == 401 || o.Status == 403:
			r.Match = fmt.Sprintf("denied (%d)", o.Status)
		case o.Status != 200:
			r.Match = fmt.Sprintf("status %d (not 200)", o.Status)
		case o.FP == baseObs.FP:
			r.Match = "same body as baseline"
		default:
			r.IDEcho = objID != "" && authzBodyEchoesID(string(o.Body), objID)
			for _, f := range fields {
				if authzFieldPresent(string(o.Body), f) {
					r.Field = f
					break
				}
			}
			parts := []string{"differs from baseline"}
			if r.IDEcho {
				parts = append(parts, fmt.Sprintf("id-echo %q", objID))
			}
			if r.Field != "" {
				parts = append(parts, "sensitive-field "+r.Field)
			}
			if r.IDEcho || r.Field != "" {
				r.Candidate = true
			} else {
				parts = append(parts, "no id echo or sensitive field")
			}
			r.Match = strings.Join(parts, "; ")
		}
	}

	candidates := make([]*authzRow, 0, len(rows))
	for _, r := range rows {
		if r != base && r.Candidate {
			candidates = append(candidates, r)
		}
	}
	confirmed := base.Stable && baseObs.Status != 0 && len(candidates) > 0

	var b strings.Builder
	fmt.Fprintf(&b, "AuthzMatrix endpoint=%s method=%s repeats=%d read_only=true\n", a.URL, method, authzRepeats)
	fmt.Fprintf(&b, "baseline=%s object_identifier=%s sensitive_fields=[%s]\n", base.Name, orNone(objID), strings.Join(fields, ","))
	b.WriteString("\n identity   headers                              status  len   fingerprint  stable  match\n")
	for _, r := range rows {
		status, length, fp := 0, 0, "-"
		if len(r.Obs) > 0 {
			status = r.Obs[0].Status
			length = r.Obs[0].Len
			if r.Obs[0].FP != "" {
				fp = r.Obs[0].FP
			}
		}
		stable := "no"
		if r.Stable {
			stable = "yes"
		}
		fmt.Fprintf(&b, " %-10s %-38s %-7d %-5d %-12s %-7s %s\n",
			r.Name, authzHeaderSummary(r.Headers), status, length, fp, stable, r.Match)
	}
	for _, r := range rows {
		if len(r.Obs) > 0 && r.Obs[0].Status == 0 && r.Obs[0].Snippet != "" {
			fmt.Fprintf(&b, "note: %s request failed: %s\n", r.Name, r.Obs[0].Snippet)
		}
	}

	anyNonBase200, anyDiff, anyUnstable := false, false, false
	for _, r := range rows {
		if r == base || len(r.Obs) == 0 {
			continue
		}
		o := r.Obs[0]
		if !r.Stable {
			anyUnstable = true
			continue
		}
		if o.Status == 200 {
			anyNonBase200 = true
			if o.FP != baseObs.FP {
				anyDiff = true
			}
		}
	}

	if confirmed {
		c := candidates[0]
		o := c.Obs[0]
		fmt.Fprintf(&b, "\ncontrol comparison: baseline %s (status=%d len=%d fp=%s) vs %s (status=%d len=%d fp=%s) -> body differs; %s\n",
			base.Name, baseObs.Status, baseObs.Len, orNone(baseObs.FP),
			c.Name, o.Status, o.Len, orNone(o.FP), c.Match)
		if len(candidates) > 1 {
			names := make([]string, 0, len(candidates))
			for _, r := range candidates {
				names = append(names, r.Name)
			}
			fmt.Fprintf(&b, "%d non-baseline identities met the criteria: %s\n", len(candidates), strings.Join(names, ", "))
		}
		fmt.Fprintf(&b, "VERDICT: CONFIRMED — with the baseline %s as control, %s received a stable HTTP 200 body that differs from the control and %s. Read-only control differential, not proof of impact: confirm the identity does not own object %s before reporting.\n",
			base.Name, c.Name, authzEvidencePhrase(c, objID), orNone(objID))
	} else {
		reason := "no qualifying control comparison"
		switch {
		case !base.Stable:
			reason = fmt.Sprintf("baseline identity %s was not reproducible across %d repeats, so the control body is not trustworthy", base.Name, authzRepeats)
		case baseObs.Status == 0:
			reason = fmt.Sprintf("the baseline request for %s failed: %s", base.Name, baseObs.Snippet)
		case anyUnstable:
			reason = "at least one non-baseline response was not reproducible across repeats, so a body difference cannot be trusted"
		case !anyNonBase200:
			reason = "no non-baseline identity received a stable HTTP 200 (denied or errored), so there is no read to compare"
		case !anyDiff:
			reason = "every non-baseline 200 body was identical to the baseline control body, so no authorization differential was observed"
		default:
			reason = "a non-baseline body differed from the baseline but carried neither the object id nor a sensitive field"
		}
		fmt.Fprintf(&b, "\ncontrol comparison: baseline %s (status=%d len=%d fp=%s) vs non-baseline identities -> %s\n",
			base.Name, baseObs.Status, baseObs.Len, orNone(baseObs.FP), reason)
		fmt.Fprintf(&b, "VERDICT: NOT CONFIRMED — %s.\n", reason)
	}

	return actool.Text(authzRedact(b.String(), secrets)), nil
}

// authzEvidencePhrase describes why a candidate body qualified.
func authzEvidencePhrase(r *authzRow, objID string) string {
	parts := make([]string, 0, 2)
	if r.IDEcho {
		parts = append(parts, fmt.Sprintf("echoes the object id %q", objID))
	}
	if r.Field != "" {
		parts = append(parts, fmt.Sprintf("carries sensitive field %q", r.Field))
	}
	if len(parts) == 0 {
		return "met the read criteria"
	}
	return strings.Join(parts, " and ")
}
