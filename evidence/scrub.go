package evidence

import (
	"bytes"
	"net/url"
	"regexp"
	"strings"
)

// Secret scrubbing for evidence snapshots.
//
// The traffic store keeps raw wire bytes so an operator can inspect them under
// their own access controls, but an evidence snapshot is what gets shown in
// findings, exported, and handed to other agents. Binding a proof exchange must
// not silently copy credentials (Authorization/Cookie headers, session cookies,
// tokens, API keys, passwords, JWTs, admin keys) into that portable artifact.
//
// Redaction is conservative: it targets credential-shaped keys and values, not
// arbitrary high-entropy content, so measured proofs remain intact. A redacted
// snapshot is still internally verifiable: hashes and lengths are recomputed on
// the scrubbed bytes before storage, and `checkSnapshotBody` checks them against
// the scrubbed file.

// secretPlaceholder is what replaces any secret value.
const secretPlaceholder = "[REDACTED]"

// headerSecretNames are header names whose entire value is a credential.
var headerSecretNames = regexp.MustCompile(`(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-auth-token[a-z-]*|x-session[a-z-]*|x-csrf-token|api-key|apikey|x-amz-security-token|x-goog-api-key)\s*:\s*.*$`)

// valueSecretKeys match `"name": "..."`, `name=...`, `name: ...`, `name":"..."`
// where name is credential-like; the value (quoted or bare token) is redacted.
var valueSecretKeys = regexp.MustCompile(`(?i)("|')?(password|passwd|pwd|secret|secret_key|client_secret|api_key|apikey|access_token|refresh_token|id_token|auth_token|token|session|sessionid|session_id|authorization|auth|private_key|secret_token|admin_token|api_token|key|credentials)("|')?(\s*[:=]\s*)("([^"]*)"|'([^']*)'|[A-Za-z0-9._\-+/=]+)`)

// bearerBasic scrubs "Bearer xxx" / "Basic xxx" anywhere in text.
var bearerBasic = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._\-+/=:~]+`)

// jwtRe matches a JWT: three base64url segments.
var jwtRe = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b`)

// scrubString applies value/key scrubbing to one text (header block or body).
func scrubString(s string) string {
	if s == "" {
		return s
	}
	out := headerSecretNames.ReplaceAllString(s, "$1: "+secretPlaceholder)
	out = valueSecretKeys.ReplaceAllStringFunc(out, func(m string) string {
		// Rebuild preserving key + separator, replacing only the value.
		loc := valueSecretKeys.FindStringSubmatchIndex(m)
		// submatch 4 = separator, value starts after it
		sepEnd := loc[9] // end of group 4 ("\s*[:=]\s*")
		return m[:sepEnd] + secretPlaceholder
	})
	out = bearerBasic.ReplaceAllString(out, "$1 "+secretPlaceholder)
	out = jwtRe.ReplaceAllString(out, secretPlaceholder)
	return out
}

// ScrubSecrets returns a copy of b with credential-shaped content redacted.
func ScrubSecrets(b []byte) []byte {
	return bytes.ReplaceAll([]byte(scrubString(string(b))), []byte(secretPlaceholder+secretPlaceholder), []byte(secretPlaceholder))
}

// scrubHeader scrubs a raw header block.
func scrubHeader(h string) string { return scrubString(h) }

// scrubURL makes a recorded URL safe to carry in a portable snapshot. Two
// classes of credential live in the URL itself rather than in the headers, and
// both survive scrubHeader/ScrubSecrets when the URL is carried verbatim:
//
//   - userinfo ("user:password@host") — never needed to identify a finding, and
//     remote MCP destinations reject that form outright (mcphttp), so there is
//     no legitimate form of it to preserve;
//   - query parameters named like credentials (?password=, ?token=, ?api_key=),
//     which the value scrubbing would catch in a body but not in a path.
//
// The scheme/host/path are preserved so the finding still points at the proof;
// only the credential-bearing parts are rewritten.
func scrubURL(raw string) string {
	if raw == "" {
		return raw
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		// Unparsable URLs are still scrubbed as text rather than stored raw.
		return scrubString(raw)
	}
	u.User = nil
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			if credentialParamRe.MatchString(k) {
				q.Set(k, secretPlaceholder)
			}
		}
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// credentialParamRe matches query/fragment parameter names that carry secrets.
var credentialParamRe = regexp.MustCompile(`(?i)^(password|passwd|pwd|secret|secret_key|client_secret|api_key|apikey|access_token|refresh_token|id_token|auth_token|token|session|sessionid|session_id|authorization|auth|private_key|admin_token|api_token|credentials|signature|sig)$`)
