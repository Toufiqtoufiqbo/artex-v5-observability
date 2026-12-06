package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// Login attempts an authentication POST (or GET) and stores the identity with
// the host. Two identity paths work, both useful in practice:
//   - the browser-style path: the response sets a cookie → shared jar replayed
//     by every later HTTPRequest to the same host (see TestSessionCookieJar)
//   - the API-style path: the response returns a token → it is pinned via
//     setSessionHeaders so every later call sends Authorization
// The verdict "authenticated" is decided from the response body, and the raw
// exchange is always returned so it can be cited as evidence.
func newLoginTool() actool.CoreTool {
	schema := obj(map[string]any{
		"url": str("Absolute login endpoint URL."),
		"username": str("Username or email."),
		"password": str("Password."),
		"username_param": map[string]any{
			"type":        "string",
			"description": "Body/query parameter name for the username. Default: \"username\". For email login pass the actual param name.",
			"default":     "username",
		},
		"password_param":   map[string]any{"type": "string", "description": "Default: \"password\".", "default": "password"},
		"method":           map[string]any{"type": "string", "enum": []string{"POST", "GET"}, "description": "Default POST."},
		"json":             map[string]any{"type": "boolean", "description": "Send the credentials as a JSON body (default form-encoded). Use when the endpoint expects JSON."},
		"headers":          map[string]any{"type": "object", "description": "Extra request headers.", "additionalProperties": map[string]any{"type": "string"}},
		"timeout_ms":       intp("Timeout in ms (default 30000)."),
		"insecure":         map[string]any{"type": "boolean", "description": "Skip TLS verification."},
	}, "url")

	desc := "Attempt an authentication login against a target you have credentials for. The cookie (browser path) or returned token (API path) is stored and replayed automatically by HTTPRequest and the oracles. Returns the raw exchange plus an \"authenticated\" verdict derived from the response, to be cited as evidence."
	return writeTool("Login", desc, schema, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			URL           string            `json:"url"`
			Username      string            `json:"username"`
			Password      string            `json:"password"`
			UsernameParam string            `json:"username_param"`
			PasswordParam string            `json:"password_param"`
			Method        string            `json:"method"`
			JSON          bool              `json:"json"`
			Headers       map[string]string `json:"headers"`
			TimeoutMS     int               `json:"timeout_ms"`
			Insecure      bool              `json:"insecure"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("Login: " + err.Error()), nil
		}
		if strings.TrimSpace(a.URL) == "" {
			return actool.Errorf("Login: url is required"), nil
		}
		if strings.TrimSpace(a.Username) == "" || strings.TrimSpace(a.Password) == "" {
			return actool.Errorf("Login: username and password are required"), nil
		}
		up := strings.TrimSpace(a.UsernameParam)
		if up == "" {
			up = "username"
		}
		pp := strings.TrimSpace(a.PasswordParam)
		if pp == "" {
			pp = "password"
		}
		method := strings.ToUpper(strings.TrimSpace(a.Method))
		if method == "" {
			method = "POST"
		}
		// Credentials never travel in a query string: a URL is persisted verbatim
		// by the recording proxy's traffic index (and by any access log in front of
		// the target), so `GET /login?username=x&password=y` writes the operator's
		// secret into a searchable database. A GET login is therefore sent as a
		// form POST — the parameter names are unchanged, only the channel moves.
		if method == "GET" {
			method = "POST"
			a.JSON = false
		}

		var body string
		var callURL = a.URL
		switch {
		case a.JSON:
			obj := map[string]string{up: a.Username, pp: a.Password}
			b, _ := json.Marshal(obj)
			body = string(b)
		default:
			body = loginFormEncode(up, a.Username, pp, a.Password)
		}

		call := httpCall{
			Method: method, URL: callURL, Headers: a.Headers, Body: body,
			Insecure: a.Insecure, Timeout: time.Duration(a.TimeoutMS) * time.Millisecond,
		}
		if call.Timeout <= 0 {
			call.Timeout = httpDefaultTimeout
		}

		res, err := doHTTP(ctx, call)
		if err != nil {
			return actool.Errorf("Login: " + err.Error()), nil
		}

		resp := string(res.Body)

		// Browser path: the jar already stores the cookies from this response.
		// API path: pin the returned token as a session header.
		host := sessionKey(a.URL)
		var token string
		var aux map[string]any
		if json.Unmarshal([]byte(resp), &aux) == nil {
			for _, key := range []string{"token", "access_token", "jwt"} {
				if s, ok := aux[key].(string); ok && s != "" {
					token = s
					break
				}
			}
		}
		// Verdict: 2xx and the body doesn't say the credentials were rejected.
		// Some login APIs return 200 with an error payload, some return 401 —
		// combining both signals keeps the verdict useful. A token in the body is
		// NOT on its own a successful login: a failed attempt that happens to quote
		// a token-shaped error message would otherwise be pinned as a live session
		// and then replayed as one by every later request.
		authenticated := res.Status >= 200 && res.Status < 300 && !looksFailed(resp)

		// The credential is only pinned when the login actually succeeded.
		if authenticated && token != "" {
			setSessionHeaders(host, map[string]string{"Authorization": "Bearer " + token})
		}

		// The snippet is redacted, not trimmed: a login response body IS the
		// credential for API logins, and this text is persisted in the transcript,
		// the activity row and the worker trace — where the LLM can read it back and
		// echo it through any later tool output. A shaped token becomes a marker;
		// anything else is replaced as well, because only the operator's own
		// knowledge of a successful login makes the raw body useful.
		snippet := redactLoginBody(resp)

		var b strings.Builder
		fmt.Fprintf(&b, "login status=%d url=%s username_param=%s password_param=%s method=%s\n", res.Status, a.URL, up, pp, method)
		fmt.Fprintf(&b, "authenticated=%t\n", authenticated)
		fmt.Fprintf(&b, "response_snippet: %s\n", snippet)
		if token != "" && authenticated {
			fmt.Fprintf(&b, "note: token stored as Authorization header for %s (will be replayed by HTTPRequest/Probes/Crawl)\n", host)
		} else if token != "" {
			fmt.Fprintf(&b, "note: the response contained a token-shaped field but the login did not clearly succeed (status %d); it was NOT pinned as a session\n", res.Status)
		} else {
			fmt.Fprintf(&b, "note: cookies from this response are stored in the shared session jar for %s\n", host)
		}
		return actool.Text(b.String()), nil
	})
}

// loginSensitiveRe finds the byte ranges a login response may carry as secrets:
// JSON string values of token-ish keys, and Authorization/Yw (basic) header
// values in a raw response.
var loginSensitiveRe = regexp.MustCompile(`(?i)(("?(token|access_token|id_token|refresh_token|api_key|apikey|secret|password|session|auth)"?\s*[:=]\s*")[^"]*("|)|(Authorization\s*[:=]\s*\S+(?:\s+\S+)?))`)

// redactLoginBody replaces credential-shaped spans with a marker and caps the
// length. A tool result is persisted verbatim (transcript, activity, worker
// trace), so the raw body of a login response — which for an API login IS the
// credential — must never reach any of them.
func redactLoginBody(resp string) string {
	redacted := loginSensitiveRe.ReplaceAllString(resp, "$2[REDACTED]")
	redacted = strings.ReplaceAll(redacted, "\n", " ")
	if len(redacted) > 300 {
		redacted = redacted[:300] + " ... [truncated]"
	}
	return redacted
}

func looksFailed(resp string) bool {
	low := strings.ToLower(strings.TrimSpace(resp))
	for _, bad := range []string{
		"invalid", "incorrect", "denied", "unauthorized", "authentication failed",
		"invalid credentials", "not authenticated", "failed to authenticate",
		"bad username", "bad password", "login failed", "error",
	} {
		if strings.Contains(low, bad) {
			return true
		}
	}
	return false
}

func loginFormEncode(up, username, pp, password string) string {
	v := strings.Builder{}
	v.WriteString(loginEscape(up) + "=" + loginEscape(username))
	if v.Len() > 0 {
	}
	v.WriteString("&" + loginEscape(pp) + "=" + loginEscape(password))
	return v.String()
}

// loginEscape is a minimal form-url encoder for the two credential values.
func loginEscape(s string) string {
	r := strings.NewReplacer("%", "%25", "+", "%2B", "&", "%26", "=", "%3D", " ", "+", "#", "%23")
	return r.Replace(s)
}
