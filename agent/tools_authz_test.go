package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func callAuthzMatrix(t *testing.T, in map[string]any) (string, bool) {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	res, err := newAuthzMatrixTool().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	return res.Flatten(), res.IsError
}

// TestAuthzMatrixVulnerableConfirms: the anon control is denied, while userA
// receives the object body with the requested id echoed -> CONFIRMED.
func TestAuthzMatrixVulnerableConfirms(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"id":1,"email":"alice@lab.local","role":"admin"}`)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":"forbidden"}`)
	}))
	defer srv.Close()
	seedLoopbackScope(t, srv.URL)

	out, isErr := callAuthzMatrix(t, map[string]any{
		"url":              srv.URL + "/api/Users/1",
		"method":           "GET",
		"identities":       []map[string]any{{"name": "anon", "headers": map[string]string{}}, {"name": "userA", "headers": map[string]string{"Authorization": "Bearer dummy-token-A"}}},
		"sensitive_fields": []string{"email", "role"},
	})
	if isErr {
		t.Fatalf("unexpected tool error:\n%s", out)
	}
	t.Log("\n" + out)
	if !strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("a stable 200 body with an id echo under userA must confirm:\n%s", out)
	}
	if !strings.Contains(out, "id-echo") || !strings.Contains(out, "object_identifier=1") {
		t.Fatalf("verdict must cite the echoed object id:\n%s", out)
	}
}

// TestAuthzMatrixSafeDoesNotConfirm: every non-owner identity is denied.
func TestAuthzMatrixSafeDoesNotConfirm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":"forbidden"}`)
	}))
	defer srv.Close()
	seedLoopbackScope(t, srv.URL)

	out, isErr := callAuthzMatrix(t, map[string]any{
		"url":              srv.URL + "/api/Users/1",
		"identities":       []map[string]any{{"name": "anon", "headers": map[string]string{}}, {"name": "userA", "headers": map[string]string{"Authorization": "Bearer dummy-token-A"}}, {"name": "userB", "headers": map[string]string{"Cookie": "session=dummy-B"}}},
		"sensitive_fields": []string{"email", "role"},
	})
	if isErr {
		t.Fatalf("unexpected tool error:\n%s", out)
	}
	t.Log("\n" + out)
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("denied identities must not confirm:\n%s", out)
	}
	if !strings.Contains(out, "denied (403)") {
		t.Fatalf("table should record the 403 denials:\n%s", out)
	}
}

// TestAuthzMatrixSameBodyDoesNotConfirm: all identities receive the same public
// body, so there is no authorization differential even when the id is echoed.
func TestAuthzMatrixSameBodyDoesNotConfirm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ok","id":1,"email":"public@lab.local"}`)
	}))
	defer srv.Close()
	seedLoopbackScope(t, srv.URL)

	out, isErr := callAuthzMatrix(t, map[string]any{
		"url":              srv.URL + "/api/Users/1",
		"identities":       []map[string]any{{"name": "anon", "headers": map[string]string{}}, {"name": "userA", "headers": map[string]string{"Authorization": "Bearer dummy-token-A"}}},
		"sensitive_fields": []string{"email", "role"},
	})
	if isErr {
		t.Fatalf("unexpected tool error:\n%s", out)
	}
	t.Log("\n" + out)
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("identical bodies must not confirm:\n%s", out)
	}
	if !strings.Contains(out, "same body as baseline") {
		t.Fatalf("table should say the body matched the control:\n%s", out)
	}
}

// TestAuthzMatrixRejectsWriteMethod: only GET/HEAD are accepted, and the
// rejection must happen before any request is sent.
func TestAuthzMatrixRejectsWriteMethod(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		fmt.Fprint(w, `{"id":1}`)
	}))
	defer srv.Close()
	seedLoopbackScope(t, srv.URL)

	out, isErr := callAuthzMatrix(t, map[string]any{
		"url":              srv.URL + "/api/Users/1",
		"method":           "POST",
		"identities":       []map[string]any{{"name": "anon", "headers": map[string]string{}}, {"name": "userA", "headers": map[string]string{"Authorization": "Bearer dummy-token-A"}}},
		"sensitive_fields": []string{"email"},
	})
	if !isErr {
		t.Fatalf("POST must be rejected:\n%s", out)
	}
	if !strings.Contains(out, "AuthzMatrix is read-only (GET/HEAD only)") {
		t.Fatalf("error should state the read-only restriction:\n%s", out)
	}
	if got := atomic.LoadInt64(&hits); got != 0 {
		t.Fatalf("no request may be sent for a rejected method; server saw %d hits", got)
	}
}

// TestAuthzMatrixRedactsCredentials: the dummy secret must never appear in the
// result, even when the target echoes the credential into its body.
func TestAuthzMatrixRedactsCredentials(t *testing.T) {
	const secret = "DUMMY_SECRET_TOKEN_abc123"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":1,"email":"alice@lab.local","token":%q}`, auth)
	}))
	defer srv.Close()
	seedLoopbackScope(t, srv.URL)

	out, isErr := callAuthzMatrix(t, map[string]any{
		"url":              srv.URL + "/api/Users/1",
		"identities":       []map[string]any{{"name": "anon", "headers": map[string]string{}}, {"name": "userA", "headers": map[string]string{"Authorization": "Bearer " + secret}}},
		"sensitive_fields": []string{"email"},
	})
	if isErr {
		t.Fatalf("unexpected tool error:\n%s", out)
	}
	t.Log("\n" + out)
	if strings.Contains(out, secret) {
		t.Fatalf("credential value leaked into result text:\n%s", out)
	}
	if !strings.Contains(out, "<redacted>") {
		t.Fatalf("header values must be shown as <redacted>:\n%s", out)
	}
	if !strings.Contains(out, "Authorization=<redacted>") {
		t.Fatalf("only the header name may be shown:\n%s", out)
	}
}

// TestAuthzMatrixFlakyDoesNotConfirm: a different body on the repeat is not a
// reproducible differential and must stay unconfirmed.
func TestAuthzMatrixFlakyDoesNotConfirm(t *testing.T) {
	var n int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":"forbidden"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":1,"email":"alice@lab.local","n":%d}`, atomic.AddInt64(&n, 1))
	}))
	defer srv.Close()
	seedLoopbackScope(t, srv.URL)

	out, isErr := callAuthzMatrix(t, map[string]any{
		"url":              srv.URL + "/api/Users/1",
		"identities":       []map[string]any{{"name": "anon", "headers": map[string]string{}}, {"name": "userA", "headers": map[string]string{"Authorization": "Bearer dummy-token-A"}}},
		"sensitive_fields": []string{"email", "role"},
	})
	if isErr {
		t.Fatalf("unexpected tool error:\n%s", out)
	}
	t.Log("\n" + out)
	if strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("a non-reproducible body must not confirm:\n%s", out)
	}
	if !strings.Contains(out, "unstable across repeats") {
		t.Fatalf("table should record the instability:\n%s", out)
	}
}
