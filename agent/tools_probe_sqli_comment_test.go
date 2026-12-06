package agent

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A trailing clause (`AND password=...`) plus AND>OR precedence defeats the
// bare `' OR '1'='1`. The comment-terminated variants must still confirm.
func TestProbeSQLiBooleanCommentTerminated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		email := b["email"]
		if strings.Contains(email, "OR 1=1--") || strings.Contains(email, "OR '1'='1'--") {
			w.WriteHeader(200)
			fmt.Fprint(w, "AUTH_OK")
			return
		}
		w.WriteHeader(401)
		fmt.Fprint(w, "DENIED")
	}))
	defer srv.Close()
	seedLoopbackScope(t, srv.URL)

	out := probe(t, map[string]any{
		"kind": "sqli_boolean", "url": srv.URL + "/login", "param": "email",
		"method": "POST", "body_format": "json", "extra": map[string]string{"password": "x"},
	})
	if !strings.Contains(out, "VERDICT: CONFIRMED") {
		t.Fatalf("expected CONFIRMED via comment-terminated payload:\n%s", out)
	}
}
