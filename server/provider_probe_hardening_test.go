package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func jsonNewEncoder(w http.ResponseWriter) *json.Encoder { return json.NewEncoder(w) }

// POST /api/llm/models used to dial a caller-supplied base_url with a bare
// transport and attach the STORED profile key to it, which made it a
// credential-exfiltrating SSRF (the response body came back to the caller). The
// destination must now be authorized by trusted configuration before any
// connection is attempted.
func TestPgListModelsRefusesUnauthorizedDestination(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	s := &Server{m: m}

	var dials int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dials++
		fprintJSON(w, map[string]any{"data": []map[string]string{{"id": "secret-model"}}})
	}))
	defer srv.Close()

	body := `{"provider":"openai","base_url":"` + srv.URL + `/v1","api_key":"sk-caller-supplied"}`
	rec := httptest.NewRecorder()
	s.pgListModels(rec, httptest.NewRequest("POST", "/api/llm/models", strings.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if dials != 0 {
		t.Fatalf("unauthorized destination was dialed %d time(s)", dials)
	}
	if strings.Contains(rec.Body.String(), "secret-model") {
		t.Fatalf("response from an unauthorized destination was returned: %s", rec.Body.String())
	}
}

// With a stored profile id but no trusted base URL, the stored key must never be
// attached to a request that goes anywhere.
func TestPgListModelsStoredKeyNeverLeavesUnauthorized(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	s := &Server{m: m}

	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		fprintJSON(w, map[string]any{"data": []map[string]string{}})
	}))
	defer srv.Close()

	// profile_id is present (the handler would read the stored key for it); the
	// destination is still unauthorized, so nothing may be sent at all.
	body := `{"provider":"openai","base_url":"` + srv.URL + `/v1","api_key":"sk-caller","profile_id":1}`
	rec := httptest.NewRecorder()
	s.pgListModels(rec, httptest.NewRequest("POST", "/api/llm/models", strings.NewReader(body)))
	if gotAuth != "" {
		t.Fatal("a stored profile key reached an unauthorized destination")
	}
}

func fprintJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = jsonNewEncoder(w).Encode(v)
}