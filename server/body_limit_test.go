package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A single oversized JSON body used to be allocated in full by every handler that
// read r.Body directly (a multi-gigabyte POST could OOM the process). The API
// chain now caps it; the upload routes keep their own, larger budgets.
func TestLimitBodyRoutesCapsJSON(t *testing.T) {
	var read, bodyLen int
	h := limitBodyRoutes(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 1<<20)
		for {
			n, err := r.Body.Read(buf)
			read += n
			if err != nil {
				break
			}
			if read > maxJSONBodyBytes {
				break
			}
		}
		bodyLen = read
		w.WriteHeader(http.StatusNoContent)
	}))

	// ~7 MiB of JSON-ish payload against a 4 MiB cap.
	payload := append(bytes.Repeat([]byte(`{"a":"`), 900000), []byte(`"}`)...)
	if len(payload) <= maxJSONBodyBytes {
		t.Fatalf("test payload (%d) must exceed the %d cap", len(payload), maxJSONBodyBytes)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/tasks", strings.NewReader(string(payload))))

	if bodyLen > maxJSONBodyBytes {
		t.Fatalf("handler read %d bytes, more than the %d cap", bodyLen, maxJSONBodyBytes)
	}
	if read >= len(payload) {
		t.Fatalf("the whole %d-byte body was delivered; the cap did not apply", len(payload))
	}
}

func TestLimitBodyRoutesExemptsUploads(t *testing.T) {
	var read int
	h := limitBodyRoutes(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 1<<20)
		for {
			n, err := r.Body.Read(buf)
			read += n
			if err != nil {
				break
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	big := bytes.Repeat([]byte("x"), maxJSONBodyBytes+ (1<<20))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/workspace/upload", bytes.NewReader(big)))
	if read != len(big) {
		t.Fatalf("upload body was truncated: read %d of %d", read, len(big))
	}
}