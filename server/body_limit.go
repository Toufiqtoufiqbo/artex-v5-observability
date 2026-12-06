package server

import "net/http"

// uploadBodyRoutes are the endpoints that carry files (not JSON objects) and
// therefore set their own, larger MaxBytesReader / multipart budget. The global
// body limit must not pre-truncate them, so they are exempt from limitBodyRoutes.
var uploadBodyRoutes = map[string]bool{
	"/api/workspace/upload": true,
	"/api/chat/upload":      true,
	"/api/skills/upload":    true,
}

// limitBodyRoutes caps every other API request body with http.MaxBytesReader.
// A body beyond the cap fails to decode (400) instead of being allocated in
// full, and MaxBytesReader marks the connection close so the peer cannot keep
// streaming into an abandoned request. Per-handler decode() calls already did
// this; this middleware covers the handlers that were missed, so a single
// multi-gigabyte JSON body can no longer OOM the process.
func limitBodyRoutes(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !uploadBodyRoutes[r.URL.Path] && r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}