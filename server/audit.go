package server

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/db"
)

// Level 2 — audit trail. Every authenticated state-changing API request is
// recorded after the handler finishes: actor, role, method, path, outcome
// status and client IP. The request body and headers are never captured, so
// passwords, bearer tokens and target payloads cannot end up in the log.

const (
	auditMaxActorRunes  = 128
	auditMaxPathRunes   = 512
	auditMaxRoleRunes   = 32
	auditMaxIPRunes     = 64
	auditInsertTimeout  = 2 * time.Second
	auditDefaultPageLen = 50
	auditMaxPageLen     = 200
)

// isAuditMethod reports whether method changes state and therefore belongs in
// the audit trail.
func isAuditMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// sanitizeAuditField makes an arbitrary string safe to store in a log column:
// invalid UTF-8 and control characters are replaced and the value is bounded.
func sanitizeAuditField(s string, maxRunes int) string {
	s = strings.ToValidUTF8(s, "")
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if unicode.IsControl(r) {
			r = ' '
		}
		out = append(out, r)
	}
	if len(out) > maxRunes {
		out = out[:maxRunes]
	}
	return strings.TrimSpace(string(out))
}

// auditResponseWriter captures the status code the handler sends while staying
// transparent to the handler.
type auditResponseWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *auditResponseWriter) WriteHeader(code int) {
	if !w.wrote {
		w.status = code
		w.wrote = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *auditResponseWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.status = http.StatusOK
		w.wrote = true
	}
	return w.ResponseWriter.Write(b)
}

// Flush forwards streaming flushes so wrapping does not change behaviour;
// Unwrap lets http.ResponseController reach the underlying writer.
func (w *auditResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *auditResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// auditMiddleware records every state-changing request that reaches a handler.
// It sits inside requireAuth so the authenticated actor is on the context.
// Requests rejected by requireAuth (401/403) are recorded by requireAuth itself;
// non-mutating methods are not recorded.
func (s *Server) auditMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAuditMethod(r.Method) {
			next.ServeHTTP(w, r)
			return
		}
		aw := &auditResponseWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(aw, r)
		u, _ := authUserFrom(r)
		s.writeAudit(r, u.Username, u.Role, aw.status)
	})
}

// writeAudit appends one row. It is best effort: a missing database or a failed
// insert is logged and never turns an otherwise completed request into an
// error. context.WithoutCancel keeps the insert from being dropped just because
// the client disconnected after sending its request.
func (s *Server) writeAudit(r *http.Request, actor, role string, status int) {
	if s == nil || s.m == nil || s.m.pg == nil || !isAuditMethod(r.Method) {
		return
	}
	e := db.AuditEntry{
		Actor:    sanitizeAuditField(actor, auditMaxActorRunes),
		Role:     sanitizeAuditField(role, auditMaxRoleRunes),
		Method:   r.Method,
		Path:     sanitizeAuditField(r.URL.Path, auditMaxPathRunes),
		Status:   status,
		RemoteIP: sanitizeAuditField(loginClientKey(r), auditMaxIPRunes),
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), auditInsertTimeout)
	defer cancel()
	if err := s.m.pg.InsertAudit(ctx, e); err != nil {
		log.Printf("[audit] insert failed: %v", err)
	}
}

// GET /api/audit-log — admin-only audit trail, newest first, cursor paginated.
//
// Query parameters: actor (exact, case-insensitive), method, path (prefix),
// status, since / until (RFC3339), before_id (cursor from next_before_id),
// limit (1..200, default 50).
func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	if _, ok := requireAdmin(w, r); !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	qv := r.URL.Query()
	limit := queryIntDefault(qv.Get("limit"), auditDefaultPageLen, auditMaxPageLen)
	q := db.AuditQuery{
		Actor:      strings.TrimSpace(qv.Get("actor")),
		Method:     strings.ToUpper(strings.TrimSpace(qv.Get("method"))),
		PathPrefix: strings.TrimSpace(qv.Get("path")),
		Limit:      limit,
	}
	if v := strings.TrimSpace(qv.Get("status")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 999 {
			writeErr(w, http.StatusBadRequest, "status 参数无效")
			return
		}
		q.Status = n
	}
	if v := strings.TrimSpace(qv.Get("before_id")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeErr(w, http.StatusBadRequest, "before_id 参数无效")
			return
		}
		q.BeforeID = n
	}
	for _, f := range []struct {
		key string
		dst **time.Time
	}{{"since", &q.Since}, {"until", &q.Until}} {
		if v := strings.TrimSpace(qv.Get(f.key)); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				writeErr(w, http.StatusBadRequest, f.key+" 必须是 RFC3339 时间")
				return
			}
			*f.dst = &t
		}
	}

	entries, err := pg.ListAudit(q)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取审计日志失败: "+err.Error())
		return
	}
	var next int64
	if len(entries) == limit && len(entries) > 0 {
		next = entries[len(entries)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entries":        entries,
		"next_before_id": next,
	})
}
