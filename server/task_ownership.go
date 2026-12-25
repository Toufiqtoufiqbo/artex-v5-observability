package server

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Level 2 — per-user task isolation.
//
// Every task carries tasks.owner_username. Admins see and manage every task;
// operator and viewer accounts only their own. Un-owned legacy rows (owner '')
// are admin-only. Ownership is always read from PostgreSQL (never cached), so
// an admin task transfer takes effect on the next request.

// taskVisibleTo reports whether a caller may see/handle a task with the given
// owner username.
func taskVisibleTo(u authUser, owner string) bool {
	if u.Role == db.RoleAdmin {
		return true
	}
	owner = strings.TrimSpace(owner)
	return owner != "" && strings.EqualFold(owner, strings.TrimSpace(u.Username))
}

// taskPathID extracts the numeric id from /api/tasks/{id}[/...] or
// /api/task-archives/{id}[/...]. ok=false for collection routes and batch
// routes (non-numeric segments), which are left to the handler.
//
// The segment is parsed with strconv.ParseInt exactly like the handlers do
// (pathInt / canonicalTaskID / strconv.ParseInt all accept a leading '+'):
// a request such as /api/tasks/+42, or /api/tasks/%2B42 which decodes to the
// same path segment, must resolve to the SAME task id here so it cannot skip
// the ownership check only to be resolved to task 42 by the handler.
func taskPathID(path string) (kind string, id int64, ok bool) {
	var rest string
	switch {
	case strings.HasPrefix(path, "/api/tasks/"):
		kind, rest = "task", strings.TrimPrefix(path, "/api/tasks/")
	case strings.HasPrefix(path, "/api/task-archives/"):
		kind, rest = "archive", strings.TrimPrefix(path, "/api/task-archives/")
	default:
		return "", 0, false
	}
	seg := rest
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		seg = rest[:i]
	}
	if seg == "" {
		return "", 0, false
	}
	n, err := strconv.ParseInt(seg, 10, 64)
	if err != nil || n <= 0 {
		return "", 0, false
	}
	return kind, n, true
}

// taskOwnershipMiddleware enforces task ownership on the task lifecycle routes
// (/api/tasks/{id}..., /api/task-archives/{id}...) and on explicit task
// selectors (?task=<id> / ?task_id=<id>) wherever an endpoint accepts one.
// It runs inside requireAuth (actor on the context) and inside the audit
// middleware, so a 403 is recorded. A missing task/archive is left to the
// handler to answer 404.
func (s *Server) taskOwnershipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := authUserFrom(r)
		if !ok || u.Role == db.RoleAdmin {
			next.ServeHTTP(w, r)
			return
		}
		if s.m == nil || s.m.pg == nil {
			// Routes that need PostgreSQL answer 503 themselves.
			next.ServeHTTP(w, r)
			return
		}
		if kind, id, ok := taskPathID(r.URL.Path); ok {
			if !s.checkPathOwner(w, u, kind, id) {
				return
			}
		}
		for _, key := range []string{"task", "task_id"} {
			raw := strings.TrimSpace(r.URL.Query().Get(key))
			if raw == "" {
				continue
			}
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || id <= 0 {
				continue // "active" / non-numeric selectors are resolved by the handler
			}
			if !s.checkPathOwner(w, u, "task", id) {
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// checkPathOwner writes 403 when the addressed task/archive exists and belongs
// to someone else; it writes 503 on a database error. It returns false when it
// answered the request.
func (s *Server) checkPathOwner(w http.ResponseWriter, u authUser, kind string, id int64) bool {
	var (
		owner string
		found bool
		err   error
	)
	if kind == "archive" {
		owner, found, err = s.m.pg.GetTaskArchiveOwner(id)
	} else {
		owner, found, err = s.m.pg.GetTaskOwner(id)
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return false
	}
	if found && !taskVisibleTo(u, owner) {
		writeErr(w, http.StatusForbidden, "无权访问该任务")
		return false
	}
	return true
}

// authorizeTaskAccess enforces ownership for a task already resolved by a
// handler whose route carries the task id in a body or a non-standard query
// parameter (so taskOwnershipMiddleware cannot see it). It writes 403/503 and
// returns false when the caller may not act on the task.
func (s *Server) authorizeTaskAccess(w http.ResponseWriter, r *http.Request, taskID string) bool {
	u, ok := authUserFrom(r)
	if !ok || u.Role == db.RoleAdmin {
		return true
	}
	id, err := strconv.ParseInt(strings.TrimSpace(taskID), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusForbidden, "无权访问该任务")
		return false
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return false
	}
	owner, found, err := s.m.pg.GetTaskOwner(id)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return false
	}
	if !found || !taskVisibleTo(u, owner) {
		writeErr(w, http.StatusForbidden, "无权访问该任务")
		return false
	}
	return true
}

// requireTaskIDsAccess gates batch task operations. Admin passes. Invalid or
// missing ids are left to the handler's per-item errors; if any existing task is
// owned by another account the whole request is refused (403) before any
// mutation runs.
func (s *Server) requireTaskIDsAccess(w http.ResponseWriter, r *http.Request, ids []string) bool {
	u, ok := authUserFrom(r)
	if !ok || u.Role == db.RoleAdmin {
		return true
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return false
	}
	for _, raw := range ids {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 {
			continue
		}
		owner, found, err := s.m.pg.GetTaskOwner(id)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
			return false
		}
		if found && !taskVisibleTo(u, owner) {
			writeErr(w, http.StatusForbidden, "无权操作所选任务")
			return false
		}
	}
	return true
}

// requireArchiveIDsAccess is the archive-id counterpart of
// requireTaskIDsAccess: the owner is resolved through the archive's task.
func (s *Server) requireArchiveIDsAccess(w http.ResponseWriter, r *http.Request, ids []int64) bool {
	u, ok := authUserFrom(r)
	if !ok || u.Role == db.RoleAdmin {
		return true
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return false
	}
	for _, id := range ids {
		owner, found, err := s.m.pg.GetTaskArchiveOwner(id)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
			return false
		}
		if found && !taskVisibleTo(u, owner) {
			writeErr(w, http.StatusForbidden, "无权操作所选任务归档")
			return false
		}
	}
	return true
}

// taskOwnerForNewChild resolves the owner of an orchestrator-spawned task: the
// calling agent run's task (trusted RunInfo) first, then the parent_ref task,
// then the active task.
func (s *Server) taskOwnerForNewChild(ctx context.Context, parentRef string) string {
	if s.m == nil || s.m.pg == nil {
		return ""
	}
	lookup := func(raw string) (string, bool) {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 {
			return "", false
		}
		owner, found, err := s.m.pg.GetTaskOwner(id)
		if err != nil || !found {
			return "", false
		}
		return owner, true
	}
	if ri := agent.RunInfoFrom(ctx); ri.TaskID > 0 {
		if owner, ok := lookup(strconv.FormatInt(ri.TaskID, 10)); ok {
			return owner
		}
	}
	if target := strings.TrimSpace(parentRef); target != "" {
		if owner, ok := lookup(target); ok {
			return owner
		}
	}
	if at := s.m.ActiveTask(); at != nil {
		if owner, ok := lookup(at.ID); ok {
			return owner
		}
	}
	return ""
}
