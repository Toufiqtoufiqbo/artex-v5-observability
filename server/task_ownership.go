package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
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

// taskPathID extracts the numeric id from /api/tasks/{id}[/...],
// /api/task-archives/{id}[/...], /api/exploration/findings/{id}[/...] or
// /api/intercept/task/{id}[/...]. ok=false for collection routes and batch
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
	case strings.HasPrefix(path, "/api/exploration/findings/"):
		kind, rest = "finding", strings.TrimPrefix(path, "/api/exploration/findings/")
	case strings.HasPrefix(path, "/api/intercept/task/"):
		kind, rest = "task", strings.TrimPrefix(path, "/api/intercept/task/")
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
			if key == "task" && strings.EqualFold(raw, "active") {
				// ?task=active resolves to the process-wide active task, which
				// may belong to another account; refuse before the handler runs.
				if at := s.m.ActiveTask(); at != nil {
					id, err := strconv.ParseInt(at.ID, 10, 64)
					if err == nil && id > 0 && !s.checkPathOwner(w, u, "task", id) {
						return
					}
				}
				continue
			}
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || id <= 0 {
				continue // non-numeric selectors are resolved by the handler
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
	switch kind {
	case "archive":
		owner, found, err = s.m.pg.GetTaskArchiveOwner(id)
	case "finding":
		owner, found, err = s.m.pg.GetFindingOwner(id)
	default:
		owner, found, err = s.m.pg.GetTaskOwner(id)
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return false
	}
	if found && !taskVisibleTo(u, owner) {
		msg := "无权访问该任务"
		if kind == "finding" {
			msg = "无权访问该漏洞"
		}
		writeErr(w, http.StatusForbidden, msg)
		return false
	}
	return true
}

// trafficTaskScope returns the task-id filter the traffic store must apply for
// the request's actor: nil for admins and actor-less (test) requests
// (unrestricted), otherwise the ids of the tasks the caller owns. The traffic
// index lives in SQLite and cannot join the PostgreSQL task registry, so the
// id list is resolved here and handed to the store. A missing database fails
// closed with an error the handler turns into a 503.
func (s *Server) trafficTaskScope(r *http.Request) ([]int64, error) {
	u, ok := authUserFrom(r)
	if !ok || u.Role == db.RoleAdmin {
		return nil, nil
	}
	if s.m == nil || s.m.pg == nil {
		return nil, errors.New(errDataSourceUnavailable)
	}
	return s.m.pg.TaskIDsOwnedBy(u.Username)
}

// authorizeTrafficExchange enforces ownership of one captured exchange: the
// exchange's capturing task (capture_ownership) must belong to the caller.
// Unattributed exchanges are admin-only. Admins and actor-less requests pass.
func (s *Server) authorizeTrafficExchange(w http.ResponseWriter, r *http.Request, tr *traffic.Traffic, id string) bool {
	u, ok := authUserFrom(r)
	if !ok || u.Role == db.RoleAdmin {
		return true
	}
	if s.m == nil || s.m.pg == nil {
		// Ownership is resolved through the task registry: without it the
		// request fails closed rather than serving foreign traffic.
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return false
	}
	taskID, err := tr.CaptureOwner(id)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return false
	}
	owner, found := "", false
	if taskID > 0 {
		owner, found, err = s.m.PG().GetTaskOwner(taskID)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
			return false
		}
	}
	if !found || !taskVisibleTo(u, owner) {
		writeErr(w, http.StatusForbidden, "无权访问该流量记录")
		return false
	}
	return true
}

// authorizeTrafficBlob enforces ownership of a content-addressed blob: any
// exchange referencing the hash whose capturing task belongs to the caller is
// sufficient (the bytes are identical to what that exchange already exposes).
// Unknown hashes are denied so blob reads cannot be used as an existence
// oracle. Admins and actor-less requests pass.
func (s *Server) authorizeTrafficBlob(w http.ResponseWriter, r *http.Request, tr *traffic.Traffic, hash string) bool {
	u, ok := authUserFrom(r)
	if !ok || u.Role == db.RoleAdmin {
		return true
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return false
	}
	ids, err := tr.BlobExchangeIDs(hash)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return false
	}
	for _, exID := range ids {
		taskID, err := tr.CaptureOwner(exID)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
			return false
		}
		if taskID <= 0 {
			continue
		}
		owner, found, err := s.m.PG().GetTaskOwner(taskID)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
			return false
		}
		if found && taskVisibleTo(u, owner) {
			return true
		}
	}
	writeErr(w, http.StatusForbidden, "无权访问该流量记录")
	return false
}

// ownerScope returns the owner filter an owner-scoped query must apply for the
// request's actor: empty for admins and actor-less (test) requests, the
// caller's username for operators/viewers. Used by the findings, commands and
// LLM-record surfaces so non-admins only ever read their own tasks' data.
func ownerScope(r *http.Request) string {
	u, ok := authUserFrom(r)
	if !ok || u.Role == db.RoleAdmin {
		return ""
	}
	return strings.TrimSpace(u.Username)
}

// authorizeFindingAccess enforces ownership of the task behind a finding. It
// writes 403/503 and returns false when the caller may not act on the finding.
// Findings with no task (legacy/unassigned) are admin-only.
func (s *Server) authorizeFindingAccess(w http.ResponseWriter, r *http.Request, f *db.DBFinding) bool {
	u, ok := authUserFrom(r)
	if !ok || u.Role == db.RoleAdmin {
		return true
	}
	if f == nil {
		return true
	}
	if f.TaskID == nil {
		writeErr(w, http.StatusForbidden, "无权访问该漏洞")
		return false
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return false
	}
	owner, found, err := s.m.pg.GetTaskOwner(*f.TaskID)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return false
	}
	if !found || !taskVisibleTo(u, owner) {
		writeErr(w, http.StatusForbidden, "无权访问该漏洞")
		return false
	}
	return true
}

// taskOwnerVisible reports whether the request actor may see taskID. Admins and
// actor-less (test) requests pass; database errors hide the task.
func (s *Server) taskOwnerVisible(r *http.Request, taskID int64) bool {
	u, ok := authUserFrom(r)
	if !ok || u.Role == db.RoleAdmin {
		return true
	}
	if s.m == nil || s.m.pg == nil || taskID <= 0 {
		return false
	}
	owner, found, err := s.m.pg.GetTaskOwner(taskID)
	if err != nil || !found {
		return false
	}
	return taskVisibleTo(u, owner)
}

// resolveVisibleTask resolves a task selector for an HTTP handler and hides
// tasks the caller may not see. Empty and "active" resolve to the process-wide
// active task, so a foreign active task never leaks into a non-admin's default
// view.
func (s *Server) resolveVisibleTask(r *http.Request, selector string) *Task {
	t := s.m.ResolveTask(selector)
	if t == nil {
		return nil
	}
	u, ok := authUserFrom(r)
	if !ok || u.Role == db.RoleAdmin {
		return t
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || id <= 0 || !s.taskOwnerVisible(r, id) {
		return nil
	}
	return t
}

// visibleSources filters inherited source stores for the request actor. A task
// relation to a source task that now belongs to another account (for example
// after a task transfer) must not leak that source's inherited data.
func (s *Server) visibleSources(r *http.Request, sources []db.DirectSourceStore) []db.DirectSourceStore {
	u, ok := authUserFrom(r)
	if !ok || u.Role == db.RoleAdmin {
		return sources
	}
	out := make([]db.DirectSourceStore, 0, len(sources))
	for _, source := range sources {
		if s.taskOwnerVisible(r, source.Task.TaskID) {
			out = append(out, source)
		}
	}
	return out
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
