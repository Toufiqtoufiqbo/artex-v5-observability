package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/telemetry"
)

// Level 2 — diagnostics ownership.
//
// The diagnostics endpoints expose two kinds of data: the process-wide metrics
// registry (summary/trend/compare — the metric table has no task dimension, so
// a cross-task aggregate cannot be owner-filtered) and the append-only event
// store (run/task/timeline/tools — every event carries the task registry id it
// was emitted under). The registry views are admin-only; the event-store reads
// are scoped to the tasks the caller owns. Unattributed events (no task id) are
// admin-only, the same policy as captured traffic.

// requireDiagnosticsAdmin gates the registry-wide diagnostics views
// (summary/trend/compare): the metrics registry is process-wide and carries no
// task dimension, so only admins see cross-task aggregates. Admins and
// actor-less (test) requests pass.
func (s *Server) requireDiagnosticsAdmin(w http.ResponseWriter, r *http.Request) bool {
	u, ok := authUserFrom(r)
	if !ok || u.Role == db.RoleAdmin {
		return true
	}
	writeErr(w, http.StatusForbidden, "无权访问该诊断记录")
	return false
}

// authorizeDiagnosticsTask enforces ownership of the task whose events a
// diagnostics read addresses (?task_id= on /task and /timeline). The numeric id
// is checked against the task registry; anything else is refused for
// non-admins so a read cannot slip past the ownership middleware's numeric
// guard. Admins and actor-less requests pass; a missing registry fails closed
// with 503.
func (s *Server) authorizeDiagnosticsTask(w http.ResponseWriter, r *http.Request, taskID string) bool {
	u, ok := authUserFrom(r)
	if !ok || u.Role == db.RoleAdmin {
		return true
	}
	id, err := strconv.ParseInt(strings.TrimSpace(taskID), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusForbidden, "无权访问该诊断记录")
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
		writeErr(w, http.StatusForbidden, "无权访问该诊断记录")
		return false
	}
	return true
}

// diagnosticsEventScope returns the set of task ids whose events the caller may
// read: nil for admins and actor-less (test) requests (unrestricted), otherwise
// the ids of the tasks the caller owns (possibly empty). The event store is a
// JSONL file outside PostgreSQL, so the id set is resolved here and applied to
// every event. A missing database fails closed with an error the handler turns
// into a 503.
func (s *Server) diagnosticsEventScope(r *http.Request) (map[int64]bool, error) {
	u, ok := authUserFrom(r)
	if !ok || u.Role == db.RoleAdmin {
		return nil, nil
	}
	if s.m == nil || s.m.pg == nil {
		return nil, errors.New(errDataSourceUnavailable)
	}
	ids, err := s.m.pg.TaskIDsOwnedBy(u.Username)
	if err != nil {
		return nil, err
	}
	set := make(map[int64]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}
	return set, nil
}

// eventVisibleToTaskSet reports whether the caller may read the event: a nil
// set means unrestricted (admin / actor-less); otherwise the event's task id
// must be a positive integer inside the caller's set. Events without a task id
// are unattributed and stay admin-only.
func eventVisibleToTaskSet(e *telemetry.Event, set map[int64]bool) bool {
	if set == nil {
		return true
	}
	id, err := strconv.ParseInt(strings.TrimSpace(e.TaskID), 10, 64)
	if err != nil || id <= 0 {
		return false
	}
	return set[id]
}
