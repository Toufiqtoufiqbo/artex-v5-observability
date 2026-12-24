package db

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Level 2: append-only audit trail. Every authenticated state-changing API
// request (and every sign-in attempt) becomes one row: who, what, which target,
// outcome. Request bodies and headers are never stored, so secrets and
// credentials cannot end up in the audit log.

// AuditEntry is one recorded action. Path is the API path only (never the query
// string, which may carry a stream token).
type AuditEntry struct {
	ID       int64     `json:"id"`
	TS       time.Time `json:"ts"`
	Actor    string    `json:"actor"`
	Role     string    `json:"role"`
	Method   string    `json:"method"`
	Path     string    `json:"path"`
	Status   int       `json:"status"`
	RemoteIP string    `json:"remote_ip"`
}

// AuditQuery filters ListAudit. Zero-valued fields apply no filter.
type AuditQuery struct {
	Actor      string
	Method     string
	PathPrefix string
	Status     int
	Since      *time.Time
	Until      *time.Time
	BeforeID   int64 // cursor: only rows with id < BeforeID
	Limit      int
}

const (
	defaultAuditLimit = 50
	maxAuditLimit     = 200
)

// InsertAudit appends one entry. The caller owns the context deadline.
func (d *DB) InsertAudit(ctx context.Context, e AuditEntry) error {
	_, err := d.ExecContext(ctx, `
INSERT INTO audit_log(actor, role, method, path, status, remote_ip)
VALUES ($1, $2, $3, $4, $5, $6)`,
		e.Actor, e.Role, e.Method, e.Path, e.Status, e.RemoteIP)
	return err
}

// ListAudit returns matching entries, newest first. It never returns nil so an
// empty page encodes as [] rather than null.
func (d *DB) ListAudit(q AuditQuery) ([]*AuditEntry, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = defaultAuditLimit
	}
	if limit > maxAuditLimit {
		limit = maxAuditLimit
	}

	var where []string
	var args []any
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if a := strings.TrimSpace(q.Actor); a != "" {
		add("lower(actor) = lower($%d)", a)
	}
	if m := strings.ToUpper(strings.TrimSpace(q.Method)); m != "" {
		add("method = $%d", m)
	}
	if p := strings.TrimSpace(q.PathPrefix); p != "" {
		add(`path LIKE $%d ESCAPE '\'`, escapeLikeWildcards(p)+"%")
	}
	if q.Status > 0 {
		add("status = $%d", q.Status)
	}
	if q.Since != nil {
		add("ts >= $%d", *q.Since)
	}
	if q.Until != nil {
		add("ts <= $%d", *q.Until)
	}
	if q.BeforeID > 0 {
		add("id < $%d", q.BeforeID)
	}

	query := `SELECT id, ts, actor, role, method, path, status, remote_ip FROM audit_log`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, limit)
	query += fmt.Sprintf(" ORDER BY id DESC LIMIT $%d", len(args))

	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*AuditEntry, 0)
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Role, &e.Method, &e.Path, &e.Status, &e.RemoteIP); err != nil {
			return nil, err
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}
