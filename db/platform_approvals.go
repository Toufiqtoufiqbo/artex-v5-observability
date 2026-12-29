package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// PlatformApproval is one row of platform_tool_approvals: a mutating
// LLM platform-tool call (create/update MCP, custom tool, skill, asset
// hard-delete) waiting for a human decision instead of executing inline.
// Params is the original tool input, stored verbatim so approval executes
// exactly what was requested (re-validated by the tool's own checks at
// execution time). It can carry secrets (MCP env, custom-tool headers),
// so API layers must mask it before returning it to a browser.
type PlatformApproval struct {
	ID         int64           `json:"id"`
	Tool       string          `json:"tool"`
	Owner      string          `json:"owner"`
	Params     json.RawMessage `json:"params"`
	Status     string          `json:"status"` // pending|approved|executed|failed|rejected|expired
	Result     string          `json:"result"`
	DecidedBy  string          `json:"decided_by"`
	CreatedAt  time.Time       `json:"created_at"`
	ExpiresAt  time.Time       `json:"expires_at"`
	DecidedAt  *time.Time      `json:"decided_at"`
	ExecutedAt *time.Time      `json:"executed_at"`
}

// ErrApprovalNotPending marks a decide attempt on a request that is no
// longer pending (already decided, executed, or expired).
var ErrApprovalNotPending = errors.New("platform approval is not pending")

const platformApprovalCols = `id, tool, owner, params, status, result, decided_by, created_at, expires_at, decided_at, executed_at`

func scanPlatformApproval(row interface{ Scan(...any) error }) (PlatformApproval, error) {
	var a PlatformApproval
	var params []byte
	err := row.Scan(&a.ID, &a.Tool, &a.Owner, &params, &a.Status, &a.Result,
		&a.DecidedBy, &a.CreatedAt, &a.ExpiresAt, &a.DecidedAt, &a.ExecutedAt)
	a.Params = json.RawMessage(params)
	return a, err
}

// CreatePlatformApproval queues one request expiring at expiresAt.
func (d *DB) CreatePlatformApproval(ctx context.Context, tool, owner string, params json.RawMessage, expiresAt time.Time) (PlatformApproval, error) {
	if len(params) == 0 {
		params = json.RawMessage("{}")
	}
	row := d.QueryRowContext(ctx, `
INSERT INTO platform_tool_approvals(tool, owner, params, expires_at)
VALUES ($1, $2, $3, $4)
RETURNING `+platformApprovalCols, tool, owner, []byte(params), expiresAt)
	return scanPlatformApproval(row)
}

// expirePlatformApprovals flips overdue pending rows to expired. It runs
// lazily on reads/decides — no background sweeper to keep alive.
func (d *DB) expirePlatformApprovals(ctx context.Context) error {
	_, err := d.ExecContext(ctx, `
UPDATE platform_tool_approvals SET status='expired'
WHERE status='pending' AND expires_at <= now()`)
	return err
}

// ListPlatformApprovals returns newest first. owner="" means all owners
// (admin view); otherwise only that owner's requests. status="" means any.
func (d *DB) ListPlatformApprovals(ctx context.Context, owner, status string, limit int) ([]PlatformApproval, error) {
	if err := d.expirePlatformApprovals(ctx); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := d.QueryContext(ctx, `
SELECT `+platformApprovalCols+` FROM platform_tool_approvals
WHERE ($1 = '' OR owner = $1) AND ($2 = '' OR status = $2)
ORDER BY created_at DESC, id DESC LIMIT $3`, owner, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PlatformApproval{}
	for rows.Next() {
		a, err := scanPlatformApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetPlatformApproval returns one request (expiry applied first), or
// sql.ErrNoRows.
func (d *DB) GetPlatformApproval(ctx context.Context, id int64) (PlatformApproval, error) {
	if err := d.expirePlatformApprovals(ctx); err != nil {
		return PlatformApproval{}, err
	}
	row := d.QueryRowContext(ctx, `SELECT `+platformApprovalCols+` FROM platform_tool_approvals WHERE id=$1`, id)
	return scanPlatformApproval(row)
}

// CountPendingPlatformApprovals counts an owner's live pending requests
// (the enqueue cap check).
func (d *DB) CountPendingPlatformApprovals(ctx context.Context, owner string) (int, error) {
	if err := d.expirePlatformApprovals(ctx); err != nil {
		return 0, err
	}
	var n int
	err := d.QueryRowContext(ctx, `
SELECT count(*) FROM platform_tool_approvals
WHERE owner=$1 AND status='pending'`, owner).Scan(&n)
	return n, err
}

// ClaimPlatformApproval atomically moves a pending, unexpired request to
// approved (approve=true) or rejected. The conditional UPDATE is the
// race guard: two deciders cannot both win, and an expired request can
// never be claimed. Returns ErrApprovalNotPending when the row exists
// but is no longer claimable, sql.ErrNoRows when it does not exist.
func (d *DB) ClaimPlatformApproval(ctx context.Context, id int64, approve bool, decidedBy string) (PlatformApproval, error) {
	status := "rejected"
	if approve {
		status = "approved"
	}
	row := d.QueryRowContext(ctx, `
UPDATE platform_tool_approvals
   SET status=$2, decided_by=$3, decided_at=now()
WHERE id=$1 AND status='pending' AND expires_at > now()
RETURNING `+platformApprovalCols, id, status, decidedBy)
	a, err := scanPlatformApproval(row)
	if errors.Is(err, sql.ErrNoRows) {
		// Distinguish "gone" from "not claimable" for the API status code.
		if _, gerr := d.GetPlatformApproval(ctx, id); gerr != nil {
			return PlatformApproval{}, gerr
		}
		return PlatformApproval{}, ErrApprovalNotPending
	}
	return a, err
}

// FinishPlatformApproval records the execution outcome of an approved
// request (executed|failed). Only an approved row can finish, so a
// duplicate execution attempt cannot overwrite the first result.
func (d *DB) FinishPlatformApproval(ctx context.Context, id int64, status, result string) error {
	res, err := d.ExecContext(ctx, `
UPDATE platform_tool_approvals
   SET status=$2, result=$3, executed_at=now()
WHERE id=$1 AND status='approved'`, id, status, result)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return ErrApprovalNotPending
	}
	return err
}
