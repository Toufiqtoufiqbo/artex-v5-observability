package db

import (
	"encoding/json"
	"time"
)

// ProbeAttempt is one recorded Probe tool call, reconstructed from the two
// activity rows the harness already writes for every tool invocation:
//
//   - a kind='tool_use' row whose detail is the Probe input JSON
//     (kind/url/param/method/... — no headers or bodies are read here), and
//   - a kind='tool_result' row whose detail is the oracle's measurement text.
//
// The two rows share tool_use_id, so probe coverage needs no schema change and
// also works retroactively for attempts recorded before this endpoint existed.
type ProbeAttempt struct {
	ToolUseID string
	IsError   bool
	Detail    string          // full oracle output text (oracle=..., VERDICT: ...)
	Metadata  json.RawMessage // per-row metadata; unused today, read for forward compat
	Input     json.RawMessage // Probe tool_use input JSON; nil when not recorded
	CreatedAt time.Time
}

// ProbeAttempts returns this exploration's Probe tool-result rows, newest
// first, capped at limit. total is the true number of Probe results (ignoring
// the cap) and truncated reports total > len(rows), i.e. older attempts were
// not returned. A nil/limit<=0 store or a missing store yields no rows.
func (s *ExplorationStore) ProbeAttempts(limit int) (rows []ProbeAttempt, total int, truncated bool, err error) {
	if s == nil || s.db == nil {
		return nil, 0, false, nil
	}
	if limit <= 0 {
		limit = 500
	}
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM activity
		WHERE exploration_id=$1 AND tool='Probe' AND kind='tool_result'`, s.expID).Scan(&total); err != nil {
		return nil, 0, false, err
	}
	rs, err := s.db.Query(`
		SELECT COALESCE(r.tool_use_id,''), r.is_error, COALESCE(r.detail,''),
		       COALESCE(r.metadata,'{}'::jsonb), r.created_at,
		       COALESCE((SELECT u.detail FROM activity u
		                 WHERE u.exploration_id=r.exploration_id
		                   AND u.kind='tool_use' AND u.tool='Probe'
		                   AND u.tool_use_id=r.tool_use_id
		                 ORDER BY u.id DESC LIMIT 1), '')
		FROM activity r
		WHERE r.exploration_id=$1 AND r.tool='Probe' AND r.kind='tool_result'
		ORDER BY r.id DESC
		LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, total, false, err
	}
	defer rs.Close()
	rows = make([]ProbeAttempt, 0, min(limit, total))
	for rs.Next() {
		var a ProbeAttempt
		var metadata, input []byte
		if err := rs.Scan(&a.ToolUseID, &a.IsError, &a.Detail, &metadata, &a.CreatedAt, &input); err != nil {
			return nil, total, false, err
		}
		if len(metadata) > 0 {
			a.Metadata = json.RawMessage(metadata)
		}
		if len(input) > 0 {
			a.Input = json.RawMessage(input)
		}
		rows = append(rows, a)
	}
	if err := rs.Err(); err != nil {
		return nil, total, false, err
	}
	return rows, total, total > len(rows), nil
}
