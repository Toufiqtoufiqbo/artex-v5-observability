package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"strings"
)

// likeContains builds a case-insensitive substring pattern with LIKE wildcards
// in the needle escaped, so an id containing % or _ cannot widen the search.
func likeContains(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(s) + "%"
}

// HasToolResultAnchor reports whether ONE successful tool result recorded for
// this exploration contains at least minMatches of the anchors. Counting inside
// a single row prevents a fabricated claim from pairing a real status code from
// one response with a path invented from another. Activity rows are written by
// the harness, not the model, and are keyed by exploration id, so a fact from
// task A cannot borrow task B's result.
func (s *ExplorationStore) HasToolResultAnchor(ctx context.Context, anchors []string, minMatches int) (bool, error) {
	if s == nil || s.db == nil || len(anchors) == 0 {
		return false, nil
	}
	if minMatches <= 0 {
		minMatches = 1
	}
	patterns := make([]string, 0, len(anchors))
	needles := make([]string, 0, len(anchors))
	for _, a := range anchors {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if len(a) > 200 {
			a = a[:200]
		}
		patterns = append(patterns, likeContains(a))
		needles = append(needles, strings.ToLower(a))
	}
	if len(needles) < minMatches {
		return false, nil
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT detail FROM activity
		  WHERE exploration_id=$1 AND kind='tool_result' AND NOT is_error
		    AND detail ILIKE ANY($2::text[])
		  ORDER BY id DESC LIMIT 100`,
		s.expID, patterns)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var detail string
		if err := rows.Scan(&detail); err != nil {
			return false, err
		}
		lower := strings.ToLower(detail)
		hits := 0
		for _, n := range needles {
			if strings.Contains(lower, n) {
				hits++
			}
		}
		if hits >= minMatches {
			return true, nil
		}
	}
	return false, rows.Err()
}

// trafficSearchCitationTool is the only tool whose successful output can grant
// traffic ownership. traffic_search emits a structured index of ids the task was
// already authorized to see; no other tool result is evidence of ownership.
const trafficSearchCitationTool = "traffic_search"

// maxTrafficCitationDetail bounds the JSON we are willing to parse from one
// activity row. A real traffic_search page is a few kilobytes at most.
const maxTrafficCitationDetail = 1 << 20

type trafficSearchItem struct {
	ID string `json:"id"`
}

type trafficSearchDetail struct {
	ID      string              `json:"id"`
	Results []trafficSearchItem `json:"results"`
	Items   []trafficSearchItem `json:"items"`
}

// trafficIDsFromSearchResult extracts exact ids from the structured JSON emitted
// by traffic_search. Accepted shapes are the bare array the tool returns and the
// paged envelope ({total, page, limit, results}). Only a string "id" field is
// considered: free text inside a response body can mention a predictable id
// without the task ever having observed that exchange, so it must never be
// treated as a citation.
func trafficIDsFromSearchResult(detail string) []string {
	detail = strings.TrimSpace(detail)
	if detail == "" || len(detail) > maxTrafficCitationDetail {
		return nil
	}
	var items []trafficSearchItem
	switch detail[0] {
	case '[':
		if err := json.Unmarshal([]byte(detail), &items); err != nil {
			return nil
		}
	case '{':
		var page trafficSearchDetail
		if err := json.Unmarshal([]byte(detail), &page); err != nil {
			return nil
		}
		items = append(items, page.Results...)
		items = append(items, page.Items...)
		if page.ID != "" {
			items = append(items, trafficSearchItem{ID: page.ID})
		}
	default:
		return nil
	}
	out := make([]string, 0, len(items))
	seen := map[string]struct{}{}
	for _, it := range items {
		id := strings.TrimSpace(it.ID)
		if id == "" || len(id) > 200 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// citationQueryer is satisfied by both *DB and *sql.Tx.
type citationQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func (s *ExplorationStore) citations(ctx context.Context, q citationQueryer, id string, forShare bool) (bool, error) {
	id = strings.TrimSpace(id)
	if q == nil || id == "" || len(id) > 200 {
		return false, nil
	}
	// position() is a literal, case-sensitive containment test: unlike LIKE it
	// needs no wildcard escaping and cannot be widened by % or _ in an id.
	query := `SELECT COALESCE(detail,'') FROM activity
	  WHERE exploration_id=$1 AND kind='tool_result' AND NOT is_error
	    AND tool=$2 AND COALESCE(detail,'') <> ''
	    AND position($3 in COALESCE(detail,'')) > 0
	  ORDER BY id DESC`
	if forShare {
		query += ` FOR SHARE`
	}
	rows, err := q.QueryContext(ctx, query, s.expID, trafficSearchCitationTool, id)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var detail string
		if err := rows.Scan(&detail); err != nil {
			return false, err
		}
		for _, got := range trafficIDsFromSearchResult(detail) {
			if got == id {
				return true, nil
			}
		}
	}
	return false, rows.Err()
}

// ActivityCitesTrafficID reports whether this exploration's recorded
// traffic_search output listed the exact traffic id. Traffic ids are derived
// from a unix timestamp plus a short sequence, so global existence in the
// traffic store is predictable and is not proof that this task owns the
// exchange. Only successful traffic_search tool results belonging to this
// exploration are consulted. tool_use is model input and is never evidence;
// error results and free-text mentions are never evidence either.
func (s *ExplorationStore) ActivityCitesTrafficID(ctx context.Context, id string) (bool, error) {
	if s == nil || s.db == nil {
		return false, nil
	}
	return s.citations(ctx, s.db, id, false)
}

// ActivityCitesTrafficIDTx is the transaction-aware twin of ActivityCitesTrafficID.
// It reads the activity ledger through the SAME transaction that will persist the
// evidence binding, so ownership is re-validated inside the persistence
// transaction rather than on a separate connection. Matching activity rows are
// locked FOR SHARE, blocking concurrent DELETE of the rows we rely on until our
// transaction commits. Callers must have already acquired evidence locks before
// calling (consistent lock order); this does not acquire new table locks on
// findings/tasks.
func ActivityCitesTrafficIDTx(ctx context.Context, tx *sql.Tx, explorationID int64, id string) (bool, error) {
	if tx == nil || explorationID <= 0 {
		return false, nil
	}
	s := &ExplorationStore{expID: explorationID}
	return s.citations(ctx, tx, id, true)
}

// AuthorizedTrafficIDs returns every exact traffic id this exploration's
// successful traffic_search results listed, deduplicated and sorted. It is the
// query-scope source for task-scoped traffic_search: ids are collected before
// pagination so LIMIT/OFFSET/COUNT operate on the authorized set only.
//
// IMPORTANT (Gate A 1.4 residual): this is a closed loop. traffic_search can
// only mint ids that are already in this set, and a fresh exploration has no
// successful search result, so it can never obtain its first citation. Until a
// trusted capture-time attribution or grant exists, fresh tasks see an empty
// scope by design (fail closed). Do not "fix" this by accepting tool_use,
// traffic_get, HTTPRequest output, or free text: those are model- or
// target-controlled and would restore the predictable-id forgery.
func (s *ExplorationStore) AuthorizedTrafficIDs(ctx context.Context) ([]string, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	return s.authorizedTrafficIDs(ctx, s.db, false)
}

// AuthorizedTrafficIDsTx is the transaction-aware twin used by the read lease.
// It locks every citing activity row FOR SHARE while the caller reads traffic,
// and the caller must hold the owning task row lock as well.
func AuthorizedTrafficIDsTx(ctx context.Context, tx *sql.Tx, explorationID int64) ([]string, error) {
	if tx == nil || explorationID <= 0 {
		return nil, nil
	}
	s := &ExplorationStore{expID: explorationID}
	return s.authorizedTrafficIDs(ctx, tx, true)
}

func (s *ExplorationStore) authorizedTrafficIDs(ctx context.Context, q citationQueryer, forShare bool) ([]string, error) {
	query := `SELECT COALESCE(detail,'') FROM activity
	  WHERE exploration_id=$1 AND kind='tool_result' AND NOT is_error
	    AND tool=$2 AND COALESCE(detail,'') <> ''
	  ORDER BY id DESC`
	if forShare {
		query += ` FOR SHARE`
	}
	rows, err := q.QueryContext(ctx, query, s.expID, trafficSearchCitationTool)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]struct{}{}
	var out []string
	for rows.Next() {
		var detail string
		if err := rows.Scan(&detail); err != nil {
			return nil, err
		}
		for _, id := range trafficIDsFromSearchResult(detail) {
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}
