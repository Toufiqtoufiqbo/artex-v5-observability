package evidence

import (
	"context"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// A finding can carry a reproducible HTTP artifact in its evidence text without
// the reporting agent ever calling traffic_search (observed in autonomous runs:
// 100 captured exchanges, three findings, zero bindings). When binding is
// enabled we derive conservative references from the text the agent itself
// wrote, then verify them against the recorded index before attaching them.
//
// Matching is deliberately exact on three dimensions — method, URL path and
// status code — so we never bind by host or timestamp alone. Ambiguous or
// unparseable evidence yields no binding, not a guessed one.
var (
	evidenceRequestLineRe = regexp.MustCompile(`(?im)\b(GET|POST|PUT|PATCH|DELETE|HEAD)\s+(?:https?://[^\s/]+)?(/[^\s"'<>]*)`)
	// The oracle's stored-XSS measurement writes "read_status=200" and
	// "(status 200)", not just "status=200". The \b guard is dropped and an
	// optional word prefix is allowed so those forms match; otherwise the read
	// half of a stored-XSS finding never binds.
	evidenceStatusRe  = regexp.MustCompile(`(?i)(?:HTTP(?:/[12]\.\d)?\s+|\b[A-Za-z0-9_]*status(?:\s+code)?\s*[:=]?\s*)([1-5][0-9]{2})\b`)
	evidenceLenRe     = regexp.MustCompile(`(?i)\b(?:len|bytes)\s*[:=]?\s*(\d{2,})`)
	evidenceTrueLenRe = regexp.MustCompile(`(?i)\btrue\b[^\n]*?(?:len\s*[:=]\s*|bytes\s*[:=]?\s*)(\d{2,})`)
)

// evidenceHostRe finds absolute URLs in the agent's own evidence text.
var evidenceHostRe = regexp.MustCompile(`https?://([^/\s:]+)`)

// maxEvidenceHosts bounds how many hosts one evidence text may name: enough for a
// finding measured across the write host and a separate read-back endpoint, small
// enough that a copy-pasted transcript cannot turn into a whole-index scan.
const maxEvidenceHosts = 4

// evidenceHosts returns the distinct lowercased hosts the evidence names via
// absolute URLs. This is the attribution boundary for auto-binding: the recorder
// is process-wide, so only exchanges on a host the finding itself cites count as
// that finding's proof (see autoBindRefs).
func evidenceHosts(text string) []string {
	matches := evidenceHostRe.FindAllStringSubmatch(text, 16)
	out := make([]string, 0, len(matches))
	seen := map[string]bool{}
	for _, m := range matches {
		if len(m) != 2 {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(m[1]))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
		if len(out) >= maxEvidenceHosts {
			break
		}
	}
	return out
}

// proofLenFromEvidence returns the response length most likely to identify the
// proof exchange in a differential measurement. Oracle-style evidence writes a
// "true(...): status=200 len=N" line; prefer that. Otherwise fall back to the
// largest cited length (an injected/leaked response is normally the largest).
// Zero means no length was cited; selection then refuses to guess when more
// than one owned exchange matches the same method/path/status.
func proofLenFromEvidence(text string) int {
	if m := evidenceTrueLenRe.FindStringSubmatch(text); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			return n
		}
	}
	best := 0
	for _, m := range evidenceLenRe.FindAllStringSubmatch(text, -1) {
		if n, err := strconv.Atoi(m[1]); err == nil && n > best {
			best = n
		}
	}
	return best
}

type evidenceProbe struct {
	Method string
	Path   string
	Status string
}

// probesFromEvidence extracts distinct (method, path, status) triples from a
// finding's own evidence text. It is pure so it can be unit tested without a DB.
func probesFromEvidence(text string) []evidenceProbe {
	lines := evidenceRequestLineRe.FindAllStringSubmatchIndex(text, -1)
	statuses := evidenceStatusRe.FindAllStringSubmatchIndex(text, -1)
	if len(lines) == 0 || len(statuses) == 0 {
		return nil
	}
	// Evidence often carries a baseline and an injection pair. Bind each request
	// line to the first status code that follows it; only fall back to the first
	// status in the text when the request line is the last thing written.
	seen := map[string]bool{}
	var out []evidenceProbe
	for _, line := range lines {
		method := strings.ToUpper(text[line[2]:line[3]])
		path := strings.TrimSpace(text[line[4]:line[5]])
		if i := strings.IndexByte(path, '?'); i >= 0 {
			path = path[:i]
		}
		if path == "" || path == "/" {
			continue
		}
		// Status codes are often written before the request line ("HTTP 200
		// response from POST /path") and a baseline/duplicate status may follow
		// it. Pick the nearest code by text distance instead of always taking
		// the first one after the line.
		status := text[statuses[0][2]:statuses[0][3]]
		best := -1
		for _, st := range statuses {
			d := st[0] - line[0]
			if d < 0 {
				d = -d
			}
			if best < 0 || d < best {
				best = d
				status = text[st[2]:st[3]]
			}
		}
		key := method + " " + path + " " + status
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, evidenceProbe{Method: method, Path: path, Status: status})
		if len(out) >= 3 {
			break
		}
	}
	return out
}

// autoBindRefs resolves the evidence's own request lines against the recorded
// traffic index. Every candidate must match method, exact URL path, exact host
// and status AND be cited by the current exploration's recorded activity; at
// most one exchange per probe is attached, and only when the match is unique.
//
// The host restriction is what keeps attribution honest: the recorder is
// process-wide, so an unrestricted method/path/status search matches exchanges
// from ANY task. A finding in task A could otherwise be "proven" by an exchange
// task B happened to record on the same path — fabricated proof, and exactly the
// cross-task attribution that prove_goal's ActivityCitesTrafficID check exists to
// prevent. When the evidence names no host at all there is nothing to restrict
// to, and we bind nothing rather than guess.
func (s *Store) autoBindRefs(ctx context.Context, in db.RecordFindingInput) []db.TrafficRef {
	if s.Traffic == nil {
		return nil
	}
	text := in.Evidence + "\n" + in.Summary
	probes := probesFromEvidence(text)
	if len(probes) == 0 {
		return nil
	}
	hosts := evidenceHosts(text)
	if len(hosts) == 0 {
		return nil
	}
	proofLen := proofLenFromEvidence(text)
	var refs []db.TrafficRef
	used := map[string]bool{}
	for _, p := range probes {
		if err := ctx.Err(); err != nil {
			return refs
		}
		bound := false
		for _, host := range hosts {
			if bound {
				break
			}
			f := traffic.PageQuery{
				Host:    host,
				Method:  p.Method,
				Path:    p.Path,
				Status:  p.Status,
				RespMin: -1, RespMax: -1, Sort: "ts", Order: "desc",
			}
			// Fetch a wider window than we bind: a differential probe records the
			// baseline, true and false payloads with the same method/path/status,
			// so status alone cannot tell them apart.
			rows, _, err := s.Traffic.Page(f, 0, 8)
			if err != nil {
				continue
			}
			bound = s.pickAutoBind(ctx, in.ExplorationID, host, rows, p, proofLen, used, &refs)
		}
		if len(refs) >= 3 {
			break
		}
	}
	return refs
}

// pickAutoBind attaches at most one unused exchange from rows for probe p,
// preferring the exact measured proof length, then the nearest. A candidate is
// eligible only when it is on the exact host the evidence named AND the current
// exploration's recorded activity cites its id. Response length is used to
// choose among already-owned exchanges, never as proof of ownership.
//
// When two eligible exchanges are indistinguishable (same best score, e.g. two
// identical baseline/proof pairs with no cited length), the match is ambiguous
// and nothing is attached ΓÇö guessing the newest one is exactly the fabricated
// attribution this path must avoid.
func (s *Store) pickAutoBind(ctx context.Context, explorationID int64, host string, rows []traffic.ExchangeMeta, p evidenceProbe, proofLen int, used map[string]bool, refs *[]db.TrafficRef) bool {
	var pick *traffic.ExchangeMeta
	bestScore := -1
	tied := false
	for i := range rows {
		row := &rows[i]
		if used[row.ID] {
			continue
		}
		// Page filters Host by substring; require exact host equality so a
		// lookalike host cannot satisfy the evidence's attribution boundary.
		if !strings.EqualFold(strings.TrimSpace(row.Host), strings.TrimSpace(host)) {
			continue
		}
		u, err := url.Parse(row.URL)
		if err != nil || u.Path != p.Path {
			continue
		}
		owned, err := s.ownedByExploration(ctx, explorationID, row.ID)
		if err != nil || !owned {
			continue
		}
		score := 0
		if proofLen > 0 {
			diff := row.RespLen - proofLen
			if diff < 0 {
				diff = -diff
			}
			if row.RespLen == proofLen {
				score = 1 << 30 // exact measured-length match wins
			} else {
				score = (1 << 20) - diff // otherwise nearest length
			}
		}
		switch {
		case score > bestScore:
			bestScore = score
			pick = row
			tied = false
		case score == bestScore:
			tied = true
		}
	}
	if pick == nil || tied {
		return false
	}
	used[pick.ID] = true
	*refs = append(*refs, db.TrafficRef{
		TrafficID: pick.ID,
		Role:      "proof",
		Note:      "该引用由本次证据文本自动匹配（method/path/status/host 一致）得到，作为参考证据附加",
	})
	return true
}
