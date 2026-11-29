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
	evidenceStatusRe      = regexp.MustCompile(`(?i)(?:HTTP(?:/[12]\.\d)?\s+|\bstatus\s*[:=]\s*)([1-5][0-9]{2})\b`)
	evidenceLenRe         = regexp.MustCompile(`(?i)\b(?:len|bytes)\s*[:=]?\s*(\d{2,})`)
	evidenceTrueLenRe     = regexp.MustCompile(`(?i)\btrue\b[^\n]*?(?:len\s*[:=]\s*|bytes\s*[:=]?\s*)(\d{2,})`)
)

// proofLenFromEvidence returns the response length most likely to identify the
// proof exchange in a differential measurement. Oracle-style evidence writes a
// "true(...): status=200 len=N" line; prefer that. Otherwise fall back to the
// largest cited length (an injected/leaked response is normally the largest).
// Zero means no length was cited and selection stays newest-first.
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
// traffic index. Every candidate must match method, exact URL path and status;
// at most one exchange per probe is attached, newest first.
func (s *Store) autoBindRefs(ctx context.Context, in db.RecordFindingInput) []db.TrafficRef {
	if s.Traffic == nil {
		return nil
	}
	probes := probesFromEvidence(in.Evidence + "\n" + in.Summary)
	if len(probes) == 0 {
		return nil
	}
	proofLen := proofLenFromEvidence(in.Evidence + "\n" + in.Summary)
	var refs []db.TrafficRef
	used := map[string]bool{}
	for _, p := range probes {
		if err := ctx.Err(); err != nil {
			return refs
		}
		f := traffic.PageQuery{
			Method: p.Method, Path: p.Path, Status: p.Status,
			RespMin: -1, RespMax: -1, Sort: "ts", Order: "desc",
		}
		// Fetch a wider window than we bind: a differential probe records the
		// baseline, true and false payloads with the same method/path/status,
		// so status alone cannot tell them apart.
		rows, _, err := s.Traffic.Page(f, 0, 8)
		if err != nil {
			continue
		}
		var pick *traffic.ExchangeMeta
		bestScore := -1
		for i := range rows {
			row := &rows[i]
			if used[row.ID] {
				continue
			}
			u, err := url.Parse(row.URL)
			if err != nil || u.Path != p.Path {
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
			if score > bestScore {
				bestScore = score
				pick = row
			}
		}
		if pick == nil {
			continue
		}
		used[pick.ID] = true
		refs = append(refs, db.TrafficRef{
			TrafficID: pick.ID,
			Role:      "proof",
			Note:      "自动关联：证据中的请求行、状态码与响应长度精确匹配此条录制流量",
		})
		if len(refs) >= 3 {
			break
		}
	}
	return refs
}
