package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Probe-coverage report (oracle level, not asset level).
//
// Asset coverage (GET /api/tasks/{id}/coverage) answers "which in-scope assets
// were touched at all". This report answers a different, narrower question:
// for this task, which (endpoint, parameter, oracle) measurements were actually
// run and what did each verdict say — and which oracles were never attempted.
//
// It is derived entirely from existing activity rows: kind='tool_use' holds the
// Probe input (url/param/method) and kind='tool_result' holds the oracle output
// (oracle=<kind>, VERDICT: ...). No schema change, no new writes, read-only.

const (
	probeVerdictConfirmed = "confirmed"
	probeVerdictNegative  = "negative"
	probeVerdictError     = "error"
)

// probeCoverageProbeCap bounds the probes array. It is a var so tests can lower
// it without inserting hundreds of rows; production always uses 500.
var probeCoverageProbeCap = 500

// probeCoverageAggregateCap bounds how many attempts are read for aggregation.
// Aggregates stay exact for any task with <= this many probes; only the probes
// list is capped at probeCoverageProbeCap.
const probeCoverageAggregateCap = 5000

// probeAttemptDTO is one measured probe attempt.
type probeAttemptDTO struct {
	Oracle  string    `json:"oracle"`
	URL     string    `json:"url"` // scheme://host/path only; query/userinfo stripped
	Param   string    `json:"param"`
	Method  string    `json:"method"`
	Verdict string    `json:"verdict"` // confirmed | negative | error
	At      time.Time `json:"at"`
}

// probeOracleStatDTO aggregates attempts of one oracle.
type probeOracleStatDTO struct {
	Oracle    string `json:"oracle"`
	Attempted int    `json:"attempted"` // confirmed + negative + error
	Confirmed int    `json:"confirmed"`
	Negative  int    `json:"negative"`
	Error     int    `json:"error"`
}

type probeCoverageDTO struct {
	TaskID          int64                `json:"task_id"`
	TotalProbes     int                  `json:"total_probes"`
	ByOracle        []probeOracleStatDTO `json:"by_oracle"`
	Probes          []probeAttemptDTO    `json:"probes"`
	UnprobedOracles []string             `json:"unprobed_oracles"`
	Truncated       bool                 `json:"truncated"`
}

// taskProbeCoverage reports which Probe oracle measurements were attempted for
// a task and what each verdict was, plus the oracles never attempted.
func (s *Server) taskProbeCoverage(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if t.Store == nil {
		writeErr(w, http.StatusServiceUnavailable, "exploration store 未启用")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	attempts, total, _, err := t.Store.ProbeAttempts(probeCoverageAggregateCap)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Aggregates cover every fetched attempt, so by_oracle/unprobed_oracles stay
	// exact while `probes` alone is capped. truncated is true exactly when the
	// probes array cannot list every attempt.
	report := buildProbeCoverage(taskID, attempts, total, total > probeCoverageProbeCap)
	if len(report.Probes) > probeCoverageProbeCap {
		report.Probes = report.Probes[:probeCoverageProbeCap]
	}
	writeJSON(w, http.StatusOK, report)
}

// buildProbeCoverage aggregates recorded attempts into the report. It is pure
// so the classification rules are testable without a database.
func buildProbeCoverage(taskID int64, attempts []db.ProbeAttempt, total int, truncated bool) probeCoverageDTO {
	out := probeCoverageDTO{
		TaskID:          taskID,
		TotalProbes:     total,
		ByOracle:        []probeOracleStatDTO{},
		Probes:          make([]probeAttemptDTO, 0, len(attempts)),
		UnprobedOracles: []string{},
		Truncated:       truncated,
	}
	stats := make(map[string]*probeOracleStatDTO)
	for _, a := range attempts {
		p := classifyProbeAttempt(a)
		out.Probes = append(out.Probes, p)
		st, ok := stats[p.Oracle]
		if !ok {
			st = &probeOracleStatDTO{Oracle: p.Oracle}
			stats[p.Oracle] = st
		}
		st.Attempted++
		switch p.Verdict {
		case probeVerdictConfirmed:
			st.Confirmed++
		case probeVerdictNegative:
			st.Negative++
		default:
			st.Error++
		}
	}
	// Deterministic order so clients/tests do not depend on map iteration.
	oracles := make([]string, 0, len(stats))
	for k := range stats {
		oracles = append(oracles, k)
	}
	sort.Strings(oracles)
	for _, k := range oracles {
		out.ByOracle = append(out.ByOracle, *stats[k])
	}
	for _, k := range agent.ProbeOracleKinds() {
		if _, attempted := stats[k]; !attempted {
			out.UnprobedOracles = append(out.UnprobedOracles, k)
		}
	}
	return out
}

// classifyProbeAttempt turns activity rows into one report entry. Precedence:
// per-row metadata (forward compat) > oracle output text > tool input.
// A missing/unreadable verdict is 'error', never a guessed 'negative'.
func classifyProbeAttempt(a db.ProbeAttempt) probeAttemptDTO {
	var meta probeRowMetadata
	if len(a.Metadata) > 0 {
		_ = json.Unmarshal(a.Metadata, &meta) // best effort; malformed metadata is ignored
	}
	var in probeToolInput
	if len(a.Input) > 0 {
		_ = json.Unmarshal(a.Input, &in) // best effort; malformed input is ignored
	}

	textOracle, textVerdict := parseProbeResultText(a.Detail, a.IsError)

	p := probeAttemptDTO{
		Oracle:  firstNonEmpty(meta.Oracle, textOracle, in.Kind),
		Param:   firstNonEmpty(meta.Param, probeResultParam(a.Detail), in.Param),
		Method:  strings.ToUpper(firstNonEmpty(meta.Method, in.Method, "GET")),
		URL:     sanitizeProbeURL(firstNonEmpty(meta.URL, in.URL)),
		Verdict: normalizeProbeVerdict(firstNonEmpty(meta.Verdict, textVerdict)),
		At:      a.CreatedAt,
	}
	if p.Oracle == "" {
		// Honest bucket for an attempt whose oracle could not be attributed;
		// it still counts toward total_probes instead of disappearing.
		p.Oracle = "unknown"
	}
	if a.IsError {
		p.Verdict = probeVerdictError
	}
	return p
}

func normalizeProbeVerdict(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case probeVerdictConfirmed:
		return probeVerdictConfirmed
	case probeVerdictNegative:
		return probeVerdictNegative
	case probeVerdictError:
		return probeVerdictError
	default:
		return probeVerdictError
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// probeToolInput is the subset of the Probe tool input the report exposes.
// Headers, extra params and bodies are deliberately not part of this struct so
// they can never reach the endpoint's JSON.
type probeToolInput struct {
	Kind   string `json:"kind"`
	URL    string `json:"url"`
	Param  string `json:"param"`
	Method string `json:"method"`
}

// probeRowMetadata mirrors a future structured Probe activity metadata row.
// Today the harness does not write it; parsing it here keeps the report working
// if probe results ever carry their own oracle/verdict fields.
type probeRowMetadata struct {
	Oracle  string `json:"oracle"`
	URL     string `json:"url"`
	Param   string `json:"param"`
	Method  string `json:"method"`
	Verdict string `json:"verdict"`
}

// parseProbeResultText reads the oracle kind and verdict from a Probe
// tool-result blob. Probe output is line oriented: a title line
// "oracle=<kind> ...", then measurements, then
// "VERDICT: CONFIRMED|NOT CONFIRMED". Anything else (tool-level errors, partial
// output, garbage) is classified 'error' rather than guessed at. It is tolerant
// by design and cannot panic on arbitrary text.
func parseProbeResultText(detail string, isError bool) (oracle, verdict string) {
	for _, raw := range strings.Split(detail, "\n") {
		line := strings.TrimSpace(raw)
		if oracle == "" && strings.HasPrefix(line, "oracle=") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "oracle="))
			if i := strings.IndexAny(rest, " \t"); i >= 0 {
				rest = rest[:i]
			}
			oracle = strings.Trim(rest, "`\"'")
		}
		if strings.HasPrefix(line, "VERDICT:") {
			fields := strings.Fields(strings.ToUpper(strings.TrimPrefix(line, "VERDICT:")))
			switch {
			case len(fields) >= 2 && fields[0] == "NOT" && fields[1] == "CONFIRMED":
				verdict = probeVerdictNegative
			case len(fields) >= 1 && fields[0] == "CONFIRMED":
				verdict = probeVerdictConfirmed
			}
		}
	}
	if isError || verdict == "" {
		verdict = probeVerdictError
	}
	return oracle, verdict
}

// probeResultParam extracts "param=<name>" from the first line of a probe
// output. Oracles whose title carries only endpoint= (e.g. graphql, xxe) return
// "" and the caller falls back to the tool input.
func probeResultParam(detail string) string {
	for _, raw := range strings.Split(detail, "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "oracle=") {
			continue
		}
		for _, field := range strings.Fields(line)[1:] {
			if v, ok := strings.CutPrefix(field, "param="); ok {
				return v
			}
		}
	}
	return ""
}

// sanitizeProbeURL keeps only scheme://host/path so query strings (which may
// carry session tokens or other probe values) and userinfo are never exposed.
func sanitizeProbeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	return u.String()
}
