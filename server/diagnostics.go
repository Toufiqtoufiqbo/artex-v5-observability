package server

import (
	"net/http"
	"os"
	"strings"

	"github.com/Autumn-27/artex/telemetry"
)

// diagnostics.go — Phase IX.2.3.1 (Gate I2): diagnostics API over the
// IX.2.3 telemetry layer. Endpoints reuse existing auth: they are plain
// GET handlers on the same mux and expose only aggregated metrics + event
// metadata (§G3).

// maxDiagnosticEvents caps how many events one diagnostics response may
// carry. The event store is an append-only JSONL file whose size grows with
// every run, so an unbounded response would let a single authenticated
// request allocate the whole history in memory (and stream it back).
const maxDiagnosticEvents = 500

// s.diagnosticsSummary — GET /api/diagnostics/summary
// Registry-wide aggregate: admin-only (see requireDiagnosticsAdmin).
func (s *Server) diagnosticsSummary(w http.ResponseWriter, r *http.Request) {
	if !s.requireDiagnosticsAdmin(w, r) {
		return
	}
	reg := telemetry.DefaultRegistry()
	snap := reg.Snapshot()
	// Count events if a recorder exists (read-only).
	var events int
	if rec := telemetry.DefaultRecorder(); rec != nil {
		events = int(rec.EventsInStore())
	}
	writeJSON(w, 200, map[string]any{
		"metrics":        snap,
		"events_total":   events,
		"write_failures": telemetry.DefaultRecorder().WriteFailures(),
	})
}

// diagnosticsEvents reads the event store and filters it, returning at most
// maxDiagnosticEvents matches. truncated reports that more matches existed.
func diagnosticsEvents(match func(*telemetry.Event) bool) (out []*telemetry.Event, truncated bool, err error) {
	evs, err := telemetry.ReadEvents(telemetryDir())
	if err != nil {
		return nil, false, err
	}
	out = make([]*telemetry.Event, 0, min(len(evs), maxDiagnosticEvents))
	for _, e := range evs {
		if !match(e) {
			continue
		}
		if len(out) == maxDiagnosticEvents {
			return out, true, nil
		}
		out = append(out, e)
	}
	return out, false, nil
}

// s.diagnosticsRun — GET /api/diagnostics/run?run_id=<id>
// A run is not registry-addressable, so ownership is derived from the events
// themselves: a non-admin only sees the events of the run that were emitted
// under their own tasks (unattributed events stay admin-only). A run with no
// visible events answers an empty list, never a distinguishing error.
func (s *Server) diagnosticsRun(w http.ResponseWriter, r *http.Request) {
	runID := strings.TrimSpace(r.URL.Query().Get("run_id"))
	if runID == "" {
		writeErr(w, 400, "run_id required")
		return
	}
	scope, err := s.diagnosticsEventScope(r)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return
	}
	out, truncated, err := diagnosticsEvents(func(e *telemetry.Event) bool {
		return e.RunID == runID && eventVisibleToTaskSet(e, scope)
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"events": out, "truncated": truncated})
}

// s.diagnosticsTask — GET /api/diagnostics/task?task_id=<id>
// The task id is the registry id the events carry; a non-admin only reads
// events of a task they own (the ownership middleware already refuses foreign
// numeric ids — this is the handler-side re-check).
func (s *Server) diagnosticsTask(w http.ResponseWriter, r *http.Request) {
	taskID := strings.TrimSpace(r.URL.Query().Get("task_id"))
	if taskID == "" {
		writeErr(w, 400, "task_id required")
		return
	}
	if !s.authorizeDiagnosticsTask(w, r, taskID) {
		return
	}
	out, truncated, err := diagnosticsEvents(func(e *telemetry.Event) bool { return e.TaskID == taskID })
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"events": out, "truncated": truncated})
}

// s.diagnosticsTimeline — GET /api/diagnostics/timeline?task_id=<id>
func (s *Server) diagnosticsTimeline(w http.ResponseWriter, r *http.Request) {
	taskID := strings.TrimSpace(r.URL.Query().Get("task_id"))
	if taskID == "" {
		writeErr(w, 400, "task_id required")
		return
	}
	if !s.authorizeDiagnosticsTask(w, r, taskID) {
		return
	}
	dir := telemetryDir()
	evs, err := telemetry.ReadEvents(dir)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, telemetry.BuildTimeline(evs, taskID))
}

func telemetryDir() string {
	if d := strings.TrimSpace(os.Getenv("ARTEX_TELEMETRY_DIR")); d != "" {
		return d
	}
	return "data/telemetry"
}
