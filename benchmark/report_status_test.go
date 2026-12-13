package benchmark

import (
	"strings"
	"testing"
)

// A partial artifact must say so on the status line: a report that silently
// shows "cases=3" from a 7-case suite reads as a complete 3-case result.
func TestRunStatusLineMarksPartialRuns(t *testing.T) {
	partial := RunManifest{RunStatus: "partial", ExpectedCases: 7, Cases: 3}
	got := runStatusLine(partial)
	if !strings.Contains(got, "run_status=partial") ||
		!strings.Contains(got, "expected_cases=7 reported=3") ||
		!strings.Contains(got, "INCOMPLETE RUN") {
		t.Fatalf("partial run not marked incomplete: %q", got)
	}

	complete := runStatusLine(RunManifest{RunStatus: "completed", ExpectedCases: 7, Cases: 7})
	if !strings.Contains(complete, "run_status=completed") || strings.Contains(complete, "INCOMPLETE") {
		t.Fatalf("completed run flagged incomplete: %q", complete)
	}

	// A legacy artifact without the new fields must not pretend to be complete.
	legacy := runStatusLine(RunManifest{})
	if !strings.Contains(legacy, "undeclared") {
		t.Fatalf("legacy artifact status line hides the missing status: %q", legacy)
	}
}

// A completed run whose manifest lies (fewer cases than declared) is caught by
// both the manifest validator and the status line.
func TestRunStatusLineDetectsClaimedCompletionWithMissingCases(t *testing.T) {
	m := baseManifest()
	m.RunStatus, m.ExpectedCases, m.Cases = "completed", 7, 7
	if errs := m.Validate(); len(errs) != 0 {
		t.Fatalf("valid completed manifest rejected: %v", errs)
	}
	bad := RunManifest{RunStatus: "completed", ExpectedCases: 7, Cases: 5}
	if errs := bad.Validate(); len(errs) == 0 {
		t.Fatal("completed run with 5/7 cases accepted by Validate")
	}
	if got := runStatusLine(bad); !strings.Contains(got, "INCOMPLETE RUN") {
		t.Fatalf("lying completed run not marked: %q", got)
	}
}