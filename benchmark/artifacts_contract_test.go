package benchmark

import (
	"strings"
	"testing"
	"time"
)

func baseManifest() RunManifest {
	return RunManifest{
		RunID: "contract-test", BenchmarkSuite: "suite", SuiteVersion: "v1",
		Mode: "offline", Cases: 1, ExpectedCases: 1, RunStatus: "completed",
		StartedAt: time.Now(), FinishedAt: time.Now(),
	}
}

func validCase() CaseMetrics {
	return CaseMetrics{
		CaseID: "c1", Status: "completed",
		CM:             ConfusionMatrix{TP: 1},
		Metrics:        Metrics{TP: 1, ActualFindings: 1},
		ActualFindings: []ActualFinding{af("SQLi", "A", "high", "valid")},
		MatchResult:    MatchResult{Matched: []FindingMatch{{Expected: ef("SQLi", "A", "high", false), Actual: af("SQLi", "A", "high", "valid")}}},
	}
}

func TestArtifactCompletedRunRequiresAllCases(t *testing.T) {
	ra := &RunArtifact{Manifest: baseManifest(), Cases: []CaseMetrics{validCase()}}
	ra.Manifest.Cases = 3 // lie about the artifact contents
	errs := ra.Validate()
	if !containsErr(errs, "manifest.cases=3") {
		t.Fatalf("manifest/case count mismatch not reported: %v", errs)
	}

	ra = &RunArtifact{Manifest: baseManifest(), Cases: []CaseMetrics{validCase()}}
	ra.Manifest.ExpectedCases = 5
	errs = ra.Validate()
	if !containsErr(errs, "run_status=completed requires all 5 cases") {
		t.Fatalf("partial run claiming completion not rejected: %v", errs)
	}

	ra = &RunArtifact{Manifest: baseManifest(), Cases: []CaseMetrics{validCase()}}
	ra.Manifest.ExpectedCases = 0
	errs = ra.Validate()
	if !containsErr(errs, "requires manifest.expected_cases") {
		t.Fatalf("completed run without expected_cases accepted: %v", errs)
	}
}

func TestArtifactPartialRunIsAllowedButNotCompleted(t *testing.T) {
	m := baseManifest()
	m.Cases, m.ExpectedCases, m.RunStatus = 1, 5, "partial"
	ra := &RunArtifact{Manifest: m, Cases: []CaseMetrics{validCase()}}
	if errs := ra.Validate(); len(errs) != 0 {
		t.Fatalf("valid partial artifact rejected: %v", errs)
	}
	// A completed run may not contain a timed-out case.
	m.RunStatus = "completed"
	ra.Manifest = m
	c := validCase()
	c.Status = "timed_out"
	ra.Cases = []CaseMetrics{c}
	if errs := ra.Validate(); !containsErr(errs, "completed run contains status") {
		t.Fatalf("completed run with timed_out case accepted: %v", errs)
	}
}

func TestArtifactDuplicateCaseIDsRejected(t *testing.T) {
	ra := &RunArtifact{Manifest: baseManifest(), Cases: []CaseMetrics{validCase(), validCase()}}
	ra.Manifest.Cases, ra.Manifest.ExpectedCases = 2, 2
	if errs := ra.Validate(); !containsErr(errs, "duplicate case_id") {
		t.Fatalf("duplicate case ids accepted: %v", errs)
	}
}

func TestWorktreeDirtyFingerprint(t *testing.T) {
	if n := countWorktreeEntries(""); n != 0 {
		t.Fatalf("clean tree entries=%d, want 0", n)
	}
	if worktreeDirty("") {
		t.Fatal("clean tree reported dirty")
	}
	fp := "M a.go\n?? b.go\n"
	if n := countWorktreeEntries(fp); n != 2 {
		t.Fatalf("entries=%d, want 2", n)
	}
	if !worktreeDirty(fp) {
		t.Fatal("modified tree reported clean")
	}
}

func containsErr(errs []string, sub string) bool {
	for _, e := range errs {
		if strings.Contains(e, sub) {
			return true
		}
	}
	return false
}
