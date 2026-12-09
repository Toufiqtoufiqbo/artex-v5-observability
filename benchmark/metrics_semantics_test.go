package benchmark

import (
	"testing"
)

// metrics_semantics_test.go — Phase 2.3.1: undefined metrics must never be
// silently averaged as measured zeros, and TN must reflect expected negatives.

func hasUndefined(m Metrics, name string) bool {
	for _, u := range m.UndefinedMetrics {
		if u == name {
			return true
		}
	}
	return false
}

func TestMetricsUndefinedVsZero(t *testing.T) {
	cases := []struct {
		name          string
		cm            ConfusionMatrix
		mr            MatchResult
		actual        []ActualFinding
		expected      int
		wantUndefined []string
		wantDefined   []string
	}{
		{"no-findings-no-truth", ConfusionMatrix{}, MatchResult{}, nil, 0,
			[]string{"precision", "recall", "specificity", "false_positive_rate", "false_negative_rate", "accuracy", "f1", "evidence_validity_rate", "finding_evidence_coverage"}, nil},
		{"all-negative-clean", ConfusionMatrix{TN: 2}, MatchResult{}, nil, 0,
			[]string{"precision", "recall", "false_negative_rate", "f1", "evidence_validity_rate", "finding_evidence_coverage"},
			[]string{"specificity", "false_positive_rate", "accuracy"}},
		{"false-positive-only", ConfusionMatrix{FP: 1}, MatchResult{UnmatchedActual: []ActualFinding{{Fingerprint: "x", EvidenceState: "none"}}},
			[]ActualFinding{{Fingerprint: "x", EvidenceState: "none"}}, 0,
			[]string{"recall", "false_negative_rate", "f1", "evidence_validity_rate", "finding_evidence_coverage"},
			[]string{"precision", "specificity", "false_positive_rate", "accuracy"}},
		{"true-positive", ConfusionMatrix{TP: 1}, MatchResult{Matched: []FindingMatch{{Expected: ExpectedFinding{VulnClass: "XSS"}, Actual: ActualFinding{Fingerprint: "x", EvidenceState: "valid"}}}},
			[]ActualFinding{{Fingerprint: "x", EvidenceState: "valid"}}, 1,
			[]string{"specificity", "false_positive_rate"},
			[]string{"precision", "recall", "f1", "accuracy", "evidence_validity_rate", "finding_evidence_coverage"}},
		{"mixed-evidence", ConfusionMatrix{TP: 1}, MatchResult{Matched: []FindingMatch{{Expected: ExpectedFinding{VulnClass: "XSS"}, Actual: ActualFinding{Fingerprint: "x", EvidenceState: "valid"}}}},
			[]ActualFinding{{Fingerprint: "x", EvidenceState: "valid"}, {Fingerprint: "y", EvidenceState: "none"}}, 2,
			nil, []string{"evidence_validity_rate", "finding_evidence_coverage"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := ComputeMetrics(c.cm, c.mr, c.actual, c.expected)
			for _, u := range c.wantUndefined {
				if !hasUndefined(m, u) {
					t.Fatalf("%s: want undefined, metrics=%+v", u, m.UndefinedMetrics)
				}
			}
			for _, d := range c.wantDefined {
				if hasUndefined(m, d) {
					t.Fatalf("%s: want defined, metrics=%+v", d, m.UndefinedMetrics)
				}
			}
		})
	}
}

func TestMetricsTrueZeroIsNotUndefined(t *testing.T) {
	// One FP and no TP: precision is a measured zero, not undefined.
	m := ComputeMetrics(ConfusionMatrix{FP: 1}, MatchResult{}, []ActualFinding{{Fingerprint: "x"}}, 0)
	if hasUndefined(m, "precision") {
		t.Fatal("precision with FP>0 is defined (0)")
	}
	if m.Precision != 0 {
		t.Fatalf("precision=%v", m.Precision)
	}
}

func TestMacroExcludesUndefinedAndCountsContributors(t *testing.T) {
	suite := &Suite{SuiteID: "macro-test", SuiteVersion: SchemaVersion, Cases: []*Case{
		{ID: "a", SuiteID: "macro-test", SchemaVersion: SchemaVersion, Category: "detection_positive", Description: "x", ReviewStatus: "reviewed", ExecutionLimits: ExecutionLimits{TimeoutSeconds: 1}},
		{ID: "b", SuiteID: "macro-test", SchemaVersion: SchemaVersion, Category: "detection_negative", Description: "y", ReviewStatus: "reviewed", ExecutionLimits: ExecutionLimits{TimeoutSeconds: 1}},
	}}
	results := []CaseMetrics{
		{CaseID: "a", Status: "completed", Metrics: Metrics{Precision: 0.5, Recall: 1, F1: 0.666, Specificity: 1}},
		{CaseID: "b", Status: "completed", Metrics: Metrics{UndefinedMetrics: []string{"precision", "recall", "f1", "specificity"}}},
	}
	sm := ComputeSuiteMetrics(suite, results, "offline")
	if sm.Macro.Precision != 0.5 || sm.Macro.PrecisionCases != 1 {
		t.Fatalf("macro precision=%v cases=%d, want 0.5/1 (undefined excluded)", sm.Macro.Precision, sm.Macro.PrecisionCases)
	}
	if sm.Macro.Recall != 1 || sm.Macro.RecallCases != 1 {
		t.Fatalf("macro recall=%v cases=%d", sm.Macro.Recall, sm.Macro.RecallCases)
	}
	if sm.Macro.Specificity != 1 || sm.Macro.SpecificityCases != 1 {
		t.Fatalf("macro specificity=%v cases=%d", sm.Macro.Specificity, sm.Macro.SpecificityCases)
	}
}

func TestFillTNCountsExpectedNegatives(t *testing.T) {
	c := &Case{ExpectedNegativeFindings: []ExpectedFinding{{VulnClass: "XSS"}, {VulnClass: "SQLi"}}}
	res := CaseMetrics{}
	fillTN(c, &res)
	if res.CM.TN != 2 {
		t.Fatalf("TN=%d, want 2 (no negative produced)", res.CM.TN)
	}
	res.ActualFindings = []ActualFinding{{VulnClass: "XSS", Fingerprint: "xss"}}
	res.CM.TN = 0
	fillTN(c, &res)
	if res.CM.TN != 1 {
		t.Fatalf("TN=%d, want 1 (XSS was produced)", res.CM.TN)
	}
}

func TestMatcherRejectsInvalidEvidenceForRequiredFinding(t *testing.T) {
	e := ExpectedFinding{VulnClass: "XSS", EvidenceRequired: true}
	invalid := ActualFinding{VulnClass: "XSS", Fingerprint: "xss", EvidenceState: "invalid"}
	if mr := MatchFindings([]ExpectedFinding{e}, []ActualFinding{invalid}); len(mr.Matched) != 0 {
		t.Fatalf("invalid evidence counted as TP: %+v", mr.Matched)
	}
	// Offline "none" (no traffic bound) stays structurally matchable; the
	// evidence metrics still refuse to treat it as valid.
	none := ActualFinding{VulnClass: "XSS", Fingerprint: "xss", EvidenceState: "none"}
	if mr := MatchFindings([]ExpectedFinding{e}, []ActualFinding{none}); len(mr.Matched) != 1 {
		t.Fatalf("offline structural match regressed: %+v", mr)
	}
}
