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
			[]string{"recall", "false_negative_rate", "finding_evidence_coverage"},
			[]string{"precision", "specificity", "false_positive_rate", "accuracy", "f1", "evidence_validity_rate"}},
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

func TestF1StandardDenominator(t *testing.T) {
	cases := []struct {
		name    string
		cm      ConfusionMatrix
		want    float64
		defined bool
	}{
		{"true-positive", ConfusionMatrix{TP: 1}, 1, true},
		{"fp-only-is-zero", ConfusionMatrix{FP: 1}, 0, true},
		{"fn-only-is-zero", ConfusionMatrix{FN: 1}, 0, true},
		{"all-negative-is-undefined", ConfusionMatrix{TN: 2}, 0, false},
		{"mixed", ConfusionMatrix{TP: 1, FP: 1, FN: 1}, 0.5, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := ComputeMetrics(c.cm, MatchResult{}, nil, 0)
			if isDefined(m, "f1") != c.defined {
				t.Fatalf("f1 defined=%v, want %v (metrics=%v)", isDefined(m, "f1"), c.defined, m.UndefinedMetrics)
			}
			if c.defined && m.F1 != c.want {
				t.Fatalf("f1=%v, want %v", m.F1, c.want)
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
		{ID: "c", SuiteID: "macro-test", SchemaVersion: SchemaVersion, Category: "detection_negative", Description: "z", ReviewStatus: "reviewed", ExecutionLimits: ExecutionLimits{TimeoutSeconds: 1}},
	}}
	results := []CaseMetrics{
		{CaseID: "a", Status: "completed", Metrics: Metrics{Precision: 0.5, Recall: 1, F1: 0.666, Specificity: 1}},
		{CaseID: "b", Status: "completed", Metrics: Metrics{UndefinedMetrics: []string{"precision", "recall", "f1", "specificity"}}},
		// A measured zero F1 contributes to the macro average.
		{CaseID: "c", Status: "completed", Metrics: Metrics{UndefinedMetrics: []string{"precision", "recall", "specificity"}, F1: 0}},
	}
	sm := ComputeSuiteMetrics(suite, results, "offline")
	if sm.Macro.Precision != 0.5 || sm.Macro.PrecisionCases != 1 {
		t.Fatalf("macro precision=%v cases=%d, want 0.5/1 (undefined excluded)", sm.Macro.Precision, sm.Macro.PrecisionCases)
	}
	if sm.Macro.Recall != 1 || sm.Macro.RecallCases != 1 {
		t.Fatalf("macro recall=%v cases=%d", sm.Macro.Recall, sm.Macro.RecallCases)
	}
	if sm.Macro.F1Cases != 2 || sm.Macro.F1 < 0.33 || sm.Macro.F1 > 0.34 {
		t.Fatalf("macro f1=%v cases=%d, want 0.333 over 2 contributors (zero included)", sm.Macro.F1, sm.Macro.F1Cases)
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

func TestLiveMatcherRequiresVerifiedEvidence(t *testing.T) {
	e := ExpectedFinding{VulnClass: "XSS", EvidenceRequired: true}
	opts := MatchOptions{RequireVerifiedEvidence: true}
	for _, state := range []string{"none", "invalid", "unknown", ""} {
		a := ActualFinding{VulnClass: "XSS", Fingerprint: "xss", EvidenceState: state}
		if mr := MatchFindingsWithOptions([]ExpectedFinding{e}, []ActualFinding{a}, opts); len(mr.Matched) != 0 {
			t.Fatalf("state %q counted as live TP: %+v", state, mr.Matched)
		}
		if len(MatchFindingsWithOptions([]ExpectedFinding{e}, []ActualFinding{a}, opts).UnmatchedActual) != 1 {
			t.Fatalf("state %q must remain an unmatched FP", state)
		}
	}
	valid := ActualFinding{VulnClass: "XSS", Fingerprint: "xss", EvidenceState: "valid"}
	if mr := MatchFindingsWithOptions([]ExpectedFinding{e}, []ActualFinding{valid}, opts); len(mr.Matched) != 1 {
		t.Fatalf("valid evidence rejected: %+v", mr)
	}
}

func TestEvidenceValidityRateCountsNoEvidence(t *testing.T) {
	actual := []ActualFinding{
		{Fingerprint: "a", EvidenceState: "valid"},
		{Fingerprint: "b", EvidenceState: "none"},
	}
	m := ComputeMetrics(ConfusionMatrix{TP: 1}, MatchResult{}, actual, 1)
	if hasUndefined(m, "evidence_validity_rate") {
		t.Fatal("rate must be defined when findings exist")
	}
	if m.EvidenceValidityRate != 0.5 {
		t.Fatalf("rate=%v, want 0.5 (valid/total, none included in denominator)", m.EvidenceValidityRate)
	}
}

func TestFillTNNegativeCaseWithoutExplicitNegatives(t *testing.T) {
	c := &Case{Category: "detection_negative"}
	res := CaseMetrics{}
	fillTN(c, &res)
	if res.CM.TN != 1 {
		t.Fatalf("clean negative case TN=%d, want 1", res.CM.TN)
	}
	res.ActualFindings = []ActualFinding{{VulnClass: "XSS", Fingerprint: "xss", EvidenceState: "none"}}
	res.CM.TN = 0
	fillTN(c, &res)
	if res.CM.TN != 0 {
		t.Fatalf("negative case with a finding earned TN=%d", res.CM.TN)
	}
}
