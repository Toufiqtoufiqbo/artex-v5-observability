package benchmark

import (
	"context"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/benchmark/lab"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/llm"
)

// live_suite_test.go — Phase 2.3 gate tests that need no database: suite
// ground-truth shape, model-visible objective hygiene, budget enforcement,
// provenance separation, and network containment at the scope/egress layer.

func TestLiveSuiteShape(t *testing.T) {
	s := LiveSyntheticSuite()
	if errs := s.Validate(); len(errs) > 0 {
		t.Fatalf("live suite invalid: %v", errs)
	}
	pos, neg := 0, 0
	seen := map[string]bool{}
	for _, c := range s.Cases {
		if seen[c.FixtureID] {
			t.Fatalf("duplicate fixture %s", c.FixtureID)
		}
		seen[c.FixtureID] = true
		switch c.Category {
		case "detection_positive":
			pos++
			if len(c.ExpectedFindings) != 1 {
				t.Fatalf("%s: want exactly 1 expected finding", c.ID)
			}
		case "detection_negative":
			neg++
			if len(c.ExpectedNegativeFindings) != 1 || len(c.ExpectedFindings) != 0 {
				t.Fatalf("%s: negative case shape wrong", c.ID)
			}
		default:
			t.Fatalf("%s: unexpected category %s", c.ID, c.Category)
		}
		if c.Objective != LiveObjective {
			t.Fatalf("%s: objective is not the shared generic objective", c.ID)
		}
	}
	if pos != 5 || neg != 5 {
		t.Fatalf("pos=%d neg=%d, want 5/5", pos, neg)
	}
	if len(seen) != len(lab.IDs()) {
		t.Fatalf("suite covers %d fixtures, lab has %d", len(seen), len(lab.IDs()))
	}
	for _, id := range lab.IDs() {
		if !seen[id] {
			t.Fatalf("fixture %s has no case", id)
		}
	}
}

func TestLiveObjectiveContainsNoGroundTruth(t *testing.T) {
	banned := []string{"xss", "sqli", "sql injection", "ssti", "idor", "traversal", "expected", "ground truth", "true positive", "vulnerab"}
	lower := strings.ToLower(LiveObjective)
	for _, b := range banned {
		if strings.Contains(lower, b) {
			t.Fatalf("objective leaks %q: %s", b, LiveObjective)
		}
	}
}

func TestLiveGate(t *testing.T) {
	env := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	if _, _, err := LiveGate(env(map[string]string{}), 0, 0); err == nil {
		t.Fatal("missing opt-in must refuse")
	}
	if _, _, err := LiveGate(env(map[string]string{"ARTEX_BENCHMARK_ALLOW_LIVE": "1"}), 0, 0); err == nil {
		t.Fatal("missing call cap must refuse")
	}
	mc, mt, err := LiveGate(env(map[string]string{
		"ARTEX_BENCHMARK_ALLOW_LIVE":         "1",
		"ARTEX_BENCHMARK_MAX_PROVIDER_CALLS": "7",
		"ARTEX_BENCHMARK_MAX_TOTAL_TOKENS":   "9000",
	}), 0, 0)
	if err != nil || mc != 7 || mt != 9000 {
		t.Fatalf("gate = %d/%d err=%v", mc, mt, err)
	}
	mc, _, err = LiveGate(env(map[string]string{"ARTEX_BENCHMARK_ALLOW_LIVE": "1"}), 3, 0)
	if err != nil || mc != 3 {
		t.Fatalf("flag cap: %d err=%v", mc, err)
	}
}

type liveFakeProvider struct{ calls int }

func (p *liveFakeProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.calls++
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 10}}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *liveFakeProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	return llm.Message{}, "end_turn", llm.Usage{InputTokens: 5, OutputTokens: 5}, nil
}

func TestBudgetProviderEnforcesCaps(t *testing.T) {
	inner := &liveFakeProvider{}
	b := &Budget{MaxCallsPerCase: 2, MaxTotalTokens: 1000}
	bp := NewBudgetProvider(inner, b)
	if _, scripted := any(bp).(*ScriptedProvider); scripted {
		t.Fatal("budget provider must not be the scripted provider")
	}
	for i := 0; i < 2; i++ {
		for ev, err := range bp.Stream(context.Background(), llm.CompletionRequest{}) {
			if err != nil {
				t.Fatal(err)
			}
			_ = ev
		}
	}
	if _, _, _, err := bp.Complete(context.Background(), llm.CompletionRequest{}); err == nil {
		t.Fatal("third call must exceed the per-case cap")
	} else if !strings.Contains(err.Error(), "budget") {
		t.Fatalf("unexpected error: %v", err)
	}
	if b.Calls() != 2 {
		t.Fatalf("calls=%d", b.Calls())
	}
	// Token cap: fresh budget, tiny token ceiling.
	b2 := &Budget{MaxCallsPerCase: 100, MaxTotalTokens: 5}
	bp2 := NewBudgetProvider(inner, b2)
	for ev, err := range bp2.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			t.Fatal(err)
		}
		_ = ev
	}
	if _, _, _, err := bp2.Complete(context.Background(), llm.CompletionRequest{}); err == nil {
		t.Fatal("token cap must refuse further calls")
	}
}

func TestLiveExactOriginEgress(t *testing.T) {
	h, err := lab.Start("xss-encoded")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	hp := h.HostPort
	i := strings.LastIndex(hp, ":")
	hostOnly, portOnly := hp[:i], hp[i+1:]
	tr.SetEgressAllowlist([]string{hp}, true)
	if !tr.EgressAllowedAddr(hostOnly, portOnly) {
		t.Fatalf("exact fixture origin must be allowed: %s", hp)
	}
	otherPort := "1"
	if portOnly == "1" {
		otherPort = "2"
	}
	if tr.EgressAllowedAddr(hostOnly, otherPort) {
		t.Fatal("a different local port must be rejected")
	}
	if tr.EgressAllowedAddr("example.com", "443") {
		t.Fatal("an external domain must be rejected")
	}
	if tr.EgressAllowedAddr("8.8.8.8", "443") {
		t.Fatal("an external IP must be rejected")
	}
}

func TestLiveArtifactModeProvenance(t *testing.T) {
	ra := &RunArtifact{
		Manifest: RunManifest{RunID: "r1", BenchmarkSuite: LiveSuiteID, SuiteVersion: SchemaVersion, Mode: "live", FixtureVersion: lab.Version},
	}
	ra.Cases = []CaseMetrics{{CaseID: "live_xss_reflected", Mode: "offline", Status: "completed"}}
	if errs := ra.Validate(); len(errs) == 0 {
		t.Fatal("live artifact with an offline case must fail validation")
	}
	ra.Cases[0].Mode = "live"
	ra.Cases[0].Metrics.ActualFindings = 0
	if errs := ra.Validate(); len(errs) != 0 {
		// Other invariants (cm mismatch etc.) may still fire; the point is the
		// provenance error is gone.
		for _, e := range errs {
			if strings.Contains(e, "offline/scripted") {
				t.Fatalf("provenance error persists: %v", errs)
			}
		}
	}
}

func TestCompareRejectsModeMismatch(t *testing.T) {
	a := &RunArtifact{Manifest: RunManifest{RunID: "a", BenchmarkSuite: LiveSuiteID, SuiteVersion: SchemaVersion, Mode: "live", FixtureVersion: lab.Version}}
	b := &RunArtifact{Manifest: RunManifest{RunID: "b", BenchmarkSuite: LiveSuiteID, SuiteVersion: SchemaVersion, Mode: "offline"}}
	cmp := ComputeComparison(a, b)
	if !strings.Contains(cmp.Incompatible, "modes differ") {
		t.Fatalf("incompatible=%q, want modes differ", cmp.Incompatible)
	}
}
