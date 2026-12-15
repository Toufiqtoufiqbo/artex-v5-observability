package benchmark

import (
	"context"
	"errors"
	"iter"
	"strings"
	"sync"
	"sync/atomic"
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
	if _, _, _, err := LiveGate(env(map[string]string{}), 0, 0, 0); err == nil {
		t.Fatal("missing opt-in must refuse")
	}
	if _, _, _, err := LiveGate(env(map[string]string{"ARTEX_BENCHMARK_ALLOW_LIVE": "1"}), 0, 0, 0); err == nil {
		t.Fatal("missing caps must refuse")
	}
	mc, mt, mTok, err := LiveGate(env(map[string]string{
		"ARTEX_BENCHMARK_ALLOW_LIVE":               "1",
		"ARTEX_BENCHMARK_MAX_PROVIDER_CALLS":       "7",
		"ARTEX_BENCHMARK_MAX_TOTAL_PROVIDER_CALLS": "70",
		"ARTEX_BENCHMARK_MAX_TOTAL_TOKENS":         "9000",
	}), 0, 0, 0)
	if err != nil || mc != 7 || mt != 70 || mTok != 9000 {
		t.Fatalf("gate = %d/%d/%d err=%v", mc, mt, mTok, err)
	}
	if _, _, _, err := LiveGate(env(map[string]string{
		"ARTEX_BENCHMARK_ALLOW_LIVE": "1", "ARTEX_BENCHMARK_MAX_PROVIDER_CALLS": "10",
		"ARTEX_BENCHMARK_MAX_TOTAL_PROVIDER_CALLS": "5", "ARTEX_BENCHMARK_MAX_TOTAL_TOKENS": "100",
	}), 0, 0, 0); err == nil {
		t.Fatal("total cap below per-case cap must refuse")
	}
	mc, mt, mTok, err = LiveGate(env(map[string]string{"ARTEX_BENCHMARK_ALLOW_LIVE": "1"}), 3, 30, 300)
	if err != nil || mc != 3 || mt != 30 || mTok != 300 {
		t.Fatalf("flag caps: %d/%d/%d err=%v", mc, mt, mTok, err)
	}
}

type liveFakeProvider struct {
	calls  int
	input  int
	output int
}

func (p *liveFakeProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.calls++
		// Cumulative usage events, as real providers emit them: the second
		// event repeats the input count instead of adding it again.
		yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: p.input}}, nil)
		stop := llm.Usage{InputTokens: p.input, OutputTokens: p.output}
		if req.MaxTokens > 0 && p.output > req.MaxTokens {
			stop.OutputTokens = req.MaxTokens
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, Usage: stop}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *liveFakeProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	out := p.output
	if req.MaxTokens > 0 && out > req.MaxTokens {
		out = req.MaxTokens
	}
	return llm.Message{}, "end_turn", llm.Usage{InputTokens: p.input, OutputTokens: out, CacheReadTokens: p.input / 2}, nil
}

func consumeStream(t *testing.T, p llm.Provider) error {
	t.Helper()
	for _, err := range seqErrors(p.Stream(context.Background(), llm.CompletionRequest{})) {
		if err != nil {
			return err
		}
	}
	return nil
}

func seqErrors(seq iter.Seq2[llm.StreamEvent, error]) []error {
	var errs []error
	for _, err := range seq {
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

func TestBudgetProviderEnforcesCaps(t *testing.T) {
	inner := &liveFakeProvider{input: 10}
	b := &Budget{MaxCallsPerCase: 2, MaxCallsTotal: 100, MaxTotalTokens: 1000}
	bp := NewBudgetProvider(inner, b)
	if _, scripted := any(bp).(*ScriptedProvider); scripted {
		t.Fatal("budget provider must not be the scripted provider")
	}
	for i := 0; i < 2; i++ {
		if err := consumeStream(t, bp); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, err := bp.Complete(context.Background(), llm.CompletionRequest{}); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("third call must exceed the per-case cap: %v", err)
	}
	if inner.calls != 2 {
		t.Fatalf("rejected call reached the provider: calls=%d", inner.calls)
	}
	if b.RejectedCalls() != 1 {
		t.Fatalf("rejected=%d", b.RejectedCalls())
	}
	b.BeginCase()
	if _, _, _, err := bp.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
		t.Fatalf("new case must get a fresh per-case budget: %v", err)
	}
}

func TestBudgetTotalCallCapAcrossCasesAndRepetitions(t *testing.T) {
	inner := &liveFakeProvider{input: 1}
	b := &Budget{MaxCallsPerCase: 5, MaxCallsTotal: 3, MaxTotalTokens: 100000}
	bp := NewBudgetProvider(inner, b)
	for rep := 0; rep < 3; rep++ {
		b.BeginCase()
		for i := 0; i < 5; i++ {
			if _, _, _, err := bp.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
				break
			}
		}
	}
	if inner.calls != 3 {
		t.Fatalf("total cap not enforced across cases/repetitions: provider calls=%d want 3", inner.calls)
	}
	if b.Calls() != 3 {
		t.Fatalf("budget calls=%d", b.Calls())
	}
}

func TestBudgetTokenBoundary(t *testing.T) {
	// Advisory mode: only output capacity is reserved. Output-driven usage
	// reaches the configured limit exactly.
	inner := &liveFakeProvider{input: 0, output: 5}
	b := &Budget{MaxCallsPerCase: 100, MaxCallsTotal: 100, MaxTotalTokens: 25, TokenMode: TokenAdvisory}
	bp := NewBudgetProvider(inner, b)
	for i := 0; i < 10; i++ {
		if _, _, _, err := bp.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
			break
		}
	}
	if b.Tokens() != 25 {
		t.Fatalf("tokens=%d, want exactly the 25-token cap", b.Tokens())
	}
	if _, _, _, err := bp.Complete(context.Background(), llm.CompletionRequest{}); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("call after token cap must be refused: %v", err)
	}

	// Advisory input-driven overshoot is detected (not silently accepted).
	big := &liveFakeProvider{input: 10}
	b2 := &Budget{MaxCallsPerCase: 100, MaxCallsTotal: 100, MaxTotalTokens: 5, TokenMode: TokenAdvisory}
	bp2 := NewBudgetProvider(big, b2)
	_, _, _, _ = bp2.Complete(context.Background(), llm.CompletionRequest{})
	if b2.Tokens() != 10 || !b2.Breach().Detected {
		t.Fatalf("overshoot not detected: tokens=%d breach=%+v", b2.Tokens(), b2.Breach())
	}
	if _, _, _, err := bp2.Complete(context.Background(), llm.CompletionRequest{}); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("call after overshoot must be refused with ErrBudgetExceeded: %v", err)
	}
	if big.calls != 1 {
		t.Fatalf("refused call reached the provider: %d", big.calls)
	}
}

func TestBudgetStrictModeBoundsInput(t *testing.T) {
	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText(strings.Repeat("a", 1000))}}
	bound, err := inputTokenUpperBound(req)
	if err != nil || bound < 1000 {
		t.Fatalf("bound=%d err=%v", bound, err)
	}
	inner := &liveFakeProvider{input: 10, output: 5}
	b := &Budget{MaxCallsPerCase: 10, MaxCallsTotal: 10, MaxTotalTokens: bound / 2, TokenMode: TokenStrict}
	bp := NewBudgetProvider(inner, b)
	_, _, _, err = bp.Complete(context.Background(), req)
	if !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("strict mode must refuse a request whose input bound exceeds the budget: %v", err)
	}
	if inner.calls != 0 {
		t.Fatalf("refused request reached the provider: %d", inner.calls)
	}
}

func TestBudgetStrictConcurrentReservationsDeterministic(t *testing.T) {
	old := liveOutputReserve
	liveOutputReserve = 5
	t.Cleanup(func() { liveOutputReserve = old })

	req := llm.CompletionRequest{}
	bound, err := inputTokenUpperBound(req)
	if err != nil {
		t.Fatal(err)
	}
	b := &Budget{MaxCallsPerCase: 1000, MaxCallsTotal: 1000, MaxTotalTokens: 2 * (bound + 5), TokenMode: TokenStrict}
	var mu sync.Mutex
	ok := 0
	var wg sync.WaitGroup
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := b.reserve(req); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 2 {
		t.Fatalf("admitted=%d, want exactly 2 reservations of the strict budget", ok)
	}
	if b.Reserved() > b.MaxTotalTokens {
		t.Fatalf("reserved=%d exceeds cap %d", b.Reserved(), b.MaxTotalTokens)
	}
}

func TestBudgetProviderErrorPartialUsage(t *testing.T) {
	inner := &errorUsageProvider{usage: llm.Usage{InputTokens: 7, OutputTokens: 3, CacheReadTokens: 4}, err: errors.New("provider down")}
	b := &Budget{MaxCallsPerCase: 10, MaxCallsTotal: 10, MaxTotalTokens: 1000}
	bp := NewBudgetProvider(inner, b)
	_, _, _, err := bp.Complete(context.Background(), llm.CompletionRequest{})
	if err == nil {
		t.Fatal("expected the provider error")
	}
	if b.Tokens() != 10 {
		t.Fatalf("partial usage on error not accounted: tokens=%d want 10 (cache subset)", b.Tokens())
	}
}

func TestBudgetStreamingErrorEventUsage(t *testing.T) {
	inner := &streamErrorUsageProvider{}
	b := &Budget{MaxCallsPerCase: 10, MaxCallsTotal: 10, MaxTotalTokens: 1000}
	bp := NewBudgetProvider(inner, b)
	var gotErr bool
	for ev, err := range bp.Stream(context.Background(), llm.CompletionRequest{}) {
		_ = ev
		if err != nil {
			gotErr = true
		}
	}
	if !gotErr {
		t.Fatal("expected the stream error")
	}
	if b.Tokens() != 12 {
		t.Fatalf("usage carried by the error event not accounted: tokens=%d want 12", b.Tokens())
	}
}

func TestBudgetReservationReleasedAfterCancellation(t *testing.T) {
	inner := &blockingUsageProvider{usage: llm.Usage{InputTokens: 4, OutputTokens: 2}}
	b := &Budget{MaxCallsPerCase: 10, MaxCallsTotal: 10, MaxTotalTokens: 1000}
	bp := NewBudgetProvider(inner, b)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { cancel() }()
	for range bp.Stream(ctx, llm.CompletionRequest{}) {
	}
	if b.Reserved() != 0 {
		t.Fatalf("reservation not released after cancellation: %d", b.Reserved())
	}
	if b.Tokens() != 6 {
		t.Fatalf("tokens=%d want 6", b.Tokens())
	}
}

func TestBudgetBreachWhileCallsInFlight(t *testing.T) {
	old := liveOutputReserve
	liveOutputReserve = 10
	t.Cleanup(func() { liveOutputReserve = old })
	b := &Budget{MaxCallsPerCase: 100, MaxCallsTotal: 100, MaxTotalTokens: 15, TokenMode: TokenAdvisory}
	if _, _, err := b.reserve(llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.reserve(llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	b.reconcile(0, llm.Usage{InputTokens: 20})
	br := b.Breach()
	if !br.Detected || br.InFlight != 1 {
		t.Fatalf("breach=%+v, want detected with 1 call in flight", br)
	}
	if br.Used != 20 || br.Cap != 15 || br.Overshoot != 5 {
		t.Fatalf("breach details: %+v", br)
	}
}

func TestLiveRunOKRequiresNoBreachAndCleanup(t *testing.T) {
	ok := CaseMetrics{CaseID: "a", Status: "completed"}
	breach := CaseMetrics{CaseID: "b", Status: "incomplete", BudgetBreach: &BudgetBreach{Detected: true}}
	cleanup := CaseMetrics{CaseID: "c", Status: "incomplete", CleanupStatus: "failed"}
	if !liveRunOK([]CaseMetrics{ok}) {
		t.Fatal("clean run must be OK")
	}
	if liveRunOK([]CaseMetrics{ok, breach}) {
		t.Fatal("a token-budget breach must never yield an OK run")
	}
	if liveRunOK([]CaseMetrics{ok, cleanup}) {
		t.Fatal("a cleanup failure must never yield an OK run")
	}
}

func TestBudgetConcurrentReservationsNeverOversubscribe(t *testing.T) {
	old := liveOutputReserve
	liveOutputReserve = 10
	t.Cleanup(func() { liveOutputReserve = old })

	b := &Budget{MaxCallsPerCase: 1000, MaxCallsTotal: 1000, MaxTotalTokens: 100, TokenMode: TokenAdvisory}
	var mu sync.Mutex
	sum, ok := 0, 0
	var wg sync.WaitGroup
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, _, err := b.reserve(llm.CompletionRequest{})
			if err != nil {
				return
			}
			mu.Lock()
			sum += res
			ok++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if sum > 100 {
		t.Fatalf("concurrent reservations oversubscribed the budget: %d > 100", sum)
	}
	if ok != 10 {
		t.Fatalf("reservations admitted=%d, want exactly 10 (100/10)", ok)
	}
}

func TestBudgetUsageAccounting(t *testing.T) {
	// Cache tokens are a subset of input tokens: counted once, never added.
	inner := &liveFakeProvider{input: 10, output: 5}
	b := &Budget{MaxCallsPerCase: 10, MaxCallsTotal: 10, MaxTotalTokens: 1000}
	bp := NewBudgetProvider(inner, b)
	if _, _, _, err := bp.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	if b.Tokens() != 15 {
		t.Fatalf("tokens=%d, want 15 (10 input incl. 5 cached + 5 output)", b.Tokens())
	}

	// Repeated cumulative stream usage events are not summed.
	b2 := &Budget{MaxCallsPerCase: 10, MaxCallsTotal: 10, MaxTotalTokens: 1000}
	bp2 := NewBudgetProvider(&liveFakeProvider{input: 10, output: 5}, b2)
	if err := consumeStream(t, bp2); err != nil {
		t.Fatal(err)
	}
	if b2.Tokens() != 15 {
		t.Fatalf("stream tokens=%d, want 15 (peak of cumulative events)", b2.Tokens())
	}
}

func TestBudgetRepetitionDeltas(t *testing.T) {
	inner := &liveFakeProvider{input: 10}
	b := &Budget{MaxCallsPerCase: 100, MaxCallsTotal: 100, MaxTotalTokens: 100000}
	bp := NewBudgetProvider(inner, b)

	// Repetition 1: 3 calls.
	for i := 0; i < 3; i++ {
		if _, _, _, err := bp.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
			t.Fatal(err)
		}
	}
	snap := b.Snapshot()
	// Repetition 2: 2 calls.
	for i := 0; i < 2; i++ {
		if _, _, _, err := bp.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
			t.Fatal(err)
		}
	}
	d := snap.DeltaSince(b)
	if d.Calls != 2 {
		t.Fatalf("rep 2 delta calls=%d, want 2 (not the cumulative 5)", d.Calls)
	}
	if d.Tokens != 20 {
		t.Fatalf("rep 2 delta tokens=%d, want 20", d.Tokens)
	}
	if b.Calls() != 5 || b.Tokens() != 50 {
		t.Fatalf("cumulative calls=%d tokens=%d", b.Calls(), b.Tokens())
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
		Manifest: RunManifest{RunID: "r1", BenchmarkSuite: LiveSuiteID, SuiteVersion: SchemaVersion, Cases: 1, Mode: "live", FixtureVersion: lab.Version},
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

// --- providers for token-accounting tests ---

type errorUsageProvider struct {
	usage llm.Usage
	err   error
	calls int
}

func (p *errorUsageProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) { yield(llm.StreamEvent{}, p.err) }
}

func (p *errorUsageProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	return llm.Message{}, "", p.usage, p.err
}

type streamErrorUsageProvider struct{}

func (streamErrorUsageProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 9}}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{InputTokens: 9, OutputTokens: 3}}, errors.New("stream failed"))
	}
}

func (streamErrorUsageProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, errors.New("stream failed")
}

type blockingUsageProvider struct{ usage llm.Usage }

func (p *blockingUsageProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		<-ctx.Done()
		yield(llm.StreamEvent{Usage: p.usage}, ctx.Err())
	}
}

func (p *blockingUsageProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	<-ctx.Done()
	return llm.Message{}, "", p.usage, ctx.Err()
}

// concurrentUsageProvider coordinates two admitted calls: the first blocks
// until released, the second reports a usage that breaches the budget.
type concurrentUsageProvider struct {
	entered chan struct{}
	release chan struct{}
	mu      sync.Mutex
	calls   int
}

func (p *concurrentUsageProvider) next() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	return p.calls
}

func (p *concurrentUsageProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		switch p.next() {
		case 1:
			p.entered <- struct{}{}
			<-p.release
			yield(llm.StreamEvent{Usage: llm.Usage{InputTokens: 10}}, nil)
		default:
			yield(llm.StreamEvent{Usage: llm.Usage{InputTokens: 20}}, nil)
		}
	}
}

func (p *concurrentUsageProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.next()
	return llm.Message{}, "end_turn", llm.Usage{}, nil
}

func TestBudgetConcurrentBreachReconcilesFinalUsage(t *testing.T) {
	old := liveOutputReserve
	liveOutputReserve = 10
	t.Cleanup(func() { liveOutputReserve = old })

	p := &concurrentUsageProvider{entered: make(chan struct{}, 1), release: make(chan struct{})}
	b := &Budget{MaxCallsPerCase: 10, MaxCallsTotal: 10, MaxTotalTokens: 15, TokenMode: TokenAdvisory}
	bp := NewBudgetProvider(p, b)

	done := make(chan struct{})
	go func() {
		for range bp.Stream(context.Background(), llm.CompletionRequest{}) {
		}
		close(done)
	}()
	<-p.entered // call 1 admitted and in flight

	// Call 2 breaches while call 1 is still in flight.
	for range bp.Stream(context.Background(), llm.CompletionRequest{}) {
	}
	br := b.Breach()
	if !br.Detected || br.DetectedUsed != 20 || br.DetectedOvershoot != 5 || br.DetectedInFlight != 1 {
		t.Fatalf("initial breach = %+v, want detected used=20 overshoot=5 in_flight=1", br)
	}
	if br.Finalized {
		t.Fatal("breach must not be finalized while a call is in flight")
	}

	close(p.release)
	<-done
	br = b.Breach()
	if br.Used != 30 || br.Overshoot != 15 || br.InFlight != 0 || !br.Finalized {
		t.Fatalf("final breach = %+v, want reconciled used=30 overshoot=15 in_flight=0 finalized", br)
	}
	if br.DetectedUsed != 20 || br.DetectedInFlight != 1 {
		t.Fatalf("initial detection details lost: %+v", br)
	}
	callsBefore := p.calls
	if _, _, _, err := bp.Complete(context.Background(), llm.CompletionRequest{}); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("no admission after a breach: %v", err)
	}
	if p.calls != callsBefore {
		t.Fatal("rejected call reached the provider")
	}
}

func TestBudgetBreachCallbackFiresOnce(t *testing.T) {
	old := liveOutputReserve
	liveOutputReserve = 10
	t.Cleanup(func() { liveOutputReserve = old })
	b := &Budget{MaxCallsPerCase: 10, MaxCallsTotal: 10, MaxTotalTokens: 5, TokenMode: TokenAdvisory}
	var fired atomic.Int64
	b.SetBreachCallback(func() { fired.Add(1) })
	b.reserve(llm.CompletionRequest{})
	b.reconcile(0, llm.Usage{InputTokens: 20})
	b.reserve(llm.CompletionRequest{}) // rejected
	if fired.Load() != 1 {
		t.Fatalf("breach callback fired %d times, want 1", fired.Load())
	}
}
