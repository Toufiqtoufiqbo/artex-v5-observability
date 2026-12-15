package benchmark

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/llm"
)

// live_budget.go — Phase 2.3/2.3.2 live-run safeguards. A live run is billable
// and autonomous, so it requires an explicit opt-in and hard caps enforced by a
// provider wrapper (never by prompting).
//
// Token contract:
//   - strict (default): before a request is admitted, a conservative upper bound
//     of its input tokens is computed from the serialized request (a token can
//     never be longer than the bytes it encodes, so JSON length is a true
//     upper bound). The reservation covers that input bound plus the output cap
//     applied to the request, so concurrent calls cannot share budget and total
//     accounted tokens cannot exceed the configured cap when the provider
//     respects its reported usage.
//   - advisory (explicit opt-in only): only the output side is reserved, as in
//     Phase 2.3.1; an input-driven overshoot is detected and stops further
//     calls but can exceed the cap by the input size.
//
// Accounting: Norma's Usage.InputTokens already includes cache tokens (cache is
// a subset), so the charged total is InputTokens+OutputTokens exactly once.
// Streamed usage events are cumulative per request and are reconciled by
// field-wise peak, never summed. Usage carried by an error event or returned
// alongside a provider error is still reconciled.

var (
	ErrBudgetExhausted = errors.New("benchmark: provider budget exhausted")
	ErrBudgetExceeded  = errors.New("benchmark: provider token budget exceeded")
)

// TokenMode selects the token-budget contract. The zero value is strict.
type TokenMode string

const (
	TokenStrict   TokenMode = "strict"
	TokenAdvisory TokenMode = "advisory"
)

// liveOutputReserve bounds how many output tokens one call may reserve at a
// time; a var only so tests can exercise boundaries with small numbers.
var liveOutputReserve = 8192

// BudgetBreach records an actual budget violation. Detected* fields preserve
// the first detection event; Used/Overshoot/InFlight are continuously
// reconciled until every admitted call has returned (Finalized).
type BudgetBreach struct {
	Detected bool      `json:"detected"`
	Reason   string    `json:"reason,omitempty"`
	Mode     TokenMode `json:"mode,omitempty"`
	Cap      int       `json:"cap,omitempty"`

	Used      int `json:"used,omitempty"`
	Overshoot int `json:"overshoot,omitempty"`
	InFlight  int `json:"in_flight,omitempty"`

	DetectedUsed      int  `json:"detected_used,omitempty"`
	DetectedOvershoot int  `json:"detected_overshoot,omitempty"`
	DetectedInFlight  int  `json:"detected_in_flight,omitempty"`
	Finalized         bool `json:"finalized,omitempty"`
}

// Budget is the shared live-run budget (all cases and repetitions).
type Budget struct {
	MaxCallsPerCase int
	MaxCallsTotal   int
	MaxTotalTokens  int
	TokenMode       TokenMode
	// ProviderFormat is the Norma adapter format in use (llm_profiles.format);
	// strict mode refuses formats whose request bounding has not been verified.
	ProviderFormat string

	mu           sync.Mutex
	caseCalls    int
	totalCalls   int
	rejected     int
	tokens       int
	reserved     int
	inflight     int
	exceeded     bool
	breach       BudgetBreach
	breachGen    int
	breachNotify func()
}

func (b *Budget) mode() TokenMode {
	if b.TokenMode == TokenAdvisory {
		return TokenAdvisory
	}
	return TokenStrict
}

// BeginCase resets the per-case call counter.
func (b *Budget) BeginCase() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.caseCalls = 0
}

// Calls returns cumulative accepted provider calls this run.
func (b *Budget) Calls() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.totalCalls
}

// RejectedCalls returns calls refused by the budget this run.
func (b *Budget) RejectedCalls() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.rejected
}

// Tokens returns reconciled tokens this run.
func (b *Budget) Tokens() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tokens
}

// Reserved returns tokens currently reserved by in-flight calls (test aid).
func (b *Budget) Reserved() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.reserved
}

// SetBreachCallback installs (or clears with nil) a function invoked exactly
// once when a breach is first detected, e.g. to cancel active requests.
func (b *Budget) SetBreachCallback(fn func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.breachNotify = fn
}

// Breach returns the recorded breach (Detected=false when none occurred).
func (b *Budget) Breach() BudgetBreach {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.breach
}

// Snapshot records counters for per-repetition deltas.
type Snapshot struct{ Calls, Tokens, Rejected, BreachGen int }

func (b *Budget) Snapshot() Snapshot {
	b.mu.Lock()
	defer b.mu.Unlock()
	return Snapshot{Calls: b.totalCalls, Tokens: b.tokens, Rejected: b.rejected, BreachGen: b.breachGen}
}

// DeltaSince returns the usage accumulated after snap.
func (s Snapshot) DeltaSince(b *Budget) Snapshot {
	now := b.Snapshot()
	return Snapshot{Calls: now.Calls - s.Calls, Tokens: now.Tokens - s.Tokens, Rejected: now.Rejected - s.Rejected, BreachGen: now.BreachGen - s.BreachGen}
}

// BreachSince returns a breach detected after snap, if any.
func (b *Budget) BreachSince(s Snapshot) (BudgetBreach, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.breachGen == s.BreachGen {
		return BudgetBreach{}, false
	}
	return b.breach, true
}

func (b *Budget) rejectLocked(kind error, detail string) error {
	b.rejected++
	if detail != "" {
		return fmt.Errorf("%w: %s", kind, detail)
	}
	return fmt.Errorf("%w: per-case=%d total=%d tokens=%d", kind, b.MaxCallsPerCase, b.MaxCallsTotal, b.MaxTotalTokens)
}

// strictInputMargin covers adapter framing that is not present in the internal
// request (role labels, separators, protocol metadata). It is added to the
// serialized-request bound; the wire-request tests below verify that each
// supported adapter stays within it.
var strictInputMargin = 64

// strictSupportedFormats are the Norma adapters whose final wire request has
// been verified (strict_bound_test.go) to stay within the strict input bound.
var strictSupportedFormats = map[string]bool{"openai": true, "anthropic": true, "openai-responses": true}

// CheckStrictSupport refuses strict token mode for a provider format whose
// request bounding has not been verified. Advisory mode is unaffected.
func (b *Budget) CheckStrictSupport() error {
	if b.mode() != TokenStrict {
		return nil
	}
	if b.ProviderFormat == "" {
		return fmt.Errorf("strict token mode requires a known provider format; use -token-mode advisory to opt into the weaker output-only reservation")
	}
	if !strictSupportedFormats[b.ProviderFormat] {
		return fmt.Errorf("strict token mode is not supported for provider format %q (verified: openai, anthropic, openai-responses); use -token-mode advisory explicitly or a verified provider", b.ProviderFormat)
	}
	return nil
}

// inputTokenUpperBound returns a conservative upper bound on the input tokens
// of req: the byte length of its JSON encoding plus the adapter-framing margin.
// Every token covers at least one byte, so tokens <= bytes; JSON escaping only
// adds bytes. The margin is justified by the wire-request verification tests.
func inputTokenUpperBound(req llm.CompletionRequest) (int, error) {
	b, err := json.Marshal(req)
	if err != nil {
		return 0, err
	}
	return len(b) + strictInputMargin, nil
}

// reserve atomically admits one call and reserves token headroom.
func (b *Budget) reserve(req llm.CompletionRequest) (reservation, outputCap int, err error) {
	strict := b.mode() == TokenStrict
	inputBound := 0
	if strict && b.MaxTotalTokens > 0 {
		inputBound, err = inputTokenUpperBound(req)
		if err != nil {
			b.mu.Lock()
			defer b.mu.Unlock()
			return 0, 0, b.rejectLocked(ErrBudgetExhausted, "strict mode cannot bound input tokens: "+err.Error())
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.exceeded {
		return 0, 0, b.rejectLocked(ErrBudgetExceeded, b.breach.Reason)
	}
	if b.MaxCallsPerCase > 0 && b.caseCalls >= b.MaxCallsPerCase {
		return 0, 0, b.rejectLocked(ErrBudgetExhausted, "")
	}
	if b.MaxCallsTotal > 0 && b.totalCalls >= b.MaxCallsTotal {
		return 0, 0, b.rejectLocked(ErrBudgetExhausted, "")
	}
	if b.MaxTotalTokens > 0 {
		remaining := b.MaxTotalTokens - b.tokens - b.reserved
		if remaining <= 0 {
			return 0, 0, b.rejectLocked(ErrBudgetExhausted, "")
		}
		if strict {
			if inputBound+1 > remaining {
				return 0, 0, b.rejectLocked(ErrBudgetExhausted,
					fmt.Sprintf("input upper bound %d exceeds remaining token budget %d", inputBound, remaining))
			}
			outputCap = remaining - inputBound
			if outputCap > liveOutputReserve {
				outputCap = liveOutputReserve
			}
			if req.MaxTokens > 0 && req.MaxTokens < outputCap {
				outputCap = req.MaxTokens
			}
			reservation = inputBound + outputCap
		} else {
			reservation = remaining
			if reservation > liveOutputReserve {
				reservation = liveOutputReserve
			}
			if req.MaxTokens > 0 && req.MaxTokens < reservation {
				reservation = req.MaxTokens
			}
			if reservation < 1 {
				reservation = 1
			}
			outputCap = reservation
		}
		b.reserved += reservation
	}
	b.caseCalls++
	b.totalCalls++
	b.inflight++
	return reservation, outputCap, nil
}

// reconcile releases a reservation and records actual usage exactly once.
// After a breach it keeps updating the final usage/overshoot figures until
// every admitted call has reconciled, while preserving the first detection.
func (b *Budget) reconcile(reservation int, used llm.Usage) {
	actual := used.InputTokens + used.OutputTokens // cache tokens are a subset of input
	b.mu.Lock()
	b.reserved -= reservation
	if b.reserved < 0 {
		b.reserved = 0
	}
	if b.inflight > 0 {
		b.inflight--
	}
	b.tokens += actual
	firstDetection := false
	if b.MaxTotalTokens > 0 {
		reason := ""
		if !b.exceeded {
			if b.tokens > b.MaxTotalTokens {
				reason = "token cap exceeded"
			} else if b.mode() == TokenStrict && reservation > 0 && actual > reservation {
				reason = "strict input-token bound violated"
			}
		}
		if reason != "" {
			b.exceeded = true
			b.breachGen++
			firstDetection = true
			b.breach = BudgetBreach{Detected: true, Reason: reason, Mode: b.mode(),
				Cap: b.MaxTotalTokens, Used: b.tokens, InFlight: b.inflight,
				DetectedUsed: b.tokens, DetectedInFlight: b.inflight}
			if b.tokens > b.MaxTotalTokens {
				b.breach.DetectedOvershoot = b.tokens - b.MaxTotalTokens
			}
		}
		if b.exceeded {
			// Keep the reconciled figures current; never leave a stale overshoot.
			b.breach.Used = b.tokens
			b.breach.InFlight = b.inflight
			b.breach.Overshoot = 0
			if b.tokens > b.breach.Cap {
				b.breach.Overshoot = b.tokens - b.breach.Cap
			}
			b.breach.Finalized = b.inflight == 0
		}
	}
	notify := b.breachNotify
	b.mu.Unlock()
	if firstDetection && notify != nil {
		notify()
	}
}

// BudgetProvider wraps a real provider and enforces a Budget. It is never a
// ScriptedProvider: live artifacts can be checked for this provenance.
type BudgetProvider struct {
	inner  llm.Provider
	budget *Budget
}

func NewBudgetProvider(inner llm.Provider, b *Budget) *BudgetProvider {
	return &BudgetProvider{inner: inner, budget: b}
}

// peakUsage keeps the field-wise maximum: provider usage events are cumulative
// per request, so summing them would double-count.
func peakUsage(a, b llm.Usage) llm.Usage {
	if b.InputTokens > a.InputTokens {
		a.InputTokens = b.InputTokens
	}
	if b.OutputTokens > a.OutputTokens {
		a.OutputTokens = b.OutputTokens
	}
	if b.CacheReadTokens > a.CacheReadTokens {
		a.CacheReadTokens = b.CacheReadTokens
	}
	if b.CacheWriteTokens > a.CacheWriteTokens {
		a.CacheWriteTokens = b.CacheWriteTokens
	}
	return a
}

func (p *BudgetProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		reservation, cap, err := p.budget.reserve(req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		var peak llm.Usage
		defer func() { p.budget.reconcile(reservation, peak) }()
		if cap > 0 {
			req.MaxTokens = cap
		}
		for ev, err := range p.inner.Stream(ctx, req) {
			// Usage carried by the final/error event is still accounted.
			peak = peakUsage(peak, ev.Usage)
			if err != nil {
				yield(ev, err)
				return
			}
			if !yield(ev, err) {
				return
			}
		}
	}
}

func (p *BudgetProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	reservation, cap, err := p.budget.reserve(req)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	if cap > 0 {
		req.MaxTokens = cap
	}
	msg, stop, usage, perr := p.inner.Complete(ctx, req)
	// Providers may return partial usage together with an error; account it.
	p.budget.reconcile(reservation, usage)
	return msg, stop, usage, perr
}

// LiveGate is the CLI's live opt-in decision, factored out for tests.
// get reads an environment variable by name. Every cap is mandatory.
func LiveGate(get func(string) string, flagPerCase, flagTotal, flagTokens int) (perCase, total, tokens int, err error) {
	if strings.TrimSpace(get("ARTEX_BENCHMARK_ALLOW_LIVE")) != "1" {
		return 0, 0, 0, errors.New("live benchmark refused: set ARTEX_BENCHMARK_ALLOW_LIVE=1 to opt in")
	}
	pick := func(flag int, env string) (int, error) {
		if flag > 0 {
			return flag, nil
		}
		v := strings.TrimSpace(get(env))
		if v == "" {
			return 0, fmt.Errorf("live benchmark refused: %s (or the matching flag) is required", env)
		}
		n, perr := strconv.Atoi(v)
		if perr != nil || n <= 0 {
			return 0, fmt.Errorf("live benchmark refused: %s=%q is not a positive integer", env, v)
		}
		return n, nil
	}
	if perCase, err = pick(flagPerCase, "ARTEX_BENCHMARK_MAX_PROVIDER_CALLS"); err != nil {
		return 0, 0, 0, err
	}
	if total, err = pick(flagTotal, "ARTEX_BENCHMARK_MAX_TOTAL_PROVIDER_CALLS"); err != nil {
		return 0, 0, 0, err
	}
	if tokens, err = pick(flagTokens, "ARTEX_BENCHMARK_MAX_TOTAL_TOKENS"); err != nil {
		return 0, 0, 0, err
	}
	if total < perCase {
		return 0, 0, 0, fmt.Errorf("live benchmark refused: total call cap %d is below per-case cap %d", total, perCase)
	}
	return perCase, total, tokens, nil
}

// TokenModeFromEnv selects the token contract: strict unless the operator
// explicitly opts into advisory.
func TokenModeFromEnv(get func(string) string, flag string) (TokenMode, error) {
	v := strings.ToLower(strings.TrimSpace(flag))
	if v == "" {
		v = strings.ToLower(strings.TrimSpace(get("ARTEX_BENCHMARK_TOKEN_MODE")))
	}
	switch v {
	case "", "strict":
		return TokenStrict, nil
	case "advisory":
		return TokenAdvisory, nil
	default:
		return "", fmt.Errorf("unknown token budget mode %q (use strict or advisory)", v)
	}
}

// envGet is os.Getenv, named for LiveGate call sites.
func envGet(k string) string { return os.Getenv(k) }
