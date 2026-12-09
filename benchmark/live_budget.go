package benchmark

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/llm"
)

// live_budget.go — Phase 2.3.1 live-run safeguards. A live run is billable and
// autonomous, so it requires an explicit opt-in and hard caps enforced by a
// provider wrapper (never by prompting).
//
// Contract (what is and is not guaranteed):
//   - Calls: per-case and total-run caps are checked before the underlying
//     provider is invoked; a rejected call never reaches it.
//   - Tokens: every call reserves a slice of the remaining token budget under
//     one lock (concurrent calls cannot share a reservation), the request's
//     output cap is set to that reservation, and actual usage is reconciled
//     afterwards. Input tokens are unknown before the request, so a single
//     in-flight call can overshoot by its input size; the overshoot is
//     detected, recorded, and stops all further calls. It is not claimed to
//     be a mathematically hard total bound for input tokens.
//   - Usage: InputTokens already includes cache tokens in Norma (cache is a
//     subset), so the accounted total is InputTokens+OutputTokens exactly once.
//     Streaming usage is treated as cumulative: the field-wise maximum per
//     call is reconciled, never the sum of repeated events.

var ErrBudgetExhausted = errors.New("benchmark: provider budget exhausted")

// liveOutputReserve bounds how many output tokens one call may reserve at a
// time; a var only so tests can exercise boundaries with small numbers.
var liveOutputReserve = 8192

// Budget is the shared live-run budget (all cases and repetitions).
type Budget struct {
	MaxCallsPerCase int
	MaxCallsTotal   int
	MaxTotalTokens  int

	mu         sync.Mutex
	caseCalls  int
	totalCalls int
	rejected   int
	tokens     int
	reserved   int
	exceeded   bool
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

// Exceeded reports whether reconciled usage crossed the token cap.
func (b *Budget) Exceeded() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.exceeded
}

// Snapshot records counters for per-repetition deltas.
type Snapshot struct{ Calls, Tokens, Rejected int }

func (b *Budget) Snapshot() Snapshot {
	b.mu.Lock()
	defer b.mu.Unlock()
	return Snapshot{Calls: b.totalCalls, Tokens: b.tokens, Rejected: b.rejected}
}

// DeltaSince returns the usage accumulated after snap.
func (s Snapshot) DeltaSince(b *Budget) Snapshot {
	now := b.Snapshot()
	return Snapshot{Calls: now.Calls - s.Calls, Tokens: now.Tokens - s.Tokens, Rejected: now.Rejected - s.Rejected}
}

func (b *Budget) rejectLocked() error {
	b.rejected++
	return fmt.Errorf("%w: per-case=%d total=%d tokens=%d", ErrBudgetExhausted, b.MaxCallsPerCase, b.MaxCallsTotal, b.MaxTotalTokens)
}

// reserve atomically admits one call and reserves token headroom. It returns
// the reservation (for reconciliation) and the output cap to put on the
// request.
func (b *Budget) reserve(requestedMax int) (reservation, outputCap int, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.exceeded {
		return 0, 0, b.rejectLocked()
	}
	if b.MaxCallsPerCase > 0 && b.caseCalls >= b.MaxCallsPerCase {
		return 0, 0, b.rejectLocked()
	}
	if b.MaxCallsTotal > 0 && b.totalCalls >= b.MaxCallsTotal {
		return 0, 0, b.rejectLocked()
	}
	if b.MaxTotalTokens > 0 {
		remaining := b.MaxTotalTokens - b.tokens - b.reserved
		if remaining <= 0 {
			return 0, 0, b.rejectLocked()
		}
		reservation = remaining
		if reservation > liveOutputReserve {
			reservation = liveOutputReserve
		}
		if requestedMax > 0 && requestedMax < reservation {
			reservation = requestedMax
		}
		if reservation < 1 {
			reservation = 1
		}
		outputCap = reservation
		b.reserved += reservation
	}
	b.caseCalls++
	b.totalCalls++
	return reservation, outputCap, nil
}

// reconcile releases a reservation and records actual usage exactly once.
func (b *Budget) reconcile(reservation int, used llm.Usage) {
	actual := used.InputTokens + used.OutputTokens // cache tokens are a subset of input
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reserved -= reservation
	if b.reserved < 0 {
		b.reserved = 0
	}
	b.tokens += actual
	if b.MaxTotalTokens > 0 && b.tokens > b.MaxTotalTokens {
		b.exceeded = true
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
		reservation, cap, err := p.budget.reserve(req.MaxTokens)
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
			if err != nil {
				yield(ev, err)
				return
			}
			peak = peakUsage(peak, ev.Usage)
			if !yield(ev, err) {
				return
			}
		}
	}
}

func (p *BudgetProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	reservation, cap, err := p.budget.reserve(req.MaxTokens)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	if cap > 0 {
		req.MaxTokens = cap
	}
	msg, stop, usage, err := p.inner.Complete(ctx, req)
	if err != nil {
		p.budget.reconcile(reservation, llm.Usage{})
		return msg, stop, usage, err
	}
	p.budget.reconcile(reservation, usage)
	return msg, stop, usage, err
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

// envGet is os.Getenv, named for LiveGate call sites.
func envGet(k string) string { return os.Getenv(k) }
