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

// live_budget.go — Phase 2.3 live-run safeguards. A live run is billable and
// autonomous, so it requires an explicit opt-in and hard caps enforced by a
// provider wrapper (not by prompting): per-case provider calls and a per-run
// token ceiling. Exceeding either surfaces ErrBudgetExhausted through the
// normal provider-error path and stops the case.

var ErrBudgetExhausted = errors.New("benchmark: provider budget exhausted")

// Budget is the shared live-run budget. Zero MaxCallsPerCase / MaxTotalTokens
// means "not enforced" for that dimension (the CLI refuses live runs without
// a call cap, so production always sets one).
type Budget struct {
	MaxCallsPerCase int
	MaxTotalTokens  int

	mu         sync.Mutex
	caseCalls  int
	totalCalls int
	tokens     int
}

// BeginCase resets the per-case call counter.
func (b *Budget) BeginCase() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.caseCalls = 0
}

// Calls returns cumulative provider calls this run.
func (b *Budget) Calls() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.totalCalls
}

// Tokens returns cumulative tokens this run.
func (b *Budget) Tokens() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tokens
}

func (b *Budget) enter() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.MaxCallsPerCase > 0 && b.caseCalls >= b.MaxCallsPerCase {
		return fmt.Errorf("%w: per-case provider-call cap %d reached", ErrBudgetExhausted, b.MaxCallsPerCase)
	}
	if b.MaxTotalTokens > 0 && b.tokens >= b.MaxTotalTokens {
		return fmt.Errorf("%w: run token cap %d reached", ErrBudgetExhausted, b.MaxTotalTokens)
	}
	b.caseCalls++
	b.totalCalls++
	return nil
}

func (b *Budget) addTokens(n int) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	b.tokens += n
	b.mu.Unlock()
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

func (p *BudgetProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if err := p.budget.enter(); err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		for ev, err := range p.inner.Stream(ctx, req) {
			if err == nil && p.budget != nil {
				p.budget.addTokens(ev.Usage.InputTokens + ev.Usage.OutputTokens +
					ev.Usage.CacheReadTokens + ev.Usage.CacheWriteTokens)
			}
			if !yield(ev, err) {
				return
			}
		}
	}
}

func (p *BudgetProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if err := p.budget.enter(); err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	msg, stop, usage, err := p.inner.Complete(ctx, req)
	if err == nil && p.budget != nil {
		p.budget.addTokens(usage.InputTokens + usage.OutputTokens + usage.CacheReadTokens + usage.CacheWriteTokens)
	}
	return msg, stop, usage, err
}

// LiveGate is the CLI's live opt-in decision, factored out for tests.
// get reads an environment variable by name.
func LiveGate(get func(string) string, flagMaxCalls, flagMaxTokens int) (maxCalls, maxTokens int, err error) {
	if strings.TrimSpace(get("ARTEX_BENCHMARK_ALLOW_LIVE")) != "1" {
		return 0, 0, errors.New("live benchmark refused: set ARTEX_BENCHMARK_ALLOW_LIVE=1 to opt in")
	}
	maxCalls = flagMaxCalls
	if maxCalls <= 0 {
		if v := strings.TrimSpace(get("ARTEX_BENCHMARK_MAX_PROVIDER_CALLS")); v != "" {
			n, perr := strconv.Atoi(v)
			if perr != nil || n <= 0 {
				return 0, 0, fmt.Errorf("live benchmark refused: ARTEX_BENCHMARK_MAX_PROVIDER_CALLS=%q is not a positive integer", v)
			}
			maxCalls = n
		}
	}
	if maxCalls <= 0 {
		return 0, 0, errors.New("live benchmark refused: set -max-provider-calls or ARTEX_BENCHMARK_MAX_PROVIDER_CALLS (per-case cap) to configure a budget")
	}
	maxTokens = flagMaxTokens
	if maxTokens <= 0 {
		if v := strings.TrimSpace(get("ARTEX_BENCHMARK_MAX_TOTAL_TOKENS")); v != "" {
			n, perr := strconv.Atoi(v)
			if perr != nil || n <= 0 {
				return 0, 0, fmt.Errorf("live benchmark refused: ARTEX_BENCHMARK_MAX_TOTAL_TOKENS=%q is not a positive integer", v)
			}
			maxTokens = n
		}
	}
	return maxCalls, maxTokens, nil
}

// envGet is os.Getenv, named for LiveGate call sites.
func envGet(k string) string { return os.Getenv(k) }
