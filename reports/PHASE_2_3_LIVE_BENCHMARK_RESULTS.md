# ARTEX Phase 2.3 — Live Benchmark Results

Status summary (no live-model result is claimed below unless labeled):

| Category | Status |
|---|---|
| Implemented live execution path (fixtures, runner, budget, CLI, artifacts) | **Implemented and tested** |
| Offline verified (scripted pipeline against real fixtures) | **Verified** (`TestLiveRunnerScriptedPipelineIntegration`, TP=1) |
| Live executed with a real LLM provider | **Not executed — blocked (see below)** |
| Live partially executed | No |
| Failed/inconclusive live runs | None attempted beyond the blocked start |

## Live attempt (personally executed, bounded)

Command (Windows host, Go 1.26.11, disposable PG `artex_phase_2_1`,
`ARTEX_BENCHMARK_ALLOW_LIVE=1`, `-max-provider-calls 5`):

```
go run ./cmd/artex benchmark run -suite artex-live-synthetic-lab -mode live -max-provider-calls 5
→ recording proxy started on 127.0.0.1:51048
→ live provider unavailable: no active LLM profile configured (live mode requires one)
→ exit 2
```

Exact blocker: `LiveProvider` uses `llm_profiles.is_default`; the only local
profile (#579, model `m`, OpenAI format, key present, no base URL) is **not**
marked default, so `ActiveProfile()` returns none. No provider call was made,
no cost incurred, and no scripted result was substituted. To execute live
runs, configure a real default profile (no code change needed) and re-run
with explicit caps, e.g. `-repetitions 3 -max-provider-calls 25
-max-total-tokens 200000`.

## Offline verification (personally executed)

- `go test ./benchmark/... -count=1` (with `ARTEX_PG_DSN`) — PASS
  (benchmark + lab packages).
- `artex benchmark lab validate` — OK, 10/10 fixtures.
- Full suite `go test ./... -p 1 -count=1` (disposable PG) — PASS all
  packages (see PR for timings).
- Live-mode gate refuses without `ARTEX_BENCHMARK_ALLOW_LIVE=1` and refuses
  without a configured call cap (unit-tested, `TestLiveGate`).
- Budget wrapper refuses over-cap calls with `ErrBudgetExhausted`
  (unit-tested, `TestBudgetProviderEnforcesCaps`).

## Metrics that will be reported per live run

Detection (TP/FP/TN/FN, precision/recall/F1/specificity/FPR), evidence
(validity rate, coverage, invalid/missing counts), reliability (completion,
timeouts, provider/tool failures, fixture failures), efficiency (durations,
planner/worker/tool time, tokens, calls; cost only if pricing data exists —
currently none, so cost is not estimated). Undefined ratios keep the
project's `UndefinedMetrics` semantics (never silently zero).

## Repetitions

`-repetitions N` executes each case N times with a fresh fixture + task per
repetition, writes `rep-<n>/run.json` per repetition plus `repetitions.json`,
and prints per-case detection consistency. With N≤3 these are exploratory
observations, not statistical performance claims.

## Phase 2.3.1 remediation evidence (commit 43377f7)

- **Budget tests:** per-case cap; total-run cap across cases and repetitions;
  token boundary reached exactly with output-driven usage; input overshoot is
  detected and stops further calls; concurrent reservations never
  oversubscribe (25 goroutines, 100-token budget, exactly 10×10 admitted);
  cache tokens counted once; cumulative stream usage reconciled by peak;
  rejected calls never reach the provider; repetition deltas exclude earlier
  repetitions.
- **Tool cap tests:** the first disallowed invocation does not execute;
  exhaustion fires the cancel callback; no-task surfaces are unchanged.
- **Cleanup tests (DB-gated):** 10 exit paths (fixture, task, scope, intent,
  provider, collect faults; budget exhaustion; cancelled context; timeout;
  normal completion) - after each, no task row, finding, scope row, cached
  scope or fixture listener remains.
- **Metric tests:** undefined-vs-zero table (no findings, all-negative,
  FP-only, TP, mixed evidence), true-zero is not undefined, macro excludes
  undefined values and records contributor counts, TN for expected negatives,
  invalid evidence is not a TP.
- **Validation (personally executed):** `go vet ./...` and `go build ./...`
  exit 0; full `go test ./... -p 1 -count=1` with a disposable PostgreSQL
  database PASS (server 168.793 s); `go test ./benchmark/... -count=1` PASS;
  focused `-count=20` PASS for budget/metric/gate tests (2.727 s), tool budget
  (2.772 s) and lab (2.867 s); cleanup suite `-count=3` PASS (29.779 s).
  `gofmt` clean on changed files (pre-existing formatting nits in untouched
  code are unchanged). Local Windows `-race` is not executable (requires cgo).
- Live benchmark was **not** run in this remediation.

## Phase 2.3.2 evidence (commit b17ba35)

- **F1:** TP=1 -> 1; FP-only -> 0 (defined); FN-only -> 0 (defined); all-negative
  -> undefined; TP=FP=FN=1 -> 0.5. Macro F1 includes a measured zero and
  excludes undefined cases (contributor counts recorded).
- **Strict reservations:** with a 5-token output reserve, exactly 2 of 25
  concurrent reservations were admitted for a budget of 2*(input bound+5);
  reserved capacity never exceeded the cap.
- **Strict input bound:** a 1000-byte request was refused when the budget was
  below its bound; the provider was not called.
- **Breach on the final call:** one successful call with an advisory cap of 10
  and usage 15 produced `BudgetBreach{cap=10, used=15, overshoot=5}`, a
  non-completed case status and `liveRunOK == false`.
- **Breach with calls in flight:** `InFlight=1` recorded.
- **Provider errors:** usage {input 7, output 3, cache 4} returned with an
  error was accounted as 10 tokens (cache subset, not 14); a stream error event
  carrying {input 9, output 3} was accounted as 12.
- **Cancellation:** reservation released (`Reserved()==0`) and usage retained.
- **After a breach:** no further request admitted (`ErrBudgetExceeded`),
  provider call count unchanged.
- **Cleanup:** 12 paths - fixture/task/scope/intent/provider/collect faults,
  budget exhaustion, cancellation, timeout, normal completion, fixture
  cleanup failure, token-budget breach - leave no task row, finding, scope row,
  cached scope, fixture listener or fixture directory. A cleanup failure is
  recorded in the artifact and blocks a completed verdict.
- **Tool budget:** 50 concurrent dispatches with a cap of 5 executed exactly 5
  and rejected 45; the cancel callback ran exactly once.
- **Validation (personally executed):** `go vet ./...` and `go build ./...`
  exit 0; `go test ./benchmark/... -count=1` PASS; full
  `go test ./... -p 1 -count=1` with disposable PostgreSQL PASS (server
  214.525 s). Local Windows `-race` is not executable (requires cgo).
- No live-model benchmark was run.

## Phase 2.3.3 evidence (commit 7db4058)

Tests added: `TestStrictInputBoundCoversWireRequest` (9 adapter/request
combinations), `TestStrictInputBoundRejectsUnsupportedFormat`,
`TestBudgetConcurrentBreachReconcilesFinalUsage`,
`TestBudgetBreachCallbackFiresOnce`,
`TestLiveCollectionFailureMarksCaseIncomplete` (5 positive stages + negative
case), `TestValidateAllPropagatesCleanupErrors`.

Results: benchmark and lab packages PASS with a disposable PostgreSQL
database; focused suites repeated 20x PASS; full suite PASS (server 204.654 s
on the clean run). CI runs on the final head are recorded in PR #5.
