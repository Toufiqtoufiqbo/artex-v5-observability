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
