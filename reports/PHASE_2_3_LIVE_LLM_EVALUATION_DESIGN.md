# ARTEX Phase 2.3 — Live-LLM Evaluation & Synthetic Lab: Design

Baseline: `main` @ `2cb823176da67a7799674b9938fbfa2357228d2a` (Phase 2.2 merge).
Branch: `work/phase-2-3-live-llm-benchmark`. This report records the Gate 0
audit (verified against current source, not older reports) and the design it
produced.

## 1. Audit findings (source-verified)

Execution path today:
`benchmark CLI → Runner (server.Manager + Engine) → disposable PG → real
Planner/Worker (SetAgentResolver) → agent tools (HTTPRequest/oracles) →
target → traffic capture (optional) → evidence.Store → findings →
RunArtifact`.

| # | Question | Finding |
|---|---|---|
| 1 | What live benchmarking exists? | `cmdRun -mode live` builds a provider via `LiveProvider(pg.ActiveProfile())` and drives the real engine; `LiveModelUsage` reads `llm_usage`. No fixtures, budgets, scope registration, or repetitions. |
| 2 | Genuine autonomous discovery in live mode? | Architecturally yes (real Planner/Worker/tools), but unproven in practice: no live run had ever been executed against a real target, and the runner seeded intents with the case ID in the goal text. |
| 3 | Per-case isolation? | Fresh disposable DB *shared* across cases (one PG per run file), fresh task per case, but no per-case target: offline cases have **no target at all** (scripts only). |
| 4 | Model vs scripted findings distinguishable? | Partly: `CaseMetrics.Mode` existed but `RunCase` never set it (CLI set it on a discarded struct); offline evidence state could be `none`. Live artifacts had no fixture/provider provenance fields. |
| 5 | Evidence validation on real traffic? | `evidence.Store.ValidateFindingEvidence` runs in `collectFindings`; offline findings have no captured traffic (`none`), so validation is vacuous offline. With capture on + per-task proxy credential it becomes real (Gate A 1.5 ownership). |
| 6 | Usage/failures/timing recorded? | Yes, extensively (activity-based offline; `llm_usage`-based live). But `ConfusionMatrix.FromMatchResult` never set **TN**, so negative cases always reported TN=0 — specificity/FPR were meaningless. |
| 7 | Needed for trustworthiness | (a) synthetic target fixtures per case; (b) exact-origin scope + sealed egress; (c) provider budget wrapper + opt-in gate; (d) ground-truth separation from task data; (e) repetitions; (f) provenance + compare incompatibility; (g) TN fix. |

Other verified facts:

- Scope is **fail-closed** per task (`agent/scopecheck.go`): unseeded/empty/
  malformed scope denies; `doHTTP` revalidates every redirect hop and pins
  dials to the capture proxy; env proxies are ignored for target traffic.
  (QUICKSTART's old "empty scope is default-allow" line was stale and has
  been corrected.)
- Traffic egress is a sealed host(:port) allowlist (`traffic/egress.go`),
  deny-all by default once traffic is opened.
- Local environment: profile #579 exists (`openai`, model `m`, key present,
  **not** `is_default`, no base URL). `ActiveProfile()` selects only
  `is_default`, so `LiveProvider` currently fails locally (see results doc).

## 2. Design implemented

- **`benchmark/lab`** — 10 loopback fixtures (5 flawed, 5 safe), ephemeral
  ports, neutral discovery pages, request counting + caps, temp-dir state.
  Ground-truth behaviors are probed by `lab.ValidateAll`.
- **`benchmark/live_suite.go`** — `artex-live-synthetic-lab` suite: stable
  case IDs, fixture IDs, `lab-v1`, independent expected findings/negatives
  with `EvidenceRequired`, one shared model-visible `LiveObjective` that
  contains no ground truth (tested).
- **`benchmark/live_runner.go`** — per case: fresh fixture → readiness →
  task with generic objective + start URL only → `RegisterTaskAssetScopes`
  (ip 127.0.0.1) → `SeedTaskScopeFromStore` → sealed egress allowlist for the
  exact `127.0.0.1:port` → real Engine → collect findings/evidence → metrics
  → cleanup (scope/findings/task, allowlist restored, fixture closed).
- **`benchmark/live_budget.go`** — `BudgetProvider` wrapper (thread-safe):
  per-case call cap, per-run token cap, `ErrBudgetExhausted` through the
  provider-error path. `LiveGate` requires `ARTEX_BENCHMARK_ALLOW_LIVE=1`
  plus a configured call cap (flag or env).
- **`NewLiveRunner`** — manager with traffic on `127.0.0.1:0`, capture
  enabled, agents proxied with per-task credentials (capture ownership →
  evidence binds to real traffic). `NewRunner` unchanged.
- **Artifacts** — manifest gains `fixture_version` + `model`; case gains
  `fixture_id/version`, `provider`, `fixture_requests`; validation rejects
  offline cases inside live artifacts; `compare` rejects mode/fixture
  mismatches.
- **CLI** — `benchmark lab list|validate`; `run -suite artex-live-synthetic-lab
  -mode live -repetitions N` with pre-run model/limit display, per-repetition
  artifacts, `repetitions.json`, non-zero exit on incomplete/budget-stop.
- **TN fix** — `fillTN` counts expected negatives the engine did not produce.

## 3. Safety boundary (enforced in code, not prompts)

Target traffic may reach only the exact fixture origin:
1. Agent scope: task scope seeded from the store contains only
   `ip 127.0.0.1`; `CheckScopeForKey` denies everything else **before dial**.
2. Egress: recording proxy sealed allowlist contains only the fixture
   `host:port`; other ports/domains/IPs are denied at the proxy.
3. Redirects are revalidated per hop by `doHTTP`.
4. Env proxies are ignored for target traffic (`egressHTTPProxyPolicy`);
   provider traffic uses the provider's own client, separate from targets.
5. Fixtures bind `127.0.0.1:0` only; traversal fixtures cannot leave their
   lab temp dir.

## 4. Known limitations

- Live agent scope is IP-based (port-insensitive); exact-port enforcement
  comes from the sealed egress allowlist on proxied traffic. Direct-dial
  paths still pass through the same scope check, which denies non-loopback.
- No pricing table is configured, so estimated cost is **not** reported
  (by design — never invented). Token caps are enforced when set.
- Repetition statistics are exploratory (N≤3 by default); no statistical
  claims are made.
- `liveProviderFor` is a test-only seam (scripted pipeline integration);
  production live runs never set it, and `RunLiveCase` additionally rejects
  a `*ScriptedProvider` in live mode.

## Phase 2.3.1 remediation (commit 43377f7)

The Phase 2.3 guarantees were tightened after review:

- **Provider calls:** the per-case cap is retained and a **total-run cap**
  (`Budget.MaxCallsTotal`, across every case and repetition) is enforced in the
  same locked admission step. A refused call never reaches the underlying
  provider. Both caps (and the token cap) are mandatory for a live run.
- **Tokens:** the token cap is mandatory. Each admitted call atomically
  reserves a slice of the remaining budget; the request's `MaxTokens` is set
  to that reservation so concurrent calls cannot share it. After the call the
  reservation is reconciled with actual usage. `Usage.InputTokens` already
  contains cache tokens in Norma (cache is a subset), so the accounted total is
  `InputTokens+OutputTokens` exactly once. Streamed usage events are treated as
  cumulative and reconciled by field-wise peak, never summed.
  **Honest limit:** input size is unknown before the request, so one in-flight
  call can overshoot the token cap by its input size; the overshoot is detected,
  recorded, and stops all further calls. This is not claimed as a
  mathematically hard bound on input tokens.
- **Tool invocations:** `agent.GuardToolBudget` wraps the Planner and Worker
  tool lists. The per-task counter is checked *before* the tool executes; the
  first disallowed invocation is refused and can cancel the task context.
  `MaxToolInvocations` is no longer a post-run check.
- **Cleanup:** `RunLiveCase` registers fixture, provider, allowlist, scope,
  findings and task cleanup with defers immediately after each resource is
  acquired; it returns named results so cleanup errors land in the artifact.
  Failure-injection tests cover fixture, task, scope, intent, provider,
  collect, budget exhaustion, cancellation, timeout and normal completion, and
  assert no task, finding, scope row, cached scope or fixture listener remains.
- **Metrics:** zero denominators are now explicit undefined metrics (precision,
  recall, specificity, FPR, FNR, accuracy, F1, evidence validity/coverage) and
  are excluded from macro averages, which record their contributor counts. A
  true zero remains a measured zero. TN is counted for expected negatives.
  A finding with *invalid* evidence cannot be a TP when the ground truth
  requires verified evidence (offline "none" stays structurally matchable;
  the evidence metrics never treat it as valid).
- **Repetitions:** each repetition records its own call/token/rejected deltas
  plus the cumulative totals; `repetitions.json` no longer reports cumulative
  values as per-repetition measurements.

## Phase 2.3.2 strict token contract (commit b17ba35)

The Phase 2.3.1 advisory reservation is no longer the default. Two named modes:

- **strict (default):** before admission, the input bound is the byte length
  of the JSON-encoded `CompletionRequest` (a token is never longer than the
  bytes it encodes, so tokens <= bytes, independent of the provider's
  tokenizer). The reservation is `inputBound + outputCap`, where `outputCap =
  min(liveOutputReserve, remaining-inputBound, requested MaxTokens)`.
  Concurrent calls cannot share budget, and admission is refused when
  `inputBound+1` exceeds the remaining budget. `MaxTokens` is set from the
  reservation; it caps **output only** and is never assumed to cap input.
- **advisory (explicit `-token-mode advisory` or
  `ARTEX_BENCHMARK_TOKEN_MODE=advisory`):** the Phase 2.3.1 behavior (output-only
  reservation). Input overshoot can occur with **any number of concurrent
  calls**, not only one; it is detected, recorded as a `BudgetBreach`, and
  stops further admission. Advisory runs are never labeled strict.

Accounting: `InputTokens` already includes cache tokens (subset), so the
charged total is `input+output` exactly once. Cumulative stream usage is
reconciled by field-wise peak. Usage carried by error events or returned with
a provider error is kept. Every reservation is reconciled exactly once on
success, error and cancellation.

Breach propagation: `BudgetBreach{reason, mode, cap, used, overshoot,
in_flight}` is attached to the case, forces a non-completed status, makes
`liveRunOK` false and the CLI exit non-zero - including when the over-budget
call is the final one. `budget_exhausted` (a call was refused) is distinct
from `budget_exceeded` (usage crossed the cap).

Strict-mode limitation: the bound is conservative (request bytes), so a large
prompt needs a correspondingly large budget. No pricing/cost is assumed.

## Phase 2.3.3 verification (commit 7db4058)

- **Strict input bound (Gate A):** the bound is the internal request JSON
  byte length plus a 64-token adapter margin. It is now verified against the
  *actual wire request* each supported Norma adapter builds (captured through
  a test HTTP transport): openai, anthropic and openai-responses, for tiny,
  long text + tools, and unicode requests. Worst observed wire-minus-internal
  delta: 0 bytes (i.e. the wire request was never longer than the internal
  one). Since a token covers at least one byte, prompt tokens <= wire bytes
  <= bound for these verified adapters.
- **Supported strict configurations:** the three adapters above, with any
  BaseURL/gateway (the adapter's serialization is what is bounded; the
  endpoint only changes the destination). `strict` refuses an unknown or
  unverified provider format before the first call; `advisory` remains the
  explicit opt-in and is never labeled strict.
- **Recorded provenance:** artifacts carry provider format, token mode,
  accounting method and configuration class; reservations (Budget), reported
  usage (provider/llm_usage) and actual billing (not measured, never claimed)
  are distinct.
- **Concurrent breach reconciliation (Gate B):** the first detection event
  (reason, used, overshoot, in-flight) is preserved while final used /
  overshoot / in-flight are reconciled as remaining admitted calls return
  (`Finalized` when none remain). Verified with two concurrent BudgetProvider
  calls: initial detection `used=20, overshoot=5, in_flight=1`, final
  `used=30, overshoot=15, in_flight=0, finalized=true`, no further admission.
  A breach also triggers the registered cancellation callback exactly once.
- **Evidence collection integrity (Gate C):** `CollectionState` is
  `complete|partial|failed` with per-stage `CollectionFailures`. Injected
  failures at activity, findings, finding-id, finding-detail and evidence
  stages each produce a failed state, a non-completed case and
  `liveRunOK == false`. A negative case with failed evidence collection gets
  no TN credit and is not reported as a clean negative.
- **Fixture cleanup (Gate D):** `lab.ValidateAll` now returns cleanup errors
  (joined with start errors) and marks the affected fixture failed; the CLI
  exits non-zero. Injected close failure is visible in the diagnostic output.
- **Validation (personally executed):** `gofmt` clean on changed files;
  `go vet ./...` and `go build ./...` exit 0; `go test ./benchmark/... -count=1`
  PASS; focused `-count=20` PASS (budget/strict/F1/macro/gate 3.401 s, lab
  5.236 s, tool budget 5.105 s); full `go test ./... -p 1 -count=1` with
  disposable PostgreSQL PASS (server 204.654 s). One earlier full-suite run
  hit the Go 10-minute test timeout in `server/TestPhase212FullServerProcessLifecycle`;
  that test passes in isolation (30.09 s) and the server package passes alone
  (194.167 s), so the timeout is recorded as an environmental transient, not a
  code regression. Local Windows `-race` is not executable (requires cgo).
- No live-model benchmark was run and no LLM profile was modified.
