# Live benchmark runbook (M2)

This is the exact procedure for producing a benchmark artifact that `scripts/verify_artifacts.py` will report as **VERIFIED**. Anything that does not follow it is reproducible-by-hand at best, and must be treated as unverified.

A benchmark number is evidence only when the artifact records the commit it ran, proves the tree was clean at start, and is internally consistent. `benchmark/cli.go` records all three, and the artifact itself can be re-checked at any time.

## 0. Toolchain

```bash
# go.mod pins the toolchain; GOTOOLCHAIN downloads it if needed
go version        # expect go1.26.3
go build ./...    # must be clean BEFORE any run
go vet ./...
```

Run the benchmark from a build of the commit you intend to cite.

## 1. Prepare a clean tree first (this is the part people skip)

`benchmark/cli.go:258-260` captures the environment snapshot, `git rev-parse HEAD`, and `git status --short` **before** any case runs. Therefore:

- **Commit everything first.** The artifact records the commit that was HEAD at start; committing afterwards invalidates the mapping (the numbers would belong to uncommitted code).
- **The worktree must be clean at start.** A run started on a dirty tree records `worktree_dirty: true`, and the verifier then fails a new artifact (`worktree_dirty=true: artifact was captured from modified sources`). That refusal is intentional: it prevents citing numbers produced by half-applied changes.
- Outputs written into the repository after the snapshot (e.g. the default `-out benchmark-artifacts/<run-id>`) do not make the recorded fingerprint dirty, because the snapshot is taken first.

## 2. Database policy

Live mode uses the real engine, planner, worker, evidence store and `llm_usage` ledger, so it needs PostgreSQL:

```bash
export ARTEX_PG_DSN=postgres://artex:artex@127.0.0.1:5432/artex_bench?sslmode=disable
```

Use a **disposable** database. The CLI refuses to run without a DSN and reminds you of this (`benchmark/cli.go:236-243`); nothing else in the process touches your data, but dropped/created tasks are not recoverable.

## 3. Provider (the live blocker that must be resolved by a human)

`LiveProvider` (`benchmark/runner.go:97-106`) builds the provider from the active `llm_profiles` row; if there is none it fails with `no active LLM profile configured (live mode requires one)` and every case is recorded as `execution_error`. So a live run needs, in order:

1. an operator-configured, **active** LLM profile (provider, model, credentials — stored in the DB, never in the artifact);
2. `ARTEX_BENCHMARK_ALLOW_LIVE=1` — explicit opt-in (`benchmark/live_budget.go:412-413`);
3. explicit caps, all required:
   - `-max-provider-calls` (per case) or `ARTEX_BENCHMARK_MAX_PROVIDER_CALLS`
   - `-max-total-provider-calls` or `ARTEX_BENCHMARK_MAX_TOTAL_PROVIDER_CALLS`
   - `-max-total-tokens` or `ARTEX_BENCHMARK_MAX_TOTAL_TOKENS`
4. `-token-mode strict|advisory` (default `strict`); a strict breach marks the affected case `incomplete` and the repetition `partial`.

No credentials are needed for the steps below except a working provider in step 3.

## 4. Offline baseline (no provider needed, still verifiable)

```bash
go run ./cmd/artex benchmark validate -all          # ground truth self-check
go run ./cmd/artex benchmark lab list               # synthetic lab fixtures
go run ./cmd/artex benchmark lab validate
go run ./cmd/artex benchmark run -suite artex-v5-offline-baseline -mode offline \
  -out benchmark-artifacts/local-baseline -seed 1 -repetitions 3
```

Offline mode scripts the provider (`benchmark/runner.go:19-23`): the engine, finding and evidence pipelines are real; only the LLM is scripted. It is a regression gate, not a capability claim.

Available suites (`artex benchmark list -suite ID`): `artex-v5-offline-baseline` (detection + negatives + edge cases), `artex-v5-dedup-v921`, `artex-v5-hardening-v924`, `artex-v5-planning-v922` (planning runner), `artex-live-synthetic-lab` (live).

## 5. Live run

```bash
export ARTEX_BENCHMARK_ALLOW_LIVE=1
go run ./cmd/artex benchmark run -suite artex-live-synthetic-lab -mode live \
  -dsn "$ARTEX_PG_DSN" -out benchmark-artifacts/local-live-v1 -seed 1 \
  -repetitions 3 -max-provider-calls 40 -max-total-provider-calls 400 \
  -max-total-tokens 2000000 -token-mode strict
```

Each case is contained while it runs: the scope is the fixture's exact origin and the egress allowlist is sealed to it, then restored from the operator's previous state atomically (`traffic.EgressAllowlistState`, `benchmark/live_runner.go:192-194`); the task's capture token is revoked in cleanup (`benchmark/live_runner.go:148-155`); fixtures, budgets and providers are released through defers registered immediately after acquisition. Ground truth never enters task data — the model sees only the generic objective and the fixture start URL.

## 6. Interpret the artifact

- `manifest.run_status`: `completed` only when every case completed and `cases == expected_cases`; otherwise `partial` (or `failed`). A budget-stopped repetition is `partial`, never `completed` (`benchmark/cli.go`).
- `case.status` + `case.errors`: `incomplete` means a token breach, an evidence-collection failure, or a cleanup failure; `execution_error` means the harness could not run the case.
- Precision/recall use evidence-aware matching: in live mode a finding only counts as a TP when its evidence is verified; an invalid-evidence finding is never a TP.

## 7. Verify, then decide whether to commit it

```bash
python scripts/verify_artifacts.py --self-test         # the gate checks itself
python scripts/verify_artifacts.py benchmark-artifacts/local-live-v1/run.json
# expect: VERIFIED
```

`VERIFIED` requires: `git_head` exists in this repository, `worktree_dirty` false, `run_status`/`expected_cases` declared, `manifest.cases == len(cases)`, per-case confusion matrix consistent with `metrics` and `actual_findings`, and no duplicate `case_id`.

- **Only commit artifacts that verify.** CI's `repository-contracts` job runs the same script, so an unverifiable new artifact fails the build.
- An artifact that cannot verify (wrong commit, dirty tree, incomplete run) is either kept out of `benchmark-artifacts/` or, if it must stay for history, listed in `scripts/unverified_artifacts.txt` with the reason — which makes it report as `UNVERIFIED` forever, never as proof.

## 8. Reporting

Cite: commit, `run_id`, suite/version, fixture version, profile+model, caps, repetitions, and the verifier status. See `NOTICE` for the repository-wide provenance policy.