package benchmark

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/benchmark/lab"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// live_runner.go — Phase 2.3/2.3.1 live execution: one synthetic fixture, one
// disposable task, an exact-origin scope + sealed egress allowlist, the real
// Engine/Planner/Worker pipeline, then the normal finding/evidence pipeline.
// Ground truth (case expectations) never enters task data: the model sees only
// the generic objective and the fixture's starting URL.
//
// Every resource is released through a defer registered immediately after it
// is acquired, and RunLiveCase returns the CaseMetrics by name so cleanup
// failures are visible in the artifact instead of being lost.

// liveProviderFor, when set, builds the provider for a case from its fixture
// origin (used by the DB-gated pipeline test to inject a scripted provider
// that talks to the real fixture). Production live runs leave it nil and use
// the configured live provider, wrapped in a BudgetProvider.
var liveProviderFor func(origin string) (llm.Provider, error)

// liveFaultInject is a test-only seam: when non-nil it is called after each
// harness stage and a returned error aborts the case at that point. Production
// leaves it nil.
var liveFaultInject func(stage string) error

func liveInject(stage string) error {
	if liveFaultInject == nil {
		return nil
	}
	return liveFaultInject(stage)
}

func (r *Runner) RunLiveCase(ctx context.Context, c *Case, budget *Budget) (res CaseMetrics, err error) {
	res = CaseMetrics{CaseID: c.ID, Mode: "live", FixtureID: c.FixtureID, FixtureVersion: c.FixtureVersion}
	start := time.Now()
	if c.FixtureID == "" {
		res.Status = "execution_error"
		res.Errors = append(res.Errors, "live case has no fixture_id")
		return res, fmt.Errorf("benchmark: live case %s has no fixture_id", c.ID)
	}

	fx, err := lab.Start(c.FixtureID)
	if err != nil {
		res.Status = "execution_error"
		res.Errors = append(res.Errors, fmt.Sprintf("start fixture: %v", err))
		return res, nil
	}
	res.FixtureOrigin = fx.Origin
	res.FixtureDir = fx.Dir
	defer func() {
		if cerr := liveCloseFixture(fx); cerr != nil {
			res.CleanupStatus = "failed"
			res.Errors = append(res.Errors, fmt.Sprintf("fixture cleanup: %v", cerr))
			if res.Status == "completed" {
				res.Status = "incomplete"
			}
		}
	}() // registered immediately: always cleaned up
	if c.ExecutionLimits.MaxFixtureRequests > 0 {
		fx.SetRequestLimit(int64(c.ExecutionLimits.MaxFixtureRequests))
	}
	if err := liveInject("fixture"); err != nil {
		res.Status = "execution_error"
		res.Errors = append(res.Errors, err.Error())
		return res, nil
	}

	// Provider selection: a fresh, budget-wrapped live provider (or the
	// test-only factory). Scripted/offline providers are never substituted.
	base := r.provider
	if liveProviderFor != nil {
		base, err = liveProviderFor(fx.Origin)
		if err != nil {
			res.Status = "execution_error"
			res.Errors = append(res.Errors, fmt.Sprintf("live provider factory: %v", err))
			return res, nil
		}
		res.Provider = "scripted-test"
	} else {
		if base == nil {
			res.Status = "execution_error"
			res.Errors = append(res.Errors, "benchmark: live provider required (configure an llm_profile first)")
			return res, fmt.Errorf("benchmark: live provider required")
		}
		res.Provider = "llm_profiles"
		if _, scripted := base.(*ScriptedProvider); scripted {
			res.Status = "execution_error"
			res.Errors = append(res.Errors, "benchmark: scripted provider must not drive a live case")
			return res, fmt.Errorf("benchmark: scripted provider in live case")
		}
	}
	if budget == nil {
		budget = &Budget{}
	}
	budget.BeginCase()
	budgetStart := budget.Snapshot()
	res.TokenMode = string(budget.mode())
	r.provider = NewBudgetProvider(base, budget)
	defer func() {
		r.provider = base
		delta := budgetStart.DeltaSince(budget)
		res.ProviderCalls, res.ProviderTokens, res.ProviderCallsRejected = delta.Calls, delta.Tokens, delta.Rejected
		// A token-budget breach must fail the case even when it happened on the
		// last provider call: this runs after every admitted call reconciled.
		if br, hit := budget.BreachSince(budgetStart); hit {
			res.BudgetBreach = &br
			res.Errors = append(res.Errors, fmt.Sprintf("token budget breach: cap=%d used=%d overshoot=%d in_flight=%d finalized=%v (%s)",
				br.Cap, br.Used, br.Overshoot, br.InFlight, br.Finalized, br.Reason))
			if res.Status == "completed" {
				res.Status = "incomplete"
			}
		}
	}()

	if c.ExecutionLimits.TimeoutSeconds > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(c.ExecutionLimits.TimeoutSeconds)*time.Second)
		defer cancel()
	}

	// Task data carries ONLY the generic objective and the starting URL.
	goal := c.Objective + " Starting point: " + fx.Origin + "/"
	st, err := r.mgr.CreateTaskWithOptions("Synthetic lab evaluation", goal, db.TaskCreateOptions{
		TimeoutSeconds: c.ExecutionLimits.TimeoutSeconds, PlanHeartbeatSeconds: 600,
	})
	if err != nil {
		res.Status = "execution_error"
		res.Errors = append(res.Errors, err.Error())
		return res, nil
	}
	taskID := st.ID
	taskIDNum, _ := strconv.ParseInt(taskID, 10, 64)
	res.TaskID = taskID

	// Cleanup is registered immediately after task creation and covers every
	// task-scoped resource. It is idempotent and runs on every exit path.
	defer func() {
		agent.ClearTaskScopeForTask(taskIDNum)
		agent.ClearTaskToolBudget(taskIDNum)
		// Revoke the task's capture capability so a stale credential cannot
		// attribute future traffic to this (deleted) task.
		if tr := r.mgr.Traffic(); tr != nil {
			tr.RevokeTaskCaptureToken(taskIDNum)
		}
		if _, derr := r.pg.DeleteFindingsByTask(taskIDNum); derr != nil {
			res.CleanupStatus = "failed"
			res.Errors = append(res.Errors, fmt.Sprintf("cleanup findings: %v", derr))
		}
		if derr := r.pg.DeleteTask(taskIDNum); derr != nil {
			res.CleanupStatus = "failed"
			res.Errors = append(res.Errors, fmt.Sprintf("cleanup task: %v", derr))
		}
		if res.CleanupStatus == "failed" && res.Status == "completed" {
			res.Status = "incomplete"
		}
	}()
	if err := liveInject("task"); err != nil {
		res.Status = "execution_error"
		res.Errors = append(res.Errors, err.Error())
		return res, nil
	}

	// Exact-origin authorization: task scope for the loopback IP (the fixture
	// origin is always http://127.0.0.1:<port>) seeded from the store, plus a
	// sealed traffic egress allowlist for the exact ephemeral host:port.
	// Anything else is denied before dialing.
	if _, serr := r.mgr.Assets().RegisterTaskAssetScopes(taskIDNum, []db.ScopeInput{
		{Kind: "ip", Value: "127.0.0.1"},
	}); serr != nil {
		res.Status = "execution_error"
		res.Errors = append(res.Errors, fmt.Sprintf("register scope: %v", serr))
		return res, nil
	}
	agent.SeedTaskScopeFromStore(r.mgr.Assets(), taskIDNum)
	if err := liveInject("scope"); err != nil {
		res.Status = "execution_error"
		res.Errors = append(res.Errors, err.Error())
		return res, nil
	}
	if tr := r.mgr.Traffic(); tr != nil {
		// Scoped egress policy: install the exact fixture origin for the
		// duration of this case and restore the operator's policy afterwards.
		// The lease is generation-aware, so a concurrent operator update wins
		// over a stale cleanup instead of being overwritten by it.
		lease, lerr := tr.BeginScopedEgress(ctx, []string{fx.HostPort}, true)
		if lerr != nil {
			res.Status = "execution_error"
			res.Errors = append(res.Errors, fmt.Sprintf("scoped egress policy: %v", lerr))
			return res, nil
		}
		defer func() {
			if eerr := lease.End(); eerr != nil {
				res.CleanupStatus = "failed"
				res.Errors = append(res.Errors, fmt.Sprintf("scoped egress restore: %v", eerr))
			}
		}()
	}

	// Tool dispatch cap: enforced before each tool execution; exhaustion
	// cancels this task's run context.
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	// A detected token-budget breach also cancels active provider requests.
	budget.SetBreachCallback(cancelRun)
	defer budget.SetBreachCallback(nil)
	if c.ExecutionLimits.MaxToolInvocations > 0 {
		agent.SetTaskToolBudget(taskIDNum, c.ExecutionLimits.MaxToolInvocations, cancelRun)
	}

	ts := r.pg.Exploration(st.ExpID)
	maxIntents := c.ExecutionLimits.MaxIntents
	if maxIntents <= 0 {
		maxIntents = 1
	}
	intentIDs := make([]int64, 0, maxIntents)
	for i := 0; i < maxIntents; i++ {
		id, ierr := ts.AddIntent(map[string]any{"summary": LiveObjective}, i, nil, "planner")
		if ierr != nil {
			res.Status = "execution_error"
			res.Errors = append(res.Errors, fmt.Sprintf("seed intent: %v", ierr))
			return res, nil
		}
		intentIDs = append(intentIDs, id)
	}
	if err := liveInject("intent"); err != nil {
		res.Status = "execution_error"
		res.Errors = append(res.Errors, err.Error())
		return res, nil
	}
	if err := liveInject("provider"); err != nil {
		res.Status = "execution_error"
		res.Errors = append(res.Errors, err.Error())
		return res, nil
	}

	r.engine.Run(runCtx, st)
	allTerminal := waitCaseTerminal(runCtx, r, ts, intentIDs)
	used, executed, rejected := agent.TaskToolBudgetCounts(taskIDNum)
	res.ToolAttempts = int(used)
	res.ToolInvocations = int(executed)
	res.ToolBudgetRejected = int(rejected)

	taskStatus := ""
	if st2, ok := r.mgr.Task(taskID); ok {
		taskStatus = st2.Status
	}
	switch {
	case ctx.Err() != nil && !allTerminal:
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			res.Status = "timed_out"
		} else {
			res.Status = "cancelled"
		}
	case db.IsTerminal(taskStatus):
		res.Status = "completed"
	case taskStatus == "failed":
		res.Status = "execution_error"
	case allTerminal:
		res.Status = "completed"
	default:
		res.Status = "incomplete"
	}
	if rejected > 0 {
		res.Errors = append(res.Errors, fmt.Sprintf("tool invocation budget reached: %d rejected", rejected))
		if res.Status == "completed" {
			res.Status = "incomplete"
		}
	}

	tCollect := time.Now()
	if err := liveInject("collect"); err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("evidence collection: %v", err))
	} else {
		r.collectFindings(ctx, ts, intentIDs, &res, c, start)
	}
	res.Timings.FindingValidationTime = computeTimingStats([]time.Duration{time.Since(tCollect)})
	res.FixtureRequests = fx.Requests()
	res.ModelUsage = LiveModelUsage(r.pg, taskID)

	// Live ground truth requires proof: a finding reported without valid
	// evidence (state "none"/"unknown"/"" or "invalid") is not a TP.
	mr := MatchFindingsWithOptions(c.ExpectedFindings, res.ActualFindings, MatchOptions{RequireVerifiedEvidence: true})
	res.MatchResult = mr
	res.CM.FromMatchResult(mr)
	fillTN(c, &res)
	// An incomplete or failed collection cannot credit a clean negative: TN is
	// only meaningful when every required stage was collected and verified.
	if res.CollectionState != "complete" {
		res.CM.TN = 0
		if res.Status == "completed" {
			res.Status = "incomplete"
		}
	}
	res.Metrics = ComputeMetrics(res.CM, mr, res.ActualFindings, len(c.ExpectedFindings))
	res.Timings.TotalTaskDuration = computeTimingStats([]time.Duration{time.Since(start)})
	return res, nil
}

// liveCloseFixture is a test-only seam for fixture cleanup failures.
var liveCloseFixture = func(h *lab.Handle) error { return h.Close() }

// budgetExceeded reports whether the shared budget stopped provider use.
func (r *Runner) budgetExceeded(res *CaseMetrics) bool {
	return res.BudgetBreach != nil
}
