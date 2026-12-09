package benchmark

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/benchmark/lab"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// live_runner.go — Phase 2.3 live execution: one synthetic fixture, one
// disposable task, an exact-origin scope + sealed egress allowlist, the real
// Engine/Planner/Worker pipeline, then the normal finding/evidence pipeline.
// Ground truth (case expectations) never enters task data: the model sees
// only the generic objective and the fixture's starting URL.

// liveProviderFor, when set, builds the provider for a case from its fixture
// origin (used by the DB-gated pipeline test to inject a scripted provider
// that talks to the real fixture). Production live runs leave it nil and use
// the configured live provider, wrapped in a BudgetProvider.
var liveProviderFor func(origin string) (llm.Provider, error)

func (r *Runner) RunLiveCase(ctx context.Context, c *Case, budget *Budget) (CaseMetrics, error) {
	res := CaseMetrics{CaseID: c.ID, Mode: "live", FixtureID: c.FixtureID, FixtureVersion: c.FixtureVersion}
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
	defer func() { _ = fx.Close() }()
	if c.ExecutionLimits.MaxFixtureRequests > 0 {
		fx.SetRequestLimit(int64(c.ExecutionLimits.MaxFixtureRequests))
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
	r.provider = NewBudgetProvider(base, budget)
	defer func() { r.provider = base }()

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
	res.TaskID = st.ID
	taskID := st.ID
	taskIDNum, _ := strconv.ParseInt(taskID, 10, 64)

	// Exact-origin authorization: task scope for the loopback IP (the fixture
	// origin is always http://127.0.0.1:<port>) seeded from the store, plus a
	// sealed traffic egress allowlist for the exact ephemeral host:port.
	// Anything else is denied before dialing.
	if _, err := r.mgr.Assets().RegisterTaskAssetScopes(taskIDNum, []db.ScopeInput{
		{Kind: "ip", Value: "127.0.0.1"},
	}); err != nil {
		res.Status = "execution_error"
		res.Errors = append(res.Errors, fmt.Sprintf("register scope: %v", err))
		return res, nil
	}
	agent.SeedTaskScopeFromStore(r.mgr.Assets(), taskIDNum)
	if tr := r.mgr.Traffic(); tr != nil {
		prev := tr.AllowedEgressHosts()
		tr.SetEgressAllowlist([]string{fx.HostPort}, true)
		defer tr.SetEgressAllowlist(prev, true)
	}

	ts := r.pg.Exploration(st.ExpID)
	maxIntents := c.ExecutionLimits.MaxIntents
	if maxIntents <= 0 {
		maxIntents = 1
	}
	intentIDs := make([]int64, 0, maxIntents)
	for i := 0; i < maxIntents; i++ {
		id, err := ts.AddIntent(map[string]any{"summary": LiveObjective}, i, nil, "planner")
		if err != nil {
			res.Status = "execution_error"
			res.Errors = append(res.Errors, fmt.Sprintf("seed intent: %v", err))
			return res, nil
		}
		intentIDs = append(intentIDs, id)
	}

	r.engine.Run(ctx, st)
	allTerminal := waitCaseTerminal(ctx, r, ts, intentIDs)

	if ctx.Err() != nil && !allTerminal {
		res.Status = "timed_out"
	} else if st2, ok := r.mgr.Task(taskID); ok && db.IsTerminal(st2.Status) {
		res.Status = "completed"
	} else if st2, ok := r.mgr.Task(taskID); ok && st2.Status == "failed" {
		res.Status = "execution_error"
	} else if allTerminal {
		res.Status = "completed"
	} else {
		res.Status = "incomplete"
	}
	// Collected before cleanup so findings/evidence are read from the store.
	tCollect := time.Now()
	r.collectFindings(ctx, ts, intentIDs, &res, c, start)
	res.Timings.FindingValidationTime = computeTimingStats([]time.Duration{time.Since(tCollect)})
	res.FixtureRequests = fx.Requests()
	res.ModelUsage = LiveModelUsage(r.pg, taskID)

	mr := MatchFindings(c.ExpectedFindings, res.ActualFindings)
	res.MatchResult = mr
	res.CM.FromMatchResult(mr)
	fillTN(c, &res)
	res.Metrics = ComputeMetrics(res.CM, mr, res.ActualFindings, len(c.ExpectedFindings))
	res.Timings.TotalTaskDuration = computeTimingStats([]time.Duration{time.Since(start)})

	if c.ExecutionLimits.MaxToolInvocations > 0 && res.ToolInvocations > c.ExecutionLimits.MaxToolInvocations {
		res.Errors = append(res.Errors, fmt.Sprintf("tool invocation limit %d exceeded (%d)", c.ExecutionLimits.MaxToolInvocations, res.ToolInvocations))
		if res.Status == "completed" {
			res.Status = "incomplete"
		}
	}
	if budget.Calls() > 0 && c.ExecutionLimits.MaxProviderCalls > 0 && budget.caseCalls > c.ExecutionLimits.MaxProviderCalls {
		res.Errors = append(res.Errors, "provider-call budget exceeded")
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) && !allTerminal {
		res.Status = "timed_out"
	}

	// Cleanup: scope, findings, task. The disposable DB keeps no residue.
	agent.ClearTaskScopeForTask(taskIDNum)
	_, _ = r.pg.DeleteFindingsByTask(taskIDNum)
	_ = r.pg.DeleteTask(taskIDNum)
	return res, nil
}

// budgetExceeded reports whether the shared budget stopped provider use.
func (r *Runner) budgetExceeded(res *CaseMetrics) bool {
	for _, e := range res.Errors {
		if strings.Contains(e, "budget") {
			return true
		}
	}
	return res.ModelUsage.ProviderErrors > 0 && res.Status == "execution_error"
}
