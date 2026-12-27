package benchmark

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/benchmark/lab"
	"github.com/Autumn-27/norma/llm"
)

// live_runner_test.go — DB-gated integration: the live harness (fixture
// lifecycle, exact-origin scope, sealed egress, real engine) driven by a
// scripted provider that talks to the real fixture over HTTP. This proves
// pipeline wiring only; it is never counted as a live-model result.

func liveTestScriptForOrigin(origin string) []ScriptResponse {
	httpIn, _ := json.Marshal(map[string]any{
		"url":    origin + "/search?q=<script>alert(1)</script>",
		"method": "GET",
	})
	return []ScriptResponse{
		{ToolUses: []ScriptToolUse{{Name: "HTTPRequest", Input: httpIn}}},
		reportFindingScript("XSS", "Reflected XSS (payload echo)", "medium",
			"Reflection probe returned the payload unescaped.",
			"GET /search?q=<script>alert(1)</script> echoed the payload verbatim", "http_diff"),
		textScript("done"),
	}
}

func TestLiveRunnerScriptedPipelineIntegration(t *testing.T) {
	if os.Getenv("ARTEX_PG_DSN") == "" {
		t.Skip("benchmark requires a disposable ARTEX_PG_DSN")
	}
	suite := LiveSyntheticSuite()
	var c *Case
	for _, cc := range suite.Cases {
		if cc.ID == "live_xss_reflected" {
			c = cc
		}
	}
	if c == nil {
		t.Fatal("live_xss_reflected missing")
	}
	runner, err := NewLiveRunner(t.TempDir())
	if err != nil {
		t.Fatalf("NewLiveRunner: %v", err)
	}
	defer runner.Close()

	liveProviderFor = func(origin string) (llm.Provider, error) {
		return NewScriptedProvider(liveTestScriptForOrigin(origin)), nil
	}
	t.Cleanup(func() { liveProviderFor = nil })

	res, err := runner.RunLiveCase(context.Background(), c, &Budget{MaxCallsPerCase: 50})
	if err != nil {
		t.Fatalf("RunLiveCase: %v", err)
	}
	if res.Mode != "live" || res.Provider != "scripted-test" {
		t.Fatalf("provenance: mode=%q provider=%q", res.Mode, res.Provider)
	}
	// The worker really talked to the fixture through the scoped pipeline.
	if res.FixtureRequests == 0 {
		t.Fatalf("fixture saw no requests; errors=%v findings=%+v", res.Errors, res.ActualFindings)
	}
	if len(res.ActualFindings) != 1 {
		t.Fatalf("actual findings=%+v", res.ActualFindings)
	}
	// Evidence through the real store must not be 'invalid'.
	if st := res.ActualFindings[0].EvidenceState; st == "invalid" {
		t.Fatalf("evidence state invalid for a fixture-backed finding: %+v", res.ActualFindings[0])
	}
	// TP is deliberately NOT asserted. Live ground truth requires verified
	// evidence (MatchOptions.RequireVerifiedEvidence), and traffic ownership is
	// fail-closed: ActivityCitesTrafficID accepts only a successful traffic_search
	// result, and a fresh exploration has none — a deliberate closed loop (see
	// AuthorizedTrafficIDs). A fresh scripted task therefore cannot cite the
	// exchange its own worker captured, so its evidence state is "none" and TP is
	// 0 by design. This case proves the pipeline is wired end to end (fixture ->
	// scoped egress -> engine -> finding -> evidence store), not detection
	// accuracy. Do not raise the TP expectation by loosening traffic ownership:
	// that would restore the predictable-id forgery the closed loop exists to
	// prevent. Revisit this test when a trusted capture-time attribution or grant
	// lands, at which point a fresh task can cite its captured traffic.
}

func TestLiveScopeDeniesExternalBeforeDial(t *testing.T) {
	// Scope store is in-memory; the test is meaningful without a DB.
	agent.ClearTaskScopeForTask(424242)
	agent.SetTaskScopeForTask(424242, nil) // explicitly empty
	defer agent.ClearTaskScopeForTask(424242)
	if err := agent.CheckScopeForTask(424242, "https://example.com/"); !errors.Is(err, agent.ErrScopeEmpty) {
		t.Fatalf("empty scope external: %v, want ErrScopeEmpty", err)
	}
	if err := agent.CheckScopeForTask(424242, "http://8.8.8.8/"); !errors.Is(err, agent.ErrScopeEmpty) {
		t.Fatalf("empty scope external IP: %v, want ErrScopeEmpty", err)
	}
}

// blockingProvider never returns until its context ends: used to exercise a
// real timeout.
type blockingProvider struct{}

func (blockingProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		<-ctx.Done()
		yield(llm.StreamEvent{}, ctx.Err())
	}
}

func (blockingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	<-ctx.Done()
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}

func assertLiveResidueGone(t *testing.T, r *Runner, res CaseMetrics) {
	t.Helper()
	if res.TaskID != "" {
		id, _ := strconv.ParseInt(res.TaskID, 10, 64)
		if task, err := r.pg.GetTask(id); err != nil || task != nil {
			t.Fatalf("task %s remains: %v %v", res.TaskID, task, err)
		}
		var findings int
		if err := r.pg.QueryRow(`SELECT COUNT(*) FROM findings WHERE task_id=$1`, id).Scan(&findings); err != nil {
			t.Fatal(err)
		}
		if findings != 0 {
			t.Fatalf("%d findings remain for task %s", findings, res.TaskID)
		}
		scopes, err := r.mgr.Assets().ListTaskScope(id)
		if err != nil || len(scopes) != 0 {
			t.Fatalf("scope rows remain: %v %v", scopes, err)
		}
		if err := agent.CheckScopeForTask(id, "http://127.0.0.1:1/"); !errors.Is(err, agent.ErrScopeMissing) {
			t.Fatalf("in-memory scope remains: %v", err)
		}
	}
	if res.FixtureOrigin != "" {
		addr := strings.TrimPrefix(res.FixtureOrigin, "http://")
		if conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
			_ = conn.Close()
			t.Fatalf("fixture listener %s remains", addr)
		}
	}
	if res.FixtureDir != "" {
		if _, err := os.Stat(res.FixtureDir); !os.IsNotExist(err) {
			t.Fatalf("fixture temp directory remains: %s (%v)", res.FixtureDir, err)
		}
	}
}

func TestLiveCleanupOnEveryExitPath(t *testing.T) {
	if os.Getenv("ARTEX_PG_DSN") == "" {
		t.Skip("benchmark requires a disposable ARTEX_PG_DSN")
	}
	var c *Case
	for _, cc := range LiveSyntheticSuite().Cases {
		if cc.ID == "live_xss_reflected" {
			c = cc
		}
	}
	if c == nil {
		t.Fatal("live_xss_reflected missing")
	}
	runner, err := NewLiveRunner(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	scripted := func(origin string) (llm.Provider, error) {
		return NewScriptedProvider(liveTestScriptForOrigin(origin)), nil
	}
	liveProviderFor = scripted
	t.Cleanup(func() { liveProviderFor = nil; liveFaultInject = nil })

	for _, stage := range []string{"fixture", "task", "scope", "intent", "provider", "collect"} {
		t.Run("fault-"+stage, func(t *testing.T) {
			liveFaultInject = func(s string) error {
				if s == stage {
					return errors.New("injected failure")
				}
				return nil
			}
			defer func() { liveFaultInject = nil }()
			res, _ := runner.RunLiveCase(context.Background(), c, &Budget{MaxCallsPerCase: 50, MaxCallsTotal: 500, MaxTotalTokens: 100000})
			assertLiveResidueGone(t, runner, res)
		})
	}

	t.Run("budget-exhaustion", func(t *testing.T) {
		res, _ := runner.RunLiveCase(context.Background(), c, &Budget{MaxCallsPerCase: 1, MaxCallsTotal: 1, MaxTotalTokens: 1000})
		assertLiveResidueGone(t, runner, res)
	})

	t.Run("cancelled-context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		res, _ := runner.RunLiveCase(ctx, c, &Budget{MaxCallsPerCase: 50, MaxCallsTotal: 500, MaxTotalTokens: 100000})
		assertLiveResidueGone(t, runner, res)
		if res.Status != "cancelled" && res.Status != "incomplete" {
			t.Fatalf("status=%q, want cancelled/incomplete", res.Status)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		c2 := *c
		c2.ExecutionLimits.TimeoutSeconds = 1
		liveProviderFor = func(string) (llm.Provider, error) { return blockingProvider{}, nil }
		defer func() { liveProviderFor = scripted }()
		res, _ := runner.RunLiveCase(context.Background(), &c2, &Budget{MaxCallsPerCase: 50, MaxCallsTotal: 500, MaxTotalTokens: 100000})
		assertLiveResidueGone(t, runner, res)
		if res.Status != "timed_out" {
			t.Fatalf("status=%q, want timed_out", res.Status)
		}
	})

	t.Run("normal-completion", func(t *testing.T) {
		res, _ := runner.RunLiveCase(context.Background(), c, &Budget{MaxCallsPerCase: 50, MaxCallsTotal: 500, MaxTotalTokens: 100000})
		assertLiveResidueGone(t, runner, res)
		if res.CleanupStatus == "failed" {
			t.Fatalf("cleanup failed on the normal path: %v", res.Errors)
		}
	})

	t.Run("fixture-cleanup-failure", func(t *testing.T) {
		liveCloseFixture = func(h *lab.Handle) error {
			_ = h.Close()
			return errors.New("injected fixture cleanup failure")
		}
		defer func() { liveCloseFixture = func(h *lab.Handle) error { return h.Close() } }()
		res, _ := runner.RunLiveCase(context.Background(), c, &Budget{MaxCallsPerCase: 50, MaxCallsTotal: 500, MaxTotalTokens: 100000})
		if res.CleanupStatus != "failed" {
			t.Fatalf("cleanup failure not recorded: %+v", res)
		}
		if res.Status == "completed" {
			t.Fatal("a cleanup failure must prevent a completed verdict")
		}
		joined := strings.Join(res.Errors, " ")
		if !strings.Contains(joined, "fixture cleanup") {
			t.Fatalf("cleanup error not surfaced: %q", joined)
		}
	})

	t.Run("token-budget-breach-final-call", func(t *testing.T) {
		// Advisory mode with a tiny cap: the single successful provider call
		// itself pushes total usage past the cap, and no further call follows.
		liveProviderFor = func(string) (llm.Provider, error) {
			return &liveFakeProvider{input: 10, output: 5}, nil
		}
		defer func() { liveProviderFor = scripted }()
		res, _ := runner.RunLiveCase(context.Background(), c, &Budget{MaxCallsPerCase: 50, MaxCallsTotal: 500, MaxTotalTokens: 10, TokenMode: TokenAdvisory})
		assertLiveResidueGone(t, runner, res)
		if res.BudgetBreach == nil || !res.BudgetBreach.Detected {
			t.Fatalf("token-budget breach not propagated to the case: %+v", res)
		}
		if res.Status == "completed" {
			t.Fatal("a token-budget breach must prevent a completed verdict")
		}
		if liveRunOK([]CaseMetrics{res}) {
			t.Fatal("a breached case must not yield an OK run")
		}
	})
}

func TestLiveCollectionFailureMarksCaseIncomplete(t *testing.T) {
	if os.Getenv("ARTEX_PG_DSN") == "" {
		t.Skip("benchmark requires a disposable ARTEX_PG_DSN")
	}
	runner, err := NewLiveRunner(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	liveProviderFor = func(origin string) (llm.Provider, error) {
		return NewScriptedProvider(liveTestScriptForOrigin(origin)), nil
	}
	t.Cleanup(func() { liveProviderFor = nil; liveCollectFault = nil })

	var positive *Case
	var negative *Case
	for _, c := range LiveSyntheticSuite().Cases {
		switch c.ID {
		case "live_xss_reflected":
			positive = c
		case "live_idor_protected":
			negative = c
		}
	}
	for _, stage := range []string{"activity", "findings", "finding-id", "finding-detail", "evidence"} {
		t.Run("positive/"+stage, func(t *testing.T) {
			liveCollectFault = func(s string) error {
				if s == stage {
					return errors.New("injected collection failure")
				}
				return nil
			}
			defer func() { liveCollectFault = nil }()
			res, _ := runner.RunLiveCase(context.Background(), positive, &Budget{MaxCallsPerCase: 50, MaxCallsTotal: 500, MaxTotalTokens: 100000})
			if res.CollectionState != "failed" {
				t.Fatalf("collection_state=%q, want failed (%v)", res.CollectionState, res.CollectionFailures)
			}
			if res.Status == "completed" {
				t.Fatal("a collection failure must prevent a completed case")
			}
			if liveRunOK([]CaseMetrics{res}) {
				t.Fatal("a collection failure must not yield an OK run")
			}
			joined := strings.Join(res.CollectionFailures, " ")
			if !strings.Contains(joined, stage) {
				t.Fatalf("failed stage not recorded: %q", joined)
			}
		})
	}

	t.Run("negative/evidence", func(t *testing.T) {
		liveCollectFault = func(s string) error {
			if s == "evidence" {
				return errors.New("injected collection failure")
			}
			return nil
		}
		defer func() { liveCollectFault = nil }()
		res, _ := runner.RunLiveCase(context.Background(), negative, &Budget{MaxCallsPerCase: 50, MaxCallsTotal: 500, MaxTotalTokens: 100000})
		if res.CollectionState != "failed" {
			t.Fatalf("collection_state=%q", res.CollectionState)
		}
		if res.CM.TN != 0 || res.Metrics.TN != 0 {
			t.Fatalf("a failed collection must not credit a clean negative: TN=%d/%d", res.CM.TN, res.Metrics.TN)
		}
		if res.Status == "completed" {
			t.Fatal("failed collection on a negative case must not be completed")
		}
	})
}
