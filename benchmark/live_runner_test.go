package benchmark

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/Autumn-27/artex/agent"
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
	if res.Metrics.TP != 1 {
		t.Fatalf("TP=%d want 1; actual=%+v errors=%v", res.Metrics.TP, res.ActualFindings, res.Errors)
	}
	if len(res.ActualFindings) != 1 {
		t.Fatalf("actual findings=%+v", res.ActualFindings)
	}
	// Evidence through the real store must not be 'invalid'.
	if st := res.ActualFindings[0].EvidenceState; st == "invalid" {
		t.Fatalf("evidence state invalid for a fixture-backed finding: %+v", res.ActualFindings[0])
	}
}

func TestLiveScopeDeniesExternalBeforeDial(t *testing.T) {
	if os.Getenv("ARTEX_PG_DSN") == "" {
		// Scope store is in-memory; still meaningful without a DB.
	}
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
