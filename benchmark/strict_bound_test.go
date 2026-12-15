package benchmark

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// strict_bound_test.go — Phase 2.3.3 Gate A: the strict input bound is
// verified against the *actual wire request* each supported Norma adapter
// produces, not against the internal request alone.

type captureTransport struct {
	mu   sync.Mutex
	body []byte
}

func (t *captureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var b []byte
	if req.Body != nil {
		b, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
	}
	t.mu.Lock()
	t.body = b
	t.mu.Unlock()
	return nil, errors.New("captured request")
}

func (t *captureTransport) captured() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.body
}

func strictProbeRequests() map[string]llm.CompletionRequest {
	tools := []llm.ToolSchema{{
		Name: "HTTPRequest", Description: "Send a raw HTTP request.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"url": map[string]any{"type": "string"}}},
	}}
	return map[string]llm.CompletionRequest{
		"tiny": {Messages: []llm.Message{llm.UserText("hi")}},
		"long-text-with-tools": {
			System:   []string{"You are a security test agent.", "Second system segment."},
			Messages: []llm.Message{llm.UserText(strings.Repeat("probe the fixture endpoint ", 400))},
			Tools:    tools,
		},
		"unicode": {
			System:   []string{"系统提示：只测试本地合成目标"},
			Messages: []llm.Message{llm.UserText(strings.Repeat("漏洞探测 ", 300))},
		},
	}
}

func TestStrictInputBoundCoversWireRequest(t *testing.T) {
	formats := []llm.Format{llm.FormatOpenAI, llm.FormatAnthropic, llm.FormatOpenAIResponses}
	worst := 0
	for _, format := range formats {
		for name, req := range strictProbeRequests() {
			t.Run(string(format)+"/"+name, func(t *testing.T) {
				cap := &captureTransport{}
				prov, err := llm.NewProvider(llm.Config{
					Format: format, APIKey: "test-key", BaseURL: "http://127.0.0.1:9",
					Model: "test-model", HTTPClient: &http.Client{Transport: cap}, MaxRetries: -1,
				})
				if err != nil {
					t.Fatal(err)
				}
				_, _, _, _ = prov.Complete(context.Background(), req) // errors after the wire request is built
				wire := cap.captured()
				if len(wire) == 0 {
					t.Fatal("no wire request captured")
				}
				internal, err := json.Marshal(req)
				if err != nil {
					t.Fatal(err)
				}
				bound, err := inputTokenUpperBound(req)
				if err != nil {
					t.Fatal(err)
				}
				if len(wire) > bound {
					t.Fatalf("wire request %d bytes exceeds the strict input bound %d (internal %d)", len(wire), bound, len(internal))
				}
				if d := len(wire) - len(internal); d > worst {
					worst = d
				}
			})
		}
	}
	t.Logf("worst wire-minus-internal delta: %d bytes", worst)
}

func TestStrictInputBoundCoversStreamWireRequest(t *testing.T) {
	// The live runner streams (Planner/Worker default), so the wire request that
	// matters includes stream framing and the max_tokens value injected by the
	// budget after the reservation was computed. Verify that path explicitly.
	formats := []llm.Format{llm.FormatOpenAI, llm.FormatAnthropic, llm.FormatOpenAIResponses}
	worst := 0
	for _, format := range formats {
		for name, req := range strictProbeRequests() {
			t.Run(string(format)+"/"+name, func(t *testing.T) {
				cap := &captureTransport{}
				prov, err := llm.NewProvider(llm.Config{
					Format: format, APIKey: "test-key", BaseURL: "http://127.0.0.1:9",
					Model: "test-model", HTTPClient: &http.Client{Transport: cap}, MaxRetries: -1,
				})
				if err != nil {
					t.Fatal(err)
				}
				budget := &Budget{
					MaxCallsPerCase: 10, MaxCallsTotal: 10, MaxTotalTokens: 1_000_000,
					TokenMode: TokenStrict, ProviderFormat: string(format),
				}
				wrapped := NewBudgetProvider(prov, budget)
				for range wrapped.Stream(context.Background(), req) {
					// Drain: the transport fails after the request is built, and
					// every yielded event/error is irrelevant to the bound check.
				}
				wire := cap.captured()
				if len(wire) == 0 {
					t.Fatal("no stream wire request captured")
				}
				bound, err := inputTokenUpperBound(req)
				if err != nil {
					t.Fatal(err)
				}
				if len(wire) > bound {
					t.Fatalf("stream wire request %d bytes exceeds the strict input bound %d", len(wire), bound)
				}
				if d := len(wire) - bound; d > worst {
					worst = d
				}
				if budget.Calls() != 1 {
					t.Fatalf("budget admitted %d calls, want 1", budget.Calls())
				}
			})
		}
	}
	t.Logf("worst stream wire-minus-bound delta: %d bytes", worst)
}

func TestStrictInputBoundRejectsUnsupportedFormat(t *testing.T) {
	b := &Budget{MaxCallsPerCase: 10, MaxCallsTotal: 10, MaxTotalTokens: 1000, ProviderFormat: "custom-gateway"}
	if err := b.CheckStrictSupport(); err == nil {
		t.Fatal("strict mode must refuse an unverified provider format")
	}
	b.ProviderFormat = "openai"
	if err := b.CheckStrictSupport(); err != nil {
		t.Fatalf("verified format refused: %v", err)
	}
	b.TokenMode = TokenAdvisory
	b.ProviderFormat = "custom-gateway"
	if err := b.CheckStrictSupport(); err != nil {
		t.Fatalf("advisory mode must not require a verified format: %v", err)
	}
}
