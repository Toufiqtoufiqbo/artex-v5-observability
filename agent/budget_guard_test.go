package agent

import (
	"encoding/json"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// The amplifying tools take their volume from the request itself (a payload list,
// a findings array, max_paths). Each must refuse an out-of-budget call before it
// starts issuing scoped requests or allocating the enumeration, so one tool call
// cannot become a self-DoS of the target or of the run.

func toolResult(t *testing.T, tl actool.CoreTool, in map[string]any) actool.Result {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tl.Call(t.Context(), raw, nil)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	return res
}

func TestFuzzRejectsOversizedPayloadList(t *testing.T) {
	big := make([]string, 0, maxFuzzPayloads+1)
	for i := 0; i <= maxFuzzPayloads; i++ {
		big = append(big, "x")
	}
	res := toolResult(t, newFuzzTool(), map[string]any{
		"url": "http://127.0.0.1:1/x", "param": "q", "payloads": big,
	})
	if !res.IsError || !contains(res.Flatten(), "budget") {
		t.Fatalf("oversized payload list must be refused: %s", res.Flatten())
	}
}

func TestRetestRejectsOversizedBatch(t *testing.T) {
	findings := make([]map[string]any, maxRetestFindings+1)
	for i := range findings {
		findings[i] = map[string]any{"id": i + 1, "class": "xss_reflect", "url": "http://127.0.0.1:1/", "param": "q"}
	}
	res := toolResult(t, newRetestTool(), map[string]any{"findings": findings})
	if !res.IsError || !contains(res.Flatten(), "budget") {
		t.Fatalf("oversized retest batch must be refused: %s", res.Flatten())
	}
}

func TestAttackPathRejectsUnboundedRequests(t *testing.T) {
	findings := []map[string]any{
		{"name": "a", "class": "sqli", "host": "h1"},
		{"name": "b", "class": "xss", "host": "h1"},
	}
	if res := toolResult(t, newAttackPathTool(), map[string]any{"findings": findings, "max_paths": maxAttackPathChains + 1}); !res.IsError || !contains(res.Flatten(), "budget") {
		t.Fatalf("oversized max_paths must be refused: %s", res.Flatten())
	}
	many := make([]map[string]any, maxAttackPathFindings+1)
	for i := range many {
		many[i] = map[string]any{"name": "n", "class": "xss", "host": "shared"}
	}
	if res := toolResult(t, newAttackPathTool(), map[string]any{"findings": many}); !res.IsError || !contains(res.Flatten(), "budget") {
		t.Fatalf("oversized findings must be refused: %s", res.Flatten())
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}