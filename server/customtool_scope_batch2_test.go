package server

import (
	"context"
	"net/http"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// TestCheckCustomToolScope pins the destination authorization for agent-facing
// HTTP custom tools: inside a task the fail-closed per-task scope decides;
// outside a task only the operator-pinned template host is authorized.
func TestCheckCustomToolScope(t *testing.T) {
	const taskID = 424242
	agent.SetTaskScopeForTask(taskID, []db.TaskScope{{Kind: "root_domain", Domain: "example.com"}})
	t.Cleanup(func() { agent.ClearTaskScopeForTask(taskID) })
	taskCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	chatCtx := context.Background()

	cases := []struct {
		name     string
		ctx      context.Context
		template string
		raw      string
		wantErr  bool
	}{
		{"task in scope", taskCtx, "https://{host}/x", "https://api.example.com/x", false},
		{"task out of scope", taskCtx, "https://{host}/x", "https://evil.example.net/x", true},
		{"task pinned template still scoped", taskCtx, "https://api.other.com/x", "https://api.other.com/x", true},
		{"chat pinned host", chatCtx, "https://api.example.com/{path}", "https://api.example.com/v1/items", false},
		{"chat pinned host default port", chatCtx, "https://api.example.com/{path}", "https://api.example.com:443/v1", false},
		{"chat placeholder host refused", chatCtx, "https://{host}/x", "https://api.example.com/x", true},
		{"chat whole url placeholder refused", chatCtx, "{url}", "https://api.example.com/x", true},
		{"chat rendered host mismatch", chatCtx, "https://api.example.com/{path}", "https://evil.example.net/x", true},
		{"chat userinfo template refused", chatCtx, "https://user:pass@api.example.com/x", "https://api.example.com/x", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkCustomToolScope(tc.ctx, tc.template, tc.raw)
			if tc.wantErr && err == nil {
				t.Fatalf("allowed %q via template %q, want refusal", tc.raw, tc.template)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("refused %q via template %q: %v", tc.raw, tc.template, err)
			}
		})
	}

	// Unseeded task scope fails closed, like agent HTTP.
	unseeded := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 424243})
	if err := checkCustomToolScope(unseeded, "https://api.example.com/x", "https://api.example.com/x"); err == nil {
		t.Fatal("unseeded task scope allowed a custom-tool request")
	}
}

// TestStripCrossHostHeaders pins redirect credential stripping: stored spec
// headers never cross hosts or survive an https→http downgrade.
func TestStripCrossHostHeaders(t *testing.T) {
	spec := []string{"Authorization", "X-Api-Key", "Accept", "Content-Type", "X-Custom"}
	mk := func(url string) *http.Request {
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		req.Header.Set("Authorization", "Bearer secret")
		req.Header.Set("X-Api-Key", "key-123")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Custom", "value")
		req.Header.Set("Cookie", "session=abc")
		return req
	}

	cross := mk("https://cdn.other.net/file")
	stripCrossHostHeaders(cross, mk("https://api.example.com/start"), spec)
	for _, h := range []string{"Authorization", "X-Api-Key", "X-Custom", "Cookie", "Accept", "Content-Type"} {
		if cross.Header.Get(h) != "" {
			t.Errorf("cross-host redirect kept %s=%q", h, cross.Header.Get(h))
		}
	}

	same := mk("https://api.example.com/next")
	stripCrossHostHeaders(same, mk("https://api.example.com/start"), spec)
	if same.Header.Get("Authorization") == "" || same.Header.Get("X-Api-Key") == "" {
		t.Error("same-host redirect stripped credentials it should keep")
	}

	down := mk("http://api.example.com/next")
	stripCrossHostHeaders(down, mk("https://api.example.com/start"), spec)
	if down.Header.Get("Authorization") != "" || down.Header.Get("X-Api-Key") != "" || down.Header.Get("Cookie") != "" {
		t.Error("https→http downgrade kept credentials")
	}
	if down.Header.Get("Accept") == "" {
		t.Error("downgrade stripped safe Accept header")
	}
}

// TestResolveProxyDialIP pins the guarded proxy dial: metadata/link-local
// answers are refused, operator-configured loopback/LAN proxies stay usable.
func TestResolveProxyDialIP(t *testing.T) {
	ctx := context.Background()
	for _, host := range []string{"169.254.169.254", "100.100.100.200", "metadata.google.internal", "0.0.0.0"} {
		if _, err := resolveProxyDialIP(ctx, host); err == nil {
			t.Errorf("proxy host %q allowed, want refusal", host)
		}
	}
	for host, want := range map[string]string{"127.0.0.1": "127.0.0.1", "192.168.1.10": "192.168.1.10", "93.184.216.34": "93.184.216.34"} {
		got, err := resolveProxyDialIP(ctx, host)
		if err != nil || got != want {
			t.Errorf("proxy host %q = %q, %v; want %q", host, got, err, want)
		}
	}
}

// TestBrowserMCPProxyState pins the capture-off storage fix: no proxy arg or
// CA env is persisted while capture is off (the global proxy, credentials
// included, used to land in the browser MCP args), and a persisted recording
// proxy address never carries userinfo.
func TestBrowserMCPProxyState(t *testing.T) {
	stale := []string{"--headless", "--proxy-server", "http://user:pass@proxy.example:8080"}
	env := map[string]string{"NODE_EXTRA_CA_CERTS": "/tmp/ca.pem", "KEEP": "1"}

	args, outEnv := browserMCPProxyState("", "", stale, env)
	for _, a := range args {
		if a == "--proxy-server" || a == "http://user:pass@proxy.example:8080" {
			t.Fatalf("capture-off state persisted proxy args: %v", args)
		}
	}
	if _, ok := outEnv["NODE_EXTRA_CA_CERTS"]; ok {
		t.Fatal("capture-off state kept CA env")
	}
	if outEnv["KEEP"] != "1" || len(args) != 1 || args[0] != "--headless" {
		t.Fatalf("capture-off state mangled unrelated config: args=%v env=%v", args, outEnv)
	}

	args, outEnv = browserMCPProxyState("http://user:pass@127.0.0.1:8899", "/tmp/ca.pem", []string{"--headless"}, map[string]string{})
	joined := ""
	for _, a := range args {
		joined += a + " "
	}
	if want := "--headless --proxy-server http://127.0.0.1:8899 "; joined != want {
		t.Fatalf("capture-on args = %q, want %q", joined, want)
	}
	if outEnv["NODE_EXTRA_CA_CERTS"] != "/tmp/ca.pem" {
		t.Fatalf("capture-on env = %v", outEnv)
	}
	if got := stripURLUserinfo("http://127.0.0.1:8899"); got != "http://127.0.0.1:8899" {
		t.Fatalf("stripURLUserinfo mangled clean URL: %q", got)
	}
}
