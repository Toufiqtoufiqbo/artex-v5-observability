package server

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestMaskedMCPServerHidesEnvAndForcesOperatorInsecure(t *testing.T) {
	t.Setenv(envMCPInsecureHosts, "")
	m := &db.MCPServer{
		Name: "ScopeSentry", Transport: "http", URL: "https://mcp.example.com/mcp",
		Env: json.RawMessage(`{"X-API-Key":"SHOULD_NOT_BE_RETURNED"}`), Insecure: true,
	}
	view := maskedMCPServer(m)
	if bytes.Contains([]byte(view.Env), []byte("SHOULD_NOT_BE_RETURNED")) {
		t.Fatalf("env value leaked through masked view: %s", view.Env)
	}
	if view.Insecure {
		t.Fatal("a stored insecure=true must never become effective without operator opt-in")
	}
	var kv map[string]string
	if err := json.Unmarshal(view.Env, &kv); err != nil {
		t.Fatal(err)
	}
	if kv["X-API-Key"] != mcpEnvMask {
		t.Fatalf("masked env = %v", kv)
	}

	t.Setenv(envMCPInsecureHosts, "mcp.example.com")
	if !maskedMCPServer(m).Insecure {
		t.Fatal("operator-allowlisted host should be reported as insecure")
	}
}

func TestMergeMaskedMCPEnvKeepsStoredSecrets(t *testing.T) {
	stored := json.RawMessage(`{"Authorization":"STORED_VALUE","FOO":"bar"}`)
	incoming := json.RawMessage(`{"Authorization":"********","FOO":"baz","NEW":"********"}`)
	merged := mergeMaskedMCPEnv(stored, incoming)
	var kv map[string]string
	if err := json.Unmarshal(merged, &kv); err != nil {
		t.Fatal(err)
	}
	if kv["Authorization"] != "STORED_VALUE" || kv["FOO"] != "baz" {
		t.Fatalf("merged env = %v", kv)
	}
	if _, ok := kv["NEW"]; ok {
		t.Fatal("a new key sent only as the mask sentinel must be dropped")
	}
}

func TestCustomToolHTTPTestTargetPolicy(t *testing.T) {
	t.Setenv(envCustomToolHTTPTestHosts, "")
	if err := checkCustomToolHTTPTestTarget("https://api.example.com/hook"); err == nil {
		t.Fatal("HTTP dry runs must be denied when no allowlist is configured")
	}
	t.Setenv(envCustomToolHTTPTestHosts, "api.example.com")
	if err := checkCustomToolHTTPTestTarget("https://api.example.com/hook"); err != nil {
		t.Fatalf("allowlisted target rejected: %v", err)
	}
	for _, u := range []string{
		"https://evil.example/hook",
		"http://127.0.0.1:8080/admin",
		"http://169.254.169.254/latest/meta-data/",
		"https://user:placeholder@api.example.com/hook",
	} {
		if err := checkCustomToolHTTPTestTarget(u); err == nil {
			t.Errorf("target %q should be denied", u)
		}
	}
}

func TestSanitizeHTTPTestBody(t *testing.T) {
	got := sanitizeHTTPTestBody("ok\x00\x1b[31m\nnext", 8)
	if !bytes.Contains([]byte(got), []byte("…(已截断)")) {
		t.Fatalf("long body was not truncated: %q", got)
	}
	if bytes.ContainsAny([]byte(got), "\x00\x1b") {
		t.Fatalf("control characters survived sanitization: %q", got)
	}
}

func TestMaskedToolViewHidesHTTPToolSecrets(t *testing.T) {
	tool := &db.Tool{
		Key: "lookup", Kind: "http",
		Exec: json.RawMessage(`{"method":"GET","url":"https://api.example.com/x",` +
			`"headers":{"Authorization":"Bearer SHOULD_NOT_BE_RETURNED","X-Trace":"trace-1"},` +
			`"proxy":"http://proxyuser:proxypass@127.0.0.1:8080"}`),
	}
	view := maskedToolView(tool)
	if bytes.Contains(view.Exec, []byte("SHOULD_NOT_BE_RETURNED")) ||
		bytes.Contains(view.Exec, []byte("proxypass")) ||
		bytes.Contains(view.Exec, []byte("trace-1")) {
		t.Fatalf("secret leaked through masked tool view: %s", view.Exec)
	}
	// Names and non-secret fields stay visible for the edit form, and the
	// stored row is not mutated.
	var spec struct {
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers"`
		Proxy   string            `json:"proxy"`
	}
	if err := json.Unmarshal(view.Exec, &spec); err != nil {
		t.Fatal(err)
	}
	if spec.URL != "https://api.example.com/x" || spec.Headers["Authorization"] != mcpEnvMask ||
		spec.Proxy != "http://proxyuser:"+mcpEnvMask+"@127.0.0.1:8080" {
		t.Fatalf("masked spec = %+v", spec)
	}
	if !bytes.Contains(tool.Exec, []byte("SHOULD_NOT_BE_RETURNED")) {
		t.Fatal("maskedToolView mutated the stored tool row")
	}

	// Non-http tools keep their exec spec (the editor needs the code), and
	// an unparseable http spec fails closed instead of leaking raw bytes.
	script := &db.Tool{Kind: "script", Exec: json.RawMessage(`{"code":"print(1)"}`)}
	if string(maskedToolView(script).Exec) != `{"code":"print(1)"}` {
		t.Fatalf("script exec changed: %s", maskedToolView(script).Exec)
	}
	broken := &db.Tool{Kind: "http", Exec: json.RawMessage(`{"headers":{"Authorization":"x"`)}
	if string(maskedToolView(broken).Exec) != `{}` {
		t.Fatalf("unparseable http exec = %s, want {}", maskedToolView(broken).Exec)
	}
}

func TestMergeMaskedToolExecKeepsStoredSecrets(t *testing.T) {
	stored := json.RawMessage(`{"method":"GET","url":"https://api.example.com/x",` +
		`"headers":{"Authorization":"Bearer STORED","X-Old":"old"},` +
		`"proxy":"http://proxyuser:proxypass@127.0.0.1:8080"}`)
	incoming := json.RawMessage(`{"method":"POST","url":"https://api.example.com/y",` +
		`"headers":{"Authorization":"********","X-Old":"new","X-New":"********"},` +
		`"proxy":"http://proxyuser:********@127.0.0.1:8080"}`)
	merged := mergeMaskedToolExec(stored, incoming)
	var spec struct {
		Method  string            `json:"method"`
		Headers map[string]string `json:"headers"`
		Proxy   string            `json:"proxy"`
	}
	if err := json.Unmarshal(merged, &spec); err != nil {
		t.Fatal(err)
	}
	if spec.Method != "POST" || spec.Headers["Authorization"] != "Bearer STORED" ||
		spec.Headers["X-Old"] != "new" || spec.Proxy != "http://proxyuser:proxypass@127.0.0.1:8080" {
		t.Fatalf("merged spec = %+v", spec)
	}
	if _, ok := spec.Headers["X-New"]; ok {
		t.Fatal("a new header sent only as the mask sentinel must be dropped")
	}

	// On create there is no stored secret: the sentinel must not be stored.
	created := mergeMaskedToolExec(nil, incoming)
	if bytes.Contains(created, []byte(mcpEnvMask)) {
		t.Fatalf("mask sentinel survived create merge: %s", created)
	}
	// Specs without headers/proxy pass through byte-identical.
	script := json.RawMessage(`{"code":"print('********')"}`)
	if string(mergeMaskedToolExec(nil, script)) != string(script) {
		t.Fatal("script exec must pass through unchanged")
	}
}

func TestMaskMergeProxyCredentials(t *testing.T) {
	stored := "http://proxyuser:proxypass@127.0.0.1:8080"
	masked := maskProxyCredentials(stored)
	if masked != "http://proxyuser:"+mcpEnvMask+"@127.0.0.1:8080" {
		t.Fatalf("masked proxy = %q", masked)
	}
	// Round-trip: masked echo keeps the stored secret.
	if got := mergeMaskedProxy(stored, masked); got != stored {
		t.Fatalf("round-trip merge = %q", got)
	}
	// Host edited, password left masked: new host wins, secret restored.
	if got := mergeMaskedProxy(stored, "http://proxyuser:"+mcpEnvMask+"@10.0.0.9:3128"); got != "http://proxyuser:proxypass@10.0.0.9:3128" {
		t.Fatalf("host-edit merge = %q", got)
	}
	// A genuinely new proxy overwrites; clearing stays cleared.
	if got := mergeMaskedProxy(stored, "socks5://127.0.0.1:1080"); got != "socks5://127.0.0.1:1080" {
		t.Fatalf("new proxy merge = %q", got)
	}
	if got := mergeMaskedProxy(stored, ""); got != "" {
		t.Fatalf("clear merge = %q", got)
	}
	// Mask with no stored counterpart: sentinel is never persisted.
	if got := mergeMaskedProxy("", masked); strings.Contains(got, mcpEnvMask) {
		t.Fatalf("sentinel survived merge with no stored secret: %q", got)
	}
	// Username-only userinfo is masked whole and restored whole.
	tokenProxy := "http://onlytoken@127.0.0.1:8080"
	if got := maskProxyCredentials(tokenProxy); got != "http://"+mcpEnvMask+"@127.0.0.1:8080" {
		t.Fatalf("masked token proxy = %q", got)
	}
	if got := mergeMaskedProxy(tokenProxy, maskProxyCredentials(tokenProxy)); got != tokenProxy {
		t.Fatalf("token proxy round-trip = %q", got)
	}
}

func TestMaskMergeSensitiveURL(t *testing.T) {
	stored := "https://user:urlpass@mcp.example.com/mcp?api_key=querysecret&region=eu"
	masked := maskSensitiveURL(stored)
	if strings.Contains(masked, "urlpass") || strings.Contains(masked, "querysecret") {
		t.Fatalf("secret leaked through masked URL: %q", masked)
	}
	if !strings.Contains(masked, "region=eu") || !strings.Contains(masked, "mcp.example.com") {
		t.Fatalf("non-secret URL parts lost: %q", masked)
	}
	if got := mergeMaskedURL(stored, masked); got != stored {
		t.Fatalf("URL round-trip = %q", got)
	}
	if got := mergeMaskedURL("", masked); strings.Contains(got, mcpEnvMask) {
		t.Fatalf("sentinel survived URL merge with no stored secret: %q", got)
	}
}

func TestMaskedMCPServerHidesArgsAndURLSecrets(t *testing.T) {
	m := &db.MCPServer{
		Name: "x", Transport: "stdio", Command: "npx",
		Args: json.RawMessage(`["-y","pkg","--api-key=argsecret","--token","tokensecret","--proxy-server","http://pu:pp@127.0.0.1:8080","FOO_SECRET=envsecret","--port","8787"]`),
		URL:  "https://user:urlpass@mcp.example.com/mcp?token=querysecret",
		Env:  json.RawMessage(`{}`),
	}
	view := maskedMCPServer(m)
	for _, secret := range []string{"argsecret", "tokensecret", "envsecret", "urlpass", "querysecret", ":pp@"} {
		if bytes.Contains(view.Args, []byte(secret)) || strings.Contains(view.URL, secret) {
			t.Fatalf("secret %q leaked: args=%s url=%s", secret, view.Args, view.URL)
		}
	}
	// Non-secret args stay visible for the edit form.
	if !bytes.Contains(view.Args, []byte(`"--port","8787"`)) || !bytes.Contains(view.Args, []byte("pkg")) {
		t.Fatalf("non-secret args lost: %s", view.Args)
	}
	// Stored row untouched, and masked echo merges back to the original.
	if !bytes.Contains(m.Args, []byte("argsecret")) {
		t.Fatal("maskedMCPServer mutated the stored row")
	}
	if got := mergeMaskedMCPArgs(m.Args, view.Args); string(got) != string(m.Args) {
		t.Fatalf("args round-trip = %s, want %s", got, m.Args)
	}
	if got := mergeMaskedURL(m.URL, view.URL); got != m.URL {
		t.Fatalf("url round-trip = %q", got)
	}
	// A masked arg with no stored counterpart is dropped, never persisted.
	created := mergeMaskedMCPArgs(nil, json.RawMessage(`["--api-key=********","--port","1"]`))
	if bytes.Contains(created, []byte(mcpEnvMask)) {
		t.Fatalf("sentinel survived args create merge: %s", created)
	}
}

func TestLLMProfileDTOMasksProxy(t *testing.T) {
	dto := llmProfileDTO(&db.LLMProfile{Proxy: "http://pu:pp@127.0.0.1:8080"})
	if strings.Contains(dto.Proxy, ":pp@") || !strings.Contains(dto.Proxy, mcpEnvMask) {
		t.Fatalf("profile DTO proxy not masked: %q", dto.Proxy)
	}
}

func TestConnectMCPStdioRequiresLocalShellOptIn(t *testing.T) {
	t.Setenv("ARTEX_ALLOW_LOCAL_SHELL", "")
	m := &db.MCPServer{Name: "x", Transport: "stdio", Command: "definitely-not-a-real-command-xyz"}
	if _, err := connectMCP(context.Background(), m); err == nil ||
		!strings.Contains(err.Error(), "ARTEX_ALLOW_LOCAL_SHELL") {
		t.Fatalf("stdio without opt-in must be refused by the gate, got %v", err)
	}
	// With the opt-in the gate opens (empty command then fails validation,
	// proving we got past the gate without spawning anything).
	t.Setenv("ARTEX_ALLOW_LOCAL_SHELL", "1")
	m.Command = ""
	if _, err := connectMCP(context.Background(), m); err == nil ||
		strings.Contains(err.Error(), "ARTEX_ALLOW_LOCAL_SHELL") {
		t.Fatalf("stdio with opt-in should pass the gate, got %v", err)
	}
}

func TestCanDecideInterceptOwnership(t *testing.T) {
	admin := authUser{Username: "root", Role: db.RoleAdmin}
	alice := authUser{Username: "alice", Role: db.RoleOperator}
	cases := []struct {
		name  string
		u     authUser
		ok    bool
		owner string
		found bool
		want  bool
	}{
		{"owner operator", alice, true, "alice", true, true},
		{"owner case-insensitive", alice, true, "Alice", true, true},
		{"cross-user operator", alice, true, "bob", true, false},
		{"admin any", admin, true, "bob", true, true},
		{"admin unattributed", admin, true, "", false, true},
		{"operator unattributed", alice, true, "", false, false},
		{"operator unowned legacy", alice, true, "", true, false},
		{"legacy no-actor", authUser{}, false, "bob", true, true},
	}
	for _, tc := range cases {
		if got := canDecideIntercept(tc.u, tc.ok, tc.owner, tc.found); got != tc.want {
			t.Errorf("%s: canDecideIntercept = %v, want %v", tc.name, got, tc.want)
		}
	}
}
