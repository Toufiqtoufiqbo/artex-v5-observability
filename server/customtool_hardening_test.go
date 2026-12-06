package server

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

// Gate E3: a custom command tool is a shell and must obey the same operator
// opt-in as Bash (ARTEX_ALLOW_LOCAL_SHELL). Without it, nothing executes.
func TestCommandToolRequiresLocalShellOptIn(t *testing.T) {
	t.Setenv("ARTEX_ALLOW_LOCAL_SHELL", "")
	execRaw, _ := json.Marshal(map[string]any{"command": "echo hi"})
	res, err := (&Server{}).runCommandTool(context.Background(), execRaw, map[string]any{}, nil)
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "blocked") {
		t.Fatalf("command tool ran without opt-in: isError=%v out=%q", res.IsError, res.Flatten())
	}
}

func TestScriptToolRequiresLocalShellOptIn(t *testing.T) {
	t.Setenv("ARTEX_ALLOW_LOCAL_SHELL", "")
	execRaw, _ := json.Marshal(map[string]any{"code": "print('hi')"})
	res, err := (&Server{}).runScriptTool(context.Background(), "t", execRaw, map[string]any{}, nil)
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "blocked") {
		t.Fatalf("script tool ran without opt-in: isError=%v out=%q", res.IsError, res.Flatten())
	}
}

// PowerShell escapes a single quote by doubling it; POSIX closes and reopens.
// Using the wrong form is command injection, so the platform form is asserted.
func TestShellQuoteForPlatform(t *testing.T) {
	got := shellQuoteForPlatform("a'b")
	if runtime.GOOS == "windows" {
		if got != `'a''b'` {
			t.Fatalf("windows quote = %q", got)
		}
		return
	}
	if got != `'a'\''b'` {
		t.Fatalf("posix quote = %q", got)
	}
}

func TestValidateCommandTemplate(t *testing.T) {
	ok := []string{
		"nmap -p {ports} {target}",
		"curl http://127.0.0.1:3000/api?q={q}",
	}
	for _, tmpl := range ok {
		if err := validateCommandTemplate(tmpl); err != nil {
			t.Fatalf("bare placeholder rejected: %q: %v", tmpl, err)
		}
	}
	bad := []string{
		`sh -c "echo {x}"`,
		`echo '{x}'`,
		`Write-Output "{args}"`,
	}
	for _, tmpl := range bad {
		if err := validateCommandTemplate(tmpl); err == nil {
			t.Fatalf("quoted placeholder accepted: %q", tmpl)
		}
	}
}

func TestScriptChildEnvDropsSecrets(t *testing.T) {
	t.Setenv("NVAPI_KEY", "should-not-leak")
	t.Setenv("ARTEX_PG_DSN", "postgres://u:p@127.0.0.1/db")
	t.Setenv("MY_SERVICE_TOKEN", "should-not-leak")
	env := scriptChildEnv()
	joined := strings.Join(env, "\n")
	for _, secret := range []string{"should-not-leak", "postgres://u:p@127.0.0.1/db"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("secret leaked into child env: %q", secret)
		}
	}
	if !strings.Contains(joined, "PATH=") {
		t.Fatalf("PATH missing from child env")
	}
}

// Agent-supplied HTTP tool URLs must not reach loopback, RFC1918 or cloud
// metadata, whether written as a literal or via localhost.
func TestCustomToolHTTPRuntimeTargetBlocksInternal(t *testing.T) {
	blocked := []string{
		"http://127.0.0.1:8080/",
		"http://localhost:3000/",
		"http://[::1]/",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.100.100.200/",
		"http://10.1.2.3/",
		"http://192.168.0.1/",
		"file:///etc/passwd",
		"ftp://example.com/",
		"http://user:pass@example.com/",
	}
	for _, raw := range blocked {
		if err := checkCustomToolHTTPRuntimeTarget(context.Background(), raw); err == nil {
			t.Fatalf("internal target allowed: %q", raw)
		}
	}
	if err := checkCustomToolHTTPRuntimeTarget(context.Background(), "http://93.184.216.34/"); err != nil {
		t.Fatalf("public literal target rejected: %v", err)
	}
}
