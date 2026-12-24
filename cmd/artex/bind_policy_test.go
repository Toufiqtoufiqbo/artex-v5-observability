package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Z1 — both listeners default to loopback, and a wider bind fails closed unless
// the operator opted in explicitly.

func TestCheckBindPolicy(t *testing.T) {
	cases := []struct {
		name    string
		addr    string
		allow   bool
		wantErr bool
	}{
		{"loopback ipv4", "127.0.0.1:8787", false, false},
		{"loopback ipv6", "[::1]:8787", false, false},
		{"localhost", "localhost:8787", false, false},
		{"wildcard empty host", ":8787", false, true},
		{"wildcard ipv4", "0.0.0.0:8787", false, true},
		{"wildcard ipv6", "[::]:8787", false, true},
		{"lan", "192.168.1.10:8787", false, true},
		{"hostname", "artex-box:8787", false, true},
		{"loopback opt-in not needed", "127.0.0.1:8787", true, false},
		{"wildcard with opt-in", "0.0.0.0:8787", true, false},
		{"loopback ipv4 other port", "127.0.0.5:8787", false, false},
		{"bare ipv4 no port", "127.0.0.1", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(allowNonloopbackBindEnv, "")
			if tc.allow {
				t.Setenv(allowNonloopbackBindEnv, "1")
			}
			err := checkBindPolicy("test listener", tc.addr)
			if tc.wantErr && err == nil {
				t.Fatalf("%q: expected refusal, got nil", tc.addr)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("%q: expected acceptance, got %v", tc.addr, err)
			}
			if tc.wantErr && err != nil && !strings.Contains(err.Error(), allowNonloopbackBindEnv) {
				t.Fatalf("refusal should name the escape hatch: %v", err)
			}
		})
	}
}

// An unknown value in the opt-in variable must not silently permit exposure.
func TestCheckBindPolicyUnknownOptInValue(t *testing.T) {
	t.Setenv(allowNonloopbackBindEnv, "yes")
	if err := checkBindPolicy("test listener", "0.0.0.0:8787"); err == nil {
		t.Fatal("ARTEX_ALLOW_NONLOOPBACK_BIND=yes must not authorize a wide bind")
	}
}

func TestDefaultAddrsAreLoopback(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:8787", "127.0.0.1:8788"} {
		if err := checkBindPolicy("default", addr); err != nil {
			t.Fatalf("default %q refused: %v", addr, err)
		}
	}
}

// The Docker image's CMD addresses must be ones the bind policy accepts under
// the documented opt-in, otherwise the container refuses to start even though
// docker-compose.yml sets ARTEX_ALLOW_NONLOOPBACK_BIND=1.
//
// This regressed once: CMD "-addr :8787" is an empty host, and checkBindPolicy
// refuses an empty host *before* it ever consults the opt-in variable, so the
// image could never boot. The compose smoke test is what caught it.
func TestDockerfileCmdAddressesAreAcceptable(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "Dockerfile"))
	if err != nil {
		t.Skipf("Dockerfile not readable from the package directory: %v", err)
	}
	cmdLine := ""
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "CMD ") {
			cmdLine = line
			break
		}
	}
	if cmdLine == "" {
		t.Fatal("no CMD line found in Dockerfile")
	}
	var addrs []string
	for _, m := range regexp.MustCompile(`-(addr|proxy)"?\s*,?\s*"([^"]+)"`).FindAllStringSubmatch(cmdLine, -1) {
		addrs = append(addrs, m[2])
	}
	if len(addrs) == 0 {
		t.Fatalf("could not extract -addr/-proxy from CMD line: %s", cmdLine)
	}
	t.Setenv(allowNonloopbackBindEnv, "1")
	for _, addr := range addrs {
		if err := checkBindPolicy("dockerfile cmd", addr); err != nil {
			t.Errorf("Dockerfile CMD address %q is refused under %s=1: %v", addr, allowNonloopbackBindEnv, err)
		}
	}
}