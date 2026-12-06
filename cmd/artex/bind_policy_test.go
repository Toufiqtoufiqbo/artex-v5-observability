package main

import (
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