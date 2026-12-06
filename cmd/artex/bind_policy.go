package main

import (
	"fmt"
	"net"
	"os"
	"strings"
)

// Z1 — least privilege for the two listeners ARTEX opens.
//
// Both of them hold power that is not scoped to one engagement:
//
//   - the HTTP API (:8787) authenticates with the single admin password, and
//     every route on it can point the whole platform at a new LLM profile, a new
//     global egress proxy, or run arbitrary local shell as an operator opt-in;
//   - the traffic proxy (127.0.0.1:8788) is a MITM holding the operator CA and
//     forwards to whatever the egress allowlist permits.
//
// Defaults therefore bind loopback only, and binding anything wider than
// loopback fails closed unless the operator says so explicitly with
// ARTEX_ALLOW_NONLOOPBACK_BIND=1 — the same shape already used by
// ARTEX_ALLOW_LOCAL_SHELL and ARTEX_NOTIFY_ALLOW_LOCAL. An empty host ("") means
// every interface, so it counts as wide too.

const allowNonloopbackBindEnv = "ARTEX_ALLOW_NONLOOPBACK_BIND"

// checkBindPolicy returns nil when addr may be bound as configured.
func checkBindPolicy(name, addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		// No port present: the whole string is the host (e.g. "127.0.0.1").
		host = addr
	}
	if strings.TrimSpace(host) == "" {
		// "":8787 / "[::]:8787" spellings — an empty host means EVERY interface,
		// which is exactly the exposure this policy exists to stop.
		return refuseBind(name, addr)
	}
	if isLoopbackHost(host) {
		return nil
	}
	if strings.TrimSpace(os.Getenv(allowNonloopbackBindEnv)) == "1" {
		return nil
	}
	return refuseBind(name, addr)
}

func refuseBind(name, addr string) error {
	return fmt.Errorf("%s listens on %q, which is wider than loopback: refusing to start (set %s=1 to allow exposing it, or bind an explicit 127.0.0.1 address)",
		name, addr, allowNonloopbackBindEnv)
}

// isLoopbackHost reports whether host names only this machine. IPv6 zone-suffixed
// and bracketed forms are handled by the callers before they get here.
func isLoopbackHost(host string) bool {
	h := host
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	switch strings.ToLower(h) {
	case "localhost":
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	// Unqualified short names may or may not resolve to loopback; treat the
	// literal localhost spellings above as the only recognized loopback names.
	return false
}