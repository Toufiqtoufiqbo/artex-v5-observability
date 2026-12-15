package traffic

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// VIII.4.3 — unified egress control, part 1: explicit destination allowlist
// for the traffic interception proxy.
//
// Without a configured allowlist the proxy keeps its previous behaviour (nil
// upstream = direct dial). With an allowlist, every upstream dial —
// intercepted, CONNECT-tunneled and transparent-passthrough — is checked
// against it by the hook in Open() before the connection is made. Unknown
// destinations are denied with an explicit error.

// EgressPolicy is one immutable, atomically published outbound policy.
//
// The allowlist and the sealed flag used to live in two independent atomics,
// so a reader could observe the new allowlist together with the old flag (or
// the reverse): a combination that never existed as a valid policy. Worse, a
// caller that captured "the previous state" that way could later restore it
// over a newer, stricter operator policy. Both are fixed by making every
// publication an immutable snapshot behind a single atomic.Pointer: a reader
// loads one pointer and evaluates that one snapshot, and a writer publishes a
// new snapshot instead of mutating shared state.
//
// A published snapshot is never mutated. Callers that need to hand out the
// allowlist get a defensive copy (Hosts), because a map escaped by reference
// could be edited by whoever received it.
type EgressPolicy struct {
	allowlist  map[string]struct{} // lowercase "host"/"host:port"; never mutated after publication
	sealed     bool
	generation uint64
}

// Sealed reports whether the allowlist is authoritative (fail-closed semantics).
func (p *EgressPolicy) Sealed() bool { return p != nil && p.sealed }

// Generation identifies this publication. Every published policy has a strictly
// greater generation than any policy before it, so "is the policy still the one
// I installed?" is a single integer comparison.
func (p *EgressPolicy) Generation() uint64 {
	if p == nil {
		return 0
	}
	return p.generation
}

// Hosts returns a copy of the allowlist entries ("host"/"host:port").
func (p *EgressPolicy) Hosts() []string {
	if p == nil {
		return []string{}
	}
	out := make([]string, 0, len(p.allowlist))
	for k := range p.allowlist {
		out = append(out, k)
	}
	return out
}

// Empty reports the deny-all state: sealed with no entries.
func (p *EgressPolicy) Empty() bool { return p.Sealed() && len(p.allowlist) == 0 }

// allowsHost judges one "host" or "host:port" destination against this
// snapshot. Unsealed policies allow everything (legacy semantics).
func (p *EgressPolicy) allowsHost(host string) bool {
	if !p.Sealed() {
		return true
	}
	if host == "" {
		return false
	}
	if _, ok := p.allowlist[host]; ok {
		return true
	}
	// Accept the host-only form when the entry carries a port (and vice versa).
	if h := hostOnly(host); h != "" && h != host {
		if _, ok := p.allowlist[h]; ok {
			return true
		}
	}
	return false
}

// allowsHostPort judges an explicit host (without port) plus port pair.
func (p *EgressPolicy) allowsHostPort(host, port string) bool {
	if !p.Sealed() {
		return true
	}
	if host == "" {
		return false
	}
	if port != "" {
		for _, candidate := range []string{host + ":" + port, net.JoinHostPort(host, port)} {
			if _, ok := p.allowlist[candidate]; ok {
				return true
			}
		}
	}
	_, ok := p.allowlist[host]
	return ok
}

// SetEgressAllowlist sets the explicit outbound-destination allowlist
// (VIII.4.3/VIII.4.4). Keys are "host" or "host:port" (case-insensitive);
// both forms accepted as matches.
//
// Semantics (VIII.4.4):
//   - sealed=false → legacy behavior: an empty/unset allowlist is permissive
//     (`EgressAllowed` returns true); used only by tests/back-compat paths.
//   - sealed=true → the allowlist is authoritative: destinations must match an
//     entry; with an empty allowlist this DENIES EVERYTHING (fail closed).
//
// Hot-swappable at runtime. The install is one atomic publication of an
// immutable snapshot, so no reader can observe a mixed allowlist/sealed pair,
// and it does not block behind a scoped lease.
func (t *Traffic) SetEgressAllowlist(hosts []string, sealed bool) {
	t.publish(hosts, sealed)
}

// publish writes a new policy snapshot and returns its generation. The write
// lock is held only for the publication itself, so an operator update can land
// while a scoped lease is in force.
func (t *Traffic) publish(hosts []string, sealed bool) uint64 {
	m := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		if s := strings.ToLower(strings.TrimSpace(h)); s != "" {
			m[s] = struct{}{}
		}
	}
	t.egressWriteMu.Lock()
	next := &EgressPolicy{allowlist: m, sealed: sealed, generation: t.egressGen.Add(1)}
	t.egressPolicy.Store(next)
	t.egressWriteMu.Unlock()
	return next.Generation()
}

// publishCopy restores the content of an earlier snapshot as a new
// publication. A new generation (not the old one) keeps the counter strictly
// increasing, so a later lease can still tell "is the policy still mine?".
func (t *Traffic) publishCopy(previous *EgressPolicy) {
	if previous == nil {
		t.publish(nil, true) // fail closed: restoring "nothing" means deny-all
		return
	}
	t.publish(previous.Hosts(), previous.Sealed())
}

// EgressPolicySnapshot returns the current policy as one immutable snapshot.
// The returned pointer is safe to read concurrently and must not be mutated.
func (t *Traffic) EgressPolicySnapshot() *EgressPolicy { return t.egressPolicy.Load() }

// EgressAllowlistState returns the current allowlist, sealed flag and
// generation as one consistent read. The generation is what lets a caller that
// captured this state later decide whether the policy it replaced is still
// in force.
func (t *Traffic) EgressAllowlistState() (hosts []string, sealed bool, generation uint64) {
	p := t.egressPolicy.Load()
	return p.Hosts(), p.Sealed(), p.Generation()
}

// EgressLease is a scoped override of the outbound policy, held exclusively by
// one caller at a time. scopedLease (not the policy write lock) provides that
// exclusivity, so an operator update can still arrive while a lease is held —
// which is exactly the case End has to handle correctly.
//
// End restores the policy that was in force before the lease only if the
// current policy is still the one this lease installed. If anything published a
// newer policy in the meantime (an operator update), the newer policy wins and
// End reports the conflict instead of overwriting it — a stale cleanup must
// never make egress more permissive than the operator just configured.
type EgressLease struct {
	tr        *Traffic
	previous  *EgressPolicy
	installed uint64
	ended     bool
}

// BeginScopedEgress installs hosts/sealed as the outbound policy for the
// duration of one lease and returns it. The caller must call End (typically
// deferred).
//
// Only one scoped lease can exist at a time, so two concurrently running cases
// can never widen each other's egress; a second caller waits until the first
// lease ends or its context is done. Acquisition polls TryLock rather than
// parking on a channel, so it honours the context (a contended lease must fail
// a task, not hang it) and works on a zero-value Traffic.
func (t *Traffic) BeginScopedEgress(ctx context.Context, hosts []string, sealed bool) (*EgressLease, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	wait := 200 * time.Microsecond
	for !t.scopedMu.TryLock() {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("traffic: another scoped egress policy is active: %w", ctx.Err())
		case <-time.After(wait):
		}
		if wait < 5*time.Millisecond {
			wait *= 2
		}
	}
	previous := t.egressPolicy.Load()
	installed := t.publish(hosts, sealed)
	return &EgressLease{tr: t, previous: previous, installed: installed}, nil
}

// End releases the lease, restoring the previous policy only when it is still
// safe to do so. It is idempotent and safe to defer; a second call is a no-op.
func (l *EgressLease) End() error {
	if l == nil || l.ended {
		return nil
	}
	l.ended = true
	defer l.tr.scopedMu.Unlock()
	current := l.tr.egressPolicy.Load()
	if current == nil || current.Generation() != l.installed {
		// Someone published a newer policy while this lease was held. Keep it:
		// restoring ours would silently widen egress to whatever it captured.
		return fmt.Errorf("traffic: scoped egress lease %d superseded by policy generation %d; newer policy left in force",
			l.installed, current.Generation())
	}
	l.tr.publishCopy(l.previous)
	return nil
}

// Installed reports the generation of the policy this lease published. It is
// meaningful only while the lease is held (before End).
func (l *EgressLease) Installed() uint64 { return l.installed }

// AllowlistFromEnv returns the operator's explicit egress allowlist from
// ARTEX_EGRESS_ALLOWLIST (comma-separated "host" or "host:port" entries), or
// nil when the variable is unset or empty. A non-nil (possibly empty) result
// means the operator explicitly configured the allowlist; callers must then
// treat nil-allowlist as deny-all (fail closed). Entries are normalized
// (lowercased, trimmed); empty/whitespace-only entries are dropped.
func AllowlistFromEnv() []string {
	raw := strings.TrimSpace(os.Getenv("ARTEX_EGRESS_ALLOWLIST"))
	if raw == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if s := strings.ToLower(strings.TrimSpace(part)); s != "" {
			out = append(out, s)
		}
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// AllowedEgressHosts returns the current allowlist keys ("host"/"host:port").
func (t *Traffic) AllowedEgressHosts() []string {
	return t.egressPolicy.Load().Hosts()
}

// EgressSealedEmpty reports whether the proxy is sealed with no allowlist
// entries — a deny-all state. Enabling traffic_capture while sealed-empty makes
// every captured tool request fail at the proxy with 502 until the operator
// supplies ARTEX_EGRESS_ALLOWLIST at startup. Surfaces that state so callers
// can warn instead of silently breaking target-assessment tools.
func (t *Traffic) EgressSealedEmpty() bool {
	return t.egressPolicy.Load().Empty()
}

func (t *Traffic) EgressAllowed(req *http.Request) bool {
	return t.egressPolicy.Load().allowsHost(egressDestHost(req))
}

// egressDestHost extracts the destination host:port from a proxy request,
// tolerating both "host:port" (CONNECT) and full-URL forms.
//
// For an absolute-form request the authority in the REQUEST LINE wins over
// req.Host: Go's HTTP server fills req.Host from the client's Host: header even
// when the URI is absolute, so a client could name an allowlisted host in the
// URL and a different one in the header. mproxy dials the URL authority, so that
// is what the allowlist must judge too.
func egressDestHost(req *http.Request) string {
	if req == nil {
		return ""
	}
	h := strings.TrimSpace(req.Host)
	if req.URL != nil && req.URL.IsAbs() {
		if u := strings.TrimSpace(req.URL.Host); u != "" {
			h = u
		}
	}
	if h == "" {
		return ""
	}
	return strings.ToLower(h)
}

// EgressAllowedAddr is the address-level form of EgressAllowed used by the
// pinned upstream forwarder (VIII.4.6 Gate D). It accepts a "host" or
// "host:port" allowlist entry; unsealed mode allows everything (legacy).
func (t *Traffic) EgressAllowedAddr(host, port string) bool {
	return t.egressPolicy.Load().allowsHostPort(strings.ToLower(strings.TrimSpace(host)), port)
}

// upstreamProxyFor is the go-mitmproxy SetUpstreamProxy hook. It is the only
// supported pre-dial extension point in go-mitmproxy v1.9.2.
func (t *Traffic) upstreamProxyFor(req *http.Request) (*url.URL, error) {
	policy := t.egressPolicy.Load()
	host := egressDestHost(req)
	if !policy.allowsHost(host) {
		err := fmt.Errorf("traffic proxy: egress to %s denied by explicit allowlist", host)
		emitTrafficEgressAudit(host, false, err.Error())
		return nil, err
	}
	if !policy.Sealed() {
		// Legacy/unsealed: preserve the previous direct-or-chained behavior.
		emitTrafficEgressAudit(host, true, "")
		return t.upstream.Load(), nil
	}
	if t.upstream.Load() != nil {
		err := fmt.Errorf("traffic proxy: chained upstream proxy is incompatible with sealed pinned egress (DENY)")
		emitTrafficEgressAudit(host, false, err.Error())
		return nil, err
	}
	emitTrafficEgressAudit(host, true, "pinned-forwarder")
	if t.forwarder == nil {
		return nil, fmt.Errorf("traffic proxy: pinned forwarder not initialized (DENY)")
	}
	return t.forwarder.url(), nil
}

// SetEgressAddressPolicy installs an optional address-prefix allowlist for the
// pinned upstream dial (VIII.4.6 Gate D). When enabled with a non-empty set,
// every resolved answer must fall inside a prefix; a mixed answer set is
// rejected wholesale. enabled=false clears the restriction (hostname anchor).
func (t *Traffic) SetEgressAddressPolicy(cidrs []string, enabled bool) error {
	var ps []netip.Prefix
	if enabled {
		for _, c := range cidrs {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			p, err := netip.ParsePrefix(c)
			if err != nil {
				return fmt.Errorf("traffic egress: invalid address prefix %q: %w", c, err)
			}
			ps = append(ps, p)
		}
	}
	t.egressPrefixes.Store(ps)
	return nil
}

func (t *Traffic) egressPrefixValues() []netip.Prefix {
	v, _ := t.egressPrefixes.Load().([]netip.Prefix)
	return v
}

// VIII.4.3 — Phase I: structured audit events for traffic-proxy egress
// decisions. Secret-safe: host only, plus allow/deny and the deny reason.
var (
	egressAuditMu   sync.RWMutex
	egressAuditFunc func(host string, allowed bool, reason string)
)

// SetEgressAuditSink installs the audit callback for traffic-proxy egress
// decisions. Observational only: it never grants or denies.
func SetEgressAuditSink(fn func(host string, allowed bool, reason string)) {
	egressAuditMu.Lock()
	defer egressAuditMu.Unlock()
	egressAuditFunc = fn
}

func emitTrafficEgressAudit(host string, allowed bool, reason string) {
	egressAuditMu.RLock()
	fn := egressAuditFunc
	egressAuditMu.RUnlock()
	if fn != nil {
		fn(host, allowed, reason)
	}
}
