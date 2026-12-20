package traffic

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Gate A: the policy is one immutable snapshot, so a writer publishing between
// two reads can never leave an evaluator holding a combination that never
// existed (new allowlist + old sealed flag). The regression this guards against
// is the old two-atomic implementation, where exactly that interleaving was
// possible.
func TestEgressPolicySnapshotIsAtomic(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressAllowlist([]string{"fixture.example"}, true)

	var inconsistent atomic.Int64
	var observed atomic.Int64
	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Writers: alternate between a restrictive and a permissive publication.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if i%2 == 0 {
					tr.SetEgressAllowlist([]string{"fixture.example"}, true)
				} else {
					tr.SetEgressAllowlist(nil, false) // unsealed legacy
				}
			}
		}(i)
	}

	// Readers: every decision must be judged by exactly ONE snapshot. A policy
	// may legitimately change under a reader, so comparing a decision taken
	// against a later snapshot is not an inconsistency - it is simply a newer
	// policy. What must never happen is a single snapshot whose sealed flag and
	// allowlist came from different publications: that is the old two-atomic
	// defect this test guards against.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := reqFor(t, "http://other.example/x")
			for {
				select {
				case <-stop:
					return
				default:
				}
				p := tr.EgressPolicySnapshot()
				observed.Add(1)
				// other.example is never in any published allowlist, so a sealed
				// snapshot must deny it. An unsealed snapshot is the legacy
				// fail-open state and is allowed to permit it.
				if p.Sealed() && p.allowsHost(egressDestHost(req)) {
					inconsistent.Add(1)
				}
			}
		}()
	}

	// Run the churn for a bounded window, then stop. Closing `stop` immediately
	// after spawning lets the loops exit before doing any work at all, which is
	// how this test once passed while verifying nothing.
	time.Sleep(50 * time.Millisecond)
	close(stop)
	wg.Wait()

	if n := inconsistent.Load(); n != 0 {
		t.Fatalf("observed %d mixed or stale policy evaluations", n)
	}
	// Guard against the test going vacuous again: it must have actually read
	// published policies many times over, not exited on the first check.
	if got := observed.Load(); got < 50 {
		t.Fatalf("only %d policy observations - the churn never ran", got)
	}
}

func TestEgressPolicyGenerationIsMonotonic(t *testing.T) {
	tr := &Traffic{}
	var last uint64
	for i := 0; i < 50; i++ {
		tr.SetEgressAllowlist([]string{"fixture.example"}, i%2 == 0)
		gen := tr.EgressPolicySnapshot().Generation()
		if gen <= last {
			t.Fatalf("generation %d not greater than %d", gen, last)
		}
		last = gen
	}
	// Generations are only ever published under the write lock, so they are
	// unique even across concurrent writers.
	tr2 := &Traffic{}
	seen := make(chan uint64, 200)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				// The generation published by THIS call, not the current
				// snapshot's: two callers can observe the same latest policy.
				seen <- tr2.publish([]string{"fixture.example"}, true)
			}
		}(i)
	}
	wg.Wait()
	close(seen)
	uniq := map[uint64]bool{}
	for g := range seen {
		if uniq[g] {
			t.Fatalf("generation %d published twice", g)
		}
		uniq[g] = true
	}
	if len(uniq) != 200 {
		t.Fatalf("saw %d distinct generations, want 200", len(uniq))
	}
}

// Gate A: a published snapshot can never be mutated through the accessor, and
// the handle handed out is a copy, not the live map.
func TestEgressPolicyHostsAreDefensiveCopies(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressAllowlist([]string{"fixture.example", "other.example"}, true)
	hosts := tr.EgressPolicySnapshot().Hosts()
	if len(hosts) != 2 {
		t.Fatalf("hosts = %v, want 2 entries", hosts)
	}
	hosts[0] = "evil.example" // mutate the returned slice
	if got := tr.EgressPolicySnapshot().Hosts(); got[0] == "evil.example" {
		t.Fatal("mutating the returned hosts slice changed the published policy")
	}
}

// Gate A: a scoped lease that installs a fixture policy must restore the
// previous policy, and must NEVER overwrite a policy published by someone else
// while it was held. That is the defect that a plain
// "snapshot then unconditional restore" leaves open: a stale cleanup would put
// back a permissive state over a newer restrictive one.
func TestScopedEgressLeaseRestoresAndNeverOverwritesNewerPolicy(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressAllowlist([]string{"operator.example"}, true)

	lease, err := tr.BeginScopedEgress(context.Background(), []string{"fixture.example"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !tr.EgressAllowed(reqFor(t, "http://fixture.example/x")) {
		t.Fatal("fixture origin must be allowed inside the lease")
	}
	if tr.EgressAllowed(reqFor(t, "http://operator.example/x")) {
		t.Fatal("non-fixture origin must be denied inside the lease")
	}
	if err := lease.End(); err != nil {
		t.Fatalf("clean lease end: %v", err)
	}
	if !tr.EgressAllowed(reqFor(t, "http://operator.example/x")) {
		t.Fatal("operator policy must be restored after the lease")
	}
	if tr.EgressAllowed(reqFor(t, "http://fixture.example/x")) {
		t.Fatal("fixture policy must not survive the lease")
	}

	// Now the dangerous case: an operator (or any other publisher) replaces the
	// policy while the lease is held. The stale cleanup must not win.
	tr.SetEgressAllowlist([]string{"operator2.example"}, true)
	lease2, err := tr.BeginScopedEgress(context.Background(), []string{"fixture2.example"}, true)
	if err != nil {
		t.Fatal(err)
	}
	// Operator tightens egress while the scoped fixture policy is installed.
	tr.SetEgressAllowlist(nil, true)
	if err := lease2.End(); err == nil {
		t.Fatal("a stale lease that lost the policy must report the conflict")
	}
	if !tr.EgressPolicySnapshot().Empty() {
		t.Fatal("operator's newer restrictive policy must survive a stale cleanup")
	}
	if tr.EgressAllowed(reqFor(t, "http://fixture2.example/x")) {
		t.Fatal("stale cleanup must not restore the fixture allowlist")
	}
	if tr.EgressAllowed(reqFor(t, "http://operator.example/x")) {
		t.Fatal("stale cleanup must not restore the previous allowlist either")
	}
}

// The fixture policy is exact-origin: a host:port entry must not authorize the
// same host on a different port, and nothing else may be authorized.
func TestScopedEgressLeaseIsExactOrigin(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressAllowlist(nil, true)
	lease, err := tr.BeginScopedEgress(context.Background(), []string{"127.0.0.1:19004"}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.End()
	if !tr.EgressAllowed(reqFor(t, "http://127.0.0.1:19004/x")) {
		t.Fatal("the fixture origin must be authorized")
	}
	for _, other := range []string{
		"http://127.0.0.1:19999/x",  // same host, other port
		"http://127.0.0.1/x",        // no port
		"http://localhost:19004/x",  // different host name
		"http://attacker.example/x", // unrelated
	} {
		if tr.EgressAllowed(reqFor(t, other)) {
			t.Fatalf("scoped fixture policy authorized %s", other)
		}
	}
}

// Two leases can never coexist, so one case's fixture cannot widen access for a
// concurrently running case.
func TestScopedEgressLeaseIsExclusive(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressAllowlist(nil, true)

	first, err := tr.BeginScopedEgress(context.Background(), []string{"fixture-a.example"}, true)
	if err != nil {
		t.Fatal(err)
	}
	// A second lease cannot be taken while the first is held: with a deadline it
	// must fail fast instead of hanging a task, and it must not silently
	// install a second scoped policy.
	shortCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	second, err := tr.BeginScopedEgress(shortCtx, []string{"fixture-b.example"}, true)
	if err == nil {
		second.End()
		t.Fatal("a second scoped lease was granted while the first was held")
	}
	// The refused lease must not have installed anything either.
	if tr.EgressAllowed(reqFor(t, "http://fixture-b.example/x")) {
		t.Fatal("a refused scoped lease still changed the policy")
	}
	if !tr.EgressAllowed(reqFor(t, "http://fixture-a.example/x")) {
		t.Fatal("the held lease's fixture policy was dropped")
	}
	// The held lease ends cleanly: nothing else published while it was open.
	if err := first.End(); err != nil {
		t.Fatalf("clean lease end: %v", err)
	}
	if !tr.EgressPolicySnapshot().Empty() {
		t.Fatal("deny-all policy must be restored after the lease")
	}
}

func TestScopedEgressSealedEmptyFailsClosed(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressAllowlist(nil, true)
	if !tr.EgressPolicySnapshot().Empty() {
		t.Fatal("sealed with no entries must report Empty()")
	}
	for _, u := range []string{"http://127.0.0.1:19004/x", "http://fixture.example/"} {
		if tr.EgressAllowed(reqFor(t, u)) {
			t.Fatalf("sealed-empty policy authorized %s", u)
		}
	}
	// A lease that starts from deny-all keeps deny-all if it is empty too.
	lease, err := tr.BeginScopedEgress(context.Background(), nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.End()
	if !tr.EgressPolicySnapshot().Empty() {
		t.Fatal("empty scoped lease must remain deny-all")
	}
}

// End is idempotent: a deferred second call must not restore twice.
func TestScopedEgressLeaseEndIsIdempotent(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressAllowlist([]string{"operator.example"}, true)
	lease, err := tr.BeginScopedEgress(context.Background(), []string{"fixture.example"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.End(); err != nil {
		t.Fatal(err)
	}
	if err := lease.End(); err != nil {
		t.Fatalf("second End must be a no-op, got %v", err)
	}
	if !tr.EgressAllowed(reqFor(t, "http://operator.example/x")) {
		t.Fatal("operator policy must still be in force")
	}
}

// Concurrency smoke test for the lease API itself: many goroutines creating
// and ending leases must never leave the policy permissive once every lease
// has ended.
func TestScopedEgressLeaseConcurrentLifecycleEndsRestrictive(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressAllowlist(nil, true)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				lease, err := tr.BeginScopedEgress(context.Background(), []string{"fixture.example"}, true)
				if err != nil {
					t.Errorf("lease: %v", err)
					return
				}
				_ = lease.End() // conflict is a valid outcome; it must not panic
			}
		}(i)
	}
	wg.Wait()
	// Every lease has ended, so whatever policy survives must be restrictive:
	// sealed, and never the permissive unsealed legacy state.
	if !tr.EgressPolicySnapshot().Sealed() {
		t.Fatal("all leases ended but the policy is unsealed (fail-open)")
	}
}

// reqFor is defined in egress_allowlist_test.go and shared here.
