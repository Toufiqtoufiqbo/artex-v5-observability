package server

import (
	"sync"
	"time"
)

// backgroundTasks tracks server-owned goroutines that can still touch
// PostgreSQL or the traffic store while Manager.Close releases them.
//
// Registration and shutdown share one mutex: Go (and GoWithWaitGroup) refuse
// new work once Shutdown has set closed, so a WaitGroup Add can never race the
// matching Wait. Shutdown may be called repeatedly; every call joins the same
// set and is safe to run concurrently with itself.
type backgroundTasks struct {
	mu     sync.Mutex
	closed bool
	active int
	wg     sync.WaitGroup
}

// Go registers fn before starting it and reports whether it was started.
// A false result means shutdown has begun; fn never runs.
func (b *backgroundTasks) Go(fn func()) bool {
	return b.GoWithWaitGroup(nil, fn)
}

// GoWithWaitGroup is Go for routines that also have a legacy WaitGroup mirror.
// Both counters are incremented under the shutdown gate and decremented by the
// routine, so existing archiveWG.Wait callers keep working while Server.Wait
// joins through the common mechanism.
func (b *backgroundTasks) GoWithWaitGroup(mirror *sync.WaitGroup, fn func()) bool {
	if fn == nil {
		return false
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return false
	}
	b.active++
	b.wg.Add(1)
	if mirror != nil {
		mirror.Add(1)
	}
	b.mu.Unlock()
	go func() {
		defer b.finish()
		if mirror != nil {
			defer mirror.Done()
		}
		fn()
	}()
	return true
}

func (b *backgroundTasks) finish() {
	// Publish the decrement before releasing the WaitGroup, so a caller that
	// observes Wait returning also observes activeCount()==0.
	b.mu.Lock()
	b.active--
	b.mu.Unlock()
	b.wg.Done()
}

// Shutdown refuses new registrations and waits for every routine registered
// before the gate closed.
func (b *backgroundTasks) Shutdown() {
	b.mu.Lock()
	b.closed = true
	b.mu.Unlock()
	b.wg.Wait()
}

// ShutdownTimeout is Shutdown bounded by d: it reports whether every routine
// finished in time. A routine stuck in an unbounded call (the failure mode
// the DB statement timeout now also guards) must not hang process exit
// forever; on timeout the caller logs and proceeds, and the join goroutine
// is left behind with the process. A non-positive d waits unbounded.
func (b *backgroundTasks) ShutdownTimeout(d time.Duration) bool {
	b.mu.Lock()
	b.closed = true
	b.mu.Unlock()
	if d <= 0 {
		b.wg.Wait()
		return true
	}
	done := make(chan struct{})
	go func() {
		b.wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// activeCount reports registered routines that have not finished. It exists
// for deterministic tests (no polling of side effects) and for diagnostics.
func (b *backgroundTasks) activeCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.active
}
