package server

import (
	"testing"
	"time"
)

func TestBackgroundShutdownTimeoutBoundsStuckRoutine(t *testing.T) {
	var b backgroundTasks
	release := make(chan struct{})
	started := make(chan struct{})
	if !b.Go(func() {
		close(started)
		<-release
	}) {
		t.Fatal("routine was not started")
	}
	<-started

	start := time.Now()
	if b.ShutdownTimeout(50 * time.Millisecond) {
		t.Fatal("stuck routine reported as settled")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("shutdown timeout took %v, want bounded", elapsed)
	}
	// The gate is closed even though the routine is still running.
	if b.Go(func() {}) {
		t.Fatal("new routine accepted after shutdown began")
	}

	close(release)
	if !b.ShutdownTimeout(5 * time.Second) {
		t.Fatal("released routine did not settle")
	}
	if b.activeCount() != 0 {
		t.Fatalf("active = %d, want 0", b.activeCount())
	}
}

func TestBackgroundShutdownTimeoutFastPath(t *testing.T) {
	var b backgroundTasks
	done := make(chan struct{})
	if !b.Go(func() { close(done) }) {
		t.Fatal("routine was not started")
	}
	<-done
	if !b.ShutdownTimeout(time.Second) {
		t.Fatal("finished routine did not settle within timeout")
	}
}
