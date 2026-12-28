package server

import (
	"errors"
	"testing"
)

// Batch 3: scheduler state persists before firing, so a DB blip cannot
// re-fire the same events every tick into duplicate LLM runs.
func TestPersistThenFireOrdering(t *testing.T) {
	var order []string
	err := persistThenFire(
		func() error { order = append(order, "persist"); return nil },
		func() { order = append(order, "fire") },
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 || order[0] != "persist" || order[1] != "fire" {
		t.Fatalf("order = %v, want [persist fire]", order)
	}

	fired := false
	err = persistThenFire(
		func() error { return errors.New("db down") },
		func() { fired = true },
	)
	if err == nil {
		t.Fatal("persist failure not reported")
	}
	if fired {
		t.Fatal("fired despite persist failure — duplicate-run hole")
	}
}

func TestTriggerQueueCap(t *testing.T) {
	if triggerQueueFull(0, 0) || triggerQueueFull(1, maxTriggerQueuePerAgent-2) {
		t.Fatal("queue reported full below cap")
	}
	if !triggerQueueFull(1, maxTriggerQueuePerAgent-1) || !triggerQueueFull(maxTriggerQueuePerAgent, 0) {
		t.Fatal("queue not full at cap")
	}
}
