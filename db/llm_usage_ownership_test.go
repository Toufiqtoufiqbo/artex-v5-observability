package db

import (
	"fmt"
	"strconv"
	"testing"
	"time"
)

// TestLLMUsageOwnership covers the owner scoping of the dashboard token view
// (UsageByProfile / UsageDaily over the always-on llm_usage ledger). The ledger
// is keyed by the free-text task_id column with the same semantics as
// llm_records: the registry-id space is authoritative and a row with no task
// attribution stays admin-only. A non-empty owner only ever sees their own
// tasks' spend; an empty owner is the global admin view.
func TestLLMUsageOwnership(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	// llm_usage is created by the explicit Ensure* step (a bare Open does not).
	if err = d.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("EnsureLLMUsageTable: %v", err)
	}
	// Close inside the cleanup (not via defer): test-function defers run
	// BEFORE t.Cleanup callbacks, so a deferred Close would make every cleanup
	// statement fail against a closed database and leak rows.
	marker := fmt.Sprintf("ownusage%d", time.Now().UnixNano())
	var taskIDs []int64
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE model LIKE $1`, marker+"%")
		for i := len(taskIDs) - 1; i >= 0; i-- {
			_ = d.DeleteTask(taskIDs[i])
		}
		d.Close()
	})

	newTask := func(desc, owner string) *Task {
		t.Helper()
		tk, err := d.CreateTaskWithOptions(desc, "goal", TaskCreateOptions{OwnerUsername: owner})
		if err != nil {
			t.Fatalf("CreateTaskWithOptions(%s): %v", desc, err)
		}
		taskIDs = append(taskIDs, tk.ID)
		return tk
	}
	aliceTask := newTask("ownusage-alice", "alice")
	bobTask := newTask("ownusage-bob", "bob")

	// Distinct, run-unique profile names so the assertions never depend on rows
	// other tests may have left in the shared ledger.
	profA := marker + "-pa"
	profB := marker + "-pb"
	profNone := marker + "-pn"

	insert := func(profile, taskRef string, in, out int) {
		t.Helper()
		u := &LLMUsage{
			TaskID: taskRef, Worker: "worker", Model: marker + "-m",
			ProfileName: profile, InputTokens: in, OutputTokens: out, Status: "ok",
		}
		if err := d.InsertLLMUsage(u); err != nil {
			t.Fatalf("InsertLLMUsage: %v", err)
		}
	}
	insert(profA, strconv.FormatInt(aliceTask.ID, 10), 10, 3)
	insert(profA, strconv.FormatInt(aliceTask.ID, 10), 5, 2)
	insert(profB, strconv.FormatInt(bobTask.ID, 10), 7, 4)
	insert(profNone, "", 100, 50) // unattributed: admin-only

	find := func(profs []ProfileUsage, name string) (ProfileUsage, bool) {
		for _, p := range profs {
			if p.ProfileName == name {
				return p, true
			}
		}
		return ProfileUsage{}, false
	}

	// alice sees only her own profile, with the exact aggregates.
	aliceProfs, err := d.UsageByProfile("alice")
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := find(aliceProfs, profA); !ok || p.InputTokens != 15 || p.OutputTokens != 5 || p.Calls != 2 || p.Tasks != 1 {
		t.Fatalf("UsageByProfile(alice) profA = %+v (found=%v)", p, ok)
	}
	if _, ok := find(aliceProfs, profB); ok {
		t.Fatal("UsageByProfile(alice) leaked bob's profile")
	}
	if _, ok := find(aliceProfs, profNone); ok {
		t.Fatal("UsageByProfile(alice) leaked the unattributed profile")
	}

	// bob sees only his own.
	bobProfs, err := d.UsageByProfile("bob")
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := find(bobProfs, profB); !ok || p.InputTokens != 7 || p.OutputTokens != 4 {
		t.Fatalf("UsageByProfile(bob) profB = %+v (found=%v)", p, ok)
	}
	if _, ok := find(bobProfs, profA); ok {
		t.Fatal("UsageByProfile(bob) leaked alice's profile")
	}

	// admin (empty owner) sees everything, including the unattributed row.
	allProfs, err := d.UsageByProfile("")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{profA, profB, profNone} {
		if _, ok := find(allProfs, name); !ok {
			t.Fatalf("UsageByProfile(admin) missing %s", name)
		}
	}
	if p, _ := find(allProfs, profNone); p.InputTokens != 100 || p.OutputTokens != 50 {
		t.Fatalf("UsageByProfile(admin) profNone = %+v", p)
	}

	// Daily buckets follow the same scope.
	aliceDaily, err := d.UsageDaily(365, "alice")
	if err != nil {
		t.Fatal(err)
	}
	sawAliceDaily, sawForeign := false, false
	var aliceDailyIn int
	for _, b := range aliceDaily {
		switch b.ProfileName {
		case profA:
			sawAliceDaily = true
			aliceDailyIn += b.InputTokens
		case profB, profNone:
			sawForeign = true
		}
	}
	if !sawAliceDaily || aliceDailyIn != 15 {
		t.Fatalf("UsageDaily(alice) profA input = %d (found=%v), want 15", aliceDailyIn, sawAliceDaily)
	}
	if sawForeign {
		t.Fatal("UsageDaily(alice) leaked a foreign/unattributed profile")
	}

	allDaily, err := d.UsageDaily(365, "")
	if err != nil {
		t.Fatal(err)
	}
	sawNoneAll := false
	for _, b := range allDaily {
		if b.ProfileName == profNone {
			sawNoneAll = true
		}
	}
	if !sawNoneAll {
		t.Fatal("UsageDaily(admin) missing the unattributed profile")
	}
}
