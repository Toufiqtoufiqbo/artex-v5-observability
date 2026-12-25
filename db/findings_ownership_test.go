package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// TestFindingOwnershipScope covers the owner-scoped finding queries introduced
// for per-user task isolation: GetFindingOwner, the list/group/tree/export
// filters, scoped stats (including cold archive aggregates) and the active
// retest list.
func TestFindingOwnershipScope(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	// Close inside the cleanup (not via defer): test-function defers run
	// BEFORE t.Cleanup callbacks, so a deferred Close would leave every
	// cleanup statement failing against a closed database and leak the owned
	// tasks into later tests. Register the cleanup before creating anything
	// so a t.Fatal midway still removes every row created up to that point.
	marker := fmt.Sprintf("__own_%d__", time.Now().UnixNano())
	var convIDs, taskIDs []int64
	t.Cleanup(func() {
		for _, id := range convIDs {
			_, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, id)
		}
		_, _ = d.Exec(`DELETE FROM findings WHERE vulnclass=$1`, marker)
		for i := len(taskIDs) - 1; i >= 0; i-- {
			_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskIDs[i])
			_ = d.DeleteTask(taskIDs[i])
		}
		d.Close()
	})

	beforeAlice, err := d.FindingStatsScoped("alice")
	if err != nil {
		t.Fatal(err)
	}
	beforeBob, err := d.FindingStatsScoped("bob")
	if err != nil {
		t.Fatal(err)
	}
	beforeAll, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	newTask := func(desc, owner string) *Task {
		t.Helper()
		tk, err := d.CreateTaskWithOptions(desc, "goal", TaskCreateOptions{OwnerUsername: owner})
		if err != nil {
			t.Fatalf("CreateTaskWithOptions(%s): %v", desc, err)
		}
		taskIDs = append(taskIDs, tk.ID)
		return tk
	}
	aliceTask := newTask("own-alice", "Alice")
	bobTask := newTask("own-bob", "bob")
	legacyTask := newTask("own-legacy", "")
	aliceCold := newTask("own-cold-alice", "alice")
	bobCold := newTask("own-cold-bob", "bob")

	add := func(taskID int64, name, severity, summary string) int64 {
		t.Helper()
		id, err := d.AddFinding(taskID, 0, marker, name, severity, summary, "", "worker", nil)
		if err != nil {
			t.Fatalf("AddFinding(%s): %v", name, err)
		}
		return id
	}
	aliceF1 := add(aliceTask.ID, "shared-title", SeverityHigh, "alice shared")
	aliceF2 := add(aliceTask.ID, "alice-only", SeverityLow, "alice only")
	bobF1 := add(bobTask.ID, "shared-title", SeverityCritical, "bob shared")
	legacyF := add(legacyTask.ID, "legacy-only", SeverityMedium, "legacy only")
	orphanF := add(0, "orphan-only", SeverityMedium, "orphan only")

	// Cold archives carry their own aggregate finding stats; the scoped stats
	// must add only the archives owned by the requested account.
	aliceColdClass := marker + "-cold-alice"
	bobColdClass := marker + "-cold-bob"
	archiveStats := func(class string) string {
		return fmt.Sprintf(`{"finding_stats":{"total":5,"pending":1,"critical":1,"high":1,"medium":1,"low":1,"vulnclasses":[%q]}}`, class)
	}
	for _, cold := range []struct {
		taskID int64
		name   string
		stats  string
	}{
		{aliceCold.ID, "own-cold-alice-archive", archiveStats(aliceColdClass)},
		{bobCold.ID, "own-cold-bob-archive", archiveStats(bobColdClass)},
	} {
		var archiveID int64
		if err := d.QueryRow(`INSERT INTO task_archives(task_id, state, task_name, aggregate_stats)
			VALUES ($1,'ready',$2,$3::jsonb) RETURNING id`, cold.taskID, cold.name, cold.stats).Scan(&archiveID); err != nil {
			t.Fatalf("insert archive: %v", err)
		}
		if _, err := d.Exec(`UPDATE tasks SET archived_at=now() WHERE id=$1`, cold.taskID); err != nil {
			t.Fatalf("mark archived: %v", err)
		}
	}

	// GetFindingOwner: task owner, empty for legacy/taskless, found=false missing.
	if owner, found, err := d.GetFindingOwner(aliceF1); err != nil || !found || owner != "Alice" {
		t.Fatalf("GetFindingOwner(alice) = %q,%v,%v", owner, found, err)
	}
	if owner, found, err := d.GetFindingOwner(legacyF); err != nil || !found || owner != "" {
		t.Fatalf("GetFindingOwner(legacy) = %q,%v,%v", owner, found, err)
	}
	if owner, found, err := d.GetFindingOwner(orphanF); err != nil || !found || owner != "" {
		t.Fatalf("GetFindingOwner(taskless) = %q,%v,%v", owner, found, err)
	}
	if _, found, err := d.GetFindingOwner(999999999999); err != nil || found {
		t.Fatalf("GetFindingOwner(missing) = found:%v err:%v", found, err)
	}

	setOf := func(fs []*DBFinding) map[int64]bool {
		out := map[int64]bool{}
		for _, f := range fs {
			out[f.ID] = true
		}
		return out
	}
	// ListFindings: owner filter is case-insensitive; empty = all rows.
	all, err := d.ListFindings(10000, "")
	if err != nil {
		t.Fatal(err)
	}
	allSet := setOf(all)
	for _, id := range []int64{aliceF1, aliceF2, bobF1, legacyF, orphanF} {
		if !allSet[id] {
			t.Fatalf("unscoped ListFindings missing finding %d", id)
		}
	}
	aliceList, err := d.ListFindings(10000, "alice")
	if err != nil {
		t.Fatal(err)
	}
	aliceSet := setOf(aliceList)
	if !aliceSet[aliceF1] || !aliceSet[aliceF2] || aliceSet[bobF1] || aliceSet[legacyF] || aliceSet[orphanF] {
		t.Fatalf("ListFindings(alice) leaked or missed rows: %v", aliceSet)
	}
	upperList, err := d.ListFindings(10000, "ALICE")
	if err != nil {
		t.Fatal(err)
	}
	if s := setOf(upperList); !s[aliceF1] || !s[aliceF2] || s[bobF1] {
		t.Fatalf("ListFindings(ALICE) = %v", s)
	}

	// Paginated list + dedup are both owner scoped.
	page, total, err := d.ListFindingsPage(FindingFilter{VulnClass: marker, OwnerUsername: "alice"}, 1, 50)
	if err != nil || total != 2 || len(page) != 2 {
		t.Fatalf("ListFindingsPage(alice) = %d rows, total %d, err %v", len(page), total, err)
	}
	for _, f := range page {
		if f.ID != aliceF1 && f.ID != aliceF2 {
			t.Fatalf("ListFindingsPage(alice) returned foreign finding %+v", f)
		}
	}
	if _, total, err := d.ListFindingsPage(FindingFilter{VulnClass: marker, OwnerUsername: "ALICE"}, 1, 50); err != nil || total != 2 {
		t.Fatalf("ListFindingsPage(ALICE) total = %d,%v", total, err)
	}
	if _, total, err := d.ListFindingsPage(FindingFilter{VulnClass: marker, OwnerUsername: "bob"}, 1, 50); err != nil || total != 1 {
		t.Fatalf("ListFindingsPage(bob) total = %d,%v", total, err)
	}
	if _, total, err := d.ListFindingsPage(FindingFilter{VulnClass: marker, OwnerUsername: "nobody"}, 1, 50); err != nil || total != 0 {
		t.Fatalf("ListFindingsPage(nobody) total = %d,%v", total, err)
	}

	dedup, dedupTotal, err := d.ListFindingsPage(FindingFilter{VulnClass: marker, OwnerUsername: "alice", DedupGlobal: true}, 1, 50)
	if err != nil || dedupTotal != 2 || len(dedup) != 2 {
		t.Fatalf("dedup(alice) = %d rows, total %d, err %v", len(dedup), dedupTotal, err)
	}
	for _, f := range dedup {
		if f.TaskID == nil || *f.TaskID != aliceTask.ID {
			t.Fatalf("dedup(alice) returned foreign row %+v", f)
		}
		if f.Name == "shared-title" && f.DuplicateCount != 1 {
			t.Fatalf("dedup(alice) shared-title duplicate_count = %d, want 1", f.DuplicateCount)
		}
	}
	dedupAll, dedupAllTotal, err := d.ListFindingsPage(FindingFilter{VulnClass: marker, DedupGlobal: true}, 1, 50)
	if err != nil || dedupAllTotal != 4 || len(dedupAll) != 4 {
		t.Fatalf("dedup(all) = %d rows, total %d, err %v", len(dedupAll), dedupAllTotal, err)
	}
	seenShared := false
	for _, f := range dedupAll {
		if f.Name == "shared-title" {
			seenShared = true
			if f.DuplicateCount != 2 {
				t.Fatalf("dedup(all) shared-title duplicate_count = %d, want 2", f.DuplicateCount)
			}
		}
	}
	if !seenShared {
		t.Fatal("dedup(all) lost shared-title")
	}

	// Groups, asset tree and export honour OwnerUsername.
	groups, groupTotal, findingTotal, err := d.ListFindingGroups(FindingFilter{VulnClass: marker, OwnerUsername: "alice"}, 1, 50)
	if err != nil || groupTotal != 1 || findingTotal != 2 || len(groups) != 1 || groups[0].TaskID == nil || *groups[0].TaskID != aliceTask.ID || groups[0].Count != 2 {
		t.Fatalf("groups(alice) = %+v total %d findingTotal %d err %v", groups, groupTotal, findingTotal, err)
	}
	if _, groupTotal, findingTotal, err := d.ListFindingGroups(FindingFilter{VulnClass: marker}, 1, 50); err != nil || groupTotal != 4 || findingTotal != 5 {
		t.Fatalf("groups(all) = %d/%d,%v", groupTotal, findingTotal, err)
	}
	treeAlice, err := d.BuildFindingAssetTree(FindingFilter{VulnClass: marker, OwnerUsername: "alice"})
	if err != nil || treeAlice.FindingTotal != 2 {
		t.Fatalf("asset tree(alice) finding_total = %d,%v", treeAlice.FindingTotal, err)
	}
	treeAll, err := d.BuildFindingAssetTree(FindingFilter{VulnClass: marker})
	if err != nil || treeAll.FindingTotal != 5 {
		t.Fatalf("asset tree(all) finding_total = %d,%v", treeAll.FindingTotal, err)
	}

	exportFiltered, err := d.ListFindingsForExport(FindingFilter{VulnClass: marker, OwnerUsername: "alice"}, nil)
	if err != nil || len(exportFiltered) != 2 {
		t.Fatalf("export filtered(alice) = %d,%v", len(exportFiltered), err)
	}
	exportSelected, err := d.ListFindingsForExport(FindingFilter{OwnerUsername: "alice"}, []int64{aliceF1, bobF1, legacyF})
	if err != nil || len(exportSelected) != 1 || exportSelected[0].ID != aliceF1 {
		t.Fatalf("export selected(alice) = %+v,%v", exportSelected, err)
	}
	exportSelectedAdmin, err := d.ListFindingsForExport(FindingFilter{}, []int64{aliceF1, bobF1, legacyF})
	if err != nil || len(exportSelectedAdmin) != 3 {
		t.Fatalf("export selected(all) = %d,%v", len(exportSelectedAdmin), err)
	}

	// Scoped stats: live deltas plus only the account's cold archive aggregate.
	afterAlice, err := d.FindingStatsScoped("ALICE")
	if err != nil {
		t.Fatal(err)
	}
	afterBob, err := d.FindingStatsScoped("bob")
	if err != nil {
		t.Fatal(err)
	}
	afterAll, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	type statsDelta struct {
		total, pending, critical, high, medium, low int
	}
	delta := func(after, before *FindingStats) statsDelta {
		return statsDelta{
			total: after.Total - before.Total, pending: after.Pending - before.Pending,
			critical: after.Critical - before.Critical, high: after.High - before.High,
			medium: after.Medium - before.Medium, low: after.Low - before.Low,
		}
	}
	if got, want := delta(afterAlice, beforeAlice), (statsDelta{7, 3, 1, 2, 1, 2}); got != want {
		t.Fatalf("alice stats delta = %+v, want %+v", got, want)
	}
	if got, want := delta(afterBob, beforeBob), (statsDelta{6, 2, 2, 1, 1, 1}); got != want {
		t.Fatalf("bob stats delta = %+v, want %+v", got, want)
	}
	if got, want := delta(afterAll, beforeAll), (statsDelta{15, 7, 3, 3, 4, 3}); got != want {
		t.Fatalf("all stats delta = %+v, want %+v", got, want)
	}
	hasClass := func(st *FindingStats, class string) bool {
		for _, v := range st.VulnClasses {
			if v == class {
				return true
			}
		}
		return false
	}
	if !hasClass(afterAlice, marker) || !hasClass(afterAlice, aliceColdClass) ||
		hasClass(afterAlice, bobColdClass) {
		t.Fatalf("alice vulnclasses = %v", afterAlice.VulnClasses)
	}
	if !hasClass(afterBob, bobColdClass) || !hasClass(afterBob, marker) || hasClass(afterBob, aliceColdClass) {
		t.Fatalf("bob vulnclasses = %v", afterBob.VulnClasses)
	}
	if !hasClass(afterAll, aliceColdClass) || !hasClass(afterAll, bobColdClass) || !hasClass(afterAll, marker) {
		t.Fatalf("all vulnclasses = %v", afterAll.VulnClasses)
	}
	taskCount := func(st *FindingStats, taskID int64) int {
		for _, opt := range st.Tasks {
			if opt.ID == taskID {
				return opt.Count
			}
		}
		return 0
	}
	if taskCount(afterAlice, aliceTask.ID) != 2 || taskCount(afterAlice, bobTask.ID) != 0 || taskCount(afterAlice, legacyTask.ID) != 0 {
		t.Fatalf("alice task options = %+v", afterAlice.Tasks)
	}
	if taskCount(afterBob, bobTask.ID) != 1 || taskCount(afterBob, aliceTask.ID) != 0 {
		t.Fatalf("bob task options = %+v", afterBob.Tasks)
	}
	if taskCount(afterAll, aliceTask.ID) != 2 || taskCount(afterAll, bobTask.ID) != 1 || taskCount(afterAll, legacyTask.ID) != 1 {
		t.Fatalf("all task options = %+v", afterAll.Tasks)
	}

	// Active retests are scoped through the finding's task owner.
	ctx := context.Background()
	rAlice, convAlice, _, err := d.CreateFindingRetest(ctx, aliceF1, "alice retest")
	if err != nil {
		t.Fatalf("CreateFindingRetest(alice): %v", err)
	}
	convIDs = append(convIDs, convAlice.ID)
	rBob, convBob, _, err := d.CreateFindingRetest(ctx, bobF1, "bob retest")
	if err != nil {
		t.Fatalf("CreateFindingRetest(bob): %v", err)
	}
	convIDs = append(convIDs, convBob.ID)
	retestSet := func(items []ActiveFindingRetest) map[int64]bool {
		out := map[int64]bool{}
		for _, item := range items {
			out[item.ID] = true
		}
		return out
	}
	items, err := d.ListActiveFindingRetests(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if got := retestSet(items); !got[rAlice.ID] || got[rBob.ID] {
		t.Fatalf("ListActiveFindingRetests(alice) = %v", got)
	}
	items, err = d.ListActiveFindingRetests(ctx, "ALICE")
	if err != nil {
		t.Fatal(err)
	}
	if got := retestSet(items); !got[rAlice.ID] || got[rBob.ID] {
		t.Fatalf("ListActiveFindingRetests(ALICE) = %v", got)
	}
	items, err = d.ListActiveFindingRetests(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := retestSet(items); !got[rAlice.ID] || !got[rBob.ID] {
		t.Fatalf("ListActiveFindingRetests(all) = %v", got)
	}
	items, err = d.ListActiveFindingRetests(ctx, "nobody")
	if err != nil {
		t.Fatal(err)
	}
	if got := retestSet(items); got[rAlice.ID] || got[rBob.ID] {
		t.Fatalf("ListActiveFindingRetests(nobody) = %v", got)
	}
}
