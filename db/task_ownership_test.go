package db

import (
	"testing"
)

func TestTaskOwnershipLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	cleanUsers := func() {
		_, _ = d.Exec(`DELETE FROM users`)
		_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, legacyAdminPassKey)
	}
	cleanUsers()
	defer cleanUsers()

	if _, err := d.CreateFirstAdmin("own-admin", "Admin", "hash-admin"); err != nil {
		t.Fatal(err)
	}
	// A newer admin must not steal the backfill target: the oldest active admin wins.
	if _, err := d.CreateUser("own-admin2", "Admin2", "hash-admin2", RoleAdmin); err != nil {
		t.Fatal(err)
	}

	taskA, err := d.CreateTaskWithOptions("ownership-a", "goal", TaskCreateOptions{OwnerUsername: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	taskLegacy, err := d.CreateTaskWithOptions("ownership-legacy", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id IN ($1,$2)`, taskA.ID, taskLegacy.ID)
		_ = d.DeleteTask(taskLegacy.ID)
		_ = d.DeleteTask(taskA.ID)
	}()

	// Create stores the owner; a task created without one stays unowned.
	if taskA.OwnerUsername != "alice" {
		t.Fatalf("created owner = %q, want alice", taskA.OwnerUsername)
	}
	gotA, err := d.GetTask(taskA.ID)
	if err != nil || gotA == nil || gotA.OwnerUsername != "alice" {
		t.Fatalf("GetTask owner = %+v, err=%v", gotA, err)
	}
	legacy, err := d.GetTask(taskLegacy.ID)
	if err != nil || legacy == nil || legacy.OwnerUsername != "" {
		t.Fatalf("legacy owner = %+v, err=%v", legacy, err)
	}

	// Backfill assigns only empty-owner rows to the oldest active admin.
	if err := d.migrateTaskOwnership(); err != nil {
		t.Fatalf("migrateTaskOwnership: %v", err)
	}
	legacy, _ = d.GetTask(taskLegacy.ID)
	if legacy.OwnerUsername != "own-admin" {
		t.Fatalf("backfilled owner = %q, want own-admin", legacy.OwnerUsername)
	}
	gotA, _ = d.GetTask(taskA.ID)
	if gotA.OwnerUsername != "alice" {
		t.Fatalf("migration overwrote explicit owner: %q", gotA.OwnerUsername)
	}
	// Idempotent: a second run changes nothing.
	if err := d.migrateTaskOwnership(); err != nil {
		t.Fatal(err)
	}
	gotA, _ = d.GetTask(taskA.ID)
	if gotA.OwnerUsername != "alice" {
		t.Fatalf("second migration changed explicit owner: %q", gotA.OwnerUsername)
	}

	owner, found, err := d.GetTaskOwner(taskA.ID)
	if err != nil || !found || owner != "alice" {
		t.Fatalf("GetTaskOwner = %q,%v,%v", owner, found, err)
	}
	if _, found, err := d.GetTaskOwner(0); err != nil || found {
		t.Fatalf("GetTaskOwner(0) = found:%v err:%v", found, err)
	}
	owners, err := d.TaskOwners()
	if err != nil {
		t.Fatal(err)
	}
	if owners[taskA.ID] != "alice" || owners[taskLegacy.ID] != "own-admin" {
		t.Fatalf("TaskOwners = %v", map[int64]string{taskA.ID: owners[taskA.ID], taskLegacy.ID: owners[taskLegacy.ID]})
	}

	// Count is case-insensitive.
	if n, err := d.CountTasksOwnedBy("ALICE"); err != nil || n != 1 {
		t.Fatalf("CountTasksOwnedBy(ALICE) = %d,%v", n, err)
	}
	if n, err := d.CountTasksOwnedBy("own-admin"); err != nil || n < 1 {
		t.Fatalf("CountTasksOwnedBy(own-admin) = %d,%v, want >= 1", n, err)
	}
	if n, err := d.CountTasksOwnedBy("nobody"); err != nil || n != 0 {
		t.Fatalf("CountTasksOwnedBy(nobody) = %d,%v", n, err)
	}

	// Soft-deleted (archived) rows still count so deleting the account cannot
	// orphan a restorable archive; a transfer moves them too.
	archived, err := d.CreateTaskWithOptions("ownership-archived", "goal", TaskCreateOptions{OwnerUsername: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, archived.ID) }()
	if _, err := d.Exec(`UPDATE tasks SET deleted_at=now(), archived_at=now() WHERE id=$1`, archived.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := d.CountTasksOwnedBy("alice"); err != nil || n != 2 {
		t.Fatalf("CountTasksOwnedBy(alice, archived included) = %d,%v, want 2", n, err)
	}

	// Cold archives resolve ownership through their task and honour the filter.
	var archA int64
	if err := d.QueryRow(`INSERT INTO task_archives(task_id, state, task_name) VALUES ($1,'ready','ownership-a-archive') RETURNING id`, taskA.ID).Scan(&archA); err != nil {
		t.Fatalf("insert archive A: %v", err)
	}
	var archLegacy int64
	if err := d.QueryRow(`INSERT INTO task_archives(task_id, state, task_name) VALUES ($1,'ready','ownership-legacy-archive') RETURNING id`, taskLegacy.ID).Scan(&archLegacy); err != nil {
		t.Fatalf("insert archive legacy: %v", err)
	}
	if owner, found, err := d.GetTaskArchiveOwner(archA); err != nil || !found || owner != "alice" {
		t.Fatalf("GetTaskArchiveOwner = %q,%v,%v", owner, found, err)
	}
	if _, found, err := d.GetTaskArchiveOwner(0); err != nil || found {
		t.Fatalf("GetTaskArchiveOwner(0) = found:%v err:%v", found, err)
	}
	page, err := d.ListTaskArchivesVisible("ownership-", "", "alice", 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].TaskID != taskA.ID {
		t.Fatalf("visible(alice) = total %d items %+v", page.Total, page.Items)
	}
	page, err = d.ListTaskArchivesVisible("ownership-", "", "own-admin", 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].TaskID != taskLegacy.ID {
		t.Fatalf("visible(own-admin) = total %d items %+v", page.Total, page.Items)
	}
	page, err = d.ListTaskArchives("ownership-", "", 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 2 {
		t.Fatalf("unfiltered archives total = %d, want 2", page.Total)
	}

	// Transfer moves every task owned by the source account (case-insensitively)
	// and the archive visibility follows the task row.
	adminCountBefore, err := d.CountTasksOwnedBy("own-admin")
	if err != nil {
		t.Fatal(err)
	}
	moved, err := d.ReassignTaskOwnership("ALICE", "own-admin")
	if err != nil || moved != 2 {
		t.Fatalf("ReassignTaskOwnership = %d,%v, want 2", moved, err)
	}
	if n, err := d.CountTasksOwnedBy("own-admin"); err != nil || n != adminCountBefore+2 {
		t.Fatalf("CountTasksOwnedBy(own-admin) after transfer = %d,%v, want %d", n, err, adminCountBefore+2)
	}
	gotA, _ = d.GetTask(taskA.ID)
	if gotA.OwnerUsername != "own-admin" {
		t.Fatalf("owner after transfer = %q", gotA.OwnerUsername)
	}
	if n, _ := d.CountTasksOwnedBy("alice"); n != 0 {
		t.Fatalf("alice still owns %d tasks", n)
	}
	if page, err = d.ListTaskArchivesVisible("ownership-", "", "alice", 1, 50); err != nil || page.Total != 0 {
		t.Fatalf("visible(alice) after transfer = %d,%v", page.Total, err)
	}
	if page, err = d.ListTaskArchivesVisible("ownership-", "", "own-admin", 1, 50); err != nil || page.Total != 2 {
		t.Fatalf("visible(own-admin) after transfer = %d,%v", page.Total, err)
	}
	if moved, err = d.ReassignTaskOwnership("alice", "own-admin"); err != nil || moved != 0 {
		t.Fatalf("second transfer = %d,%v", moved, err)
	}
	if _, err := d.ReassignTaskOwnership("", "own-admin"); err == nil {
		t.Fatal("empty source owner should be rejected")
	}
}
