package db

import (
	"context"
	"testing"
)

// TestConversationOwnership covers the Level-2 conversation owner column:
// creation stamps the owner, retest threads inherit the retested finding's
// task owner, the startup backfill assigns legacy threads to the oldest active
// admin (idempotently), and the list / token-summary queries are owner scoped.
func TestConversationOwnership(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	if _, err := d.CreateFirstAdmin("conv-own-admin", "Admin", "hash-admin"); err != nil {
		t.Fatal(err)
	}
	var convIDs []int64
	t.Cleanup(func() {
		for _, id := range convIDs {
			_ = d.DeleteConversation(id)
		}
		d.Close()
	})
	newConv := func(owner string) *Conversation {
		t.Helper()
		c, err := d.CreateConversation("mainagent", "own-conv", nil, owner)
		if err != nil {
			t.Fatalf("CreateConversation: %v", err)
		}
		convIDs = append(convIDs, c.ID)
		return c
	}
	aliceConv := newConv("alice")
	if aliceConv.OwnerUsername != "alice" {
		t.Fatalf("created owner = %q, want alice", aliceConv.OwnerUsername)
	}
	legacyConv := newConv("")

	// Retest threads inherit the retested finding's task owner.
	tk, err := d.CreateTaskWithOptions("conv-own-task", "goal", TaskCreateOptions{OwnerUsername: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })
	fid, err := d.AddFinding(tk.ID, 0, "conv-own", "retest conv finding", SeverityHigh, "s", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, fid) })
	_, retestConv, _, err := d.CreateFindingRetest(context.Background(), fid, "notes")
	if err != nil {
		t.Fatalf("CreateFindingRetest: %v", err)
	}
	convIDs = append(convIDs, retestConv.ID)
	if retestConv.OwnerUsername != "bob" {
		t.Fatalf("retest conversation owner = %q, want bob", retestConv.OwnerUsername)
	}

	// Simulate pre-migration rows (no owner), then run the backfill.
	if _, err := d.Exec(`UPDATE conversations SET owner_username='' WHERE id IN ($1,$2)`, legacyConv.ID, retestConv.ID); err != nil {
		t.Fatal(err)
	}
	var wantAdmin string
	if err := d.QueryRow(`SELECT username FROM users WHERE role='admin' AND NOT disabled ORDER BY id LIMIT 1`).Scan(&wantAdmin); err != nil {
		t.Fatalf("oldest active admin: %v", err)
	}
	if err := d.migrateConversationOwnership(); err != nil {
		t.Fatalf("migrateConversationOwnership: %v", err)
	}
	got, err := d.GetConversation(legacyConv.ID)
	if err != nil || got == nil || got.OwnerUsername != wantAdmin {
		t.Fatalf("legacy conversation owner = %+v, err %v (want %q)", got, err, wantAdmin)
	}
	got, err = d.GetConversation(retestConv.ID)
	if err != nil || got == nil || got.OwnerUsername != "bob" {
		t.Fatalf("retest conversation owner after backfill = %+v, err %v", got, err)
	}
	// Idempotent: a second run changes nothing.
	if err := d.migrateConversationOwnership(); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetConversation(legacyConv.ID)
	if err != nil || got == nil || got.OwnerUsername != wantAdmin {
		t.Fatalf("second migration changed owner: %+v, err %v", got, err)
	}

	// List scoping.
	list, err := d.ListConversations("alice")
	if err != nil {
		t.Fatal(err)
	}
	hasAlice, hasLegacy, hasRetest := false, false, false
	for _, c := range list {
		hasAlice = hasAlice || c.ID == aliceConv.ID
		hasLegacy = hasLegacy || c.ID == legacyConv.ID
		hasRetest = hasRetest || c.ID == retestConv.ID
	}
	if !hasAlice || hasLegacy || hasRetest {
		t.Fatalf("ListConversations(alice): alice=%v legacy=%v retest=%v", hasAlice, hasLegacy, hasRetest)
	}
	if list, err = d.ListConversations(""); err != nil || len(list) < 3 {
		t.Fatalf("ListConversations(all) = %d rows, err %v", len(list), err)
	}

	// Token summaries are owner scoped and keyed by conversation id.
	inTok, outTok, retestTok := 7, 3, 11
	if _, err := d.AppendConvActivity(aliceConv.ID, Activity{Worker: "mainagent", Kind: "result", Summary: "done", InputTokens: &inTok, OutputTokens: &outTok}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AppendConvActivity(retestConv.ID, Activity{Worker: "worker", Kind: "result", Summary: "done", InputTokens: &retestTok}); err != nil {
		t.Fatal(err)
	}
	sumAlice, err := d.ConversationTokenSummaries("alice")
	if err != nil {
		t.Fatal(err)
	}
	sawAlice, sawRetest, aliceTokens := false, false, false
	for _, s := range sumAlice {
		sawAlice = sawAlice || s.ConversationID == aliceConv.ID
		sawRetest = sawRetest || s.ConversationID == retestConv.ID
		if s.ConversationID == aliceConv.ID {
			aliceTokens = s.InputTokens == 7 && s.OutputTokens == 3
		}
	}
	if !sawAlice || sawRetest || !aliceTokens {
		t.Fatalf("ConversationTokenSummaries(alice): alice=%v retest=%v tokens=%v", sawAlice, sawRetest, aliceTokens)
	}
	sumAll, err := d.ConversationTokenSummaries("")
	if err != nil {
		t.Fatal(err)
	}
	sawAlice, sawRetest = false, false
	for _, s := range sumAll {
		sawAlice = sawAlice || s.ConversationID == aliceConv.ID
		sawRetest = sawRetest || s.ConversationID == retestConv.ID
	}
	if !sawAlice || !sawRetest {
		t.Fatalf("ConversationTokenSummaries(all): alice=%v retest=%v", sawAlice, sawRetest)
	}

	// A task transfer moves the retest thread with the task: the previous owner
	// loses read access and the new owner inherits it.
	if moved, err := d.ReassignTaskOwnership("bob", "root"); err != nil || moved < 1 {
		t.Fatalf("ReassignTaskOwnership = %d,%v; want >= 1", moved, err)
	}
	got, err = d.GetConversation(retestConv.ID)
	if err != nil || got == nil || got.OwnerUsername != "root" {
		t.Fatalf("retest conversation owner after transfer = %+v, err %v", got, err)
	}
	if list, err = d.ListConversations("bob"); err != nil {
		t.Fatal(err)
	}
	for _, c := range list {
		if c.ID == retestConv.ID {
			t.Fatal("bob still lists the transferred retest thread")
		}
	}
	if list, err = d.ListConversations("root"); err != nil {
		t.Fatal(err)
	}
	sawRetestAfterTransfer := false
	for _, c := range list {
		sawRetestAfterTransfer = sawRetestAfterTransfer || c.ID == retestConv.ID
	}
	if !sawRetestAfterTransfer {
		t.Fatal("root missing the transferred retest thread")
	}

	// A drift is repaired at startup (transfer happened while the server was
	// down, before ReassignTaskOwnership moved threads).
	if _, err := d.Exec(`UPDATE conversations SET owner_username='alice' WHERE id=$1`, retestConv.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.migrateConversationOwnership(); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetConversation(retestConv.ID)
	if err != nil || got == nil || got.OwnerUsername != "root" {
		t.Fatalf("startup sync did not repair drifted owner: %+v, err %v", got, err)
	}
}
