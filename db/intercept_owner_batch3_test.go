package db

import (
	"strings"
	"testing"
)

// Batch 3: intercept history owner filtering happens in SQL, before
// pagination, so totals and pages count only visible rows.
func TestInterceptOwnerConditionPlaceholders(t *testing.T) {
	cond := interceptOwnerCondition(3)
	if !strings.Contains(cond, "lower($3)") {
		t.Fatalf("owner condition does not bind username at $3:\n%s", cond)
	}
	if strings.Contains(cond, "$1") || strings.Contains(cond, "$2") {
		t.Fatalf("owner condition references wrong placeholders:\n%s", cond)
	}
	// Task-ref precedence over conversation, ownerless matches nobody.
	for _, want := range []string{"btrim(ip.task_id) <> ''", "ip.conversation_id IS NOT NULL", "owner_username,'') <> ''"} {
		if !strings.Contains(cond, want) {
			t.Errorf("owner condition missing %q", want)
		}
	}
}

func TestInterceptHistoryOwnerFilterPagination(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	mkConv := func(owner string) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`INSERT INTO conversations(agent_key, title, owner_username)
VALUES ('batch3-owner-fixture', 'fixture', $1) RETURNING id`, owner).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, id) })
		return id
	}
	aliceConv, bobConv := mkConv("Alice"), mkConv("bob")

	var ids []int64
	mkRow := func(convID int64, taskID string) {
		t.Helper()
		id, err := d.CreateDecidedIntercept(0, convID, taskID, "test", "Bash",
			[]byte(`{"command":"fixture"}`), "denied", "batch3 owner fixture")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	// Interleave owners so post-pagination filtering would return short
	// pages: alice, bob, alice, bob, alice + one ownerless row.
	mkRow(aliceConv, "")
	mkRow(bobConv, "")
	mkRow(aliceConv, "")
	mkRow(bobConv, "")
	mkRow(aliceConv, "")
	mkRow(0, "batch3-no-such-task")
	t.Cleanup(func() {
		for _, id := range ids {
			_, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id)
		}
	})
	// Pin timestamps so ordering is deterministic and these rows sort first.
	if _, err := d.Exec(`UPDATE intercept_pending SET created_at='2099-06-01' WHERE id = ANY($1::bigint[])`, ids); err != nil {
		t.Fatal(err)
	}

	// Alice (case-insensitive) sees exactly her 3 rows, total included,
	// paged 2+1 with no short first page.
	page1, total, err := d.ListAllInterceptsPage(1, 2, InterceptApprovalFilter{OwnerUsername: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(page1) != 2 {
		t.Fatalf("alice page1: total=%d len=%d, want total=3 len=2", total, len(page1))
	}
	page2, total2, err := d.ListAllInterceptsPage(2, 2, InterceptApprovalFilter{OwnerUsername: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if total2 != 3 || len(page2) != 1 {
		t.Fatalf("alice page2: total=%d len=%d, want total=3 len=1", total2, len(page2))
	}
	for _, row := range append(page1, page2...) {
		if row.ConversationID == nil || *row.ConversationID != aliceConv {
			t.Fatalf("alice history leaked a foreign row: %+v", row)
		}
	}

	// Bob sees his 2; the ownerless row is visible to neither.
	_, bobTotal, err := d.ListAllInterceptsPage(1, 100, InterceptApprovalFilter{OwnerUsername: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	if bobTotal != 2 {
		t.Fatalf("bob total=%d, want 2", bobTotal)
	}

	// Unfiltered (admin) still sees everything including ownerless.
	all, err := d.ListAllIntercepts(200, "")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int64]bool{}
	for _, row := range all {
		seen[row.ID] = true
	}
	for _, id := range ids {
		if !seen[id] {
			t.Fatalf("admin history missing row %d", id)
		}
	}
}
