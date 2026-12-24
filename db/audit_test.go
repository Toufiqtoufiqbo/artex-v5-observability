package db

import (
	"context"
	"testing"
	"time"
)

// resetAudit empties the audit table and leaves it empty on cleanup.
func resetAudit(t *testing.T, d *DB) {
	t.Helper()
	clean := func() { _, _ = d.Exec(`DELETE FROM audit_log`) }
	clean()
	t.Cleanup(clean)
}

func TestAuditInsertAndQuery(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	resetAudit(t, d)
	ctx := context.Background()

	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	seed := []AuditEntry{
		{Actor: "root", Role: RoleAdmin, Method: "POST", Path: "/api/tasks", Status: 201, RemoteIP: "10.0.0.1"},
		{Actor: "alice", Role: RoleOperator, Method: "PATCH", Path: "/api/tasks/7", Status: 200, RemoteIP: "10.0.0.2"},
		{Actor: "bob", Role: RoleViewer, Method: "POST", Path: "/api/tasks", Status: 403, RemoteIP: "10.0.0.3"},
		{Actor: "alice", Role: RoleOperator, Method: "DELETE", Path: "/api/tasks/8", Status: 500, RemoteIP: "10.0.0.4"},
	}
	for i, e := range seed {
		if err := d.InsertAudit(ctx, e); err != nil {
			t.Fatalf("InsertAudit %d: %v", i, err)
		}
	}
	// Timestamps come from the database default; assign explicit ones so the
	// time-range assertions do not depend on bigserial sequence values.
	for _, stmt := range []struct {
		sql string
		ts  time.Time
	}{
		{`UPDATE audit_log SET ts=$1 WHERE method='POST' AND path='/api/tasks' AND status=201`, base},
		{`UPDATE audit_log SET ts=$1 WHERE method='POST' AND path='/api/tasks' AND status=403`, base.Add(time.Second)},
		{`UPDATE audit_log SET ts=$1 WHERE method='PATCH' AND path='/api/tasks/7'`, base.Add(2 * time.Second)},
		{`UPDATE audit_log SET ts=$1 WHERE method='DELETE' AND path='/api/tasks/8'`, base.Add(3 * time.Second)},
	} {
		if _, err := d.Exec(stmt.sql, stmt.ts); err != nil {
			t.Fatal(err)
		}
	}

	all, err := d.ListAudit(AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 4 {
		t.Fatalf("unfiltered len=%d want 4", len(all))
	}
	for i := 1; i < len(all); i++ {
		if all[i-1].ID <= all[i].ID {
			t.Fatalf("not newest-first: %d then %d", all[i-1].ID, all[i].ID)
		}
	}
	if all[0].Method != "DELETE" || all[0].Path != "/api/tasks/8" || all[0].Status != 500 || all[0].RemoteIP != "10.0.0.4" {
		t.Fatalf("newest row = %+v", all[0])
	}

	// Actor filter is case-insensitive.
	byActor, err := d.ListAudit(AuditQuery{Actor: "ALICE"})
	if err != nil {
		t.Fatal(err)
	}
	if len(byActor) != 2 {
		t.Fatalf("actor filter len=%d want 2", len(byActor))
	}
	for _, e := range byActor {
		if e.Actor != "alice" {
			t.Fatalf("actor filter returned %q", e.Actor)
		}
	}

	// Method + status + path prefix combine with AND.
	combined, err := d.ListAudit(AuditQuery{Method: "post", PathPrefix: "/api/tasks", Status: 201})
	if err != nil {
		t.Fatal(err)
	}
	if len(combined) != 1 || combined[0].Actor != "root" {
		t.Fatalf("combined filter = %+v", combined)
	}

	// LIKE wildcards in the prefix are literal: "%" must not match everything.
	wild, err := d.ListAudit(AuditQuery{PathPrefix: "/api/%"})
	if err != nil {
		t.Fatal(err)
	}
	if len(wild) != 0 {
		t.Fatalf("wildcard prefix matched %d rows, want 0", len(wild))
	}

	// Time range.
	since := base.Add(2 * time.Second)
	until := base.Add(3 * time.Second)
	ranged, err := d.ListAudit(AuditQuery{Since: &since, Until: &until})
	if err != nil {
		t.Fatal(err)
	}
	if len(ranged) != 2 {
		t.Fatalf("time range len=%d want 2", len(ranged))
	}

	// Cursor pagination: limit 2, then everything older than the last id.
	page1, err := d.ListAudit(AuditQuery{Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(page1) != 2 {
		t.Fatalf("page1 len=%d want 2", len(page1))
	}
	page2, err := d.ListAudit(AuditQuery{Limit: 2, BeforeID: page1[len(page1)-1].ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(page2) != 2 {
		t.Fatalf("page2 len=%d want 2", len(page2))
	}
	if page2[0].ID >= page1[len(page1)-1].ID {
		t.Fatalf("cursor did not move backwards: page1 last=%d page2 first=%d", page1[len(page1)-1].ID, page2[0].ID)
	}

	// Limit is clamped: a huge value cannot turn into an unbounded read.
	clamped, err := d.ListAudit(AuditQuery{Limit: 1_000_000})
	if err != nil {
		t.Fatal(err)
	}
	if len(clamped) != 4 {
		t.Fatalf("clamped len=%d want 4", len(clamped))
	}

	// Empty result is an empty slice, not nil (JSON [] rather than null).
	if _, err := d.Exec(`DELETE FROM audit_log`); err != nil {
		t.Fatal(err)
	}
	empty, err := d.ListAudit(AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty result = %#v", empty)
	}
}
