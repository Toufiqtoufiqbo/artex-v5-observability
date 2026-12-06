package db

import (
	"context"
	"testing"
)

// Gate A 1.1/1.4: the transaction-aware ownership check must read through the
// SAME transaction that will persist evidence. It sees uncommitted rows in its
// own transaction, and after rollback a separate connection must not.
func TestActivityCitesTrafficIDTxSameTransaction(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("tx ownership "+t.Name(), "local", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	expID := task.ExplorationID

	ctx := context.Background()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Insert a structured traffic_search citation inside the tx, UNCOMMITTED.
	if _, err := tx.Exec(`INSERT INTO activity(exploration_id,kind,tool,summary,detail)
		VALUES($1,'tool_result','traffic_search','x','[{"id":"1730000000-0001"}]')`, expID); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	id := "1730000000-0001"

	// Same-transaction check sees the uncommitted row.
	ok, err := ActivityCitesTrafficIDTx(ctx, tx, expID, id)
	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if !ok {
		tx.Rollback()
		t.Fatal("ActivityCitesTrafficIDTx did not see its own transaction's inserted row")
	}
	ids, err := AuthorizedTrafficIDsTx(ctx, tx, expID)
	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0] != id {
		tx.Rollback()
		t.Fatalf("AuthorizedTrafficIDsTx=%v, want [%s]", ids, id)
	}

	// Roll back; nothing persists.
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	// Separate-connection baseline must NOT see it after rollback.
	ok, err = d.Exploration(expID).ActivityCitesTrafficID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("rolled-back activity still visible to separate connection (not atomic)")
	}
}
