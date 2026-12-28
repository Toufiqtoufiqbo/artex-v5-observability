package db

import (
	"errors"
	"fmt"
	"testing"
)

func TestDecideSchemaVersion(t *testing.T) {
	intp := func(v int) *int { return &v }
	cases := []struct {
		recorded *int
		current  int
		want     schemaVersionAction
	}{
		{nil, 1, schemaAdopt}, // fresh or pre-versioning install
		{intp(1), 1, schemaCurrent},
		{intp(1), 2, schemaUpgrade},
		{intp(2), 1, schemaTooNew}, // downgrade guard
		{intp(0), 1, schemaUpgrade},
	}
	for _, c := range cases {
		if got := decideSchemaVersion(c.recorded, c.current); got != c.want {
			t.Errorf("decideSchemaVersion(%v, %d) = %v, want %v", c.recorded, c.current, got, c.want)
		}
	}
}

type fakeSQLStateError struct{ code string }

func (e fakeSQLStateError) Error() string    { return "pg error " + e.code }
func (e fakeSQLStateError) SQLState() string { return e.code }

func TestIsUndefinedTable(t *testing.T) {
	if !isUndefinedTable(fakeSQLStateError{"42P01"}) {
		t.Fatal("42P01 must be undefined_table")
	}
	if !isUndefinedTable(fmt.Errorf("wrap: %w", fakeSQLStateError{"42P01"})) {
		t.Fatal("wrapped 42P01 must be undefined_table")
	}
	if isUndefinedTable(fakeSQLStateError{"42501"}) {
		t.Fatal("42501 must not be undefined_table")
	}
	if isUndefinedTable(errors.New("boom")) {
		t.Fatal("plain error must not be undefined_table")
	}
}

func TestSchemaVersionAccessorNilSafe(t *testing.T) {
	var d *DB
	if d.SchemaVersion() != 0 {
		t.Fatal("nil DB schema version must be 0")
	}
	if (&DB{}).SchemaVersion() != 0 {
		t.Fatal("unopened DB schema version must be 0")
	}
}
