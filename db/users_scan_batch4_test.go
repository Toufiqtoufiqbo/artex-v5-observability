package db

import (
	"strings"
	"testing"
	"time"
)

type fakeUserRow struct{ dests []any }

func (f *fakeUserRow) Scan(dest ...any) error {
	f.dests = dest
	now := time.Now()
	for _, d := range dest {
		switch p := d.(type) {
		case *int64:
			*p = 7
		case *string:
			*p = "x"
		case *bool:
			*p = false
		case *time.Time:
			*p = now
		case **time.Time:
			*p = &now
		}
	}
	return nil
}

// TestScanUserMatchesUserCols pins scanUser's destinations to userCols: a
// column added to one without the other makes every user query fail at
// runtime against a real database (exactly what the token_version column
// did before this test existed).
func TestScanUserMatchesUserCols(t *testing.T) {
	row := &fakeUserRow{}
	u, err := scanUser(row)
	if err != nil {
		t.Fatal(err)
	}
	cols := strings.Split(userCols, ",")
	if len(row.dests) != len(cols) {
		t.Fatalf("scanUser scans %d destinations for %d columns in userCols", len(row.dests), len(cols))
	}
	if u.TokenVersion != 7 {
		t.Fatalf("TokenVersion = %d, want scanned value 7", u.TokenVersion)
	}
}
