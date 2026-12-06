package server

import (
	"testing"
)

// The archive/asset listings read page/size straight from the query string.
// strconv.Atoi reports an out-of-range value by returning MaxInt (NOT 0), so
// ?page=9223372036854775807 used to reach the store as a wrapped, negative
// OFFSET — a raw 500 with a PostgreSQL error in the body.
func TestQueryIntDefaultRejectsRangeAndJunk(t *testing.T) {
	// page: default 1, ceiling 1_000_000
	for _, tc := range []struct{ raw string; want int }{
		{"", 1},
		{"0", 1},
		{"-3", 1},
		{"abc", 1},
		{"9223372036854775807", 1_000_000}, // MaxInt64 is a VALID int on 64-bit → clamped
		{"99999999999999999999999", 1},       // beyond int64 → Atoi fails → default
		{"2", 2},
		{" 42 ", 42},
	} {
		if got := queryIntDefault(tc.raw, 1, 1_000_000); got != tc.want {
			t.Errorf("queryIntDefault(%q, page) = %d, want %d", tc.raw, got, tc.want)
		}
	}
	// size: default 50, ceiling 200
	for _, tc := range []struct{ raw string; want int }{
		{"", 50},
		{"99999999999999999999", 50}, // beyond int64 → default
		{"500", 200},
		{"20", 20},
	} {
		if got := queryIntDefault(tc.raw, 50, 200); got != tc.want {
			t.Errorf("queryIntDefault(%q, size) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}