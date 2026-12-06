package db

import (
	"math"
	"strings"
	"testing"
)

// A page index near the int maximum must not wrap the OFFSET computation into a
// negative value (PostgreSQL rejects a negative OFFSET, which surfaced as a raw
// 500 with a driver error), and a page size above the ceiling must be clamped
// instead of becoming an unbounded LIMIT over the activity/llm_records tables.
func TestCommandListPaginationGuards(t *testing.T) {
	for _, tc := range []struct {
		name           string
		page, size     int
		wantSize       int
		wantOffsetOK   bool // computed offset stays non-negative and finite
		wantOffsetZero bool
	}{
		{"default size", 0, 0, 50, true, true},
		{"negative size", 0, -5, 50, true, true},
		{"huge size clamped", 0, math.MaxInt32, maxCommandPageSize, true, true},
		{"negative page", -9, 10, 10, true, true},
		{"huge page clamped", math.MaxInt64, 10, 10, true, false},
		{"max int page and size", math.MaxInt64, math.MaxInt64, maxCommandPageSize, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, size, offset := clampCommandPaging(tc.page, tc.size)
			if size != tc.wantSize {
				t.Fatalf("size = %d, want %d", size, tc.wantSize)
			}
			if offset < 0 || offset > math.MaxInt32 {
				t.Fatalf("offset = %d, must be non-negative and bounded", offset)
			}
			if tc.wantOffsetZero && offset != 0 {
				t.Fatalf("offset = %d, want 0", offset)
			}
		})
	}
}

// The delivery-list page clamp must keep (page-1)*pageSize non-negative for any
// caller-supplied page, including math.MaxInt64.
func TestDeliveryListOffsetNeverNegative(t *testing.T) {
	for _, page := range []int{1, 2, 7, 1000, math.MaxInt32, math.MaxInt64} {
		for _, pageSize := range []int{1, 50, 200} {
			for _, total := range []int{0, 1, 999, 1 << 30} {
				if got := deliveryOffset(page, pageSize, total); got < 0 {
					t.Fatalf("page=%d pageSize=%d total=%d → negative offset %d", page, pageSize, total, got)
				}
			}
		}
	}
}

func TestEscapeLikeWildcards(t *testing.T) {
	cases := map[string]string{
		"abc":       "abc",
		"a%b":       `a\%b`,
		"a_b":       `a\_b`,
		`a\b`:       `a\\b`,
		"100%_x\\y": `100\%\_x\\y`,
		"":          "",
	}
	for in, want := range cases {
		if got := escapeLikeWildcards(in); got != want {
			t.Errorf("escapeLikeWildcards(%q) = %q, want %q", in, got, want)
		}
	}
	// The escaped form must still be usable as a literal substring match.
	pattern := "%" + escapeLikeWildcards("a%_b\\c") + "%"
	if !strings.Contains(pattern, `a\%\_b\\c`) {
		t.Fatalf("escaped pattern = %q", pattern)
	}
}