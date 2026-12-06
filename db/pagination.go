package db

import "strings"

// Pagination bounds and LIKE-escaping helpers shared by the list endpoints.
//
// Two failure modes these exist for:
//
//  1. An unbounded `size` turns a caller-supplied number into LIMIT <n> over a
//     table whose rows carry whole request/response bodies. The cap keeps one
//     response bounded; ask for more pages instead.
//  2. `page*size` (or `(page-1)*pageSize`) is int arithmetic: a caller who
//     passes a page near MaxInt64 wraps the product NEGATIVE, and PostgreSQL
//     answers a negative OFFSET with an error that surfaces as a raw 500.
//
// Both values are also what the HTTP layer clamps against (queryInt accepts any
// positive int64), so the guard belongs in the store it protects.

// maxCommandPageSize caps one page of command / LLM-record listings.
const maxCommandPageSize = 200

// maxCommandPage caps the page index so page*size cannot overflow an int.
const maxCommandPage = 1_000_000

// escapeLikeWildcards makes '%' and '_' ordinary characters in a LIKE pattern.
// The backslash is escaped first so it cannot become the escape character
// itself. Callers must pair it with `ESCAPE '\'` in the SQL.
func escapeLikeWildcards(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// clampCommandPaging normalizes a (page, size) pair for the offset-based
// listings. Size defaults to 50, is capped at maxCommandPageSize, and the page
// index is capped so page*size can never overflow. The returned offset is always
// non-negative and bounded — an int multiply of the two maxima would not be.
func clampCommandPaging(page, size int) (p, s, offset int) {
	s = size
	if s <= 0 {
		s = 50
	}
	if s > maxCommandPageSize {
		s = maxCommandPageSize
	}
	p = page
	if p < 0 {
		p = 0
	}
	if p > maxCommandPage {
		p = maxCommandPage
	}
	offset = p * s
	if offset < 0 {
		offset = maxCommandPage * maxCommandPageSize
	}
	return p, s, offset
}

// deliveryOffset computes the OFFSET for a count-then-page listing, clamped so
// the result is never negative and never past the end of the data.
func deliveryOffset(page, pageSize, total int) int {
	if pageSize <= 0 {
		pageSize = 50
	}
	if page < 1 {
		page = 1
	}
	lastPage := 1
	if total > 0 {
		lastPage = (total + pageSize - 1) / pageSize
	}
	if page > lastPage {
		page = lastPage + 1
	}
	offset := (page - 1) * pageSize
	if offset < 0 || offset > total {
		offset = total
	}
	return offset
}