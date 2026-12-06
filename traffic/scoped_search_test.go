package traffic

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

type searchEnvelope struct {
	Total   int `json:"total"`
	Page    int `json:"page"`
	Limit   int `json:"limit"`
	Results []struct {
		ID string `json:"id"`
	} `json:"results"`
}

func seedScopedExchange(t *testing.T, tf *Traffic, id, host string, ts int64, body string) {
	t.Helper()
	res, err := tf.DB().Exec(
		`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		 VALUES(?,?,?,'GET','/',?,200,'text/plain',?,?,'')`,
		id, ts, host, "http://"+host+"/", len(body), len(body))
	if err != nil {
		t.Fatalf("seed exchange %s: %v", id, err)
	}
	if tf.fts {
		rowid, err := res.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tf.DB().Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, "GET / HTTP/1.1\n"+body); err != nil {
			t.Fatalf("seed fts %s: %v", id, err)
		}
	}
	if _, err := tf.DB().Exec(
		`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body)
		 VALUES(?,'GET / HTTP/1.1','HTTP/1.1 200 OK','',?)`,
		id, body); err != nil {
		t.Fatalf("seed bodies %s: %v", id, err)
	}
}

// Gate A 1.4: the authorized id set is applied in SQL before COUNT/LIMIT/OFFSET,
// so pages are dense, stable and complete within the authorized set. A
// post-query filter would return only one row here because the newest global
// rows are unauthorized.
func TestTaskScopedSearchBeforePagination(t *testing.T) {
	tf, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()

	for i := 0; i < 12; i++ {
		id := "id-" + string(rune('a'+i))
		seedScopedExchange(t, tf, id, "a.local", int64(i+1), "row body")
	}
	allowed := []string{"id-b", "id-e", "id-h", "id-k"} // ts 2,5,8,11
	tf.SetRawReadAuthz(true)
	tf.SetScopedRead(func(_ context.Context, read func([]string) error) error {
		return read(allowed)
	})
	tf.SetOwnershipVerifier(func(context.Context, string, string) (bool, error) { return false, nil })
	tools := tf.Tools()
	ctx := WithTaskContext(context.Background(), "42")

	page := func(n int) searchEnvelope {
		t.Helper()
		got, isErr := callTrafficTool(t, tools, "traffic_search", ctx, map[string]any{
			"host": "a.local", "limit": 2, "page": n,
		})
		if isErr {
			t.Fatalf("page %d denied: %s", n, got)
		}
		var out searchEnvelope
		if err := json.Unmarshal([]byte(got), &out); err != nil {
			t.Fatalf("page %d is not JSON: %v (%q)", n, err, got)
		}
		return out
	}

	p0 := page(0)
	if p0.Total != len(allowed) || len(p0.Results) != 2 || p0.Results[0].ID != "id-k" || p0.Results[1].ID != "id-h" {
		t.Fatalf("page0=%+v, want total 4 and [id-k id-h]", p0)
	}
	p1 := page(1)
	if p1.Total != len(allowed) || len(p1.Results) != 2 || p1.Results[0].ID != "id-e" || p1.Results[1].ID != "id-b" {
		t.Fatalf("page1=%+v, want [id-e id-b]", p1)
	}
	// A page beyond the authorized set still reports the true total; it does not
	// fall through to unauthorized rows or claim there is no matching traffic.
	p2 := page(2)
	if p2.Total != len(allowed) || len(p2.Results) != 0 {
		t.Fatalf("page2=%+v, want total 4 and no rows", p2)
	}

	// Empty authorized set: no rows even though the host has matching exchanges,
	// and no error that would distinguish "not authorized" from "no traffic".
	tf.SetScopedRead(func(_ context.Context, read func([]string) error) error {
		return read([]string{})
	})
	got, isErr := callTrafficTool(t, tools, "traffic_search", ctx, map[string]any{"host": "a.local"})
	if isErr || !strings.Contains(got, "无匹配流量") {
		t.Fatalf("empty scope leaked or errored: err=%v %q", isErr, got)
	}

	// A missing trusted task / lease still fails closed.
	if _, isErr := callTrafficTool(t, tools, "traffic_search", context.Background(), map[string]any{"host": "a.local"}); !isErr {
		t.Fatal("search without a trusted task must fail closed")
	}
}

// Ties on ts are ordered by id DESC so a page boundary cannot duplicate or skip
// rows. Scope is still applied first.
func TestTaskScopedSearchStableTieOrder(t *testing.T) {
	tf, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()
	seedScopedExchange(t, tf, "tie-a", "tie.local", 100, "x")
	seedScopedExchange(t, tf, "tie-b", "tie.local", 100, "x")
	seedScopedExchange(t, tf, "tie-c", "tie.local", 100, "x")
	tf.SetRawReadAuthz(true)
	tf.SetScopedRead(func(_ context.Context, read func([]string) error) error {
		return read([]string{"tie-a", "tie-b", "tie-c"})
	})
	tools := tf.Tools()
	ctx := WithTaskContext(context.Background(), "7")
	seen := map[string]bool{}
	for page := 0; page < 3; page++ {
		got, isErr := callTrafficTool(t, tools, "traffic_search", ctx, map[string]any{
			"host": "tie.local", "limit": 1, "page": page,
		})
		if isErr {
			t.Fatalf("page %d: %s", page, got)
		}
		var out searchEnvelope
		if err := json.Unmarshal([]byte(got), &out); err != nil {
			t.Fatal(err)
		}
		if out.Total != 3 || len(out.Results) != 1 {
			t.Fatalf("page %d=%+v", page, out)
		}
		if seen[out.Results[0].ID] {
			t.Fatalf("id %s repeated across pages", out.Results[0].ID)
		}
		seen[out.Results[0].ID] = true
	}
	if !seen["tie-a"] || !seen["tie-b"] || !seen["tie-c"] {
		t.Fatalf("tie order dropped rows: %v", seen)
	}
}

// Body full-text search must be scoped too: an unauthorized row that contains
// the needle cannot make a page non-empty or move the total.
func TestTaskScopedSearchBodyFilterUsesScope(t *testing.T) {
	tf, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()
	if !tf.fts {
		t.Skip("FTS5 unavailable")
	}
	seedScopedExchange(t, tf, "mine-hit", "body.local", 1, "needle-here")
	seedScopedExchange(t, tf, "foreign-hit", "body.local", 2, "needle-here")
	tf.SetRawReadAuthz(true)
	tf.SetScopedRead(func(_ context.Context, read func([]string) error) error {
		return read([]string{"mine-hit"})
	})
	tools := tf.Tools()
	ctx := WithTaskContext(context.Background(), "8")
	got, isErr := callTrafficTool(t, tools, "traffic_search", ctx, map[string]any{
		"host": "body.local", "body_contains": "needle", "limit": 10,
	})
	if isErr {
		t.Fatalf("body search denied: %s", got)
	}
	var out searchEnvelope
	if err := json.Unmarshal([]byte(got), &out); err != nil {
		t.Fatal(err)
	}
	if out.Total != 1 || len(out.Results) != 1 || out.Results[0].ID != "mine-hit" {
		t.Fatalf("body search leaked or missed: %+v", out)
	}
}
