package traffic

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// seedExchange inserts one recorded exchange (metadata + bodies) so the traffic
// tools can be exercised end to end. body is the response body; reqBlob/respBlob,
// when non-empty, are content-addressed blob hashes referenced by the row.
func seedExchange(t *testing.T, tf *Traffic, id, host, body, reqBlob, respBlob string) {
	t.Helper()
	url := "http://" + host + "/"
	if _, err := tf.DB().Exec(
		`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		 VALUES(?,1,?,'GET','/',?,200,'text/plain',?,?,'')`,
		id, host, url, len(body), len(body)); err != nil {
		t.Fatalf("seed exchange %s: %v", id, err)
	}
	var rb, ob any
	if reqBlob != "" {
		rb = reqBlob
	}
	if respBlob != "" {
		ob = respBlob
	}
	if _, err := tf.DB().Exec(
		`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body,req_blob,resp_blob)
		 VALUES(?,'GET / HTTP/1.1','HTTP/1.1 200 OK','',?,?,?)`,
		id, body, rb, ob); err != nil {
		t.Fatalf("seed bodies %s: %v", id, err)
	}
}

func callTrafficTool(t *testing.T, tools []actool.CoreTool, name string, ctx context.Context, in map[string]any) (string, bool) {
	t.Helper()
	var tool actool.CoreTool
	for _, x := range tools {
		if x.Name() == name {
			tool = x
			break
		}
	}
	if tool == nil {
		t.Fatalf("missing tool %s", name)
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	r, err := tool.Call(ctx, raw, nil)
	if err != nil {
		t.Fatalf("%s call error: %v", name, err)
	}
	return r.Flatten(), r.IsError
}

// TestCrossTaskTrafficConfidentiality proves that a task cannot read another
// task's raw request/response, blob, or search results through the exposed
// traffic tools, and that the denials are uniform (no foreign content leaks into
// the error text). It also proves per-call context isolation under concurrency.
func TestCrossTaskTrafficConfidentiality(t *testing.T) {
	tf, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()

	seedExchange(t, tf, "owned", "a.local", "SECRET-OWNED-BODY", "ownedblob", "")
	seedExchange(t, tf, "foreign", "a.local", "SECRET-FOREIGN-BODY", "foreignblob", "")

	tf.SetRawReadAuthz(true)
	// Task "1" owns only exchange "owned"; task "2" owns nothing.
	tf.SetOwnershipVerifier(func(_ context.Context, taskID, id string) (bool, error) {
		return taskID == "1" && id == "owned", nil
	})

	tools := tf.Tools()
	ctxOwned := WithTaskContext(context.Background(), "1")
	ctxOther := WithTaskContext(context.Background(), "2")
	ctxNoTask := context.Background()

	// --- traffic_get: raw content is task-scoped ---
	if got, isErr := callTrafficTool(t, tools, "traffic_get", ctxOwned, map[string]any{"id": "owned"}); isErr || !strings.Contains(got, "SECRET-OWNED-BODY") {
		t.Fatalf("owner could not read own packet: err=%v %q", isErr, got)
	}
	if got, isErr := callTrafficTool(t, tools, "traffic_get", ctxOwned, map[string]any{"id": "foreign"}); !isErr || strings.Contains(got, "SECRET-FOREIGN-BODY") {
		t.Fatalf("foreign raw read not denied or leaked: err=%v %q", isErr, got)
	}
	if got, isErr := callTrafficTool(t, tools, "traffic_get", ctxOther, map[string]any{"id": "owned"}); !isErr || strings.Contains(got, "SECRET-OWNED-BODY") {
		t.Fatalf("cross-task raw read not denied or leaked: err=%v %q", isErr, got)
	}
	if _, isErr := callTrafficTool(t, tools, "traffic_get", ctxOwned, map[string]any{"id": "does-not-exist"}); !isErr {
		t.Fatal("unknown id must be denied uniformly")
	}
	if _, isErr := callTrafficTool(t, tools, "traffic_get", ctxNoTask, map[string]any{"id": "owned"}); !isErr {
		t.Fatal("missing trusted task must fail closed")
	}

	// --- traffic_search: results are filtered to the task's owned set ---
	if got, isErr := callTrafficTool(t, tools, "traffic_search", ctxOwned, map[string]any{"host": "a.local"}); isErr || !strings.Contains(got, `"owned"`) || strings.Contains(got, `"foreign"`) {
		t.Fatalf("search did not isolate to owned rows: err=%v %q", isErr, got)
	}
	if got, isErr := callTrafficTool(t, tools, "traffic_search", ctxOther, map[string]any{"host": "a.local"}); isErr || strings.Contains(got, `"owned"`) || strings.Contains(got, `"foreign"`) {
		t.Fatalf("search leaked another task's rows: err=%v %q", isErr, got)
	}
	if _, isErr := callTrafficTool(t, tools, "traffic_search", ctxNoTask, map[string]any{"host": "a.local"}); !isErr {
		t.Fatal("search without trusted task must fail closed")
	}

	// --- traffic_blob: hash resolved to exchanges, then task-scoped ---
	if err := tf.blobReadAuthorized(ctxOwned, "ownedblob"); err != nil {
		t.Fatalf("owner blob denied: %v", err)
	}
	if err := tf.blobReadAuthorized(ctxOwned, "foreignblob"); err != ErrTrafficNotAuthorized {
		t.Fatalf("foreign blob not denied: %v", err)
	}
	if err := tf.blobReadAuthorized(ctxOther, "ownedblob"); err != ErrTrafficNotAuthorized {
		t.Fatalf("cross-task blob not denied: %v", err)
	}
	if err := tf.blobReadAuthorized(ctxOwned, "unknownblob"); err != ErrTrafficNotAuthorized {
		t.Fatalf("unknown blob not denied: %v", err)
	}

	// --- concurrency: per-call context isolation (no shared current-task) ---
	var getTool actool.CoreTool
	for _, x := range tools {
		if x.Name() == "traffic_get" {
			getTool = x
			break
		}
	}
	const workers = 48
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx := ctxOwned
			id := "owned"
			wantAllowed := true
			switch i % 3 {
			case 1:
				id = "foreign" // same task, foreign id
				wantAllowed = false
			case 2:
				ctx = ctxOther // different task, owned id
				wantAllowed = false
			}
			raw, _ := json.Marshal(map[string]any{"id": id})
			r, err := getTool.Call(ctx, raw, nil)
			if err != nil {
				t.Errorf("worker %d: call error: %v", i, err)
				return
			}
			if allowed := !r.IsError; allowed != wantAllowed {
				t.Errorf("worker %d: allowed=%v want %v (id=%s)", i, allowed, wantAllowed, id)
			}
		}(i)
	}
	wg.Wait()
}

// TestOperatorGlobalRawReadsUnaffected verifies that the explicit operator path
// (rawReadAuthz off) is not accidentally scoped: with authorization disabled,
// every exchange remains readable regardless of task context, which is the
// documented operator-global contract.
func TestOperatorGlobalRawReadsUnaffected(t *testing.T) {
	tf, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()
	seedExchange(t, tf, "any", "op.local", "OPERATOR-BODY", "", "")
	// rawReadAuthz defaults to false.
	if got, isErr := callTrafficTool(t, tf.Tools(), "traffic_get", context.Background(), map[string]any{"id": "any"}); isErr || !strings.Contains(got, "OPERATOR-BODY") {
		t.Fatalf("operator global read should be allowed: err=%v %q", isErr, got)
	}
	if err := tf.blobReadAuthorized(context.Background(), ""); err != nil {
		t.Fatalf("operator blob gate must be a no-op: %v", err)
	}
}
