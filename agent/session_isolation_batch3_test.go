package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Batch 3: target-session state (cookie jar + pinned headers) is per run.
// Two tasks against the same target must not inherit each other's identity,
// while the same task keeps login-once continuity.
func TestTargetSessionIsolatedPerTask(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "task-a-cookie", Path: "/"})
			fmt.Fprint(w, "ok")
		case "/whoami":
			cookie := ""
			if c, err := r.Cookie("sid"); err == nil {
				cookie = c.Value
			}
			fmt.Fprintf(w, "cookie=%s auth=%s", cookie, r.Header.Get("Authorization"))
		}
	}))
	defer srv.Close()

	host := hostOf(srv.URL)
	scope := []db.TaskScope{{Kind: "ip", Net: host + "/32"}}
	const taskA, taskB = int64(910001), int64(910002)
	SetTaskScopeForTask(taskA, scope)
	SetTaskScopeForTask(taskB, scope)
	t.Cleanup(func() {
		ClearTaskScopeForTask(taskA)
		ClearTaskScopeForTask(taskB)
		ClearTargetSessionForChat("conv-910003")
	})

	ctxA := WithRunInfo(context.Background(), RunInfo{TaskID: taskA})
	ctxB := WithRunInfo(context.Background(), RunInfo{TaskID: taskB})
	ctxChat := WithRunInfo(context.Background(), RunInfo{SessionID: "conv-910003"})
	// Chat runs resolve scope via the legacy key; seed it too, restore after.
	SetTaskScope(scope)
	t.Cleanup(ClearTaskScope)

	whoami := func(ctx context.Context) string {
		t.Helper()
		res, err := doHTTP(ctx, httpCall{Method: "GET", URL: srv.URL + "/whoami"})
		if err != nil {
			t.Fatalf("whoami: %v", err)
		}
		return string(res.Body)
	}

	// Task A logs in (cookie) and pins an Authorization header.
	if _, err := doHTTP(ctxA, httpCall{Method: "POST", URL: srv.URL + "/login"}); err != nil {
		t.Fatalf("login: %v", err)
	}
	setSessionHeaders(ctxA, sessionKey(srv.URL), map[string]string{"Authorization": "Bearer task-a-token"})

	// Same task: continuity — cookie and pinned header both replay.
	if got := whoami(ctxA); !strings.Contains(got, "cookie=task-a-cookie") || !strings.Contains(got, "auth=Bearer task-a-token") {
		t.Fatalf("task A lost its own session: %s", got)
	}
	// Task B: neither the cookie nor the pinned header may leak across.
	if got := whoami(ctxB); strings.Contains(got, "task-a-cookie") || strings.Contains(got, "task-a-token") {
		t.Fatalf("task B inherited task A's session: %s", got)
	}
	// A chat conversation is its own bucket too.
	if got := whoami(ctxChat); strings.Contains(got, "task-a-cookie") || strings.Contains(got, "task-a-token") {
		t.Fatalf("chat inherited task A's session: %s", got)
	}
	// Session listing is scoped to the caller.
	if names := allSessionHostNames(ctxB); len(names) != 0 {
		t.Fatalf("task B sees task A's pinned hosts: %v", names)
	}
	if names := allSessionHostNames(ctxA); len(names) != 1 {
		t.Fatalf("task A pinned hosts = %v, want 1 host", names)
	}

	// Clearing task A's scope (task done) drops its session with it.
	ClearTaskScopeForTask(taskA)
	SetTaskScopeForTask(taskA, scope)
	if got := whoami(ctxA); strings.Contains(got, "task-a-cookie") || strings.Contains(got, "task-a-token") {
		t.Fatalf("task A session survived scope clear: %s", got)
	}
}
