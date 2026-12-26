package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
)

// TestTokensUsageOwnershipHandler drives GET /api/tokens/usage (pgUsageStats)
// with an authenticated actor: the dashboard token view is owner scoped, so a
// non-admin only sees the spend of their own tasks and admins see the global
// view. The handler delegates to the owner-scoped db aggregates; this guards
// the wiring (ownerScope) end to end.
func TestTokensUsageOwnershipHandler(t *testing.T) {
	s, pg := withUsersDB(t)
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("EnsureLLMUsageTable: %v", err)
	}
	if _, err := pg.CreateFirstAdmin("root", "Root", bcryptOrFatal(t, "rootpass123")); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.CreateUser("alice", "Alice", bcryptOrFatal(t, "alicepass123"), pgdb.RoleOperator); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.CreateUser("bob", "Bob", bcryptOrFatal(t, "bobpass123"), pgdb.RoleViewer); err != nil {
		t.Fatal(err)
	}

	marker := fmt.Sprintf("tokusage%d", time.Now().UnixNano())
	var taskIDs []int64
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM llm_usage WHERE model LIKE $1`, marker+"%")
		for i := len(taskIDs) - 1; i >= 0; i-- {
			_ = pg.DeleteTask(taskIDs[i])
		}
	})
	newTask := func(desc, owner string) *pgdb.Task {
		t.Helper()
		tk, err := pg.CreateTaskWithOptions(desc, "goal", pgdb.TaskCreateOptions{OwnerUsername: owner})
		if err != nil {
			t.Fatalf("CreateTaskWithOptions(%s): %v", desc, err)
		}
		taskIDs = append(taskIDs, tk.ID)
		return tk
	}
	aliceTask := newTask("tokusage alice", "alice")
	bobTask := newTask("tokusage bob", "bob")

	profA := marker + "-pa"
	profB := marker + "-pb"
	profNone := marker + "-pn"
	insert := func(profile, taskRef string, in int) {
		t.Helper()
		u := &pgdb.LLMUsage{TaskID: taskRef, Worker: "worker", Model: marker + "-m",
			ProfileName: profile, InputTokens: in, OutputTokens: 1, Status: "ok"}
		if err := pg.InsertLLMUsage(u); err != nil {
			t.Fatalf("InsertLLMUsage: %v", err)
		}
	}
	insert(profA, itoa(aliceTask.ID), 10)
	insert(profB, itoa(bobTask.ID), 20)
	insert(profNone, "", 30)

	type profileRow struct {
		ProfileName string `json:"profile_name"`
		InputTokens int    `json:"input_tokens"`
	}
	type usageResp struct {
		ByProfile []profileRow `json:"by_profile"`
		Daily     []struct {
			ProfileName string `json:"profile_name"`
		} `json:"daily"`
	}
	hasProfile := func(resp usageResp, name string) (profileRow, bool) {
		for _, p := range resp.ByProfile {
			if p.ProfileName == name {
				return p, true
			}
		}
		return profileRow{}, false
	}

	asAlice := func() *http.Request {
		return findingsTestReq(http.MethodGet, "/api/tokens/usage", "", "alice", pgdb.RoleOperator)
	}
	asBob := func() *http.Request {
		return findingsTestReq(http.MethodGet, "/api/tokens/usage", "", "bob", pgdb.RoleViewer)
	}
	asAdmin := func() *http.Request {
		return findingsTestReq(http.MethodGet, "/api/tokens/usage", "", "root", pgdb.RoleAdmin)
	}

	// alice sees only her own profile.
	rec := httptest.NewRecorder()
	s.pgUsageStats(rec, asAlice())
	if rec.Code != http.StatusOK {
		t.Fatalf("alice usage: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var aliceResp usageResp
	if err := json.Unmarshal(rec.Body.Bytes(), &aliceResp); err != nil {
		t.Fatal(err)
	}
	if p, ok := hasProfile(aliceResp, profA); !ok || p.InputTokens != 10 {
		t.Fatalf("alice by_profile profA = %+v (found=%v)", p, ok)
	}
	if _, ok := hasProfile(aliceResp, profB); ok {
		t.Fatal("alice usage leaked bob's profile")
	}
	if _, ok := hasProfile(aliceResp, profNone); ok {
		t.Fatal("alice usage leaked the unattributed profile")
	}
	for _, b := range aliceResp.Daily {
		if b.ProfileName == profB || b.ProfileName == profNone {
			t.Fatalf("alice daily leaked %q", b.ProfileName)
		}
	}

	// bob sees only his own.
	rec = httptest.NewRecorder()
	s.pgUsageStats(rec, asBob())
	var bobResp usageResp
	if err := json.Unmarshal(rec.Body.Bytes(), &bobResp); err != nil {
		t.Fatal(err)
	}
	if p, ok := hasProfile(bobResp, profB); !ok || p.InputTokens != 20 {
		t.Fatalf("bob by_profile profB = %+v (found=%v)", p, ok)
	}
	if _, ok := hasProfile(bobResp, profA); ok {
		t.Fatal("bob usage leaked alice's profile")
	}

	// admin sees everything, including the unattributed row.
	rec = httptest.NewRecorder()
	s.pgUsageStats(rec, asAdmin())
	var adminResp usageResp
	if err := json.Unmarshal(rec.Body.Bytes(), &adminResp); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{profA, profB, profNone} {
		if _, ok := hasProfile(adminResp, name); !ok {
			t.Fatalf("admin usage missing %s", name)
		}
	}
	if p, _ := hasProfile(adminResp, profNone); p.InputTokens != 30 {
		t.Fatalf("admin by_profile profNone = %+v", p)
	}
}
