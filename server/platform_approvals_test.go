package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// fakeApprovalStore mirrors the DB store's semantics in memory: expiry on
// read, atomic claim (pending + unexpired only), finish only from approved.
type fakeApprovalStore struct {
	mu   sync.Mutex
	rows map[int64]*db.PlatformApproval
	next int64
	now  func() time.Time
}

func newFakeApprovalStore() *fakeApprovalStore {
	return &fakeApprovalStore{rows: map[int64]*db.PlatformApproval{}, now: time.Now}
}

func (f *fakeApprovalStore) expireLocked() {
	for _, a := range f.rows {
		if a.Status == "pending" && !a.ExpiresAt.After(f.now()) {
			a.Status = "expired"
		}
	}
}

func (f *fakeApprovalStore) CreatePlatformApproval(_ context.Context, tool, owner string, params json.RawMessage, expiresAt time.Time) (db.PlatformApproval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	a := &db.PlatformApproval{ID: f.next, Tool: tool, Owner: owner, Params: params,
		Status: "pending", CreatedAt: f.now(), ExpiresAt: expiresAt}
	f.rows[a.ID] = a
	return *a, nil
}

func (f *fakeApprovalStore) ListPlatformApprovals(_ context.Context, owner, status string, _ int) ([]db.PlatformApproval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expireLocked()
	out := []db.PlatformApproval{}
	for _, a := range f.rows {
		if owner != "" && a.Owner != owner {
			continue
		}
		if status != "" && a.Status != status {
			continue
		}
		out = append(out, *a)
	}
	return out, nil
}

func (f *fakeApprovalStore) GetPlatformApproval(_ context.Context, id int64) (db.PlatformApproval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expireLocked()
	a, ok := f.rows[id]
	if !ok {
		return db.PlatformApproval{}, sql.ErrNoRows
	}
	return *a, nil
}

func (f *fakeApprovalStore) CountPendingPlatformApprovals(_ context.Context, owner string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expireLocked()
	n := 0
	for _, a := range f.rows {
		if a.Owner == owner && a.Status == "pending" {
			n++
		}
	}
	return n, nil
}

func (f *fakeApprovalStore) ClaimPlatformApproval(_ context.Context, id int64, approve bool, decidedBy string) (db.PlatformApproval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expireLocked()
	a, ok := f.rows[id]
	if !ok {
		return db.PlatformApproval{}, sql.ErrNoRows
	}
	if a.Status != "pending" {
		return db.PlatformApproval{}, db.ErrApprovalNotPending
	}
	if approve {
		a.Status = "approved"
	} else {
		a.Status = "rejected"
	}
	a.DecidedBy = decidedBy
	now := f.now()
	a.DecidedAt = &now
	return *a, nil
}

func (f *fakeApprovalStore) FinishPlatformApproval(_ context.Context, id int64, status, result string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.rows[id]
	if !ok || a.Status != "approved" {
		return db.ErrApprovalNotPending
	}
	a.Status = status
	a.Result = result
	now := f.now()
	a.ExecutedAt = &now
	return nil
}

func approvalRequest(method, path string, u authUser, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	return r.WithContext(withAuthUser(r.Context(), u))
}

func decideReq(s *Server, u authUser, id int64, approve bool) *httptest.ResponseRecorder {
	body := `{"approve":false}`
	if approve {
		body = `{"approve":true}`
	}
	r := approvalRequest(http.MethodPost, "/api/platform-approvals/"+strconv.FormatInt(id, 10)+"/decide", u, body)
	r.SetPathValue("id", strconv.FormatInt(id, 10))
	w := httptest.NewRecorder()
	s.platformApprovalsDecide(w, r)
	return w
}

// With the opt-in on and no auto-approve, a platform call queues instead
// of executing; admin approval executes the original params.
func TestPlatformApprovalQueueLifecycle(t *testing.T) {
	t.Setenv(envAllowPlatformTools, "1")
	t.Setenv(envPlatformAutoApprove, "")
	dir := t.TempDir()
	store := newFakeApprovalStore()
	s := &Server{skillDir: dir, platformApprovals: store}

	in, _ := json.Marshal(map[string]any{"name": "queued-skill", "description": "does Y"})
	res, err := s.toolCreateSkill().Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("create_skill queue: err=%v result=%+v", err, res)
	}
	if _, err := os.Stat(filepath.Join(dir, "queued-skill")); !os.IsNotExist(err) {
		t.Fatalf("skill executed before approval: %v", err)
	}
	rows, _ := store.ListPlatformApprovals(context.Background(), "", "pending", 10)
	if len(rows) != 1 || rows[0].Tool != "create_skill" {
		t.Fatalf("pending rows: %+v", rows)
	}
	id := rows[0].ID

	// Operator cannot approve (MCP-management grade), even as requester.
	if w := decideReq(s, authUser{Username: "op", Role: db.RoleOperator}, id, true); w.Code != http.StatusForbidden && w.Code != http.StatusNotFound {
		t.Fatalf("operator approve: %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "queued-skill")); !os.IsNotExist(err) {
		t.Fatal("skill executed after operator approve attempt")
	}

	// Admin approval executes with the stored params.
	w := decideReq(s, authUser{Username: "root", Role: db.RoleAdmin}, id, true)
	if w.Code != http.StatusOK {
		t.Fatalf("admin approve: %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "queued-skill", "SKILL.md")); err != nil {
		t.Fatalf("skill not executed after approval: %v", err)
	}
	got, _ := store.GetPlatformApproval(context.Background(), id)
	if got.Status != "executed" || got.DecidedBy != "root" {
		t.Fatalf("final row: %+v", got)
	}
	// Second decide is a conflict, not a re-execution.
	if w := decideReq(s, authUser{Username: "root", Role: db.RoleAdmin}, id, true); w.Code != http.StatusConflict {
		t.Fatalf("double decide: %d %s", w.Code, w.Body.String())
	}
}

// Reject path: owner cancels own request; nothing executes. Other
// accounts cannot see or decide it (404, no existence leak).
func TestPlatformApprovalRejectAndOwnerIsolation(t *testing.T) {
	t.Setenv(envAllowPlatformTools, "1")
	t.Setenv(envPlatformAutoApprove, "")
	dir := t.TempDir()
	store := newFakeApprovalStore()
	s := &Server{skillDir: dir, platformApprovals: store}
	a, err := store.CreatePlatformApproval(context.Background(), "create_skill", "alice",
		json.RawMessage(`{"name":"alice-skill","description":"x"}`), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// Bob (operator) cannot see it.
	r := approvalRequest(http.MethodGet, "/api/platform-approvals/1", authUser{Username: "bob", Role: db.RoleOperator}, "")
	r.SetPathValue("id", strconv.FormatInt(a.ID, 10))
	w := httptest.NewRecorder()
	s.platformApprovalsGet(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("bob get alice approval: %d", w.Code)
	}
	// Bob cannot reject it either.
	if w := decideReq(s, authUser{Username: "bob", Role: db.RoleOperator}, a.ID, false); w.Code != http.StatusNotFound {
		t.Fatalf("bob reject alice approval: %d", w.Code)
	}
	// Alice (owner, operator) cancels her own.
	if w := decideReq(s, authUser{Username: "alice", Role: db.RoleOperator}, a.ID, false); w.Code != http.StatusOK {
		t.Fatalf("alice cancel own: %d %s", w.Code, w.Body.String())
	}
	got, _ := store.GetPlatformApproval(context.Background(), a.ID)
	if got.Status != "rejected" {
		t.Fatalf("status after cancel: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "alice-skill")); !os.IsNotExist(err) {
		t.Fatal("rejected skill executed")
	}
	// List isolation: bob sees none, admin sees it.
	r = approvalRequest(http.MethodGet, "/api/platform-approvals", authUser{Username: "bob", Role: db.RoleOperator}, "")
	w = httptest.NewRecorder()
	s.platformApprovalsList(w, r)
	if !strings.Contains(w.Body.String(), `"approvals":[]`) {
		t.Fatalf("bob list leaks: %s", w.Body.String())
	}
}

// Expired requests cannot be approved or executed.
func TestPlatformApprovalExpiry(t *testing.T) {
	t.Setenv(envAllowPlatformTools, "1")
	t.Setenv(envPlatformAutoApprove, "")
	dir := t.TempDir()
	store := newFakeApprovalStore()
	s := &Server{skillDir: dir, platformApprovals: store}
	a, _ := store.CreatePlatformApproval(context.Background(), "create_skill", "",
		json.RawMessage(`{"name":"old-skill","description":"x"}`), time.Now().Add(-time.Minute))
	if w := decideReq(s, authUser{Username: "root", Role: db.RoleAdmin}, a.ID, true); w.Code != http.StatusConflict {
		t.Fatalf("approve expired: %d %s", w.Code, w.Body.String())
	}
	got, _ := store.GetPlatformApproval(context.Background(), a.ID)
	if got.Status != "expired" {
		t.Fatalf("status: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "old-skill")); !os.IsNotExist(err) {
		t.Fatal("expired skill executed")
	}
}

// Re-validation at execution: params that were valid when queued but are
// invalid now (skill created meanwhile) fail instead of overwriting.
func TestPlatformApprovalRevalidation(t *testing.T) {
	t.Setenv(envAllowPlatformTools, "1")
	t.Setenv(envPlatformAutoApprove, "1") // create the skill directly first
	dir := t.TempDir()
	store := newFakeApprovalStore()
	s := &Server{skillDir: dir, platformApprovals: store}
	in, _ := json.Marshal(map[string]any{"name": "dup-skill", "description": "first"})
	if res, _ := s.toolCreateSkill().Call(context.Background(), in, nil); res.IsError {
		t.Fatalf("direct create: %+v", res)
	}
	a, _ := store.CreatePlatformApproval(context.Background(), "create_skill", "",
		json.RawMessage(`{"name":"dup-skill","description":"second"}`), time.Now().Add(time.Hour))
	w := decideReq(s, authUser{Username: "root", Role: db.RoleAdmin}, a.ID, true)
	if w.Code != http.StatusOK {
		t.Fatalf("approve dup: %d %s", w.Code, w.Body.String())
	}
	got, _ := store.GetPlatformApproval(context.Background(), a.ID)
	if got.Status != "failed" {
		t.Fatalf("re-validation should fail the execution: %+v", got)
	}
	md, _ := os.ReadFile(filepath.Join(dir, "dup-skill", "SKILL.md"))
	if !strings.Contains(string(md), "first") {
		t.Fatalf("existing skill overwritten:\n%s", md)
	}
}

// Approval refuses to execute if the operator turned the feature off
// after queueing; the request stays pending.
func TestPlatformApprovalFeatureOffAtDecide(t *testing.T) {
	t.Setenv(envAllowPlatformTools, "")
	dir := t.TempDir()
	store := newFakeApprovalStore()
	s := &Server{skillDir: dir, platformApprovals: store}
	a, _ := store.CreatePlatformApproval(context.Background(), "create_skill", "",
		json.RawMessage(`{"name":"off-skill","description":"x"}`), time.Now().Add(time.Hour))
	if w := decideReq(s, authUser{Username: "root", Role: db.RoleAdmin}, a.ID, true); w.Code != http.StatusConflict {
		t.Fatalf("approve with feature off: %d %s", w.Code, w.Body.String())
	}
	got, _ := store.GetPlatformApproval(context.Background(), a.ID)
	if got.Status != "pending" {
		t.Fatalf("status: %+v", got)
	}
}

// No queue available (no DB) fails closed instead of executing.
func TestPlatformApprovalNoStoreFailsClosed(t *testing.T) {
	t.Setenv(envAllowPlatformTools, "1")
	t.Setenv(envPlatformAutoApprove, "")
	dir := t.TempDir()
	s := &Server{skillDir: dir}
	in, _ := json.Marshal(map[string]any{"name": "nostore-skill", "description": "x"})
	res, _ := s.toolCreateSkill().Call(context.Background(), in, nil)
	if !res.IsError {
		t.Fatalf("expected refusal without queue: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(dir, "nostore-skill")); !os.IsNotExist(err) {
		t.Fatal("executed without queue")
	}
}

// Params masking: secrets never reach the browser view.
func TestMaskApprovalParams(t *testing.T) {
	raw := json.RawMessage(`{"name":"m","env":{"API_KEY":"sk-live-123"},"url":"https://user:pass@host/mcp","exec":{"headers":{"Authorization":"Bearer x"}},"args":["--token","abc"]}`)
	masked := string(maskApprovalParams(raw))
	for _, secret := range []string{"sk-live-123", "user:pass", "Bearer x", "abc"} {
		if strings.Contains(masked, secret) {
			t.Fatalf("masked params leak %q: %s", secret, masked)
		}
	}
	if !strings.Contains(masked, `"name":"m"`) || !strings.Contains(masked, "host/mcp") {
		t.Fatalf("masked params lost structure: %s", masked)
	}
}

func TestPlatformApprovalTTLClamp(t *testing.T) {
	t.Setenv(envPlatformApprovalTTL, "")
	if platformApprovalTTL() != 24*time.Hour {
		t.Fatalf("default TTL %v", platformApprovalTTL())
	}
	t.Setenv(envPlatformApprovalTTL, "99999")
	if platformApprovalTTL() != 7*24*time.Hour {
		t.Fatalf("clamped TTL %v", platformApprovalTTL())
	}
	t.Setenv(envPlatformApprovalTTL, "garbage")
	if platformApprovalTTL() != 24*time.Hour {
		t.Fatalf("malformed TTL %v", platformApprovalTTL())
	}
}
