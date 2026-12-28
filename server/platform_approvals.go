package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Human approval queue for LLM platform tools (batch 6, the follow-up
// batch 2 left open). With ARTEX_ALLOW_PLATFORM_TOOLS=1 a mutating
// platform call no longer executes inline: it is queued in
// platform_tool_approvals (owner-scoped, expiring, audited) and runs only
// after an admin approves it via /api/platform-approvals, re-validating
// the original parameters through the tool's own checks at execution
// time. A prompt-injected agent can therefore at most *ask*.
//
// Trusted single-user setups keep the old immediate behavior with
// ARTEX_PLATFORM_TOOLS_AUTO_APPROVE=1 (documented opt-out). Without
// ARTEX_ALLOW_PLATFORM_TOOLS every call is still refused outright.
//
// Approve is admin-only on purpose: approving create_mcp/update_mcp is
// MCP management, which roleAllows already reserves for admins — an
// operator approving their own agent's request would bypass that. The
// owning account may view its requests and reject (cancel) them.

const (
	envPlatformAutoApprove = "ARTEX_PLATFORM_TOOLS_AUTO_APPROVE"
	envPlatformApprovalTTL = "ARTEX_PLATFORM_APPROVAL_TTL_HOURS"

	platformApprovalMaxParams  = 256 << 10 // stored verbatim; cap the row
	platformApprovalMaxPending = 50        // per owner, anti-spam
	platformApprovalResultMax  = 4096
)

func platformAutoApprove() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(envPlatformAutoApprove))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// platformApprovalTTL: default 24h, clamped to [1h, 7d]. A malformed value
// falls back to the default rather than silently disabling expiry.
func platformApprovalTTL() time.Duration {
	h := 24
	if v := strings.TrimSpace(os.Getenv(envPlatformApprovalTTL)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			h = n
		}
	}
	if h < 1 {
		h = 1
	}
	if h > 24*7 {
		h = 24 * 7
	}
	return time.Duration(h) * time.Hour
}

// platformApprovalStore is the queue persistence seam (db.DB in
// production, a fake in tests).
type platformApprovalStore interface {
	CreatePlatformApproval(ctx context.Context, tool, owner string, params json.RawMessage, expiresAt time.Time) (db.PlatformApproval, error)
	ListPlatformApprovals(ctx context.Context, owner, status string, limit int) ([]db.PlatformApproval, error)
	GetPlatformApproval(ctx context.Context, id int64) (db.PlatformApproval, error)
	CountPendingPlatformApprovals(ctx context.Context, owner string) (int, error)
	ClaimPlatformApproval(ctx context.Context, id int64, approve bool, decidedBy string) (db.PlatformApproval, error)
	FinishPlatformApproval(ctx context.Context, id int64, status, result string) error
}

func (s *Server) approvalStore() platformApprovalStore {
	if s.platformApprovals != nil {
		return s.platformApprovals
	}
	if s.m != nil && s.m.pg != nil {
		return s.m.pg
	}
	return nil
}

// platformToolExec is one platform tool's implementation, run only after
// the gate below (or on approval).
type platformToolExec func(ctx context.Context, in json.RawMessage) (actool.Result, error)

// platformToolExecutors maps tool name → implementation for the approval
// executor. Keep in sync with platformTools().
func (s *Server) platformToolExecutors() map[string]platformToolExec {
	return map[string]platformToolExec{
		"create_skill":          s.execCreateSkill,
		"update_skill_file":     s.execUpdateSkillFile,
		"create_custom_tool":    s.execCreateCustomTool,
		"update_custom_tool":    s.execUpdateCustomTool,
		"create_mcp":            s.execCreateMCP,
		"update_mcp":            s.execUpdateMCP,
		"delete_assets_by_host": s.execDeleteAssetsByHost,
	}
}

// platformToolRun wraps a platform tool implementation with the gate:
// opt-in check, then immediate execution (auto-approve opt-out) or queue
// for human approval. Every outcome is audit-logged.
func (s *Server) platformToolRun(name string, exec platformToolExec) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if !platformToolsAllowed() {
			s.auditPlatformTool(ctx, name, 403)
			return actool.Errorf(fmt.Sprintf("blocked: platform tool %s requires %s=1 (operator opt-in); create or edit skills, custom tools and MCP servers from the admin UI/API instead", name, envAllowPlatformTools)), nil
		}
		if platformAutoApprove() {
			s.auditPlatformTool(ctx, name, 200)
			return exec(ctx, in)
		}
		return s.enqueuePlatformApproval(ctx, name, in)
	}
}

func (s *Server) enqueuePlatformApproval(ctx context.Context, name string, in json.RawMessage) (actool.Result, error) {
	store := s.approvalStore()
	if store == nil {
		// Fail closed: no queue, no execution. Auto-approve is the
		// explicit way to run without one.
		s.auditPlatformTool(ctx, name, 503)
		return actool.Errorf("blocked: platform tool approval queue unavailable (database not connected); set " + envPlatformAutoApprove + "=1 only for a trusted single-user setup"), nil
	}
	if len(in) > platformApprovalMaxParams {
		s.auditPlatformTool(ctx, name, 413)
		return actool.Errorf(fmt.Sprintf("blocked: platform tool input exceeds %d bytes for the approval queue", platformApprovalMaxParams)), nil
	}
	if !json.Valid(in) {
		s.auditPlatformTool(ctx, name, 400)
		return actool.Errorf("blocked: platform tool input is not valid JSON"), nil
	}
	owner := s.platformToolOwner(ctx)
	qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if n, err := store.CountPendingPlatformApprovals(qctx, owner); err == nil && n >= platformApprovalMaxPending {
		s.auditPlatformTool(ctx, name, 429)
		return actool.Errorf(fmt.Sprintf("blocked: %d platform approvals already pending for this account; decide or let them expire first", n)), nil
	}
	expires := time.Now().Add(platformApprovalTTL())
	a, err := store.CreatePlatformApproval(qctx, name, owner, in, expires)
	if err != nil {
		s.auditPlatformTool(ctx, name, 500)
		return actool.Errorf("failed to queue platform approval: " + err.Error()), nil
	}
	s.auditPlatformTool(ctx, name, 202)
	return actool.Text(fmt.Sprintf("approval required: %s was NOT executed. Queued as platform approval #%d (expires %s). An admin must approve it via /api/platform-approvals/%d/decide before it runs; do not retry the call.",
		name, a.ID, expires.UTC().Format(time.RFC3339), a.ID)), nil
}

// ---- API ----

// maskedPlatformApproval is the browser-safe view: params can carry
// secrets (MCP env, custom-tool headers), so values under secret-looking
// keys are masked; the approver still sees the tool, owner, structure
// and non-secret values. Execution uses the stored raw params.
type maskedPlatformApproval struct {
	db.PlatformApproval
	Params json.RawMessage `json:"params"`
}

func maskApprovalParams(raw json.RawMessage) json.RawMessage {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return json.RawMessage(`{"_unparseable":true}`)
	}
	b, err := json.Marshal(maskSecretValues(v, ""))
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}

var approvalSecretKeyHints = []string{
	"secret", "token", "password", "passwd", "api_key", "apikey",
	"authorization", "credential", "private", "env", "headers", "args",
}

func maskSecretValues(v any, key string) any {
	lk := strings.ToLower(key)
	for _, hint := range approvalSecretKeyHints {
		if strings.Contains(lk, hint) {
			return "•••"
		}
	}
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = maskSecretValues(val, k)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = maskSecretValues(val, key)
		}
		return out
	case string:
		// URL userinfo (scheme://user:pass@host) is a credential.
		if i := strings.Index(t, "://"); i >= 0 {
			if at := strings.Index(t[i+3:], "@"); at >= 0 {
				return t[:i+3] + "•••@" + t[i+3+at+1:]
			}
		}
		return t
	default:
		return v
	}
}

func maskedApproval(a db.PlatformApproval) maskedPlatformApproval {
	return maskedPlatformApproval{PlatformApproval: a, Params: maskApprovalParams(a.Params)}
}

// canViewApproval: admins see all; other accounts only their own.
func canViewApproval(u authUser, a db.PlatformApproval) bool {
	return u.Role == db.RoleAdmin || (a.Owner != "" && a.Owner == u.Username)
}

// GET /api/platform-approvals?status=pending
func (s *Server) platformApprovalsList(w http.ResponseWriter, r *http.Request) {
	u, ok := authUserFrom(r)
	if !ok {
		writeErr(w, http.StatusForbidden, "权限不足")
		return
	}
	store := s.approvalStore()
	if store == nil {
		writeErr(w, http.StatusServiceUnavailable, "管理后台数据源(PostgreSQL)未连接")
		return
	}
	owner := u.Username
	if u.Role == db.RoleAdmin {
		owner = ""
	}
	rows, err := store.ListPlatformApprovals(r.Context(), owner, r.URL.Query().Get("status"), 200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取失败: "+err.Error())
		return
	}
	out := make([]maskedPlatformApproval, 0, len(rows))
	for _, a := range rows {
		out = append(out, maskedApproval(a))
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": out})
}

// GET /api/platform-approvals/{id}
func (s *Server) platformApprovalsGet(w http.ResponseWriter, r *http.Request) {
	u, ok := authUserFrom(r)
	if !ok {
		writeErr(w, http.StatusForbidden, "权限不足")
		return
	}
	store := s.approvalStore()
	if store == nil {
		writeErr(w, http.StatusServiceUnavailable, "管理后台数据源(PostgreSQL)未连接")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "id 无效")
		return
	}
	a, err := store.GetPlatformApproval(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "审批不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取失败: "+err.Error())
		return
	}
	if !canViewApproval(u, a) {
		// Same response as missing: do not leak other accounts' queue.
		writeErr(w, http.StatusNotFound, "审批不存在")
		return
	}
	writeJSON(w, http.StatusOK, maskedApproval(a))
}

// POST /api/platform-approvals/{id}/decide {"approve": true|false}
// Approve: admin only (see file comment). Reject: admin or owner (cancel).
// On approve the original params execute through the tool implementation,
// which re-validates them against current state.
func (s *Server) platformApprovalsDecide(w http.ResponseWriter, r *http.Request) {
	u, ok := authUserFrom(r)
	if !ok {
		writeErr(w, http.StatusForbidden, "权限不足")
		return
	}
	store := s.approvalStore()
	if store == nil {
		writeErr(w, http.StatusServiceUnavailable, "管理后台数据源(PostgreSQL)未连接")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "id 无效")
		return
	}
	var body struct {
		Approve *bool `json:"approve"`
	}
	if err := decode(r, &body); err != nil || body.Approve == nil {
		writeErr(w, http.StatusBadRequest, "需要 {\"approve\": true|false}")
		return
	}
	a, err := store.GetPlatformApproval(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "审批不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取失败: "+err.Error())
		return
	}
	if !canViewApproval(u, a) {
		writeErr(w, http.StatusNotFound, "审批不存在")
		return
	}
	if *body.Approve && u.Role != db.RoleAdmin {
		writeErr(w, http.StatusForbidden, "只有管理员可以批准平台工具请求")
		return
	}
	if *body.Approve && !platformToolsAllowed() {
		// Operator turned the feature off after queueing: do not execute,
		// leave the request pending until expiry or re-enable.
		writeErr(w, http.StatusConflict, envAllowPlatformTools+" 未启用，拒绝执行已排队请求")
		return
	}
	claimed, err := store.ClaimPlatformApproval(r.Context(), id, *body.Approve, u.Username)
	if errors.Is(err, db.ErrApprovalNotPending) {
		writeErr(w, http.StatusConflict, "审批已处理或已过期")
		return
	}
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "审批不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "操作失败: "+err.Error())
		return
	}
	if !*body.Approve {
		s.auditPlatformDecision(r.Context(), claimed, u, 403)
		writeJSON(w, http.StatusOK, maskedApproval(claimed))
		return
	}
	exec, known := s.platformToolExecutors()[claimed.Tool]
	if !known {
		_ = store.FinishPlatformApproval(r.Context(), id, "failed", "unknown platform tool: "+claimed.Tool)
		s.auditPlatformDecision(r.Context(), claimed, u, 500)
		writeErr(w, http.StatusInternalServerError, "未知平台工具: "+claimed.Tool)
		return
	}
	// Execute with a bounded, detached context: the decision is already
	// recorded; a client disconnect must not strand it half-run.
	ectx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 60*time.Second)
	defer cancel()
	res, execErr := exec(ectx, claimed.Params)
	status, result := "executed", approvalResultText(res)
	if execErr != nil {
		status, result = "failed", execErr.Error()
	} else if res.IsError {
		status = "failed"
	}
	if len(result) > platformApprovalResultMax {
		result = result[:platformApprovalResultMax]
	}
	if err := store.FinishPlatformApproval(r.Context(), id, status, result); err != nil {
		writeErr(w, http.StatusInternalServerError, "执行完成但记录结果失败: "+err.Error())
		return
	}
	auditStatus := 200
	if status == "failed" {
		auditStatus = 422
	}
	s.auditPlatformDecision(r.Context(), claimed, u, auditStatus)
	final, err := store.GetPlatformApproval(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": status, "result": result})
		return
	}
	writeJSON(w, http.StatusOK, maskedApproval(final))
}

func approvalResultText(res actool.Result) string {
	var parts []string
	for _, c := range res.Content {
		if c.Text != "" {
			parts = append(parts, c.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func (s *Server) auditPlatformDecision(ctx context.Context, a db.PlatformApproval, u authUser, status int) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = s.m.pg.InsertAudit(actx, db.AuditEntry{
		Actor:  sanitizeAuditField(u.Username, auditMaxActorRunes),
		Role:   u.Role,
		Method: "PLATFORM_APPROVAL",
		Path:   fmt.Sprintf("/platform-approvals/%d/%s", a.ID, a.Tool),
		Status: status,
	})
}
