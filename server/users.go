package server

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/crypto/bcrypt"
)

// Level 2 — user management. Every route under /api/users is admin-only: the
// role policy in roleAllows rejects operator and viewer before the handler is
// reached, and the handlers also require the admin role defensively.

var usernameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func validUsername(s string) bool { return usernameRE.MatchString(s) }

// dummyPasswordHash is compared against when a login names an unknown user, so
// that path takes about as long as a wrong password (no username enumeration
// by timing).
var dummyPasswordHash, _ = bcrypt.GenerateFromPassword([]byte("artex-dummy-password-for-timing"), bcrypt.DefaultCost)

const maxDisplayNameRunes = 120

func cleanDisplayName(s string) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) > maxDisplayNameRunes {
		s = string(r[:maxDisplayNameRunes])
	}
	return s
}

// requireAdmin is a defensive second check: the middleware already restricts
// /api/users* to admin, but the handler should not rely on a path-prefix rule
// alone.
func requireAdmin(w http.ResponseWriter, r *http.Request) (authUser, bool) {
	u, ok := authUserFrom(r)
	if !ok || u.Role != db.RoleAdmin {
		writeErr(w, http.StatusForbidden, "权限不足")
		return authUser{}, false
	}
	return u, true
}

func writeUserErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrUserNotFound):
		writeErr(w, http.StatusNotFound, "用户不存在")
	case errors.Is(err, db.ErrUserExists):
		writeErr(w, http.StatusConflict, "用户名已存在")
	case errors.Is(err, db.ErrLastAdmin):
		writeErr(w, http.StatusConflict, "至少需要保留一个启用的管理员")
	case errors.Is(err, db.ErrInvalidRole):
		writeErr(w, http.StatusBadRequest, "角色无效（admin/operator/viewer）")
	default:
		writeErr(w, http.StatusInternalServerError, "操作失败: "+err.Error())
	}
}

// GET /api/users — list accounts (never password hashes).
func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	if _, ok := requireAdmin(w, r); !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	users, err := pg.ListUsers()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取失败: "+err.Error())
		return
	}
	if users == nil {
		users = []*db.User{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

// POST /api/users — create an account {username, display_name, password, role}.
func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	if _, ok := requireAdmin(w, r); !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
		Role        string `json:"role"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	username := strings.TrimSpace(req.Username)
	if !validUsername(username) {
		writeErr(w, http.StatusBadRequest, "用户名格式无效（1-64 位，字母/数字/_.-，以字母或数字开头）")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	role := strings.TrimSpace(req.Role)
	if role == "" {
		role = db.RoleOperator
	}
	if !db.IsValidRole(role) {
		writeErr(w, http.StatusBadRequest, "角色无效（admin/operator/viewer）")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "密码加密失败")
		return
	}
	u, err := pg.CreateUser(username, cleanDisplayName(req.DisplayName), string(hash), role)
	if err != nil {
		writeUserErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, u)
}

// PATCH /api/users/{id} — change display_name / role / disabled.
func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	me, ok := requireAdmin(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "无效的 id")
		return
	}
	var req struct {
		DisplayName *string `json:"display_name"`
		Role        *string `json:"role"`
		Disabled    *bool   `json:"disabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if req.Role != nil {
		role := strings.TrimSpace(*req.Role)
		if !db.IsValidRole(role) {
			writeErr(w, http.StatusBadRequest, "角色无效（admin/operator/viewer）")
			return
		}
		*req.Role = role
	}
	if req.DisplayName != nil {
		clean := cleanDisplayName(*req.DisplayName)
		req.DisplayName = &clean
	}
	// An admin cannot disable their own account (avoids an accidental lockout;
	// the last-admin guard is the hard floor, this is the friendly one).
	if req.Disabled != nil && *req.Disabled {
		if target, err := pg.GetUserByID(id); err == nil && target != nil && strings.EqualFold(target.Username, me.Username) {
			writeErr(w, http.StatusBadRequest, "不能停用当前登录的账户")
			return
		}
	}
	u, err := pg.UpdateUser(id, db.UserPatch{DisplayName: req.DisplayName, Role: req.Role, Disabled: req.Disabled})
	if err != nil {
		writeUserErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, u)
}

// DELETE /api/users/{id} — remove an account. Cannot delete yourself or the
// last active admin.
func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	me, ok := requireAdmin(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "无效的 id")
		return
	}
	target, err := pg.GetUserByID(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取失败: "+err.Error())
		return
	}
	if target == nil {
		writeErr(w, http.StatusNotFound, "用户不存在")
		return
	}
	if strings.EqualFold(target.Username, me.Username) {
		writeErr(w, http.StatusBadRequest, "不能删除当前登录的账户")
		return
	}
	// Per-user task isolation: deleting an account must not orphan its tasks.
	// The admin transfers them first (POST /api/users/{id}/transfer-tasks) or
	// deletes the tasks themselves.
	owned, err := pg.CountTasksOwnedBy(target.Username)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取失败: "+err.Error())
		return
	}
	if owned > 0 {
		writeErr(w, http.StatusConflict, fmt.Sprintf("该用户名下仍有 %d 个任务，请先转移或删除这些任务", owned))
		return
	}
	if err := pg.DeleteUser(id); err != nil {
		writeUserErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// POST /api/users/{id}/transfer-tasks — move every task owned by this account
// to another account ({to: username}). Admin only; the way to preserve a
// leaving user's tasks before their account is deleted.
func (s *Server) transferUserTasks(w http.ResponseWriter, r *http.Request) {
	if _, ok := requireAdmin(w, r); !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "无效的 id")
		return
	}
	var req struct {
		To string `json:"to"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	toName := strings.TrimSpace(req.To)
	if !validUsername(toName) {
		writeErr(w, http.StatusBadRequest, "目标用户名无效")
		return
	}
	from, err := pg.GetUserByID(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取失败: "+err.Error())
		return
	}
	if from == nil {
		writeErr(w, http.StatusNotFound, "用户不存在")
		return
	}
	to, err := pg.GetUserByUsername(toName)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取失败: "+err.Error())
		return
	}
	if to == nil {
		writeErr(w, http.StatusNotFound, "目标用户不存在")
		return
	}
	if to.Disabled {
		writeErr(w, http.StatusBadRequest, "目标用户已停用")
		return
	}
	if strings.EqualFold(from.Username, to.Username) {
		writeErr(w, http.StatusBadRequest, "不能将任务转移给该用户本身")
		return
	}
	moved, err := pg.ReassignTaskOwnership(from.Username, to.Username)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "转移失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "moved": moved, "from": from.Username, "to": to.Username,
	})
}

// POST /api/users/{id}/set-password — admin resets another account's password.
func (s *Server) setUserPassword(w http.ResponseWriter, r *http.Request) {
	if _, ok := requireAdmin(w, r); !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "无效的 id")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "密码加密失败")
		return
	}
	if err := pg.SetUserPassword(id, string(hash)); err != nil {
		writeUserErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// POST /api/users/{id}/revoke-sessions — admin invalidates every token the
// account currently holds (token_version bump) without changing its
// password or role. The account can log in again immediately; stolen or
// stale sessions cannot.
func (s *Server) revokeUserSessions(w http.ResponseWriter, r *http.Request) {
	if _, ok := requireAdmin(w, r); !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "无效的 id")
		return
	}
	if _, err := pg.RevokeUserTokens(id); err != nil {
		writeUserErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
