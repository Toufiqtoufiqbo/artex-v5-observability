package server

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// Workspace file manager — browse / view / edit / download / upload / delete the
// shared work dir (s.m.dir), where all agents write their artifacts. Every path is
// confined to the work dir root (traversal via ".." is neutralised). All routes sit
// behind requireAuth (see Handler()).
//
// Owner isolation: the work dir mixes every account's artifacts, so a
// non-admin actor may only reach tasks/<own task id>/... and
// sessions/<own conversation id>/... (listings of the root and of those two
// collections are filtered to the caller's own entries). Everything else —
// drafts, archives, egress-audit.jsonl, loose files — is admin-only.
// Admins and actor-less (legacy single-user/no-accounts) requests keep full
// access, mirroring taskOwnershipMiddleware.

const (
	maxWorkspaceRead   = 2 << 20   // 2 MiB: files bigger than this aren't inlined for view/edit (download instead)
	maxWorkspaceUpload = 512 << 20 // 512 MiB per upload request
)

// wsResolve maps a user-supplied relative path to an absolute path INSIDE the work
// dir. It returns ok=false if the path would escape the root. Explicit ".."
// components are rejected outright (under either separator) instead of being
// collapsed back into the workspace: a request for "../x" is a traversal attempt,
// not a request for "<root>/x". Remaining paths are cleaned on a rooted copy so
// nothing can climb above the root; symlinks are then resolved so a link pointing
// outside the workspace cannot escape either.
//
// Residual filesystem limits (documented, not solved): validation returns a
// path string and the caller opens it later, so a local attacker able to swap a
// component for a symlink in between retains a TOCTOU window; hard links are not
// detectable by path containment at all. Both require access to the host
// filesystem beyond the authenticated API boundary.
func (s *Server) wsResolve(rel string) (string, bool) {
	base := filepath.Clean(s.m.dir)
	rel = strings.TrimSpace(rel)
	if wsHasDotDot(rel) {
		return "", false
	}
	rel = strings.TrimPrefix(rel, "/")
	clean := filepath.Clean("/" + rel) // e.g. "/a/../../etc" → "/etc" (still rooted at "/")
	abs := filepath.Clean(filepath.Join(base, clean))
	if !wsWithinBase(abs, base) {
		return "", false
	}
	realBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		realBase = base
	}
	realAbs, ok := evalDeepestExisting(abs)
	if !ok || !wsWithinBase(realAbs, realBase) {
		return "", false
	}
	return abs, true
}

// wsHasDotDot reports whether rel contains an explicit ".." component under
// either separator ("/" or "\"). Clients on Windows may send backslashes, so a
// POSIX-only check would miss "..\\..\\x". It is intentionally component-based:
// "..." or "a..b" are ordinary names, not traversal.
func wsHasDotDot(rel string) bool {
	for _, part := range strings.FieldsFunc(rel, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return true
		}
	}
	return false
}

// wsWithinBase reports whether p is base or lives under it. Windows paths are
// compared case-insensitively because the filesystem is.
func wsWithinBase(p, base string) bool {
	if p == base {
		return true
	}
	if runtime.GOOS == "windows" {
		lp, lb := strings.ToLower(p), strings.ToLower(base)
		return strings.HasPrefix(lp, lb+string(os.PathSeparator))
	}
	return strings.HasPrefix(p, base+string(os.PathSeparator))
}

// evalDeepestExisting resolves symlinks on the longest existing prefix of abs and
// re-appends the still-missing remainder lexically (write/mkdir targets may not
// exist yet). Returns ok=false if no component resolves.
func evalDeepestExisting(abs string) (string, bool) {
	cur, rest := abs, ""
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			if rest == "" {
				return resolved, true
			}
			return filepath.Clean(filepath.Join(resolved, rest)), true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", false
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

// wsRel renders an absolute path back as a workspace-relative path (forward slashes).
func (s *Server) wsRel(abs string) string {
	base := filepath.Clean(s.m.dir)
	rel, err := filepath.Rel(base, abs)
	if err != nil || rel == "." {
		return ""
	}
	return filepath.ToSlash(rel)
}

// wsSegments splits a workspace-relative path into clean segments (both
// separators, no empties, no "."), for ownership classification. ".." is
// rejected earlier by wsResolve; it is dropped here only defensively.
func wsSegments(rel string) []string {
	parts := strings.FieldsFunc(strings.TrimSpace(rel), func(r rune) bool { return r == '/' || r == '\\' })
	out := parts[:0]
	for _, part := range parts {
		if part == "." || part == ".." {
			continue
		}
		out = append(out, part)
	}
	return out
}

// authorizeWorkspacePath enforces owner isolation for one workspace path. It
// writes 403/503 and returns false when the caller may not proceed. write=true
// additionally refuses mutations of the collection roots themselves (the
// workspace root, tasks/, sessions/, and a task/session directory itself —
// deleting a whole task dir bypasses the task deletion flow).
func (s *Server) authorizeWorkspacePath(w http.ResponseWriter, r *http.Request, rel string, write bool) bool {
	return s.authorizeWorkspacePathDepth(w, r, rel, write, 0)
}

func (s *Server) authorizeWorkspacePathDepth(w http.ResponseWriter, r *http.Request, rel string, write bool, depth int) bool {
	u, ok := authUserFrom(r)
	if !ok || u.Role == db.RoleAdmin {
		return true
	}
	// A symlink inside the caller's own task/session dir must not become a
	// bridge into another account's tree: classify the symlink-resolved
	// target as well as the requested path.
	if depth == 0 {
		if abs, ok := s.wsResolve(rel); ok {
			if realAbs, ok := evalDeepestExisting(abs); ok {
				base := filepath.Clean(s.m.dir)
				realBase, err := filepath.EvalSymlinks(base)
				if err != nil {
					realBase = base
				}
				if realRel, err := filepath.Rel(realBase, realAbs); err == nil && realRel != "." {
					reqSegs, realSegs := wsSegments(rel), wsSegments(filepath.ToSlash(realRel))
					same := len(reqSegs) >= 2 && len(realSegs) >= 2 && reqSegs[0] == realSegs[0] && reqSegs[1] == realSegs[1]
					if !same && !s.authorizeWorkspacePathDepth(w, r, filepath.ToSlash(realRel), write, 1) {
						return false
					}
				}
			}
		}
	}
	segs := wsSegments(rel)
	deny := func() bool {
		writeErr(w, http.StatusForbidden, "无权访问该工作区路径")
		return false
	}
	if len(segs) == 0 {
		// Root listing is allowed (filtered in wsList); root writes are not.
		if write {
			return deny()
		}
		return true
	}
	switch segs[0] {
	case "tasks", "sessions":
		if len(segs) == 1 {
			if write {
				return deny()
			}
			return true // collection listing, filtered in wsList
		}
		if write && len(segs) == 2 && r.Method == http.MethodDelete {
			return deny()
		}
		id, err := strconv.ParseInt(segs[1], 10, 64)
		if err != nil || id <= 0 {
			return deny()
		}
		if segs[0] == "tasks" {
			return s.authorizeTaskAccess(w, r, segs[1])
		}
		if s.m == nil || s.m.pg == nil {
			writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
			return false
		}
		owners, err := s.m.pg.GetConversationOwners([]int64{id})
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
			return false
		}
		owner, found := owners[id]
		if !found || !taskVisibleTo(u, owner) {
			return deny()
		}
		return true
	default:
		return deny()
	}
}

// wsListFilter drops entries the caller may not see from a root/tasks/
// sessions listing. Admins and actor-less requests see everything. It writes
// 503 and returns ok=false when ownership cannot be resolved (fail closed).
func (s *Server) wsListFilter(w http.ResponseWriter, r *http.Request, rel string, out []wsEntry) ([]wsEntry, bool) {
	u, ok := authUserFrom(r)
	if !ok || u.Role == db.RoleAdmin {
		return out, true
	}
	segs := wsSegments(rel)
	keep := func(name string) bool { return false }
	switch {
	case len(segs) == 0:
		keep = func(name string) bool { return name == "tasks" || name == "sessions" }
	case len(segs) == 1 && segs[0] == "tasks":
		if s.m == nil || s.m.pg == nil {
			writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
			return nil, false
		}
		ids, err := s.m.pg.TaskIDsOwnedBy(u.Username)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
			return nil, false
		}
		owned := make(map[string]bool, len(ids))
		for _, id := range ids {
			owned[strconv.FormatInt(id, 10)] = true
		}
		keep = func(name string) bool { return owned[name] }
	case len(segs) == 1 && segs[0] == "sessions":
		if s.m == nil || s.m.pg == nil {
			writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
			return nil, false
		}
		var ids []int64
		for _, e := range out {
			if id, err := strconv.ParseInt(e.Name, 10, 64); err == nil && id > 0 {
				ids = append(ids, id)
			}
		}
		owners, err := s.m.pg.GetConversationOwners(ids)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
			return nil, false
		}
		keep = func(name string) bool {
			id, err := strconv.ParseInt(name, 10, 64)
			if err != nil {
				return false
			}
			owner, found := owners[id]
			return found && taskVisibleTo(u, owner)
		}
	default:
		return out, true
	}
	filtered := out[:0]
	for _, e := range out {
		if keep(e.Name) {
			filtered = append(filtered, e)
		}
	}
	return filtered, true
}

type wsEntry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"` // unix millis
}

// GET /api/workspace/list?path=<rel>
func (s *Server) wsList(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeWorkspacePath(w, r, r.URL.Query().Get("path"), false) {
		return
	}
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	fi, err := os.Stat(abs)
	if err != nil {
		writeErr(w, 404, "路径不存在")
		return
	}
	if !fi.IsDir() {
		writeErr(w, 400, "不是目录")
		return
	}
	ents, err := os.ReadDir(abs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]wsEntry, 0, len(ents))
	for _, e := range ents {
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, wsEntry{
			Name:  e.Name(),
			Path:  s.wsRel(filepath.Join(abs, e.Name())),
			Dir:   e.IsDir(),
			Size:  info.Size(),
			MTime: info.ModTime().UnixMilli(),
		})
	}
	out, ok = s.wsListFilter(w, r, r.URL.Query().Get("path"), out)
	if !ok {
		return
	}
	// 目录在前，各自按名称排序。
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "entries": out})
}

// GET /api/workspace/read?path=<rel> — inline text for view/edit. Binary or oversize
// files return {binary:true}/{too_large:true} with no content (use download instead).
func (s *Server) wsRead(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeWorkspacePath(w, r, r.URL.Query().Get("path"), false) {
		return
	}
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	fi, err := os.Stat(abs)
	if err != nil {
		writeErr(w, 404, "文件不存在")
		return
	}
	if fi.IsDir() {
		writeErr(w, 400, "是目录，不能作为文件读取")
		return
	}
	if fi.Size() > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "too_large": true, "binary": true})
		return
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "binary": true})
		return
	}
	writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "binary": false, "content": string(data)})
}

// POST /api/workspace/write  {path, content} — create/overwrite a text file.
func (s *Server) wsWrite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !s.authorizeWorkspacePath(w, r, req.Path, true) {
		return
	}
	abs, ok := s.wsResolve(req.Path)
	if !ok || abs == filepath.Clean(s.m.dir) {
		writeErr(w, 400, "非法路径")
		return
	}
	if fi, err := os.Stat(abs); err == nil && fi.IsDir() {
		writeErr(w, 400, "目标是目录")
		return
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := os.WriteFile(abs, []byte(req.Content), 0o644); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(abs)})
}

// POST /api/workspace/mkdir  {path}
func (s *Server) wsMkdir(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !s.authorizeWorkspacePath(w, r, req.Path, true) {
		return
	}
	abs, ok := s.wsResolve(req.Path)
	if !ok || abs == filepath.Clean(s.m.dir) {
		writeErr(w, 400, "非法路径")
		return
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(abs)})
}

// DELETE /api/workspace/delete?path=<rel> — removes a file or a directory tree
// (confined to the work dir; the root itself can't be deleted).
func (s *Server) wsDelete(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeWorkspacePath(w, r, r.URL.Query().Get("path"), true) {
		return
	}
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	if abs == filepath.Clean(s.m.dir) {
		writeErr(w, 400, "不能删除工作区根目录")
		return
	}
	if _, err := os.Stat(abs); err != nil {
		writeErr(w, 404, "路径不存在")
		return
	}
	if err := os.RemoveAll(abs); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/workspace/download?path=<rel> — stream a file as an attachment.
func (s *Server) wsDownload(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeWorkspacePath(w, r, r.URL.Query().Get("path"), false) {
		return
	}
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	fi, err := os.Stat(abs)
	if err != nil || fi.IsDir() {
		writeErr(w, 404, "文件不存在")
		return
	}
	name := filepath.Base(abs)
	// RFC 5987 filename* keeps non-ASCII names intact; plain filename is the fallback.
	w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(name)+"\"; filename*=UTF-8''"+url.PathEscape(name))
	http.ServeFile(w, r, abs)
}

// POST /api/workspace/upload?path=<dir> — multipart form field "file" (one or more).
func (s *Server) wsUpload(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeWorkspacePath(w, r, r.URL.Query().Get("path"), true) {
		return
	}
	dirAbs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	if fi, err := os.Stat(dirAbs); err != nil || !fi.IsDir() {
		writeErr(w, 400, "目标目录不存在")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkspaceUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "解析上传失败或超出大小限制："+err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "缺少上传文件(表单字段 file)")
		return
	}
	saved := 0
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename) // strip any path component
		if name == "" || name == "." || name == ".." {
			continue
		}
		destAbs, okd := s.wsResolve(filepath.Join(s.wsRel(dirAbs), name))
		if !okd {
			continue
		}
		if err := saveUpload(hdr, destAbs); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		saved++
	}
	writeJSON(w, 200, map[string]any{"uploaded": saved})
}

func saveUpload(hdr *multipart.FileHeader, dest string) error {
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, src)
	return err
}

// sanitizeFilename strips characters unsafe for a Content-Disposition filename token.
func sanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\"", "")
	name = strings.ReplaceAll(name, "\\", "")
	name = strings.ReplaceAll(name, "\n", "")
	name = strings.ReplaceAll(name, "\r", "")
	return name
}
