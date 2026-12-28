package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// 本文件实现自定义工具执行器(docs/自定义工具设计.md)。system=false 的 tools 行按
// kind 分派:command(渲染命令→复用 Bash 底层 run)、script(仅 Python;写临时文件、
// stdin=参数 JSON + env TOOL_*、用配置的解释器)、http(原生请求+可设代理)。这些工具
// 像流量/编排工具一样 seed 不需要(它们本就在 tools 表),经 hostTools 注入、按绑定过滤。

// ---------- 自定义工具 CRUD ----------

type customToolReq struct {
	Key         string          `json:"key"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"schema"`
	Agents      []string        `json:"agents"`
	Enabled     bool            `json:"enabled"`
	Kind        string          `json:"kind"` // command | script | http
	Exec        json.RawMessage `json:"exec"`
	Deferred    bool            `json:"deferred"`
}

var reToolKey = reAgentKey // 同 agent key 规则:小写字母开头 + 小写字母/数字/下划线

func (s *Server) pgCreateCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req customToolReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	req.Key = strings.TrimSpace(req.Key)
	if !reToolKey.MatchString(req.Key) {
		writeErr(w, 400, "key 需小写字母开头，仅含小写字母/数字/下划线")
		return
	}
	if req.Kind != "command" && req.Kind != "script" && req.Kind != "http" && req.Kind != "shell" {
		writeErr(w, 400, "kind 需为 command / script / http / shell")
		return
	}
	if req.Kind == "http" && !hasSchemaProps(req.Schema) {
		writeErr(w, 400, "http 工具必须提供参数 JSON Schema(不能留空)")
		return
	}
	if req.Kind == "command" {
		var ce commandExec
		if err := json.Unmarshal(req.Exec, &ce); err == nil {
			if err := validateCommandTemplate(ce.Command); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
	}
	// A mask sentinel is never a real credential: drop it on create.
	req.Exec = mergeMaskedToolExec(nil, req.Exec)
	if exist, _ := pg.GetTool(req.Key); exist != nil {
		writeErr(w, 409, "该 key 已存在(内置或自定义工具)")
		return
	}
	if err := pg.CreateCustomTool(&db.Tool{
		Key: req.Key, Description: req.Description, Schema: req.Schema, Agents: req.Agents,
		Enabled: req.Enabled, Kind: req.Kind, Exec: req.Exec, Deferred: req.Deferred,
	}); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"key": req.Key})
}

func (s *Server) pgUpdateCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := r.PathValue("key")
	existing, err := pg.GetTool(key)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if existing == nil || existing.System {
		writeErr(w, 400, "只能编辑自定义工具")
		return
	}
	var req customToolReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Kind != "command" && req.Kind != "script" && req.Kind != "http" && req.Kind != "shell" {
		writeErr(w, 400, "kind 需为 command / script / http / shell")
		return
	}
	if req.Kind == "http" && !hasSchemaProps(req.Schema) {
		writeErr(w, 400, "http 工具必须提供参数 JSON Schema(不能留空)")
		return
	}
	if req.Kind == "command" {
		var ce commandExec
		if err := json.Unmarshal(req.Exec, &ce); err == nil {
			if err := validateCommandTemplate(ce.Command); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
	}
	// The edit form round-trips masked header values; restore the stored
	// secrets instead of overwriting them with the sentinel.
	req.Exec = mergeMaskedToolExec(existing.Exec, req.Exec)
	if err := pg.UpdateCustomTool(&db.Tool{
		Key: key, Description: req.Description, Schema: req.Schema, Agents: req.Agents,
		Enabled: req.Enabled, Kind: req.Kind, Exec: req.Exec, Deferred: req.Deferred,
	}); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) pgDeleteCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := r.PathValue("key")
	if err := pg.DeleteCustomTool(key); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": key})
}

// testToolReq is a dry-run request from the editor. The exec spec is NEVER taken
// from the request: only a saved custom tool may be exercised, so the endpoint
// cannot be used to run an arbitrary unsaved command/script on the server.
// Exec is still accepted in the JSON shape for compatibility with older forms
// but is ignored.
type testToolReq struct {
	Key    string          `json:"key"` // key of a saved custom tool (required)
	Kind   string          `json:"kind"`
	Exec   json.RawMessage `json:"exec"` // ignored; kept for old clients
	Params map[string]any  `json:"params"`
}

// pgTestCustomTool runs ONE saved custom tool with sample params and returns a
// bounded output + error flag. Per-kind timeouts still apply from the saved exec
// spec (with defaults); the outer ceiling is a hard backstop. HTTP dry runs are
// additionally restricted to operator-allowlisted destinations and return a
// sanitized body: the saved tool's headers may carry credentials.
func (s *Server) pgTestCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req testToolReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "无效的请求体")
		return
	}
	key := strings.TrimSpace(req.Key)
	if key == "" {
		writeErr(w, 400, "测试仅支持已保存的自定义工具：请先保存后再测试")
		return
	}
	row, err := pg.GetTool(key)
	if err != nil {
		writeErr(w, 500, "读取自定义工具失败")
		return
	}
	if row == nil || row.System {
		writeErr(w, 400, "只能测试已保存的自定义工具")
		return
	}
	if row.Kind != req.Kind {
		writeErr(w, 400, "工具类型与已保存的配置不一致")
		return
	}
	params := req.Params
	if params == nil {
		params = map[string]any{}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	tc := &actool.ToolContext{WorkingDir: s.m.dir} // run in the project dir, like a real call
	var res actool.Result
	switch row.Kind {
	case "command":
		res, _ = s.runCommandTool(ctx, row.Exec, params, tc)
	case "script":
		res, _ = s.runScriptTool(ctx, row.Key, row.Exec, params, tc)
	case "http":
		res, _ = s.runHTTPToolWith(ctx, row.Exec, params, tc, httpToolOptions{
			targetCheck:   checkCustomToolHTTPTestTarget,
			maxBody:       1 << 14,
			sanitizeBody:  true,
			genericErrors: true,
		})
	case "shell":
		writeErr(w, 400, "shell 类型工具是 bash 环境声明，无可执行内容")
		return
	default:
		writeErr(w, 400, "未知工具类型: "+req.Kind)
		return
	}
	if res.IsError {
		// Never echo a tool's raw error: it can contain the rendered command,
		// a URL with credentials or a provider's response body.
		writeJSON(w, 200, map[string]any{"output": "工具执行失败（详情已省略）", "is_error": true})
		return
	}
	writeJSON(w, 200, map[string]any{"output": res.Flatten(), "is_error": false})
}

// ---------- Python 解释器(检测 + 入库 + 覆盖) ----------

const settingPythonInterp = "python_interpreter"

// detectPython finds a python interpreter absolute path (python3 preferred).
func detectPython() string {
	for _, c := range []string{"python3", "python"} {
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}

// pythonInterpreter resolves the interpreter: user-set > stored auto-detect > live
// detect. "" only when truly none found.
func (s *Server) pythonInterpreter() string {
	if v, ok, _ := s.m.pg.GetSetting(settingPythonInterp); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return detectPython()
}

// seedPythonInterpreter stores the auto-detected interpreter on startup if unset
// (never clobbers a user-set value).
func (s *Server) seedPythonInterpreter() {
	if v, ok, _ := s.m.pg.GetSetting(settingPythonInterp); ok && strings.TrimSpace(v) != "" {
		return
	}
	if p := detectPython(); p != "" {
		_ = s.m.pg.SetSetting(settingPythonInterp, p)
		log.Printf("[custom-tool] 自动检测到 python 解释器: %s", p)
	}
}

// ---------- exec 规格 ----------

type commandExec struct {
	Command   string `json:"command"`
	TimeoutMs int    `json:"timeout_ms"`
}
type scriptExec struct {
	Code      string `json:"code"`
	TimeoutMs int    `json:"timeout_ms"`
}
type httpExec struct {
	Method            string            `json:"method"`
	URL               string            `json:"url"`
	Headers           map[string]string `json:"headers"`
	Body              string            `json:"body"`
	TimeoutMs         int               `json:"timeout_ms"`
	Proxy             string            `json:"proxy"`
	UseRecordingProxy bool              `json:"use_recording_proxy"`
}

func timeoutOr(ms, def int) time.Duration {
	if ms <= 0 {
		return time.Duration(def) * time.Millisecond
	}
	return time.Duration(ms) * time.Millisecond
}

// ---------- 通用工具构造 ----------

// customTools builds CoreTools for every user-defined (system=false) tool row.
// shell-kind tools are environment hints only — they surface in the Bash tool
// description via ToolResolve and do NOT create callable tool entries here.
func (s *Server) customTools() ([]actool.CoreTool, error) {
	rows, err := s.m.pg.ListCustomTools()
	if err != nil {
		return nil, err
	}
	out := make([]actool.CoreTool, 0, len(rows))
	for _, t := range rows {
		if t.Kind == "shell" {
			continue // shell hints are handled by ToolResolve → Bash description
		}
		out = append(out, s.buildCustomTool(t))
	}
	return out, nil
}

// buildCustomTool turns one custom-tool row into a CoreTool. Empty schema → a thin
// {args:string} (薄壳工具), so command/http templates can use {args}.
func (s *Server) buildCustomTool(t *db.Tool) actool.CoreTool {
	schema := ensureSchema(t.Schema)
	key, kind, execRaw := t.Key, t.Kind, t.Exec
	run := func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		var params map[string]any
		if len(in) > 0 {
			_ = json.Unmarshal(in, &params)
		}
		if params == nil {
			params = map[string]any{}
		}
		switch kind {
		case "command":
			return s.runCommandTool(ctx, execRaw, params, tc)
		case "script":
			return s.runScriptTool(ctx, key, execRaw, params, tc)
		case "http":
			// Agent-facing path: never let an LLM-parameterised URL reach
			// loopback, RFC1918 or cloud-metadata endpoints (SSRF).
			return s.runHTTPToolWith(ctx, execRaw, params, tc, httpToolOptions{maxBody: 1 << 20, blockInternal: true})
		default:
			return actool.Errorf("未知自定义工具类型: " + kind), nil
		}
	}
	return actool.Build(actool.Spec{
		Name: key, Description: t.Description, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	})
}

// hasSchemaProps reports whether raw is a JSON-Schema object with ≥1 property.
// http tools require an explicit schema (the auto {args} shell can't name the
// {param} placeholders in URL/headers/body), so an empty schema is rejected.
func hasSchemaProps(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	props, _ := m["properties"].(map[string]any)
	return len(props) > 0
}

// ensureSchema returns the tool's schema, or a thin {args:string} when none given.
func ensureSchema(raw json.RawMessage) map[string]any {
	var m map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	props, _ := m["properties"].(map[string]any)
	if len(props) > 0 {
		return m
	}
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"args": map[string]any{"type": "string", "description": "命令/参数(自由文本)"},
		},
	}
}

// ---------- command:渲染命令 → 复用 Bash 底层 run ----------

func (s *Server) runCommandTool(ctx context.Context, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec commandExec
	_ = json.Unmarshal(execRaw, &spec)
	if strings.TrimSpace(spec.Command) == "" {
		return actool.Errorf("command 为空"), nil
	}
	// Gate E3: a custom command tool is a shell, so it inherits the same
	// operator opt-in as Bash. Without ARTEX_ALLOW_LOCAL_SHELL=1 it never runs.
	if !agent.LocalShellAllowed() {
		return actool.Errorf("blocked: custom command tools require ARTEX_ALLOW_LOCAL_SHELL=1"), nil
	}
	if err := validateCommandTemplate(spec.Command); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	cmd := renderTemplate(spec.Command, params, shellQuoteForPlatform)
	// 复用 Bash 也在用的底层 run(经 Bash CoreTool.Call):自动继承安全 floor/超时/
	// 代理 env/输出溢出。工具与 Bash 平级、共用底层,不经过 Bash 这个工具让模型调。
	bashIn, _ := json.Marshal(map[string]any{"command": cmd})
	if spec.TimeoutMs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeoutOr(spec.TimeoutMs, 120000))
		defer cancel()
	}
	// VIII.5 Gate A — custom command tools bypass surface containment
	// (ContainLocalShell only filters tools named "Bash"), so route through the
	// network-command guard explicitly (fail-closed on network egress intent).
	return agent.NewBashGuardTool(actool.NewBash()).Call(ctx, bashIn, tc)
}

// ---------- script(仅 Python):临时文件 + stdin JSON + env ----------

func (s *Server) runScriptTool(ctx context.Context, key string, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec scriptExec
	_ = json.Unmarshal(execRaw, &spec)
	if strings.TrimSpace(spec.Code) == "" {
		return actool.Errorf("script code 为空"), nil
	}
	// Gate E3: script tools execute arbitrary Python; require the same explicit
	// operator opt-in as a local shell.
	if !agent.LocalShellAllowed() {
		return actool.Errorf("blocked: custom script tools require ARTEX_ALLOW_LOCAL_SHELL=1"), nil
	}
	interp := s.pythonInterpreter()
	if interp == "" {
		return actool.Errorf("未配置且未检测到 python 解释器(在系统配置里设置)"), nil
	}
	workDir := s.m.dir
	var sessionEnv []string
	if tc != nil {
		if tc.WorkingDir != "" {
			workDir = tc.WorkingDir
		}
		sessionEnv = tc.Env
	}
	body, err := execPython(ctx, interp, key, spec.Code, params, workDir, sessionEnv, timeoutOr(spec.TimeoutMs, 120000))
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(actool.Capture(tc, body)), nil
}

// execPython writes the code to a temp .py under workDir/.tools, runs it via interp
// with the params JSON on stdin + scalar params mirrored to TOOL_<NAME> env, and
// returns combined stdout+stderr (with a timeout/exit note). Standalone + testable.
func execPython(ctx context.Context, interp, key, code string, params map[string]any, workDir string, sessionEnv []string, timeout time.Duration) (string, error) {
	toolsDir := filepath.Join(workDir, ".tools")
	if err := os.MkdirAll(toolsDir, 0o755); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(toolsDir, key+"-*.py")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.WriteString(code); err != nil {
		f.Close()
		return "", err
	}
	f.Close()

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := exec.CommandContext(runCtx, interp, tmp)
	c.Dir = workDir
	c.Env = append(scriptChildEnv(), sessionEnv...) // runtime env only, never secrets
	for k, v := range params {                      // 标量参数镜像成 TOOL_<NAME>
		if sv, ok := scalarStr(v); ok {
			c.Env = append(c.Env, "TOOL_"+strings.ToUpper(k)+"="+sv)
		}
	}
	pj, _ := json.Marshal(params)
	c.Stdin = bytes.NewReader(pj) // 参数 JSON 走 stdin
	out, err := c.CombinedOutput()
	body := string(out)
	if runCtx.Err() == context.DeadlineExceeded {
		body += "\n... [超时终止] ..."
	} else if err != nil {
		body += "\n[exit: " + err.Error() + "]"
	}
	return body, nil
}

// ---------- http:原生请求 + 代理 ----------

// httpToolOptions tightens the executor for the dry-run endpoint; the normal
// agent-facing saved-tool path keeps its existing behavior (maxBody only).
type httpToolOptions struct {
	targetCheck   func(string) error
	maxBody       int
	sanitizeBody  bool
	genericErrors bool
	// blockInternal refuses private/loopback/link-local/metadata destinations
	// (literal or DNS-resolved). Set on the agent-facing path; the operator
	// dry-run keeps using its explicit allowlist instead.
	blockInternal bool
}

func (s *Server) runHTTPTool(ctx context.Context, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	return s.runHTTPToolWith(ctx, execRaw, params, tc, httpToolOptions{maxBody: 1 << 20})
}

func (s *Server) runHTTPToolWith(ctx context.Context, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext, opts httpToolOptions) (actool.Result, error) {
	var spec httpExec
	_ = json.Unmarshal(execRaw, &spec)
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = "GET"
	}
	rawURL := renderTemplate(spec.URL, params, identity)
	if strings.TrimSpace(rawURL) == "" {
		return actool.Errorf("http url 为空"), nil
	}
	if opts.targetCheck != nil {
		if err := opts.targetCheck(rawURL); err != nil {
			return actool.Errorf("请求目标未被允许"), nil
		}
	}
	if opts.blockInternal {
		if err := checkCustomToolHTTPRuntimeTarget(ctx, rawURL); err != nil {
			return actool.Errorf("请求目标未被允许"), nil
		}
		// Scope: an LLM-parameterised URL must not carry the tool's stored
		// headers to a destination the task never authorized. Inside a task
		// the per-task fail-closed scope decides, exactly like agent HTTP.
		// Outside a task (chat agent) the operator-pinned template host is
		// the authorization: a placeholder in the host position, or a
		// rendered host different from the template's, is refused.
		if err := checkCustomToolScope(ctx, spec.URL, rawURL); err != nil {
			return actool.Errorf("请求目标未被允许"), nil
		}
	}
	var bodyReader io.Reader
	if spec.Body != "" {
		bodyReader = strings.NewReader(renderTemplate(spec.Body, params, identity))
	}
	runCtx, cancel := context.WithTimeout(ctx, timeoutOr(spec.TimeoutMs, 30000))
	defer cancel()
	req, err := http.NewRequestWithContext(runCtx, method, rawURL, bodyReader)
	if err != nil {
		if opts.genericErrors {
			return actool.Errorf("请求构造失败"), nil
		}
		return actool.Errorf(err.Error()), nil
	}
	for k, v := range spec.Headers {
		req.Header.Set(k, renderTemplate(v, params, identity))
	}
	client := &http.Client{Timeout: timeoutOr(spec.TimeoutMs, 30000)}
	if opts.blockInternal {
		specHeaders := make([]string, 0, len(spec.Headers))
		for k := range spec.Headers {
			specHeaders = append(specHeaders, k)
		}
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			if err := checkCustomToolHTTPRuntimeTarget(req.Context(), req.URL.String()); err != nil {
				return err
			}
			// Inside a task every redirect hop must stay in scope, like
			// agent HTTP. Outside a task a cross-host hop is allowed only
			// after the stored spec headers are stripped below.
			if taskID := agent.RunInfoFrom(ctx).TaskID; taskID > 0 {
				if err := agent.CheckScopeForTask(taskID, req.URL.String()); err != nil {
					return err
				}
			}
			if len(via) > 0 {
				stripCrossHostHeaders(req, via[len(via)-1], specHeaders)
			}
			return nil
		}
	}
	if tr := s.httpProxyTransport(ctx, spec); tr != nil {
		client.Transport = tr
	} else if opts.blockInternal {
		client.Transport = newGuardedHTTPTransport()
	}
	resp, err := client.Do(req)
	if err != nil {
		if opts.genericErrors {
			return actool.Errorf("请求失败（详情已省略）"), nil
		}
		return actool.Errorf("请求失败: " + err.Error()), nil
	}
	defer resp.Body.Close()
	limit := opts.maxBody
	if limit <= 0 {
		limit = 1 << 20
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, int64(limit)))
	body := string(respBody)
	if opts.sanitizeBody {
		body = sanitizeHTTPTestBody(body, limit)
	}
	out := map[string]any{"status": resp.StatusCode, "body": body}
	b, _ := json.Marshal(out)
	return actool.Text(actool.Capture(tc, string(b))), nil
}

// checkCustomToolScope authorizes the rendered destination of an agent-facing
// HTTP custom tool. See the call site for the task vs pinned-host split.
func checkCustomToolScope(ctx context.Context, templateURL, rawURL string) error {
	if taskID := agent.RunInfoFrom(ctx).TaskID; taskID > 0 {
		return agent.CheckScopeForTask(taskID, rawURL)
	}
	pinned, ok := templatePinnedHost(templateURL)
	if !ok {
		return errCustomToolTargetBlocked
	}
	u, err := url.Parse(rawURL)
	if err != nil || normalizeHostPort(u.Scheme, u.Host) != pinned {
		return errCustomToolTargetBlocked
	}
	return nil
}

// templatePinnedHost extracts the literal host:port an operator pinned in a
// tool URL template. ok=false when the host position contains a {placeholder}
// (LLM-controlled destination), userinfo, or no parseable authority.
func templatePinnedHost(templateURL string) (string, bool) {
	rest := strings.TrimSpace(templateURL)
	scheme := ""
	if i := strings.Index(rest, "://"); i >= 0 {
		scheme = strings.ToLower(rest[:i])
		rest = rest[i+3:]
	} else {
		return "", false
	}
	authority := rest
	if i := strings.IndexAny(authority, "/?#"); i >= 0 {
		authority = authority[:i]
	}
	if authority == "" || strings.ContainsAny(authority, "{}@") {
		return "", false
	}
	return normalizeHostPort(scheme, authority), true
}

// normalizeHostPort lowercases host:port and drops the scheme's default port
// so template and rendered forms compare equal.
func normalizeHostPort(scheme, hostPort string) string {
	hp := strings.ToLower(strings.TrimSpace(hostPort))
	switch strings.ToLower(scheme) {
	case "https":
		hp = strings.TrimSuffix(hp, ":443")
	case "http":
		hp = strings.TrimSuffix(hp, ":80")
	}
	return hp
}

// stripCrossHostHeaders removes stored-credential headers before a redirect
// leaves the origin they were configured for (cross-host, or https→http
// downgrade). Every spec-defined header is dropped except a small safe set:
// spec headers are operator-stored values that routinely carry API keys, and
// Go's client would otherwise copy them to the new host verbatim.
func stripCrossHostHeaders(req, prev *http.Request, specHeaders []string) {
	sameHost := strings.EqualFold(prev.URL.Hostname(), req.URL.Hostname())
	downgrade := strings.EqualFold(prev.URL.Scheme, "https") && strings.EqualFold(req.URL.Scheme, "http")
	if sameHost && !downgrade {
		return
	}
	for _, name := range specHeaders {
		switch http.CanonicalHeaderKey(name) {
		case "Accept", "Content-Type", "User-Agent":
			if sameHost {
				continue
			}
		}
		req.Header.Del(name)
	}
	req.Header.Del("Authorization")
	req.Header.Del("Cookie")
}

// httpProxyTransport builds a Transport for the http tool's proxy config, or nil
// (direct). use_recording_proxy routes through the recording proxy + trusts its CA.
// Gate A 1.5: when the execution context carries a trusted task id, the request
// presents that task's capture capability so the exchange is attributed at
// capture time.
func (s *Server) httpProxyTransport(ctx context.Context, spec httpExec) *http.Transport {
	proxyStr := strings.TrimSpace(spec.Proxy)
	var caFile string
	if spec.UseRecordingProxy {
		// ProxyAuthAddr (Z2) already carries the credential go-mitmproxy's gate
		// requires; Manager.ProxyAddr returns a full URL, so never prefix another
		// scheme onto it (that produced "http://http://host:port").
		taskID := int64(0)
		if ctx != nil {
			taskID = agent.RunInfoFrom(ctx).TaskID
		}
		if addr := s.m.ProxyAuthAddrForTask(taskID); addr != "" {
			proxyStr = addr
			caFile = s.m.ProxyCACert()
		}
	}
	// Operators may write the proxy config either way ("host:port" or
	// "http://host:port"); normalize so http.ProxyURL never sees a bare host.
	if !strings.Contains(proxyStr, "://") {
		proxyStr = "http://" + proxyStr
	}
	if proxyStr == "http://" {
		return nil
	}
	pu, err := url.Parse(proxyStr)
	if err != nil {
		return nil
	}
	tr := &http.Transport{
		Proxy: http.ProxyURL(pu),
		// Guarded dial for the proxy connection itself: resolve once, pin
		// the address, and refuse metadata/link-local answers, so a proxy
		// hostname cannot rebind between configuration and connect. The
		// proxy endpoint is operator-configured, so loopback/LAN proxies
		// (including the recording proxy) stay allowed; the logical
		// destination was already scope- and internal-checked before this.
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ip, err := resolveProxyDialIP(ctx, host)
			if err != nil {
				return nil, err
			}
			d := &net.Dialer{Timeout: 10 * time.Second}
			return d.DialContext(ctx, network, net.JoinHostPort(ip, port))
		},
	}
	if caFile != "" {
		if pem, err := os.ReadFile(caFile); err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool}
			}
		}
	}
	return tr
}

// resolveProxyDialIP resolves an operator-configured proxy host to one pinned
// address, refusing the whole answer set if any address is metadata,
// link-local, unspecified or multicast (a mixed answer is a rebinding
// signal). Loopback/private answers are allowed: the proxy endpoint itself
// is operator configuration, unlike the LLM-influenced destination.
func resolveProxyDialIP(ctx context.Context, host string) (string, error) {
	forbidden := func(ip netip.Addr) bool {
		a := ip.Unmap()
		if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() ||
			a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() {
			return true
		}
		for _, p := range forbiddenPolicyPrefixes {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if forbidden(ip) {
			return "", errCustomToolTargetBlocked
		}
		return ip.Unmap().String(), nil
	}
	if policyHostForbidden(host) && !strings.EqualFold(host, "localhost") {
		return "", errCustomToolTargetBlocked
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(rctx, host)
	if err != nil {
		return "", err
	}
	if len(addrs) == 0 {
		return "", fmt.Errorf("no addresses for proxy host")
	}
	chosen := ""
	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok || forbidden(ip) {
			return "", errCustomToolTargetBlocked
		}
		if chosen == "" {
			chosen = ip.Unmap().String()
		}
	}
	return chosen, nil
}

// ---------- helpers ----------

func identity(s string) string { return s }

// shellQuote single-quotes a value for POSIX shell interpolation.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// shellQuoteForPlatform quotes a value for the shell this process will spawn
// (norma uses PowerShell on Windows, bash elsewhere). Inventory:
//   - POSIX: close, escaped quote, reopen → '\”
//   - PowerShell: single quotes are escaped by doubling them → ”
//
// Using the POSIX form on PowerShell is an injection: `x'; whoami; '` escapes.
func shellQuoteForPlatform(s string) string {
	if runtime.GOOS == "windows" {
		return "'" + strings.ReplaceAll(s, "'", "''") + "'"
	}
	return shellQuote(s)
}

var commandPlaceholderRe = regexp.MustCompile(`\{[A-Za-z_][A-Za-z0-9_]*\}`)

// validateCommandTemplate rejects placeholders that sit inside a quoted region.
// The value is quoted for the shell, then embedded in the template's own quotes;
// an attacker-controlled value can therefore terminate the surrounding quote
// and inject statements. Bare (unquoted) placeholders are safe.
func validateCommandTemplate(tmpl string) error {
	var quote byte
	for i := 0; i < len(tmpl); i++ {
		c := tmpl[i]
		switch {
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
		case quote != 0 && c == quote:
			quote = 0
		case c == '{' && quote != 0:
			if loc := commandPlaceholderRe.FindStringIndex(tmpl[i:]); loc != nil && loc[0] == 0 {
				return fmt.Errorf("命令模板中的占位符不得位于引号内")
			}
		}
	}
	return nil
}

// sensitiveEnvKey reports whether an environment variable may carry a
// credential. Script tools are LLM-invoked; their child must not inherit the
// server's provider keys, DB DSN or admin secrets.
func sensitiveEnvKey(k string) bool {
	u := strings.ToUpper(k)
	for _, p := range []string{"ARTEX_", "NVAPI_", "AWS_", "AZURE_", "GCP_", "GOOGLE_",
		"OPENAI_", "ANTHROPIC_", "DEEPSEEK_", "TAVILY_", "BRAVE_", "GITHUB_", "GITLAB_"} {
		if strings.HasPrefix(u, p) {
			return true
		}
	}
	if u == "PGPASSWORD" || u == "DATABASE_URL" || u == "REDIS_URL" || u == "MONGODB_URI" {
		return true
	}
	for _, s := range []string{"KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "APIKEY"} {
		if strings.Contains(u, s) {
			return true
		}
	}
	return false
}

// scriptChildEnv keeps only the runtime essentials so a script can start an
// interpreter and write temp files, without seeing the parent's secrets.
func scriptChildEnv() []string {
	allow := map[string]bool{
		"PATH": true, "PATHEXT": true, "HOME": true, "USERPROFILE": true,
		"HOMEDRIVE": true, "HOMEPATH": true, "USERNAME": true, "USER": true, "LOGNAME": true,
		"SHELL": true, "COMSPEC": true, "SYSTEMROOT": true, "WINDIR": true,
		"TEMP": true, "TMP": true, "TMPDIR": true, "APPDATA": true, "LOCALAPPDATA": true,
		"PROGRAMDATA": true, "PROGRAMFILES": true, "PROGRAMFILES(X86)": true,
		"SYSTEMDRIVE": true, "NUMBER_OF_PROCESSORS": true, "PROCESSOR_ARCHITECTURE": true,
		"LANG": true, "LANGUAGE": true, "TZ": true, "PWD": true,
		"PYTHONPATH": true, "PYTHONHOME": true, "PYTHONIOENCODING": true,
		"VIRTUAL_ENV": true, "CONDA_PREFIX": true,
		"SSL_CERT_FILE": true, "SSL_CERT_DIR": true, "REQUESTS_CA_BUNDLE": true,
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true,
		"http_proxy": true, "https_proxy": true, "no_proxy": true,
		"ALL_PROXY": true, "all_proxy": true,
	}
	out := make([]string, 0, 32)
	for _, kv := range os.Environ() {
		k := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			k = kv[:i]
		}
		lookup := k
		if runtime.GOOS == "windows" {
			lookup = strings.ToUpper(k) // Windows env names are case-insensitive
		}
		if allow[lookup] || strings.HasPrefix(lookup, "LC_") || strings.HasPrefix(lookup, "PYTHON") {
			if !sensitiveEnvKey(k) {
				out = append(out, kv)
			}
		}
	}
	return out
}

var errCustomToolTargetBlocked = fmt.Errorf("target address is not allowed")

// resolveAllowedHTTPIP resolves host and refuses the whole answer set if any
// address is private/loopback/link-local/metadata (mixed answers are a rebinding
// signal). A literal IP is checked directly. Returns the pinned address.
func resolveAllowedHTTPIP(ctx context.Context, host string) (string, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if policyIPForbidden(ip) {
			return "", errCustomToolTargetBlocked
		}
		return ip.Unmap().String(), nil
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(rctx, host)
	if err != nil {
		return "", err
	}
	if len(addrs) == 0 {
		return "", fmt.Errorf("no addresses for host")
	}
	chosen := ""
	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok || policyIPForbidden(ip) {
			return "", errCustomToolTargetBlocked
		}
		if chosen == "" {
			chosen = ip.Unmap().String()
		}
	}
	return chosen, nil
}

// checkCustomToolHTTPRuntimeTarget validates an agent-supplied URL before any
// request bytes go out: http(s) only, no userinfo, and no internal destination.
func checkCustomToolHTTPRuntimeTarget(ctx context.Context, rawURL string) error {
	host, _, _, err := policyHostParts(rawURL)
	if err != nil || policyHostForbidden(host) {
		return errCustomToolTargetBlocked
	}
	_, err = resolveAllowedHTTPIP(ctx, host)
	return err
}

// newGuardedHTTPTransport dials only the pre-resolved, allowed address, so a
// DNS answer cannot change between the check and the connect (no rebinding).
func newGuardedHTTPTransport() *http.Transport {
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ip, err := resolveAllowedHTTPIP(ctx, host)
			if err != nil {
				return nil, err
			}
			d := &net.Dialer{Timeout: 10 * time.Second}
			return d.DialContext(ctx, network, net.JoinHostPort(ip, port))
		},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ForceAttemptHTTP2:     false,
	}
}

// renderTemplate replaces {name} placeholders with each param's rendered value.
func renderTemplate(tmpl string, params map[string]any, quote func(string) string) string {
	out := tmpl
	for k, v := range params {
		out = strings.ReplaceAll(out, "{"+k+"}", quote(valToStr(v)))
	}
	return out
}

// valToStr renders a param value: scalars as-is, arrays/objects as compact JSON.
func valToStr(v any) string {
	if sv, ok := scalarStr(v); ok {
		return sv
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// scalarStr returns (string, true) for scalar values, ("", false) for arrays/objects.
func scalarStr(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return fmt.Sprintf("%t", x), true
	case float64:
		if x == float64(int64(x)) {
			return fmt.Sprintf("%d", int64(x)), true
		}
		return fmt.Sprintf("%g", x), true
	case nil:
		return "", true
	default:
		return "", false
	}
}
