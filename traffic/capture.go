package traffic

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// Gate A 1.5 — trusted capture attribution.
//
// The recording proxy is process-wide, so the only trustworthy way to decide
// which task produced an exchange is the credential the client presented at the
// authenticated proxy gate. Task-bound agents receive an opaque, per-task
// capture capability through the proxy URL userinfo (HTTP clients) or
// HTTP_PROXY (bash subprocesses). The capability is created here from a task id
// that the trusted server injected from the verified task record; it is never
// derived from model tool arguments, request headers, URLs or host matches.
//
// The gate authenticates the token, and the recording addon resolves the same
// token against the same in-memory registry to attach the task id to every
// exchange on that client connection. A missing/unknown/revoked token yields no
// owner: the exchange is still recorded for the operator, but no agent can read
// it (fail closed).
// ---------------------------------------------------------------------------

// ErrNoCaptureTask is returned when a capture capability is requested for an
// invalid (non-positive) task id.
var ErrNoCaptureTask = errors.New("capture attribution requires a positive task id")

// ensureTaskCaptureToken returns the task's current capability, creating one if
// needed. One capability per task: while one exists it is reused; after a
// revoke (bundle rebuild, archive, delete) the next request issues a fresh one,
// so a rebuilt agent bundle cannot keep using a stale credential. Issue and
// revoke share captureMu, so a token can never be published after its task has
// been revoked.
func (t *Traffic) ensureTaskCaptureToken(taskID int64) (string, error) {
	if taskID <= 0 {
		return "", ErrNoCaptureTask
	}
	t.captureMu.Lock()
	defer t.captureMu.Unlock()
	if v, ok := t.captureByTask.Load(taskID); ok {
		return v.(string), nil
	}
	tok, err := newProxyToken()
	if err != nil {
		return "", err
	}
	// Publish the forward index first: after ProxyAuthAddrForTask returns, the
	// gate can already resolve the credential. The reverse index is written
	// before the mutex is released, so revoke always finds it.
	t.captureTokens.Store(tok, taskID)
	t.captureByTask.Store(taskID, tok)
	return tok, nil
}

// RevokeTaskCaptureToken invalidates the task's capture capability and
// terminates every established proxy connection bound to it, including CONNECT
// tunnels and upgraded streams whose continuation depends on it. Traffic
// captured afterwards with a stale credential is recorded without an owner and
// stays unreadable to agents. Other tasks' capabilities and the process-wide
// token are unaffected.
func (t *Traffic) RevokeTaskCaptureToken(taskID int64) {
	if taskID <= 0 {
		return
	}
	t.captureMu.Lock()
	var revoked string
	if v, ok := t.captureByTask.Load(taskID); ok {
		revoked, _ = v.(string)
		// Drop the resolved-token entry first: once this method returns, a
		// reader must not be able to resolve the old secret.
		t.captureTokens.Delete(revoked)
		t.captureByTask.Delete(taskID)
	}
	t.captureMu.Unlock()
	if revoked != "" && t.guard != nil {
		// The resolver no longer knows the secret, and bind re-resolves under
		// the guard lock, so a connection that raced this revocation either is
		// already registered here (and gets closed) or fails to register.
		t.guard.revokeCaptureToken(revoked)
	}
}

// captureTaskForToken resolves an opaque capability to its task id. The
// process-wide proxy token authenticates the proxy but carries no task
// ownership (task id 0), which keeps operator/chat/browser traffic
// unattributed instead of guessing an owner.
func (t *Traffic) captureTaskForToken(token string) (int64, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return 0, false
	}
	if v, ok := t.captureTokens.Load(token); ok {
		taskID, _ := v.(int64)
		return taskID, taskID > 0
	}
	if t.proxyToken != "" && constEq(token, t.proxyToken) {
		return 0, true
	}
	return 0, false
}

// ProxyAuthAddrForTask is ProxyAuthAddr with a capability bound to taskID.
// Callers must pass a trusted task id; 0 falls back to the process token (no
// capture ownership). The address is a credential: never log it, never put it
// in a prompt or API response.
func (t *Traffic) ProxyAuthAddrForTask(taskID int64) string {
	if taskID <= 0 {
		return t.ProxyAuthAddr()
	}
	tok, err := t.ensureTaskCaptureToken(taskID)
	if err != nil {
		log.Printf("[traffic] capture capability for task %d unavailable: %v", taskID, err)
		return t.ProxyAuthAddr()
	}
	return proxyAuthAddr(t.ProxyAddr(), tok)
}

// captureCredentialFromHeader returns the Proxy-Authorization credential of a
// proxied request when it currently resolves to a trusted task (or the
// process-wide operator token). The header is target-controlled only in the
// sense that any client may send it; it grants ownership only when it matches a
// capability the trusted server issued, which is exactly what
// captureTaskForToken checks.
func (t *Traffic) captureCredentialFromHeader(h http.Header) (string, bool) {
	if h == nil {
		return "", false
	}
	tok, ok := proxyCredentialToken(h.Get("Proxy-Authorization"))
	if !ok {
		return "", false
	}
	if _, ok := t.captureTaskForToken(tok); !ok {
		return "", false
	}
	return tok, true
}

// captureOwnedByTask reports whether the exact exchange id was captured by the
// trusted task in ctx. It is only consulted inside the cross-store read lease
// (wmu.RLock held), so a concurrent record/delete cannot change the answer
// while the read proceeds.
func (t *Traffic) captureOwnedByTask(ctx context.Context, id string) (bool, error) {
	id = strings.TrimSpace(id)
	taskID, err := strconv.ParseInt(strings.TrimSpace(trafficTaskIDFromCtx(ctx)), 10, 64)
	if err != nil || taskID <= 0 || id == "" {
		return false, nil
	}
	var n int
	if err := t.db.QueryRow(`SELECT COUNT(*) FROM capture_ownership WHERE exchange_id=? AND task_id=?`, id, taskID).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// captureOwner returns the persisted owner of an exchange (0 when unowned).
func (t *Traffic) captureOwner(id string) (int64, error) {
	var taskID int64
	err := t.db.QueryRow(`SELECT task_id FROM capture_ownership WHERE exchange_id=?`, strings.TrimSpace(id)).Scan(&taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return taskID, nil
}
