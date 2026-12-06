# ARTEX OPERATION IRONBOUND 1.7 — CAPTURE LIFECYCLE / ARCHIVE POLICY

**Scope:** Gate A capture attribution lifecycle. Baseline
`8f37c3af38f1ff22a87e009a8500579b4f338c7f`, branch
`work/ironbound-gate-a`. No commit/push/merge/tag/release.

## 1. State model

| State / action | Runtime | Capture capability | Historical ownership |
|---|---|---|---|
| Active task | running | issued, stable while active | rows persist |
| Paused | execution paused | intentionally **not** revoked; resume reuses the same task | rows persist |
| Stopped / archive | `StopTask` | revoked | rows persist, not rewritten |
| Archived | archive job completed | revoked | archive/restore rules; restored exchanges are unowned |
| Deleted | task row removed | revoked | task and its rows removed by delete |
| Process restart | new proxy instance | in-memory registry empty; old token unknown | durable rows still identify the original owner |
| Restored archive | task data restored | no capability from the old process | restored traffic is unowned; no task read |

Pause is deliberately not a revocation point: it does not end the task or its
runtime identity, and resume must continue the same task. Archive/delete are the
stopping points that revoke.

## 2. Implementation

### 2.1 Archive

`server/task_archives.go`, after the archive transaction commits:

```go
s.engine.StopTask(taskID)
s.revokeTaskCaptureToken(taskID)
s.taskAgentMu.Lock()
delete(s.taskAgents, taskID)
s.taskAgentMu.Unlock()
s.m.forgetTask(taskID, job.TaskID)
```

`revokeTaskCaptureToken` parses a positive task id and calls
`traffic.RevokeTaskCaptureToken`; it never accepts a token from a request.

### 2.2 Delete

`server/server_mgmt.go` calls the same `StopTask` + `revokeTaskCaptureToken`
pair on the normal delete path and on the post-commit path where PostgreSQL is
already gone but runtime teardown must finish.

### 2.3 Revocation semantics

`traffic.RevokeTaskCaptureToken`:

- takes `captureMu` (shared with issue);
- deletes the forward `token -> task` entry first, then the reverse
  `task -> token` entry;
- leaves `capture_ownership` and exchanges untouched.

After revoke:

- a request presenting the old credential is rejected by the proxy gate with
  `407 Proxy Authentication Required`;
- no exchange and no ownership row is written;
- an already-authenticated keep-alive connection re-resolves the stored token at
  response time and records the response unowned;
- a new `ProxyAuthAddrForTask` call for the same (still active) task would issue
  a fresh capability; for an archived/deleted task there is no new runtime
  caller.

## 3. Tests

### 3.1 Archive revocation at the real proxy gate

`server/capture_lifecycle_test.go: TestArchiveRevokesCaptureCapabilityAtProxy`

1. Creates a real task and starts the real recording proxy.
2. Captures through the task's capability; asserts the active exchange is owned
   by the task.
3. Pauses the task, queues an archive job, and runs one archive job.
4. Reuses the **same** proxy URL that was created before the revoke (a new call
   after revoke would issue a new token) and requests a new target.
5. Asserts 407, zero exchanges for the new URL, and zero ownership rows.

Result: PASS.

### 3.2 Delete revocation through the real API handler

`server/capture_lifecycle_test.go: TestDeleteRevokesCaptureCapabilityAtProxy`

1. Captures an active exchange owned by the task.
2. Sends an authenticated `DELETE /api/tasks/<id>` through the real server
   handler.
3. Reuses the pre-delete proxy URL and requests a new target.
4. Asserts 407, zero exchanges, and zero ownership.

Result: PASS.

### 3.3 Keep-alive revocation

`traffic/capture_ownership_test.go:
TestRevokedCapabilityDoesNotOwnExistingConnection`

1. Authenticates a keep-alive connection with task 1.
2. Verifies the first exchange is owned by task 1.
3. Revokes task 1.
4. Reuses the same connection and verifies the new exchange is unowned, while
   the earlier historical owner remains 1.

Result: PASS after the Phase 1.7 fix. Pre-fix reproduction:
`revoked capability still owned a new exchange: owner=1`.

### 3.4 Restart

`traffic/capture_ownership_test.go:
TestCaptureHttpsConnectAttributionAndRestart`

1. Captures an HTTPS exchange owned by task 601.
2. Closes the traffic store and reopens it on the same directory.
3. Asserts the historical exchange is still readable by task 601 (durable
   ownership) and is not readable by task 602.

The capability registry is in-memory and is empty after restart. An unknown or
stale token is rejected by the gate; this is covered directly by
`TestCaptureInvalidCapabilityFailsClosed` and
`TestCaptureCredentialNotInProxyError`.

### 3.5 Archive restore

`traffic/archive_ownership_test.go`

Restored archives deliberately do **not** recreate `capture_ownership` rows.
Restored exchanges are unowned and cannot be read through a task context; the
explicit operator path still sees the restored content.

## 4. Evidence

- `gate-a-1.7-security\server.log` — archive/delete tests PASS.
- `gate-a-1.7-security\lifecycle.log` — post-edit recheck, 2/2 PASS.
- `gate-a-1.7-security\traffic.log` — keep-alive/revocation tests PASS.
- `traffic\capture_ownership_test.go`,
  `server\capture_lifecycle_test.go`,
  `traffic\archive_ownership_test.go`.

## 5. Conclusion

Active tasks own captures; pause preserves the capability by design; archive,
stop, and delete revoke it at the real proxy gate; existing connections stop
owning new traffic; historical ownership and restored archives follow the
documented persistence rules. No lifecycle defect remains open in Gate A.
