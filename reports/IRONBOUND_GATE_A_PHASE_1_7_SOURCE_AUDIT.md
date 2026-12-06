# ARTEX OPERATION IRONBOUND 1.7 — SOURCE-LEVEL SECURITY AUDIT

**Scope:** Gate A closure. Baseline
`8f37c3af38f1ff22a87e009a8500579b4f338c7f`, root tree
`b28fed0c48c4f053387293ace098691cd4c7bad1`, branch `work/ironbound-gate-a`.
This audit covers the working tree, which contains the uncommitted Gate A
implementation. No commit/push/merge/tag/release was performed.

## 1. Trusted identity flow

```
PostgreSQL task row
  -> server.agentsForTask (server/task_llm.go)
       taskID parsed from the verified task record
       m.ProxyAuthAddrForTask(taskID)
  -> traffic.ensureTaskCaptureToken(taskID)
       crypto/rand 128-bit opaque capability, one per active task
  -> agent SetProxy(proxyAddr, proxyAuthAddr, CA)
       Worker / Planner / MainAgent / ChatAgent
  -> capability delivered only to:
       - the agent's HTTP clients (proxy URL userinfo)
       - BashEnv for the task's bash tool (HTTP_PROXY/HTTPS_PROXY)
       - the http tool's recording-proxy transport
  -> proxy gate validates Proxy-Authorization
  -> sink.Requestheaders stores the *token* on the proxy connection
  -> sink.Response re-resolves the token at response time
  -> traffic.recordFor writes exchange + capture_ownership(task_id)
```

The resolver used by in-process target-assessment clients is installed in
`server/server.go` and reads `agent.RunInfoFrom(ctx).TaskID`; it never reads a
model argument, request header, URL, or host match.

## 2. Capability invariants verified

### 2.1 Issue and revoke are serialized

`traffic/capture.go`:

- `ensureTaskCaptureToken` takes `t.captureMu`; if a task already has a
  capability it returns the same token, otherwise it generates a new one.
- The forward index `captureTokens[token] = taskID` is published first, then
  the reverse index `captureByTask[taskID] = token`, both before the mutex is
  released.
- `RevokeTaskCaptureToken` takes the same mutex and deletes the forward entry
  before the reverse entry.
- Consequence: a token cannot be published after its task has been revoked, and
  a revoke cannot miss a token that was already handed to a caller.

`traffic/traffic.go` holds the three maps and the mutex:

```go
captureMu     sync.Mutex
captureTokens sync.Map // token -> task id
captureByTask sync.Map // task id -> token
captureConns  sync.Map // connection id -> token
```

### 2.2 Per-task isolation

- `newProxyToken` uses `crypto/rand` and 16 bytes (128 bits), hex-encoded.
- Two tasks never share a capability (`TestCaptureCapabilityLifecycle`).
- A re-issued capability for the same task is a new secret.
- The process-wide operator token authenticates the proxy but resolves to task
  id `0`, so operator/chat/browser traffic is recorded unowned instead of being
  guessed into a task.

### 2.3 Revocation on open connections

Previously `captureConns` stored a resolved `taskID`; a keep-alive connection
authenticated before a revoke could keep owning new requests. Phase 1.7 changed
it to store the **token** and re-resolve at response time:

- `sink.Requestheaders` asks `captureCredentialFromHeader`; only a currently
  valid token is stored.
- If a `Proxy-Authorization` header is presented but does not resolve (revoked
  or unknown), the connection's previous attribution is deleted. A stale
  credential cannot inherit an earlier identity.
- `Proxy-Authorization` is stripped before forwarding, so the capability never
  reaches the target.
- `sink.Response` re-resolves the stored token. After a revoke, new responses on
  that connection resolve to task `0` and are recorded unowned.
- `sink.ClientDisconnected` deletes the connection entry.

Regression test: `TestRevokedCapabilityDoesNotOwnExistingConnection` uses a real
keep-alive proxy connection, revokes between requests, and asserts the third
exchange has no owner. It was reproduced as a failure on the pre-fix tree
(`revoked capability still owned a new exchange: owner=1`) and passes after the
fix.

### 2.4 Fail closed

- Missing, unknown, malformed, or revoked capability: the proxy gate returns
  `407 Proxy Authentication Required`; no exchange and no ownership row are
  written (`TestCaptureInvalidCapabilityFailsClosed`,
  `TestCaptureCredentialNotInProxyError`).
- An exchange recorded without a valid capability is unowned; agent read paths
  and citation verification require ownership for the exact exchange id, so the
  agent cannot read it. Only the operator/global path can.
- The `407` response contains only the fixed `Proxy-Authenticate` challenge and
  zero-length body; it does not echo the presented credential.

### 2.5 Credential redaction in errors

`agent/egress_policy.go` parses the capture proxy URL, whose userinfo contains
the capability. A malformed URL previously made `url.Parse` quote the raw URL in
its error, which could reach logs. Phase 1.7 returns a fixed
`capture proxy: invalid address` error instead.

Test: `TestCaptureProxyErrorDoesNotEchoCredential` passes a 32-hex fake
credential in a malformed address and asserts the error does not contain it.

### 2.6 Lifecycle revocation

- Archive job: `s.engine.StopTask(taskID)` then
  `s.revokeTaskCaptureToken(taskID)` (`server/task_archives.go`).
- Delete handler: same pair on both the normal and post-commit paths
  (`server/server_mgmt.go`).
- `revokeTaskCaptureToken` only parses a positive trusted task id; it never
  accepts a token from a request.
- Historical ownership rows are not rewritten by revocation. Archived/deleted
  tasks cannot issue new captures; restored data keeps its original owner.

### 2.7 Model-input independence

- `server/task_llm.go` derives the task id from the verified task record and
  calls `ProxyAuthAddrForTask(taskIDNum)`.
- `traffic.recordFor` takes the task id from the connection capability, not from
  a tool argument.
- Traffic tools (`traffic_get`, search, blob) resolve task scope from the
  execution context (`RunInfo`), so a model-supplied `task_id` cannot select a
  different owner.

## 3. Files changed in Phase 1.7

Compared with the pre-1.7 backup `gate-a-phase-1.7-backup`, only these files
changed (all after 2026-12-06 09:59:31):

| File | Change |
|---|---|
| `traffic/capture.go` | `captureMu`; serialized issue/revoke; fail-closed publish order; comments/invariant |
| `traffic/traffic.go` | `captureConns` stores token; response-time re-resolution; invalid credential clears connection attribution |
| `agent/egress_policy.go` | redacted malformed capture-proxy error |
| `traffic/capture_ownership_test.go` | keep-alive revocation, concurrent issue/revoke, 407 credential test; historical-owner assertion |
| `agent/capture_proxy_test.go` | error-redaction regression test |
| `server/capture_lifecycle_test.go` | archive/delete revocation at the real proxy gate |
| `.github/workflows/gate-a-race.yml` | workflow permissions `contents: read`; Phase 1.7 status comment |

No application behavior outside Gate A capture attribution was changed.

## 4. Residual findings

1. **Operator-configured upstream proxy in a log.**
   `server/manager.go:457` logs the raw `global_proxy` value when
   `SetUpstreamProxy` rejects it. This is the operator's upstream proxy, not the
   per-task capture capability, but it may itself contain credentials. It is
   pre-existing and outside the capture-capability path; documented rather than
   silently expanded in this phase.
2. **Same-user process inspection.**
   A task's bash child and its descendants receive the capability in
   `HTTP_PROXY`/`HTTPS_PROXY` by design. Another process running as the same OS
   user could inspect that process environment or memory. The capability grants
   capture *attribution* for that task, not read access to other tasks; the
   traffic store authorization is separate. This is an OS-boundary residual,
   not a cross-task capability leak in the application.
3. **Intentional task-tool access.**
   The agent's own bash and HTTP tools can read and reuse the capability. That
   is required for attribution and is the trusted boundary. The capability is
   not placed in prompts, tool results, API responses, logs, telemetry,
   diagnostics, or persisted files.
4. **Race detector not executed.**
   Covered in `IRONBOUND_GATE_A_PHASE_1_7_RACE_VALIDATION.md`; this is the reason
   Gate A remains PARTIAL.

## 5. Audit conclusion

The capture capability is issued only from a trusted task id, is per-task,
128-bit random, fail-closed, revocable on archive/delete, effective on existing
keep-alive connections, and redacted from errors. No real secret was found in
the audit. The remaining exposure vectors are documented above; none is a
cross-task read path.
