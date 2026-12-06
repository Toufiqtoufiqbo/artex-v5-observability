# ARTEX OPERATION IRONBOUND 1.5 — TRUSTED CAPTURE ATTRIBUTION DESIGN

**Scope:** Gate A only. Baseline `8f37c3af…`, root tree `b28fed0c…`.

## 1. Requirement

An exchange must become owned by the correct task at capture time, before the
task runs `traffic_search`, without weakening task isolation. The identity must
come from trusted execution state, never from model arguments, request headers,
URL parameters, a caller-supplied exploration id, a host match, a predictable
traffic id, or free text.

## 2. What the existing architecture actually provides

Inspected before designing:

- `agent.SetCaptureProxy` / `captureProxyURL`: a **process-wide** proxy URL.
- `Traffic.ProxyAuthAddr`: the proxy URL with **one per-run token**
  (`newProxyToken`, 128-bit). It authenticates clients but carries no task.
- `proxyGuard`: authenticates the first request head and forwards bytes to
  mproxy. mproxy itself has no authentication.
- `sink.Response → record`: no task identity anywhere in the recorder.
- `agent.RunInfo.TaskID`: a trusted per-execution task id already used by the
  traffic tools.

The per-run credential is therefore real authentication, but it is **not**
task-scoped. It proves "an ARTEX client", not "task N".

## 3. Options considered

### 3.1 Trust an `X-Task-ID` request header

Rejected. The model controls request headers, and a header has no binding to
the execution that sent it. Stripping it before forwarding would prevent
leakage but would not make it trustworthy.

### 3.2 Per-connection address map only

The guard could map the backend connection's local address to a task. Rejected
as the sole key: ephemeral-port reuse after a connection closes could
misattribute a late flow. It is replaced by the mproxy connection id
(`ConnContext.Id()`), which is stable for the life of the connection and is
cleared in `ClientDisconnected`.

### 3.3 Per-task capture capability (chosen)

The trusted server issues an opaque 128-bit capability per task from the
verified task record. It travels only as proxy userinfo / `HTTP_PROXY`
userinfo, is validated by the gate, and is resolved again by the recorder to
attach the task id to the connection. The registry is in-memory, so it dies
with the process.

Properties:

- created from the verified task record (`agentsForTask`, `t.ID`);
- bound to one task and replaced on reissue; revoked on bundle invalidation or
  task deletion;
- injected by trusted infrastructure (worker/planner/main `SetProxy`, the
  context-aware resolver, the custom-tool transport);
- never supplied by the model: tool arguments are not consulted anywhere in
  this path;
- never sent onward: the addon deletes `Proxy-Authorization` before forwarding;
- isolated between concurrent tasks: one capability per task, resolved by exact
  token;
- fails closed: missing, invalid, revoked or expired capabilities produce no
  ownership, and in the default `required` mode the gate rejects them before
  mproxy.

Why a capability and not the task id itself: the token is a secret. Knowing a
task id (they are sequential) must never be enough to attribute traffic to it.

## 4. Trust boundary

```
trusted server code ──issues token──▶ in-memory registry ◀──resolves token── proxy gate
        │                                  ▲                                  │
        └── injects into agent env ────────┘                                  ▼
                                                                    mproxy addon → record
```

- The registry is the single source of truth. The gate and the addon call the
  same `captureTaskForToken`.
- The process token resolves to task 0: authenticates, owns nothing.
- A connection's task is set only by a successfully resolved credential.
  Headers, URLs and bodies are never consulted.
- A `CONNECT` authenticates once and the inner TLS requests inherit the
  connection mapping. Inner requests cannot change it because they carry no
  credential; a later valid credential on the same connection is itself a
  capability for that task.

## 5. Lifecycle

- Issue: first `ProxyAuthAddrForTask(taskID)` for an active bundle.
- Reuse: subsequent calls return the same capability until revocation.
- Revoke: `invalidateTaskAgents` (bundle rebuild), task deletion, and the
  post-commit delete path.
- Restart: capabilities are not persisted; ownership rows are. A restarted
  process issues new capabilities, and old captured exchanges stay owned.
- Existing captures made with a stale credential after revocation are recorded
  without an owner (fail closed).

## 6. Failure behavior

| Condition | Result |
|---|---|
| No credential (required mode) | 407 at the gate; nothing reaches mproxy |
| Unknown / revoked credential | 407; no exchange, no ownership |
| No credential (optional mode, e.g. browser) | Exchange recorded, no ownership |
| Credential of task A used by a process of task B | Attributed to A (the capability is A's); B gains nothing |
| Model sends forged task headers | Ignored; ownership from capability only |
| Task row deleted | Lease fails; ownership rows are unreachable |
| Process crash after capture | Exchange + ownership are one SQLite transaction: both or neither |
| Registry unavailable (rand failure) | Falls back to the process token: capture works, ownership is absent (fail closed) |

## 7. Storage choice

See the final report §"Ownership store". Chosen: a SQLite side table
`capture_ownership(exchange_id PK, task_id, captured_at, source)` written in the
same transaction as the exchange. PostgreSQL keeps the citation ledger only.

Rejected:

- **PostgreSQL ownership**: the recorder runs in the traffic package under
  `wmu.Lock`; writing PG there would create a traffic → PG lock-order edge and a
  crash window between stores. Reconciliation would need a trusted source of
  truth that does not exist for orphan exchanges.
- **Activity-ledger extension**: an ordinary model-generated `tool_result` is
  not trusted capture provenance, and a server-authored capture event would
  still require the same cross-store write from the recorder.

## 8. Residuals

- Browser MCP and other credential-free clients remain unattributed.
- No distributed atomicity between PG and SQLite; the lease covers reads only.
- Capability theft by another local process of the same OS user is outside the
  threat model of a single-user host; the token is never logged or prompted.
