# ARTEX OPERATION IRONBOUND 1.5 — CAPTURE FLOW AUDIT

**Scope:** Gate A / Phase 1.5, local only. No production, no third-party target,
no secrets, no raw traffic. Baseline `8f37c3af38f1ff22a87e009a8500579b4f338c7f`,
root tree `b28fed0c48c4f053387293ace098691cd4c7bad1`, branch
`work/ironbound-gate-a`.

This report traces how an outbound HTTP exchange becomes visible in the traffic
store, and where a trusted task identity exists along the way. It records the
state before the Phase 1.5 change and the state after it.

## 1. The pipeline

```
task registry (PG tasks.id, exploration_id)
  → agent.RunInfo.TaskID (trusted execution context)
  → worker/planner/mainagent SetProxy(addr, authAddr, ca)
  → HTTP client or bash subprocess presents Proxy-Authorization
  → proxyGuard (loopback public port) authenticates the credential
  → go-mitmproxy private listener (loopback, only the guard can reach it)
  → sink addon: Requestheaders / Response
  → Traffic.recordFor: SQLite exchanges + exchange_bodies + blob_refs
      + ex_fts + capture_ownership (one transaction)
  → traffic_search / traffic_get / traffic_blob under the PG+traffic read lease
  → activity tool_result (structured traffic_search JSON)
  → ActivityCitesTrafficID → finding evidence binding
```

### 1.1 Task creation and retrieval

`tasks` rows are created in PostgreSQL and carry `id` and `exploration_id`. The
task id is a database-assigned integer. It is the only identity the capture path
accepts; nothing in the HTTP request can create or change it.

### 1.2 Trusted `agent.RunInfo.TaskID`

`agent.RunInfo` is attached by the task runtime (worker, planner, main agent) from
the task registry. It is never parsed from model tool arguments. It is already
the trusted source used by the Phase 1.3/1.4 traffic tools
(`taskScopedTrafficTool` injects it into `traffic.WithTaskContext`).

### 1.3 Worker and agent initialization

`Server.agentsForTask` builds the per-task worker, planner and main agent. In
Phase 1.5 it obtains one capture capability for the task
(`Manager.ProxyAuthAddrForTask(task.ID)`) and passes it through `SetProxy`. The
capability is issued once per active bundle and revoked when the bundle is
invalidated or the task is deleted.

### 1.4 HTTP client construction

`agent.doHTTP` is the single transport for HTTPRequest, Probe, Crawl and the
differential oracles. It authorizes the logical URL with `scopeGuard`, then
selects the proxy with `captureProxyFor(ctx)`. Phase 1.5 adds a context-aware
resolver installed by `Server.syncCaptureProxy`: it reads
`agent.RunInfoFrom(ctx).TaskID` and returns
`Manager.ProxyAuthAddrForTask(taskID)`. Without a trusted task id it falls back
to the process token (authenticated, no capture ownership).

### 1.5 Proxy configuration and authentication

The recording proxy has two layers:

- `proxyGuard` serves the public loopback port. It reads the first request head,
  validates `Proxy-Authorization`, and pipes the bytes to the private mproxy
  listener.
- `go-mitmproxy` binds a separate private loopback port that nothing else can
  reach.

Before 1.5 the guard accepted exactly one process-wide token and mproxy had no
task identity at all. In 1.5 the guard also accepts opaque per-task
capabilities from the same registry the recorder uses. The capability is a
128-bit random secret presented as proxy-URL userinfo (HTTP clients) or
`HTTP_PROXY` (bash).

### 1.6 Capture proxy request processing

`proxyGuard.handle` reads one request head, authorizes it, dials the private
mproxy listener and copies bytes verbatim. mproxy parses the request and calls
the addon hooks.

### 1.7 Traffic recorder callbacks

`sink.Requestheaders` runs before the request is forwarded upstream:

- it extracts the credential from `Proxy-Authorization`;
- it resolves the credential to a task id through the same registry;
- it stores `connection id → task id` (`captureConns`);
- it always deletes `Proxy-Authorization` from the request, so the credential
  can never reach the target.

`sink.Response` reads the connection's task id and calls
`recordFor(flow, taskID)`. `sink.ClientDisconnected` drops the mapping.

For HTTPS the client first sends `CONNECT` with the credential; the CONNECT
hook stores the mapping, and every inner request on the TLS-intercepted
connection inherits it (inner requests carry no proxy credential).

### 1.8 Exchange ID generation

Before 1.5: `fmt.Sprintf("%d-%04d", now.Unix(), n%10000)` with
`INSERT OR REPLACE`. After 1.5: `unix-<16 hex>` from 64 random bits, plain
`INSERT`. See `IRONBOUND_GATE_A_PHASE_1_5_TRAFFIC_IDENTITY.md`.

### 1.9 SQLite persistence

`recordFor` holds `wmu.Lock` and writes one SQLite transaction:

1. `exchanges` row (unique id, plain INSERT);
2. `exchange_bodies` row;
3. `blob_refs` for spilled bodies;
4. `capture_ownership` row when the capture is attributed (Phase 1.5);
5. `ex_fts` row.

Any error rolls the whole transaction back: an exchange cannot exist without
its ownership row when it was attributed, and vice versa.

### 1.10 Request/response blob persistence

Bodies above `maxInlineBody` spill to the content-addressed blob store before
the transaction opens. `blob_refs` ties them to the exchange. Reads verify the
SHA-256 before serving (Phase 1.4).

### 1.11 PostgreSQL activity recording

The agent runtime records `tool_result` activity rows for every tool call,
including `traffic_search`. This is the evidence ledger; capture ownership is
deliberately not written here (an ordinary tool result is model-facing and must
never mint capture ownership).

### 1.12 Task-scoped traffic search

`traffic_search` runs inside `withScopedLease`. `Manager.scopedTrafficRead`
opens a PG transaction, locks the task row `FOR SHARE`, enumerates the exact
structured citation ids `FOR SHARE`, then runs the SQLite query under
`wmu.RLock`. Phase 1.5 adds the task's `capture_ownership` ids to the same
temp-table scope, so the first search can see the first capture.

### 1.13 Evidence citation and binding

`ActivityCitesTrafficID` accepts only successful `traffic_search` results with
structured JSON ids. Capture ownership does not satisfy it. The normal flow is:

`capture attribution → task-owned search → structured search result → citation → finding binding`.

## 2. Capture paths

| Path | Trusted task id available? | Reaches proxy? | Recorder can attribute? | Persisted? | Survives restart? | Model can forge? |
|---|---|---|---|---|---|---|
| Worker/planner/main in-process HTTP (`doHTTP`) | Yes (`RunInfo.TaskID`) | Yes, via the resolver | Yes (capability → conn → record) | Yes (`capture_ownership`) | Yes | No |
| Worker bash subprocess (`proxyEnv`) | Yes (worker bundle) | Yes (`HTTP_PROXY` userinfo) | Yes | Yes | Yes | No |
| Custom `http` tool with `use_recording_proxy` | Yes when invoked by an agent (`RunInfo` in ctx) | Yes | Yes | Yes | Yes | No |
| Browser MCP (Chromium `--proxy-server`) | No usable credential path | Only in `ARTEX_PROXY_AUTH=optional` | No: unauthenticated connection | Exchange yes, ownership no | Ownership n/a | No (no identity to forge) |
| Chat agent / operator tools on the process token | No task (0) | Yes | Authenticated but unattributed | Exchange yes, ownership no | Ownership n/a | No |
| A local process that bypasses the guard | No | mproxy is loopback-private | No credential ⇒ no task | Exchange maybe, ownership no | Ownership n/a | No |

Notes:

- Chromium cannot send proxy credentials, which is why the browser MCP path
  uses the credential-free address and requires `ARTEX_PROXY_AUTH=optional`.
  Its captures are recorded for the operator but are not owned by any task.
  Assigning them by host/time would be cross-task attribution, so they stay
  inaccessible to agents (fail closed).
- The model can read `HTTP_PROXY` inside its own bash subprocess. That is its
  own capability and it grants nothing beyond its own task. It cannot read
  another task's capability, and the registry is process memory, never a
  request header.
- A `CONNECT` establishes identity for the whole connection. A plain HTTP
  request carries it per request. There is no global "current task" state.

## 3. What changed in Phase 1.5

- `traffic/capture.go` (new): capability registry, resolution, ownership reads.
- `traffic/proxy_guard.go`: accepts capabilities in addition to the process
  token; extracts Basic/Bearer credentials uniformly.
- `traffic/traffic.go`: `capture_ownership` schema, addon attribution,
  `recordFor`, unique exchange ids, ownership in the search/read scope,
  credential stripping.
- `agent/egress_policy.go`, `agent/httpclient.go`: context-aware capture proxy
  selection.
- `server/manager.go`, `server/task_llm.go`, `server/server.go`,
  `server/customtool.go`, `server/server_mgmt.go`: capability issuance,
  resolver installation, revocation, custom-tool wiring.

No PostgreSQL schema change, no `task_id` in `ExchangeMeta`, no change to the
intercept layer, the Judge defaults, `agent/oracle_api.go`, DNS pinning,
scope-expansion, scrubbing or CI.
