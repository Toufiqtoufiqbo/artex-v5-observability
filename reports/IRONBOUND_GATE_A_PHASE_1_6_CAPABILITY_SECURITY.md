# ARTEX OPERATION IRONBOUND 1.6 — CAPTURE CAPABILITY SECURITY

**Scope:** Gate A only. Baseline `8f37c3af…`. Source: `traffic/capture.go`,
`traffic/proxy_guard.go`, `server/manager.go`, `server/task_llm.go`.

## 1. Generation

- `newProxyToken` (`traffic/proxy_guard.go`) reads 16 bytes from `crypto/rand`
  and hex-encodes them: 128 bits of entropy.
- `ensureTaskCaptureToken` stores it under the task id. It is not derived from
  the task id, the timestamp, or any counter; two tasks get independent random
  secrets (`TestCaptureCapabilityLifecycle`).
- If randomness fails, `ensureTaskCaptureToken` returns an error.
  `ProxyAuthAddrForTask` logs the failure (task id and error only) and falls
  back to the process token: capture still works, but **no ownership** is
  recorded. That is fail-closed for authorization, not a silent grant.

## 2. Acceptance sources

The only place a capability is read is `Proxy-Authorization` at the proxy
boundary (`proxyGuard.authorized`, `sink.Requestheaders`). It is never read
from:

- model tool arguments (the registry has no tool-argument path);
- arbitrary headers other than the proxy credential itself;
- URL parameters;
- request or response bodies.

`TestCaptureBootstrapFirstExchange` sends `X-Task-ID`, `X-Artex-Task-ID` and
`X-Exploration-ID: 999`; the owner remains the capability's task (501).
`TestModelSuppliedTaskIDIgnored` passes `task_id`/`taskID` tool arguments and
the trusted context still decides.

## 3. Confidentiality

| Surface | State |
|---|---|
| Prompts | Never included. `ProxyAddr` is credential-free. |
| Tool output | Never included; traffic tools return exchange data only. |
| Request/response to target | `sink.Requestheaders` deletes `Proxy-Authorization` before mproxy forwards. The test target asserts it never sees the header. |
| Logs | No log statement prints the token or the auth address (grep of the tree). The only capability-related log prints the task id and an error. |
| API | `Manager.ProxyAddr` is credential-free; `ProxyAuthAddr` is not exposed by API handlers. |
| Reports | No token appears in any report. |
| Errors | Generic messages (`traffic id is not authorized for this task`, 407 at the gate) contain no credential. |
| Agent-visible state | The credential lives in the worker's proxy URL / bash env, which is the intended presentation channel. It is not serialized into transcripts or activity rows. |

## 4. Comparison and lookup

- The process token is compared with `subtle.ConstantTimeCompare`.
- Task capabilities are looked up as exact keys in a `sync.Map`. There is no
  prefix comparison and no "closest match"; an unknown token returns false.
- A capability is a bearer secret by design: possession is the authority. A
  local process of the same OS user that can read the worker's environment
  could present it, which is bounded by the single-user threat model.

## 5. Lifecycle and concurrency

- One capability per task (`captureByTask`), created with
  `LoadOrStore` so concurrent issue calls converge on one token.
- Reissue replaces the token; revoke removes it from both maps.
- Revoked when the agent bundle is invalidated, when a task is deleted, and
  (added in 1.6) when a task is archived/stopped.
- Restart: the registry is memory-only, so new capabilities are issued.
  Persisted `capture_ownership` rows are unaffected. A new capability can only
  own **new** captures: ownership is written per exchange id at capture time,
  and there is no "claim existing exchange" operation.
  `TestCaptureHttpsConnectAttributionAndRestart` proves the historical exchange
  stays owned by task 601 after restart and is unreadable by task 602.
- `ClientDisconnected` drops the connection → task mapping so a reused
  connection id cannot inherit an identity.
- A failed/revoked/unknown capability yields no ownership; the exchange is
  operator-only.

## 6. Regression tests

- `TestCaptureCapabilityLifecycle` — stable per task, distinct across tasks,
  revoke is task-local, reissue changes the secret, process token owns nothing,
  unknown token rejected.
- `TestCaptureInvalidCapabilityFailsClosed` — 407, target not reached, no
  exchange recorded.
- `TestCaptureBootstrapFirstExchange` — forged headers ignored; credential
  stripped.
- `TestCaptureHttpsConnectAttributionAndRestart` — restart semantics.
- `TestConcurrentCaptureIsolation` — concurrent identical-URL captures keep
  distinct owners.

## 7. Verdict

`capability_generation = PASS`
`capability_confidentiality = PASS`
`capability_lifecycle = PASS`
`capability_restart_semantics = PASS`
`capability_forgery = PASS`

Residual: bearer-secret exposure through the worker environment is inherent to
the proxy-userinfo design; it is not logged or serialized elsewhere.
