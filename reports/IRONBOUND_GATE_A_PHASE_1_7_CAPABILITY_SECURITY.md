# ARTEX OPERATION IRONBOUND 1.7 — CAPABILITY EXPOSURE AUDIT

**Scope:** Gate A capture capability only. Baseline
`8f37c3af38f1ff22a87e009a8500579b4f338c7f`, branch
`work/ironbound-gate-a`. No commit/push/merge/tag/release.

## 1. Capability definition

- One opaque capability per active task, generated with `crypto/rand` 16 bytes
  (128 bits), hex-encoded (`traffic/proxy_guard.go: newProxyToken`).
- Stored only in memory: `captureTokens` (token -> task) and `captureByTask`
  (task -> token). Not written to PostgreSQL, SQLite, logs, telemetry, or temp
  files.
- Delivered as proxy-URL userinfo (`http://artex:<token>@127.0.0.1:<port>`).
- Presented as `Proxy-Authorization`; always stripped before forwarding, so the
  target never sees it.
- Resolves to a task id only for capture ownership. It is not a read credential:
  reading captured traffic still requires the separate ownership/lease checks.

## 2. Exposure audit by vector

| Vector | Finding | Evidence | Disposition |
|---|---|---|---|
| Worker environment / BashEnv | Capability is placed in `HTTP_PROXY`/`HTTPS_PROXY` for the task's own bash tool and in the agent HTTP clients. This is required for attribution. | `agent/worker.go:512`, `agent/chat.go:155`, `agent/planner.go:454`, `agent/mainagent.go:168`; `BashEnv` tests | Intended trusted path |
| Child processes | Bash descendants inherit the proxy environment by design. Custom-tool child processes use an explicit allowlist (`scriptChildEnv`) that does not add the task capability; it can inherit only an operator-configured `HTTP_PROXY` already present in the server environment. | `server/customtool.go: scriptChildEnv`, `customtool_proxy_test.go` | Intended; no per-task capability injected into custom tools |
| HTTP errors / 407 | Unknown, malformed, or revoked credentials return a fixed 407 with no body and no echo. The proxy-config parse error is fixed text, not the raw URL. | `traffic/proxy_guard.go: writeProxyAuthRequired`; `agent/egress_policy.go: parseCaptureProxy`; `TestCaptureCredentialNotInProxyError`, `TestCaptureProxyErrorDoesNotEchoCredential` | Closed |
| Application logs | Capability issue logs only the task id and error; issue/revoke paths log no token. A scan of 90 Gate A 1.6/1.7 logs found no `artex:<hex>` userinfo credential. | `traffic/capture.go:108`; log scan of `gate-a-1.6*`, `gate-a-1.7*` | No capability leak |
| Diagnostics API | Endpoints expose aggregated metrics/events and telemetry event metadata; no process environment, proxy URL, or capability. | `server/diagnostics.go` | No exposure |
| Telemetry | Records task/run ids, event metadata, and LLM token counts. No proxy or capability fields. | `telemetry/event.go`, `telemetry/metrics.go` | No exposure |
| Serialization / API responses | `ProxyAddr()` is credential-free and is what status/config responses return. `ProxyAuthAddr`/`ProxyAuthAddrForTask` are internal-only comments and call sites. No JSON tag or response field carries the capture token. | `server/manager.go: ProxyAddr/ProxyAuthAddr`; `server/server.go:3334`; grep for JSON proxy/token fields | No exposure |
| Temp files / persistence | The capability lives in memory only. The capture SQLite schema stores exchanges and `capture_ownership(exchange_id, task_id, ...)`, not the token. Proxy CA files contain the CA certificate, not the credential. | `traffic/capture.go` maps; `capture_ownership` schema/usages; `archive_ownership_test.go` | No persistence |
| Same-user OS process inspection | A process running as the same OS user could inspect another process's environment or memory on the host. The capability grants attribution for that task, not read access to other tasks. | OS boundary; application read authorization is separate | Documented residual, accepted for Gate A |

## 3. Revocation and fail-closed behavior

- Archive and delete call `StopTask` and then `revokeTaskCaptureToken`.
- Revoke removes the token from both indexes under `captureMu`; subsequent
  requests with the old credential get 407 and write no exchange/ownership.
- Existing keep-alive connections re-resolve the token at response time, so a
  revoke between requests stops new ownership on the same connection.
- A presented credential that no longer resolves deletes the connection's
  previous attribution instead of inheriting it.
- Missing/unknown token: exchange may be recorded for the operator but stays
  unowned; agent reads/citations fail closed.
- Historical ownership is durable and is not rewritten by revocation.

Tests:

- `TestRevokedCapabilityDoesNotOwnExistingConnection`
- `TestConcurrentCaptureCapabilityIssueRevoke`
- `TestCaptureCredentialNotInProxyError`
- `TestCaptureProxyErrorDoesNotEchoCredential`
- `TestArchiveRevokesCaptureCapabilityAtProxy`
- `TestDeleteRevokesCaptureCapabilityAtProxy`
- `TestCaptureInvalidCapabilityFailsClosed`
- `TestCaptureWithoutTaskCapabilityIsOrphaned`

## 4. Findings

### 4.1 Fixed: credential echo in parse error

`parseCaptureProxy` used to return `url.Parse`'s error, which quotes the raw URL
including `artex:<token>@`. Fixed to return `capture proxy: invalid address`.
Regression test uses a fake 32-hex credential and asserts it is absent.

### 4.2 Fixed: keep-alive connection kept old ownership

`captureConns` stored a resolved task id. A connection authenticated before a
revoke continued owning new requests. Fixed by storing the token and
re-resolving at response time; reproduced on the pre-fix tree and verified after
the fix.

### 4.3 Hardened: issue/revoke publication order

Issue and revoke now share `captureMu`. The forward index is published first and
the reverse index before unlock, so revocation cannot miss a published token.
The concurrent issue/revoke stress test passes. The exact interleaving was not
reproduced before the change in 10 x 1500 iterations, so this is reported as
hardening/defect-by-audit, not as a reproduced race.

### 4.4 Residual: operator upstream proxy in a log

`server/manager.go:457` logs the raw operator-configured `global_proxy` when the
upstream is rejected. It is not the per-task capture capability, but it may
contain upstream credentials. Pre-existing; not expanded in this phase.

## 5. Conclusion

The capture capability is per-task, random, memory-only, fail-closed, revoked on
archive/delete, effective on existing connections, and absent from errors,
logs, diagnostics, telemetry, API serialization, and temp files. The only
remaining exposures are the intentional delivery to the task's own tools and
the OS-level same-user boundary; neither is a cross-task read path.
