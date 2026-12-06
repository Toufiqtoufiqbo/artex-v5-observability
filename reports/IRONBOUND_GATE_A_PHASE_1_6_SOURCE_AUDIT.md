# ARTEX OPERATION IRONBOUND 1.6 — SOURCE-LEVEL SECURITY AUDIT

**Scope:** Gate A finalization. Baseline `8f37c3af38f1ff22a87e009a8500579b4f338c7f`,
root tree `b28fed0c48c4f053387293ace098691cd4c7bad1`, branch
`work/ironbound-gate-a`. No commit/push/merge/tag/release.

This audit was performed on the actual working tree, which contains the
uncommitted Gate A 1.0–1.5 implementation. Line references are to the working
tree at audit time.

## 1. Trusted identity flow

```
PG tasks(id, exploration_id)
  → Server.agentsForTask (server/task_llm.go)
      taskIDNum := ParseInt(t.ID)
      proxyAuth := Manager.ProxyAuthAddrForTask(taskIDNum)
  → Worker/Planner/MainAgent.SetProxy(addr, proxyAuth, ca)
  → agent.RunInfo.TaskID in the execution context
      (used by the context-aware capture proxy resolver)
  → traffic.ensureTaskCaptureToken: crypto/rand 128-bit opaque capability
  → HTTP client / bash env presents it as Proxy-Authorization
  → proxyGuard.authorized validates it
  → sink.Requestheaders resolves it to a task id, stores conn → task
  → recordFor persists exchange + capture_ownership atomically
  → taskScopedTrafficTool injects RunInfo.TaskID into traffic.WithTaskContext
  → withScopedLease → Manager.scopedTrafficRead (PG task/activity FOR SHARE)
  → queryScoped: citation ids ∪ capture_ownership ids before COUNT/LIMIT/OFFSET
  → traffic_get / traffic_blob: cited OR owned, under the same lease
  → activity tool_result (structured traffic_search JSON)
  → ActivityCitesTrafficID → Finding evidence binding
```

The task id is database-assigned and server-originated. No step parses a task
id from model arguments, request headers, URLs, or request bodies.

## 2. Security-sensitive operations

| Operation | Identity origin | Model influence | Validator | Authorizer | Auth before access | Atomic with DB changes | Dependency failure |
|---|---|---|---|---|---|---|---|
| `Manager.ProxyAuthAddrForTask` (`server/manager.go`) | `t.ID` from the task registry | None | server (trusted caller) | n/a | n/a | n/a (in-memory registry) | Falls back to the process token: capture continues, ownership absent (fail closed) |
| `Traffic.ensureTaskCaptureToken` (`traffic/capture.go`) | passed task id | None | `crypto/rand` generation | n/a | n/a | `sync.Map` LoadOrStore | Returns error; caller falls back unattributed |
| `proxyGuard.authorized` (`traffic/proxy_guard.go`) | `Proxy-Authorization` credential | Model can send headers, but only a valid secret grants | constant-time compare for the process token; exact registry lookup for capabilities | the gate rejects before mproxy | Yes | n/a | 407; nothing reaches mproxy |
| `sink.Requestheaders` (`traffic/traffic.go`) | the same credential | Headers ignored except the credential | `captureTaskForToken` | sets connection identity | before forwarding | connection map | no mapping → no ownership |
| `recordFor` (`traffic/traffic.go`) | connection identity | None | n/a | n/a | n/a | exchange + bodies + refs + ownership + FTS in one SQLite tx | rollback: no exchange, no ownership |
| `queryScoped` (`traffic/traffic.go`) | trusted ctx task id + PG lease | Tool args only filter host/body/page | `withScopedLease` | SQL temp-table scope | Yes (scope before COUNT/LIMIT) | read-only tx | empty/denied |
| `traffic_get` (`traffic/traffic.go`) | trusted ctx task id | id argument only selects | `withScopedLease` | cited OR owned check | Yes | read-only | uniform denial |
| `traffic_blob` (`traffic/traffic.go`) | trusted ctx task id | hash argument only selects | `withScopedLease` | at least one referencing exchange cited OR owned; SHA-256 verified | Yes | read-only | uniform denial |
| `ActivityCitesTrafficID` (`db/activity_evidence.go`) | exploration from the task row | None (activity rows are runtime-written) | structured JSON parser | exact id + same exploration + successful `traffic_search` | Yes | PG read | false |
| `trafficEvidenceVerifier.VerifyFact` (`server/evidence_verifier.go`) | `taskID` from the agent runtime | Claim text is model-written | `ActivityCitesTrafficID` | citation check now runs BEFORE `traffic.Get` (fixed in 1.6) | Yes | PG read + traffic read | error, no binding |
| `evidence.Store` binding (`evidence/store.go`) | task/exploration from the finding record | Finding payload is model-written | ownership revalidation in tx | `ActivityCitesTrafficID` | Yes | PG tx | rollback |
| Operator traffic API (`server/server.go` `getTraffic*`, `deleteTraffic*`) | JWT operator session | n/a | HTTP auth middleware | explicit operator path | Yes | n/a | error |
| Archive export/import (`traffic/archive.go`) | operator action | n/a | version + blob SHA-256 | operator-only; ownership never imported | n/a | SQLite tx for import | error; no ownership created |

## 3. Alternative paths inspected

- `Traffic.Get` is exported and used by `trafficEvidenceVerifier` and operator
  UI. The verifier path is now citation-checked first. The UI path is the
  explicit operator surface.
- `Traffic.Search`, `Page`, `Hosts`, `Count`, `DeleteHost`, `DeleteAll` have no
  agent tool callers; they serve the operator UI/API.
- `Traffic.ExportHosts` / `ImportArchive` are only called by the task
  archive/restore service (operator action) and tests.
- `traffic.ReadEvidence` / evidence snapshot paths are operator/evidence
  export surfaces, not agent tools.
- `traffic.Tools()` is the only agent-facing surface; `HostTools` wraps every
  tool in `taskScopedTrafficTool`.

## 4. Findings

1. **Fixed (1.6):** `trafficEvidenceVerifier.VerifyFact` read the exchange
   before proving the task cited it. No content was returned to the model, but
   authorization now precedes data access as required. File:
   `server/evidence_verifier.go`.
2. **Fixed (1.6):** exchange ids now use 128 random bits instead of 64.
   `traffic/traffic.go:newExchangeID`.
3. **Fixed (1.6):** capture capability revocation also runs when a task is
   archived/stopped (`server/task_archives.go`), not only on delete/rebuild.
4. **Accepted limitation:** browser/MCP captures are unowned because Chromium
   cannot present proxy credentials; proven agent-invisible and uncitable
   (`TestUnownedCaptureIsOperatorOnlyAndUncitable`).
5. **Accepted limitation:** the legacy no-lease traffic path (tests only)
   filters output after querying. It never returns foreign rows, but
   pagination is incomplete. Production installs the lease in `HostTools`.
6. **Accepted limitation:** no distributed PG/SQLite atomicity; the read lease
   is not a cross-store transaction.

## 5. Test evidence

- `traffic`: `TestCaptureBootstrapFirstExchange`,
  `TestCaptureHttpsConnectAttributionAndRestart`,
  `TestCaptureInvalidCapabilityFailsClosed`,
  `TestCaptureWithoutTaskCapabilityIsOrphaned`,
  `TestCaptureCapabilityLifecycle`, `TestCaptureOwnershipAuthorizesBlob`,
  `TestConcurrentCaptureIsolation`, `TestConcurrentRecordUniqueIDsAndOwnershipRollback`,
  `TestExchangeIdentityCollisionSafety`,
  `TestArchiveRestoreLeavesExchangesUnowned`, `TestModelSuppliedTaskIDIgnored`,
  plus the 1.3/1.4 confidentiality, lease, blob and scoped-search tests.
- `server`: `TestCaptureOwnershipBootstrapsSearchAndKeepsCitationSeparate`,
  `TestUnownedCaptureIsOperatorOnlyAndUncitable`, the lease/rollback tests and
  the finding workflow tests.
- `db`: citation acceptance/rejection, same-transaction visibility, rollback.
