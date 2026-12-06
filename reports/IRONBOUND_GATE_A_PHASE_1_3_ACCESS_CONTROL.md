# OPERATION IRONBOUND 1.3 — ACCESS CONTROL (task-scoped raw reads)

## Enforced now (additive, builds clean)
- `traffic_get`: calls `t.rawReadAuthorized(ctx, id)` **before** `t.Get`. Foreign,
  unknown, missing-task, and missing-verifier all return the single uniform error
  `ErrTrafficNotAuthorized` (`traffic id is not authorized for this task`). Raw
  request/response is never assembled for an unauthorized id.
- `traffic_blob`: calls `t.blobReadAuthorized(ctx, hash)` **before** `BlobRange`.
  A content-addressed hash is resolved to the exchange ids that reference it
  (`exchange_bodies.req_blob/resp_blob`); the task must own at least one
  referencing exchange (the bytes are identical to what that owned exchange
  already exposes). Unknown hashes are denied, so blob reads are not an existence
  oracle.
- `traffic_search`: in agent mode (`rawReadAuthz` on) it first requires a trusted
  task + verifier (`authzReady`, fail closed even on empty results), then keeps
  only rows whose id the task owns. Operator mode is unchanged.
- `traffic.OwnershipVerifier` + `SetOwnershipVerifier` + `SetRawReadAuthz` +
  `WithTaskContext` live in the `traffic` package; `traffic` still does not import
  `db` or `agent`.
- `server.Manager.trafficOwnershipVerifier` resolves the trusted task id →
  `tasks.exploration_id` → `db.ActivityCitesTrafficID(ctx, id)`. Fail closed on
  empty/invalid task, missing exploration, unknown id, or lookup error.
- `server.Manager.HostTools` turns on `SetRawReadAuthz(true)`, installs the
  verifier, and returns wrapped (`taskScopedTrafficTool`) tools.

## Operator-global separation
The operator HTTP APIs call `traffic.Traffic.Get/Page/Blob*` directly and never
receive the wrapped agent tools. `rawReadAuthz` stays off until an agent run asks
for host tools. `TestOperatorGlobalRawReadsUnaffected` verifies the operator path
is not scoped.

## Residuals (documented, not hidden)
- `traffic_search` pagination is task-scoped by **output filtering**: a page can
  return fewer than `limit` owned rows because foreign rows are dropped after the
  query; owned rows beyond the current page are not back-filled. Confidentiality
  holds; completeness under pagination is `PARTIAL`.
- `body_contains` still scans the full index internally, then filters results by
  ownership. No foreign content is returned; internal scan/timing is residual.
- Authorization check and the subsequent raw read are separate operations across
  two stores (see TRANSACTION_REVIEW).

STATUS: `traffic_get_authorization=PASS`, `traffic_blob_authorization=PASS`,
`traffic_search_task_isolation=PASS (output confidentiality)`,
`body_contains_task_isolation=PASS (output confidentiality)`,
`operator_global_access_separated=PASS`.
