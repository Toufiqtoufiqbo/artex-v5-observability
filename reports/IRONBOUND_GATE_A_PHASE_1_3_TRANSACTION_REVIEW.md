# OPERATION IRONBOUND 1.3 — TRANSACTION & CONSISTENCY REVIEW

## Authorization vs. read
- `rawReadAuthorized` / `blobReadAuthorized` perform a PG ownership check
  (`server.trafficOwnershipVerifier` → `ActivityCitesTrafficID`) and then the
  handler reads the traffic SQLite store (`Get`/`BlobRange`). These are two
  separate stores with no shared transaction.
- Therefore authorization and content read are **not cross-store atomic**; there
  is no lock held on the PG ownership row while the traffic blob is read, and no
  bounded authorization lease. A concurrent activity mutation between the check
  and the read is a residual TOCTOU (the activity ledger is effectively
  append-only for this path, so practical exposure is low but not proven zero).
- `blobReadAuthorized` resolves hash→exchange ids and checks ownership per id
  inside one process call; the id set is not pinned against concurrent deletion,
  so a blob could be deleted between resolution and `BlobRange` (read then simply
  fails; it cannot return foreign content).

## Evidence path (Gate A + 1.1, preserved)
- `evidence.Record`/`Bind` re-verify ownership inside `WithEvidenceTx` after
  `LockTaskEvidenceTx` / `LockFindingEvidenceTx`, using
  `db.ActivityCitesTrafficIDTx` (`FOR SHARE`, exact token) and
  `verifyOwnershipTx`/`findingExplorationTx`.
- Advisory xact lock `findingEvidenceLockKey` plus `FOR UPDATE` on the finding
  stabilizes task identity across the binding.
- Residuals unchanged: `prepare` reads traffic outside the PG transaction; some
  `activity` mutation paths do not take the advisory lock; `traffic` and PG are
  separate stores.

STATUS: `transaction_consistency=PARTIAL` (no cross-store atomicity claim),
`ownership_check_inside_persistence_transaction=PASS` (evidence path preserved).
