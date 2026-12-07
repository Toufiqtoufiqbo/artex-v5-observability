# ARTEX Phase 2.2 — Architecture and Threat Model

Baseline: `main` @ `9b7586459db69384f0e59a8afa6c1b037368aadc` (Phase 2.1 merge,
PR #3). Phase 2.2 branch: `work/phase-2-security-hardening`.

## Verified architecture (from source at baseline)

| Component | Role | Trust boundary |
|---|---|---|
| `server/` | HTTP API, JWT auth (`auth.go`), task lifecycle (`manager.go`), archives, workspace serving | Bearer JWT (HS256 pinned, `verifyJWT`) or GET-only cookie/query token (`extractToken`); operator is a single user principal (`ARTEX`) |
| `agent/` | Planner/workers, tool execution, HTTP tool client (`httpclient.go`), file tools (`fs_containment.go`), bash guard | LLM output is **untrusted input**; deterministic guards mediate tool calls |
| `guard/`, `intercept/` | Guard hooks and interception review | Deterministic application logic, not prompts |
| `traffic/` | MITM recording proxy (go-mitmproxy) behind `proxyGuard`, SQLite store, egress forwarder, archive export/import | Public proxy port is credential-gated (`proxy_guard.go`); upstream dial pinned (`egress_dial.go`) |
| `db/` | PostgreSQL persistence (pgx), transactions, archive snapshot/restore | Task/exploration scoping in queries; archive completion under row locks (`FOR UPDATE`) |
| `evidence/` | Content-addressed blobs, scrubbing, provenance | SHA-256-addressed; scrub before persistence |
| `mcphttp/`, `notify/`, `enrich/`, `selfupdate/` | External integrations | Operator-configured endpoints; redirect handling per client (see findings) |
| `web/` | Frontend | No server-side trust; all authorization must hold in `server/`/`db/` |

## Execution paths traced in Phase 2.2

1. **Proxy client → guard → mproxy → upstream.** Guard authorizes the first
   request head, dials the private mproxy listener, and (after this phase)
   re-authorizes every subsequent non-CONNECT request on the connection.
   Upstream connections exit through `egressForwarder`, which resolves the
   destination itself, rejects mixed/forbidden DNS answers, and dials the
   validated IP literal (hostname preserved for SNI via CONNECT authority).
2. **LLM → file tools.** `fsContainedTool` validates Write/Edit/MultiEdit
   paths against the symlink-resolved session working directory, rejects
   unresolvable (dangling) symlinks and (after this phase) refuses
   multiply-linked targets before delegating to norma. Read tools carry a
   secret-name guard (`jwt.key`, `config.json`, `.env*`, `pgdata` components).
3. **Archive publish/restore.** `extractTaskArchivePackage` verifies SHA-256,
   bounds entry count/total bytes, rejects absolute/`..` paths and non-regular
   entries (symlinks/hardlinks), and creates files with `O_EXCL`.
4. **Task archive completion.** Row locks (`FOR UPDATE OF archive,task`),
   dependent-task check, scoped deletes, then stub state — all in one tx.
5. **API auth.** JWT HS256 pinned (`WithValidMethods`), alg-confusion rejected,
   signing key owner-only enforced at load; data-source failures fail closed
   (documented historical fix retained).

## Threat model (summary)

- **A. Malicious task input** — names/prompts/URLs/assets are adversarial.
- **B. Malicious model output** — tool arguments are untrusted; prompts are
  not authorization.
- **C. Cross-task attacker** — traffic, evidence, workspace, archives,
  findings, conversations, capabilities of task B must be unreachable from A.
- **D. Filesystem adversary** — influenced filenames, symlinks, hardlinks,
  archive entries, operation timing. **Explicit limit:** application checks
  do not isolate ARTEX from a malicious process with unrestricted access
  under the same OS identity.
- **E. Network/DNS adversary** — changing DNS answers, redirects to denied
  destinations, unusual host encodings; policy must hold at dial time.
- **F. Lifecycle/concurrency failures** — pause/delete/shutdown mid-operation,
  DB failure mid-transaction, proxy death after startup.
- **G. Compromised integration** — MCP/webhook/provider endpoints hostile;
  tested only with loopback fakes.

## Out of scope for Phase 2.2

External target scanning, public infrastructure, real credentials/data,
Phase 2.3/3 features, release publication, merging (human-owned).
