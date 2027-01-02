---
status: current
last-verified: 2027-01-02
verified-by: local source inspection of lever eda96d2 and archimedes 010a43f7, plus 7 authoritative web sources
task: tsk_7efa9aa9-9aab-4de7-9f9f-d3cb1991f41c
---

# Archimedes Management Console — evidence research

## Executive summary

**Settled research question:** what evidence and boundaries are required before each phase of the Archimedes Management Console can be designed and built?

The current lever tree provides a useful personal baseline: OIDC human sessions, per-user device listing and revocation, pairing, settings with whole-document compare-and-swap, sync-record metadata and ciphertext export, and presence leases. It does **not** provide a settings-content viewer, backup history, snapshot/restore API, MCP catalogue, organisation/team model, or managed-policy engine (`lever@eda96d2:internal/web/routes.go:390-433`, `internal/server/routes.go:334-396`, `internal/store/migrations/0007_total_sync.sql:316-339`).

The committed desktop tree contains more advanced recovery and MCP code than this lever tree exposes. In particular, desktop snapshot code names lever routes at `ec0fb01`, while that revision is not present in this lever checkout and the current lever route table has no snapshot routes (`archimedes@010a43f7:src-tauri/src/lever/sync/snapshot.rs:1-48`; `lever@eda96d2:internal/server/routes.go:383-396`). No deployed server was tested, so desktop compatibility is unresolved rather than disproved.

**Recommendation:** use this report as an evidence baseline, not as approval to build the whole epic. Phase 1 can explore the personal console using present data. Recovery, configuration delivery, MCP, and organisation phases must first reconcile the lever/desktop contracts and make their security and delivery semantics explicit.

## Findings

### 1. What the current personal surface can support

| Area | Verified current lever behavior | Consequence for the console |
|---|---|---|
| Human identity | OIDC provisions `users`; human sessions are server-side records with hashed session ids (`lever@eda96d2:internal/store/migrations/0004_users_provisioning_and_sessions.sql:160-180`; `docs/decisions/0003-human-session-and-federated-subject-scoping.md`). | Reuse the existing human-session boundary; a console is not a device credential. |
| Installations | `/` and `/devices` list the signed-in user's devices; `/devices/revoke` revokes only an owned device (`lever@eda96d2:internal/web/routes.go:390-396`; `internal/web/handlers_devices.go:75-165`). | Listing and revocation already exist; presentation and safe recovery explanations are new. |
| Pairing | The website can mint a pairing code behind a human session; the API claim is single-use (`lever@eda96d2:internal/web/routes.go:395-396`; `internal/server/routes.go:132`). | A guided pairing flow can reuse the existing mint/claim contract. |
| Presence | Presence is an in-memory lease: recent evidence of reachability, never proof that a device is absent (`lever@eda96d2:internal/presence/presence.go:1-24`). | Label reachability and last-used as separate, bounded facts. |
| Settings | The device API stores one opaque document per user with `If-Match` CAS; the website exposes metadata and reset, not document content (`lever@eda96d2:internal/server/routes.go:334-344`; `internal/web/settings_view.go:55-94`; `cmd/lever/web_settings.go:72-129`). | A content viewer or editor is a new security and product decision, not an existing feature. |
| Sync records | The website lists record metadata and downloads selected ciphertext, capped at 500 record ids per request (`lever@eda96d2:internal/web/handlers_sync.go:77-86,131-175,230-275`). | The current page can explain current stored metadata, but not historical recovery points. |
| Backup / restore | The schema stores current records and a per-user version sequence; record updates overwrite current state and there is no snapshot/backup table or restore route in this tree (`lever@eda96d2:internal/store/migrations/0007_total_sync.sql:316-339`; `internal/server/routes.go:383-396`). | “What backups happened” cannot be answered from current lever data. |
| MCP | No MCP catalogue or management route exists in lever (`lever@eda96d2:internal/server/routes.go`; repository search). | This is new cross-project functionality. |
| Organisations / teams | The schema and authenticated principal are user-scoped; there is no organisation, team, role, or policy model (`lever@eda96d2:internal/store/migrations/0002_users_and_owner.sql:89-107`; `internal/auth/scope.go:27-62`). | The enterprise phases require new authorization boundaries. |

### 2. Desktop compatibility and recovery evidence

**Verified from the committed desktop revision `010a43f7`:**

- Installer targets include Windows NSIS, macOS app/dmg, and Linux AppImage/deb/rpm (`archimedes@010a43f7:src-tauri/tauri.conf.json:28-31`). This is packaging evidence, not a complete supported-platform or runtime-test matrix.
- The desktop sync loop explicitly pushes on change and pulls on a timer; each HTTP request has a 30-second timeout, and failures are logged/backed off rather than providing an evidenced offline outbox (`archimedes@010a43f7:src-tauri/src/lever/sync_loop.rs:7-30`; `src-tauri/src/lever/client/types.rs:63-68`). Offline catch-up must therefore be verified, not assumed.
- The desktop settings projection contains exactly `enabled`, `notifyQuestions`, and `notifyFinished`; `controlEnabled` and vault-keyring preferences are deliberately local-only (`archimedes@010a43f7:src-tauri/src/lever/settings.rs:59-116,232-248`). The server's settings version is not evidence that an installation applied a revision.
- Desktop conflict handling re-reads, reapplies the pending edit, and retries with a bounded merge count; giving up leaves the server document intact but the local edit unpushed (`archimedes@010a43f7:src-tauri/src/lever/settings.rs:155-200,347-440`).
- Desktop snapshot code describes a staged, validated, destructive replace operation and explicitly pushes nothing (`archimedes@010a43f7:src-tauri/src/lever/sync/snapshot.rs:1-48`; `src-tauri/src/lever/sync/replace.rs:1-35`). Its wire contract names `/v1/sync/snapshots` and `/v1/sync/snapshots/{id}/records` at lever `ec0fb01` (`archimedes@010a43f7:src-tauri/src/lever/client/tests/snapshot.rs:1-22`).
- Desktop client code also names `/v1/sync/vault/key` (`archimedes@010a43f7:src-tauri/src/lever/client/http.rs:89-102`), while current lever's `GET /v1/sync/vault` deliberately returns derivation inputs but not the wrapped key (`lever@eda96d2:internal/server/handlers_sync_vault.go:85-113,170-220`).

**Unresolved:** the referenced lever revisions are absent from the local object store, and no deployed lever was queried. The correct conclusion is **compatibility unknown**, not “desktop is incompatible.” A deployed-version check and an end-to-end restore test are required.

### 3. Credential ownership, recovery security, and tenant isolation

- Device tokens, human sessions, and pairing codes have different lifetimes and revocation mechanisms; device tokens are revocation-only and stored as hashes, while human sessions are deleted/expire server-side (`lever@eda96d2:docs/decisions/0002-device-token-lifetime-revocation-and-scope.md`; `docs/decisions/0003-human-session-and-federated-subject-scoping.md`; `internal/auth/scope.go:27-62`). They must not be treated as interchangeable console credentials.
- Current isolation is primarily application SQL owner predicates, with user id bound into settings/sync cryptographic AAD; it is not PostgreSQL row-level security (`lever@eda96d2:internal/store/store_sync.go:22-42`; `internal/settings/settings.go`; `internal/sync/vault.go`).
- Legacy settings are decryptable by the lever process using the operator master key; total-sync records are ciphertext-only at the server, but ADR 0007 explicitly says the server-held wrapped recovery key means lever is not zero-knowledge in full (`lever@eda96d2:docs/decisions/0006-settings-sync.md`; `docs/decisions/0007-total-sync-e2ee.md`, Decision 8; `internal/server/handlers_sync_vault.go:85-113`).
- There is no general security-audit trail comparable to the metadata-only control-command ledger; mutable user/profile changes are not comprehensively audited (`lever@eda96d2:internal/store/migrations/0010_control_commands.sql:89-106`; `lever@eda96d2:docs/decisions/0008-users-email-and-the-oidc-email-scope.md`).

**Security consequences (inference/recommendation):** organisation membership must not implicitly grant access to private installations, settings, sync plaintext, credentials, or recovery keys. Every tenant-owned route needs server-side authorization and negative-path tests; audit records must exclude secret values and plaintext payloads. OWASP specifically calls for verified tenant context, authorization on every tenant-owned path, and onboarding/offboarding tests (https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html).

### 4. Personal configuration evidence

- `user_settings` is one JSON document per user with a server version and timestamp; there is no schema version, field taxonomy, merge service, or per-installation delivery state (`lever@eda96d2:internal/store/migrations/0006_settings_sync.sql:176-180`; `internal/store/store_settings.go:194-198,357-396`).
- The website's metadata-only behavior is deliberate; ADR 0006 rejected a document viewer for that feature, while ADR 0007 made a narrower reversal for sealed sync records (`lever@eda96d2:docs/decisions/0006-settings-sync.md`, Decision 13; `docs/decisions/0007-total-sync-e2ee.md`, Decisions 10–11).
- The committed desktop client syncs only three lever flags and handles conflicts client-side; it does not establish a shared desktop/web schema for the wider settings document (`archimedes@010a43f7:src-tauri/src/lever/settings.rs:232-248,347-440`).
- Consequently, portable preferences, machine-local values, sensitive material, schema versioning, conflict UI, pull/push delivery, offline catch-up, per-install overrides, and `saved`/`pending`/`applied`/`failed` states remain undecided evidence gaps.

### 5. Integrations and MCP evidence

- Lever has no MCP management surface. The committed desktop does have MCP definitions and credential handling: global `~/.pi/agent/mcp.json`, desktop `settings.json`, and project `.pi/mcp.json` layers, merged by name with project > desktop > global precedence (`archimedes@010a43f7:crates/archimedes-codes-harness-mcp/src/config.rs:1-58`).
- Desktop MCP definitions can include stdio `command`, `args`, `env`, and `cwd`, or HTTP `url`, `headers`, `auth`, and `bearerTokenEnv`; authentication can be none, bearer, or OAuth (`archimedes@010a43f7:crates/archimedes-codes-harness-mcp/src/types.rs:1-24`). Syncing such definitions verbatim would risk credentials and local execution behavior.
- Official MCP guidance recommends authorization for servers handling user data or administrative actions, says stdio servers should retrieve credentials from the environment, forbids token passthrough, and calls for per-client consent and SSRF protections for relevant proxy deployments (https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/authorization; https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices).

**Consequence:** a console may catalogue reviewed definitions and their management source, but definitions, credentials, permissions, and local execution consent are separate security decisions.

### 6. Organisations, teams, and policy precedence

- Current lever has no organisation/team/role schema and no policy engine. Device `scope` is a credential permission, not a human role or entitlement (`lever@eda96d2:internal/auth/scope.go:27-62`; `CONTEXT.md`, “Scope”).
- Established systems demonstrate different, non-interchangeable semantics: Kubernetes RBAC permissions are purely additive and have no deny rules (https://kubernetes.io/docs/reference/access-authn-authz/rbac/); AWS explicit deny overrides allow and permission boundaries intersect grants (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html); Google Cloud list-rule deny values take precedence, while boolean rules use the nearer resource value (https://docs.cloud.google.com/organization-policy/hierarchy-evaluation).
- PostgreSQL row security can provide default-deny defense in depth, but table owners normally bypass it and superusers/`BYPASSRLS` roles always bypass it; request-role and transaction-context discipline are required (https://www.postgresql.org/docs/current/ddl-rowsecurity.html).

**Trade-off:** additive role grants are simpler but cannot express a corporate prohibition; deny-overrides can express guardrails but require a deterministic, tested precedence rule. “Last write wins” is not an adequate policy model. Private personal data and credentials should remain outside organisation-admin reach unless an explicit, separately authorized boundary is designed.

## Evidence

### Local primary sources

- Lever revision inspected: `eda96d25bf532f5ddf215e067411ab099b203538`.
- Desktop committed revision inspected: `010a43f7f431b8672034b2b34459a9ba45d7fbb3`. The desktop working tree also contains unrelated uncommitted changes; findings here use committed files only.
- Key local evidence: `lever@eda96d2:internal/web/routes.go`, `internal/web/handlers_devices.go`, `internal/web/settings_view.go`, `internal/web/handlers_sync.go`, `internal/server/routes.go`, `internal/server/handlers_sync_vault.go`, `internal/store/migrations/0002_users_and_owner.sql`, `0004_users_provisioning_and_sessions.sql`, `0006_settings_sync.sql`, `0007_total_sync.sql`, `0010_control_commands.sql`; `archimedes@010a43f7:src-tauri/src/lever/sync/snapshot.rs`, `src-tauri/src/lever/sync/replace.rs`, `src-tauri/src/lever/settings.rs`, `src-tauri/src/lever/sync_loop.rs`, `crates/archimedes-codes-harness-mcp/src/config.rs`, `crates/archimedes-codes-harness-mcp/src/types.rs`.

### External sources

1. OWASP, *Multi-Tenant Application Security Cheat Sheet* — https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html
2. AWS, *IAM policy evaluation logic* — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
3. Google Cloud, *Organization Policy hierarchy evaluation* — https://docs.cloud.google.com/organization-policy/hierarchy-evaluation
4. Kubernetes, *Using RBAC Authorization* — https://kubernetes.io/docs/reference/access-authn-authz/rbac/
5. PostgreSQL, *Row Security Policies* — https://www.postgresql.org/docs/current/ddl-rowsecurity.html
6. Model Context Protocol, *Authorization* — https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/authorization
7. Model Context Protocol, *Security Best Practices* — https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices

These external sources are authoritative for their own systems or protocol guidance; they do not prove a lever deployment's behavior.

## Unresolved contradictions

1. **Snapshot terminology and implementation:** `CONTEXT.md` defines a snapshot as a named immutable capture, and committed desktop code expects a snapshot API, but this lever tree has neither that API nor snapshot storage; its browser “snapshot” is a ciphertext export (`lever@eda96d2:CONTEXT.md`, “Snapshot”; `internal/web/sync_view.go:1-35`; `archimedes@010a43f7:src-tauri/src/lever/sync/snapshot.rs:1-48`).
2. **Recovery-key delivery:** ADR 0007 describes a wrapped recovery key deliverable to an authenticated device, while current lever's vault GET deliberately withholds it and desktop code names a different route (`lever@eda96d2:docs/decisions/0007-total-sync-e2ee.md`, Decision 8; `internal/server/handlers_sync_vault.go:85-113`; `archimedes@010a43f7:src-tauri/src/lever/client/http.rs:89-102`).
3. **Revision skew:** desktop source references lever `ec0fb01`, which is absent locally. This may be stale source, an unpublished revision, or a different deployed server; the evidence cannot choose among those explanations.

## Gaps

1. **Compatibility first:** reconcile the lever and desktop revisions against an actual deployed lever; verify snapshot and vault-key routes and run an end-to-end restore test before promising recovery.
2. **Backup guarantee:** define what a completed snapshot includes, retention/deletion, consistency, encryption, export compatibility, and a tested restore path; stop using “backup” for a current-record manifest.
3. **Desktop contract:** establish supported platforms/runtime coverage, offline behavior, the shared settings schema and field classification, conflict behavior, and delivery/application states.
4. **Credential and tenancy boundary:** decide what organisation admins may manage, explicitly excluding private credentials and plaintext by default, and test every tenant-owned path.
5. **MCP boundary:** define definition ownership, credential storage, permission grants, execution consent, and SSRF/egress controls separately.
6. **Policy and rollout:** choose deterministic policy precedence, membership/departure semantics, audit visibility, revision/rollback behavior, and distinct pending/applied/failed states.

**Next step:** reconcile the deployed lever/desktop API contract first; then return to the personal-console phase with present-data UX decisions.
