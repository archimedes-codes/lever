---
status: current
last-verified: 2026-12-14
verified-by: design session with the owner, 2026-12-14 — three owner forks answered; evidence base is docs/research/settings-sync-schema-contract-and-secrets.md
task: tsk_935a89c0-c1d6-4011-bafd-0e1b20a9f0b3
---

# Settings sync design — one blob per user, a version as the ETag, AES-GCM at rest

**The evidence base is `docs/research/settings-sync-schema-contract-and-secrets.md`** — six angles,
2026-12-14, marked `status: current`. That file is the argument and the citations; this file is the
decision. It is marked `status: current`, not `superseded`, so it stays as written.

Three owner forks were answered on 2026-12-14 and every section below follows from them:

| Fork | Answer |
|---|---|
| Terminology for the settings-side boundary | **Name only the exception** — "machine-local settings". No taxonomy, and the word "scope" stays ADR 0005's. |
| Does lever understand settings keys? | **No. One blob per user.** lever is a dumb store; the client owns the synced/machine-local boundary. |
| What "protected at rest" costs | **Stdlib AES-256-GCM, one DEK per user, key from env** — and say plainly what it does not buy. |

**The settled question this answers.** What shape a user-scoped settings sync takes in lever —
schema, wire contract, conflict semantics and at-rest protection — such that two devices of one
user sync identically and no cross-user read or write is possible.

## Terminology

One term is added to `CONTEXT.md` and it is deliberately the *only* one.

**Machine-local settings**:
Settings a device keeps for itself and never pushes, because their meaning depends on where the
device is — a path, a socket, a display. The boundary is enforced by the **client**, not by lever:
lever stores one opaque document per user and cannot tell a machine-local value from any other, so
a client that pushes one has pushed it. lever's job is to store it faithfully and to *not* imply a
guarantee it cannot keep.
_Avoid_: **scope** (ADR 0005 owns `devices.scope` as a credential permission and explicitly
rejected putting a settings taxonomy inside it); setting tier, setting class, sync class — each
implies a ranking, and there is no ranking, only travels / does-not-travel.

**Why an exception and not a taxonomy.** Three reasons, and the third is the one that decides it:

1. "Tier" implies ordering. There is none.
2. Reusing "scope" with a qualifier invites exactly the blur ADR 0005 exists to prevent.
3. **At v1 lever never sees a key.** A per-setting column would be schema for a query that does not
   exist, which `0002_users_and_owner.sql` ("Add one when a query needs it, not before") and
   `0005_devices_scope.sql` both refuse. Naming the exception costs nothing and is already there if
   the schema ever goes per-key.

Two existing terms are reused unchanged and must not be bent: **Device** and **Device token**
(the latter never a "session", per `CONTEXT.md`), and **Revoke** (the row survives; nothing here
deletes a device).

## The approach chosen, and why

### Schema — one row per user

```sql
CREATE TABLE IF NOT EXISTS user_settings (
    user_id     text        PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    settings    jsonb       NOT NULL,
    version     bigint      NOT NULL DEFAULT 0,
    updated_at  timestamptz NOT NULL DEFAULT now()
);
```

Four columns, no index, and each choice is load-bearing:

- **`user_id` is the PK, and `ON DELETE CASCADE` — not `SET NULL`.** The transferable test is
  `0004_users_provisioning_and_sessions.sql`'s: *is the row meaningless without its owner?* A
  session for a deleted user is "MEANINGLESS" and cascades; a device survives its owner. Settings
  lands on the sessions side, and it **cannot** land on the devices side, because "for `devices`,
  'no owner' is a column value; for a settings table keyed by user, 'no owner' is the absence of
  the row." A PK column is implicitly `NOT NULL`, so `SET NULL` is not even expressible.
- **`settings jsonb NOT NULL`.** NOT NULL is not tidiness: `jsonb_set` on a NULL jsonb returns NULL
  and **silently discards the write while reporting `UPDATE 1`** (measured, PG 16.16). A nullable
  blob is a write-loss bug with a success status.
- **`version bigint NOT NULL DEFAULT 0`.** Zero means "never written", which is the convention
  Firefox SyncStorage 2.0 states ("resources that do not exist are considered to have a
  last-modified version number of zero") and Vault KV v2 uses (`cas: 0` = create only if absent).
  The default claims nothing false — an absent row *has* no version — so it does not repeat
  `0003_devices_last_used_at.sql`'s `DEFAULT now()` mistake.
- **`updated_at timestamptz NOT NULL DEFAULT now()`** — and this default does **not** repeat
  `0003_devices_last_used_at.sql`'s mistake, so the distinction is worth stating rather than leaving
  a reader to check. `0003` refuses a default on *`last_used_at`* because a pre-existing row would
  assert "this device was just seen", a claim about data the column cannot know. `updated_at` on a
  row **created by the first push** is known truth, the same argument that makes `0001_init.sql`'s
  `created_at … DEFAULT now()` correct. A nullable, default-less timestamp is only right for a
  column describing an event that may never have happened to an existing row.
- **`updated_at` is the one column with an obvious reader**: a human comparing two devices on the
  website view. **No `last_synced_at`.** A pull is already an authenticated request, and
  `devices.last_used_at` is stamped on every one, so a second column would record a strict subset of
  a fact already recorded — the duplication `0005_devices_scope.sql` refuses ("NO pairing_scope
  COLUMN 'FOR THE FUTURE'").
- **No index.** The pull, the CAS push and the first-push upsert are all PK lookups (measured: 3
  buffers, 0.104 ms). The one index question is the FK-supporting index Postgres does not create on
  the referencing column; it becomes justified when a sweep or a user-deletion path appears, and
  lever has neither.

**Why the blob and not per-key.** Measured on PG 16.16, 20 000 users × 40 keys: reading one user's
settings is a 3-buffer index scan at **0.104 ms** for the blob versus a 53-buffer bitmap scan at
**0.397 ms** for 50 rows. The write gap runs the other way (1 750 ms vs 192 ms) but it is a
bulk-write path that does not exist in this design — no route writes every user's settings. And the
gap is TOAST, not row count: the same statement on an inline blob is 141 ms.

**The free win:** `jsonb` normalises on storage — key order, whitespace and duplicate keys are not
preserved (PostgreSQL 16 §8.14; measured). Two devices pushing the same settings in different key
order converge to byte-identical stored text, so **the done-when's "pull them back identically" is
satisfied by the storage layer and needs no merge algorithm.**

### Concurrency — an integer version, surfaced as an ETag

Every surveyed vendor that guards against lost updates uses a **whole-document** token: VS Code
(`If-Match: <ref>`), Vault KV v2 (`options.cas`, plus `cas_required` to make it unforgettably
mandatory), Firefox (`X-If-Unmodified-Since` → 412), Kubernetes (`resourceVersion` → 409), Graph,
S3, DynamoDB. Every surveyed system offering **per-key** writes offers **no token at all** — GitHub
Actions variables, Firebase `update()`. That is structural: HTTP has a header for a document
validator and none for a field validator. So per-key CAS is not on the table, and the version goes
on the document.

```
GET  /v1/settings                     → 200 {"settings":…,"version":7,"updated_at":…}
                                       → ETag: "7"
GET  /v1/settings  + If-None-Match:"7"→ 304, no body
PUT  /v1/settings  + If-Match:"7"     → 200 {…,"version":8}
      stale (If-Match ≠ current)      → 412, nothing written
PUT  /v1/settings  (first ever)       → If-Match:"0" creates
```

- **The CAS is `UPDATE … WHERE user_id = $1 AND version = $2`, and zero rows is the loss signal.**
  This is lever's existing pattern verbatim — `store_pairing.go` already documents that "Zero rows
  affected is the loss signal, not an error: PostgreSQL re-evaluates this WHERE clause against the
  newest committed tuple version (EvalPlanQual), so two concurrent claims of one code cannot both
  succeed." The same file's rejections transfer: no SERIALIZABLE ("a retry loop lever has no home
  for"), no `FOR SHARE`, no `SKIP LOCKED`, and **no `FOR UPDATE`** — it would hold a row lock across
  a device's network latency, the objection lever already levels at caching.
- **One departure from `claimSQL` must be deliberate and commented:** the push needs the *new*
  version back, so it is `QueryRow` with `RETURNING version`, not `Exec`. `claimSQL` skips
  `RETURNING` because "pgx's `Exec` throws result rows away".
- **`xmin` is rejected, and the reason is measured, not the usual one.** `xmin` *does* move on a HOT
  update. The real defects are that it gaps arbitrarily (a real update moved it **+52** after 50
  burned XIDs, so it cannot be compared with `>`, cannot be a client-visible sequence, cannot be a
  change-feed cursor) and that `xmax` is unsound — PostgreSQL 16 §5.5 says it "is possible for this
  column to be nonzero in a visible row version", and a nonzero value was observed persisting after
  the writer committed.
- **The integer is exposed as a strong `ETag`.** RFC 9110 §8.8.3 wants an "opaque validator"; §8.8.1
  says a revision counter is the best kind. An integer is strong by construction, so `If-Match`
  (which **MUST** use strong comparison, §13.1.1) actually works — a weak `W/"7"` would never match
  and would silently disable the CAS.
- **This finally uses `respond.go`'s 304 arm**, which exists "even though no route in the tree
  answers 304 … because the trap being fenced is about the FUTURE route". A conditional GET is also
  what VS Code does (`If-None-Match` + `Cache-Control: no-cache`).
- **Stale writes are 412, never 409.** RFC 9110 §15.5.10 does contemplate versioning under 409, and
  VS Code maps *both* codes to "refetch" — but lever already spends 409 on credential replay
  (`handlers_pairing.go`, consumed pairing code), and `errorBody` has exactly one field with no
  machine-readable code. Two meanings for 409 would be indistinguishable from the body. 412 is
  §15.5.13's exact purpose: "prevent the request method from being applied if the target resource is
  in an unexpected state."
- **Idempotent retry needs no key.** RFC 9110 §13.2.2 step 1 lets a server answer 2xx on a false
  `If-Match` "unless it can be determined that the state-changing request has already succeeded" —
  and the cheap resolution is a client `GET` comparing content, which is complete because the
  document is small and the intended value is observable. The alternative, a Stripe-style
  `Idempotency-Key`, rests on `draft-ietf-httpapi-idempotency-key-header-09` — **an Internet-Draft,
  not an RFC** — and would add a keyed store with an expiry, a composite-key security requirement,
  and two new status codes to a route that answers only 200/204/401/403/503 today.
- **No push channel, and that is not a gap.** Zero websocket/SSE in the tree. Every surveyed system
  with a push channel *also* has a poll/relist fallback because the channel's history is bounded
  (etcd compaction; Kubernetes `410 Gone` → relist). The conditional GET is the primitive; push is
  additive over it.

### Secrets — AES-256-GCM, one DEK per user, AAD bound to the tenant

lever stores four secret-bearing values today and **not one is reversible** — three SHA-256 hashes
plus an env-only OIDC client secret. This is the first reversible value in the database, and
`0001_init.sql`'s promise that "a database dump does not hand out anything an attacker can present"
becomes **conditional on key separation**, because SHA-256 is one-way and AES-GCM is not.

- **`crypto/cipher.NewGCMWithRandomNonce`** (Go 1.24+, present in go1.27.5 — verified). It
  generates a random 96-bit nonce, prepends it, strips it on `Open`, and **panics if you pass a
  non-empty nonce**, so the caller cannot reuse one. It also satisfies FIPS 140-only mode, where
  `NewGCM` refuses to construct. Zero new dependencies.
- **One DEK per user, not per row.** Go's doc: a key "MUST NOT be used to encrypt more than 2^32
  messages" and a nonce must be "unique for all time, for a given key". A per-user DEK makes that
  unreachable; a global key at 1 000 writes/second reaches it in ~50 days. Per-user also makes
  revoking a user's settings a re-wrap of one key.
- **AAD binds the ciphertext to `user_id` and the key version.** Ciphertext alone is not a boundary:
  an attacker with DB write access who moves a ciphertext *and* its wrapped key would otherwise
  decrypt it. AAD makes that an authentication failure. The components are **length-prefixed** so
  `"ab"+"c"` cannot collide with `"a"+"bc"`, and `key_version` **must** be inside the AAD — a
  version column outside it is a downgrade path.
- **AAD uses only immutable data.** `user_id`, a format version, the key version. **Never**
  `updated_at` or `device_id`: `devices.name` is user-supplied and `user_id` is mutable by design,
  so a legitimate edit would make a row permanently undecryptable.

**The guarantee, stated verbatim so it cannot be overclaimed later:**

> **What at-rest protection CAN guarantee:** a leak of the *storage layer* — a `pg_dump`, a snapshot,
> a WAL archive, a replica, a read-only role, a stolen cold disk — yields ciphertext and therefore
> yields nothing, **provided the decryption key is not also obtained**.
>
> **What it CANNOT guarantee:** anything about the **lever process**. An attacker who reads lever's
> memory, its environment (`systemctl show lever` prints `EnvironmentFile` contents — a surface
> `lever.service` documents itself), or its logs after a bug, obtains the plaintext.

OWASP's Cryptographic Storage Cheat Sheet is the citation for the limitation rather than a caveat:
*"where the KEK and DEK cannot be stored separately, there is limited value to this approach, as an
attacker is likely to be able to obtain both of the keys at the same time."* An env key on the lever
host **is** that case. It defeats a dump-only leak — which is `0001`'s own stated threat — and it
must never be described as protecting against server compromise.

**This is client-side encryption in PostgreSQL's sense, and it is the honest framing.** PostgreSQL
18.8 separates pgcrypto ("the data is decrypted **on the server**") from client-side encryption
("unencrypted data never appears on the database server"). lever encrypts before pgx, so it is the
second — the same category as every vendor in the research.

**Redaction on read is impossible and that is fine.** "Return it identically" and "return a
redacted form" are different functions, and the done-when is a *machine* pulling the value to act on
it, not a human reading a UI. The tension resolves by separating *where the value is* from *who is
asking*: encrypted while not in use (heap page, WAL, dump, snapshot), decrypted in lever's process
for one authenticated request.

### Two leak surfaces, both of which no linter catches

- **`slog`'s JSON handler renders a struct by its FIELDS, not through `String()`.** `internal/web/
  session.go` says so and `session_test.go` pins the leak ("THE REALISTIC MISTAKE, AND IT IS A REAL
  ONE"). **So `Device.String()` is false comfort here** and must not be cited as the mitigation. The
  only structurally safe design is `Human`'s: **the type carries identity only, and the plaintext
  goes from a store method straight to a response writer**, never bound to a struct a handler might
  log.
- **`.golangci.yml` overclaims.** Its header says the set covers "a secret logged", but **gosec is
  not enabled**, so G404 (insecure RNG) and G407 (hardcoded IV) are unenforced. The enforcement is a
  test: `Config.Safe()`'s allowlist pattern plus a **whole-buffer leak sweep** (`strings.Contains`
  over the entire rendered output, including fragments), run on **every status arm** — the shape
  `TestPairingClaimLogsNeitherTheCodeNorItsHash` uses and explains why it must not `Fatalf` before
  the happy path.
- **One existing exception is a live risk.** `handlers_pairing.go` logs `"error", err` on a store
  failure, safe because a *driver* message carries only a DSN. That reasoning does **not** transfer:
  a pgx error from a settings query can carry a **row value**, and that handler is the shape a
  settings handler gets copied from. `store.go`'s `redactURLErr` is the in-tree precedent for
  scrubbing at the boundary.

### Naming collision to avoid

`cmd/lever/main.go`'s `logStartup` already calls `Config.Safe()`'s output "the settings", and
`internal/config` has a `Config`. **The design must not add a second meaning to "settings" in the
same file** — use `user_settings` / `SettingEnvelope` / `SettingView` for the feature and leave
"the settings" for configuration in `cmd/lever` and `internal/config`.

## Rejected options, with why

| Option | Verdict | Reason |
|---|---|---|
| **One row per (user, key)** | REJECTED | 800 000 rows for 20 000 users; the read path the done-when is about becomes a 53-buffer bitmap scan; and a per-row version makes "which version did device B pull" ill-defined, so a push writing 3 of 50 keys that crashes leaves a mixed state with no single version to compare against. |
| **Two blobs per user (synced + machine-local)** | REJECTED | One step from per-device settings, which VS Code, JetBrains and Firefox all declined to have. It also buys a boundary lever would then have to *enforce*, contradicting the blob decision. |
| **Per-key CAS over HTTP** | REJECTED | No precedent exists and the reason is structural — HTTP has no field-validator header. It needs a non-standard header, a version inside the body, or a server that merges. |
| **VS Code's three-way merge** | REJECTED | It is not a rule but a *system*: a client-held base (`lastSyncSettings.json`, 30 days of local backups), a diff editor, and a pause-and-ask UI. lever's writer is a device, not a person editing JSONC. JetBrains is the counter-example — it shipped a **history window with "Reset to this State"** instead, cheaper and more recoverable. |
| **CRDT / OT** | REJECTED | Convergence is not the problem. A per-key LWW register is the only proportionate piece, and at that point it is per-key LWW with a fancier clock — which the whole-document token already excludes. No CRDT library in `go.mod`, and one would be a fifth direct dependency. |
| **End-to-end encryption** | REJECTED | lever has no user-held secret to derive a key from ("There are no passwords anywhere"), and ADR 0005 records "no root secret to re-mint from". E2EE would add a second credential with a different lifetime and revocation story — the exact conflation `CONTEXT.md`'s Device token / Human session entries exist to prevent. |
| **A real KMS or Vault** | DEFERRED, named | The only option that moves the process-compromise boundary. Costs a **fifth direct dependency** against `AGENTS.md`'s settled four, plus a boot-time network dependency against "must run with no Postgres and no SMTP configured". A board decision, not a code one. |
| **Stripe-style `Idempotency-Key`** | REJECTED | Rests on an Internet-Draft, not an RFC. Needs a keyed store with a published expiry, a composite key to stop cross-device leakage, and two new status codes. The client-`GET` resolution is complete for a document this small. |
| **`settings:read` / `settings:write` scope split** | BLOCKED, not rejected | Every device holds exactly `lever:device`, `MintPairingCode` takes no scope parameter, and no `pairing_scope` column exists — so a narrower route requirement 403s every device that exists. `scope_resolver.go` calls it "a live lockout". The widening recipe is already named: a mint parameter and a codes-table column. |
| **Web settings viewer/editor** | REJECTED for v1 | It renders arbitrary user JSON into HTML, needs escaping discipline the tree has never exercised, and the card says "inspect last-synced state or reset", not "browse settings". |
| **Payload size bound** | OPEN | Nothing in the tree decides it, and the ~2 kB TOAST crossover is a measurement of synthetic data, not a requirement. A bound is worth having; VS Code's retention ladder and Doppler's plan-tiered rate table are not (those servers host other people's data). |

## Boundaries and interfaces

**Dependency direction is unchanged.** No new package. `internal/settings/` would add a package
nothing consumes and the rule has no slot for.

- **`internal/store/store_settings.go`** (+ `store_settings_test.go`, + an
  `//go:build integration` sibling) — the filename `AGENTS.md` already names. Methods on `*PG` and
  **not** on the `Store` interface, so "`Disabled` gains no stub" and the server still boots with no
  Postgres. Three methods: read, CAS-write, and delete-for-reset.
- **`internal/server/handlers_settings.go`** (+ test) — one subject per file. The degrade order is
  the existing one: nil collaborator → **503 as the first statement**; 401 and 403 from the
  middleware; DB failure after auth → **500**, "never a 401, which would blame the device for our
  outage"; a stale write → **412**.
- **`internal/server/routes.go`** — a new `routeSettings(r)` group in the exact form `routeDevices`
  uses, plus **one** `routeScopes` line (`"/v1/settings": {auth.ScopeDevice}`) and a row in
  `TestRouterServesAllRegisteredGroups`.
- **`internal/server/scope_resolver.go`** — one key. One key covers both verbs, which is its
  documented semantics; per-verb scope is an `auth.ScopeResolver` contract change, not an edit to
  this map.
- **`cmd/lever`** — `buildSettings` beside `buildDevices`, nil together with Pairing/Verifier/Devices.
  **`main.go` is 581 lines**; if the wiring pushes it past 600, `AGENTS.md` requires the split **in
  the same commit**.
- **`internal/web`** — the smallest honest view: last-push timestamp, current version, and a reset
  POST behind `RequireHumanSession` + CSRF. A seam interface declared in `internal/web` returning
  web-owned types, adapted in `cmd/lever`, because `web` may not import `store`. The reset reuses
  the already-pinned "not yours == already reset == same redirect" enumeration defence.

**Tenant isolation — the part the done-when is about.** The user id is derived from
**`devices.user_id` of the authenticated device, in SQL, on every request** — never from a path, a
body or a header. The predicate lives in the statement, per `revokeOwnedDeviceSQL`: "THE OWNERSHIP
PREDICATE IS THIS STATEMENT'S SECURITY BOUNDARY and it lives in the SQL rather than in a Go check
the next caller can forget." Every settings statement carries `WHERE user_id = $1`.

**An unowned device is a supported state, not an outage.** `devices.user_id` NULL means unowned and
`MintPairingCode`'s `""`-means-no-owner contract still fires for operator-run `mintpair`. The
honest answer is **403** — authenticated and correctly scoped, but the resource does not exist for
this caller — reached by making the store method's contract "no owner → zero rows → not-found" so
the handler branches once and the SQL needs no special NULL case. Note no protected route has ever
answered 403; that arm has zero traffic today.

**`devices.user_id` gains its first production reader here**, which is the event that earns the
index `0002_users_and_owner.sql` declined to add. Add it only if the lookup shows up in a plan.

### Tests that prove the done-when

1. **Unit, no DB** — `handlers_settings_test.go`: a fake verifier authenticates two devices with
   *different* user ids; a fake collaborator records the user id it was handed; assert A's request
   reaches the store as A and B's as B, and that no path or body field can change it.
2. **Store integration** — the done-when's literal claim at the SQL level, mirroring
   `store_devices_integration_test.go` and the zero-rows-is-not-an-error convention.
3. **e2e (integration)** — `cmd/lever/settings_e2e_test.go` beside `devices_e2e_test.go`: device1
   (user A) pushes, device2 (user A) pulls identically, device3 (user B) reads neither.
4. **Leak sweep on every status arm** — 200, 400, 401, 403, 404, 409, 412, 413, 500. No linter
   covers this.
5. **`migrations_test.go`'s count 5 → 6** — the assertion's own message says it "moves with every
   card that adds a migration". Verified present; this is the most likely build break.

## What this card must record rather than discover

- **ADR 0005's reopening condition arguably fires here.** The condition is "the first non-self-scoped
  protected route, or `devices` gaining its first row, whichever comes first", chosen because it is
  greppable. Settings routes are *self-scoped in the device sense* (identity from
  `auth.DeviceFrom`, never a path) but **owner-scoped in the data sense**, and they are the first
  protected route whose payload is shared across a user's devices. The research could not settle
  which sense the ADR meant; **this card should state its reading** rather than inherit the
  ambiguity. Nothing in this card decides the ADR-0002-expiry conversation.
- **`ARCHITECTURE.md`'s "Seams left open on purpose" does not mention settings sync** while
  `README.md` lists it as feature 2 of 3 in build order. Both should gain a line when this lands.
- **The DB leg has no TLS requirement.** `store.go` passes `LEVER_DATABASE_URL` straight to
  `pgxpool.ParseConfig`; `sslmode` is not enforced and every example URL uses `sslmode=disable`.
  ASVS v5.0.0-12.3.1 (L2) asks for TLS on all connections "including … databases". Adjacent to this
  card, not this card's — but "TLS in transit" is half of what the at-rest guarantee claims, so it
  cannot stay silent.
- **A key brings obligations lever has never had**: a key inventory, a key-state model, a re-wrap
  path, a compromise runbook, and a "the key is gone, so the data is gone" failure mode that is
  permanent because `migrations.Down` refuses. ASVS v5.0.0-11.2.2 (L2) requires that "it must also
  be possible to replace keys and passwords and re-encrypt data". `0005_devices_scope.sql` is the
  precedent for recording such an obligation explicitly.
- **`Device.String()` must not be cited as the mitigation.** It renders only ID and Name, and ADR
  0005 forbids adding a field to it — but `slog`'s JSON handler ignores `String()` entirely.

## Open questions / next step

Planning starts from the **schema**, because `migrations.Down` refuses and `users` is empty today:
every shape decision is free now and none is reversible later. In order:

1. **`0006_settings_sync.sql`** and the `migrations_test.go` count bump, TDD-first.
2. **`store_settings.go`** — read, CAS-write with `RETURNING version`, delete-for-reset; the
   ownership predicate in the SQL.
3. **The encryption seam** — where the DEK is derived, where the AAD is built, and the type that
   carries identity only. This is the piece with the most ways to get it quietly wrong.
4. **`handlers_settings.go`** + the route group + the one `routeScopes` line.
5. **The website reset view**, last — it is the smallest surface and the most optional.

Three things planning must decide that this design deliberately left open:

- **The payload size bound.** No number exists anywhere; the ~2 kB TOAST crossover is a synthetic
  measurement, not a requirement.
- **Whether `If-Match` survives lever's real proxy topology.** RFC 9110 §13.1.1 requires strong
  comparison and ADR 0004 puts a proxy in front. Whether an intermediary can weaken a strong ETag on
  *this* deployment is unverified and must be checked before the CAS is relied on.
- **Whether the card fires ADR 0005's reopening condition**, and if so what it records.

Two things this design does **not** answer and a later card must:

- **The synced/machine-local boundary is a client contract.** lever cannot enforce it and must not
  imply it does. The Archimedes client card (`tsk_bd76f5f9`, unbuilt) is where it lands.
- **Whether secrets ride at all is worth revisiting once a client exists.** All five surveyed
  secrets stores ship a *reference* and keep the value elsewhere. That is the one place this design
  goes against unanimous precedent, and it goes because the owner chose it and the done-when
  requires byte-identical retrieval — not because the evidence favours it.