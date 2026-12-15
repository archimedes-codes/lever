---
status: accepted
date: 2026-12-14
amended: 0013-database-leg-tls-and-the-prod-refusal.md
superseded-by:
---

# Settings sync is one row per user holding an AES-256-GCM sealed document, a version as the ETag, and no merge

**The evidence base is `docs/research/settings-sync-design.md`**, the decision, and the file behind
it, `docs/research/settings-sync-schema-contract-and-secrets.md`, six angles dated 2026-12-14 and
marked `status: current`. Neither is edited by this record: both stay as written, and the two places
where the tree shipped something different from what the design said are recorded here
(`## Two corrections to the design`) rather than by rewriting either file. Card `tsk_935a89c0` owns
this decision; the schema it lands is `internal/store/migrations/0006_settings_sync.sql`, whose
comments are the argument for each column in full.

**The decision, in one line.** A user's settings are one opaque document per user, sealed with
AES-256-GCM under a per-user key derived from an operator-supplied master key, stored in one `jsonb`
column beside an integer version, and exchanged over `GET`/`PUT /v1/settings` where the version IS
the validator. lever is a dumb store: it does not parse the document, does not know its keys, and
cannot tell a machine-local value from any other. There is no merge, no push channel, no scope split
and no viewer, and each absence is decided below rather than left unmentioned.

**No supersession, and no ADR-0002 consequence.** This record supersedes nothing: it is not a second
answer to a question any earlier ADR decided. ADR 0001-0005 are untouched, and nothing here reopens
ADR 0002's expiry decision. What this card DOES owe is a reading of ADR 0005's reopening condition,
and `## The ADR-0005 reading` gives it: the condition fires, and saying so is a record rather than a
change to any answer either ADR gave.

## Decisions

Each decision states what shipped and where a reader can see it, because a decision that cannot be
checked against a tree is a preference.

**1. One row per user, keyed by its owner.** `user_settings` has `user_id text PRIMARY KEY REFERENCES
users (id) ON DELETE CASCADE`. The transferable test is `0004_users_provisioning_and_sessions.sql`'s
— *is the row meaningless without its owner?* A settings document for a user who no longer exists has
nothing to be about, so it lands on the sessions side of that test and cascades. The asymmetry with
`devices.user_id`'s `ON DELETE SET NULL` is structural and not a difference of taste: for `devices`,
"no owner" is a column value, and for a table keyed by user "no owner" is the absence of the row. A
primary key column is implicitly `NOT NULL`, so `SET NULL` is not a rejected option here, it is not
expressible. There is no per-key column, no key name and no taxonomy: a per-setting column would be
schema for a query that does not exist, which `0002_users_and_owner.sql` ("Add one when a query
needs it, not before") and `0005_devices_scope.sql` both refuse.

**2. `settings jsonb NOT NULL`, and `jsonb` is a CONTAINER here.** `NOT NULL` is not tidiness: a
nullable blob is a write-loss bug that reports success — measured on PG 16.16,
`jsonb_set(NULL::jsonb, '{a}', '1')` returns NULL and an UPDATE writing a NULL into a NULL column
reports `UPDATE 1` while leaving it NULL. The column holds a JSON *string* (base64 ciphertext), so
`jsonb` buys the one check lever has no other way to make: a write that is not valid JSON is refused
at the door. `text` and `bytea` accept anything, so neither carries a check that would justify the
storage cost. `0006_settings_sync.sql` section 4 records the whole answer, because it is the
paragraph a future reader will otherwise "fix".

**3. An integer version is a strong `ETag`.** `version bigint NOT NULL DEFAULT 0`, where zero means
"never written" — the convention Firefox SyncStorage 2.0 states ("resources that do not exist are
considered to have a last-modified version number of zero") and Vault KV v2 uses (`cas: 0` for
create-only). RFC 9110 §8.8.1 names a revision counter as the best kind of validator and §8.8.3 only
requires that it be opaque; an integer is *strong* by construction, which matters because §13.1.1
requires strong comparison for `If-Match` — a weak `W/"7"` would never match and would silently
disable the compare-and-swap. The first version of a row is **1, not 0**: a row that exists HAS been
written, and `firstPushSQL` writes the literal `1` for that reason.

**4. The write is a compare-and-swap, zero rows is the loss signal, and a stale write is 412.**
`writeSQL` is `UPDATE … SET settings = $3, version = version + 1 WHERE user_id = $1 AND version = $2
RETURNING version, updated_at`. This is `claimSQL`'s mechanism verbatim: PostgreSQL re-evaluates the
WHERE clause against the newest committed tuple version (EvalPlanQual), so two concurrent writes of
one version cannot both succeed. The rejections `store_pairing.go` records transfer unchanged — no
SERIALIZABLE ("a retry loop lever has no home for"), no `FOR SHARE` (two shared locks both succeed),
no `SKIP LOCKED` (it would take a DIFFERENT row, which a CAS must never do), and no `FOR UPDATE`
(a row lock held across the client's typing). One departure is deliberate and commented at its
statement: the push needs the NEW version back, so it is `QueryRow` with `RETURNING` rather than
`Exec`. **Zero rows is the loss signal, not an error**, and its cause is decided by the version the
caller asked for: `0` means a first push (fall through to the create-if-absent INSERT), anything else
is `store.ErrSettingsConflict`. A row that has moved and a row that never existed get ONE answer,
because telling them apart would let a caller probe which users have settings.

The status is **412 Precondition Failed** and never 409. RFC 9110 §15.5.10 does contemplate
versioning under 409, but lever already spends 409 on credential replay (`handlers_pairing.go`,
consumed pairing code) and `respond.go`'s `errorBody` has exactly one field and no machine-readable
code — two meanings for 409 would be indistinguishable on the wire. 412 is §15.5.13's exact purpose,
and the client's only recovery (re-read, push at the version it re-reads) is named in the response
message, because a client that does not know it retries the same write forever. Nothing is written on
a 412: the WHERE clause refuses the statement, so the stored document is byte-unchanged.

**5. `If-Match` is REQUIRED on the write, and its absence is 428.** A PUT that could omit its
validator would be an unconditional write, and two devices of one user would silently overwrite each
other — so the compare-and-swap is not optional. 428 Precondition Required (RFC 6585 §3) exists for
exactly this case, and Vault KV v2's `cas_required` is the same decision made by a vendor whose
writer is a human. The accepted form is a bare non-negative integer or the same integer quoted at
BOTH ends (RFC 9110 §12.3 quotes a tag, so the quoted spelling is canonical and the bare one is the
lenient one — refusing it would make the wire a trap for the first client that echoes this server's
own unquoted `ETag`). A weak tag (`W/3`), a list (`"3", "4"`) and a negative version are 400, and the
alternative worth naming is that RFC 9110 §12.3 offers a recipient permission to IGNORE a malformed
`If-Match` — the one reading that would disable the CAS.

**6. The payload bound is a constant, not a setting.** `maxSettingsBytes` is 256 KiB, declared beside
the handler that reads the body, and over the bound the route answers **413**. It is a constant for
the reason `internal/store`'s `lastUsedThrottle` and `respond.go`'s `maxRetryAfter` are constants:
nothing branches on the value, so a knob would buy configurability for a number no decision reads, at
the cost of a `LEVER_` variable's eight registration points. 256 KiB is 24x the measured ~2 kB TOAST
crossover, which is a measurement of synthetic data and not a requirement — the bound exists so one
device cannot make every other device of that user read a multi-megabyte document. The design left
the number OPEN; it is decided here and decided as a constant.

**7. AES-256-GCM, one DEK per user, key from the environment.** `internal/settings` is a leaf: every
import is the standard library, so the direct-dependency count stays at four (`AGENTS.md` records
that). `crypto/cipher.NewGCMWithRandomNonce` generates a random 96-bit nonce, prepends it, strips it
on `Open`, and panics if handed a non-empty nonce, so a caller cannot reuse one; it also satisfies
FIPS 140-only mode, where `NewGCM` refuses to construct. The per-user key comes from HKDF-SHA-256
over the master key with a fixed application salt and the user id in the info, so two users never
share a key. Per-user is what makes Go's 2^32-messages-per-nonce bound unreachable (a per-user stream
writes a fraction of that; a global key at 1 000 writes/second reaches it in ~50 days) and what makes
revoking one user's settings a re-wrap of one key rather than a table scan.

`LEVER_SETTINGS_MASTER_KEY` is the second secret in this tree and the first *reversible* value in the
database: every secret lever stores before this is a SHA-256 hash (`devices.token_hash`,
`pairing_codes.code_hash`, `sessions.id_hash`) or the env-only OIDC client secret, so
`0001_init.sql`'s promise that "a database dump does not hand out anything an attacker can present"
held unconditionally and is now **conditional on key separation**. There is no default — a default
key would be a hardcoded secret — and unset means the routes answer 503 rather than storing
plaintext.

**8. The AAD binds the ciphertext to its owner and its versions.** The authenticated additional data
is `keyVersion(1) ‖ formatVersion(1) ‖ uint32-be(len(userID)) ‖ userID`. Ciphertext alone is not a
boundary: an attacker with database write access who moved a ciphertext AND its key would otherwise
open it. The length prefix is what stops `"ab"+"c"` colliding with `"a"+"bc"`. **Only immutable data
goes in** — never `updated_at`, never a device id, because a mutable field would turn a legitimate
edit into a permanent decrypt failure.

**9. Canonicalise BEFORE sealing.** `server.SettingsService.Put` unmarshals the body, marshals it
back out (`encoding/json` sorts map keys recursively), and seals THOSE bytes. This is one of the two
corrections below, and it is the step that earns "two devices pull the same settings back
identically": see `## Two corrections to the design`.

**10. No push channel, and that is not a gap.** Zero websocket or SSE anywhere in the tree. Every
surveyed system that has a push channel ALSO has a poll or relist fallback, because the channel's
history is bounded (etcd compaction; Kubernetes' `410 Gone` forces a relist). The conditional GET is
the primitive — `If-None-Match` against the version — and push would be additive over it, not a
replacement for it. `Cache-Control: no-cache` on every settings response is what keeps a shared cache
from holding a document whose validator has moved past.

**11. No server-side merge.** The client owns convergence, and the only mechanism lever offers is the
validator: a push at a version the row has moved past is refused, nothing is written, and the client
re-reads and re-pushes. VS Code's three-way merge is not a rule but a *system* — a client-held base,
a diff editor and a pause-and-ask UI — and lever's writer is a device, not a person editing JSONC.
JetBrains is the counter-example that shipped instead: a history window with "Reset to this State",
which is what this card's reset is shaped like.

**12. No scope split.** `routeScopes` carries `"/v1/settings": {auth.ScopeDevice}`, the one scope the
tree ships, and one key covers both verbs — which is that map's documented semantics, since
`chi`'s `Find` returns the same pattern for `GET` and `PUT`. A `settings:read` / `settings:write`
split is BLOCKED rather than rejected: every device in existence holds `lever:device`,
`MintPairingCode` takes no scope parameter and no `pairing_scope` column exists, so a narrower route
requirement would 403 every caller that exists. `scope_resolver.go` names that as "a live lockout"
and names the widening recipe (a mint parameter plus a codes-table column).

**13. No web viewer of the document.** The card the card brief scopes is "inspect last-synced state
or reset", not "browse settings", and the reason is stronger than escaping discipline: a viewer of the
document is a second surface for the one value this feature exists to keep out of places. So the rule
is written so it stays true whatever the sibling card in the same wave ships — **a website surface may
render the document's METADATA (when it was last pushed, at what version) and may reset it, and must
never render, log, or export the document itself.** The card in flight renders metadata only, and if
a future card wants the contents it is a new decision, not an extension of this one.

**14. Tenant isolation is derived in SQL, never taken from the request.** The owner is
`auth.DeviceFrom(r.Context())`'s `UserID` — the authenticated device's owner — and every settings
statement carries `WHERE user_id = $1`, on `revokeOwnedDeviceSQL`'s rule that the ownership predicate
is the statement's security boundary and lives in the SQL rather than in a Go check the next caller
can forget. No path, query parameter or body field can change it: `TestSettingsIsScopedToTheAuthenticatedDevice`
drives two devices of different owners plus a query-string and a body impersonation attempt and
asserts every one reaches the store as the authenticating device's owner.

**15. An unowned device is a supported state and answers 403.** `devices.user_id` NULL means unowned
and `MintPairingCode`'s `""`-means-no-owner contract still fires for operator-run `mintpair`.
`devices.user_id` gains its first production reader here, which is the event that earns the index
`0002_users_and_owner.sql` declined to add — and it is not added: "add one when a query needs it, not
before". No protected route had ever answered 403 before this one, so the arm has zero traffic today
and its test constructs the state deliberately.

## The at-rest guarantee, verbatim

The wording below is identical to `internal/settings/settings.go`'s package doc, and it is repeated
here rather than paraphrased so that neither file can drift alone.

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
host **is** that case. It defeats a dump-only leak, which is `0001_init.sql`'s own stated threat, and
it must never be described as protecting against compromise of the lever process.

This is client-side encryption in PostgreSQL's sense, and that is the honest framing: PostgreSQL's
own documentation separates pgcrypto ("the data is decrypted **on the server**") from client-side
encryption ("unencrypted data never appears on the database server"), and lever encrypts before
pgx, so it is the second.

## The ADR-0005 reading

ADR 0005 replaced an owner's prediction with something greppable, and its Consequences state the
condition as: **"the first non-self-scoped protected route, or `devices` gaining its first row,
whichever comes first."** It also names where each half is checked — "the first is `internal/server`'s
route table and its requirement table, and the second is one `SELECT count(*) FROM devices`" — and
`/v1/settings` lands exactly where it pointed. **This card's reading is that the first half fires,
and it says so rather than inheriting the ambiguity.**

The reading, in this card's own words: the condition's subject is a *protected route*, and a
protected route in this tree is one mounted behind `auth.RequireDeviceToken` — three groups today,
notifications, devices and settings. Two senses of "self-scoped" have been in use since ADR 0005 was
written and they do not coincide:

- **Self-scoped in the device sense.** The credential's identity comes from the request context
  (`auth.DeviceFrom`), never from a path parameter, so there is nothing to authorise and no
  ownership check to write. In that sense the settings routes are exactly as self-scoped as
  `GET`/`DELETE /v1/devices/current`, and on that reading the condition does NOT fire.
- **Owner-scoped in the data sense.** The address of the data is `devices.user_id` of the
  authenticating device, resolved in SQL, so the payload one device reads is shared with every other
  device of that user. The settings routes are the first protected route whose payload crosses a
  device boundary, which is the property a *non*-self-scoped route is expected to have: the caller
  can no longer reason about the resource from its own credential alone.

The first sense is the one `scope_resolver.go`'s table is written against, and that table is what
"the route table and its requirement table" points at, so this record does not overreach: the
condition is read as **fired** on the second sense, and what firing it obliges is exactly what ADR
0005 asks of a reader who meets it — re-examine the decision on new evidence — not an automatic
change to any answer ADR 0005 or ADR 0002 gave.

**What firing does and does not obligate, stated so neither overreach nor silence is the outcome.**
It obligates a record, and this section is it. It does **not** decide device-token expiry, which ADR
0002 decided and ADR 0005 reaffirmed on new grounds; nothing in this card adds an expiry, a lifetime,
a renewal path or a scope value, and `routeScopes` still carries `{auth.ScopeDevice}` for every
protected route. It does not add a device row either — `MintPairingCode` remains the only path that
inserts one, so the second half of ADR 0005's condition remains unobserved. A reader who thinks the
condition should have been read on the first sense instead has the disagreement in one paragraph
here, which is the outcome ADR 0005's greppability argument was for.

## Rejected options, with why

One row per option from the design, each with its verdict as it shipped.

| Option | Verdict | Reason |
| --- | --- | --- |
| **One row per (user, key)** | REJECTED | Measured on PG 16.16, 20 000 users x 40 keys: reading one user's settings is a 3-buffer index scan at 0.104 ms for the blob against a 53-buffer bitmap scan at 0.397 ms for 50 rows. A per-row version also makes "which version did device B pull" ill-defined, so a push writing 3 of 50 keys that crashes leaves a mixed state with no single version to compare against. |
| **Two blobs per user (synced + machine-local)** | REJECTED | One step from per-device settings, which VS Code, JetBrains and Firefox all declined to have. It also buys a boundary lever would then have to *enforce*, contradicting Decision 1. |
| **Per-key CAS over HTTP** | REJECTED | No precedent exists and the reason is structural: HTTP has a header for a document validator and none for a field validator. Every surveyed system offering per-key writes offers no token at all (GitHub Actions variables, Firebase `update()`). It would need a non-standard header, a version inside the body, or a server that merges. |
| **VS Code's three-way merge** | REJECTED | It is not a rule but a system — a client-held base, a diff editor and a pause-and-ask UI — and lever's writer is a device. JetBrains shipped a history window with "Reset to this State" instead, which is cheaper and more recoverable, and is the shape this card's reset follows. |
| **CRDT / OT** | REJECTED | Convergence is not the problem: the whole-document validator already excludes it. A per-key LWW register would be the only proportionate piece, and at that point it is per-key LWW with a fancier clock. No CRDT library is in `go.mod` and one would be a fifth direct dependency against `AGENTS.md`'s settled four. |
| **End-to-end encryption** | REJECTED | lever has no user-held secret to derive a key from ("There are no passwords anywhere"), and ADR 0005 records "no root secret to re-mint from". E2EE would add a second credential with a different lifetime and revocation story — the exact conflation `CONTEXT.md`'s Device token and Human session entries exist to prevent. |
| **A real KMS or Vault** | DEFERRED, named | The only option that moves the process-compromise boundary. It costs a **fifth direct dependency** against the settled four, plus a boot-time network dependency against the property every card keeps: lever runs with no Postgres and no SMTP configured. A board decision, not a code one. |
| **Stripe-style `Idempotency-Key`** | REJECTED | It rests on `draft-ietf-httpapi-idempotency-key-header-09`, an Internet-Draft and not an RFC, and would add a keyed store with a published expiry, a composite-key security requirement, and two new status codes. RFC 9110 §13.2.2 step 1 already allows a server to answer 2xx on a false `If-Match` when the request demonstrably succeeded, and for a document this small the cheap resolution — a client `GET` comparing content — is complete. |
| **`settings:read` / `settings:write` scope split** | BLOCKED, not rejected | Every device holds exactly `lever:device`, `MintPairingCode` takes no scope parameter and no `pairing_scope` column exists, so a narrower requirement 403s every device that exists — `scope_resolver.go` calls it "a live lockout". The widening recipe is named there and it is additive, the way the column was. |
| **Web viewer of the settings document** | REJECTED for v1 | It renders arbitrary user JSON into HTML, and the card's scope is "inspect last-synced state or reset". Decision 13 keeps the wording true for metadata-only surfaces, which is what the sibling card in this wave ships. |
| **Payload size bound** | DECIDED HERE, was OPEN | The design left the number open, and the ~2 kB TOAST crossover is a measurement of synthetic data rather than a requirement. 256 KiB ships as a constant, not a `LEVER_` variable (Decision 6). |

## Two corrections to the design

An ADR that silently differs from the design it implements is the failure this repo's ADRs exist to
prevent, so both divergences are recorded here with the evidence that decided them. Neither appears
anywhere else as though the design had said it.

**Correction one — canonicalisation is a server step, not a property of `jsonb`.**
`docs/research/settings-sync-design.md` calls `jsonb`'s normalisation "the free win" and concludes
that "the done-when's 'pull them back identically' is satisfied by the storage layer and needs no
merge algorithm". **That does not hold for this schema**, and the migration's own section 4 says so
in the file rather than repeating the claim. Two reasons, both mechanical:

1. `user_settings.settings` holds an opaque JSON *string*, and a JSON string has no keys to reorder —
   normalisation reorders object keys, drops whitespace and removes duplicates (PostgreSQL 16 §8.14),
   and there is nothing inside a string for any of that to act on.
2. Encryption is non-deterministic BY CONSTRUCTION: every `Seal` draws a fresh nonce
   (`crypto/cipher.NewGCMWithRandomNonce`), so two devices sealing the same settings do not produce
   the same stored bytes and never will.

So the convergence is earned **before** the seal, in `server.SettingsService.Put`, which unmarshals
the body and marshals it back out — `encoding/json` sorts map keys recursively — and seals the
canonical bytes. `internal/server/settings_canonical_test.go` is the pin: two key orders of one
document reach the store byte-identically, asserted on the recorded `json.RawMessage` rather than on a
re-decode, because a re-decode into a map is blind to exactly the difference under test.
`cmd/lever/settings_e2e_test.go` proves the same property over HTTP against a real database. The
corrected claim is narrower and true: what `jsonb` preserves is a canonical BYTE STRING, and
canonicality is lever's job to establish first.

**Correction two — the key version is a process-level constant, not a per-row column.**
The design's AAD paragraph says "`key_version` must be inside the AAD — a version column outside it
is a downgrade path", which reads as though a column were expected to exist. It does not, and there
cannot be one: `internal/settings` exposes no per-row key version, `Open` takes no key-version
argument (the version comes from the blob's first byte or from the process, never from the caller),
and `user_settings` has no `key_version` column. `keyVersion` is an unexported package constant bound
into the AAD and written as the blob's first byte, beside `formatVersion` as the second.

The consequence is the honest shape of rotation: **rotation is a process-level re-wrap, not a
migration**, and a downgrade requires reconfiguring the process rather than editing a row. A per-row
key version would be exactly the downgrade path the design refuses, so recording it as shipped would
have inverted the decision. Two Services at different key versions cannot open each other's output,
which `TestKeyVersionBindsTheAAD` in `internal/settings/settings_test.go` proves through that
package's `newForTest` helper — the helper exists because the constant is unexported on purpose, and
exporting it would be a lever for the wrong kind of caller.

**And one deviation in shape, recorded where the plan's reasoning would otherwise be quoted.**
`server.Deps.Settings` is a `SettingsStore` **interface** with exactly one implementation,
`*SettingsService`, where the plan named a concrete pointer — the same shape as `auth.TokenVerifier`
on `Deps`, and not the shape of `Pairing` and `Devices`. The reason is that a concrete field could not
be driven through the arms the plan names: 412 (a lost CAS), 500 (an undecryptable row, a store
failure after authentication) are unreachable over a poolless `*store.PG`, which answers
`store.ErrDisabled` for both statements; embedding does not help, because a struct that embeds
`*SettingsService` is a different type; and a test-only setter would put a back door in the package
that ships. The property the concrete fields exist for is KEPT — `NewSettingsService` returns an
untyped nil for either half, so a deployment with no database or no `LEVER_SETTINGS_MASTER_KEY`
holds a real nil and the handler's first statement answers 503 — and `cmd/lever`'s builder returns the
concrete type so the nil stays a real nil at the call site rather than becoming a typed nil in an
interface. There is one implementation and a second is not wanted.

## The key obligation, in ADR 0005's shape

`0005_devices_scope.sql` is the precedent for recording an obligation a schema change brings rather
than waiting for it to be rediscovered: name it, say why it exists, say what breaks, say the
consequence in the strongest honest terms, and point at the file that records it. A key brings five
obligations lever has never had — an inventory, a key-state model, a re-wrap path, a compromise
runbook, and a permanent failure mode — and this is where all five are written down.

- **A key inventory.** `LEVER_SETTINGS_MASTER_KEY` is one entry, held in the deployment's
  `EnvironmentFile`, read once at boot, never persisted by lever, and masked as `[set]`/`[unset]` in
  `config.Config.Safe()`'s boot line. It is the second secret in the tree; the first
  (`LEVER_DATABASE_URL`) is at least a credential that can be rotated without data loss.
  **The inventory itself is a FUTURE CARD, not an artefact that exists today**: there is no
  inventory file in this tree, no key-state ledger and no runbook, and this ADR is the only place
  the obligation is written down. Read the bullet as "this is owed", not as "this is built" — the
  same caveat the re-wrap bullet below states in words.
- **A key-state model.** There are two states and no middle: a key of exactly 32 bytes (raw, or its
  44-character base64 encoding) and configured; anything else is a startup error. There is no
  "configured but wrong" state, because a wrong-length value is refused at load time by
  `config.validateSettingsMasterKey`, which never echoes the value in its error text.
- **A re-wrap path — named, and not built.** ASVS v5.0.0-11.2.2 (L2) requires that "it must also be
  possible to replace keys and passwords and re-encrypt data". This design makes that possible and
  does not implement it: the re-wrap is read every row with the old key, seal it again with the new
  one, and write it back at a version bump. The tool is a later card. What is NOT deferred is the
  fact that it is possible: the key version is in the AAD and the blob, so a re-wrap is the only way
  to move a row between keys and there is no path that bypasses it.
- **A compromise runbook — named, and not written.** If the master key leaks, the response is a
  re-wrap under a new key — rotate rather than delete — because the ciphertext that exists is readable
  by whoever holds the key, and deleting the table would destroy data the operator may still need
  while doing nothing about the leak. What must NOT happen is a description of this feature as
  protecting against process compromise: it does not, and the guarantee block above says so in the
  strongest terms this tree uses anywhere. `lever.service` is part of why: its own header records
  that the `EnvironmentFile` is mode 0640 root:lever and that `systemctl show lever` prints its
  contents, so reading the unit's environment is a documented surface and not a hypothetical one.
- **A failure mode that is permanent.** Lose the key and every user's settings document is gone
  permanently, and it is gone in a way no migration can repair: `migrations.Down` returns
  `DownUnsupported` (`internal/store/migrations/runner.go`), so this table is permanent and rolling
  back is a forward fix. That is the same shape of statement `0005_devices_scope.sql` makes about a
  scope lockout, with the worse half attached — a lockout can be repaired by the next migration, and
  this cannot, because the data it would decrypt is unreadable.

**The adjacent gap, named so it cannot stay silent: the DB leg has no TLS requirement.**
`internal/store/store.go` passes `LEVER_DATABASE_URL` straight to `pgxpool.ParseConfig`, `sslmode` is
not enforced or defaulted by lever, and every example URL in the tree uses `sslmode=disable`. ASVS
v5.0.0-12.3.1 (L2) asks for TLS on all connections "including … databases". This is adjacent to
settings sync and not this card's — it is a property of the whole database leg — but "TLS in transit"
is half of what the at-rest guarantee above claims, so it cannot be left unstated next to it. The
card-shaped next step: **decide whether lever enforces a minimum `sslmode` on its pool, or whether
that is the operator's topology decision beside `LEVER_DATABASE_URL`** — the same fork ADR 0004 took
for the public leg, where the answer was that lever never terminates TLS and the topology is the
operator's. Whichever way it goes, it belongs in an ADR of its own and not in this one, because this
one is about the shape of a document.

## What this card must record rather than discover

Four things this card owed the record, and where each landed:

1. **ADR 0005's reopening condition** — read, fired or not, in `## The ADR-0005 reading`. The design
   could not settle which sense of "self-scoped" the condition meant; this record states its own
   rather than inheriting the ambiguity, and it decides nothing about ADR 0002's expiry.
2. **`ARCHITECTURE.md`'s "Seams left open on purpose"** — it did not mention settings sync while
   `README.md` listed it as feature 2 of 3 in build order. `ARCHITECTURE.md` gains the paragraph;
   `README.md` needs no seam entry removed, because its "what remains a seam" sentence names exactly
   two seams (the notifications test and the device-token expiry sweep) and settings sync was never
   one of them. `README.md` is Task 5's file in this plan and Task 8 does not touch it.
3. **The key obligation** — `## The key obligation, in ADR 0005's shape`, including the ASVS
   requirement that key replacement be possible and the permanent failure mode `migrations.Down`
   guarantees.
4. **The DB-leg TLS gap** — named at the end of the same section with a card-shaped next step,
   because it is half of the guarantee above and would otherwise be the omission a reader finds.

## Consequences

- **`user_settings` is the sixth embedded migration and the first table whose contents are secret.**
  Its four columns are `user_id`, `settings`, `version`, `updated_at`; there is no index, and the one
  index question is recorded in the migration (PostgreSQL does not create an index on a referencing
  column, so the foreign key has no index behind it — justified when a sweep or a user-deletion path
  appears, and lever has neither).
- **The three settings statements are on `*PG` and NOT on the `store.Store` interface**, so
  `store.Disabled` gains no stub and the property every card keeps — the whole HTTP server builds and
  is tested with no database running — holds by construction rather than by three `ErrDisabled`
  returns someone could forget. `store.go`'s package header and its `Store` doc used to say settings
  sync would add interface methods; that sentence predates `0002` and every method since it, and this
  card corrected both rather than leaving two readings on file.
- **`internal/settings` is a leaf, imported by `internal/server` and by `cmd/lever`'s composition
  root.** It holds a cipher and imports nothing of lever's, the same standing `internal/oidc` has, so
  the direct-dependency count stays at **four**. `ARCHITECTURE.md`'s dependency graph records it.
  `internal/store` must never import it: the dependency direction is settings over store, never the
  reverse, which is why `store.SettingsView` is declared in the store package rather than imported.
- **No plaintext byte sits on any type a handler might log.** `slog`'s JSON handler renders a struct
  by its FIELDS, not through `String()`, so `auth.Device.String()` would be false comfort here — the
  mistake `internal/web/session_test.go` pins. `SettingsService.Get` opens and hands the document
  straight to the caller, `Put` seals before the store sees anything, and no type in either settings
  file has a field holding a document. The 500 arm logs the error's TYPE and not its text
  (`errLogSettingsFailed`), because a pgx error can carry a row value and on this route the row value
  is the sealed document.
- **The wire contract is now written down.** `docs/api-v1.md` is the v1 contract as built: the five
  method+path pairs lever serves under `/v1`, every status each answers, the exact key sets, the
  `ETag`/`If-Match`/`If-None-Match` rules and the flat-path rule. It is markdown and not an OpenAPI
  file, because nothing in the tree consumes a machine-readable contract, and a generator toolchain
  would move the settled four-dependency count for a document no code reads. The executable half of
  the contract is the key-set tests.
- **Out of scope, named so it is not read as covered here:** the synced/machine-local boundary is a
  CLIENT contract that lever cannot enforce and must not imply it does (the Archimedes client card,
  unbuilt); **key rotation and the re-wrap tool** (possible here, unbuilt); **a web viewer of the
  document** (Decision 13); **device-token expiry** (ADR 0002, reaffirmed by ADR 0005); and **the
  DB leg's TLS posture**, which is an operator-topology question beside ADR 0004 rather than
  anything this record decides.

## Addendum — 2026-12-15: three claims above are corrected, and one bullet is qualified

No decision here is reversed. Six statements below and one glyph inconsistency were true (or at
least unchallenged) when this record was written and are no longer correct, and a reader who meets
them against the tree will otherwise conclude one of them was ignored. The correction is recorded in
`docs/decisions/0010-settings-key-rotation-and-re-wrap.md` with its measurements; each superseded
sentence is quoted here and the corrected position given, because this record's accepted body is
never edited in place.

**1. "256 KiB is 24x the measured ~2 kB TOAST crossover" (Decision 6).** Quoted: *"256 KiB is 24x the
measured ~2 kB TOAST crossover, which is a measurement of synthetic data and not a requirement"*.
The multiplier is false. `262144 / 2032 ≈ 129`, where 2032 is the exact `heaptoast.h` figure
`docs/research/total-sync-design.md:75` records, and `262144 / 2048 = 128` on the rounded denominator
the `~2 kB` invites; no pair of numbers in this tree yields 24 on either spelling, so the correction
names both ratios rather than nominating one as *the* answer. The `~2 kB` crossover itself is
defensible and independently measured — the multiplier is what was wrong. The 256 KiB bound and its
status as a constant stand unchanged. (`docs/api-v1.md` and `internal/server/handlers_settings.go`
carried the same figure and are corrected in place; a companion repair drops two sentences that
cross-referenced a `maxSettingsBytes` derivation that does not exist.)

**2. The `systemctl show` clause inside the at-rest guarantee's CANNOT sentence, quoted twice below**
(once in "The at-rest guarantee, verbatim", once in "The key obligation"): *"`systemctl show lever`
prints EnvironmentFile contents — a surface `lever.service` documents itself"* and, at the second
location, *"the `EnvironmentFile` is mode 0640 root:lever and that `systemctl show lever` prints its
contents, so reading the unit's environment is a documented surface and not a hypothetical one."*
Measured on systemd 262 (Fedora 45): `systemctl show` prints `EnvironmentFiles=<path> (ignore_errors=…)`
— the PATH — and the file's value is absent, while an inline `Environment=` value IS printed and is
what systemd.exec(5) exposes to unprivileged clients over D-Bus. The mechanism is false. The
corrected position: the exposure that matters on a systemd host is anyone who can become the `lever`
user or root, through `/proc/<pid>/environ` (mode `0400`, owner-only) or `ps eww`, and the env
file's mode is irrelevant to that — which is what `lever.service`'s `/proc/<pid>/environ`
parenthetical already says, and it stands uncontradicted. The 0640 advice stays for the file itself
(a `0644` env file is world-readable by every local user); what the false mechanism wrongly
justified is removed. `internal/settings/settings.go`'s mirrored copy of the guarantee CANNOT
sentence is corrected IN PLACE in the same commit — this record's body is not edited — so the two
mirrored copies agree on what the tree says even though the characters moved in only one of them.
The measurement's limit travels with the correction: it was taken on systemd 262, and the claim may
have been true on an older systemd or for a different property name; re-measure on the actual lever
host before repeating it.

**3. The re-wrap tool and the inventory, in four places.** Quoted: *"**The inventory itself is a
FUTURE CARD, not an artefact that exists today**: there is no inventory file in this tree, no
key-state ledger and no runbook"*; *"**A re-wrap path — named, and not built.**"*; *"The tool is a
later card."*; and *"**key rotation and the re-wrap tool** (possible here, unbuilt)"*. All four are
superseded: `cmd/lever rewrap` exists (commit `ca1d516`), the key inventory exists at
`docs/key-inventory.md`, and the compromise runbook exists at
`docs/runbooks/settings-key-compromise.md`. The half of each sentence that stays true is the half
this addendum refuses to weaken: there is still **no recovery path** — losing the key loses every
document, permanently — and what exists now is a **rotation path**, which works only if it is run.
Changing `LEVER_SETTINGS_MASTER_KEY` without `lever rewrap` first is a data-loss event, not a
rotation. ADR 0010 carries the full decision (offline re-wrap, two key slots, the re-seal semantics)
and names the five tree sentences it deliberately does NOT edit, including
`internal/store/migrations/0006_settings_sync.sql:163-167`'s "no re-wrap path" — a shipped
migration, immutable by construction, whose sentence stays true in the sense it was written.

**4. A glyph note.** This record writes ratios with a letter `x` ("24x") where
`internal/server/handlers_sync.go` and `docs/api-v1.md` use the multiplication sign ("~32×") for
the same kind of figure. Cosmetic, noted here so the two spellings are not read as two different
measurements; the corrected text in 0010 and the code comments uses the multiplication sign.

## Addendum — 2026-12-15: Decision 10 is amended by ADR 0012, and nothing else here is

One decision in this record is amended, by
`docs/decisions/0012-control-session-push-channel-and-held-connection-revocation.md`. **Fourteen of
the fifteen stand**, which is why this file's `superseded-by:` stays empty: a supersession would
claim that a second answer replaced this one, and what happened is the opposite — one numbered item
inside this list moved, and the file is otherwise exactly as accepted.

**Decision 10, quoted as it stands in the body above** (`:137-142`, unedited):

> **10. No push channel, and that is not a gap.** Zero websocket or SSE anywhere in the tree. Every
> surveyed system that has a push channel ALSO has a poll or relist fallback, because the channel's
> history is bounded (etcd compaction; Kubernetes' `410 Gone` forces a relist). The conditional GET is
> the primitive — `If-None-Match` against the version — and push would be additive over it, not a
> replacement for it. `Cache-Control: no-cache` on every settings response is what keeps a shared cache
> from holding a document whose validator has moved past.

**What ADR 0012 amends is the first sentence, and it amends it for control sessions only.** lever now
has a push channel: `/v1/control/stream` answers `text/event-stream` for a control session, so "zero
websocket or SSE anywhere in the tree" is no longer true of the tree. **The other three sentences
stand and ADR 0012 carries them forward rather than overriding them** — every surveyed system with a
push channel *also* has a poll or relist fallback, so `GET /v1/control/targets` is the relist primitive
and the stream is additive over it; and long-polling survives as the stream's degradation mode rather
than the primary channel. **No settings response, no sync route and no notification route gains a push
channel**, and Decisions 11 (no server-side merge) and 12 (no scope split) are untouched.

**One sentence in this file's own body is falsified by the amendment and is deliberately NOT edited.**
The one-line summary at `:22` reads: *"There is no merge, no push channel, no scope split and no
viewer, and each absence is decided below rather than left unmentioned."* The "no push channel" clause
is now false of the tree, and it is left standing because an accepted record's body is history — the
same rule this addendum's four numbered corrections above follow, and the reason they were written as
an addendum rather than as edits. A reader who stops at the summary and does not read to the end of
the file has not been served by an `amended:` key alone, which is why this addendum names the sentence
rather than only the decision number.

**What this addendum does NOT do:** it does not reverse Decision 10's reasoning, does not touch the
other fourteen decisions, does not set `superseded-by:` on this file, and does not reopen ADR 0002's
expiry decision or ADR 0005's scope decision. ADR 0012 separately amends ADR 0002's *wording* of
"immediate" for held connections — that is ADR 0002's to carry, not this file's — and records that
ADR 0005's reopening trigger now has a route that fires it on both senses at once. Neither change is
to anything in this record.

## Addendum — 2026-12-16: the DB leg's TLS gap is CLOSED, and two sentences above are amended

The gap this record named at `:362-372` is closed by
`docs/decisions/0013-database-leg-tls-and-the-prod-refusal.md`, implemented at
`internal/config/config_dbtls.go` (`checkDatabaseTLS`): lever implements no TLS on the DB leg, adds
no setting for it, and refuses boot under `LEVER_ENV=prod` when `LEVER_DATABASE_URL` names a posture
lever cannot verify — accepted modes in prod are `verify-ca` and `verify-full`. Per the rule this
file's own Addendum of 2026-12-15 recites (`:432-437`), each superseded sentence is quoted here and
the corrected position given, because this record's accepted body is never edited in place.

**1. The gap note, quoted as it stands above** (`:362-372`; the sentences amended are `:367-372`,
unedited):

> The card-shaped next step: **decide whether lever enforces a minimum `sslmode` on its pool, or
> whether that is the operator's topology decision beside `LEVER_DATABASE_URL`** — the same fork
> ADR 0004 took for the public leg, where the answer was that lever never terminates TLS and the
> topology is the operator's. Whichever way it goes, it belongs in an ADR of its own and not in this
> one, because this one is about the shape of a document.

**Corrected position:** the fork was decided, and the owner's answer is neither horn of that binary.
lever enforces a refusal **and** adds no knob — ADR 0004's split taken to its enforced half: the
dev/CI topology remains the operator's, and prod refuses a posture lever cannot verify. The closing
clause of the quoted passage is also imprecise and ADR 0013 corrects it (ADR 0013's "Corrections to
what the record had wrong", item 3): ADR 0004 was not only "the topology is the operator's" — it was
a split with a boot refusal beside the delegation.

**2. The Consequences bullet, quoted as it stands above** (`:423-428`):

> - **Out of scope, named so it is not read as covered here:** the synced/machine-local boundary is a
>   CLIENT contract that lever cannot enforce and must not imply it does (the Archimedes client card,
>   unbuilt); **key rotation and the re-wrap tool** (possible here, unbuilt); **a web viewer of the
>   document** (Decision 13); **device-token expiry** (ADR 0002, reaffirmed by ADR 0005); and **the
>   DB leg's TLS posture**, which is an operator-topology question beside ADR 0004 rather than
>   anything this record decides.

**Corrected position:** the DB leg's TLS posture was **not** purely "an operator-topology question
beside ADR 0004". ADR 0004 was a split, and ADR 0013 took the enforced half as well as the
delegated one: the operator's topology stands, but under `LEVER_ENV=prod` lever now refuses a
`LEVER_DATABASE_URL` whose posture it cannot verify. The bullet's scoping sentence — that the DB
leg's TLS is a property of the whole database leg and not of this record — stands; what changes is
that the question is no longer open.

**What remains open after this closure** is ADR 0013's "What this decision does NOT close" — the
`PGSSLMODE`/`PGSERVICE`/`root.crt` gap, the Unix-socket case, and the `lever rewrap`
`-new-key`-supplied branch — and this Addendum points at that section rather than restating it.

**The front-matter `amended:` key.** It read
`0012-control-session-push-channel-and-held-connection-revocation.md`; it now reads
`0013-database-leg-tls-and-the-prod-refusal.md`. Two records have now amended this file and the
tree gives no rule for a list, so the key takes the **latest** amender — the same reading a
`superseded-by:` pointer gets, one record per line — and this Addendum names both: ADR 0012 amended
Decision 10, ADR 0013 amends the two sentences quoted above. Leaving the key pointing only at 0012
would be the drift this card is fixing.

**A pre-existing defect this Addendum did NOT touch.** The Consequences bullet quoted above also
carries "key rotation and the re-wrap tool (possible here, unbuilt)" at `:425`, which was already
stale when written: ADR 0010 landed `lever rewrap`. Correcting it is not this card's subject, and
per the never-edit-in-place rule it is not corrected here either — it is named so the next reader
knows it was seen.
