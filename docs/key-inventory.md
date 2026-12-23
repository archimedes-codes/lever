# Key inventory — every secret lever holds, and what breaks when each rotates

This file is the key inventory ADR 0006 `docs/decisions/0006-settings-sync.md:329-336` named as
owed — "a FUTURE CARD, not an artefact that exists today: there is no inventory file in this tree,
no key-state ledger and no runbook". This card discharges the first of the three. Its value is not
the table below; it is the negative result. The inventory turns out to have exactly **one**
non-trivial rotation row, because total sync's key path is dormant server-side by design (Section 4)
and every other stored secret is a SHA-256 hash with nothing to rotate (Section 2). Saying so
plainly is most of the artefact's worth, and it is the fact a future reader would otherwise have to
re-derive by auditing the schema.

**Why this file lives in `docs/`.** `AGENTS.md:115` and `README.md:392` name only
`docs/decisions/NNNN-slug.md` as the home for durable documents. This card establishes `docs/`
itself — operator-facing documents that are not ADRs — as the second home, and that convention is a
decision taken here, not an accident of the file's placement.

**The review rule, which is also a decision taken here:** a new `LEVER_` secret or a new reversible
column adds a row to this file, **in the commit that adds it**. A secret that lands without a row
here is an inventory gap, not a documentation backlog item.

## 1. The reversible secrets, in the order they matter

| Secret | Where held | Reversible? | What breaks when it rotates |
| --- | --- | --- | --- |
| `LEVER_SETTINGS_MASTER_KEY` | `EnvironmentFile` (`/etc/lever/lever.env`, mode `0640 root:lever` — `lever.service:8,13`), read once at boot by `config.load`, never persisted by lever; masked `[set]`/`[unset]` in `Config.Safe()` (`internal/config/config.go`) | **Yes — and the only one whose loss is unrecoverable** | **Every user's settings document AND every per-user notification credential, permanently, if the key changes without `lever rewrap`.** The symptom on the settings routes is a 500 on `GET`/`PUT /v1/settings` for every user with no diagnostic pointing at the key: the version and format bytes still match (they are process constants, the `keyVersion` and `formatVersion` consts in `internal/settings/settings.go`), so execution reaches the AEAD, GCM fails, and `ErrUndecryptable` is mapped to a 500 whose log line carries the error's *type* only (`errLogSettingsFailed`'s `"settings: %T"` wrap and the `settingsServiceFailedMsg` constant, both in `internal/server/handlers_settings.go`). On queued delivery, an undecryptable or otherwise broken per-user credential skips **only that channel** and logs an error record with the user id, channel and error type. Another channel may still accept the message, so the queue row can complete successfully despite the skipped destination. If no usable destination remains, the row is parked with class `channel_off`; parked rows remain subject to the existing 14-day dead-letter retention. Repairing or re-wrapping credentials does **not** automatically reverse or redeliver a channel that was already skipped. With `lever rewrap` run first, nothing breaks: the CAS-write preserves `version` (Decision 3, `rewrapOneRow` in `cmd/lever/rewrap.go` writes the version it read), the bumped version 412s any client still holding the pre-re-wrap ETag (`internal/server/handlers_settings.go`'s `ErrSettingsConflict` arm answers `http.StatusPreconditionFailed`), and the notification walk preserves each credential row's `enabled` flag so a rotation cannot silently disable a channel. Stop all old application writers before the final re-wrap and keep them stopped through activation of the new key. |
| `LEVER_DATABASE_URL` (the PG password in the userinfo) | `EnvironmentFile` only | Yes | **Nothing in lever breaks** — every stored credential is a hash of a client-minted value (Section 2). Operational only: the connection stops. |
| `LEVER_SMTP_PASSWORD` | `EnvironmentFile` only | Yes | Nothing breaks; it authenticates lever *to* the relay. The cost is the relay's credential, not lever's data. |
| OIDC per-provider `clientSecret` (inside `LEVER_OIDC_PROVIDERS`'s `\|`-delimited 5-field groups, `label\|name\|issuer\|clientID\|clientSecret`) | `EnvironmentFile`, never persisted | Yes | Nothing breaks; rotation happens at the IdP. |

Exactly one row above is non-trivial. If you came here to plan a rotation exercise, the whole answer
is the first row and the re-wrap tool.

**The second reversible column, added by ADR 0016.** `notification_credentials.credential`
(`internal/store/migrations/0012_notification_credentials.sql`) is a reversible secret-at-rest
class — a Discord/Slack webhook URL or a Pushover token/user pair, sealed with AES-256-GCM under
`internal/notifycred`'s notification-specific cipher domain. It has **no key of its own**: it is
sealed under the SAME `LEVER_SETTINGS_MASTER_KEY` as `user_settings`, with domain separation from
different HKDF salts/infos and a different AAD purpose, so the two cipher domains cannot open each
other's ciphertext. The inventory's review rule therefore adds it to the FIRST row rather than as a
second key row: rotating the master key without `lever rewrap -notification-credentials` strands
both classes, and the re-wrap now rotates both in one pass (`cmd/lever/rewrap_notification_credentials.go`).
The column is written only through the CAS (`WriteNotificationCredential`) and read only by the
owner-scoped `ReadNotificationCredential`, the website's metadata-only preferences adapter and the
operator-scoped `ListNotificationCredentialsAfter` walk — the store stores opaque bytes and never
imports the cipher. Since migration 0013, that CAS is keyed by **`(instance_id, version)`**, not by
`version` alone: `instance_id` identifies the row incarnation, and `version` identifies its current
revision. A create uses version zero with an empty expected id; every update or delete must match
both values. ADR 0017 records the identity contract and its cutover consequences.

**Queued-delivery failure semantics.** A broken per-user credential skips only its own channel and
produces an error log carrying the user id, channel and error type. The remaining fan-out keeps its
any-success behavior: if another channel accepts the message, the queue row completes successfully
despite the skipped channel. If no usable destination remains, the row is parked with class
`channel_off` and retained under the existing 14-day dead-letter retention. Repairing credentials
or completing a re-wrap does not automatically reverse or redeliver a channel that was already
skipped.

**Rotation gate (both credential classes).** Stop all old application writers before the final
re-wrap and keep them stopped through activation of the new key. Before swapping the key or
destroying the old one, require `failed == 0` **AND** `conflicted == 0` in **both** re-wrap
summaries. A `conflicted` row is an unresolved changed row — the competing writer may have kept the
old-key ciphertext while bumping the version — so a conflict never proves the row is current under
the new key. Both walks advance their cursors past failed and conflicted rows, so after a partial
run start a **fresh full walk with empty cursors** rather than resuming from the printed cursor.
The rotation procedure and its ordering live in `docs/runbooks/settings-key-compromise.md`.

### Key roles — which keys exist and what each protects

The two-slot model is decided in ADR 0010
(`docs/decisions/0010-settings-key-rotation-and-re-wrap.md`, which has landed); the model itself —
two named slots and a rule for reading, derived in
`docs/research/settings-key-rotation-and-re-wrap.md`'s Finding 6 — is owned there. Stated here so a
reviewer can answer "which keys exist and what each protects" from this file alone:

- **ACTIVE** — `LEVER_SETTINGS_MASTER_KEY`. The key new writes are sealed under. Held in the
  deployment's `EnvironmentFile`, read once at boot.
- **PREVIOUS** — `LEVER_SETTINGS_PREVIOUS_MASTER_KEY`. The key existing rows are still sealed
  under, held only for the duration of a re-wrap and then dropped. **Read by `cmd/lever rewrap`
  alone, never by the server** — so its presence or absence has no effect on what lever serves.

There is no third state because a key that is dropped and then lost is the failure mode Section 6
documents, not a state a model manages.

## 2. The hashes, which have nothing to rotate

- **`devices.token_hash`** — SHA-256 of a client-minted token (`0001_init.sql:31`). One-way: there
  is no key to rotate, and revoking a device is `revoked_at` (`0001_init.sql:25`), not a re-hash.
- **`pairing_codes.code_hash`** — SHA-256 of a client-minted pairing code
  (`0001_init.sql:48`). One-way: no rotation path exists because none is needed; expiry and
  consumption are the levers.
- **`sessions.id_hash`** — SHA-256 of a client-minted session id (`0004_users_provisioning_and_sessions.sql:161`).
  One-way: same story — revocation is the lever, not a re-hash.

The absence of a rotation path on these columns is a property, not a gap.

## 3. The columns lever holds but cannot read

`sync_records.payload` and `sync_vault_keys.wrapped_key` (`0007_total_sync.sql`) are reversible —
but reversible **to a client holding the user's password**, and not by lever. There is **no server
secret to rotate**; "rotating" these columns means "N online unlocked clients re-wrapping", which is
ADR 0007's stated rule (`docs/decisions/0007-total-sync-e2ee.md:483-488`), not a lever operation.

**The storage side of the same table is not a secrets concern and has no row here.** `sync_records`
is the only TOAST-heavy column in the schema, and the runbook that governs its growth is
`docs/runbooks/sync-records-storage.md`. It is linked from this section because a reader who came
here about `sync_records`' bytes should leave with the right document; it is NOT linked because this
file's subject reaches it — nothing a sweeper logs touches a payload byte, and no rotation in this
inventory depends on the table's size.

`sync_vault_keys.kdf_salt` is **not a secret — public by design — and must never be rotated**:
`0007_total_sync.sql:252-255` says a value treated as a secret gets rotated, and rotating a salt
"ORPHANS every wrapped key derived with the old one — which under this schema is the corpus".

## 4. The absence, stated three ways

A reader will look for things that are not here, so they are named explicitly.

**There is no `LEVER_SYNC_MASTER_KEY`.** The name appears only in two comments that name its own
absence — `cmd/lever/sync_service.go:40-46` and `cmd/lever/server_deps.go:115-124` — it is not in
`config.go`'s key list, and `internal/sync` is imported by **nothing** in the binary. Verified two
ways, both from this tree:

```
go list -f '{{.ImportPath}}: {{join .Imports " "}}' ./... | grep 'archimedes-codes/lever/internal/sync'
```

which returns exactly one line — `internal/sync`'s own self-entry, listing its standard-library
imports — and no importer. Cross-checked with
`go list -deps ./cmd/... | grep 'archimedes-codes/lever'`, whose eleven entries do not include
`internal/sync`, and with `grep -rn "LEVER_SYNC_MASTER_KEY" --include='*.go' .`, which hits only
the two comments above. **Warn the next reader that `go list -deps ./cmd/... | grep internal/sync`
is a FALSE POSITIVE**: it matches the standard-library packages `internal/sync` and
`internal/synctest` (both real stdlib packages — `go list std | grep internal/sync` shows them),
which appear in every binary's dependency closure. Match the fully-qualified
`archimedes-codes/lever/internal/sync` or the bare check will "discover" an import that does not
exist.

**`LEVER_SETTINGS_PREVIOUS_MASTER_KEY` and `LEVER_SETTINGS_REWRAP_NEW_KEY` are NOT boot variables.**
They are read by `cmd/lever rewrap` alone, via `os.LookupEnv` (the `envRewrapOldKey` and
`envRewrapNewKey` constants and `resolveKeys`'s `LookupEnv` calls in `cmd/lever/rewrap_keys.go`),
and validated through `settings.DecodeMasterKey`. They are deliberately absent from
`Config`, from `Config.Safe()` and from `README.md`'s env table — the check is
`grep -rn "LEVER_SETTINGS_PREVIOUS_MASTER_KEY" internal/ cmd/`, which shows **no `internal/config`
hit** and hits only `cmd/lever/` (the tool that reads them, as expected). The reason is
`internal/config`'s standing — its package doc calls it "env parsing only; a leaf package everything
may import" (`internal/config/config.go:1-3`) — plus what a new variable costs there: the per-variable
registration call sites in `config_load.go`'s `load()` function, plus the SMTP helper registrations in
`config_smtp.go` (`registerSMTPTextSettings`, `registerSMTPPortSetting`), one more `Safe()` masking
line or family entry, and one more entry in the two-file sync rule with `.env.example` — for a value
the server never reads. (The tree also asserts, in eight places, a per-variable "**eight registration
points**" figure that it never derives; it is quoted as the tree's figure if you like, but the argument
above does not need it.) `checkDatabaseTLS` in `config_dbtls.go` is a separate cross-field guard, not
another per-variable loader family. Measure the registration call sites rather than re-pinning a
numeric count. **State the consequence, because it is the thing that
will confuse an operator:** the server never reads either one, so setting them changes nothing about
what lever serves — they exist for the tool's duration only. Their roles are in Section 1's "Key
roles" subsection.

**`docs/research/settings-sync-schema-contract-and-secrets.md:394` names a variable
`LEVER_SETTINGS_KEY` that does not exist.** The real name is `LEVER_SETTINGS_MASTER_KEY`. It stays
wrong and is recorded here instead, because of the convention below.

**The convention, as a decision taken here — not as a quotation.** `0006:9-12` is a note about ADR
0006's own method — that ADR did not edit the two research files it was planned from ("Neither is
edited by this record: both stay as written"). It is not a tree-wide rule: it says nothing about
later cards, nothing about the tree, and nothing that generalises. This document adopts that rule
explicitly, as a decision taken here: research files are a record of what was measured and are not
edited by later cards; a defect found in one is recorded in an operator-facing document instead. An
implementer who quotes `0006:9-12` as though it forbade editing research files tree-wide has
misread it, and this wording is the one to copy.

## 5. The at-rest guarantee, quoted verbatim and NOT strengthened

Quoted from the BODY of `docs/decisions/0006-settings-sync.md:187-193` ("The at-rest guarantee,
verbatim"). The body is never edited in place — that is the rule the ADR's own Addendum recites — so
the one clause of the CANNOT sentence the Addendum corrected (`systemctl show`) is quoted here in its
CORRECTED form, matching `internal/settings/settings.go`'s package doc, not the body's superseded
wording. This is the same asymmetry ADR 0010 documents for ADR 0006: a claim is corrected through
the Addendum, and the mirror copies carry the corrected text.

> **What at-rest protection CAN guarantee:** a leak of the *storage layer* — a `pg_dump`, a snapshot,
> a WAL archive, a replica, a read-only role, a stolen cold disk — yields ciphertext and therefore
> yields nothing, **provided the decryption key is not also obtained**.
>
> **What it CANNOT guarantee:** anything about the **lever process**. An attacker who reads lever's
> memory, its environment (whoever can become the `lever` user or root reads it through
> `/proc/<pid>/environ` or `ps eww` — the file's mode is irrelevant to that), or its logs after a
> bug, obtains the plaintext. (`systemctl show` is NOT that surface: measured on systemd 262 it
> prints the `EnvironmentFile` PATH, not its contents — an inline `Environment=` value is what it
> prints. Re-measure on the actual lever host before repeating that. ADR 0010 carries the
> measurement and its limit.)

This file adds no guarantee and may not: the guarantee above can stop a storage-layer leak and can
say nothing about the lever process, and neither boundary moves here. The mirrored copy lives in
`internal/settings/settings.go`'s package doc, which the rule "so that neither file can drift alone"
(`docs/decisions/0006-settings-sync.md:184-185`) governs — and which this branch corrected IN PLACE,
because that record's body is not edited (see the Addendum, correction 2). The same rule applies to
this quote — change the ADR's Addendum or the package doc, and change this file in the same commit.
The CAN sentence stays byte-identical across all three.

## 6. What a leak costs

Rotation limits forward exposure and does nothing about ciphertext already read, so a suspected
compromise is a **disclosure**, not a maintenance task. The tree's own evidence says so three times
over: AWS KMS — "Key rotation will not mitigate the effect of a compromised data key" (AWS KMS
Developer Guide, quoted at `docs/research/settings-key-rotation-and-re-wrap.md:526`); OWASP Key
Management — "A scheduled future rotation does not resolve an immediate compromise" (quoted at
`docs/research/settings-key-rotation-and-re-wrap.md:530-531`); and ADR 0007's own rule, that
"lever must never be described as offering rotation it cannot deliver"
(`docs/decisions/0007-total-sync-e2ee.md:483-488`). The operator's move under a suspected compromise
is the runbook: `docs/runbooks/settings-key-compromise.md` (which has landed).

## 7. `0001_init.sql`'s promise, the conditions on it, and a tension the tree has not resolved

`0001_init.sql:10-13` promises that "a database dump does not hand out anything an attacker can
present". `0006_settings_sync.sql:150-156` records it becoming "CONDITIONAL ON KEY SEPARATION" when
`user_settings` landed. `0007_total_sync.sql` then added two more reversible columns —
`sync_records.payload` and `sync_vault_keys.wrapped_key` — **and did not update that sentence.** So
the promise is conditional, and the conditions are not the same kind:

1. **`user_settings`** ← conditional on separating a key lever holds from the dump. This is OWASP's
   KEK/DEK co-located case, which `0006_settings_sync.sql:159` names as exactly lever's
   situation ("An env key on the lever host is exactly that case").
2. **The sync columns** ← conditional on the **user's password** never being obtained.

**And here is the tension, stated rather than smoothed.** ADR 0007
(`docs/decisions/0007-total-sync-e2ee.md:432-436`) says the sync guarantee holds "this time
**unconditionally**: the decryption key is derived in the client from a secret the server never
sees, so there is no key on the lever host to obtain with the dump". Read literally that
contradicts condition 2. The reconciliation is real but is only implicit in the tree: 0007's *own
next paragraph* (`:438-443`) states the exception — an attacker with database write access "can
still replace ciphertext (the AAD binds it to its owner, but a rewritten record is a new record)",
and `sync_vault_keys.wrapped_key` "is deliverable to any authenticated device of the user". So 0007
means unconditional **about the key**, not about the data.

`0006_settings_sync.sql:150-156`'s sentence is therefore **incomplete rather than false** — it
predates 0007's second condition and does not contradict it — and this file is where the completion
lives. The sentence itself is in a migration that a card which already shipped is not going to edit.

---

*Verified against the tree at commit ca1d516; every citation above was re-opened and re-read in the
review-loop commit on feature/settings-key-rotation (Go identifiers are cited by `func`/`const`
name, not line number, because line numbers drift). If a row's file moves, the row moves with it —
that is the review rule in the header.*