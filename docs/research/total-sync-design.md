---
status: current
last-verified: 2026-12-14
verified-by: six research angles (2026-12-14) — local measurement of the Archimedes state DB and of PostgreSQL 16.16, plus ~60 cited external sources
task: tsk_c397c48b-497d-47bc-8587-058c2346585a
---

# Total sync: an approved design for backing up, restoring and synchronising Archimedes state

**This is an approved design, not a plan.** It settles the terminology, the approach and the
boundaries, and it records the rejected options with their reasons. The numbered HOW-IN-ORDER
tasks belong to `specify`, in a session started from this card — `spec_path` names this file.

**What was decided, and by whom.** Six research angles ran on 2026-12-14 (local measurement of
`~/.local/share/archimedes/archimedes.db` and of a measured PostgreSQL 16.16, plus web research
with primary sources). Four forks were then put to the owner and answered:

| Fork | Decision |
| --- | --- |
| What syncs in v1 | **Main sessions + board + settings**; the 4,203 subagent transcripts are excluded |
| What "converged" means | **Agreement only** — LWW/CAS. A lost edit is acceptable if every device agrees |
| Encryption model | **Full E2EE**, with a user-held encryption password |
| Website surface | **Full browse + restore from the browser** |
| Device enrollment | **The user types the encryption password on each device** — no second device credential |
| Restore semantics | **Export to a file the user imports**, not a queued command |

**The settled question, in one sentence.** What is the shape of Archimedes *total sync* — session
transcripts, boards/tasks/artifacts, skills/rules and workspace metadata — synchronised so two
paired machines stay converged, given lever's existing one-blob-per-user settings seam, its
four-dependency and no-Postgres-required constraints, and a measured local Archimedes state of
4,387 sessions / 85,816 messages / 627 MB with a 1 GB WAL.

## The measurements this design rests on

Every number below was measured on 2026-12-14, not estimated. They are listed first because three
of them *force* the design rather than inform it, and a later reader who disagrees with a
conclusion should be able to check the measurement it came from.

**The Archimedes state, on one machine** (`~/.local/share/archimedes/archimedes.db`, read-only):

| | rows | on-disk | share |
| --- | ---: | ---: | ---: |
| `messages` (display transcripts) | 85,816 | 408 MB | 62.0% |
| `native_messages` (model-context) | 77,196 | 205 MB | 31.1% |
| **transcripts subtotal** | | **613 MB** | **93.1%** |
| `task_artifacts` | 388 | 7.55 MB | 1.2% |
| `tasks` | 211 | 1.0 MB | 0.16% |
| `sessions` | 4,387 | 0.88 MB | 0.13% |
| indexes and everything else | | ~17 MB | 2.6% |

- The database is 627 MB with a **1 GB WAL**.
- **4,203 of 4,387 sessions (96%) are subagents** (`is_subagent = 1`), carrying ~265 MB. No UI
  surface can re-open them: `list_sessions` filters `is_subagent = 1` out.
- **Main sessions are 266 MB, not 145 MB.** This corrects an earlier figure in the research draft:
  180 MB of `messages` plus 86 MB of `native_messages`, and **185 of 185 main sessions have
  `native_messages` rows**, so both tables are needed. The 145 MB figure came from a
  `messages`-only extrapolation.
- The **largest single main session is 11.56 MB** of `payload_json`. The next are 6.48, 4.90,
  4.34, 3.77 MB.
- Payload sizes: median 1,479 B, p90 10,614, p99 49,853, max 129,491. Per `kind`, **`tool-call`
  payloads are 69.4% of the bytes** — tool output, not conversation text.
- The write path stores **full accumulators, not deltas**: `entry.push_str(text)` rewrites the
  whole payload on every streaming frame (`fulcrum-harness-0.12.10/src/normalize.rs:458,908,942`).
  That is the write-amplification mechanism behind the 1 GB WAL, and the app deliberately declines
  to tune the autocheckpoint (`src-tauri/src/storage/db/mod.rs:128-132`).
- **No export, backup or import path exists at all.** Grepping `src-tauri/src` for
  export/backup/import/`VACUUM INTO` returns one unrelated comment. The retention sweep ran once
  (`PRAGMA user_version = 1`) and is now permanently declined by its own idle gate; `VACUUM` is
  gated off (freelist 14.6 MB against a 256 MB threshold). **The file only grows.**
- Already-dangling state any importer must survive: **12 of 211 tasks** reference Spaces that do
  not exist on this machine, and **978 session rows** name a `parent_session_id` that is gone.

**PostgreSQL 16.16, measured on a scratch instance:**

- The TOAST crossover is between 2000 and 2050 raw bytes (the exact figure is 2032 in
  `heaptoast.h` at 8 kB pages).
- **TOAST compression buys nothing for sealed payloads**: 16 MB stored for 16 MB of input, pglz
  and lz4 *identically*. AES-GCM output is indistinguishable from noise. (And lz4 is ~17% *worse*
  than pglz on compressible data — 1,536 kB against 1,312 kB — it trades ratio for speed.)
- An 800 kB value is ~410 hidden TOAST rows. Shape comparison on one corpus: 200 × 0.8 MB gives a
  **16 kB heap** holding 81 MB (all in TOAST) and reads at ~1.6 ms/MB; 86,000 × 1.5 KB gives a
  134 MB heap, 139 MB total, **no TOAST**, and reads at ~0.8 ms/MB.
- **HOT updates invert the usual intuition**: 0% for narrow indexed rows in every configuration
  including `fillfactor=70`, and 100% for wide TOASTed rows.
- A manifest of `(sid, seq, sha)` over 86,000 rows returns with **zero heap fetches in 0.039 ms**.
- `OFFSET` degraded **4.4×** across an 86,000-row table (10.753 ms at offset 85,000) where keyset
  (`WHERE seq > n`) was flat (2.341 ms).
- **`VACUUM FULL` returned the heap to exactly its starting size** after 20 rewrites of 1,000
  rows. Rewrite-in-place versioning does not shrink the database.
- 145 MB of blobs → **224 MB base64** (exactly 4/3); gzip recovers only **24%** of that expansion;
  an md5 manifest of 200 blobs is **6,600 bytes** — 34,000× smaller.

> **Correction note (added 2026-12-17, card #38 — APPENDED, and nothing above this line is edited).**
> The `VACUUM FULL` bullet is correct and was later MISREAD: `VACUUM FULL` *is* `CLUSTER`
> (`cluster.c`: `swap_toast_by_content`), and it rebuilds the TOAST table by content-swap, so its
> output size is a function of the LIVE ROWS ONLY — "returned the heap to exactly its starting size"
> can therefore mean only that there was no excess to remove, which is a rewrite that worked and not
> one that failed. Two facts bound how much the bullet proves, and both cut against reading it as a
> failure: it reads the **heap**, and `payload` is TOAST'd above the 2,032-byte crossover, so a
> heap-only reading is structurally blind to where the bytes are; and 20 rewrites of 1,000 rows is a
> workload autovacuum keeps clean at its default trigger (`50 + 0.2 × 1000 = 250`). The argument is
> recorded in ADR 0007's Correction six (`docs/decisions/0007-total-sync-e2ee.md`) and in
> `docs/research/total-sync-no-gc-reclaim.md`, which carries the sources; this file stays as written,
> which is the rule it is itself a record of.

> **Citation banner (added 2026-12-17, card #38):** the `file.md:NNN` citations INTO this file in
> later documents are to the tree as at each of their own research dates, and this card appended the
> block above — nothing was edited — so everything from the former `:92` down sits 13 lines lower
> than they say. `docs/decisions/0012-…:401` and `:431` cite `total-sync-design.md:310` for the design
> note Decision 11 implements, and `docs/research/db-leg-tls-sslmode-policy.md:64` cites `:412` for the
> DB leg's TLS bullet; those two sites now read `:331` and `:433`.
> Citations into other files are unaffected. Cite the section heading rather than the line.

> **Citation banner, second note (appended 2026-12-18, card #38 review — APPENDED, and nothing above
> this line is edited, including the two blocks above):** the first banner names three shifted sites
> and MISSES a fourth, which is this one. `docs/research/total-sync-no-gc-reclaim.md:83` cites
> "`total-sync-design.md:222`, `:373`" for the two `mail.db` rows; those two sites now read **`:243`**
> (the excluded-corpus table) and **`:394`** ("`mail.db` in v1 | DEFERRED"), the same 21-line shift the
> first banner records for its own three. The banner's own two sites were re-checked and are correct as
> written: `:331` is still the "lever has no push channel" note ADR 0007 Decision 11 implements, cited
> from `docs/decisions/0012-…:401` and `:431`, and `:433` is still the DB leg's TLS bullet cited from
> `docs/research/db-leg-tls-sslmode-policy.md:64`. Citations into OTHER files are unaffected, as the
> first banner says. Cite the section heading rather than the line.

> **One correction to the correction note above (appended, same card, same rule — nothing edited):**
> that note's sentence "Two facts bound how much the bullet proves, and both cut against reading it as
> a failure" is wrong about the second half, and it is wrong in a sentence this branch added rather
> than in a line the design wrote. Neither fact cuts AGAINST the failure reading. A heap-only
> measurement at its starting size is consistent with a rewrite that SUCCEEDED, and it proves nothing
> either way: it cannot show excess removed, and it cannot show excess absent, because a heap-only
> reading is blind to the TOAST relation where this payload lives. The correct statement is the one
> ADR 0007's Correction six already makes — "Two more facts bound how much the bullet proves"
> (`docs/decisions/0007-total-sync-e2ee.md`) — with no claim about which direction they cut. The
> bullet itself is unaffected; it stays as written, per the rule the correction note records.

**lever today:** five routes (`docs/api-v1.md`), one sealed blob per user in `user_settings`
bounded at 256 KiB, a compare-and-swap with a strong unquoted integer `ETag`, 412 on a lost CAS,
428 for a missing `If-Match`, and no pagination, chunking, cursor or streaming precedent anywhere
in the tree.

## Terminology

Four new terms for `CONTEXT.md`. Each earns its place against the existing entries, and each
carries an `_Avoid_` list, because the failure mode this repo's glossary exists to prevent is two
concepts sharing a name.

**Sync record** — the unit total sync stores and exchanges: one opaque, sealed, server-unreadable
payload with a client-chosen id, a kind, and a server-assigned version. It is the generalisation
of what `user_settings` already is — one row, one blob, one validator — from *one document per
user* to *N documents per user*.
_Avoid_: **record** alone (ambiguous against `messages`, which are rows in a transcript); **row**
(it implies something lever queries into); **object** (it implies mutability).

**Vault key** — the user-held key that seals every sync record, derived from the encryption
password by PBKDF2-HMAC-SHA256 in the client, and never sent anywhere. It is **not** a credential:
it authenticates nothing, unlocks nothing except ciphertext, and lever cannot check it.
_Avoid_: **password** (that is the *user's input*; the key is derived from it and is a different
thing with a different lifetime); **master key** (`LEVER_SETTINGS_MASTER_KEY` is an operator
secret on the server, and today's model has exactly one of them — the two must never blur);
**DEK** (that name is taken by ADR 0006's per-user *server-side* key, which this design replaces
rather than extends).

**Encryption password** — the secret a human types, on a device or in a browser, to derive the
vault key. It is the first user-held secret in lever, and its existence is the direct consequence
of the E2EE decision: `CONTEXT.md`'s "There are no passwords anywhere" is hereby **amended,
deliberately and with a record**, rather than quietly contradicted.
_Avoid_: **account password** (lever has none — OIDC is the account); **passphrase** (it implies
words; this is arbitrary); **recovery key** (a different thing — see *Recovery*).

**Snapshot** — a named, immutable point-in-time capture of one machine's syncable state,
identified by a client-chosen id. It is the unit a restore names and the unit the website lists.
_Avoid_: **backup** (it implies a schedule and a rotation policy, neither of which v1 has);
**archive**; **export** (that is the act, not the thing).

## The approach

A device serialises its syncable state into sync records — one per session, one per message, one
per task, one per artifact, one per settings document, one per skill file — seals each under the
vault key, and pushes them to lever. lever stores opaque blobs against a server-assigned
monotonic version per user, exactly as `user_settings` does today but with N rows instead of one,
and with a `version` it assigns and never interprets. A second device pulls by cursor, decrypts
locally, and writes the result into its own SQLite.

**Nothing about convergence requires lever to understand a payload**, and the E2EE decision does
not change the protocol — it changes what is inside the blob and who can read it. That is the
property the whole design is built on: `ssync`'s decision log states the same rule from the other
side, that storing blobs untouched means it *"cannot break when an agent changes format — it never
looked inside."*

### Storage: one record per Archimedes row, not per session

The shape is forced rather than chosen, by three measurements:

1. The largest single session is **11.56 MB** → sealed ~15.4 MB → base64 ~20 MB. One-blob-per-
   session is out on arithmetic alone.
2. A value over ~2 kB goes out-of-line into TOAST at ~2 kB chunks, so an 11.56 MB value is
   **~5,900 hidden rows**. Per-record rows (~2.3 kB sealed) stay in the main heap, where the
   measured cost is ~0.8 ms/MB and no TOAST at all.
3. `OFFSET` degraded 4.4× where keyset was flat, and on an append-only corpus that is not just a
   performance issue: `OFFSET n` means "skip n rows in current physical order", so every append
   below the cursor shifts the window.

So the record id is the natural key Archimedes already has — `(session_id, kind, message_key)` for
`messages` (measured as a stable upsert identity, not a content hash) and `(session_id, seq)` for
`native_messages`.

### Concurrency: one version sequence per user, not per record

This is the part that is easy to get wrong. With per-record versions, a record sitting at version
3 is invisible to a client whose cursor is at global 100. So the server stamps every write from
**one monotonic per-user sequence**, and a pull is `WHERE version > $cursor ORDER BY version
LIMIT $n`. That is Firefox SyncStorage's collection-level `version` generalised to one collection
per user, and it makes the pull keyset-correct by construction.

SyncStorage 2.0 states the opacity requirement that makes this safe: a version is *"an opaque
integer value… It is not guaranteed to increment sequentially, and clients should treat it as an
opaque integer."* A client must never assume version 5 is followed by version 6.

**Updates in place, no history.** A changed record bumps its version and overwrites the row. That
is what "agreement only" buys, and it is much cheaper than an append-only log: storage is bounded
by *current* state (~266 MB per user for main sessions), not by change rate.

**What the cursor cannot do, stated so it is not discovered later.** A client that was away while
a record changed twice sees the latest and never the middle. That is not a bug — it is the
meaning of "a lost edit is acceptable" — but it must be written down, because a reader will
otherwise read the absence of history as an oversight. The measured cost is on the GC bullet
below.

**Deletion is a tombstone inside the payload**, per Firefox: `_createTombstone(id)` sets
`tombstone.deleted = true` and it travels *inside* the encrypted payload, which is what lets other
clients learn about a delete on their next poll. **Deletion-as-record is a client-side convention
on a payload-agnostic server, not a protocol feature** — exactly the shape a dumb blob server
needs. A session tombstone makes the receiving client cascade locally, which avoids recreating the
orphan problem measured above (978 sessions already name a gone parent).

### Transfer: bounded initial sync, newest first, with a persisted backlog

Firefox's answer to a large corpus is to bound the one engine that is large rather than build a
general mechanism, and its three-stage pull is the model: fetch full records newest-first up to a
limit, then fetch the *ids* of the remainder into a persisted backlog and fast-forward the sync
time, then drain the backlog. The docstring is worth quoting because it states why the limit
exists: *"The limit lets us make progress for large collections, where the sync is likely to be
interrupted before we can fetch everything."*

**One deviation, and it closes a gap the research named.** Firefox bounds by *record count*
(`MAX_HISTORY_DOWNLOAD = 5000`). lever's records range from 1.5 kB to 129 kB, so a count bound and
a byte bound are not interchangeable, and no shipped system in this space bounds by bytes on first
sync. This design bounds by **bytes**.

**The first-pairing number, honestly:** 77,081 transcript records ≈ 266 MB raw → ~355 MB sealed →
**~473 MB on the wire**, because base64 costs 4/3 and gzip recovers only 24% of that expansion
(sealed data does not compress — measured: 16 MB in, 16 MB out, pglz and lz4 identically). There
is no trick that avoids this. The bound is what makes it survivable: recent sessions first, the
backlog filling in.

Do not quote `sqlite3_rsync`'s "500 MB database … about 20 KB of network traffic" as a first-sync
bound. The same source states the assumption: that figure is the *warm, already-paired* case, and
first pairing is the "vastly different" case which *"can exceed the size of the entire database."*

### What stays out, and why

| | verdict | reason |
| --- | --- | --- |
| 4,203 subagent transcripts (265 MB) | **excluded** | no UI surface can re-open them; 42% of the bytes for data nobody can browse |
| `mail.db` (44 MB, 19 tables, FTS5) | **excluded** | unanalysed; a card of its own |
| `user_settings` and `GET`/`PUT /v1/settings` | **untouched** | shipped, tested and ADR'd. Total sync adds tables *beside* it rather than migrating it — the additive-only way, and ADR 0006 stays a true record |
| stage canvas `position_x`/`position_y`, `sessions.cwd`, provider API keys, OAuth tokens | **client's boundary** | `CONTEXT.md`'s Machine-local settings entry: lever cannot enforce this and must not imply it does |

### Identity: a stable opaque key, never a path

`spaces.path` is the *primary key* and absolute, and 12 of 211 tasks already point at Spaces that
do not exist here. Under restore onto a new machine that key is wrong, so a space record carries a
**stable opaque key** and the path itself is machine-local, remapped at restore by the client.

The precedent is Zotero's, and its rule is written as a warning: *"`key`: A unique string
identifier that stays the same across all devices in one library… ❗️ Do not rely on the `id` for
identifying the data object! The `key` is unique across all devices (within a library), while the
`id` is unique within the local database."* Parents reference `parentKey`, not `parentID`.

Machine as provenance rather than identity is the rule `ssync` reached independently: identity is
`(agent, project, session_id)` and *"the originating machine is metadata (provenance), not part of
identity"* — a draft keyed on machine *"would make 'the same session' on desktop and laptop look
like two different things, fragmenting into per-machine silos."*

## The encryption model

**Full E2EE. The server holds ciphertext and cannot read any of it.**

This reverses ADR 0006's rejection, and the reversal needs a record of its own rather than a
quiet contradiction. What the reversal is *for*: ADR 0006 already recorded that the current model
defeats a dump-only leak and nothing else — the OWASP citation in that ADR is explicit that
*"where the KEK and DEK cannot be stored separately, there is limited value to this approach, as
an attacker is likely to be able to obtain both of the keys at the same time"*, and an env key on
the lever host is exactly that case. E2EE moves the boundary the current model cannot.

**What E2EE costs, from the vendors who would most want to deny it:**

| | lost | who says so |
| --- | --- | --- |
| server-side search | yes | Proton: *"Since Proton servers do not have access to the keys, we cannot decrypt your emails, which means we cannot search their content."* Nextcloud's RFC lists it as accepted loss |
| server-side re-wrap | yes | every E2EE product makes full re-encryption opt-in, rare and destructive. 1Password: a password change does **not** protect data created after it |
| content-addressed dedup | yes | Atuin: *"the server cannot read, compress, or bundle your data"* — they built client-side packfiles to work around it |
| the website content surface | **no longer lost** | it comes back by a different route: the browser decrypts |

**The password is the cost, and it was paid knowingly.** The no-password blocker is not a lever
problem, it is a universal one. Mozilla: *"the requirement for client-side encryption keys in
Firefox Sync is the main reason that Mozilla develops Mozilla accounts in-house rather than using
an existing identity system"* — and *"the current FxA OAuth protocol does not provide any access
to key material at all."* 1Password, from the other side: *"Popular protocols used for signing in
with SSO – OAuth, OIDC, SAML – don't provide a way for the user to end up with a decryption key
only they know."* Every E2EE product whose identity model lever resembles added a secret:
Bitwarden's master password, 1Password's Secret Key, Zutext's passphrase (and Zutext is the
closest structural match — OIDC sign-in, no password, optional E2EE, explicit metadata table).

**Enrollment: the user types the password on each device.** No second device credential. The
alternative — a device keypair whose public half the browser wraps the vault key to — is cleaner
cryptographically and was considered; it was rejected because it adds a second credential with its
own lifetime and revocation story, which is the exact conflation `CONTEXT.md`'s Device token and
Human session entries exist to prevent. The cost of this choice is recorded rather than hidden:
**every new machine costs a password entry**, and a headless device has nowhere to put one.

**The dependency count does not move.** `crypto/pbkdf2` is in Go 1.27's standard library (verified
on 1.27.5), so a password-derived key costs nothing against the settled four. The honest cost of
choosing PBKDF2 is that **Argon2 and scrypt are not in the stdlib** — a memory-hard KDF would be a
fifth dependency. That is a measurement for `specify`, not a decision made here (see *Next step*).

## The website surface

**Browse — in.** A metadata-only list is fine: session titles, record counts, byte sizes,
last-synced time, which device pushed. That is a table of plaintext columns lever can serve and it
needs no decryption. Opening one session means the browser fetches the sealed records and decrypts
them in JS — WebCrypto, key in memory, purged on lock. Bitwarden's web vault and Proton Mail web
both ship exactly this.

**HTTPS becomes a hard requirement, not a recommendation.** WebCrypto's `crypto.subtle` is
undefined over plaintext HTTP; Vaultwarden's web-build patch prints *"This browser requires HTTPS
to use the web vault"* when it is. lever's ADR 0004 topology already puts TLS on a reverse proxy
and `lever.service`'s prod guard already refuses plaintext on a public listener, so this is
satisfiable — but it moves from a topology note to a dependency, and it belongs in an ADR.

**Search — out of v1, for a stated reason rather than a deferred one.** Proton's verdict is the
one to quote: *"servers would need to serve a lot of messages to all the users that search their
inboxes at the same time, making the total workload prohibitive very quickly."* Their answer was a
client-side IndexedDB forward index built by a one-time full-download pass, and they noted it
*"doesn't scale"* past a mailbox-sized corpus. Atuin's answer is that search is a *local* feature:
*"All atuin data is stored unencrypted on your local device in order to perform search queries."*
What v1 gets is **list and open**, and a `docs/api-v1.md` line saying search is not available under
E2EE — so the absence is a decision rather than a gap a later reader files.

**Restore is an export to a file.** A browser cannot write into a device's SQLite DB, and under
E2EE the browser holds the only plaintext while the device holds the only writer. So a
browser-initiated restore is not a restore. The alternative — a queued restore command lever holds
until the target device polls — was rejected: lever has no push channel (ADR 0006 Decision 10:
*"Zero websocket or SSE anywhere in the tree"*), so it would be a pending-command row a device
drains on its next pull, which is a new table, a new route, a new TTL sweep and a state machine
whose failure mode is "the user clicked restore and nothing happened." Export costs no new lever
surface, and it is what `claude-session-sync` and Cursor's own staff advice both converge on.

**ADR 0006 Decision 13 is reversed, and needs a superseding record.** Decision 13 forbids a
website surface from rendering the document body, and browse requires exactly that. Its own
wording anticipates this: *"if a future card wants the contents it is a new decision, not an
extension of this one."* This is that new decision.

**The browser is a new surface with a new key-handling story.** It is neither a device (no device
token) nor an existing human session (no vault key). A browser holding the vault key means the
password is typed into HTML, the key lives in JS memory, and "log out" must actually drop it —
Proton's own caveat is that *"logging out of your Proton account doesn't remove the index."*

## Recovery

**The recovery hole is the one thing that could make this a bad decision**, so it is named rather
than designed around. A vault key derived from a password has exactly one failure mode: forget it,
and the data is gone. Every E2EE product answers this the same way and every answer costs something:

| | answer |
| --- | --- |
| 1Password | an **Emergency Kit** the user prints. *"We therefore deny ourselves this capability"* (of resetting it) |
| Bitwarden | two-step-login recovery codes. Past those: *"will need to delete their account and start over"* |
| Firefox Sync | a 26-char recovery key. *"When you request a new Sync Key your data is erased from the Sync server"* |
| Nextcloud | an optional operator-held central key, *"not stored on the instance"*, with users *"prominently warned"* |
| Zutext | a reissuable recovery key; re-entering the passphrase invalidates the old one |

lever has no admin path, no second credential to issue and no operator-runbox story.

**Recommendation: a recovery key, shown once at password-set time**, that wraps the vault key so a
forgotten password does not destroy 266 MB of someone's history. Nextcloud's model, and the only
one of the five that requires neither a printed artifact nor a support ticket. **The cost must be
recorded rather than glossed:** a wrapped recovery key held server-side is ciphertext the server
cannot open but *can* deliver to a device that authenticates, so it is **not** a zero-knowledge
claim lever gets to make in full.

**Rotation is worse here than it looks.** Under the current server-held model ADR 0006 names a
re-wrap as a server loop over `user_settings`. Under E2EE the server cannot re-wrap what it cannot
read, so every "rotate the key" operation is N online, unlocked clients re-wrapping. Every shipped
product makes the expensive version opt-in and destructive; 1Password is the sharpest, where
changing a password does not protect data created after it. **Record this honestly rather than
implying lever offers rotation it cannot deliver.**

## Rejected options, with why

| Option | Verdict | Reason |
| --- | --- | --- |
| **One blob per session** | REJECTED | The largest session is 11.56 MB → ~20 MB base64. Out on arithmetic. It would also be ~5,900 hidden TOAST rows per large session |
| **Per-record versions instead of one sequence** | REJECTED | A record at version 3 is invisible to a client whose cursor is at 100. One monotonic per-user sequence makes the pull keyset-correct |
| **Append-only history of every record version** | REJECTED | "Agreement only" does not need it, and the measured cost is unbounded growth plus dead tuples that `VACUUM FULL` does not reclaim |
| **`OFFSET` pagination** | REJECTED | Degraded 4.4× across 86,000 rows, and on an append-only corpus every append shifts the window |
| **Client-assigned sort indices** | REJECTED | Mozilla built `sortindex`, found it wrong for ordering and is deleting it. Use a server-assigned monotonic sequence |
| **Server-side merge** | REJECTED | No shipped system does it for any of these shapes. Linear documents that its offline mode is *"a failsafe and not a full-fledged feature"*; Notion, *with a production CRDT*, still documents that two offline edits to a select property lose one — and `stage_slug` is exactly a select property |
| **CRDT / OT** | REJECTED | Already rejected by ADR 0006 on a dependency ground (a fifth direct dependency against the settled four), and `super-productivity`'s measured board sync — 50,145 production lines, 4,817 in one conflict service, 62% of it compensation — is the cost of doing it anyway |
| **A write lease** | REJECTED | lever has no scheduler, no epoch column and no lease table; adding one is a new table, a new route and a new TTL sweep to guard a scenario the workflow essentially never produces |
| **Device keypair enrollment** | REJECTED | Cleaner cryptographically, but it adds a second device credential with its own lifetime and revocation story — the exact conflation `CONTEXT.md` exists to prevent |
| **Queued browser-initiated restore** | REJECTED | No push channel exists, so it is a pending-command table with a failure mode of "nothing happened". Export costs no new lever surface |
| **Server-side search under E2EE** | REJECTED for v1 | Proton: *"prohibitive very quickly."* The shipped answers are a client-side index (Proton) or no search at all (Atuin) |
| **Server-readable, KMS later** | REJECTED | It moves the same process-compromise boundary E2EE moves, but the owner chose the stronger guarantee and accepted the password |
| **Subagent transcripts in v1** | REJECTED | 265 MB, 42% of the bytes, for sessions no UI can re-open |
| **`mail.db` in v1** | DEFERRED | Unanalysed — 44 MB, 19 tables, an FTS5 index. A card of its own |
| **Migrating `user_settings` into the new model** | REJECTED | It is shipped, tested and ADR'd. New tables beside it is the additive-only way, and it keeps ADR 0006 a true record |

## Boundaries and interfaces

- **lever stays a dumb store.** It does not parse a payload, does not know a record's kind, and
  cannot tell a machine-local value from any other. Every statement carries the owner predicate in
  SQL, per `revokeOwnedDeviceSQL`'s rule.
- **The synced/machine-local boundary is the client's**, per `CONTEXT.md`. This design does not
  change that, and it does not imply lever enforces it.
- **The dependency count stays at four.** `crypto/pbkdf2` is stdlib. Argon2/scrypt would not be.
- **The no-Postgres boot property holds.** New statements go on `*PG` and not on the `Store`
  interface, per ADR 0006's Consequences, so `Disabled` gains no stub.
- **The client does not exist.** Archimedes has **zero** references to lever — no device id, no
  pairing code, no sync module. Card `tsk_bd76f5f9` is unbuilt. Serialise → seal → push is a new
  subsystem in a Rust/Tauri app.
- **Additive migrations only.** `migrations.Down` returns `DownUnsupported`, so every schema
  choice here is permanent. ADR 0006's own words were that *"every shape decision is free now and
  none is reversible later"* — and `users` is populated now, so the window has narrowed.

## Next step

Planning starts from this file in a session begun on the card. The order below is load-bearing.

1. **The ADR.** E2EE reverses two settled decisions (ADR 0006's rejection, and Decision 13) and
   amends `CONTEXT.md`'s "there are no passwords anywhere". All three ADR tests are true: it is
   hard to reverse, surprising without this report, and a real trade-off. It must also record the
   schema decision **now**, while `users` is thin.
2. **The PBKDF2 cost parameter — measure it, do not pick it.** It is stdlib so it costs no
   dependency, but Argon2 and scrypt are not, and the round count is the one number a future reader
   will want justified against a brute-forcer rather than copied from a vendor's default.
3. **The client contract.** Card `tsk_bd76f5f9`. The synced/machine-local boundary is enforced
   there, not in lever.
4. **The GC card.** In-place updates accumulate dead tuples and `VACUUM FULL` reclaimed nothing.
   Storage is bounded by current state, but it is not self-cleaning.

Two cards to file rather than fold in, because they are not this feature's:

- **`mail.db` sync** — 44 MB, 19 tables, unanalysed.
- **The DB leg's TLS** — already card #36, and it is now *load-bearing* rather than adjacent. An
  E2EE sync feature over an `sslmode=disable` pool is a worse combination than either alone.

## Unresolved contradictions

Recorded rather than smoothed over, because a later reader will meet them.

1. **Whether Archimedes transcripts are append-only.** `ssync`'s merge policy is gated on *"the
   format's author documents the guarantee"*, and it names compaction/rewrite as the one breaker of
   mergeability. `messages` rows are full accumulators that get *rewritten*, so they are not
   append-only at the row level even though the session is append-only at the message level. This
   design does not need the guarantee (it uses in-place updates, not line-union merge), but a
   future card that wants a lossless merge does.
2. **`native_messages` vs `messages` overlap is unmeasured per session.** Both are needed (185/185
   main sessions have native rows) but the per-session overlap was never measured, so the true
   floor for "what could we drop" is unknown.
3. **SyncStorage 2.0's status.** It says "FINAL DRAFT… will undergo no further changes", but the
   maintained server docs describe 1.5 and 2.0 drops batching. No 2.0 deployment was found. Its
   opaque-version idea is treated as good design; its batching removal as unresolved.
4. **Whether "the board" is one thing or two.** `stages`/`spaces` are near-immutable workflow
   config (65 rows, 4,898 bytes, 9 distinct labels across all Spaces); `tasks` are the genuinely
   concurrent-editable thing. The card's "boards/tasks" bundles them and this design treats them
   differently.

## Gaps

1. **lever's Postgres server version is unknown.** lz4 (`default_toast_compression`) needs ≥14 and
   is only the *default* on ≥19. Every compression figure here is measured on 16.16.
2. **Secrets inside transcripts is unresolved at scale.** ~3% of sampled `payload_json` rows carry
   `sk-`, `Bearer `, `Authorization` or `api_key`; all classified hits were incidental (a `bash`
   call that ran `curl -H "Authorization: Bearer …"`, or source code quoted into prose). The
   high-entropy sweep covered only 0.36% of rows. **Atuin's precedent is the one to follow:** it
   redacts before storage, *"clips to 64 KiB, keeping its start and its end"*, and states honestly
   that it is *"a safety net, not a guarantee"* and that *"filters only apply going forward."*
   GitHub states the corollary: *"Copilot secret scanning does not detect secrets in encrypted
   files."*
3. **No standard, RFC or NIST/OWASP guidance on redaction-vs-encryption ordering.** The conclusion
   rests entirely on vendor practice (Atuin, GitHub, gitleaks).
4. **No measurement of the 266 MB corpus end-to-end under this design** — no seal-throughput, no
   push-duration, no pull-duration figure exists. The only wire figure available is arithmetic
   (base64 4/3, gzip recovering 24% of the expansion).
5. **J-PAKE (RFC 8236) and OPAQUE (RFC 9807) have no shipped product implementation** found.
   1Password ships SRP and CPace.
6. **Zutext, OpenTubeX and PasteDB are small or unknown vendors.** Zutext's spec is the most
   on-point and is self-published and unaudited by its own admission.
7. **Cross-stream coherence is unsolved everywhere.** Loro: *"We have not yet built a general
   mechanism for this."* Codex #28259 is the same bug shipped with no sync involved. The shipped
   answers are all "surface it in the UI" (Matrix's `limited` flag), so a v1 that shows a sync
   status is following precedent, not cutting a corner.
8. **`mail.db` was characterised but not analysed** — file size, page count and 19 table names only.