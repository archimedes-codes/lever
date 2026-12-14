---
status: current
last-verified: 2026-12-15
verified-by: web research — 61 sources, 2026-12-15, plus local measurement in this worktree and a controlled systemd probe on the host
task: tsk_61dc1d9a-3a61-47df-8854-b204d2cd4936
landed-on-main: recovered from tag archive/settings-key-rotation-research (commit 3ec1066, written on branch feature/settings-key-rotation; the branch was later reset to main per AGENTS.md's prune protocol, so the content existed on no branch until this commit)
---

# Settings-key rotation: the re-wrap is expressible today, the inventory is a document, and the done-when's test is mis-specified

**The question this answers.** ADR 0006 (`docs/decisions/0006-settings-sync.md`) shipped
`internal/settings` and named five obligations it did not build: a key inventory, a key-state
model, a re-wrap path, a compromise runbook, and a permanent failure mode. This report gathers the
evidence for each, and for the fork the card states explicitly — **offline re-wrap tool vs online
re-wrap on read** — and decides it.

**The settled question, in one sentence.** What must exist, and what must merely be written down,
so that a reviewer can answer from the repo alone which keys exist, what each protects, how a row
survives rotation, and what the operator does on a suspected compromise — without moving the
direct-dependency count off four.

**Three findings change the shape of the card, and they are the ones to read first.**

1. **The card — and ADR 0006 — conflate two independent axes.** Rotating the **master key** (what a
   compromise forces) and rotating the **`keyVersion` constant** (what the AAD binds) are different
   operations. ADR 0006's "Correction two" is about the second; the compromise runbook needs the
   first. Only the first is owed.
2. **A re-wrap is therefore expressible with today's EXPORTED API alone**, and this report ran it.
   `New(keyA)` and `New(keyB)` are both at `keyVersion 1`; opening with the first Service and
   sealing with the second moves a document between keys and preserves the plaintext byte for byte
   (§Finding 2). No new export, no migration, no fifth dependency. What is missing is not the
   cipher — it is the **row enumeration** and the **key discovery**.
3. **The done-when's test, as literally worded, is not just unwritable — it asserts the opposite of
   what rotation needs.** "A document sealed under version N opens under version N+1" is precisely
   the refusal `TestKeyVersionBindsTheAAD` exists to pin, and it is correct that it refuses. The
   test a reviewer actually needs is the same-version, two-key one this report ran (§Finding 9).

Two load-bearing claims in the tree are **wrong**, both independently verified (§Finding 8):
`systemctl show` does not print `EnvironmentFile` contents, and "256 KiB is 24x the ~2 kB TOAST
crossover" is 128x, not 24x.

## Executive summary

| Question | Answer | Evidence |
| --- | --- | --- |
| Which keys exist? | **One** reversible server secret (`LEVER_SETTINGS_MASTER_KEY`) over three reversible DB columns and three SHA-256 hashes. There is no `LEVER_SYNC_MASTER_KEY` — verified absent. The inventory is a **document**, not a mechanism. | §Finding 5 |
| What does each protect? | The master key protects `user_settings.settings` and nothing else. Total sync's columns are protected by the **user's password**, not by any server key. | §Finding 5 |
| How does a row survive rotation? | **It does not survive a naive rotation.** Changing the env var with no re-wrap makes every row answer 500 forever. A re-wrap moves it: open with the old key, seal with the new, write back — expressible today. | §Finding 2, §Finding 7 |
| Offline or online re-wrap? | **Offline.** Online-on-read needs a keyring because a stored row carries *no* signal about which key sealed it, and it turns a `GET` into a version-bumping write. Offline needs an explicit old+new key pair from the operator and no discovery. | §Finding 4 |
| What is the operator's move today? | **Unset the key** → `/v1/settings` answers 503. It is the only action that is both safe and available. Changing the key is the harmful action that looks like the right one. | §Finding 7 |
| Does rotation remediate a leak? | **No.** It limits forward exposure and does nothing about ciphertext already read. ADR 0006's "rotate rather than delete" is a choice between two remedies, not a remedy. | §Finding 7 |
| Is any of this attempted anywhere? | **No.** Zero `ONLY-ON-BRANCH` files across every local branch and all eleven `archive/*` tags; no `Rewrap`/`KeyRing`/`KeyVersion` identifier on any ref. | §Finding 4.6 |

**The cost, honestly stated.** This card is *mostly a documentation card with one small tool in it*.
The inventory is a document. The key-state model is two named states and a rule for reading. The
runbook is a document. The re-wrap tool is the only code, and it is blocked on a statement that
does not exist — a `user_settings` read that is not keyed on one `user_id` — which is the one place
where a real design decision has to be made rather than written down.

## Findings

### Finding 1 — the card conflates the master key with the key version, and only one axis is owed

`internal/settings` has **two** things that can change, and the tree treats them as one subject.

| | The master key | `keyVersion` |
| --- | --- | --- |
| What it is | 32 bytes of operator secret | an unexported `const` = `1` (`internal/settings/settings.go:105`) |
| Where it lives | `/etc/lever/lever.env`, read once at boot | compiled into the binary |
| Bound into | the HKDF `secret` argument (`settings.go:385-391`) | the AAD's first byte and blob byte 0 (`settings.go:286`, `:371`) |
| Changes when | an operator edits the env file | the format's cipher changes |
| Who needs it to change | **a key compromise** | nobody, on any timeline in this repo |

ADR 0006's "Correction two" (`docs/decisions/0006-settings-sync.md:290-304`) refuses a *per-row key
version column*, and its reason is sound and load-bearing: a caller-chosen version is a downgrade
lever, because the version is inside the AAD. That argument is **about the version axis**.

The compromise runbook does not need the version axis to move at all. A leaked master key is
rotated by replacing the master key — and because `New()` hard-codes `keyVersion: keyVersion`
(`settings.go:160-162`), the new Service is at the *same* version as the old one. Measured:

```
blob sealed under keyA: keyVersion=1 formatVersion=1 len=46
blob sealed under keyB: keyVersion=1 formatVersion=1 len=46
VERDICT: the key-version byte is IDENTICAL.
```

*(throwaway probe in this worktree, `zz_probe_signal_test.go`, since removed — `git status` clean)*

**So the constraint ADR 0006 refuses is not the constraint the runbook needs.** A key-state model
that keeps `keyVersion` a process constant and adds a *second master-key slot* violates nothing the
ADR decided. This is the finding that makes the rest of the card cheap, and it is worth stating
because a reader who takes ADR 0006's "there cannot be one" at face value will conclude the whole
problem is blocked on a schema change it is not.

### Finding 2 — a re-wrap works today, with the exported API, and this report ran it

The hypothesis above, tested rather than argued. `New` is the only exported constructor
(`settings.go:160`), it takes a master key, and it fixes the version. Two `*Service` values at
different master keys and the *same* version can therefore open-and-reseal across the boundary:

```
STEP 1  open@oldKey    -> plaintext recovered (30 bytes)
STEP 2  re-seal@newKey -> done
STEP 3  open@newKey    -> plaintext "{\"theme\":\"dark\",\"locale\":\"en\"}"
STEP 4  plaintext preserved across the re-wrap: TRUE
STEP 5  open@oldKey after rewrap -> refused (cipher: message authentication failed)
STEP 6  version byte never moved: both Services are at keyVersion 1
```

*(throwaway probe `zz_probe_rewrap_test.go`, since removed; `git status` clean. Uses only
`settings.New` and `(*Service).Seal`/`Open` — no `newForTest`, no new export.)*

**What that establishes, and the three things it does not.**

It establishes that the **cipher layer needs no change whatsoever**: no migration, no exported
version selector, no fifth dependency, no ADR reversal. `ErrUndecryptable` after the move (§STEP 5)
is the desired outcome — the old key can no longer open the document, which is the whole point of a
compromise rotation.

It does **not** establish that a re-wrap is *writable*, because three things are still missing
(§Finding 3). It does **not** say anything about the `version` column, which the re-wrap must bump
(§Finding 4.4). And it is a cipher-level result: a *row*-level re-wrap additionally has to decide
whether it re-seals the **canonical** form (`internal/server/settings_service.go:194-214`, which
`encoding/json` canonicalises) or the **stored** form. Re-sealing the canonical form cannot change
the plaintext; re-sealing the stored form could. Nothing in the tree decides this, and it is the
one question in §Finding 9's list that the done-when's "without losing its plaintext" actually
turns on.

**Why a re-wrap cannot be done without decrypting.** Three independent reasons, each sufficient:

1. **HKDF is not re-keyable.** The DEK is `HKDF-SHA256(masterKey, "lever-settings-v1",
   "user-settings/"+userID)`. There is no wrapping layer and no stored ciphertext-of-a-key for
   `user_settings` — the table has four columns (`0006_settings_sync.sql:176-181`). Contrast
   `sync_vault_keys`, which has a `wrapped_key` column *precisely* so a user-held key can move
   without the server reading anything (`0007_total_sync.sql:332-337`).
2. **AES-GCM is not homomorphic**, and `Seal` draws a fresh nonce every call
   (`cipher.NewGCMWithRandomNonce`, `settings.go:402`), so even identical plaintext re-seals to
   different bytes — the stored value necessarily changes.
3. **The version and user are in the AAD**, so the only way to produce a value whose AAD matches is
   to run GCM over the plaintext again.

This is what ADR 0006 already predicted in one line: "the re-wrap is read every row with the old
key, seal it again with the new one, and write it back at a version bump"
(`docs/decisions/0006-settings-sync.md:342-343`).

### Finding 3 — what is genuinely missing: row enumeration and key discovery

Two gaps, and they are the whole of the remaining design work.

**(a) No statement reads more than one `user_settings` row.** Every settings statement carries
`WHERE user_id = $1` (`internal/store/store_settings.go:115`, `:156-160`, `:196-198`, `:213`), and
`internal/store/store_settings_test.go:471-503` (`TestSettingsStatementsOwnTheirUser`) *requires*
every settings statement to carry that predicate. There is no list-all, no sweep, and no statement
that enumerates users. `0006_settings_sync.sql:113-124` refuses the FK-supporting index on the
stated ground that "lever has neither" a sweep nor a user-deletion path.

**This is a constraint with a reason behind it, and the reason transfers.** The ownership predicate
is "the statement's security boundary … it lives in the SQL rather than in a Go check the next
caller can forget" (`store_settings.go:100-105`). A re-wrap tool is the first legitimate caller that
wants a query without it — which makes it the first card that has to decide how an operator-scoped
query is bounded differently from a tenant-scoped one. That is a real decision, not a formality.

The escape hatch exists and is narrow: `p.Pool()` (`internal/store/store.go:279`) exposes the
`pgxpool.Pool`, documented as being for "the migration runner and … the feature packages that will
add queries in later cards", with "Handlers must not use it". Its only non-test caller today is
`cmd/lever/main.go:561`, the migration runner.

**(b) A stored row carries no signal about which key sealed it.** Measured above: two blobs sealed
under different master keys are byte-identical in their version and format bytes and differ only in
ciphertext. Consequences, in order of how much they cost:

- An **online/lazy** re-wrap cannot know which key to open with. It must *try* candidates and infer
  from GCM failure — which means it needs a **keyring** of N keys and a discovery loop.
- The inference is **not sound**: "wrong key" and "corrupt value" and "wrong user" and "wrong
  format version" are all the *same* sentinel, `ErrUndecryptable` (`settings.go:133-137`). A lazy
  re-wrap cannot distinguish "try the next key" from "this row is broken, stop".
- The tree already knows this shape of problem elsewhere and solved it by putting the answer in a
  **column**: `sync_vault_keys.kdf_version smallint NOT NULL DEFAULT 1` exists so "a client reading
  a row must be able to tell which KDF wrapped it without a migration"
  (`0007_total_sync.sql:232-268`). `user_settings` has no equivalent and cannot have one without
  the schema change ADR 0006 refuses.

**This is the strongest argument for offline over online, and it is structural rather than
preferential.** An offline tool gets its key pair from the operator — old and new are both known, so
no discovery is needed and no keyring is needed. An online re-wrap must discover, and discovery is
unsound here.

### Finding 4 — offline vs online: the evidence decides offline

#### 4.1 The industry split, named on both sides

**Systems that refuse to build a sweep.** Ductor is the closest published structural analogue to
lever (Go, HKDF-SHA256 with purpose labels, connector credentials plus payload AEAD), and its
answer is *don't*:

> "Wire format v1 carries a `key_id` byte in every ciphertext. At decrypt time the runtime picks the
> matching key from the configured keyring … That makes rotation an **additive config change
> followed by a rolling restart — there is no offline re-encryption pass and no background sweep
> worker (a mis-configured sweep has catastrophic blast radius)**."
> — [Ductor operations docs, "Key management"](https://docs.ductor.io/docs/operations/key-management) (company ops docs)

**Systems that do sweep, and the mechanism they converge on.** Overslash (Go, one-byte version id),
cryptbox (Rust), autumn-harvest (Rust), cybericebox (Go) and `cassandra-rekey` all independently
land on the same four-part shape: **cursor-paged, skip-if-already-current, CAS against the bytes
read, plus a verification pass before the old key is retired.** cryptbox's `reencryption-sweep.md`
is the clearest statement found in any language:

> "**If the affected-row count is zero, a concurrent writer changed the row. Do not overwrite it.**
> Once all writers use current keys, that newer value is already current."
> "**Persist the last fully processed cursor outside the worker's memory.** A crash before
> checkpointing may replay part of a batch, but replay is safe because current rows are skipped and
> every update compares against the bytes originally read."
> — [cryptbox, `docs/reencryption-sweep.md`](https://docs.rs/crate/cryptbox/latest/source/docs/reencryption-sweep.md) (crate source docs)

autumn-harvest states the reason the sweep *loses* races deliberately, which is the argument that
matters for lever:

> "**The sweep always loses such a race, which is the only safe direction: re-writing ciphertext
> over a tombstone would resurrect payload data an erasure had just destroyed.**"
> — [autumn-harvest, `codec_rotation.rs`](https://docs.rs/autumn-harvest/latest/src/autumn_harvest/codec_rotation.rs.html) (crate source)

#### 4.2 The published failure, which is the argument against online

`pg_vault_tde` ≤ 1.7.1 is the cautionary case, and it failed *because* it ran online:

> "Up to 1.7.1, a `pg_vault_tde_rotate_online()` that ran while its table was read or written
> **could leave rows encrypted under a key that existed only in shared memory: some became
> unreadable at once, the rest at the next restart. A single `SELECT` during the rotation was enough
> to lose the whole table at the restart**, and `pg_vault_tde_verify_integrity()` reports nothing
> wrong until then."
> — [pg_vault_tde](https://pgxn.org/dist/pg_vault_tde/) (project docs)

It also left TOAST values under the outgoing key, and broke indexes until `REINDEX`. The
version that works takes a lock: "Takes `ShareRowExclusiveLock` on the heap — **writers and a
second rotation wait, `SELECT` continues**", with the admission "**The whole table is re-encrypted
in one transaction, so on a large table treat a rotation as a window with no writes.**"

**lever cannot take that lock.** `store_settings.go:19-22` refuses `FOR UPDATE` on the ground that
"it would hold a row lock across a device's network latency … a lock taken across the client's
typing" — a reason that transfers exactly.

#### 4.3 What an online re-wrap on read would need, and why it fails here

Five things, of which three do not exist:

| Needed | Exists? | Evidence |
| --- | --- | --- |
| The user id | **yes** | `auth.DeviceFrom(r.Context()).UserID` — the one thing online gets for free |
| Two live keys at once | **no** | `Config.SettingsMasterKey` is one `string` (`config.go:222`); no `previousKey`/`KeyRing`/overlap anywhere (zero grep hits) |
| A Service at a version ≠ the constant, outside the package | **no** | only unexported `newForTest` (`settings.go:164-170`), whose comment says "the export would be a lever for the wrong kind of caller" |
| A way to know a row's key without decrypting | **no** | §Finding 3(b), measured |
| A write path that does not bump `version` | **no** | `writeSQL`'s `version = version + 1` is in the same SET list and is "the counter's only writer" (`store_settings.go:143-147`, `:157`) |

And three refusals that are about *this route's* contract rather than dependencies:

- **`GET` would become a write.** Nothing on the read path writes today
  (`settings_service.go:151-164`), and the website's read path opens and *discards* — `_ = plaintext`
  at `cmd/lever/web_settings.go:123` is the visible statement.
- **The status table has no 412.** `GET` answers 200/304/400/401/403/404/500/503
  (`docs/api-v1.md:303`, `:363`). A re-wrap-on-read writes at the version it just read and needs a
  conflict arm it does not have. The leak sweep's arm table is pinned as exhaustive: "THE LIST IS
  THE TABLE AND THE TABLE IS THE LIST" (`settings_log_test.go:104-110`, 16 arms today).
- **The conditional GET changes behaviour.** A client caching version N and sending
  `If-None-Match: N` would get 200 with the *same document at a different version*, because
  `ifNoneMatchIsCurrent` compares against the live version (`settings_service.go:301-314`).

**One misreading to close out.** ADR 0007's "Server-side re-wrap is GONE"
(`0007-total-sync-e2ee.md:483-488`) does **not** apply to `user_settings`. It is about `sync_records`,
sealed under a user's password the server cannot read. `user_settings` is sealed under a
server-held master key (`settings-sync-schema-contract-and-secrets.md:490-492`: "there is no
client-side encryption in the E2EE sense … lever is [the key holder]"). The tree ships two re-wrap
postures side by side, and only one of them is server-incapable.

#### 4.4 The cost of an offline sweep, and what the tree actually knows about scale

**The row count is not known, and the figure usually quoted is a benchmark fixture.** Every row-count
number in `docs/research/` is one of three things: a synthetic PG benchmark ("20 000 users × 40
keys", `settings-sync-design.md:99`), the *rejected* per-(user,key) shape (800 000 rows), or
**Archimedes' own state DB** — a different database (4 387 sessions / 85 816 messages / 627 MB,
`total-sync-design.md:31`). `production-hardening.md` contains no row, user or document-size figure
at all. The tree says so itself: "lever's scale is unknown — users × devices × settings size × write
frequency … It is also the input to the payload size bound, which nothing in the tree decides"
(`settings-sync-schema-contract-and-secrets.md:684-686`).

**Operation count, derived from the code and host-independent:** at *N* rows a full re-wrap is
*2N* HKDF-SHA-256 calls, *2N* AES-GCM operations, and *2N* AEAD constructions — `Seal` and `Open`
each build a fresh AEAD per call (`settings.go:270-273`, `:345-348`), so there is no cached key
schedule.

**CPU cost is a benchmark, not a tree fact.** A throwaway module replicating `internal/settings`'
exact constants measured on the research host (Go 1.27.5): ~7.3 µs per open+re-seal at 800 B
plaintext, ~15.8 µs at ~3 kB, ~994 µs at the 256 KiB bound. That is a **135× spread** and nothing in
the tree says which end lever sits at. Treat as indicative; the operation counts above are the
load-bearing figures.

**The statement deadline does not bind a per-row loop, and that is the good news.** `dfcbc63` set a
per-session `statement_timeout` defaulting to **5 s** (`config_load.go:78`), applied as a pooled
connection runtime param (`store.go:239-258`). It bounds *one statement*, not a transaction and not
a loop — so 2*N* single-row statements at ~0.1 ms each are nowhere near it. What it *would* bind is a
single full-table statement, which is not expressible anyway because `internal/store` may never
import `internal/settings` (`ARCHITECTURE.md:34-35`). Note the research recommended 10–30 s
(`production-hardening.md:163-166`) and the tree shipped 5 s.

**What is not bounded:** `idle_in_transaction_session_timeout` is unset
(`production-hardening.md:171-175`), and that same passage warns "pgx `Begin` does not auto-rollback
on context cancellation". A re-wrap inside one transaction is bounded only by its Go context.

**No transaction primitive exists.** `grep 'func (p \*PG)'` returns 31 methods; every `Begin` call
is *inside* one (`store_pairing.go:276`, `store_sync.go:291`). There is no exported `Begin`, `Tx`,
`WithTx`, or batch helper, and `CopyFrom` appears nowhere. `store_settings.go:31-37` says the
settings file is transaction-free on purpose: "one statement is atomic by itself, so there is
nothing to share". A re-wrap is therefore **2N autocommit statements**, and a crash between read and
write leaves the row at its old version with its old ciphertext — recoverable and idempotent, which
is the safe direction and is what makes re-running the tool correct.

#### 4.5 The CAS problem, stated precisely — this is the offline tool's real risk

`writeSQL` is the only writer of `settings` and it bumps `version` in the same statement
(`store_settings.go:156-160`). A re-wrap therefore **must** bump the version, and every client
holding the pre-re-wrap version as its `If-Match` gets a **412**:

1. Client reads, `ETag: 7`.
2. Re-wrap lands; row is now version 8 with different ciphertext.
3. Client pushes at `If-Match: 7` → `writeSQL`'s `AND version = $2` matches zero rows → `ErrSettingsConflict`.
4. Handler answers **412** with a fixed message; **no log line is emitted** (`handlers_settings.go:419-421`).

**Two properties make this worse than it looks.** First, the 412 is **indistinguishable on the wire**
from a 412 caused by two devices editing the same document — `errorBody` has one field and no
machine-readable code (`docs/decisions/0006-settings-sync.md:78-84`). Second, the 412 arm **logs
nothing at all**, so a re-wrap that 412s ten thousand pushes produces **zero diagnostic signal**. An
operator cannot tell "we re-keyed underneath you" from "your peer edited this", and cannot even see
that it happened.

The recovery is cheap and defined — re-read, push at the new version — but it **discards the
client's unsaved edit**, and there is no server-side merge (`0006:143-148`). And no client exists to
experience it: the Archimedes client is unbuilt (`tsk_bd76f5f9`), so whether a real device re-reads
and re-applies, discards, or prompts is unknown. **If a client treats a conflict as "empty
document" and overwrites on next push, a re-wrap becomes silent data loss.** That is the single
highest-value unknown on this card.

**The mitigation the industry converged on does not exist in lever.** cryptbox's CAS is
`WHERE id = $id AND email_ciphertext = $old` — a compare against the *bytes read*, so a concurrent
write wins and the sweep counts the row unresolved. lever's CAS is `WHERE user_id = $1 AND version
= $2`, which is a compare against a *counter*, and the re-wrap has no way to say "only rewrite it if
nobody has touched it since I read it" — because reading it bumps nothing but *writing* bumps
everything. A re-wrap-aware write primitive would be a fourth statement in a file whose header says
"THREE METHODS" (`store_settings.go:3`).

#### 4.6 Nothing has been attempted, anywhere reachable

The AGENTS.md-prescribed audit (merge-base + `git diff --name-status` + `git cat-file -e main:$f`)
run across every local branch: **zero `ONLY-ON-BRANCH` files.** The same audit across all eleven
`archive/*` tags: **zero `ONLY-ON-TAG` files** — every file any tag adds now exists on `main`.
`git grep` for `rewrap|re-wrap|keyring|key_version|key inventory|re-encrypt` across all 13 refs
returns only the seven files that are on `main`. The identifier search for
`^func .*[Rr]ewrap|^type .*KeyRing|KeyVersion` returns only `internal/settings`' own constant, its
field, and `TestKeyVersionBindsTheAAD`. All 134 reflog-reachable commits' trees were enumerated:
**zero matches.**

**Nothing exists.** The only thing in the tree that touches this subject is the **refusal** — plus
`TestKeyVersionBindsTheAAD`, which asserts the negation of the done-when's test.

### Finding 5 — the key inventory: what it would contain, and that it is a document

`config.Config.Safe()` (`internal/config/config.go:255-297`) is the canonical enumeration: 25 keys,
three masked through one closure as `[set]`/`[unset]`. Everything else is a value `Safe()` does not
know about.

| Secret | Where held | Reversible? | Rotation cost |
| --- | --- | --- | --- |
| `LEVER_SETTINGS_MASTER_KEY` | EnvironmentFile, read once at boot, never persisted | **yes — and the only one whose loss is unrecoverable** | **every user's settings document, permanently.** `ErrUndecryptable` → **500** |
| `LEVER_DATABASE_URL` (PG password in userinfo) | EnvironmentFile only | yes | **nothing in lever breaks** — every stored credential is a hash of a client-minted value. Operational only |
| `LEVER_SMTP_PASSWORD` | EnvironmentFile only | yes | nothing breaks; it authenticates lever *to* the relay. Cost is the relay's credential |
| OIDC per-provider `clientSecret` | EnvironmentFile, inside a `|`-delimited 5-field string | yes | nothing breaks; rotation happens at the IdP |
| `devices.token_hash`, `pairing_codes.code_hash`, `sessions.id_hash` | DB columns | **no — SHA-256** | nothing to rotate. The revocation lever has is `revoked_at`, not a re-hash |
| `sync_records.payload`, `sync_vault_keys.wrapped_key` | DB columns | reversible **to a client holding the user's password**; not by lever | **no server secret to rotate.** Rotation is "N online unlocked clients re-wrapping" |
| `sync_vault_keys.kdf_salt` | DB column | **not a secret — public by design** | **must never be rotated**: it "ORPHANS every wrapped key derived with the old one — which under this schema is the corpus" (`0007_total_sync.sql:250-256`) |

**There is no `LEVER_SYNC_MASTER_KEY`.** Verified three ways: it appears only in three comments that
name its *absence* (`cmd/lever/sync.go:26`, `sync_service.go:45`, `main.go:203`); it is not in
`config.go`'s key list; and `internal/sync` is imported by **nothing** in the tree — `go list -deps
./cmd/...` returns 0 occurrences, versus 1 for `internal/settings`. Its package doc says why: it
exists "so that server-side tooling agrees with the browser on the wire format rather than drifting
from it" (`vault.go:55-57`). The derivation happens in `internal/web/static/sync.js:168-196`.

**Consequence for the inventory: total sync's key path is dormant server-side, by design.** There is
no live server code path that derives, wraps, unwraps or re-wraps a sync key. So the inventory's
"what breaks when this rotates" column has **one** non-trivial row, and it is the settings master
key. That is a much smaller artefact than ADR 0006's five-obligation framing suggests, and saying so
is most of the inventory's value.

**`0001_init.sql`'s promise is now conditional three times over, not twice.** `0001_init.sql:10-13`
promises "a database dump does not hand out anything an attacker can present".
`0006_settings_sync.sql:152-156` records it becoming "CONDITIONAL ON KEY SEPARATION". **0007 then
added two more reversible columns and did not update that sentence.** The two conditions are not the
same kind, and the distinction is worth writing down: `user_settings` is conditional on separating a
key lever holds from the dump (OWASP's KEK/DEK case); the sync columns are conditional on the
**user's password** never being obtained, and ADR 0007 argues the sync guarantee holds "this time
**unconditionally** … there is no key on the lever host to obtain with the dump"
(`0007-total-sync-e2ee.md:447-450`) — with one named exception: "`sync_vault_keys.wrapped_key` is
deliverable to any authenticated device of the user."

### Finding 6 — the key-state model: two slots, not three states

The card asks for "current / previous / retired". The evidence says that vocabulary is the wrong
size for lever, and that the industry's own decomposition is better.

**What the vendors actually do.** Google Cloud KMS separates two *independent axes* rather than one
enum: `PENDING_GENERATION → ENABLED → DISABLED → DESTROY_SCHEDULED → DESTROYED` for state, and a
`primary` flag for which version encrypts — "Symmetric encryption keys have a primary key version,
which is the key version used by default to encrypt data" ([GCP, "Cloud KMS
resources"](https://docs.cloud.google.com/kms/docs/resource-hierarchy)). NIST SP 800-57 Pt.1 Rev.5
§7 is the canonical vocabulary and its *Deactivated* state is exactly lever's need: "keys are **not
used to apply cryptographic protection (e.g., encrypt) but, in some cases, are used to process
cryptographically protected information (e.g., decrypt)**".

**Vault's `min_decryption_version` is the overlap window made addressable** — the one knob that
maps onto a two-key lever:

> "Key versions that are earlier than a key's specified `min_decryption_version` gets archived … by
> disallowing decryption of old versions of keys, found ciphertext corresponding to obsolete (but
> sensitive) data can not be decrypted by most users, **but in an emergency the
> `min_decryption_version` can be moved back** to allow for legitimate decryption."
> — [HashiCorp Vault, "Transit secrets engine"](https://developer.hashicorp.com/vault/docs/secrets/transit)

**Azure makes the overlap window a hard requirement**, which is the sentence a lever key-state model
should paraphrase: "**Key rotation re-wraps data encryption keys (DEKs) with the new key version —
it does not re-encrypt the underlying data. Both old and new key versions must remain enabled until
re-wrapping is complete.**" ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/key-vault/keys/how-to-configure-key-rotation))

**And every vendor's read path dispatches on an id in the ciphertext — never try-the-current-key-
first.** Vault parses `vault:vN:`; AWS "automatically chooses the correct version"; Google
"automatically infers the key version". **lever cannot do this**, because its stored row carries no
id (§Finding 3b). That single fact is why lever's key-state model cannot be a keyring-with-discovery
and must instead be a **pair the operator supplies**:

- **ACTIVE** — the key new writes are sealed under. One value, from config.
- **PREVIOUS** — the key old rows are still sealed under, held for the duration of a re-wrap. Held
  only long enough to re-wrap, then dropped.

No "retired" state is needed, because a value that is dropped and lost is the failure mode
§Finding 7 documents rather than a state a model manages. And the model needs **no schema change and
no ADR reversal**, because it does not touch the version axis at all (§Finding 1).

**The one precedent for a multi-value secret env var in this tree is `LEVER_OIDC_PROVIDERS`**, and it
is the pattern a two-slot model would follow: `;`-delimited groups, `|`-delimited fields, arity
checked, duplicate labels refused "because the collision is silent", and **every error a `*Error`
with `Value` deliberately empty** because "the group contains a client secret, and `Error.Error()`
renders Value when it is set" (`config_oidc.go:102-103`). The master key's own loader copies that
mechanism (`config_load.go:337-339`).

**One asymmetry worth naming for whoever builds it.** `renderOIDCProviders` can show label, issuer
and client id because those are not secrets. A key *version* is not a secret either — so a two-slot
model could render `active [set] previous [set]` in `Safe()`, which is precisely the "key inventory"
a reader can see at boot. But `internal/config` may not import `internal/settings`
(`config_validate.go:172-179`), so it could show presence, never identity or a fingerprint — and the
tree has no precedent for rendering a fingerprint anywhere.

### Finding 7 — the compromise runbook, and the limit ADR 0006 does not state

#### 7.1 What a compromise actually costs — and it is worse than "read"

Threat model: attacker holds `LEVER_SETTINGS_MASTER_KEY` **and** a database dump.

**They can read every user's document.** The derivation is deterministic from the two things they
hold: `masterKey + (user_id from the dump) → DEK`. Both HKDF inputs are package constants
(`dekSalt = "lever-settings-v1"`, `dekInfoPrefix = "user-settings/"`, `settings.go:92`, `:98`),
neither is a secret, and neither travels with the row.

**They can also FORGE a document for any user they choose** — and neither ADR 0006 nor the package
doc says so. `Seal` uses only the master key, the caller-supplied `userID`, and the two version
constants (`settings.go:251-299`). The master key alone is sufficient to produce a validly-sealed
document for *any* `user_id` string, with the correct version bytes, so the check at `:336` passes.
A client doing `GET /v1/settings` receives that attacker-chosen document and cannot distinguish it:
lever "does not parse the document, does not know its keys" (`0006:20-22`), so there is no
server-side check either. **This is a document-substitution primitive, not merely a read primitive.**
`0007:439-441` states the same truth for the sync tables — "a rewritten record is a new record".

*(Reasoned from `Seal`'s signature and constants and confirmed at the cipher level by running
`TestOpenFailsAcrossUsers` and `TestKeyVersionBindsTheAAD`, both PASS. **Not** verified by driving a
forged blob through a real HTTP round-trip — flagged as such in §Gaps.)*

**The AAD contributes nothing to either outcome.** This is the single most important line in this
finding. The AAD binds four things — keyVersion, formatVersion, length-prefixed userID
(`settings.go:369-375`). Every one of them is attacker-forgeable once the key is known, because the
AAD is *authenticated data inside a ciphertext the attacker can now produce*. The AAD's protection
runs against a **storage-only** adversary, which is exactly what `0006:196-198` claims for the
feature as a whole: "It defeats a dump-only leak … and it must never be described as protecting
against compromise of the lever process." **A runbook author must not read the AAD as a mitigation
here.**

What the AAD *does* stop, against an attacker who does **not** hold the key: cross-user ciphertext
presentation, key-version downgrade by row edit, format confusion, and the `"ab"+"c"` / `"a"+"bc"`
collision. What it stops **nothing** of: whole-document substitution, row rollback (nothing mutable
is bound — `updated_at` is deliberately excluded), and version-counter tampering (`version` lives
outside the ciphertext).

Note one genuine independence: **a key leak alone buys no device impersonation.** `devices.token_hash`
and `sessions.id_hash` are SHA-256. The two attack paths are separate.

#### 7.2 The honest limit, which ADR 0006 does not state

Grepping the tree for `already read`, `forward secrecy`, `retroactive`, `cannot be undone`,
`pre-existing`: **zero hits in ADR 0006 and zero in `internal/settings`'s package doc.** Its
compromise bullet reads:

> "If the master key leaks, the response is a re-wrap under a new key — **rotate rather than delete**
> — because the ciphertext that exists is readable by whoever holds the key, and deleting the table
> would destroy data the operator may still need while doing nothing about the leak."
> — `docs/decisions/0006-settings-sync.md:346-353`

Note the tense. "the ciphertext that exists **is readable**" is a statement about the *present*; the
remedy is a *forward* action. The sentence does not say the leak is irreversible, and it invites the
reader to conclude that re-wrapping disposes of the incident. It does not.

**The tree contains the correct statement — in ADR 0007, quoting 1Password:**

> "lever must never be described as offering rotation it cannot deliver."
> — `docs/decisions/0007-total-sync-e2ee.md:483-488`

…and ADR 0006 was never updated to carry it. Three independent authorities say the same thing
externally:

- **AWS KMS, in its rotation doc:** "Key rotation has no effect on the data that the KMS key
  protects. … **Key rotation will not mitigate the effect of a compromised data key.**"
  ([AWS KMS Developer Guide](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html))
- **OWASP Key Management Cheat Sheet:** "the unauthorized disclosure of a key used to provide
  confidentiality protection … means that **all information encrypted by that key could be exposed**
  or known by unauthorized entities", and "**A scheduled future rotation does not resolve an
  immediate compromise.**" ([OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html))
- **OWASP Cryptographic Storage:** "**If a data key is wrapped … an adversary can retain the wrapped
  key and ciphertext for later decryption. Rewrapping the key cannot protect that copy.**"

And the closest published analogue to an ADR saying "re-wrap under a new key" is Sealed Secrets'
warning: "**don't lull yourself in a false sense of security: you must assume the old version … is
still potentially around and accessible to attackers.**"

**Verdict: "rotate rather than delete" is the right *choice between two remedies* and it is
presented as the remedy.** The complete statement is: *rotate to stop ongoing exposure; accept that
data already read is gone; treat the incident as a disclosure, not a maintenance task.*

There is a second asymmetry in the same bullet. `0006:113-114` says per-user derivation makes
"revoking one user's settings a re-wrap of one key rather than a table scan". That is true about
**efficiency** and says nothing about **scope**: because every DEK is derivable from the one master
key, a master-key leak is a **full-corpus event with no per-user containment**. A runbook author
could read that sentence as implying per-user containment is possible. It is not.

#### 7.3 Naive rotation is a data-loss event — and the ADR is the one file that omits it

Confirmed from the code. Changing the key and restarting with no re-wrap: the version and format
bytes still match (they are process constants), so execution reaches the AEAD, GCM authentication
fails (`settings.go:352-360`), the wrap maps it onto `ErrUndecryptable` (`:133-137`), and the handler
answers **500** with a fixed, non-diagnostic body (`handlers_settings.go:276-289`). `errLogSettingsFailed`
returns the error's *type* only, so even the journal does not say why.

**The symptom is "settings sync returns 500 for everyone", with no diagnostic pointing at the key.**
`cmd/lever/settings.go:170-174` names the same failure for a different cause: "the only symptom is a
500".

The tree states the consequence in **five** places — and not in ADR 0006. `.env.example:174-176` is
the most precise: "**treat a change of key as the loss of every synced document rather than as a
rotation.**" The operator-facing docs are honest; the decision record is not; and the decision record
is the one that gets cited.

#### 7.4 The operator's entire menu today, with zero new code

| Action | Available? | Cost |
| --- | --- | --- |
| **Unset the key**, restart | ✅ | `/v1/settings` answers 503. Ciphertext stays, unreadable to everyone including legitimate users. Reversible. **The only safe action.** |
| Change the key, restart | ⚠️ | **Every row becomes undecryptable → 500 for every user.** Data loss that looks like the right move |
| Delete the table | ❌ | Explicitly rejected: "would destroy data the operator may still need while doing nothing about the leak" (`0006:348-350`) |
| Reset one user's settings | ✅ | Per-user only, CSRF-protected, human-scoped (`web/handlers_settings.go:166-227`). **No operator/admin path exists** |
| Revoke a device / sign out sessions | ✅ | Does not touch the settings document, which is keyed on `user_id` and survives both |
| Restore from a backup of what? | ❌ | **Nothing exists.** No backup tooling, no restore path, no record of where the key was put |
| Re-wrap properly | ❌ | The tool is "a later card" (`0006:340-345`) |

`DownUnsupported` (`migrations/runner.go:36-55`, returned at `:269`) forecloses **schema** rollback
via the runner. It does **not** prevent a human running `psql` and dropping the table — so "delete
the table" is *available and wrong* rather than unavailable. The sentinel is a guardrail against the
tool, not against the operator.

**The env file's location IS documented** (`lever.service:8` install line with the mode, `:46` the
`EnvironmentFile=` line, `.env.example:6`) — but `README.md`'s env table, the file an operator
reaches for first, **never names the path**. `/etc/lever` appears in exactly four places tree-wide.

#### 7.5 The runbook's shape — two documents, and the handoff between them

The card's claim that a key-compromise and a process-compromise runbook are different documents is
**standard**, and the sources are explicit: "**separate runbooks per key type** … different jobs with
different blast radius", and "**Rotation is not eradication** … rotating keys may not remove
backdoors or persistence" (ASP.NET machine-key guidance). Security Alliance ships both side by side.

| | Key-compromise runbook | Process-compromise runbook |
| --- | --- | --- |
| Subject | one key | the host and everything on it |
| Blast radius | which ciphertext was decryptable under this key | which secrets could this host reach |
| Primary remedy | re-wrap under a new key | **rebuild from clean media**; restore from a pre-compromise backup |
| Ordering | stop new use before replacing; do not delete until verified | **fix + rebuild BEFORE issuing any new key** — else you hand over the new one |
| Does rotation fix it? | for forward exposure, yes | **no** — backdoors survive rotation |
| Notify | users of the compromised key (NIST SP 800-57 Pt.2 §3.2.2.14 puts notification *first*); possibly a legal clock | whoever ran the host, plus every party whose secret was on it |

**The overlap has to be written as an explicit handoff**, because lever's key is *deliberately* on the
host in a file the process reads at boot: *if the leak vector is host compromise, hand off to the
process runbook and do not issue the new key until the host is rebuilt.*

**Two steps a lever runbook would be wrong to omit.** (a) **The backup leg**: a raw KEK exposure
means "treat backups as exposed" — and this repo records nowhere whether the key was ever backed up.
(b) **The personal-data question**: lever never parses `user_settings`, so whether its contents are
personal data is unasked, and a runbook that does not ask it will be wrong for at least one operator.

### Finding 8 — two load-bearing claims in the tree are wrong (both independently verified)

#### 8.1 `systemctl show` does NOT print `EnvironmentFile` contents

The claim appears in **six places across four files** — `lever.service:15-17`, `README.md:164`,
`docs/api-v1.md:920-921`, `internal/settings/settings.go:15-17`, `docs/decisions/0006-settings-sync.md:191-192`
and `:352-353` — and ADR 0006 leans on it as the reason the surface is "documented and not a
hypothetical one".

**Measured on this host** (systemd 262, Fedora 45, PID 1 = systemd), with a controlled probe rather
than an inference — a throwaway user unit with a real secret in its `EnvironmentFile`, since removed:

```
Environment=
EnvironmentFiles=/tmp/envtest/env.txt (ignore_errors=no)
>>> ABSENT — the file's value is not in `systemctl show` output
```

**And the contrast that makes the measurement decisive** — a value set inline **is** printed:

```
Environment=INLINE_SECRET=inline-visible-7q1z
```

The distinction is `Environment=` (inline, printed) versus `EnvironmentFile=` (a path, **not**
printed). systemd's own docs are about the former: "environment variables set for a unit are exposed
to unprivileged clients via D-Bus IPC" ([systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)).
The tree has generalised a true statement about `Environment=` to `EnvironmentFile=`, and the
generalisation is false.

**Why the correction matters more than the correction.** The file's **mode 0640 advice is still
correct** — for the file, which 0644 would genuinely hand to every local user. What is wrong is the
stated *mechanism*, and the wrong mechanism points at the wrong fix. The surface that actually
carries an env-held secret on a systemd host is `/proc/<pid>/environ` and `ps eww` — which
`lever.service:22-24` **dismisses in a parenthetical** ("This is not about /proc/<pid>/environ — that
is mode 0400 owned by the process's uid") and which the `lever` user can read at will because it owns
the process. **The tree dismisses the real surface and documents a phantom one.** The modern answer
the tree does not consider is systemd credentials (`LoadCredential=` / `LoadCredentialEncrypted=`),
which systemd's docs name as the fix and which libvirt uses in-tree on this box — `virtsecretd`, a
service shipping an actual encryption key, deliberately delivers it that way and exposes only a
*path* over D-Bus.

**Honest limit:** this was measured on systemd 262. The claim may have been true on an older systemd,
or for a different property name, or simply never tested — there is no in-tree measurement, no
version pin and no test exercising it. **Re-measure on the actual lever host before a runbook
repeats it.**

#### 8.2 "256 KiB is 24x the ~2 kB TOAST crossover" is 128x

Stated in three files, all introduced by the **same commit** (`6619409`):
`internal/server/handlers_settings.go:75`, `docs/decisions/0006-settings-sync.md:101`,
`docs/api-v1.md:328`.

```
256 KiB = 262144 bytes
262144 / 2048 = 128.0
262144 / 2032 = 129.0   (the exact heaptoast.h figure the tree records)
what denominator would give 24x? 10922.7
```

**No pair of numbers in the tree yields 24.** And the "~2 kB" and the "24x" did **not** come from the
same measurement: the source passage (`settings-sync-schema-contract-and-secrets.md:113-115`) is a
**write-time** measurement (141 ms inline vs 1 675 ms TOASTed) whose "~2 kB" is PostgreSQL's
documented `TOAST_TUPLE_THRESHOLD` cited to PostgreSQL 16 §73.2 — not a payload bound. "24x" appears
nowhere in `docs/research/`, and the bound was left **OPEN** by both the research and the design.
Chronologically, the file with the *measured* 2032 figure (`total-sync-design.md`) did not exist for
eight hours after "24x" was written.

**Which is wrong: the multiplier.** The "~2 kB" is defensible and independently measured at 2032 raw
bytes. The "24x" is a ratio behind which there is no computation, no measurement and no research
figure.

**A card is right to correct it, and the tree says how.** The audit precedent: "The ones that did not
[hold] are recorded here rather than fixed silently, **because a card that quietly repairs a stale
claim hides that the claim was ever stale**" (`0007-total-sync-e2ee.md:753-755`). The ADR-divergence
precedent: `0006:264-266`. The mechanism for amending an accepted ADR already exists — ADR 0008
reversed one bullet of ADR 0003 and "ADR 0003 gains an `amended:` key and an `## Addendum` rather
than being rewritten" (`0008_users_email.sql:3-6`). **One caution:** the three files are different
kinds of artefact (a code comment, an accepted ADR, the wire contract), so a correction has to land
in all three or the tree ends up with two readings.

### Finding 9 — the done-when's test is mis-specified, and the right one is written

The done-when asks for "a test that proves a document sealed under version N opens under version N+1
without losing its plaintext". **That test cannot be written, and writing it would be wrong.**

`TestKeyVersionBindsTheAAD` (`settings_test.go:126-162`) is the only test in the tree that puts two
key versions in front of each other, and it asserts the **negation**, in both directions, with four
assertions and a comment saying so:

```
VERSION AXIS:   v2.Open(v1-sealed) -> "blob carries key version 1 … this cipher is key version 2"
MASTER-KEY AXIS: newKey.Open(oldKey-sealed) -> "cipher: message authentication failed"
```

Both axes refuse. That is correct behaviour, not a gap — the refusal is the downgrade defence
`0006:290-304` exists to protect, and it has **three** independent mechanisms (the explicit version
check at `:336`, GCM failure because the version is the AAD's first byte, and DEK re-derivation when
the master key differs). A test asserting that v2 opens v1's output would be a test that the
downgrade defence is broken.

**The test a reviewer actually needs** — same version, two master keys, plaintext preserved — is
written and passing (§Finding 2, STEP 1–6). It uses only `settings.New` and `Seal`/`Open`. **This is
the finding to carry into planning: the done-when should be re-worded from the version axis to the
key axis**, or a planner will spend the card trying to make an unwritable test writable and then
discover they have to reverse an ADR to do it.

## Evidence

**Source credibility.** Official vendor documentation and standards carry the weight: NIST SP
800-57 Pt.1 Rev.5 §7 and Pt.2 §3.2.2.14; OWASP Key Management and Cryptographic Storage cheat
sheets; AWS KMS Developer Guide; HashiCorp Vault transit docs; Microsoft Learn; Google Cloud KMS;
systemd.exec(5); RFC 9420. Primary technical sources (company engineering and ops docs, crate
source docs, project READMEs) are marked inline in §Finding 4 and §Finding 6 — Ductor, Overslash,
cryptbox, autumn-harvest, pg_vault_tde, cybericebox, Sealed Secrets, age, sops, Railway, Halodoc,
1Password's security whitepaper. Forum and third-party-blog material (a ProtonMail thread, two
key-rotation blogs) is cited in the subagent findings and is **not** load-bearing for anything above.

**Local measurement, all reproducible in this worktree:**

| Claim | How verified |
| --- | --- |
| Two versions refuse each other; a new key refuses an old row | `TestKeyVersionBindsTheAAD`, `TestOpenFailsAcrossUsers` — **ran, PASS** (Go 1.27.5) |
| A re-wrap works with the exported API | throwaway probe, since removed; `git status` clean |
| A stored row carries no key signal | throwaway probe, decoded two blobs: identical version bytes, identical length |
| `systemctl show` does not print `EnvironmentFile` contents | controlled user-unit probe on systemd 262, inline-`Environment=` contrast, probes removed |
| 24x is wrong | arithmetic, plus `git show 6619409` locating all three files in one commit |
| Nothing has been attempted | merge-base + `name-status` + `cat-file` audit over 2 heads, 11 tags, 134 reflog commits |

## Unresolved contradictions

Presented with both sides rather than resolved silently, per the repo's own rule.

1. **ADR 0006's compromise bullet vs ADR 0007's "rotation it cannot deliver".** ADR 0006 says
   rotate; ADR 0007 (later, and quoting 1Password) says lever must never claim rotation it cannot
   deliver. ADR 0007 does not retire ADR 0006's obligation (`0007:738-745`) and never reconciles the
   two. **Credibility: both are accepted records; ADR 0007 is the later word and is externally
   corroborated by AWS and OWASP.** ADR 0006 should gain an addendum, not a rewrite.
2. **`0006_settings_sync.sql:152-156` says the dump-safe promise became conditional "on key
   separation" (singular); 0007 added two more reversible columns and did not update it.** The
   sentence is not false, it is incomplete.
3. **ADR 0007 never acknowledges ADR 0006's "Correction two" by name**, though it shipped a per-row
   `kdf_version` column. The reconciliation is real and lives only in code
   (`internal/sync/vault.go:80-85`: "here the key comes from a password, so there is no process-side
   version to bind") — a *capability flag a client reads* is not the *caller-chosen key selector*
   ADR 0006 refuses. Whether the silence is an omission is not determinable from the tree.
4. **The KMS row's two named costs are not equally strong.** The fifth-dependency cost is hard,
   real and twice-enforced (`AGENTS.md:150-151`, `go.mod:30-32`). The boot-network cost is **softer
   than stated**: the invariant as written is about *Postgres and SMTP*, lever already has a
   request-time network dependency (OIDC discovery) that did not break it, and a KMS-backed design
   can degrade to the 503 an unset key already produces — no new status, no invariant exception. A
   board reading only `0006:256` would not know either fact. **Also worth correcting before a board
   decides: a KMS moves the KEK off the host; it does not move the DEK, and it does not fix process
   compromise.** "The only option that moves the process-compromise boundary" overstates it.
5. **`statement_timeout`: the tree shipped 5 s; the research recommended 10–30 s**
   (`production-hardening.md:163-166`). Not this card's to settle, but a re-wrap is the first bulk
   workload that would feel it.

## Gaps

**The next step, in one line: plan this card as a documentation card plus one small tool — the
inventory, the two-state model and the runbook are documents; the only code is the re-wrap tool, and
its first task is the `user_settings` enumeration statement, because everything else in the tool is
already expressible.**

Ordered by how much each gap could change the plan:

1. **What a real client does with a 412 — or a 500.** The Archimedes client is unbuilt
   (`tsk_bd76f5f9`). If it treats a conflict as "empty document" and overwrites on next push, a
   re-wrap is **silent** data loss rather than loud. This decides whether §Finding 4.5's risk is
   recoverable, and it is the highest-value unknown on the card.
2. **Canonical or stored form?** A row-level re-wrap must decide whether it re-seals the canonical
   JSON (`settings_service.go:194-214`) or the stored bytes. Canonical cannot change the plaintext;
   stored could. The done-when's "without losing its plaintext" turns on this and nothing in the tree
   decides it.
3. **lever's real row count and document size.** The 20 000 figure is a synthetic PG benchmark. The
   CPU figure spans 135×. This decides whether the tool is a one-shot script or a resumable job —
   and the industry evidence says a resumable job is only worth its complexity above a scale lever
   may not have.
4. **How an operator-scoped query is bounded.** §Finding 3(a)'s enumeration gap is the one place a
   genuine design decision is required rather than written down. The ownership-predicate rule has a
   reason and the reason transfers, so this needs a decision, not an exception.
5. **The substitution attack is reasoned, not measured.** §Finding 7.1's forgery claim is derived
   from `Seal`'s signature and the version check and confirmed at the cipher level, but no forged
   blob was driven through a real HTTP round-trip. A runbook that depends on it should have it
   measured first.
6. **Whether the master key has ever been backed up, and where.** The tree says three times that it
   must be and names no mechanism and no location. A runbook's blast-radius step has no answer
   because nothing records one.
7. **Whether settings documents are personal data.** NIST puts user notification first in the
   compromise-recovery list; lever does not parse the documents, so the question is unasked.
8. **`systemctl show` on the actual lever host.** §Finding 8.1 is measured on systemd 262. Re-measure
   before a runbook repeats the claim, in either direction.
9. **Core dumps are undocumented and unmitigated.** No mention of `RLIMIT_CORE`/`LimitCORE` anywhere,
   and it is absent from `lever.service`'s 20-directive hardening block. On a host where the system
   default permits cores, a core dump is an unmitigated plaintext-key leak surface.
10. **The test suite was not run.** No Postgres is available, so every claim about a test *breaking*
    is read from source, not executed — notably the store-side pins (`store_settings_test.go:199-231`,
    `:423-461`, `:471-503`) and the migration-count pins.
11. **Unreachable git objects were not audited.** `git fsck --unreachable` timed out twice. A
    dangling commit holding an earlier re-wrap attempt would not have been found — and given this
    repo's history (`production-hardening.md` lived only on an unmerged branch), that is not
    far-fetched. It is the one gap that could change §Finding 4.6.