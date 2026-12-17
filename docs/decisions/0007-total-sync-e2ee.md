---
status: accepted
date: 2026-12-14
superseded-by:
---

# Total sync is end-to-end encrypted: N sealed records per user, one monotonic version sequence per user, and a wrapped recovery key — reversing ADR 0006's rejection of E2EE

**The evidence base is `docs/research/total-sync-design.md`**, six research angles dated
2026-12-14, marked `status: current`, resting on local measurement of the Archimedes state DB
(4,387 sessions / 85,816 messages / 627 MB with a 1 GB WAL) and of a scratch PostgreSQL 16.16,
plus ~60 cited external sources. It is not edited by this record: it stays as written. Card
`tsk_c397c48b` owns this decision; the schema it lands is
`internal/store/migrations/0007_total_sync.sql`, whose numbered section comments are the
argument for each table in full, exactly as ADR 0006 points at `0006_settings_sync.sql` for
`user_settings`.

**The decision, in one line.** A client serialises each unit of syncable Archimedes state into
a *sync record*, seals it under a user-held *vault key* derived from an *encryption password*
in the client, and pushes it; lever stores opaque ciphertext against a server-assigned monotonic
per-user version sequence, and a second device pulls by keyset cursor, decrypts locally, and
writes the result into its own SQLite. The server holds ciphertext and cannot read any of it,
with one deliberate exception — a wrapped recovery key the server can hold but cannot open
(Decision 8). lever stays a dumb store: it does not parse a payload, does not know a record's
kind, and nothing in lever breaks when the client's format changes.

**This record REVERSES two settled decisions and AMENDS one glossary sentence.** It supersedes
nothing wholesale — ADR 0001-0005 are untouched — but it reverses ADR 0006's rejection of
end-to-end encryption and ADR 0006 Decision 13's ban on a website surface rendering a document
body, and it amends `CONTEXT.md`'s "There are no passwords anywhere". Each reversal is argued
below with the reversing decision's own words quoted, because a reversal that reads as a quiet
contradiction is exactly the thing `docs/decisions/` exists to prevent.

## Decisions

Each decision states what shipped and where a reader can see it, because a decision that cannot be
checked against a tree is a preference.

**1. Full E2EE, and this REVERSES ADR 0006's rejection of it.** ADR 0006's Rejected-options table
says: *"lever has no user-held secret to derive a key from ('There are no passwords anywhere'), and
ADR 0005 records 'no root secret to re-mint from'. E2EE would add a second credential with a
different lifetime and revocation story."* Both premises are now false or answered: the no-password
blocker is not a lever problem but a universal one — Mozilla: *"the requirement for client-side
encryption keys in Firefox Sync is the main reason that Mozilla develops Mozilla accounts in-house
rather than using an existing identity system"* — and the "second credential" objection is answered
by enrollment that adds NO credential at all: the user types the encryption password on each
device, so nothing with a lifetime or a revocation story is minted. The reversal is justified by
ADR 0006's OWN citation, quoted here rather than paraphrased, because that citation is the reason
the old model was already admitted to be weak:

> OWASP's Cryptographic Storage Cheat Sheet: *"where the KEK and DEK cannot be stored separately,
> there is limited value to this approach, as an attacker is likely to be able to obtain both of
> the keys at the same time."*

ADR 0006 drew the correct conclusion from it — `LEVER_SETTINGS_MASTER_KEY` in an environment file
**is** that case, so the at-rest guarantee is "conditional on key separation" and must never be
described as protecting against compromise of the lever process. E2EE moves the boundary that
citation says the old model cannot: the key is derived in the client from a secret the server
never sees, so a leak of the lever host's memory, environment or logs yields ciphertext. What
survives of ADR 0006: the settings seam itself is untouched (`user_settings`,
`GET`/`PUT /v1/settings`, the CAS, the 412 — all still shipped, tested and true), and the total-sync
tables land BESIDE it, additive-only.

**2. The password is the cost of E2EE, and it is paid knowingly.** Every E2EE product whose
identity model lever resembles added a secret: Bitwarden's master password, 1Password's Secret Key,
Zutext's passphrase — and Zutext is the closest structural match (OIDC sign-in, no password,
optional E2EE, explicit metadata table). 1Password, from the other side: *"Popular protocols used
for signing in with SSO – OAuth, OIDC, SAML – don't provide a way for the user to end up with a
decryption key only they know."* The vault key is derived from the encryption password by
PBKDF2-HMAC-SHA256 in the client and never sent anywhere; it is NOT a credential — it
authenticates nothing, unlocks nothing except ciphertext, and lever cannot check it.

**3. `CONTEXT.md`'s "There are no passwords anywhere" is AMENDED, deliberately and with a record.**
The sentence is no longer true, and Task 2 amends it in place rather than deleting it: the original
claim stays visible and the amendment names what replaced it. The new term is ***encryption
password*** — the secret a human types, on a device or in a browser, to derive the vault key — with
the design's `_Avoid_` list verbatim: **account password** (lever has none — OIDC is the account),
**passphrase** (it implies words; this is arbitrary), **recovery key** (a different thing). Four
more terms land with it — *sync record*, *vault key*, *snapshot*, *recovery key* — each with an
`_Avoid_` list, because the failure the glossary exists to prevent is two concepts sharing a name.

**4. The schema decision is made NOW, while the window is open.** `migrations.Down` returns
`DownUnsupported` (`runner.go`), so every shape in `0007_total_sync.sql` is permanent and a
rollback is a forward-fixing migration. ADR 0006's own words were that *"every shape decision is
free now and none is reversible later"* — and `users` is populated now, so the window has
narrowed. `0007_total_sync.sql` is the file whose numbered section comments are the argument for
each column and each deliberate absence, exactly as ADR 0006 points at `0006_settings_sync.sql`.
Four of those sections record facts a future reader would otherwise have to discover by failing:

- **The version sequence is MONOTONIC, NOT CONTIGUOUS** (section 3) — it advances past versions no
  row carries on the ordinary re-push path, so a client must treat `next_cursor` as "the last
  version I saw" and never as "the version the next record will have". A client that computed
  "cursor + 1" would skip records silently. The rule is also written into `docs/api-v1.md`.
- **The sequence row is created by an upsert** (section 4) — `sync_record_versions` has no default
  row, so a bare `UPDATE … RETURNING` on a first push matches zero rows and yields
  `pgx.ErrNoRows`; the writer must be `INSERT … ON CONFLICT (user_id) DO UPDATE … RETURNING`.
- **There is NO `kind` column** (section 9) — the kind travels inside the ciphertext; a `kind`
  column would be schema for a query lever must never run, and it would be a metadata leak.
- **There is NO `nonce` column** (section 10) — the nonce is the first 12 bytes of `payload`;
  `internal/sync`'s blob layout is `nonce(12) ‖ ciphertext ‖ tag(16)`.

**5. One monotonic version sequence per user, not per record, and the version is opaque.** With
per-record versions, "a record at version 3 is invisible to a client whose cursor is at 100". One
sequence makes the pull —
`WHERE version > $cursor ORDER BY version, record_id LIMIT $n` — keyset-correct by construction.
SyncStorage 2.0's own rule: a version *"is not guaranteed to increment sequentially, and clients
should treat it as an opaque integer."* The record's `version` is what a client sees on
the row it pulled; the sequence row is what assigns it (Decision 4, first bullet).

**6. One record per Archimedes row, not per session — forced by arithmetic.** The largest measured
main session is 11.56 MB → ~15.4 MB sealed → ~20 MB base64, and one blob per session would also be
~5,900 hidden TOAST rows (the crossover measured at 2,032 raw bytes in `heaptoast.h` at 8 kB
pages). Per-record values (~2.3 kB sealed) stay near the main heap at ~0.8 ms/MB. Updates are in
place with no history: a changed record bumps its version and overwrites the row, which bounds
storage by current state rather than by change rate. **A client away while a record changed twice
sees the latest and never the middle** — that is the meaning of "agreement only", written down so
the absence of history is not filed as an oversight.

**7. Deletion is a tombstone INSIDE the encrypted payload.** Per Firefox's `_createTombstone(id)`,
the tombstone travels in the ciphertext, which is what lets other clients learn about a delete on
their next poll. Deletion-as-record is a client-side convention on a payload-agnostic server, not a
protocol feature: lever has no delete verb, because a delete lever could see would be a delete
lever could run.

**8. `sync_vault_keys` holds a WRAPPED key, and that is NOT a zero-knowledge claim in full.** The
`wrapped_key` is ciphertext the server cannot open but *can* deliver to a device that
authenticates — Nextcloud's model, and the cost of a recovery key that survives a forgotten
password. Without it, a forgotten encryption password destroys the corpus: every shipped E2EE
product answers the same hole and every answer costs something (1Password prints an Emergency Kit
and *"deny[s] ourselves this capability"* of resetting; Bitwarden's recovery codes end in *"delete
their account and start over"*; Firefox Sync erases server data on a new Sync Key). lever has no
admin path, no second credential and no operator runbook, so the recovery key is the only answer
that requires neither a printed artifact nor a support ticket — bought with the honest admission
that the server holds something that unlocks the corpus for anyone presenting a valid device
credential. `kdf_params` is JSON, and its v1 payload is the PBKDF2 round count —
`{"iterations":…}` — so a v2 KDF can coexist with a v1 row without
a migration; the row's KDF *generation* is recorded beside it in `kdf_version`, which is
Decision 8a's subject.

**8a. A wrapped key is not a key: the salt and the round count travel beside it, and a SALT IS NOT
A SECRET.** This decision was written before the browser surface was built, and building it found
the hole. Decision 10 says the browser decrypts with WebCrypto, and WebCrypto's PBKDF2 takes THREE
inputs — the password, a **salt** and a **round count** — while `sync_vault_keys` held none of the
two the server did not already have. A wrapped key alone is therefore undecryptable: PBKDF2
answers a key for every (password, salt, count) triple, so a client holding only the wrap can
derive any number of keys and has no way to choose one. The failure is not an error either — it
is a wrong password, on every device, forever.

Two columns landed, and both are recorded in `0007_total_sync.sql` section 11 with the argument in
full:

- **`kdf_salt bytea NOT NULL` — a salt is not a secret, and storing it in the clear is the
  design rather than an oversight.** A salt's job is to make two users' keys differ and to make a
  rainbow table useless across users; it is not a credential, it authenticates nothing, and an
  attacker who holds `wrapped_key` already holds the salt. Withholding it therefore buys no
  security and costs the only property that makes the key derivable anywhere but the machine that
  wrapped it. It is public **by design**: `GET /v1/sync/vault` returns it, the browser page renders
  it, and no part of lever's security rests on it being hidden. The corollary is worth stating as
  sharply as the claim, because it is the direction a security-minded reader will reach for: a salt
  is **not a pepper**, and it must never be rotated. Rotating a salt orphans every key derived with
  the old one, which under this schema means the corpus.
- **`kdf_version smallint NOT NULL DEFAULT 1` — which KDF produced the row.** Decision 8 promised
  that `kdf_params` exists "because a v2 KDF must be able to coexist with a v1 row"; that promise
  cannot be kept *inside* a JSON blob whose shape the KDF itself defines, so the generation is a
  column — readable without parsing, comparable without decoding, and the thing a future client
  switch or migration branches on. `kdf_params` stays the per-KDF **parameter set**; the column is
  which parameter set to read. The two together are Decision 8's promise, and neither alone is it.

**The round count lives in `kdf_params` as JSON, and there is deliberately no third column for
it.** `{"iterations":600000}` is `internal/sync`'s `KeyParams` verbatim — the same value
`PBKDF2Iterations` holds — and its `Iterations`
field's own doc says why it is a field rather than only a package constant: a v2 KDF may choose a
different count per row, so a v1 row's count must be recoverable FROM THE ROW. A dedicated
`kdf_iterations` column would hold one number a v2 KDF does not use, while the field that already
exists for per-KDF parameters is the one that can hold any of them. The server stores the JSON
**verbatim and never parses it** — a server that validated it would be refusing a v2 row for not
matching a v1 grammar, which is the exact coexistence the field exists to allow — and the browser
reads the number out of it. `static/sync.js` is forbidden to hardcode a count, and it carries no
MINIMUM either: a floor is a second hardcoded number, and one that disagreed with the count a row
was wrapped at would refuse to open a perfectly openable vault, which a human would read as a
forgotten password. The count's own justification belongs where a measurement can be recorded —
`internal/sync`'s `PBKDF2Iterations`, which card 3 landed as an explicitly `UNVERIFIED` placeholder
and which the subsection below measures.

**9. The pull is bounded by BYTES, not record count, and paginated by keyset only.** Records range
from 1.5 kB to 129 kB, so a count bound and a byte bound are not interchangeable; Firefox's own
reason for its limit applies verbatim — *"The limit lets us make progress for large collections,
where the sync is likely to be interrupted before we can fetch everything."* `OFFSET` is refused
on measurement (4.4× degradation across 86,000 rows where keyset was flat) and on structure (on an
append-only corpus every append shifts an `OFFSET` window).

**10. Browser decrypts, so HTTPS becomes a hard dependency.** WebCrypto's `crypto.subtle` is
undefined over plaintext HTTP — Vaultwarden's web-build patch prints *"This browser requires HTTPS
to use the web vault"* when it is. ADR 0004's topology plus `lever.service`'s prod guard already
make this satisfiable, but it moves from a topology note to a dependency. The browser surface
(browse + export) is Task 5's; this record decides only that it exists and under what guarantee.

**10a. This REVERSES ADR 0006 Decision 13, by its own escape hatch — and the ban on LEVER
exporting the body still holds.** Decision 13's rule was that a website surface *"may reset it, and
must never render, log, or export the document itself"*, with the escape hatch written into the
same sentence: *"if a future card wants the contents it is a new decision, not an extension of this
one."* **This is that new decision.** The browser decrypts the records in JS (WebCrypto, key in
memory, purged on lock) — Bitwarden's web vault and Proton Mail web both ship exactly this — and
Task 5's export handler writes a file **on the user's machine**. What does NOT change: **lever
never renders, logs, or exports the plaintext body.** lever streams ciphertext it cannot read; the
decryption happens in the browser, and the file lands on the user's disk, not in a lever log, a
lever response cache, or a server-side store. Decision 13's ban is therefore still true of lever
itself — what is reversed is only the half that said the *contents* could never be seen by the
user's own browser.

**11. Restore is an EXPORT TO A FILE, not a queued command.** A browser cannot write a device's
SQLite, and under E2EE the browser holds the only plaintext while the device holds the only
writer. The queued-command alternative needs a push channel lever does not have (ADR 0006
Decision 10: *"Zero websocket or SSE anywhere in the tree"*), and would be a pending-command row
whose failure mode is "the user clicked restore and nothing happened". Export costs no new lever
surface.

**12. Every statement goes on `*PG`, not on the four-method `store.Store` interface.** Per ADR 0006's
Consequences and `store.go`'s package header — *"every method since 0002 lives on `*PG` alone, so
`Disabled` gains no stub and 'the server boots with no Postgres' holds by construction."* And
`internal/store` must never import `internal/settings` or any future seal package: the dependency
direction is seal-over-store, so the store moves the same opaque bytes `user_settings` moves and
does not know it is holding ciphertext (`store_settings.go`'s file header states the rule).

## The PBKDF2 cost parameter is measured, and it is the one number here that is

The research design refused to choose this number, and it is worth quoting the refusal because the
subsection below is written to answer it:

> **The PBKDF2 cost parameter — measure it, do not pick it.** It is stdlib so it costs no
> dependency, but Argon2 and scrypt are not, and the round count is the one number a future reader
> will want justified against a brute-forcer rather than copied from a vendor's default.

Card 3 landed a placeholder to keep the tree compiling — `PBKDF2Iterations = 600_000`, OWASP's 2023
floor, marked `UNVERIFIED` in three places and explicitly *not* presented as decided. This is the
card that measures it. The placeholder comments are gone and the value is the one the measurement
lands on — the same number the stopgap used, which is the measurement's conclusion rather than the
stopgap's vindication.

### The candidate set

Five round counts, spanning the range a PBKDF2-HMAC-SHA-256 deployment plausibly lives in:
**200 000 / 400 000 / 600 000 / 800 000 / 1 000 000**. The placeholder sits in the middle of the
set on purpose: if 600k was right, the measurement says so without anybody having to defend a
number chosen before the measurements existed.

### Measurement 1 — what one derivation costs, and who pays it

`BenchmarkDeriveVaultKey` in `internal/sync/vault_test.go` is the benchmark, and it is the artifact
rather than a description of one. Machine and toolchain as reported by the run: **AMD Ryzen 7
7800X3D, linux/amd64, go1.27.5-X:nodwarf5**, one count per invocation at `-benchtime=200x`.

| Count | Measured, ms per derivation | ns per round | Against 200k | Phone at 3× / 10× slower (ESTIMATE) |
| --- | --- | --- | --- | --- |
| 200 000 | 24.38 | 121.9 | 1.00× | 73 ms / 244 ms |
| 400 000 | 48.13 | 120.3 | 1.97× | 144 ms / 481 ms |
| **600 000** | **72.18** | **120.3** | **2.96×** | **217 ms / 722 ms** |
| 800 000 | 97.99 | 122.5 | 4.02× | 294 ms / 980 ms |
| 1 000 000 | 120.93 | 120.9 | 4.96× | 363 ms / 1 209 ms |

**THE FIRST COLUMN IS A FAST-SERVER FIGURE AND MUST NOT BE READ AS THE CONSTRAINT.** It is one core
of a desktop Ryzen 7 7800X3D, and the users this has to be bearable for are not all of those.
Enrollment pays it once and so does **every unlock**, on a client that may be a phone or a headless
box, so the number has to survive the slowest device a user will have. A phone is plausibly **3–10×
slower than a desktop for a CPU-bound hash loop** — that multiplier is an **estimate, not a
measurement**, and it is labelled as one here and nowhere else, because nothing in this repo
measured a phone. The last column is that estimate applied, and 600k's honest worst case is **~0.7
seconds per unlock**, not the 72 ms in the first column.

**The browser is the same problem in a worse place.** Decision 10a puts the derivation in
`crypto.subtle.deriveKey` in WebCrypto, and it runs there on every unlock too. A count that costs
this server 72 ms costs a phone browser several seconds, and the difference is not only silicon:
WebCrypto's PBKDF2 is a JavaScript-exposed call on the main thread of a page that is also parsing
and rendering a record list. That is the same 3–10× estimate again, applied to a surface with less
headroom than a native client has.

**The cost is LINEAR in the count, and that is the useful shape of this table.** Fitting
cost ≈ 121 ns × count: the five rows land at 121.9, 120.3, 120.3, 122.5 and 120.9 ns/round, i.e.
within ±1% of one constant. So every figure in this table is derivable from any other by
multiplication, and a reader on different hardware needs only ONE number measured locally to
rebuild the whole column — measure the cost of one count, divide by the count, multiply by yours.
No row here is a special case and no row was interpolated.

### Measurement 2 — what it costs an attacker, and what that buys

**THE ATTACKER THROUGHPUT BELOW IS AN ASSUMPTION, NOT A MEASUREMENT.** No brute-forcer was run. N
is a stated assumption about an offline attacker holding the ciphertext, a salt and a word list,
with a GPU cluster — the only adversary this number can be argued against, because the attack is
offline by construction and no lever deployment can observe or rate-limit it. It is labelled here
for the same reason the research design labels its own figure: *"Do not quote `sqlite3_rsync`'s
'500 MB database … about 20 KB of network traffic' as a first-sync bound. The same source states
the assumption: that figure is the warm, already-paired case"* — a number quoted without the
sentence that bounds it is a different number from the one its source measured.

**N is assumed in ROUNDS PER SECOND, and that unit is the whole subtlety of this table.** A guess
is not one hash: it is `iterations` PBKDF2 rounds, so the attacker's cost per candidate scales with
the count and N has to be read as the cluster's raw hash throughput with the KDF's own cost already
inside it. Stating N as "guesses per second" instead would put the iteration count on BOTH sides of
the division and cancel it, which would make this table flat and the entire choice meaningless.

The keyspace is 26^8 because the candidate is the WORST CASE this repo actually permits:
`minPasswordRunes` is 8, so an eight-character all-lowercase password is the shortest string lever
will accept, and it is the one an attacker would finish first.

```
keyspace  = 26^8                    = 2.09 × 10^11 candidates
total work = keyspace × iterations   rounds, for one password at the chosen count
seconds    = total work / N          with N in rounds/second
```

**One worked example, at 600 000 rounds and N = 10¹¹ rounds/second:**

```
2.09 × 10^11 candidates × 6 × 10^5 rounds  =  1.25 × 10^17 rounds of work
1.25 × 10^17 rounds / 10^11 rounds/s       =  1.25 × 10^6 s  ≈  14.5 days
```

| Count | Total work (rounds) | N = 10¹¹ rounds/s | N = 10¹² rounds/s | Work vs 200k |
| --- | --- | --- | --- | --- |
| 200 000 | 4.18 × 10¹⁶ | ~4.8 days | ~11.6 h | 1.00× |
| 400 000 | 8.35 × 10¹⁶ | ~9.7 days | ~23.2 h | 2.00× |
| **600 000** | **1.25 × 10¹⁷** | **~14.5 days** | **~34.8 h** | **3.00×** |
| 800 000 | 1.67 × 10¹⁷ | ~19.3 days | ~2.0 days | 4.00× |
| 1 000 000 | 2.09 × 10¹⁷ | ~24.2 days | ~2.4 days | 5.00× |

**The last column is the only one that is arithmetic rather than an assumption, and it is exact.**
Total work is linear in the round count by construction — the keyspace does not change — so 600k is
precisely 3× what 200k costs an attacker and 1M precisely 5×. That ratio needs no N at all and
would survive a reader substituting their own. The day figures in the middle columns inherit the
assumed throughput and should be read as "three times the first row" rather than as calendars.

**What this buys, stated so it cannot be overclaimed.** Against an eight-rune lowercase password
and a cluster at 10¹¹ rounds/s, 600k turns an exhaustive search into about a fortnight of cluster
time, and 1M into about a month. That is a real difference and it is also the honest ceiling of
what a round count can do here: it multiplies the attacker's cost linearly, and a linear factor
against a password whose keyspace is 2.09 × 10^11 is a delay and not a defence. **The defence is
the password's own entropy**, which is why `minPasswordRunes` is documented as a floor against a
typo and explicitly *not* an entropy claim, and why a password manager's output is the answer this
subsection is pointing at rather than a larger number.

### Chosen, with the two measurements behind it

**`PBKDF2Iterations = 600_000`.** The count the measurement lands on is the one the stopgap used,
and the reason is the two constraints crossing rather than either one alone:

- **Against the brute-forcer, the higher counts are not worth much and cost the most.** Moving
  200k → 1M is 5× the attacker's work for 5× the user's wait, and on the assumed throughputs the
  difference is "~4.8 days" against "~24 days" of cluster time — both of which are the story's
  ending, not its plot. Buying a linear multiplier with a per-unlock cost paid by the slowest
  device is a bad exchange at the top of the range and a marginal one in the middle.
- **Against the slowest device, 1M is the row that stops being bearable.** 72 ms on this machine is
  ~0.7 s on a phone at the 3–10× estimate, which is a pause a user accepts once at enrollment and
  tolerates at unlock; 121 ms is ~1.2 s here and plausibly 4–12 s in a phone browser on the main
  thread, which is a hang a user blames on lever. 800k splits the difference and buys 1.33× the
  attacker's cost for it.
- **600k is where the browser cost stops being the binding constraint.** It is the highest count in
  the set whose phone-browser estimate is still inside a second or two, and it is the count that
  costs the user least per unlock among the rows that are not merely 200k with a label on it.

**What was traded, stated as a trade and not as a win.** A HIGHER count is more
brute-force-resistant and slower to unlock, and that is the whole axis: 600k gives up 1.67× of the
attacker's work that 1M would have bought, and gains ~0.5 s of unlock latency on a slow phone. Note
that the two factors are the SAME number to three significant figures — 1.67× the attacker's work
for 1.68× the user's wait — because both sides of this trade scale linearly with the count. There
is no cleverness available here and no free lunch: the only question is whether a certain,
repeated cost to every user is worth a speculative, linear gain against an adversary whose
throughput is an assumption. This card answers yes at 600k and no at 1M. If that answer is wrong
for lever's threat model, the count to change is UP, and `kdf_params` carries it per row so a v2
row can carry a different one without a migration (Decision 8).

**`TestDeriveWithDefaultAgreesWithTheADRRecordedRoundCount` is what holds this number and the
constant together.** The prose number above is pinned as an integer in that test, reached through
`DeriveWithDefault` rather than by asserting the constant against a literal — so a change to
`PBKDF2Iterations` without a change here fails CI, and so does a refactor that pointed
`DeriveWithDefault` at a different count while leaving this record intact. The package's other
tests derive at a small fixed 1 000 rounds; the shipped count is exercised exactly once per run,
which is also why `go test ./internal/sync/` went from 13.2 s under `-race` to 3.1 s.

### The honest limit of this choice: PBKDF2 was chosen inside a constraint, not on its merits

**Argon2 and scrypt are NOT in Go's standard library, so a memory-hard KDF is a FIFTH DIRECT
DEPENDENCY against the settled four.** That is the reason lever derives with PBKDF2, and it is not
a subtle one: it is a board decision recorded in `go.mod`'s comment block and in the Rejected
options table above, not an implementation preference.

**So the number above is the best PBKDF2 can do, and PBKDF2 is not the best KDF.** PBKDF2-HMAC-
SHA-256 is CPU-bound and memory-cheap by construction, which is exactly the property a GPU cluster
is built to exploit: the attacker's throughput N in Measurement 2 is high *because* the KDF needs
almost no memory, and a memory-hard function would make that N memory-bound instead and drop it by
orders of magnitude — which no round count in this table can achieve, because raising the count
scales the attacker's cost linearly while a memory-hard KDF changes the shape of the work.

**A reader who later lifts the dependency constraint should be able to see, from this subsection
alone, that the round count was never defence in depth.** It was the cheapest available knob inside
a fixed KDF, measured against the two costs lever actually pays. If Argon2id or scrypt ever lands
as a fifth dependency, this measurement is superseded rather than amended: the count does not carry
over, `kdf_version` is the column a v2 KDF branches on, and `kdf_params` already carries a
parameter set per row for exactly that day (Decision 8a).

### Corrected: what the stdlib import actually required

Two claims in this record were written before anything exercised the import, and the card that
exercises it corrects them here rather than in three other places.

- **The language-version floor is `go 1.27.4` — `go.mod`'s OWN directive, unchanged.** An earlier
  draft of the honest-costs bullet below said `crypto/pbkdf2` was "verified on this toolchain,
  1.27.5", which conflated the toolchain the measurement ran on with the floor the import needs.
  The floor was verified directly: a throwaway module declaring `go 1.27.4`, built with this
  repo's toolchain (go1.27.5-X:nodwarf5), imports `crypto/pbkdf2` and compiles — **no `go.mod`
  bump was needed and none was made.** The measurement in this subsection ran on 1.27.5, one minor
  ABOVE the floor, so 1.27.4 is the claim and 1.27.5 is only where it was observed. A contributor
  on a different toolchain needs 1.27.4 or newer and nothing else.
- **The signature is the FIVE-ARGUMENT one**, which is what `DeriveVaultKey` calls and what a
  reader will otherwise get wrong from memory:

  ```go
  func Key[Hash hash.Hash](h func() Hash, password string, salt []byte, iter, keyLength int) ([]byte, error)
  ```

  The shape most people reach for — the one in every older tutorial, because it is
  `golang.org/x/crypto`'s — takes a SIXTH argument, the hash constructor, and **does not compile
  against the standard library's**. That difference is the entire reason this package imports
  `crypto/pbkdf2` and not `x/crypto`: the six-argument form is the fifth direct dependency, and
  `go.mod`'s comment block records that as a board decision rather than an implementation one.

## The at-rest guarantee, verbatim

The guarantee changes shape under E2EE, so it is stated in full rather than adapted from ADR 0006's
block. The old block's wording lives in `internal/settings/settings.go`'s package doc and ADR 0006;
this is the new one, and it is deliberately narrower in one place and broader in another.

> **What the at-rest guarantee CAN guarantee:** a leak of the *storage layer* — a `pg_dump`, a
> snapshot, a WAL archive, a replica, a read-only role, a stolen cold disk — yields ciphertext and
> therefore yields nothing, and this time **unconditionally**: the decryption key is derived in the
> client from a secret the server never sees, so there is no key on the lever host to obtain with
> the dump.
>
> **What it CANNOT guarantee:** anything about the **lever process's availability or integrity as a
> store**. An attacker with write access to the database can still replace ciphertext (the AAD
> binds it to its owner, but a rewritten record is a new record), and an attacker who controls the
> client can read what the client reads. The recovery key (Decision 8) is a deliberate, named
> exception to "the server cannot open anything": `sync_vault_keys.wrapped_key` is deliverable to
> any authenticated device of the user.

OWASP's Cryptographic Storage Cheat Sheet — the citation ADR 0006 itself quotes — is what the
reversal rests on: *"where the KEK and DEK cannot be stored separately, there is limited value to
this approach, as an attacker is likely to be able to obtain both of the keys at the same time."*
ADR 0006's env-held master key was exactly that case; E2EE removes the KEK from the server
entirely. This is client-side encryption in PostgreSQL's sense: PostgreSQL's own documentation
separates pgcrypto ("the data is decrypted **on the server**") from client-side encryption
("unencrypted data never appears on the database server"), and lever encrypts in the client, before
anything reaches pgx.

## Rejected options, with why

One row per option from the design, each with its verdict as it shipped.

| Option | Verdict | Reason |
| --- | --- | --- |
| **One blob per session** | REJECTED | The largest session is 11.56 MB → ~20 MB base64; out on arithmetic, and ~5,900 hidden TOAST rows per large session (Decision 6). |
| **Per-record versions instead of one sequence** | REJECTED | A record at version 3 is invisible to a client whose cursor is at 100. One monotonic per-user sequence makes the pull keyset-correct (Decision 5). |
| **Append-only history of every record version** | REJECTED | "Agreement only" does not need it; the measured cost is unbounded growth plus dead tuples that accumulate — plain `VACUUM` does not return them to the operating system, only a rewrite does, and nothing here schedules one (see Correction six). |
| **`OFFSET` pagination** | REJECTED | Degraded 4.4× across 86,000 rows where keyset was flat, and on an append-only corpus every append shifts the window (Decision 9). |
| **Client-assigned sort indices** | REJECTED | Mozilla built `sortindex`, found it wrong for ordering and is deleting it. A server-assigned monotonic sequence is the settled answer. |
| **Server-side merge / write lease / CRDT / OT** | REJECTED | ADR 0006 already rejected CRDT on a dependency ground; "agreement only" (LWW/CAS) is the settled convergence rule, and lever has no scheduler, no epoch column and no lease table. |
| **Device keypair enrollment** | REJECTED | Cleaner cryptographically, but it adds a second device credential with its own lifetime and revocation story — the exact conflation `CONTEXT.md`'s Device token and Human session entries exist to prevent. Typing the password on each device adds no credential (Decision 2). |
| **Queued browser-initiated restore** | REJECTED | No push channel exists (ADR 0006 Decision 10), so it is a pending-command table with a failure mode of "nothing happened". Export costs no new lever surface (Decision 11). |
| **Server-side search under E2EE** | REJECTED for v1 | Proton: *"servers would need to serve a lot of messages to all the users that search their inboxes at the same time, making the total workload prohibitive very quickly."* The shipped answers are a client-side index (Proton) or no search at all (Atuin). `docs/api-v1.md` says so, so the absence is a decision. |
| **Server-readable, KMS later** | REJECTED | It moves the same process-compromise boundary E2EE moves, but the owner chose the stronger guarantee and accepted the password. |
| **Migrating `user_settings` into the new model** | REJECTED | It is shipped, tested and ADR'd. New tables beside it is the additive-only way, and it keeps ADR 0006 a true record (Decision 1). |
| **Argon2 or scrypt instead of PBKDF2** | DEFERRED, named | Both are NOT in the stdlib, so a memory-hard KDF is a **fifth direct dependency** against the settled four. `crypto/pbkdf2` is stdlib and costs nothing. The PBKDF2 cost parameter is MEASURED rather than picked, and the measurement is in the subsection above: **600 000 rounds, chosen against two measured costs.** `kdf_params` exists so the day the constraint is lifted, v1 rows survive it (Decision 8) — and the round count does NOT carry over to a memory-hard KDF, because that is a different parameter set and not a bigger number. |

## The honest costs, in the vendors' own words

An E2EE decision that hid its costs would be the failure this repo's ADRs exist to prevent, so the
losses are listed as their own subsection — each one *gone*, not *deferred*.

- **Server-side search is GONE.** Under E2EE the server cannot search what it cannot read. Proton:
  *"Since Proton servers do not have access to the keys, we cannot decrypt your emails, which means
  we cannot search their content."* Their answer was a client-side IndexedDB forward index that
  they noted *"doesn't scale"*; Atuin's is that search is a local feature. What v1 gets is list and
  open, and a `docs/api-v1.md` line saying search is not available — the absence as a decision.
- **Server-side re-wrap is GONE.** Every E2EE product makes full re-encryption opt-in, rare and
  destructive. ADR 0006 named a re-wrap as a server loop over `user_settings`; under E2EE the
  server cannot re-wrap what it cannot read, so **rotation is N online unlocked clients
  re-wrapping**, not a server loop. 1Password is the sharpest arm and is quoted in full: changing a
  password does **not** protect data created after it. lever must never be described as offering
  rotation it cannot deliver.
- **Content-addressed dedup is GONE.** Atuin: *"the server cannot read, compress, or bundle your
  data"* — they built client-side packfiles to work around it. TOAST compression is measured at
  zero for sealed payloads (16 MB in, 16 MB out, pglz and lz4 identically), so there is no
  storage-layer consolation either.
- **A forgotten password DESTROYS THE DATA** unless a recovery key was kept. This is the one thing
  that could make the whole decision a bad one, and it is why Decision 8 exists — but the recovery
  key is a wrapped key the server CAN deliver, not a zero-knowledge promise, and the hole is named
  here rather than designed around.
- **The dependency count stays at FOUR.** `chi/v5`, `pgx/v5`, `x/time`, `go-oidc/v3`.
  `crypto/pbkdf2` is in Go's standard library — verified to build against `go.mod`'s own `go 1.27.4`
  directive in a throwaway module, with no bump, on this repo's 1.27.5 toolchain (the earlier
  wording of this bullet said "verified on this toolchain, 1.27.5" and conflated the toolchain with
  the floor; see the subsection's "Corrected: what the stdlib import actually required") — so a
  password-derived key costs nothing against the settled four. **Argon2 and scrypt are NOT stdlib**:
  a memory-hard KDF would be a fifth direct dependency, and that is the honest price of the
  stronger KDF, recorded so a future reader does not have to re-derive it from `go.mod`. The round
  count is measured rather than picked, and the measurement — including the fact that PBKDF2 was
  chosen inside that dependency constraint and NOT on its merits — is in the subsection above.
- **HTTPS moves from a topology note to a hard dependency** (Decision 10), and **every new machine
  costs a password entry** — a headless device has nowhere to put one.

## What this card must record rather than discover

Follow-up cards this record does NOT fold in, named with their ids so none is read as covered here nor
silently dropped. Four are listed; three were filed during the run, and the fourth is the gap ADR 0006
named and this feature made worse.

1. **#37** (`tsk_6759c37a-06d5-4319-aec6-49f7841246d5`) — **`mail.db` is characterised but
   unanalysed**: 44 MB, 19 tables, an FTS5 index. A card of its own; total sync v1 excludes it by
   DECISION, not by oversight, and the design's own verdict on it is `DEFERRED`.
2. **#38** (`tsk_fa96b52b-d434-44b3-a4c9-c304fc8d37b7`) — **the GC / dead-tuple card**. In-place updates
   accumulate dead tuples, and nothing in this contract measures them or returns them: plain `VACUUM`
   makes the space reusable inside the same file and only a rewrite shrinks it. Storage is bounded
   by *current* state but is **not self-cleaning**; retention, GC and per-user size quotas are this
   card's, not Decision 6's.
3. **#39** (`tsk_5a56a60a-13c6-4e6a-b96d-965891bc8bb9`) — **a distinct device scope for total sync:
   the mint path cannot express one today.** This is the widening of the CLAIM the scope bullet in
   `## Consequences` names as missing — a scope parameter on `MintPairingCode` plus a column on the
   pairing-codes table — and it is the reason all five routes carry `{auth.ScopeDevice}` rather than a
   narrower requirement.
4. **#36** (`tsk_35b68ec8-25f3-4a96-8149-3840e2bed5cd`) — **the DB leg's TLS card, and total sync made
   it LOAD-BEARING rather than adjacent.** ADR 0006 named it as a property of the whole database leg
   rather than of settings sync, and nothing here narrows it; what changed is the cost of leaving it
   open. The payload crossing that pool is ciphertext, but a record's METADATA — its id, its version,
   its size, when it moved — is plaintext in it, and **an E2EE sync feature over an `sslmode=disable`
   pool is a worse combination than either alone**. The card already carries a board note recording
   exactly that, so the obligation is on the record there and this record only points at it;
   `docs/api-v1.md`'s "What is not a guarantee" carries the same sentence on the client-facing side.

## Two corrections to the design

An ADR that silently differs from the design it implements is the failure this repo's ADRs exist to
prevent, so the divergences are recorded here rather than by rewriting either file. ADR 0006 states
the rule this record inherits and does not restate: `docs/research/total-sync-design.md` is marked
`status: current` and is never edited, and every place the tree shipped something different is
written down HERE. This section is the closing card's contribution to that rule — the design was
never touched, and `git diff` against the commit that restored it is empty.

There are four, and the first is the one that matters: it is a gap in the DESIGN rather than a detail
of the build, and it is exactly the kind of thing a future reader would otherwise file as a bug.

**Correction one — the vault key needed a SALT COLUMN and a `kdf_version` COLUMN the design's schema
did not have, and without them the browser could not derive the key at all.**

The design's recovery section asks for "a recovery key … that wraps the vault key", and its
encryption-model section fixes the derivation as PBKDF2-HMAC-SHA-256 from a user-typed password. What
it never specifies is the other two inputs PBKDF2 takes, and the schema it implies for
`sync_vault_keys` therefore carried the wrapped key and nothing else. That is not a cosmetic omission,
because PBKDF2 answers a key for EVERY (password, salt, count) triple: a client holding only the wrap
can derive any number of keys and has no way to choose one. WebCrypto's `deriveKey` makes the same
requirement concrete — it takes `PBKDF2 {name}`, a `salt` BufferSource and an `iterations` count — and
the design's own website section puts the derivation in WebCrypto (Decision 10a). So the schema as
first written could not serve the browser surface the design also specifies.

**The failure mode is the reason this is recorded rather than fixed silently.** A wrap stored without
its salt does not fail at write time: it succeeds, and the failure lands later, in a browser, on every
device, as "wrong password" — indistinguishable from a human who mistyped, with no diagnostic anywhere
in the tree. `GET /v1/sync/vault` would have answered `has_vault_key:false` in practice and left the
page's unlock control inert. The DEVICE half of total sync is unaffected by either gap, which is why
the seam survived the omission: a device holds its own salt and its own round count in its own client,
so it never asks lever for them.

Two columns landed to close it, and both are argued in `0007_total_sync.sql` section 11 with the
reasoning in Decision 8a above:

- **`kdf_salt bytea NOT NULL`** — a salt is not a secret, so storing it in the clear and returning it
  from `GET /v1/sync/vault` is the design rather than a leak. It must never be treated as a pepper and
  never rotated: rotating it orphans every key derived with the old one, which under this schema is
  the corpus.
- **`kdf_version smallint NOT NULL DEFAULT 1`** — which KDF produced the row. Decision 8's promise
  that `kdf_params` exists so a v2 KDF can coexist with a v1 row cannot be kept INSIDE a JSON blob
  whose shape the KDF itself defines, so the generation is a column: readable without parsing,
  comparable without decoding, and the thing a future client switch or migration branches on.

The wire moved with the schema, and the two moves are part of the same correction: `PUT
/v1/sync/vault` now **REQUIRES** `kdf_salt` beside the wrapped key, so an unopenable row becomes a 400
the caller can act on rather than a wrong password on every device forever; and `GET /v1/sync/vault`
returns the three derivation inputs plus `has_vault_key` and never the key. `kdf_version` is a
`*int16` on the PUT for the same reason the salt is required — an omitted field must mean v1 and an
explicit zero must be refused, and a plain `int16` cannot tell those two apart.

**A plan that designed the schema and the client path in the same breath still missed the join
between them**, and the lesson is worth more than the fix: the columns are not in the plan's task list
because the plan's tasks were written per LAYER, and the layer that needed them was the one written
last. `0007_total_sync.sql` was edited in place rather than followed by a 0008, which is a one-time
privilege and not a precedent (`## Consequences` carries the argument and the sentence that closes
it).

**Correction two — the plan's exported-surface note: the AAD helper stayed UNEXPORTED, and no route
exports a seal helper.** The plan's note on Task 3's exported surface said the AAD builder would stay
private, and what shipped is that note rather than an export: `buildRecordAAD` in `internal/sync` is
unexported on purpose, because the package's exported surface is the KDF and the seal, and a
`BuildAAD` export would be a SECOND way to produce a value a caller could get wrong while the one way
that cannot is a private function. The layout is a wire contract between this package and the browser,
so it is documented in the package doc, enforced here, and its non-collision property is pinned by
`TestBuildRecordAADLengthPrefixesStopTheSplitCollision` through `Seal` and `Open` rather than through
an exported builder. No `/v1/sync` route calls `Seal` or `Open` at all — `ARCHITECTURE.md`'s
`internal/sync` row states that — so the exported surface a client could reach is the derivation and
nothing else, and `DeriveWithDefault` exists precisely so `PBKDF2Iterations` has a reader.

**Correction three — the design's record definition names a `kind`, and the shipped schema has no
`kind` column.** The design's *Sync record* glossary entry defines a record as "one opaque, sealed,
server-unreadable payload with a client-chosen id, **a kind**, and a server-assigned version", and
its approach section says a device serialises "one per session, one per message, one per task, one per
artifact, one per settings document, one per skill file" — six kinds, in a document that also says
"lever stays a dumb store. It does not parse a payload, does not know a record's kind." The two
sentences are in tension and the schema resolves it: **the kind travels INSIDE the ciphertext**, where
only a client that can open the payload can read it. A `kind` column would be schema for a query
lever must never run, and an indexable kind is a kind the operator could query over — the exact
metadata leak E2EE exists to prevent. This is recorded rather than left for a reader comparing the
glossary against `0007_total_sync.sql` section 9, because the absence looks exactly like an omission
until someone reads the section that argues it.

**Correction four — the design's "Next step" files TWO cards and the run filed THREE.** The design
names `mail.db` and "the DB leg's TLS" as the two cards to file rather than fold in, and both were
filed (**#37** and **#36**). It does not name the GC work as a card of its own — it lists it as step 4
of the plan's order, "the GC card", and the run filed it as **#38** rather than leaving it as a step.
**The card was filed NAMING that claim, not ATTACHING a measurement, and no measurement exists in this
tree**: there is no `.sql`, `_test.go`, fixture or script anywhere in it that measures bloat, no
`scripts/` or `hack/` directory and zero `.sh` files. What the design attached to step 4 is its own
`:88` bullet, and this record has since read that bullet backwards (Correction six). The design also
does not anticipate a third card at all: a distinct device scope for total sync (**#39**) is not in
its rejected-options table or its next-step list,
because the design never considered a narrower scope for these routes. It arrived from ADR 0005's
side — the mint path cannot express one — and the five routes carry `{auth.ScopeDevice}` as a result
of that, not of a decision the design made. All four are named with their ids in the section above.

**Correction five — the design's pull quotes `ORDER BY version`, and the shipped pull orders
`(version, record_id)`.** Its concurrency section states that a pull is `WHERE version > $cursor
ORDER BY version LIMIT $n`, and the statement that shipped is `WHERE user_id = $1 AND version > $2
ORDER BY version, record_id LIMIT $3`. The second sort key is a TIE-BREAK WITHIN ONE VERSION rather
than a change to the keyset argument: one push allocates a block
of N versions and writes its N records into it, so the table holds same-version rows as an ordinary
case rather than an exotic one, and `ORDER BY version` alone leaves their relative order to the
planner — two plans over one table that disagree. That was not only a puzzle about the pull: the
manifest read has always ordered `(version, record_id)`, so before the tie-break the two reads a
client is told agree about could name one pair in opposite order, and a client comparing a manifest
against a pull would read the planner's freedom as a disagreement in the corpus. `record_id` is the
table's second primary key column, it is immutable, and `(user_id, record_id)` is already the access
path, so the tie-break costs a comparison and no new scan.
`TestSyncManifestAndPullShareAnOrderBy` pins the exact clause on both statements — the manifest's and
the pull's — so the agreement cannot go back to being true of one read alone.
`0007_total_sync.sql` section 2 quotes the design's clause and says so at the quote, which is where a
reader comparing the migration against this record lands first.

**Correction six — the design's `VACUUM FULL` measurement was READ BACKWARDS, and it was quoted in FIVE
PLACES ACROSS FOUR DOCUMENTS as evidence the rewrite FAILED, of which this record corrects THREE.** The
design's measurement bullet, at `docs/research/total-sync-design.md:88-89`, says:

> **`VACUUM FULL` returned the heap to exactly its starting size** after 20 rewrites of 1,000 rows.
> Rewrite-in-place versioning does not shrink the database.

**That bullet is correct, and it is what the four quotes say the OPPOSITE of.** `VACUUM FULL` *is*
`CLUSTER`: it rewrites the heap, rebuilds the indexes and rebuilds the TOAST table by content-swap
(`cluster.c`'s `swap_toast_by_content`, and `vacuum.c` correspondingly skips the TOAST recursion under
`FULL`), so its output size is a function of the LIVE ROWS ONLY. "The heap came back to exactly its
starting size" can therefore mean one thing only — there was no excess in it to remove — and the
sentence records a rewrite that SUCCEEDED, read as one that failed. Two more facts bound how much the
bullet proves: it reads the **heap**, and `payload` is TOAST'd above the 2,032-byte crossover, so a
heap-only reading is structurally blind to where the bytes are; and 20 rewrites of 1,000 rows is a
workload autovacuum keeps clean at its default trigger (`50 + 0.2 × 1000 = 250`).

**What the design itself says STAYS AS WRITTEN** is that bullet and the two downstream quotes in the
same file — `:362`'s rejected-options row and `:406`'s "the GC card" step. Research files are a record
of what was measured and are not edited by later cards; a defect found in one is recorded in an
operator-facing document instead (`docs/key-inventory.md`'s statement of the convention, which ADR
0010 adopts tree-wide). So this correction reaches the three places outside it — `docs/api-v1.md`'s
"not self-cleaning" bullet, this record's rejected-options row and its #38 item — and the two inside
the frozen file survive on purpose. This paragraph is the record of which is which; the full argument,
with the PostgreSQL 16 sources, is `docs/research/total-sync-no-gc-reclaim.md`. An earlier revision of
this sentence promised "two further reports that quote the claim as their target", which named nothing
and was wrong about the count: `docs/research/total-sync-no-gc-reclaim.md` is one of the two files
carrying the claim, so it is the report's own target and not a further report, and
`docs/research/e2ee-server-side-garbage-tombstones.md` — the only other file in the tree that mentions
this subject — quotes `docs/api-v1.md`'s "not self-cleaning" bullet and never the `VACUUM FULL` one.

**What replaces the claim is a defect that is real and worse than the one it displaced:** dead tuples
accumulate on every overwrite, plain `VACUUM` converts them into free space INSIDE THE SAME FILE and
returns nothing to the operating system except a conditional tail truncation, only a rewrite shrinks
the file and nothing here schedules one, and nothing in lever measures any of it. Card **#38**'s first
half has shipped that much and no more — a log line per `LEVER_STORAGE_STAT_INTERVAL`, not a metric
and not a detector, its tripwire labelled LOCAL POLICY.

**A note on this section's own title.** It is `## Two corrections to the design` because that is what
it was called when it opened with the two it had, and it has carried four and now five under that
title. It is not renamed here: `docs/api-v1.md` cites it by name, `## Consequences` and the audit
section above both point at it by name, and ADR 0006 uses the same title for its own section — a
rename would leave three live citations naming a heading no file has. The count has never lived in
the title, and this paragraph is where a reader looks for it.

## Consequences

- **Three tables land beside `user_settings` and touch nothing else**: `sync_records`
  (`PRIMARY KEY (user_id, record_id)`, `payload bytea`), `sync_record_versions`
  (`PRIMARY KEY (user_id)`, the sequence row its writer must upsert into existence), and
  `sync_vault_keys` (`PRIMARY KEY (user_id)`, the wrapped recovery key beside the two columns its
  key is derived from — `kdf_salt` and `kdf_version`, Decision 8a). No index beyond the
  primary keys — `0002_users_and_owner.sql`'s rule: "Add one when a query needs it, not before" —
  and the one speculative index a future card will want, `(user_id, version)`, is answered in
  `0007_total_sync.sql` section 7: measure first, and the measurement belongs in the commit that
  adds it. The one column pair this record did not have when it was written is named as a correction
  rather than folded in silently: `sync_vault_keys` carries `kdf_salt bytea NOT NULL` and
  `kdf_version smallint NOT NULL DEFAULT 1` **because the browser surface could not work without
  them**, and neither column appears in the design's schema. The argument for each is Decision 8a and
  `0007_total_sync.sql` section 11, and the divergence itself is recorded in `## Two corrections to
  the design` rather than left to a reader comparing the two files.
- **`sync_vault_keys` grew TWO COLUMNS after this record was written, and 0007 was edited in place
  rather than followed by a 0008 — which is a one-time privilege and not a precedent.** The browser
  decrypt path (Decision 10a) could not work against the schema as first written: it needed a salt
  and a round count and the table had nowhere to put either (Decision 8a). The two columns were
  added to 0007 itself because **no deployment has applied 0007** — the only database that ever
  saw it was a scratch one on the branch that authored it. That is the `users`-is-POPULATED
  argument from Decision 4 read the other way round: a populated table makes a shape decision
  permanent once a migration has been *applied*, because there is a database whose
  `schema_migrations` row claims it; a migration nobody has applied is still editable, because
  there is no such database. Editing 0007 changes the shape a fresh database gets and cannot strand
  an existing one, because none exists — and a second migration would have been strictly worse, a
  widening statement against a table production has never seen, leaving two shapes for one table in
  the tree forever. `0007_total_sync.sql` section 12's foot records the same fact next to the list
  of shapes it forbids, so the reason is where a reader of the DDL will look for it.
  **THE PRIVILEGE DOES NOT REPEAT.** By the time 0008 exists, applying it is the only forward path
  and `migrations.Down` still refuses, so a card that finds a missing column in an applied
  migration forward-fixes with a new file and never by editing the one behind it.
- **The sync statements go on `*PG` and NOT on the `store.Store` interface**, so `store.Disabled`
  gains no stub and "the server boots with no Postgres" holds by construction, exactly as ADR 0006's
  Consequences state for the settings statements. `internal/store` never imports
  `internal/settings` or any future seal package: the dependency direction is seal-over-store, and
  the store moves opaque bytes without knowing what they are.
- **`user_settings` and `GET`/`PUT /v1/settings` are untouched.** ADR 0006 stays a true record:
  the settings seam keeps its own CAS semantics, its own 412, its own shipped clients, and its own
  ADR. The apparent duplication (two version columns, two timestamp columns, two owner columns) is
  deliberate and `0007_total_sync.sql` section 12 says so in as many words, so a future reader does
  not "tidy" it into one table.
- **The encryption password is the first user-held secret in lever**, and `CONTEXT.md`'s
  "There are no passwords anywhere" is amended in place with a cross-reference to this record
  (Decision 3) rather than quietly contradicted — a glossary entry that silently lost a guarantee is
  how the next agent comes to believe the guarantee was never there.
- **Five routes ship, and every one of them requires `{auth.ScopeDevice}` — the scope every device in
  existence already holds.** `POST` and `GET /v1/sync/records`, `GET /v1/sync/manifest`, `GET` and
  `PUT /v1/sync/vault` (`routeSync` in `internal/server/routes.go`), registered FLAT and under
  `requireDeviceToken`, and `routeScopes` in `internal/server/scope_resolver.go` carries an entry for
  each of the three `/v1/sync*` patterns whose value is exactly `{auth.ScopeDevice}`. **The scope is
  not a shortcut and no narrower one can be issued**: `PairingService.MintPairingCode` takes
  `(ctx, userID, deviceName)` and no scope parameter, `store_pairing.go` hard-codes
  `defaultDeviceScope` (`"lever:device"`) into its INSERT, and 0005 pins the column
  `DEFAULT 'lever:device'` — so a `lever:sync` requirement on any of the five would **403 every
  device in existence**, a live lockout that `TestEveryProtectedRouteHasADeclaredScope` cannot see
  because that test hands back a scope. A distinct device scope for total sync is card **#39**
  (`tsk_5a56a60a-13c6-4e6a-b96d-965891bc8bb9`), which is what widens the CLAIM — a scope parameter on
  the mint and a column on the pairing-codes table — and until it lands the requirement table has
  exactly one value to offer. **There is no `lever:sync` scope anywhere in this tree**, not in the
  enum, not in the table, not in a migration.
- **The PBKDF2 round count is 600 000, and it is the one number in this feature defended by
  measurement rather than by a placeholder.** Card 3 landed it as `UNVERIFIED`; card 8 measured it
  and the number survived, which is the measurement's conclusion and not the stopgap's
  vindication. Two costs decided it: what one derivation costs the slowest device a user has
  (72.18 ms per derivation on the measuring machine, ~0.7 s on a phone at the labelled 3–10×
  estimate), and what an offline guesser pays (total work is LINEAR in the count, so 600k is
  exactly 3× what 200k costs and 1M exactly 5×). Both tables, the candidate set, and the honest
  limit of the choice are in "The PBKDF2 cost parameter is measured" above, and
  `TestDeriveWithDefaultAgreesWithTheADRRecordedRoundCount` pins the constant to the record through
  `DeriveWithDefault` rather than against a literal. The count rides to the browser in
  `kdf_params` and `static/sync.js` is forbidden to hardcode one, because a round-count mismatch is
  indistinguishable from a wrong password.
- **The wire contract gains the five sync routes**, and `docs/api-v1.md` states the client-side rules
  this schema invites: `next_cursor` is "the last version I saw" and never "the version the next
  record will have" (Decision 4), and server-side search does not exist under E2EE (The honest
  costs). Both are written down because both are the kind of absence a later reader files as a gap.
  The same file's "What is not a guarantee" carries the limits this run added after the first draft
  of it: the password floor is a typo guard and the round count is a delay rather than a defence,
  storage is bounded by current state and is not self-cleaning, the scope is the one every device
  already holds, and the DB leg's TLS is not lever's to guarantee.
- **Out of scope, named so it is not read as covered here:** the Archimedes client (card
  `tsk_bd76f5f9`, unbuilt, zero references to lever — the synced/machine-local boundary is enforced
  THERE); the 4,203 subagent transcripts (265 MB, no UI surface can re-open them); `mail.db` (**#37**);
  retention/GC/quotas (**#38**); and the key inventory /
  compromise-runbook obligations ADR 0006 named for `LEVER_SETTINGS_MASTER_KEY`, which this record
  does not retire — the settings master key still exists and still guards `user_settings`.
  **The PBKDF2 cost parameter's measurement WAS out of scope when this bullet was written and is
  no longer:** it is card 8's, it landed, and it is recorded in the subsection above. It is struck
  from the list rather than deleted so a reader can see the list move.

### The cross-cutting audit, and what it found

The last card of this run was an audit rather than a feature, though it is no
longer the LAST card — card 8 and the closing card landed after it. It walked
ten invariants this tree CLAIMS IN COMMENTS and PINS BY TESTS against the
surface the six cards before it shipped. Most held. The ones that did not are
recorded here rather than fixed silently, because a card that quietly repairs a
stale claim hides that the claim was ever stale.

**The audit's outcome, check by check.**

| # | Claim | Outcome |
| --- | --- | --- |
| 1 | "The server must run with no Postgres and no SMTP configured" (AGENTS.md) | HELD, and now pinned where it was not. `cmd/lever/sync_boot_test.go` (no build tag) boots the composition root with an empty `LEVER_DATABASE_URL`, asserts `/healthz` is 200, and drives all five `/v1/sync*` leaves over a real socket: **503 with a bearer token, 401 without, and never 404 or 500.** Verified non-vacuous by commenting out `s.routeSync(r)` and watching every row fail on 404. |
| 2 | `store.Disabled` gains no stub (ADR 0006's Consequences, restated here) | HELD. `grep -n "func (\*Disabled)" internal/store/*.go` returns exactly four — `Ping`, `Connected`, `Driver`, `Close` — and the sync statements went on `*PG`, so the boot property holds by construction rather than by four `ErrDisabled` returns someone could forget. |
| 3 | The direct-dependency count is four | HELD. `go.mod`'s first require block carries exactly `go-oidc/v3`, `chi/v5`, `pgx/v5` and `x/time`; `go-jose/v4` and `x/oauth2` are both `// indirect`. `golang.org/x/crypto` appears in NO require block and is absent from `go.sum` entirely. Both records of the count — `go.mod`'s comment block and AGENTS.md — were extended to say so about `internal/sync` rather than left to be re-derived. |
| 4 | A file grown past ~600 lines is split in the same commit | HELD for this card: every file it GREW past 600 was split in the run — the seams and the before/after figures are in "The file-size honesty this card owes" below, and the count is deliberately NOT repeated here, because a count in a summary row is exactly what went stale twice while this card was being written. The one pre-existing overrun it touched by a line is named below rather than split. |
| 5 | Every exported identifier has a doc comment; no linter disabled | HELD. Every exported declaration the six cards added — 8 in `internal/sync`, 9 on `*SyncService` and `SyncStore`, 4 on `internal/web`'s sync surface, 5 types and 4 methods on `*store.PG` — carries a doc comment, and `golangci-lint run ./...` ends at `0 issues` with `.golangci.yml` untouched. |
| 6 | `routeScopes` is complete and fail-closed | HELD, and RUN rather than read. `TestEveryProtectedRouteHasADeclaredScope` walks the real router and now finds all ten method rows across the three new patterns. Verified fail-closed by deleting the `/v1/sync/manifest` entry and watching the test fail on that one key, then restoring — `git status` clean afterwards. |
| 7 | No secret reaches a log line | HELD, and now enforced where nothing enforced it. `internal/server/sync_log_test.go` drives fifteen arms of the five routes over a `LevelDebug` slog buffer with a collaborator whose error TEXT carries the wrapped key and the payload, and asserts neither appears at any level. Verified non-vacuous by replacing `errLogSyncFailed`'s `%T` with `%w`: five arms then report the leak by name. |
| 8 | `ARCHITECTURE.md` and `AGENTS.md` name the new package | WAS STALE, and is fixed here. `internal/sync` was in neither package inventory. |
| 9 | No `text/html` guarantee is left unqualified | HELD. All three prose claims Task 5 falsified were narrowed in the commit that falsified them — `middleware.go`'s `htmlContentType` doc, `render.go`'s embed/contract comment, and `render_test.go`'s file header and `TestRenderedPageCarriesTheHTMLContentType` doc. `grep -n "and nothing else" internal/web/render_test.go` returns nothing. |
| 10 | The two claims grounding found stale BEFORE this feature | STILL STALE, and deliberately not fixed here. Both are named below. |

**Two claims found stale before this feature, and NOT fixed by it.**

- **`POST /auth/logout` is not CSRF-protected**, despite `WebsiteConfig.Protection`'s
  doc claiming the defence is "mounted on the state-changing routes (logout, revoke,
  mint)". The route table mounts `csrf` on `POST /devices/revoke`, `POST /mint` and
  `POST /settings/reset` — three routes, and logout is not one of them.
  `CrossOriginProtection`'s own doc agrees with the route table ("MOUNTED, ON THE
  THREE STATE-CHANGING ROUTES … They are POST /devices/revoke, POST /mint and
  POST /settings/reset") and disagrees with `WebsiteConfig.Protection`. So the
  defect is one doc comment against two, and the route table is the one that ships.
- **`middleware_xorigin_test.go`'s description of the protected route set omits
  `POST /settings/reset`.** Its file header reads "The routes the protection is
  mounted on (POST /devices/revoke and POST /mint) are exercised through the REAL
  NewRouter", which was true when the file was written and has been one route short
  since the settings reset landed.

Both are left alone ON PURPOSE. Fixing a defence inside a feature card hides that
it was ever broken, and both fixes belong to a card whose subject is the CSRF
surface rather than to one whose subject is encrypted records. They are recorded
here because this audit is the only place in the run that looked for them.

**The seam the plan missed, and this run had to close: the vault salt and
`kdf_version` columns.** The schema as first written had `wrapped_key` and
`kdf_params` and nowhere to put the two inputs a client needs beside them. That is
not a cosmetic gap: PBKDF2 answers a key for EVERY salt, so a wrap stored without
its salt does not fail at write time — it fails later, in a browser, on every
device, as "wrong password", with no diagnostic anywhere. The browser decrypt path
(Decision 10a) could not have worked against the first schema at all. The two
columns landed as `kdf_salt bytea NOT NULL` and `kdf_version smallint NOT NULL
DEFAULT 1`, `PUT /v1/sync/vault` now REQUIRES the salt beside the key so an
unopenable row becomes a 400 the caller can act on, and `GET /v1/sync/vault`
returns the three derivation inputs plus `has_vault_key` and never the key. The
`kdf_version` field is a `*int16` on the wire for the same reason the salt is
required: an omitted field must mean v1 and an explicit zero must be refused, and
an `int16` cannot tell those two apart. **A plan that designed the schema and the
client path in the same breath still missed the join between them**, which is the
lesson: the columns are not in the plan's task list because the plan's tasks were
written per layer, and the layer that needed them was the one written last.
That account is the BUILD side of the same divergence, and `## Two corrections to
the design` above is where the DESIGN side is recorded: the design's schema never
had the two columns, the design is not edited, and a reader comparing the two files
finds the divergence here rather than in a diff against a document marked
`status: current`.

**Two staleness fixes the run made along the way.**

- `cmd/lever/sync_e2e_test.go`'s vault assertions were written against the schema
  BEFORE the two columns existed, and would have failed on the first run against a
  migrated database. They now require the salt on the PUT, assert the GET's body
  carries exactly four keys, and read `kdf_salt` back out of the row beside the key
  — the only layer that can prove the store stored what the wire sent.
- `cmd/lever/web_test.go`'s "the four adapters that make `internal/web`'s seams
  hold" became five when `web.SyncReader` landed, and its compile-time pin block
  gained `_ web.SyncReader = syncReaderAdapter{}`. A mirror that names a count is a
  mirror that goes stale the moment the count moves, and nothing would have caught
  it but this audit.

**The file-size honesty this card owes.** AGENTS.md splits a file into two cases,
and they are not the same change. FOUR files were split in this run, one was named
as pre-existing debt, and a fifth was created over the line on purpose. An earlier
draft of this paragraph opened "Three files ended this card over the line and TWO of
them were split"; the count was wrong, and it was wrong in one direction only — it
undercounted the splits by two and never inflated them. The two it missed are the
pair this paragraph is rewritten around below.

- **A file THIS CARD GREW past 600 is split in the run, not left as debt.** FOUR
  files crossed under this rule.
  `internal/store/migrations/migrations_test.go`: 464 lines at the branch point,
  659 after the 0007 assertions landed, and now 409 with the content assertions
  moved to `internal/store/migrations/migrations_content_test.go` (316 lines). The
  split is along a real seam — what the RUNNER does versus what a NAMED `.sql`
  DECLARES — and `migrations_scope_test.go` was already the third subject in its own
  file, so the package's shape was pointing at it. **The test set is proven
  identical, not assumed**: the `=== RUN` names before and after the split are the
  same 46 lines, diffed.
  `cmd/lever/main.go` is the second, and this paragraph is rewritten around it:
  **596 lines at the branch point — under the tripwire — 643 by the time the five
  routes landed**, and that crossing is THIS CARD'S, because the sync builder and its
  doc are its own lines. It is not debt, it is case one, and it was split in the run
  along two seams: `buildSyncService` moved out to `cmd/lever/sync_service.go`, which
  brought main.go to 607 — one line over with no seam left in the feature's own
  wiring to take — and then `runSweeper` and the sweeper capability interface moved to
  `cmd/lever/sweeper_claim.go`, named for what it owns rather than for the `sweeper.go`
  it landed under: a subject that predates this branch and belongs to the claim
  budget rather than to any one card. **main.go lands at 541.** The first cut left the
  file over the line on purpose: a half-split is the shape this rule forbids, and the
  second seam was already sitting in the file, named as a precedent by sweepers.go's
  own header. An earlier draft of this paragraph recorded main.go as a pre-existing
  overrun that this card "made slightly worse"; 596 is UNDER 600, so it was neither,
  and the sentence was wrong twice over.
  `internal/server/handlers_sync.go` is the third: **607 lines before
  `c3de72e` and 562 after**, with the push's and the manifest's four wire types —
  `syncPushResponse`, `syncRecordResult`, `syncManifestResponse` and
  `syncManifestRecord` — moved out to `internal/server/sync_records_wire.go` (83
  lines). It is a real seam and not a number-chase because the boundary had already
  been drawn and only half taken: `d92af05`, the same commit that carried the file
  from 540 to 599 and fixed the version block's off-by-one, created
  `sync_pull_wire.go` with the PULL route's two response types and left the other
  two routes' behind in the handlers file. `c3de72e` took the same cut the rest of
  the way — one rule, one seam, three routes — and left the messages, the bounds and
  the three handlers where they were, dropping `time` and nothing else.
  `internal/store/store_sync_test.go` is the fourth: **631 before `c3de72e` and 518
  after**, with the version-sequence arm's tests — `TestSyncAllocationStartsAtVersionOne`
  and the two helpers that exist only to serve it — moved to
  `internal/store/store_sync_allocation_test.go` (177 lines). The production seam
  here is stated by the production file itself: `store_sync.go`'s own header says it
  owns the subject's "row types, its four methods and the sequence allocation", so
  the allocation's tests moved to where the allocation is declared rather than to
  wherever the line count ran out, and `store_sync_manifest_test.go` — cut in
  `d92af05` beside the wire file — had already taken the analogous one. Both splits
  are PROVEN PURE rather than asserted: each moved block diffs byte-for-byte
  identical against its range in the pre-split file, and the test set is the same —
  the sorted `go test -list '.*'` names of `internal/server` and `internal/store`
  are 292 before and 292 after, diff empty, with the store's `=== RUN` lines the same
  before and after. An earlier draft of this paragraph recorded 357 as that count and
  22 as the store's; 292 is what `go test -list '.*'` returns for the two packages at
  HEAD, so the first was wrong, and this sentence now names a count that can go stale
  the same way the one it corrects did.
- **A file that was ALREADY over 600 at the branch point and that this card touched
  by a line or two is named here rather than silently split.** ONE is, and it is
  `cmd/lever/web_test.go` (664 → 665, one line: the adapter count and its pin). It is
  not split by this card, because splitting it is a refactor of a test mirror and not
  this card's subject; it is pre-existing debt that this card made one line worse, and
  a reader who finds it over the line here should read this paragraph as the reason.
  It is named alone rather than left silent so the reader can tell the cases apart:
  four split here, one named as debt, and one below.
  `internal/sync/vault_test.go` (766) is that last one, and it is a
  different case again: a file this card CREATED at 638 lines. It is left alone
  because its subject is one file's worth of crypto — a KDF, a seal, two byte
  layouts and the sentinels between them — and splitting it would be splitting for
  the number alone, which AGENTS.md's own "what the rule does NOT say" forbids. It
  is named rather than left silent for the same reason.
  **It has since grown past the figure it was created at — 638 → 766 — and the growth
  is card 8's**, which added `BenchmarkDeriveVaultKey`, the round-count test and the
  comments that record the measurement, and made the file no smaller. The same
  reasoning holds for it and the file is still not split: the subject is still one
  file's worth of crypto, the added lines are the benchmark and the ADR mirror that
  the count's justification depends on, and it still mirrors its production file
  (`internal/sync/vault.go`, 543 lines), which is the rule a test file is supposed to
  follow. Named rather than left silent for the same reason the first two are.

**What the audit added to the tree, and why each addition is a test rather than a
comment.** Three files: `cmd/lever/sync_boot_test.go` (the no-Postgres boot
property over five new routes, untagged so the default `go test ./...` loop runs
it), `internal/server/sync_log_test.go` (the leak sweep over fifteen arms), and
`internal/store/migrations/migrations_content_test.go` (the split). Each was
written because an existing claim had NO test behind it, and each was then
verified to FAIL against a deliberately broken production file — a boot test that
cannot see a 404, a sweep that cannot see a leak, and a scope table that cannot
fail closed are all green and useless, so the mutation is the evidence and the
comment is not.
