---
status: current
last-verified: 2026-12-14
verified-by: web research — 6 angles, 2026-12-14 (VS Code source, Firefox SyncStorage specs, Vault/1Password/Doppler/Infisical/Bitwarden/AWS SSM/Tailscale/Syncthing/JetBrains docs, OWASP ASVS v5, RFCs 9110/9111/6585/9457, PostgreSQL 16 docs, Go 1.27.5 stdlib source; PostgreSQL 16.16 measurements)
task: tsk_935a89c0-c1d6-4011-bafd-0e1b20a9f0b3
---

# What shape a user-scoped settings sync should take in lever

**The settled question.** What shape should a user-scoped settings sync take in lever — schema,
wire contract, conflict semantics, and at-rest protection for values that include secrets — such
that two devices of one user sync identically and no cross-user read or write is possible?

Two owner answers frame it, both given 2026-12-14: **secrets may ride in the payload, stored
server-side and protected at rest**; and this session runs research first, then designs the forks
research cannot answer.

Every claim below is marked **VF** (verified against a cited source, measured, or read in the
tree), **INF** (reasoned from verified facts), or **SPEC** (speculation). Where a research angle
briefed a claim that turned out to be wrong, the correction is stated rather than the wrong
version quietly dropped.

## Executive summary

Settings sync is **greenfield**: no table, no route, no column, no handler and no ADR exists in
any commit reachable from any branch. `tsk_e40c702d` appears in three prose forward-references
and in zero commit messages. `feature/settings-sync` was 0 commits ahead of `main` when this
research started. That is the single best fact available to this card — the retrofit asymmetry
ADR 0005 builds its whole argument on is free here, because `users` is still empty and
`migrations.Down` refuses, so a wrong choice at 0006 is a forward-fixing migration against live
settings blobs rather than a repair.

Three findings drive the design.

**The conflict model is not the interesting choice; the wire token is, and lever already built
it.** Every surveyed vendor that protects against lost updates uses a *whole-document* token.
Every surveyed system that offers per-key writes offers no concurrency token at all. That is
structural, not accidental: HTTP has a header for a document validator (`ETag` / `If-Match`) and
no header for a field validator. Meanwhile `internal/server/respond.go` already carries a **304
arm that no route in the tree uses**, fenced on purpose "because the trap being fenced is about
the FUTURE route." The read half of optimistic concurrency is built and unused.

**The secrets answer collides with unanimous vendor practice and with a load-bearing promise in
this schema.** All five secrets stores ship a *reference* in a synced config payload and keep the
value in a different store with a different trust story. And `0001_init.sql`'s central promise —
"a database dump does not hand out anything an attacker can present" — holds today only because
SHA-256 is one-way. A reversible value makes that promise **conditional on key separation**, and
lever has no KEK, no KMS, no Vault and four settled direct dependencies. The design follows the
owner's answer; the cost of the answer is recorded here rather than discovered later.

**Two implementation traps that no linter catches.** `slog`'s JSON handler renders a struct by
its fields, not through `String()`, so `Device.String()` is false comfort for this feature. And
`.golangci.yml`'s header claims the config covers "a secret logged" — gosec is not enabled, so
G404 and G407 are unenforced. Both are test-enforced properties only.

## Findings

### Q1. Does this contradict anything already decided? (No — and the silence is itself a finding)

**VF — nothing has been built, and nothing has been decided at the wire level.** `git rev-parse
main feature/settings-sync` are identical; `git log main..feature/settings-sync` is empty; no
file named `*settings*` exists in any commit's tree across all reachable revisions. The three
`tsk_e40c702d` mentions are all prose:

- `internal/store/migrations/0002_users_and_owner.sql` — "users is the ownership subject for
  settings sync (card tsk_e40c702d)".
- `docs/decisions/0001-users-table-and-federated-identity.md` — "Settings sync … can now hang
  off `devices.user_id`".
- `docs/research/adr0002-reopening-deferral-re-scored.md` — "settings sync has **no route, no
  table and no column**; `devices.user_id` is written by the claim and **never read by any
  production query**".

**VF — the two files a new card reads first are silent on it.** `ARCHITECTURE.md`'s "Seams left
open on purpose" names the notifications seam and the expiry sweep and never mentions settings
sync; `README.md` nevertheless lists it as feature 2 of 3 "in build order". A reader could
reasonably conclude it was never planned. **INF:** the seams section should gain a settings line
when this card lands, in whichever direction the card decides.

**VF — the archived `#6` and `#13` conclusions are unrecoverable from this repository.** Neither
number appears anywhere in `docs/` or in any commit body. The consolidation commit `dfcbc63`
names eight archived cards (#24, #28, #15, #21, #23, #11, #16, #20) and #6/#13 are not among
them. `AGENTS.md` puts in-flight plans on the board rather than in the repo, so the absence is
expected and is not evidence they said nothing.

**VF — ADR 0005's reopening condition fires the moment this card ships a route.** The condition
is "the first non-self-scoped protected route, or `devices` gaining its first row, whichever
comes first", chosen precisely because it is greppable, and the re-scoring report names settings
sync as the event that grows the blast radius. **INF — the honest reading:** settings routes are
*self-scoped in the device sense* (identity from `auth.DeviceFrom`, never a path) but
**owner-scoped in the data sense**, and they are the first protected route whose payload is
shared across a user's devices. The card should state whether it fires the condition rather than
leaving a reader to discover it.

### Q2. What schema shape, and what does each cost?

**VF — "identically" is satisfied by `jsonb` normalisation, for free, in any jsonb-bearing
shape.** Measured on PG 16.16: `'{"b":1,"a":2,"nested":{"z":1,"y":[1,2,3]}}'::jsonb::text`
renders as `{"a": 2, "b": 1, "nested": {"y": [1, 2, 3], "z": 1}}`. Two devices pushing the same
settings in different key order converge to byte-identical stored text. Per PostgreSQL 16
§8.14, `jsonb` "does not preserve white space, does not preserve the order of object keys, and
does not keep duplicate object keys". **INF:** the done-when's "pull them back identically" does
**not** require a merge algorithm — so the design question is concurrency granularity, not
reconciliation.

**VF — measured cost, 20 000 users × 40 keys, incompressible values:**

| | one row per user (blob) | one row per (user, key) |
|---|---|---|
| rows / heap / TOAST | 20 000 / 3.5 MB / **135 MB** | 800 000 / 64 MB / 0 |
| read a user's settings | Index Scan, `shared hit=3`, **0.104 ms**, 1 row | Bitmap Heap Scan, 50 blocks, `shared hit=53`, **0.397 ms** |
| write one key for every user | `jsonb_set` **1 750 ms** | per-key **192 ms** |

**VF — the 9× write gap is TOAST, not row count.** Same statement, 20 000 rows, only the blob
size changed: inline (~790 B stored) **141 ms**; TOASTed (~3 kB) **1 675 ms**. The crossover is
the ~2 kB `TOAST_TUPLE_THRESHOLD` (PostgreSQL 16 §73.2).

**VF — and this is the measurement that de-risks a version column:** on the 135 MB-TOAST table a
version-only bump cost **76 ms for 20 000 rows and 0 TOAST bytes**, because "an UPDATE of a row
with out-of-line values incurs no TOAST costs if none of the out-of-line values change"
(PostgreSQL 16 §73.2). A `version` and an `updated_at` co-resident with a TOASTed blob cost
nothing; only touching the blob pays.

**VF — `jsonb_set` is not cheaper than a whole-blob rewrite.** 132.6 ms vs 123.9 ms for the same
20 000 rows; a second pass 129.8 vs 129.3. There is no partial in-place JSONB update — `jsonb_set`
parses and re-serialises the whole document. **INF:** choosing "partial update" as a *cost*
strategy buys nothing; the choice must be made on semantics.

**VF — `jsonb_set` on NULL silently discards the write.** `jsonb_set(NULL::jsonb,'{a}','1')` →
`NULL`, and an `UPDATE` against a NULL column reports `UPDATE 1` as success while leaving the
column NULL. Also `jsonb_set(s, path, NULL)` nulls the whole value, and **`create_if_missing =
true` does not create a missing intermediate object**: `jsonb_set('{"a":1}','{x,y}','"v"',TRUE)`
→ `{"a": 1}`, unchanged. A nested settings tree therefore has a silent-write-loss failure mode
that is recorded nowhere in this repo. **INF:** this argues for a `NOT NULL` blob (or an
explicit `COALESCE`), and against a nested path scheme at 0006.

**VF — the optimistic-concurrency mechanism with precedent in this tree is an integer version and
`UPDATE … WHERE version = $n`.** `store_pairing.go` already documents the exact reasoning: "Zero
rows affected is the loss signal, not an error: PostgreSQL re-evaluates this WHERE clause against
the newest committed tuple version (**EvalPlanQual**), so two concurrent claims of one code
cannot both succeed." The same file rejects SERIALIZABLE ("a retry loop lever has no home for"),
`FOR SHARE` and `SKIP LOCKED`.

**VF — `xmin` is not a version, and the pitfall is subtler than expected.** It *does* move on a
HOT update (measured: 5221 → 5223 with no indexed column touched), so "HOT updates don't bump
xmin" is not the objection. The real ones are measured: burning 50 XIDs on an unrelated table
left the target row's xmin unchanged, and the next real update moved it **+52, not +1** — so it
gaps arbitrarily, cannot be compared with `>`, and cannot be a client-visible sequence or a
change-feed cursor. And `xmax` is unsound: PostgreSQL 16 §5.5 says "It is possible for this
column to be nonzero in a visible row version", and a reader observed a nonzero `xmax` that
**stayed nonzero after the writer committed**. Zero occurrences of `xmin` anywhere in the tree.

**VF — `SELECT … FOR UPDATE` has no precedent and one comment arguing against it**
(`store_users.go`: "no locking clause belongs on a read of somebody's own list"). It holds a row
lock for the duration of the transaction — for a push/pull spanning a device's network latency,
the same objection lever already levels at caching and at SERIALIZABLE.

**VF — the per-device *setting* scope is explicitly undecided, and it is the largest driver of the
shape choice.** `0002_users_and_owner.sql` calls it "a separate dimension and a pure additive
ALTER"; ADR 0001 says it "still needs deciding"; ADR 0005 parks it. **VF — and the VS Code
vocabulary cited for it is wrong** (see Q8). **INF:** choosing a single-blob shape now makes a
later per-device scope a retrofit; choosing a scoped shape now pre-empts an unsettled question.
This is the fork for Path B.

**VF — no index is justified at 0006 if the PK is `user_id`.** The pull, the CAS push and the
first-push upsert are all PK lookups (measured: 3 buffers). The repo's rule is
`0002_users_and_owner.sql`: "Add one when a query needs it, not before" — reaffirmed at `0003`
and `0005`. The one real question is the FK-supporting index Postgres does *not* create on the
referencing column; it becomes justified when a sweep or a user-deletion path appears, and lever
has neither. **INF — one exception worth naming:** `devices.user_id` is deliberately unindexed
today, and this card's device→user lookup **is the query that earns it**.

**VF — the migration conventions a `0006` must satisfy, with the build-breaking one first:**

1. **`migrations_test.go` asserts `len(names) != 5` and fails.** Its own message says "the
   assertion moves with every card that adds a migration". Verified at the assertion. This is the
   most likely break.
2. Do not widen `0001` or `0002`; `CREATE TABLE IF NOT EXISTS` for a new table.
3. No down migration — `migrations.Down` returns `DownUnsupported` — and say so in the header,
   naming the sentinel and the owning card, in the two-line form `0003` and `0005` use.
4. Statement order inside the file is load-bearing (simple query protocol, no parameters).
5. Rationale comments are partly test-asserted; house style is "mostly rationale comments and the
   DDL comes last".
6. No partial unique index as an `ON CONFLICT` target (re-verified on 16.16: a non-partial unique
   *index* is inferable, a partial one is not).
7. Never `DEFAULT now()` on a "when did this happen" column — `0003`'s argument transfers
   verbatim: it "would claim every existing device was just seen, which is a lie about data the
   column cannot know".

**VF — the NULLable-owner precedent does not transfer cleanly, and the reason is structural.** The
transferable test is `0004`'s: *is the row meaningless without its owner?* `sessions.user_id` is
`ON DELETE CASCADE` because a session for a deleted user is "MEANINGLESS"; `devices.user_id` is
`SET NULL` because a device survives its owner. Settings lands on the **CASCADE** side, and it
*cannot* land on the devices side, because **"for `devices`, 'no owner' is a column value; for a
settings table keyed by user, 'no owner' is the absence of the row."** If `user_id` is the PK,
NULLability is not expressible and `ON DELETE SET NULL` on a PK column is impossible. **INF:**
`""` = no owner must become a **refusal**, not a `toNullableText` mapping, following `0004`'s
pattern of a loud error rather than "a silent duplicate".

### Q3. What conflict semantics, and what HTTP surface?

**VF — VS Code Settings Sync is not timestamp-based last-writer-wins. It has no timestamps.**
This corrects the framing this research was dispatched with, and it matters because the tree
cites VS Code in three places. From `microsoft/vscode`:

- `settingsMerge.ts` implements `merge(originalLocalContent, originalRemoteContent, baseContent,
  ignoredSettings, …)` — **per-key three-way merge against a client-held base**, with `handleConflict`
  firing only when both sides changed the same key.
- The wire contract in `userDataSyncStoreService.ts` uses **HTTP ETag**: reads send
  `If-None-Match: <ref>` and accept `[304]` plus `Cache-Control: no-cache` ("Disable caching as
  they are cached by synchronisers"); writes send `If-Match: <ref>` and read the new ref off the
  response `etag` header. `NON_EXISTING_RESOURCE_REF = '0'`.
- **409 and 412 both mean** "There is new data for this resource. Make the request again with
  latest data." 410 is gone, 413 too large, **426 Upgrade Required = "Please upgrade the client"**,
  429 honours `Retry-After`.
- `ISyncData { version, machineId, content }` — `machineId` is used only by
  `isRemoteDataFromCurrentMachine()`; it does not break conflicts.

**VF — the central design fact: VS Code's token is per-resource and its merge is per-key.** Two
devices editing *different* keys still collide at the wire; one gets 409/412 and must re-read the
whole blob, re-merge and re-push. Per-key merge decides only *what the new blob says*. And on a
true conflict, `SyncStatus.HasConflicts` **pauses sync for that whole resource** until a human
picks Accept Local / Accept Remote / Show Conflicts. **INF:** that exit does not exist for a
headless CLI, which is the strongest argument against importing VS Code's model wholesale.

**VF — the vendor survey is unanimous on the token, and split on everything else:**

| System | write shape | token | collision | merge authority |
|---|---|---|---|---|
| VS Code Settings Sync | whole resource blob | ETag `If-Match` | 409 **and** 412 | client |
| Vault KV v2 | per path | `options.cas` = expected version; **`cas_required`** per mount makes it mandatory; `cas: 0` = create-only | write refused | client |
| Firefox Sync 1.5 | BSO | `X-If-Unmodified-Since` | **412** stale; separate **409 + `Retry-After`** contended | client |
| Kubernetes | Update / Patch | `resourceVersion` (opaque, "do not parse as an integer") | **409**; **410 Gone** past compaction → relist | client |
| Microsoft Graph | PATCH/PUT item | `If-Match: <etag\|ctag>` | **412** | client |
| S3 | whole object | `If-Match` / `If-None-Match: *` | fails; bucket policy can *enforce* conditionals | client |
| DynamoDB | PutItem/UpdateItem | `ConditionExpression` | `ConditionalCheckFailedException` | client |
| GitHub Actions variables | **PATCH per key** | **none** | 204; 409 for unrelated rules | server (LWW) |
| Firebase RTDB | `update()` merges per child | none | rejected → client re-runs | server |

**INF — the pattern that decides the question:** every system that protects against lost updates
uses a **whole-resource token**; every system that offers per-key writes offers **no token at
all**. There is no widely-deployed precedent for per-key CAS over HTTP, and the reason is
structural — HTTP has a header for a document validator and none for a field validator. A per-key
CAS needs a non-standard header, a version inside the JSON body, or a server that merges.

**VF — the normative surface, with section numbers re-derived (the brief's were RFC 7231's):**

| Concept | Cite | What it says |
|---|---|---|
| 409 Conflict | RFC 9110 **§15.5.10** | "the request could not be completed due to a conflict with the current state"; "the user might be able to resolve the conflict and resubmit"; "Conflicts are most likely to occur in response to a PUT … **if versioning were being used**" |
| 412 Precondition Failed | RFC 9110 **§15.5.13** | conditions "evaluated to false … prevent the request method from being applied if the target resource is in an unexpected state" |
| `If-Match` | **§13.1.1** | "MUST use the **strong** comparison function … to prevent the **'lost update' problem**"; evaluated "prior to performing the method" |
| Precedence | **§13.2.2** | fixed order; "lost update preconditions have more strict requirements than cache validation"; on false `If-Match`, 412 "**unless it can be determined that the state-changing request has already succeeded**" |
| ETag | **§8.8.3 / §8.8.1** | an "**opaque validator**", more reliable than a date; "a **collision-resistant hash** function applied to the representation data is also sufficient" |
| 428 Precondition Required | RFC 6585 **§3** | "requires the request to be conditional … to avoid the 'lost update' problem"; "SHOULD explain how to resubmit" |

**Errata checked and favourable:** RFC 9111 erratum **9185** (targeting §4.3.4) was **Rejected** by
Mike Bishop on 2026-11-13, so the published text stands; none of RFC 9110's 14 errata touches
§9.2.2, §13.x, §15.5.10, §15.5.13 or §8.8.x.

**VF — the idempotency-key guidance the brief asked about is an Internet-Draft, not an RFC.**
`draft-ietf-httpapi-idempotency-key-header-09` (httpapi WG, Standards Track, published
2026-11-21, expires 2027-05-25). Its §2.4 "Idempotency Fingerprint" is literally the
compare-and-swap-on-content-hash this research was asked about — "Checksum of the entire request
payload" — and the draft treats it as an *optional enhancement to* the key, not a replacement.
§5 requires a **composite key** (client key + resource-known attributes) because low-entropy keys
let an attacker "fetch existing idempotent cache entries, belonging to other clients". Stripe is
the vendor precedent: keys retained "at least 24 hours", parameters compared, errors on mismatch.
**RFC 9457 says nothing about idempotency** — the brief's premise there does not exist — and
lever does not use `application/problem+json` (zero grep hits).

**INF — the middle option the evidence supports:** server-side CAS on a **content hash** rather
than a counter. §8.8.1 blesses a collision-resistant hash as a sufficient strong validator, and
draft §2.4 blesses a payload checksum as a fingerprint. It gives idempotent-retry semantics with
**no keyed store**, because the hash *is* the key.

**VF — lever-specific frictions, verified:**

- **409 already means credential replay.** `handlers_pairing.go` answers 409 with
  `claimCodeConsumedMessage` for a consumed pairing code. Two routes answering 409 for unrelated
  reasons is undistinguishable from the body, because `errorBody` has exactly one field and no
  machine-readable code. **INF:** the cleanest split is stale-write on **412**, replay stays 409 —
  or adopt problem details, which is a package-wide contract change, not a settings change.
- **The 304 arm is built and unused.** `respond.go`'s doc: it stays "even though no route in the
  tree answers 304 … because the trap being fenced is about the FUTURE route, not the present
  one". A conditional GET is the read path VS Code uses and costs one header.
- **Strong vs weak is not cosmetic.** `If-Match` uses strong comparison, so `W/"v7"` never matches
  and a weak ETag makes the CAS useless. A revision counter or a hash of stored bytes is strong by
  construction. **INF:** lever deploys behind a reverse proxy (ADR 0004), so whether an
  intermediary can weaken strong ETags needs checking against the real topology before relying on
  `If-Match`.
- **lever emits no `Cache-Control` today.** VS Code sends `no-cache` on every sync read for exactly
  this reason. **INF:** adding an ETag without saying something about caching is a half-measure.
- **No push channel exists** — zero hits for websocket/SSE/`event-stream`. And every surveyed
  system with a push channel *also* has a poll/relist fallback, because the channel's history is
  bounded (etcd compaction; Kubernetes 410 Gone → relist). **INF:** a conditional GET is not a
  lesser design than push; push is additive over one that must exist anyway.

### Q4. What do the secrets stores actually do — and does the owner's answer have precedent?

**VF — no. All five ship a reference and keep the value elsewhere.** This is the most unanimous
finding in the research and it cuts against the owner's answer, so it is stated plainly rather
than buried:

- **1Password** — config files checked into Git hold `op://<vault>/<item>/<section>/<field>` URIs;
  `op inject` renders plaintext only into the output file. "Secret references … reflect changes
  you make in your 1Password account, so when you run a script you get the latest value." The
  synced payload never contains a secret.
- **AWS SSM** — `SecureString` is "config that happens to be encrypted", and **only the value is
  encrypted, not the name or metadata**; AWS's own guidance now says "For secrets such as
  database credentials, API keys, or tokens, we recommend AWS Secrets Manager".
- **Doppler** — dynamic secrets are opt-in **one-off leases**, TTL-mandatory, "revealed once",
  "the same lease should not be used across services", and `include_dynamic_secrets` defaults to
  `false`.
- **Vault KV v2** — the response nests `data.data` (payload) structurally apart from
  `data.metadata`.
- **Bitwarden** — the sync payload carries ciphertext plus *wrapped* keys; the device key "never
  leaves the client".

**VF — the monotonic-version contract, stated most cleanly by Firefox SyncStorage 2.0** (marked
FINAL DRAFT, and it is the normative spec): a version is "a **server-assigned integer** that is
set automatically on each write; **any client-supplied value for this field is ignored**",
"guaranteed to be **monotonically increasing**", "**not guaranteed to increment sequentially**,
and clients should treat it as an **opaque integer**", and "resources that do not exist are
considered to have a last-modified version number of **zero**". Firefox 1.5 separates the two
collision cases: `X-If-Unmodified-Since` → **412** for stale, and a distinct **409 with
`Retry-After`** for contended. It also blesses `X-If-Unmodified-Since: 0` as create-if-absent, and
states plainly that `X-Weave-Timestamp` "must not [be] use[d] … for coordination".

**INF — the version-count lesson that is usually missed:** lever needs **two** counters, not one —
a *schema/format* version (VS Code's `ISyncData.version = 2`, `IMachinesData.version = 1` with a
hard throw on mismatch, Syncthing's `<configuration version="37">`) and a *data-change* version
(the ETag / Firefox's integer). The migration runner already maintains the former in SQL; the
latter does not exist.

**INF — what does NOT transfer, and why:**

- **Three-way merge.** VS Code's conflict rule is not a rule, it is a system: it needs a
  client-held base (`lastSyncSettings.json`, 30 days of local backups), a diff editor, and a
  pause-and-ask UI. JetBrains is the counter-example that proves the point — it skipped the merge
  entirely and shipped a **history tool window with "Reset to this State"**, which is cheaper to
  build and strictly more recoverable. lever has no human-typed JSON text format and no evidence
  its writer is a person.
- **End-to-end encryption.** lever has no user-held secret to derive a key from — `CONTEXT.md`:
  "There are no passwords anywhere" — and ADR 0005 records "there is still no root secret to
  re-mint from". E2EE would add a second credential with a different lifetime and revocation
  story, which is exactly the conflation `CONTEXT.md`'s Device token / Human session entries exist
  to prevent.
- **Per-device settings payloads.** VS Code, JetBrains and Firefox all have **none** — VS Code's
  `machine`-scoped settings never leave the machine; JetBrains has no device entity; Firefox's
  settings are per-user with only a `clients` registry. lever's `devices` table is already the
  right shape for the small per-device registry that *is* warranted.
- **Quota and retention ladders.** VS Code's 100 KB/category and "latest 20 versions", SyncStorage's
  `max_request_bytes`, Doppler's plan-tiered rate table exist because those servers host other
  people's data. A payload size bound is worth having; a retention ladder is not.

### Q5. What does "protected at rest" buy, and what does it cost?

**VF — lever stores four secret-bearing values today and not one is reversible:** `devices.token_hash`,
`pairing_codes.code_hash`, `sessions.id_hash` (all lowercase hex SHA-256), plus the OIDC client
secret which lives in env and is never persisted. The governing rule is `AGENTS.md`: "Secrets are
never logged — database URL, SMTP password, pairing codes, device tokens."

**VF — and the repo's own reasoning excluded this case explicitly.** `0001_init.sql`: credentials
are stored hashed "so a database dump does not hand out anything an attacker can present. The
plaintext is shown to the user once and **never persisted**." `0004` explains why hashing a
session id was free — "the plaintext only ever needs to exist in the cookie, and the browser
presents it again on every request" — which is the *third* case settings is: the plaintext must be
reproduced for a client on a later request. **INF:** this is not a contradiction (`0001` scopes
that sentence to *credentials*, and a setting is not a credential), but the boundary now needs
stating somewhere or the next reader will conclude the schema violated its own baseline.

**VF — the three options, and what each actually retires:**

| Option | Retires | Does not retire |
|---|---|---|
| **A. TLS + disk/filesystem permissions** | a sniffer on the DB leg, a stolen cold disk, a naive `ls` | `pg_dump`, `SELECT *`, a replica, a read-only role — i.e. the whole of the repo's stated concern |
| **B. Column-level app encryption, key outside the DB** | every storage-layer leak: dump, snapshot, WAL archive, replica, read-only role | a compromised lever process |
| **C. AES-GCM per-user DEK wrapped by a master key** | everything B, plus cheap rotation and single-user blast radius | the same thing B does not |

**VF — Option A's "TLS in transit" half is not actually in force.** `store.go` passes
`LEVER_DATABASE_URL` straight to `pgxpool.ParseConfig` and copies five pool fields onto it;
`sslmode` is not among them, and every example URL in the tree uses `sslmode=disable` or omits it.
ADR 0004 governs client→lever TLS only. **INF:** ASVS v5.0.0-**12.3.1** (Level 2) asks for TLS on
all connections "including … **databases**" — this is a real gap, adjacent to but not this card's.

**VF — and lever runs no Postgres, so it owns neither the disk nor the backup.** `LEVER_DATABASE_URL`
is external and optional; `lever.service`'s `postgresql.service` is `Wants`, not `Requires`. **INF:**
lever can promise "we do not hand you a plaintext dump"; it cannot promise "your backup is
encrypted." That is an operator responsibility and should be written down as one.

**VF — the decisive citation for the key-custody sub-choice, from OWASP's Cryptographic Storage
Cheat Sheet:** *"In simpler application architectures … **where the KEK and DEK cannot be stored
separately, there is limited value to this approach**, as an attacker is likely to be able to
obtain both of the keys at the same time."* **INF:** a `LEVER_SETTINGS_KEY` in the same
`EnvironmentFile` that already holds `LEVER_DATABASE_URL`, read by the process that decrypts, **is**
that case. It defeats a dump-only leak — which is `0001`'s own stated threat — and it must not be
described as protecting against server compromise. A real KMS or Vault is the only sub-choice that
moves the second boundary, and it costs a fifth direct dependency against `AGENTS.md`'s settled
four, plus a boot-time network dependency against "the server must run with no Postgres and no
SMTP configured".

**VF — the Go primitives are all stdlib and the right one already exists.** Go 1.27.5's
`crypto/cipher` has **`NewGCMWithRandomNonce`** (added Go 1.24; verified present at
`/usr/lib/golang/src/crypto/cipher/gcm.go:89`). It generates a random 96-bit nonce, **prepends**
it to the ciphertext, strips it on `Open`, and **panics if you pass a non-empty nonce** — so the
caller physically cannot reuse one. It also satisfies FIPS 140-only mode, where `NewGCM` and
`NewGCMWithTagSize` refuse to construct. Go's own doc states the ceiling: a key "MUST NOT be used
to encrypt more than **2^32 messages**", and the nonce "must be … **unique for all time**, for a
given key". **INF:** a per-**user** DEK makes that bound unreachable and makes the AAD trivially
meaningful, because the AAD *is* the user id — the cross-tenant boundary the card cares about.

**VF — AAD rules.** Bind the ciphertext to immutable, trusted data (`user_id`, the setting key, a
format version, the key version) and **length-prefix the components** so `"ab"+"c"` cannot collide
with `"a"+"bc"`. Do **not** put `updated_at` or `device_id` in it: `devices.name` is
user-supplied and `user_id` is `ON DELETE SET NULL`, so both are mutable by design and a
legitimate edit would make a row permanently undecryptable. Put `key_version` in the AAD — a
version column outside it is a downgrade path.

**VF — ASVS numbering: the brief's "V6 cryptography, V2 storage" is v4.0.3, and ADR 0005 already
cites v5.** The v5 chapters are 11 Cryptography, 12 Secure Communication, 13 Configuration,
14 Data Protection. The requirements that land on this card:

- **11.3.2 (Level 1)** — "only approved ciphers and modes such as **AES with GCM**". The floor, cleared for free by the stdlib.
- **11.3.4 (L3)** — nonces "are not used for more than one encryption key and data-element pair".
- **11.2.2 (L2)** — crypto agility, and "**it must also be possible to replace keys and passwords
  and re-encrypt data**". This is what makes rotation a design constraint rather than an aspiration.
- **13.3.1 (L2)** — a key vault; secrets not in source or build artifacts. **13.3.3 (L3)** — crypto
  inside an isolated security module.
- **12.3.1 (L2)** — TLS on all connections including databases (the `sslmode` gap above).
- **14.1.1 (L2)** — sensitive data "classified into protection levels"; note v5 **replaced an
  "encrypt at rest" requirement with a classification requirement**.
- **14.2.4 / 14.2.6** — controls over "how the data is to be logged", and returning only the
  minimum required sensitive data, masked unless the user specifically views it.

**VF — the `Device.String()` defence does not work here, and the repo already knows why.**
`internal/web/session.go`: *"**slog's JSON handler renders a struct attribute by its FIELDS, not
through its String method**, so a SessionID field on this type would be printed in plaintext by
`logger.Info("signed in", "human", human)` whatever String says."* `session_test.go` pins the leak
with a comment calling it "THE REALISTIC MISTAKE, AND IT IS A REAL ONE". Verified: lever uses
`slog.NewJSONHandler`. **INF — this is the highest-value implementation finding in the research:**
a settings struct carrying a decrypted value will print it in plaintext whatever its `String()`
says, so the only structurally safe design is `Human`'s — **the type carries identity only, and
the plaintext goes from a store method straight to a response writer**, never bound to a struct a
handler might log.

**VF — the safe logging pattern already exists and is better than the alternative.**
`Config.Safe()` is an explicit **allowlist** (secrets render `[set]`/`[unset]`), and its three
pinning tests run a **whole-buffer leak sweep** — `strings.Contains` over the entire rendered
output for the secret and for fragments of it — rather than checking fields.
`TestPairingClaimLogsNeitherTheCodeNorItsHash` runs that sweep on **every rejection path**, with a
comment explaining why: a test that `Fatalf`s unless a 201 came first "never runs on a rejection
path at all". **INF:** a settings card must write that sweep on every arm — 200, 400, 401, 403,
404, 409, 412, 413, 500.

**VF — one deliberate error-logging exception is a live risk for this card.**
`handlers_pairing.go` logs `"error", err` on a store failure, reasoned as safe because "a driver
message can carry a DSN fragment" and a DSN in the journal "is what makes a 500 diagnosable at
all". **INF:** that reasoning transfers **only** to driver messages. A pgx error from a settings
query can carry a **row value**, and that handler is the exact shape a settings handler will be
copied from. `store.go`'s `redactURLErr` is the in-tree precedent for scrubbing at the boundary.

**VF — no linter will catch any of this.** `.golangci.yml` uses `default: standard` plus 14 named
linters and **does not enable gosec**, so G404 (insecure RNG) and G407 (hardcoded IV) are
unenforced — despite the file's own header claiming the config covers "a secret logged". Verified
by reading the config. **INF:** the leak-sweep test is the only enforcement, and the header
comment is now known to overclaim.

**VF — the honest two-sentence guarantee, which the design should contain verbatim:**

> **What at-rest protection CAN guarantee:** a leak of the *storage layer* — a `pg_dump`, a
> snapshot, a WAL archive, a replica, a read-only role, a stolen cold disk — yields ciphertext and
> therefore yields nothing, **provided the decryption key is not also obtained**.
>
> **What it CANNOT guarantee:** anything about the **lever process**. An attacker who reads
> lever's memory, its environment (`systemctl show lever` prints `EnvironmentFile` contents — a
> surface `lever.service` documents itself), or its logs after a bug, obtains the plaintext.

**INF — redaction on read is not possible, and the tension resolves cleanly.** "Return it
identically" and "return a redacted form" are different functions; there is no third option
because the done-when is a *machine* pulling the value to act on it, not a human reading it in a
UI. The resolution is to separate *where the value is* from *who is asking*: it is encrypted while
not in use (heap page, WAL, dump, snapshot) and decrypted in lever's process for one authenticated
request. That is precisely what PostgreSQL 18.8 calls **client-side encryption** — "unencrypted
data never appears on the database server" — as opposed to pgcrypto, where "the data is decrypted
**on the server**".

**INF — two consequences the card should accept explicitly.** The plaintext passes through places
lever does not control: a Go heap allocation, a JSON response buffer, the DB leg (no `sslmode`
requirement), and the reverse proxy that terminates public TLS (ADR 0004 — which means the proxy
sees plaintext by construction). And there is **no client-side encryption in the E2EE sense**: the
device is not the key holder, lever is. If the owner ever wants the device to hold the key, that
is a much larger card.

**INF — the first key in the database brings the first rotation obligation.** A hash never has to
be rotated. A reversible value brings a key inventory, a key-state model, a re-wrap path, a
key-compromise runbook, and a "the key is gone, so the data is gone" failure mode — and lever has
no down migration, so that last one is permanent. `0005_devices_scope.sql` is the precedent for
how this repo records such an obligation: it names the lockout-with-no-repair-path explicitly.

### Q6. Where does it land in the seams?

**VF — the route shape that fits is `GET` + `PUT /v1/settings`.** It matches the card's own
wording, fits a new `routeSettings(r)` group of the exact form `routeDevices` already uses, and
needs **one** `routeScopes` key: `"/v1/settings": {auth.ScopeDevice}` — one key covers both verbs,
which is the key's documented semantics. A `{key}` path parameter would introduce the first param
route in `/v1` and force per-key authorization against a schema lever does not have.

**VF — a narrower scope CANNOT ship in this card. It is a lockout with no issuance path, verified
four ways:** every device holds exactly `lever:device` (`NOT NULL DEFAULT`, written by the claim);
`MintPairingCode(ctx, userID, deviceName)` has no scope parameter and no `pairing_scope` column
exists; `ScopeSet.Covers` is exact case-sensitive equality; and `scope_resolver.go` says the
consequence in the same words ADR 0005 uses — "a live lockout, invisible to the middleware's own
tests because those hand back a scope". A route declaring `{settings:read}` answers 403 to every
device that exists. **The widening recipe is already named:** a parameter on the mint and a column
on the codes table.

**VF — tenant isolation: the ownership predicate lives in the SQL.** The two in-tree precedents are
`deviceSQLCurrent` (filters by the caller's own id) and `revokeOwnedDeviceSQL`, whose comment is
the rule to copy: "THE OWNERSHIP PREDICATE IS THIS STATEMENT'S SECURITY BOUNDARY and it lives in
the SQL rather than in a Go check the next caller can forget." For settings the user id must be
derived from **`devices.user_id` of the authenticated device, in SQL, on every request** — never
from the request or the body. **INF:** the device→user lookup gives `devices.user_id` its first
production reader, which is the event that earns the index `0002` declined to add.

**VF — the degrade taxonomy a settings handler must follow, in order:** nil collaborator → **503**
as the *first statement*; no/failed auth → 401; scope mismatch → 403 with `WWW-Authenticate`
carrying the server's requirement; undeclared route requirement → 503; DB failure after auth →
**500**, because "never a 401, which would blame the device for our outage".

**VF — an unowned device (`devices.user_id IS NULL`) is a real supported state, not an outage.**
`0002` says NULL "means unowned, which is the state every device was in", and `MintPairingCode`'s
`""`-means-no-owner contract still fires for operator-run `mintpair`. **INF:** the honest status is
**403** — authenticated and correctly scoped, but the resource does not exist for this caller — and
the cheap way to get it is to make the store method's contract "no owner → zero rows → not-found"
so the handler branches once and the SQL never needs a special NULL case. Note no protected route
has ever answered 403; that arm has zero traffic today.

**VF — file placement, from the conventions rather than taste:** no new `internal/settings/`
package (nothing would consume it and the dependency rule has no slot for it); **`internal/store/store_settings.go`**
(`AGENTS.md` names that exact filename, and `store.go` says "settings sync adds its own"); methods
on `*PG` and **not** on the `Store` interface, so "`Disabled` gains no stub" and the server still
boots with no Postgres; **`internal/server/handlers_settings.go`** + test; a new `routeSettings`
in `routes.go` plus one `routeScopes` line plus a row in `TestRouterServesAllRegisteredGroups`;
and `buildSettings` in `cmd/lever` beside `buildDevices`.

**VF — file-size risk is real and narrow.** `cmd/lever/main.go` is **581 lines**; the settings
wiring plus a `Deps.Settings` field risks crossing 600, at which point `AGENTS.md` requires the
split **in the same commit**. `routes.go` (220), `scope_resolver.go` (138) and `respond.go` (154)
all have room.

**VF — the smallest honest website view is a metadata panel plus a reset, not a settings viewer.**
The template end to end is `internal/web/handlers_devices.go`: a seam interface declared in
`internal/web` returning web-owned types, an adapter mapping rows in `cmd/lever` (because `web` may
not import `store`), routes behind `RequireHumanSession` + CSRF, user id from `HumanFrom` only,
nil-collaborator 503 first. The reset's "not yours == already reset == same redirect"
enumeration defence is already written and pinned on the web side — reuse the contract. **INF:**
show last-push timestamp, current version, and a reset. Do **not** render the settings document
itself: that puts arbitrary user JSON into HTML, needs escaping discipline the tree has never
exercised, and the card says "inspect last-synced state or reset", not "browse settings".

**VF — there is no machine-readable contract anywhere in the tree.** Zero hits for
openapi/swagger/json-schema; `docs/` holds only `decisions/` and `research/`. The contract today is
three artifacts: README prose, the **tests as contract** (`TestCurrentDeviceCarriesExactlyThreeKeys`
asserts the key set precisely "because a struct cannot notice a key it has no field for"), and ADR
prose. **INF:** this card would be the first contract artifact, and the in-tree-faithful form is a
`docs/api-v1.md` documenting pairing + settings as-built **plus** the test-pinned key-set
assertions as the executable half — not an OpenAPI file, because nothing consumes one and the
settled four-dependency rule discourages a generator toolchain.

### Q7. Which tests prove the done-when?

Three layers, each mirroring an existing pin:

1. **Unit, router-level, no DB** — `handlers_settings_test.go` beside `handlers_devices_test.go`:
   a fake verifier authenticates two devices with *different* user ids, a fake collaborator records
   the user id it was handed, and the test asserts device A's request reaches the store with user
   id A and device B's with B, and that no path or body field can change it.
2. **Store integration (`//go:build integration`)** — the done-when's literal claim at the SQL
   level, mirroring `store_devices_integration_test.go` and the
   zero-rows-is-not-an-error convention.
3. **e2e (integration)** — `cmd/lever/settings_e2e_test.go` beside `devices_e2e_test.go`, the
   done-when as an executable sentence: device1 (user A) pushes, device2 (user A) pulls
   identically, device3 (user B) reads neither.

Plus the two this research adds that no existing pin covers: the **whole-buffer leak sweep on every
status arm** (Q5), and a **migration-count bump** in `migrations_test.go` (Q2).

### Q8. Corrections to the tree this research found

These are recorded so the next reader is not misled. None of them changes a decision; all of them
change a citation.

1. **The VS Code triad `user` / `machine` / `machine-overridable` is not VS Code's scope set.**
   Verified against `microsoft/vscode`'s `configurationRegistry.ts` on `main`: `ConfigurationScope`
   has **seven** members — `APPLICATION`, `MACHINE`, `APPLICATION_MACHINE`, `WINDOW`, `RESOURCE`,
   `LANGUAGE_OVERRIDABLE`, `MACHINE_OVERRIDABLE` — and **no `user`**. `user` is a
   `ConfigurationTarget` (a write destination), and the machine-relevant pair is
   `USER_LOCAL` / `USER_REMOTE`. The triad is cited in `docs/research/pairing-codes-device-login.md`
   and `0002_users_and_owner.sql`. **INF:** the *conclusion* — per-device scope is a first-class
   concept and `machine`/`machine-overridable` are excluded — survives intact and is independently
   confirmed by `getIgnoredSettings`. But a card that writes those three strings into a Go enum is
   inventing a two-value split (synced / not synced) and calling it three.
2. **VS Code device names are client-computed, not server-derived.** `pairing-codes-device-login.md`
   says "Server-derived default from OS + channel"; `computeCurrentMachineName` builds
   `"<embedder> - <Platform> (<nameShort>) #<n>"` locally and scans existing names on the client.
   The server stores what the client sent. The underlying claim holds; only the word "server" is wrong.
3. **`internal/auth/pairing.go` is 445 lines, not "past 600".** Two files claim it is over
   `AGENTS.md`'s breakpoint; `wc -l` says 445. Verified. **INF:** nobody should "fix" this by
   adding lines, and the stale claim is worth correcting in whichever file next touches it.
4. **`ARCHITECTURE.md`'s seams section does not mention settings sync** while `README.md:24`
   advertises it as feature 2 of 3 in build order. Verified by reading both.
5. **`.golangci.yml` overclaims.** Its header says the linter set covers "a secret logged"; gosec
   is not enabled. Verified.
6. **`device-management-list-and-revoke.md`'s F2 claims are stale.** "`devices.user_id` is NULL for
   every row because nothing populates `users`" was falsified by the front door: the claim writes
   it, and two production queries read it (`devicesForUserSQL`, `revokeOwnedDeviceSQL`).
7. **The RFC section numbers in the original dispatch were RFC 7231's.** 409 is RFC 9110 §15.5.10
   and 412 is §15.5.13; §9.2.2 is *Idempotent Methods*. Corrected throughout this report.
8. **The OWASP document named "Secrets Management Application Security Verification Requirements"
   could not be verified to exist.** Two targeted searches found no such project. **INF:** cite
   **ASVS v5.0.0 §13.3** instead, or a citation to a standard that does not exist will land in an
   ADR.

## Evidence

**Sources, by credibility tier.**

- *Official source code* (highest): `microsoft/vscode` on `main` —
  `configurationRegistry.ts` (`ConfigurationScope`, `parseScope`), `settingsMerge.ts`,
  `userDataSync.ts`, `userDataSyncStoreService.ts`, `userDataSyncMachines.ts`; `bitwarden/server`
  `SyncController.cs` / `SyncResponseModel.cs` / `UserDecryptionOptions.cs`. Go 1.27.5 stdlib read
  at `/usr/lib/golang/src/crypto/{cipher,aes,rand}`.
- *Normative specs*: RFC 9110 (§8.8.x, §9.2.2, §13.1–13.2, §15.5.10, §15.5.13), RFC 9111
  (§4.3–4.4), RFC 6585 §3, RFC 9457, `draft-ietf-httpapi-idempotency-key-header-09`; PostgreSQL 16
  docs (§5.5, §8.14, §9.16, §73.2, §13.3, §18.8); OWASP ASVS v5.0.0; NIST SP 800-57 Pt.1 Rev.5,
  SP 800-38D; OWASP Cryptographic Storage and Key Management cheat sheets.
- *Vendor docs*: Mozilla SyncStorage 1.5 (published spec) and 2.0 (**FINAL DRAFT**); Vault KV v2;
  1Password `op://` reference syntax; Doppler API + dynamic secrets; Infisical concepts + security;
  AWS SSM parameters; Tailscale machine names / API / device provisioning / trust credentials;
  Syncthing config + device ids; JetBrains Backup and Sync; Kubernetes API conventions.
- *Local*: every `internal/`, `cmd/`, `docs/decisions/`, migration and config file cited above, at
  the paths given.

**Measurements** were run on PostgreSQL 16.16 (`postgres:16-alpine`, container `lever-pg`) in a
scratch database created and dropped for the research. lever's own database was not written to and
the worktree was not modified. Every measurement in this report is reproducible from the statement
quoted beside it.

**Independent re-verification by the orchestrator** (not delegated): the `len(names) != 5`
assertion; `pairing.go` at 445 lines; `StatusConflict` in `handlers_pairing.go`; `StatusNotModified`
appearing only in `respond.go` and its test; the `session.go` comment and its pinning test;
`NewGCMWithRandomNonce` present in go1.27.5; gosec absent from `.golangci.yml`; `ARCHITECTURE.md`'s
seams section silent on settings; `README.md`'s feature list; and `ConfigurationScope`'s seven
members with no `user`, fetched from VS Code `main` and read at the enum and at `parseScope`.

## Unresolved contradictions

**1. The owner's secrets answer versus unanimous vendor practice.** The owner chose "secrets may
ride, stored server-side, protected at rest". All five surveyed secrets stores ship a *reference*
and keep the value elsewhere. Both positions are credible and neither is resolved by evidence:
lever is not a secrets manager, its settings are Archimedes' own configuration, and the card's
done-when requires byte-identical retrieval, which a reference scheme satisfies only if something
resolves the reference. **This goes to the owner as a design fork, not to more research.**

**2. At-rest encryption versus lever's four-dependency ceiling and boot-with-nothing invariant.**
Option B/C needs a key. A real KMS contradicts `AGENTS.md`'s settled dependency set and the
"must run with no Postgres and no SMTP configured" invariant; a local env key is the
KEK-and-DEK-on-one-machine case OWASP says has "limited value". Both readings of that tension are
defensible; the evidence does not pick.

**3. Whether this card fires ADR 0005's reopening condition.** Settings routes are self-scoped in
the device sense and owner-scoped in the data sense. The condition says "the first non-self-scoped
protected route". The tree does not settle which sense it meant, and the card should record its
reading rather than inherit ambiguity.

**4. 409 or 412 for a stale write.** RFC 9110 §15.5.10 explicitly contemplates versioning under
409, VS Code maps *both* 409 and 412 to "refetch", Firefox separates them by cause, and lever
already spends 409 on credential replay. Three coherent positions, no evidence ranking them.

## Gaps

**What research could not establish.**

- **lever's scale is unknown** — users × devices × settings size × write frequency. This single
  unknown decides whether a server-side merge base is affordable and whether a poll interval is
  viable. It is also the input to the payload size bound, which nothing in the tree decides.
- **The Archimedes client's shape is unknown** (card `tsk_bd76f5f9`, unbuilt): how many keys, how
  often written, whether a human is present when a conflict is detected, and whether the client can
  hold a diff. VS Code's answer to a conflict is "pause and ask"; a headless CLI may have no such
  exit, which would push the design toward server-side merge or per-key LWW rather than toward a
  client-owned merge.
- **VS Code's server is closed.** Everything about its sync store is read from the *client*; what
  the server does with `If-Match` is inferred from the client's expectations, not observed.
- **JetBrains' conflict rule and wire contract are unpublished.** The only conflict statement found
  is a 2022 vendor blog post, three years stale and about the pre-rename product. Chrome/Google
  Sync has no published protocol at all, and Bitwarden publishes no conflict rule.
- **Whether an intermediary can weaken strong ETags on lever's actual topology is unverified.**
  Asserted from secondary sources (nginx + on-the-fly gzip). lever deploys behind a proxy per ADR
  0004, so this must be checked against the real deployment before `If-Match` is relied on.
- **ASVS v5 numbering was verified against cornucopia.owasp.org and asvs.dev, not the canonical
  OWASP repository**, which was unreachable from the research box. Verify against
  `github.com/OWASP/ASVS` before an ADR cites a v5 section number. NIST SP 800-57 and 800-38D
  *subsection* numbers are likewise unverified — section titles were, bodies were not. Cite the Go
  doc comment for the 2³² bound rather than an unread subsection.
- **`git log --all -S"settings sync"` over non-markdown paths was not run to completion** (the
  unbounded pickaxe was killed at its deadline; a path-limited pass over `*.md` plus a per-rev
  `git ls-tree` filename sweep both completed and both are clean). Risk is low, but it is the one
  incomplete command in the research.
- **No third-party crypto library was evaluated** (age, sops, sealed-secrets, a Go envelope
  package, Vault's client). Out of scope for a read-only pass, and the dependency rule makes any
  of them a board decision rather than a code decision.

**The next step.** Two forks are owner decisions and research cannot close either — the synced vs
machine-local boundary, and what "protected at rest" is allowed to cost given lever's dependency
and boot invariants. This session takes both through the design path next; the design doc it
writes is what a planning session reads. Start planning **from the schema fork**, because it is
the one `migrations.Down` makes irreversible: `users` is empty today, so every shape decision is
free now and none is reversible later.