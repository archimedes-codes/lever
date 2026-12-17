# Angle 3 — E2EE sync and SERVER-SIDE garbage: tombstones, deletion, retention

Research for the question: **does lever's tombstone-inside-the-payload convention need server-side
help, or is "the server cannot know a row is garbage" a hard property to respect rather than
engineer around?**

Sources are primary where the primary exists: Mozilla Bugzilla threads, the `syncstorage-rs`
source and config, the SyncStorage 1.5 protocol spec, the Matrix client-server spec, Synapse
source and config docs, the Nextcloud E2EE RFC, Atuin's own docs and forum, and the Couchbase
Sync Gateway tombstone docs (the closest thing to a *specification* of the offline-client hazard).
Secondary sources are labelled as such.

---

## 0. The short answer, up front

**Nobody in this space has a server rule that says "purge tombstones older than X" and ships it as
the default.** That is not an oversight in the research; it is the shape of the answer. What
actually ships is three different things, and they are worth naming because they are three
*different* mechanisms and only two of them have anything to do with tombstones:

1. **Count/byte quotas** that refuse *writes* when a corpus is too big (Firefox Sync's Spanner
   quota, Synapse's OTK cap, Nextcloud's per-user quota). Bounds storage, never touches existing
   rows, no offline-client hazard because nothing is removed.
2. **Age-based reclamation of things that are NOT the ciphertext** — client-asserted TTLs
   (Firefox), staleness of *devices* (Synapse), access-recency of *media* (Synapse), age of
   *unredacted* copies (Synapse), age of *tombstone metadata* (Couchbase Sync Gateway, where the
   body is already gone). Every one of these is either client-declared or reclaims metadata only.
3. **Client-driven reclamation** — the client re-uploads the plaintext fact ("this is a tombstone")
   so the server can prune without reading ciphertext. Proposed twice at Firefox, never landed.

The one product that does ship a server-side "the ciphertext is gone" rule for a replicated record
is Couchbase Sync Gateway, and its own docs give the rule as a formula: **purge interval must be
≥ the longest a client stays offline**, and their default (3 days) is documented as actively
dangerous. That is the offline-client hazard, stated as vendor documentation rather than inferred.

**For lever specifically**, the finding that changes the shape of the decision is in
`internal/store/store_sync_manifest.go:104`: `maxSyncManifestRows = 5000` is a **truncation, not a
limit**, and `syncRecordsRemainSQL` is deliberately an `EXISTS` rather than a `COUNT` *because the
codebase already decided scanning the user's corpus to answer a size question is the wrong trade*.
A per-user row quota would need either that expensive COUNT or a maintained counter — a new column
or table. A byte quota is worse still, because `sync_records` has no `payload_size` column and the
payload lives in TOAST.

---

## 1. Firefox Sync — the tombstone convention's origin, and what its server does with it

lever's convention comes from `_createTombstone(id)` in
`services/sync/modules/engines.sys.mjs` (mozilla-central / mozilla-firefox GitHub mirror,
`main`): it builds a record with `tombstone.deleted = true` and nothing else. That flag lives
**inside the encrypted payload**. Confirmed.

### 1.1 Two historical, *server-side* tombstone designs — both rejected

**Bug 741694** "Store deleted item tombstones in the database" (rfkelly, 14 years ago,
RESOLVED WONTFIX/VERIFIED) proposed putting the tombstone *on the server*, outside the payload:

```sql
UPDATE bso SET modified=:storage_time, payload=NULL, payload_size=0
WHERE userid=… AND collection=… AND id=… AND payload IS NOT NULL
```

i.e. a `deleted`-equivalent expressed as a NULL payload the server *can* see. Atoll's review
(attachment 611721) is the single most useful comment in this whole research area, because it
derives the offline hazard from first principles:

> "If we prune deleted rows automatically after N days, then clients that haven't synced in N+1
> days will miss the DELETE operation."
> "If we set the ttl of deleted rows to N = 1 + SELECT MAX(ttl) FROM clients, then clients that
> haven't synced in N+1 days will miss the DELETE operation, **and will sync again from scratch
> anyways**."
> "If we enforce a maximum ttl for clients rows without regard for what the client thinks … then we
> can safely use MAX(ttl) for pruning **while ensuring that tombstones reach all active clients**."

That is the whole problem in three lines: a server-enforced deletion horizon is only safe if the
server also *controls the maximum lifetime any client may declare*, because otherwise a client's
own TTL claim is an unbounded promise about how long it might be offline. Note also rfkelly's
follow-up: TTL-pruning breaks collection `last-modified` ("the last-modified time of the collection
moves backwards… Yuck"), which is precisely why lever's per-user monotonic `version` sequence in
`sync_record_versions` is the better shape — lever has no such coupling.

**Bug 1422420** "Discuss how to store history tombstones on the server" (Lina Butler, 9 years ago,
WONTFIX) is the *client-side* mirror image and lands on the same verdict. KitCAM's framing:

> "This can result in Firefox uploading thousands of tombstone records when history is cleared…
> I thought it might be helpful to extend `POST /storage/{collection}` to support 'update only if
> exists'… So 'update only if exists' likely won't help us here, and we'll want to record all
> tombstones, anyway. Maybe we should use a lower TTL for tombstones… **or, if garbage-collecting
> the TTLed tombstones would create more load on the server, just leave them be.**"

Ryan Kelly:

> "I can't think of a sensible way to expose this in the protocol without it feeling like a really
> bolted-on special case. I'm leaning towards **just leaving it as-is and eating the potential
> storage and traffic costs** if we don't have anything that's a compellingly better alternative."

Richard Newman: "This is definitely verging into the **'there is no good solution possible'** part
of the problem."

### 1.2 The cost became real: gigabytes, and the quota answer (Bug 1422420 comment 3–4)

JR Conlin, 6 years ago — this is the strongest evidence that the accumulation is not theoretical:

> "This problem may become more significant with Durable Sync. Every time an item is deleted, a
> tombstone is created. **We have several users who have acquired several GB of tombstones which
> impact cost of providing service as well as approach the hard limit for how much data we can
> store for a given user.**"
> "To that end, **we are investigating enforcing quotas.** Some discussion has been made in various
> channels about **adding a server readable flag to indicate a record as a tombstone**, with some
> quantity of tombstones guaranteed to persist. Older tombstones that are beyond that limit would be
> dropped by the server."
> His three asks: (1) the minimum number of tombstones that must survive; (2) whether clients can
> re-flag tombstones they read, so the server can clean history; (3) a universal per-user TTL.

Lina Butler's reply answers (2) in a way that is directly relevant to lever:

> "clients generally **don't persist Sync tombstones in their local databases**. They would need to
> read the *entire* collection from the server, **decrypt every record**, and reupload the ones with
> `deleted: true`." — and even then, "We would have to make sure only one client does this… we don't
> want every client with locally cached tombstones reuploading them all, over and over."

On (1): "I don't think there's a clear-cut number that will work for every case… how tricky would it
be to evict old tombstones based on a combination on time and total collection size?"
On (3), the per-user TTL, she names the exact cost:

> "It's basically what happens now — the longer you're not syncing, the more likely a node
> reassignment will happen… **The risk here is that folks using Sync as a backup would lose their
> data** signing back in, even if they remember their password."

**The answer Mozilla actually reached is quota, not tombstone GC.** And the quota it built does not
look at payloads.

### 1.3 What ships: quota, batch limits, and a TTL the CLIENT sets

From `syncstorage-settings/src/lib.rs` (mozilla-services/syncstorage-rs, `master`):

```rust
// Current limit of 2.5 MB
static DEFAULT_MAX_POST_BYTES: u32 = (2.5 * MEGABYTE as f32) as u32;
static DEFAULT_MAX_POST_RECORDS: u32 = 100;
static DEFAULT_MAX_RECORD_PAYLOAD_BYTES: u32 = (2.5 * MEGABYTE as f32) as u32;
static DEFAULT_MAX_REQUEST_BYTES: u32 = DEFAULT_MAX_POST_BYTES + 4 * KILOBYTE;
static DEFAULT_MAX_TOTAL_BYTES: u32 = 100 * DEFAULT_MAX_POST_BYTES;
pub static DEFAULT_MAX_TOTAL_RECORDS: u32 = 100 * DEFAULT_MAX_POST_RECORDS;
// Hard spanner limit is 4GB per split (items under a unique index).
static DEFAULT_MAX_QUOTA_LIMIT: u64 = (2 * GIGABYTE) as u64;
```

with `pub enable_quota: bool` and `pub enforce_quota: bool` both **defaulting to `false`**, both
documented as "Spanner-only; force-disabled on other backends".

SyncStorage API v1.5 spec (moz-services-docs.readthedocs.io) gives the client-visible half:

- `GET /info/quota` — "Returns a two-item list giving the user's current usage and quota (in KB).
  **The second item will be null if the server does not enforce quotas.**"
- `GET /info/collection_counts` — items per collection.
- `X-Weave-Quota-Remaining` — "may be returned in response to **write** requests, indicating the
  amount of storage space remaining for the user (in KB)."
- `400 Bad Request` / response code **14** — "the user has exceeded their storage quota."

The quota counts **payload bytes and record counts the server can measure without decrypting** —
`payload` and `payload_size` columns. There is no `deleted`, no `kind`, no tombstone-awareness
anywhere in the quota path. Bug 1657536 ("Store the fact a record is a tombstone in the plaintext
part of the payload", still **ASSIGNED**, 6 years open) is the proposal to change that, and markh's
description is the honest version of the trade lever already made:

> "We can already deduce it with a high degree of reliability **simply by looking at the size of the
> record**, so to help the server team avoid deducing, let's just have the `deleted` flag in the
> plain-text. **We can also keep it in the encrypted payload, at least for the next few years.**"

and the reason it has not landed (comment 6):

> "Doing this in app-services in a **non-hacky way is tricker than I expected**, so we agreed to
> deprioritize that."

Plus rfkelly's compatibility gate (comment 2): "We'll need to confirm that both Python and Rust sync
servers gracefully handle this value before landing this."

**Note the leak this buys.** A plaintext `deleted` flag is exactly the "indexable client-visible
marker" lever's `docs/api-v1.md` refuses: "an indexable client-visible marker would be a marker the
operator could query over — the exact leak E2EE exists to prevent." Firefox's server already can
count your tombstones. lever's server cannot. That is a deliberate divergence, not a gap.

### 1.4 The only age-based server rule Firefox ships, and who runs it

- **`ttl` is a CLIENT-supplied field.** Spec: "The number of seconds to keep this record. After that
  time this item will no longer be returned in response to any request, and **it may be pruned from
  the database**. If not specified or null, the record will not expire. This field may be set on
  write, but is not returned by the server." Firefox's history engine sets ~60 days.
  **This is the client declaring its own offline horizon to the server** — Atoll's
  `N = 1 + MAX(ttl)` rule, implemented as a client habit rather than a server check.
- **Pruning is an external script, not the server.** `tools/spanner/purge_ttl.py` deletes expired
  rows from `bsos` and `batches`; the Python `purge_ttl` script ran `DELETE FROM … WHERE ttl < …` in
  batches of 1000. It runs as a Kubernetes CronJob. Bug 1626707 records the Rust version timing out
  at 3600 s on a production table; Bug 1223226 is literally titled "Investigate improvements to
  purge_ttl backend sync daemon" and notes "Sync databases tend get overwhelmed after accruing a
  certain number of records by the TTL expiration job." Commit `a4ede2f` stops publishing separate
  Docker purge-script images and notes the script "Runs as a regularly scheduled job (e.g. a cron
  job) in PostgreSQL ('enterprise') deployments."
- **Bulk reclamation is a product decision, not a GC.** MozillaWiki
  `Services/Sync/Server/Hibernation`: "Users who stop using the service for an extended period of
  time should not continue to consume resources… Other services (most notably Yahoo Mail) actually
  delete user data. **As Sync is not considered to be a backup service, the canonical data source
  is the client, and an empty server triggers a full upload on next sync.**" The plan: find users
  idle for N days, clear the node assignment, `delete from wbo where username = uid`, optionally
  email the user. Note the licence this requires — "this is not a backup service, and inactivity
  will result in the server-side data cache being purged" — and note that **it is a per-USER wipe,
  not a per-record one**, which is why it is safe: the client's recovery is a full re-upload, not a
  delta.

### 1.5 The self-hosted reference implementation, for completeness

porelli's `firefox-sync` admin UI (secondary, but an actual maintenance runbook) splits storage into
**live / expired / orphaned / stale batches**, where *expired* is defined as "items past their time
to live, which the Sync server no longer returns". Its purge deletes orphans, then
`DELETE FROM bso WHERE ttl < now LIMIT 1000` in a loop, then stale batches — and it refuses to run
automatically if "the deleted accounts… are more than half of the accounts using Sync". Retention
table: "replaced keys, deleted accounts, expired items — until purged, or a day with
`ADMIN_PURGE=1`". Note the shape: **the purge is keyed on the client's TTL and on account
lifecycle, never on "this record is deleted."**

### 1.6 The client-side escape hatch, which is the interesting part

Firefox's answer to "the server holds garbage I cannot ask it to remove" is **burn it down**:
`_freshStart()` in `services/sync/modules/service.sys.mjs` does `resetClient()` → `wipeServer()` →
upload a new `meta/global` → `generateNewSymmetricKeys()`. From MDN's Sync code snippets:

```js
// Clients always wipe the server when they generate new keys.
Weave.Service._freshStart();
```

and from `sync15/client/state.rs` (mozilla application-services), the same shape in Rust:
"If the server doesn't have a `crypto/keys`, start over and reupload our `meta/global` and
`crypto/keys`" → `CollectionKeys::new_random()`. Plus `GlobalState::engine_meta()` returning
`ErrorKind::ClientUpgradeRequired` when the server's engine version is newer than the client's — the
"you are too old, re-sync from scratch" signal.

**This is the pattern lever should copy, and it is the answer to "what breaks when a client is
offline across the boundary."** You do not make the server delete tombstones; you give the client a
way to declare "my view is worthless, wipe and re-push." Firefox needs it for key rotation; lever
would need it for tombstone compaction, and lever already has the mechanism's twin in
`sync_record_versions` — bumping/replacing the per-user sequence and wiping is expressible without
a schema change.

---

## 2. Matrix / Element (Olm, Megolm) — the closest structural analog, and the most instructive

Matrix is the closest analog to lever in one specific respect: **the homeserver stores only
ciphertext (event content, device keys) yet must bound storage.** What it does about it is a
catalogue of *four different bounds*, none of which is "delete undecryptable state."

### 2.1 Bound #1 — a COUNT quota on the ciphertext-adjacent rows, enforced with a 400

`synapse/handlers/e2e_keys.py` (element-hq/synapse, `develop`):

```python
# The maximum number of one-time keys, per algorithm, to keep for a device. Uploads
# which would exceed it are rejected, which protects against clients that keep
# uploading keys they will never be able to use.
#
# The spec allows clients to discard their oldest private one-time keys once they hold
# too many, and both libolm (at 100 keys) and vodozemac (at 5000) do, so keys beyond
# that bound could never be used anyway. The limit sits comfortably above the 50 keys
# clients built on the matrix-rust-sdk aim to keep on the server, and well below
# vodozemac's private key bound, so we never reject an upload from a well-behaved
# client nor hold a key the client has already discarded.
MAX_ONE_TIME_KEYS_PER_ALGORITHM_PER_DEVICE = 500
```

enforced in the upload path:

```python
total = counts.get(algorithm, 0) + new_count
if total > MAX_ONE_TIME_KEYS_PER_ALGORITHM_PER_DEVICE:
    raise SynapseError(400, "Uploading %i more %s one-time keys would leave the device "
                     "holding %i, over the limit of %i" % (…), Codes.TOO_LARGE)
```

Landed in Synapse v1.167.x as #20162. **Read that comment carefully — it is the design rule for a
server-side count bound on E2EE state**: the limit is chosen *from the client library's own private
key budget* so that the server never rejects a well-behaved client and never holds a key the client
has already thrown away. That is a count bound derived from a documented client-side invariant. It
is also a **per-(user, device, algorithm)** bound, not a per-user one.

### 2.2 Bound #2 — a one-off GC for state the CLIENT already discarded

The same file registers a scheduled action:

```python
self._task_scheduler.register_action(self._delete_old_one_time_keys_task, "delete_old_otks")
```

whose docstring is the honest description of a bounded-server problem:

> "Scheduler task to delete old one time keys. Until Synapse 1.119, Synapse used to issue
> one-time-keys in a random order, leading to the possibility that it could still have old OTKs that
> the client has dropped. This task is **scheduled exactly once** by a database schema delta file,
> and it clears out old one-time-keys that look like they came from libolm."

The store-side query only considers keys with 6-character key IDs — "These keys were likely made by
libolm rather than Vodozemac; libolm only kept 100 private OTKs, so was far more vulnerable than
Vodozemac to throwing away keys prematurely."

**Note the mechanism: the server reclaims only what it can prove the client has abandoned, using a
client-version heuristic, exactly once, as a migration.** Not a standing policy.

### 2.3 And then the desync happened anyway — the hazard, documented

This is the clearest primary-source statement of the offline-client hazard in the E2EE world, and
it is a *bug report from the field*, not a theory:

- **element-meta#2356**, "Clients may throw away one-time keys which are still published on the
  server": "there is **no API to tell the server to also delete these OTKs**, meaning things will
  desync." Vodozemac sets `MAX_ONE_TIME_KEYS: usize = 100 * PUBLIC_MAX_ONE_TIME_KEYS` (= 5,000) and
  "if this number is reached, the client *will delete OTKs*."
- **element-meta#2406**, the epic "One-Time Keys can desync between client and server causing UTDs"
  — the same failure, elevated.
- **matrix-js-sdk#5501**: crypto-wasm ≥ 18.5.0 asserts an OTK count of zero on every sync,
  "republishing 50 OTKs per sync and breaking new Olm sessions". The impact write-up ends:
  "**Server-side, `e2e_one_time_keys_json` grows to tens of thousands of rows per device.**"

So Matrix's server-side garbage under E2EE went unbounded for years because the *client* was the
party that forgot, and there is no protocol verb for the client to say "delete mine". The
mitigation that shipped is the count bound (§2.1), which caps the damage without resolving the
desync. **That is the shape of the safe answer: bound the rate, don't reclaim the past.**

### 2.4 Bound #3 — age-based reclamation of *metadata*, never of the deletion record

Synapse config docs (`docs/usage/configuration/config_documentation.md`):

| Setting | Default | What it reclaims |
|---|---|---|
| `delete_stale_devices_after` | `null` — "**devices are never pruned**" | a daily background task logs out and deletes any device not accessed for that long. Synapse's `_delete_stale_devices` does it via `get_local_devices_not_accessed_since`. |
| `redaction_retention_period` | `7d` | "How long to keep redacted events **in unredacted form** in the database. After this period redacted events get replaced with their redacted form in the DB." Checked every 5 min. |
| `media_retention.local_media_lifetime` / `.remote_media_lifetime` | unset | media not *accessed* in that time is purged; "If the media has never been accessed, the media's creation time is used instead." |

Two things to take from this:

- **`delete_stale_devices_after` defaults to never.** Synapse ships *no* automatic device GC. The
  closest thing to "purge unused client-side state on a timer" is off by default, and the note that
  "This task will always run on the main process, regardless of `run_background_tasks_on`" tells you
  it was never meant to be a scale mechanism.
- **`redaction_retention_period` is the pattern that maps onto lever most cleanly.** Matrix *cannot*
  delete a redacted event — the event graph and its signatures depend on it (room versions 1–6 spec
  list the keys that survive a redaction: `event_id`, `type`, `room_id`, `sender`, `state_key`,
  `hashes`, `signatures`, `depth`, `prev_events`, `auth_events`, `origin`, `origin_server_ts`).
  So the server keeps the row forever and reclaims only the *body*, after 7 days, on a schedule.
  **A tombstone row in lever is the same object: the row's identity is load-bearing (it is what the
  version-ordered pull and the tombstone itself depend on), and only the payload is junk.** The
  Matrix answer is therefore "shrink the payload, keep the row", not "drop the row".

Matrix's `m.room.tombstone` is a *different* thing and should not be confused with this: it is a
room-upgrade marker (MSC 1501), not a deletion record.

### 2.5 Bound #4 — the spec has a resource-limit error and does not use it for storage

The client-server spec defines `M_RESOURCE_LIMIT_EXCEEDED`:

> "The request cannot be completed because the homeserver has reached a resource limit imposed on it.
> For example, a homeserver held in a shared hosting environment may reach a resource limit if it
> starts using too much memory or disk space. The error MUST have an `admin_contact` field…
> Typically, this error will appear on routes which attempt to modify state (e.g.: sending messages,
> account data, etc) and not routes which only read state."

That is a **per-homeserver** resource limit surfaced to the client with an escalation path — a
quota-shaped error code that exists in the spec. It is not a per-user storage quota, and there is
none in the spec. The spec's only storage-adjacent mandates are the OTK rules ("Servers must ensure
that each one-time key is only claimed once: a homeserver should discard the one time key once it
has been given to another user") and the guidance that a device with too many private keys "may
discard keys starting with the oldest" — i.e. **the spec delegates the bound to the client and asks
the server to consume-on-use.**

Matrix's answer to GDPR erasure is also instructive and non-cryptographic: `erase: true` on
deactivate means "any users (or servers) which join the room after the erasure request are served
redacted copies… No redactions are sent and the erasure request is not shared over federation, so
other servers might still serve unredacted copies." Plus the Synapse Purge History admin API, whose
own docs concede "By default, events sent by local users are not deleted, **as they may represent
the only copies of this content**" — and issue #1621's finding that purge "won't delete local events
from the db, but will remove lots of the meta data about them."

---

## 3. Nextcloud E2EE — the design that *refuses* server-side garbage handling

Nextcloud's E2EE RFC (`nextcloud/end_to_end_encryption_rfc`, v2.1, `master`) is the most explicit
statement in this research of "the server cannot read content, therefore the server loses features",
and it does it in a list:

> "Since the data is not accessible to the server and to simplify the implementation, **losing the
> following features is accepted**: Server-side trash bin · Server-side versioning · Server-side
> search · Server-side previews · Sharing to groups · Sharing at the level of individual files ·
> Sharing of subfolders of an encrypted folder · Scanning with files_antivirus."

**That list is the answer to "does the tombstone convention need server-side help" from the product
that faced it head-on: Nextcloud's position is that under E2EE you *give up* the server-side
deletion machinery, and the client's own document carries the deletion.**

### 3.1 How deletion works under Nextcloud E2EE — a tombstone in the encrypted metadata

Same RFC. The encrypted folder metadata carries a `deleted` boolean:

| Key | Type | Description |
|---|---|---|
| `deleted` | boolean | **yes** | `true` if the topmost encrypted folder was deleted. |

Procedure "Delete topmost encrypted folder": *"Set `deleted` to `true` and **empty the files and
folders array**, then delete the folder via WebDAV."* And the detection procedure — which is the
anti-resurrection rule:

> **Detecting a deleted encrypted folder**
> Preconditions: the WebDAV endpoint does not list a known encrypted folder anymore.
> Steps: 1. Get the metadata. 2. Verify and decrypt it. 3. Check that `deleted` is set to `true`.
> Postconditions: the client accepts the deletion as a regular folder deletion and deletes the
> locally synced content.
> **Failure handling: If the metadata is missing, cannot be verified, or `deleted` is not set to
> `true`, the client MUST display a warning that the folder was MALICIOUSLY DELETED and MUST REFUSE
> to delete the locally synced content.**

Read that failure handling twice. Nextcloud treats a *server-side* deletion without a
client-verifiable tombstone as an **attack**, not as garbage collection. A server that removes rows
silently is, under this design, indistinguishable from an adversary. That is the strongest possible
argument for respecting the hard property rather than engineering around it: **the convention's
value is partly that absence is not a deletion.**

The same RFC also mandates that the metadata `keyChecksums` history "MUST NOT be removed" — an
append-only ledger the server is forbidden from pruning, for the same reason lever's
`sync_record_versions` sequence must not be pruned.

### 3.2 What Nextcloud's *non*-E2EE retention does — and why it does not transfer

Nextcloud's general retention is well-developed and all of it is metadata- or path-based:

- `trashbin_retention_obligation`: `auto` = "keep deleted files for at least 30 days; **remove
  sooner if the user is running low on quota**"; or `D1, D2` = keep at least D1, guarantee deletion
  after D2; or `disabled` = "never automatically empty the trash bin", which for GDPR "means deleted
  files are retained indefinitely — avoid it".
- "If the user quota limit is exceeded due to deleted files in the trash bin, **retention settings
  will be ignored and files will be cleaned up until the quota requirements are met.**"
- `files_versions` expires old versions on a 30-minute background job, including versions "whose
  original files no longer exist".
- `occ trashbin:expire` / `trashbin:cleanup`; the Files Retention app deletes by *tag* and age.

**Every one of these keys on something the server can see: the path, the file id, the tag, the
mtime, the byte total against a quota.** None keys on content. And Nextcloud's own issue #67461
shows the failure mode when the server's *metadata* view of a file goes stale: version files "stay
in his home for good" because "nothing removes them" when the file disappears outside Nextcloud.

The transferable rule: **Nextcloud bounds storage with a per-user quota plus age rules over
server-visible metadata, and it never tries to reason about content.** That is exactly lever's
situation and exactly lever's option B.

---

## 4. Proton and Atuin

### 4.1 Proton — server-side *structure* the client cannot read, server-side *retention* by user-visible state

Proton Drive's model, from `proton.me/blog/protondrive-security` and
`proton.me/blog/drive-cryptography-update`:

> "Each file and folder in Proton Drive is described by two entities: 1. **a node** — this keeps
> track of the entry's metadata (for example, type, size, creation, and modification time) and its
> attributes 2. **a link** — this identifies the entry's position in the folder tree."
> "The contents are then chunked into *blocks*. The node contains cryptographic material which is
> used to encrypt the blocks… the *node key* (a locked PGP secret key) and a *content key packet*."

So Proton keeps a **server-side node/link graph whose attributes are readable** (type, size, times)
while the *blocks* and the *keys* are not. That is a deliberate middle position: the server can
traverse, bound, and garbage-collect the graph; it cannot read the payloads. It is a different
architecture from lever's — lever has one flat `(user_id, record_id) → payload` with no node/link
split and no readable attributes.

On deletion and retention, Proton's position is **user-visible state plus plan-tiered retention**,
not content reasoning:

- Proton Drive privacy policy: "Note, if you trash a file, it is **not actually deleted until you
  permanently delete it from trash**. Furthermore, if Proton Drive's file versioning feature is
  activated, overwriting a file will not delete the previous version, which will remain available
  until it is permanently deleted by the user."
- Version history: "If you're on a Free plan, Proton Drive will store older versions of files for up
  to seven days. If you're on a Proton Unlimited… you can access versions of your files that are up
  to 10 years old." (Secondary sources add that trash counts toward quota.)
- Backups: "Backups are kept for up to 30 days… We cannot decrypt any user encrypted content on
  either the production servers or in the backups."
- Proton Mail **message expiration** is a *sender-set* property: "Message expiration is available
  when you send end-to-end encrypted messages… By default, emails sent from your Proton Mail account
  don't expire." And: "once the email expires, **the encrypted message and attachments within it
  will be deleted**. However, the email containing the link to the encrypted message can't be
  deleted as it resides outside of Proton Mail's infrastructure."

The last one is worth noting as a shape: **the sender declares an expiry, the server honours it
without reading, and the *pointer* outside Proton's infrastructure survives.** It is Proton Mail's
version of Firefox's client-set `ttl` — the horizon is declared by the party that knows how long it
might be offline, and enforced by a party that cannot read what it is deleting.

**On the search angle ADR 0007 already cites**, Proton's engineering post
(`proton.me/blog/engineering-message-content-search`) is the primary source for the quoted verdict
and adds the mechanism: messages are fetched, decrypted locally, cleaned of HTML, and the *plaintext
plus an index* is built client-side. Nothing there about server garbage.

**Gap:** I found no primary Proton source on server-side garbage collection or tombstone handling
under E2EE. What exists is user-visible trash + plan-tiered version retention + a sender-declared
expiry. That is consistent with the thesis (retention is a *policy* over server-visible state, never
content reasoning) but it is absence-of-evidence, not evidence-of-absence. Label it as a gap.

### 4.2 Atuin — the purest "append-only encrypted log" and the most honest admission of unboundedness

Atuin is structurally the closest to lever: an encrypted, **append-only record store** synced to a
server that "does not decrypt the record body". Deletion is a record type:

```rust
pub enum HistoryRecord {
    Create(History),   // Create a history record
    Delete(HistoryId), // Delete a history record, identified by ID
}
```

(`atuin-client/src/history/store.rs`). Atuin's own docs then say, in the voice of someone who has
lived with the consequence:

> "Atuin sync works by **recording every action (including deletions) as encrypted records. Deleting
> 100,000 entries locally creates 100,000 delete records that still need to sync.** When your other
> machines pull those records, they process every single one, and **your database still contains the
> overhead of all that history.**"

And on the forum, asked whether `records.db` can be trimmed:

> "I think that's probably best for now. **We don't have anything for trimming the record store.**
> Running deletions will **always increase the size of records** — it needs to record that fact that
> xyz was deleted, so that it can be synced with all current + future machines."

That is a product team accepting unbounded ciphertext rows and bounding them **only by a per-record
size limit**:

```rust
// crates/atuin-server/src/settings.rs
.set_default("max_record_size", 1024 * 1024 * 1024)? // pretty chonky
```

with the enforcement rule "If any record in the request is too large, the whole request returns
`400 Bad Request`" and `max_history_length` alongside it. **No per-user quota. No retention sweep.
No tombstone GC. The only bound is a per-record byte cap, defaulted to 1 GiB and effectively
non-binding.** The escape hatches Atuin offers are all destructive and all user-initiated:
`atuin account delete` ("removes your account and all synchronized history from the server"),
`atuin store purge` (local only, "permanently deletes the records it can't decrypt").

Note also the compatibility scar, which is a warning for lever: Atuin's `delete` used to "scramble
the command and set `deleted_at`, so that sync v1 could propagate the deletion"; sync v2 "propagates
deletions through the record store instead (`HistoryRecord::Delete`)", and "`deleted_at` is still
read **to keep tombstones from older versions working**." Two tombstone conventions coexisting in
one store, forever, because a client might be old.

**Atuin is the precedent for lever's option B, in its pure form, with the cost written down.**

---

## 5. Jami / Berty / IPFS — briefly, because the answer is "no server, no garbage"

- **Jami (swarm)**: "A *swarm* is defined by… **No central authority. Can not rely on any server.**
  … **Storage is handled by each device.**" And the decisive sentence: "**History can not be
  deleted. To delete a conversation, the device has to leave the conversation and create another
  one.**" Jami's forum confirms the resurrection consequence: "If you do not want the conversation,
  delete it on one device, it will sync with your devices. **However this will not remove the
  conversation from other participants devices. If you join it back later, it will sync again.**"
  Jami therefore has no server-side garbage question at all — it has a *device-side* one, and their
  answer is per-device auto-download size limits, not GC.
- **Berty**: Wesh protocol over IPFS/libp2p. "The current Berty Messenger implementation is not
  using the Berty Protocol yet, but **OrbitDB directly. Which means the encryption is not safe**"
  (their own words, on their own docs site). Berty's project is effectively dormant. Nothing
  citable on GC. **Treat as no evidence.**
- **IPFS**: the general model is "IPFS nodes treat the data they store like a **cache**, meaning
  that there is no guarantee that the data will continue to be stored", with pinning as the opt-out
  and GC as opt-*in* (`--enable-gc`, `Datastore.GCPeriod` 1 h, `StorageGCWatermark` 90% of
  `StorageMax`; provider records expire after 48 h). **Deletion is not a verb; unpinning is, and
  even that only makes a block eligible on one node.** Immutable content means the only "garbage"
  is unreferenced blocks, and the reclaim trigger is a local policy, not a protocol.

The lesson from this group is narrow but real: **when there is no server, the deletion problem
becomes a per-device storage problem, and the accepted answer is a size limit rather than a GC.**

---

## 6. Is there ANY established pattern for bounding storage without reading content?

Yes — four, and they are all variants of two ideas.

### Pattern A — a COUNT or BYTE bound on writes, chosen from a documented client invariant

| Product | Bound | Enforcement | Chosen from |
|---|---|---|---|
| Firefox Sync | 2 GB per user (`DEFAULT_MAX_QUOTA_LIMIT`), per-collection overrides | `400` / code 14, only when `enforce_quota = true`; **default false**, Spanner-only | "Hard spanner limit is 4GB per split… This gives us more than a bit of wiggle room" |
| Firefox Sync | 2.5 MB / record, 100 / request, 250 MB / batch | `413` (size), `400` code 17 (count) | protocol limits + Spanner commit budget |
| Matrix/Synapse | 500 OTKs per (user, device, algorithm) | `400` `Codes.TOO_LARGE` | libolm 100 / vodozemac 5,000 private-key budgets, rust-sdk's 50 |
| Atuin | `max_record_size` per record | `400` | nothing — default 1 GiB, "pretty chonky" |
| Nextcloud | per-user quota, trash/bin/versions age rules | background job + quota pressure | filesystem paths, tags, mtimes — never content |

**This is the pattern with no offline-client hazard**, because it removes nothing. It is also the
only one any of these products ships as the primary bound. Note the two things Synapse did right
that a lever quota should copy: *derive the number from a client-side invariant you can point at*,
and *reject the write, don't reclaim the past*.

### Pattern B — reclaim only what is NOT the payload

- **Synapse `redaction_retention_period` (7 d)**: keep the row, replace the body. The event graph
  survives; the ciphertext does not.
- **Synapse `media_retention.*`**: reclaim by *access recency*, not by content. "If the media has
  never been accessed, the media's creation time is used instead."
- **Synapse `delete_stale_devices_after`**: reclaim by *client staleness*, default `null` = never.
- **Firefox `ttl`**: reclaim by *client-declared* horizon. Server never chooses the number.
- **Couchbase Sync Gateway**: reclaim *tombstone metadata* after the body is gone (§7).

Note that every entry in this table reclaims either a **body** (not the row), or **metadata**, or
something whose horizon the **client declared**. No entry is "the server decided this ciphertext is
old enough to drop."

### Pattern C — the client re-supplies the plaintext fact so the server can prune

Proposed at Firefox twice (Bug 1422420 c3/c4, Bug 1657536) and **never landed**, for two reasons
that both apply to lever: (a) clients don't persist tombstones locally, so the re-flagging pass
requires reading and decrypting the whole collection; (b) it needs a coordination rule so only one
client does it. And it costs a plaintext `deleted` marker the operator can query over.

### Pattern D — burn it down and re-push (the client-declared reset)

Firefox's `_freshStart()` / `wipeServer()`, gated on `crypto/keys` 404 and on
`ErrorKind::ClientUpgradeRequired`; Mozilla's Hibernation plan (per-user wipe, justified by
"Sync is not considered to be a backup service… an empty server triggers a full upload on next
sync"); Atuin's `atuin account delete`; 1Password's and Bitwarden's "delete your account and start
over" (cited in ADR 0007 §8). **This is the only pattern that lets a server-side bound exist at
all, because it makes the client's stale view worthless rather than dangerous.**

### The one product that ships a literal "purge tombstones older than X" server rule

**Couchbase Sync Gateway** — and it is not E2EE, and it does not delete ciphertext, which is why it
can. From the Couchbase docs:

> "With bucket-sharing enabled, tombstone revisions are **not** retained indefinitely; they are
> purged based on the server's *metadata purge interval*. To ensure tombstones are synced with
> clients, you should **set the server's metadata purge interval based on your expected replication
> frequency**."

> "On Couchbase Server, the default `metadata purge interval` is **3 days, which can purge
> tombstones before all clients have synced them.** On Capella… 60 days."

> "We suggest this is set to be approximately how long you expect clients to remain offline/unsynced
> for. 30 days is a reasonable value for Couchbase Mobile deployments."

> "New Couchbase Lite clients **do not pull tombstones**, only active documents, to ensure the first
> replication is only pulling necessary items."

Plus two knobs that are exactly lever's missing pieces, and worth naming as vocabulary:
`client_partition_window_secs` — "**How long (in seconds) clients can remain offline for without
losing replication metadata**", default 2,592,000 (30 days) — and `compact_interval_days`, default
1, "If set to 0, compaction will not run automatically."

**Sync Gateway is the whole answer in one product**: a declared offline window
(`client_partition_window_secs`), a reclaim interval that must exceed it, an opt-out
(`compact_interval_days: 0`), and a client rule that makes the first sync skip tombstones entirely.
It works for them because the *body* is already gone and what remains is sync metadata. lever has no
such split — a lever row IS the payload.

---

## 7. The offline-client hazard, and what each product does about it

The hazard, stated once properly: **if the server deletes a tombstone, a client that was offline
across that moment never learns of the deletion, and its next push resurrects the record.**

Every product's response is one of four moves:

**Move 1 — don't delete (the majority).** Firefox: WONTFIX twice, "eating the potential storage and
traffic costs". Atuin: "We don't have anything for trimming the record store." Matrix: OTK desync
bug, mitigated by a count cap rather than a reclaim. Nextcloud E2EE: server-side trash/versioning
*refused*. Jami: "History can not be deleted."

**Move 2 — make the horizon client-declared.** Firefox's `ttl` (client sets 60 days for history;
server prunes what the client said would expire). Proton Mail message expiration (sender sets it).
Atoll's Bug 741694 rule is the theory behind both: the server may only prune to
`1 + MAX(client-declared ttl)`, and to guarantee that it must *cap* the ttl a client may declare —
"by refusing to store ttl = 2100000000, and then updating invalid ttls to something valid… we can
safely use MAX(ttl) for pruning while ensuring that tombstones reach all active clients."

**Move 3 — declare the window and set the interval past it.** Couchbase: `client_partition_window_secs`
= 30 d default, metadata purge interval must be ≥ it, and their own 3-day default is documented as
wrong. This is the only product that treats the hazard as a *configuration contract* rather than a
bug.

**Move 4 — give the client a way to notice it missed something, and make the recovery a full
re-sync.** This is the move lever can actually take, and three products ship a version of it:

- **Firefox**: a missing `crypto/keys` (404) or a too-new engine version means `wipeServer()` + full
  re-push. `ErrorKind::ClientUpgradeRequired`.
- **Couchbase Lite**: "If it's the client's first sync, this shouldn't happen. **The client sends a
  flag that instructs Sync Gateway to skip the tombstones.**" — i.e. the client declares "I am new,
  don't waste your time on deletions", and accepts a full download.
- **MeridianDB** (secondary, but the cleanest articulation of the pattern): "If an offline client
  connects after a compaction event, Meridian **detects the gap and triggers a `full-sync-required`
  event to self-heal.**"
- **trueppm** (secondary): the server keeps a **"tombstone floor"** per project — "the highest
  `sync_seq` of any tombstone the reaper has hard-deleted. The reaper raises the floor in the same
  transaction as the delete, and it **never lowers it**." A client whose cursor is below the floor
  knows it has missed deletions.

**The theoretical framing, for completeness** (secondary sources, consistent with each other and
with the CRDT literature — Infinia/Hal "Convergent and Commutative Replicated Data Types" §4.1
"Stability"): a tombstone is safe to discard only when the deletion is **causally stable** — every
replica that could still produce a conflicting operation has advanced past it. Without membership
fencing you cannot know that, and "Wall-clock intervals cannot prove a tombstone is safe to discard
because an offline replica can return after any duration with a pre-deletion state." The failure
mode has a name in the literature: **zombie data / tombstone resurrection**. The CRDT answer is
version vectors + a membership fence + "require full rebase after the stability/retention boundary"
— and note the CRDT community's own admission that "If [a member] goes offline forever… the causal
frontier freezes. The offline node blocks the entire cluster from garbage-collecting anything."

**lever has no replica registry, no version vectors and no membership fence.** It has one monotonic
per-user `version` sequence and a cursor. That means lever cannot express causal stability at all —
it can only express "has this client's cursor advanced past X", which is precisely the tombstone-
floor idea.

---

## 8. Synthesis — what this means for lever

### The question, answered

**The tombstone convention does not need server-side help, and "the server can't know a row is
garbage" should be respected rather than engineered around — with three caveats that are about the
convention's *edges*, not its existence.**

The evidence is unusually one-directional:

1. **Nobody ships a server-side tombstone-purge rule as a default.** Firefox proposed it, measured
   the cost (several GB per user), and chose quota instead. Atuin accepted unbounded growth in its
   own docs. Matrix's server-side reclaim is a one-off migration keyed on a client-version heuristic.
   Nextcloud *refused* the whole category. Jami says history cannot be deleted.
2. **The one product that ships it (Couchbase Sync Gateway) is not E2EE and does not delete
   ciphertext** — it deletes tombstone *metadata* after the body is gone, and its docs treat the
   offline window as a configuration contract whose default is known to be wrong.
3. **The two places a server CAN see a deletion are both rejected on principle.** Firefox's plaintext
   `deleted` flag (Bug 1657536) is still unlanded 6 years later and, if it landed, would create
   exactly the operator-queryable marker `docs/api-v1.md` refuses. Nextcloud treats an unverifiable
   server-side deletion as a **malicious act** and mandates the client refuse to act on it.
4. **The safe bounds are all rate limits, not reclamation.** Synapse's OTK cap is the template:
   pick the number from a client-side invariant you can cite, reject the write with a 4xx, remove
   nothing.

### The three caveats — where the convention is genuinely under-specified, independent of GC

These are the places where "accept unbounded rows" is *not* the whole answer, and none of them
require the server to read a payload:

**(a) A tombstoned row is a full-size row forever.** lever's tombstone is a record whose payload
says it is deleted, stored in `sync_records.payload` like any other. Firefox's tombstone is
`{ id, deleted: true }` — tens of bytes *inside* a sealed envelope. But lever's sealing overhead is
per record, so a lever tombstone costs roughly what a live record costs. At ~2.3 kB sealed per
record (ADR 0007's own figure) a corpus that deletes more than it creates grows monotonically with
no upper bound and no signal. **This is the real cost, and it is not a GC problem — it is a "the
tombstone is not cheaper than the record" problem.** A `payload`-size-free way to know it (a count
of rows, or an operator-side `pg_total_relation_size`) is the only measurement available, and both
are already outside the E2EE boundary.

**(b) There is no reset.** Firefox's `_freshStart()` is the escape hatch that makes server-side
bounds survivable, and lever has no equivalent. `sync_record_versions` holds one monotonic
per-user counter; nothing lets a client say "my view is worthless, wipe and re-push". ADR 0007 §8
notes the recovery-key trade buys survival of a forgotten password but says nothing about a
*deliberate* corpus reset. **A tombstone-compaction story for lever is, in practice, a
wipe-and-re-push story** — and that is a client capability, not a server one.

**(c) The manifest cannot even enumerate the corpus.** `store_sync_manifest.go:104` caps at
`maxSyncManifestRows = 5000` and answers `truncated: true`. So any client-driven
reclamation/compaction pass over a corpus larger than 5,000 records is **not expressible through
the existing API** — the client cannot see past the cap, let alone decide what to drop. Lina
Butler's objection to Firefox's re-flagging idea ("they would need to read the *entire* collection
from the server, decrypt *every* record") applies to lever with an extra twist: lever's client
can't even read the whole manifest.

### The quota option, honestly costed

A per-user quota is the pattern every product actually ships, so it is a legitimate option for
lever. What it would cost, concretely, in this tree:

- **A byte quota is not cheaply expressible.** `sync_records` has no `payload_size` column
  (0007 §316ff: `record_id, user_id, payload, version, updated_at`). Computing a user's byte total
  means summing TOAST'd payloads across their corpus. Firefox has `payload_size` for exactly this and
  still only *tracks* it (`enable_quota` default false); its quota is Spanner-only and
  "force-disabled on other backends".
- **A row-count quota needs a COUNT the codebase deliberately avoided.**
  `store_sync_records_sql.go`'s `syncRecordsRemainSQL` is an `EXISTS` with the comment: "It is an
  EXISTS, not a COUNT: the question is boolean and an EXISTS stops at the first match, **where a
  COUNT would scan the rest of the user's corpus to answer a question the pull just spent its own
  scan on.**" A quota would need that COUNT — or a maintained per-user counter, which is a new
  column on `sync_record_versions` (the natural home: it is already one row per user, already
  written on every push, and 0007 §5 already records an unused diagnostic column there as precedent).
- **The bound's number must come from somewhere citable.** Synapse derived 500 from libolm's 100 and
  vodozemac's 5,000. Firefox derived 2 GB from "Hard spanner limit is 4GB per split". lever has no
  client library with a documented corpus budget and no measured corpus distribution in this repo —
  **any number would be invented**, and ADR 0007's own standard (the PBKDF2 measurement subsection,
  "the count is measured rather than picked") would not be met.
- **A quota does not solve (a).** Refusing writes at N rows does nothing about a corpus that is
  already at N rows of tombstones. It converts "unbounded" into "capped", which is a real
  improvement, but it does not reclaim anything, and the cap would be hit by *deletion-heavy*
  users — the ones whose data is already gone — before it is hit by users with a lot of live data.

### The recommendation the evidence supports

Not a decision — the options, as the evidence frames them:

| Option | Precedent | What it costs lever | What it does NOT do |
|---|---|---|---|
| **A. Accept unbounded ciphertext rows; bound by nothing; document it** | Atuin (purest form), Jami, Nextcloud E2EE's "accepted losses" list | One paragraph in `docs/api-v1.md`'s "What is not a guarantee", beside the existing "Storage is bounded by CURRENT state and is not self-cleaning" | Nothing reclaimed. Card #38 stays open forever |
| **B. Accept, and add a per-user ROW-COUNT quota via a maintained counter on `sync_record_versions`** | Firefox's `enable_quota`/`enforce_quota`, Synapse's OTK cap | A counter column + an increment in the push path + a 400/413. Needs a *measured* number, which does not exist yet | Does not reclaim. Punishes deletion-heavy users first |
| **C. Accept, and add a CLIENT-declared reset (Firefox `_freshStart` analogue)** | Firefox, Mozilla Hibernation, Atuin `account delete`, Couchbase Lite's skip-tombstones flag | A client capability + a way to express it server-side. Manifest cap must be lifted or paginated | Does not bound storage on its own; it is the *enabler* for any future bound |
| **D. Server-side tombstone purge** | **Nobody.** Couchbase Sync Gateway only, and not E2EE, and not ciphertext | Would require a `deleted`/`kind` column — the exact leak ADR 0007 refuses — *plus* a `client_partition_window_secs` contract *plus* a tombstone floor *plus* a full-resync escape hatch | Requires giving up the property that makes the design E2EE-honest |

**The one thing every source agrees on**: if lever ever adds a server-side reclaim, it must be
paired with (i) a **declared offline window** the reclaim interval must exceed, (ii) a **floor or
generation marker** so a stale client can *detect* that it missed deletions rather than silently
resurrecting, and (iii) a **full-resync escape hatch** that makes a stale view worthless instead of
dangerous. Those three are the Couchbase/trueppm/MeridianDB/Firefox consensus. Without all three, a
tombstone purge is a data-corruption bug with a long fuse.

---

## 9. Gaps — what this research could not establish

1. **Proton has no primary source on server-side garbage/retention under E2EE.** What exists is
   user-visible trash, plan-tiered version retention (7 d free / up to 10 y paid), 30-day backups,
   and sender-declared message expiration. Consistent with the thesis; not proof.
2. **Berty is not citable.** Their own docs admit the current implementation "is not using the
   Berty Protocol yet, but OrbitDB directly. Which means the encryption is not safe." Project
   effectively dormant. No GC evidence either way.
3. **Firefox's current storage-tier behaviour is not documented.** `purge_ttl.py` runs as a
   Kubernetes CronJob in Mozilla's infra; the Helm values are in a private `webservices-infra` repo.
   Whether Mozilla *currently* runs a per-record TTL sweep on production Spanner, at what interval,
   and with what tombstone-specific policy, is not publicly determinable. Bug 1626707 (2020) shows
   it timing out; nothing newer.
4. **No product publishes a tombstone-retention NUMBER derived from measurement.** Firefox asked for
   one in Bug 1422420 c3 ("The minimum number of tombstone records that need to be preserved for a
   satisfactory user experience") and got "I don't think there's a clear-cut number" back. Couchbase
   gives 3 d / 30 d / 60 d as *configuration advice*, not measurements. **Any lever quota number
   would be the first of its kind, and there is no prior art to cite for it.**
5. **The CRDT/causal-stability sources in §7 are secondary** (engineering write-ups, a project's
   docs, one peer-reviewed paper cited for the Stability definition). They are consistent with each
   other and with the vendor docs, but they are not primary product sources.
6. **trueppm and MeridianDB are small projects, not established products.** They are cited only for
   the *shape* of the tombstone-floor and full-sync-required patterns, which are the same shapes
   Couchbase and Firefox ship independently. Do not lean on them as precedent.
7. **No product in this research combines E2EE + a replicated record store + a server-side
   ciphertext reclaim.** The absence is the finding. If a counter-example exists, it is not
   publicly documented.