-- 0017_sync_snapshots.sql — one atomic corpus snapshot per user, for the
-- explicit Replace flow (card #129).
--
-- WHY THIS FILE EXISTS. The existing pull pages are independent statements: a
-- client replaying the corpus from cursor 0 reads a MOVING target, because
-- every push between two page requests lands in the sequence underneath it.
-- Replace — the confirmed, destructive local replacement of the synced corpus
-- from a remote source — cannot apply a partial or torn read. It needs ONE
-- consistent, sealed-corpus view of the owner's records, taken at one point in
-- time, and paged to the client afterwards. This migration is the storage half
-- of that view; the transaction that fills it is PG.CreateSyncSnapshot in
-- internal/store/store_sync_snapshots.go, and the two read routes are
-- POST /v1/sync/snapshots and GET /v1/sync/snapshots/{id}/records.
--
-- TWO TABLES AND NO MORE. sync_snapshot_meta holds ONE row per user — the
-- current snapshot's identity and validation metadata — and
-- sync_snapshot_records holds the copied corpus rows, keyed by
-- (user_id, snapshot_id, ordinal). The ordinal is the page cursor: 1-based,
-- assigned in (version, record_id) order at copy time, so paging is keyset on
-- the ordinal and never needs OFFSET.
--
-- SNAPSHOTS CONTAIN sync_records ONLY, NEVER sync_vault_keys. The snapshot is
-- the corpus a device replaces its local copy with; the wrapped recovery key
-- and its KDF inputs are NOT corpus records and are never copied. A snapshot
-- row therefore carries no vault-key material of any kind, and the store's
-- copy statement reads sync_records alone.
--
-- THE DIGEST IS COMPUTED IN GO, NOT IN SQL. For each record in ordinal order
-- the store feeds SHA-256 the concatenation
--   u32be(len(record_id)) || record_id UTF-8
--   || u64be(len(payload)) || raw payload bytes
--   || i64be(version)
--   || u32be(len(canonical_timestamp)) || canonical_timestamp UTF-8
-- where canonical_timestamp is the UTC RFC3339 rendering with exactly six
-- fractional digits and a Z suffix — the exact string the wire emits as
-- updated_at. The client hashes the exact timestamp string it receives on the
-- page, so no lossy timestamp parser is involved in digest validation, and
-- the Go and Rust implementations of the digest agree byte for byte. The
-- digest is stored as hex text in sync_snapshot_meta.digest.
--
-- ONE CURRENT SNAPSHOT PER USER, AND REPLACEMENT IS EXPLICIT. Creating a
-- snapshot replaces the previous one: the store deletes the prior snapshot's
-- records and its metadata row in the SAME short transaction that writes the
-- new one, so a reader holding an old snapshot id answers 404 afterwards
-- rather than silently reading a mixed corpus. The desktop aborts its staging
-- and restarts from a fresh snapshot in that case, always before any local
-- write.
--
-- ADDITIVE ONLY. This file creates two new tables and two indexes and touches
-- no existing table. migrations.Down returns DownUnsupported, so every shape
-- here is permanent.

-- 1. sync_snapshot_meta — one row per user, the current snapshot's identity
-- and validation metadata.
--
-- snapshot_id is server-generated and opaque: the store draws 16 random bytes
-- and hex-encodes them, so the id carries no user-derived or record-derived
-- information and cannot be predicted or enumerated. It is the ONLY handle a
-- page request uses, and the owner predicate on every read means a snapshot
-- id named by another tenant's device answers 404 rather than leaking the
-- corpus.
--
-- base_version is the value of sync_record_versions.next_ver read in the same
-- MVCC view as the copy — the top of the last allocated version block, or 0
-- when the user has no sequence row yet (the DDL default of 1 is NOT an
-- allocated version: a user who has never pushed has no row, and base_version
-- 0 is what tells the desktop its cursor can advance to "nothing allocated
-- yet"). record_count is the number of copied rows, and digest is the
-- SHA-256 over the ordinal-ordered record stream described in the header.
-- created_at records when the snapshot was sealed.

CREATE TABLE IF NOT EXISTS sync_snapshot_meta (
    user_id       text        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    snapshot_id   text        NOT NULL,
    base_version  bigint      NOT NULL,
    record_count  bigint      NOT NULL,
    digest        text        NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id),
    UNIQUE (snapshot_id)
);

-- 2. sync_snapshot_records — the copied corpus rows, one per record, keyed by
-- (user_id, snapshot_id, ordinal).
--
-- The primary key is (user_id, snapshot_id, ordinal): the owner first, per
-- revokeOwnedDeviceSQL's rule, then the snapshot, then the page cursor. The
-- ordinal is bigint and 1-based; the copy assigns it in (version, record_id)
-- order, so ordinal order IS corpus order and page filtering is strictly
-- `ordinal > after_ordinal`.
--
-- record_id, payload, version and updated_at are copied VERBATIM from
-- sync_records: the whole sealed blob, nonce included (0007 section 10), the
-- row's own version, and the original timestamptz. The payload is stored as
-- raw bytes and base64-encoded only at the JSON boundary; the timestamp is
-- stored as timestamptz and rendered as UTC RFC3339 with six fractional
-- digits only at the JSON boundary too. Neither rendering happens in the
-- store.

CREATE TABLE IF NOT EXISTS sync_snapshot_records (
    user_id     text        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    snapshot_id text        NOT NULL,
    ordinal     bigint      NOT NULL,
    record_id   text        NOT NULL,
    payload     bytea       NOT NULL,
    version     bigint      NOT NULL,
    updated_at  timestamptz NOT NULL,
    PRIMARY KEY (user_id, snapshot_id, ordinal)
);

-- 3. Indexes. The metadata table's UNIQUE (snapshot_id) already serves the
-- page read's snapshot lookup; the records table's primary key serves the
-- keyset page (user_id, snapshot_id, ordinal > cursor). The two explicit
-- indexes below are the ones the REPLACEMENT cleanup and the owner audit need:
--
--   - sync_snapshot_records_snapshot_idx on (snapshot_id): the replacement
--     cleanup deletes every record of the prior snapshot by snapshot id, and
--     without this index that delete would scan the records table per
--     snapshot.
--   - sync_snapshot_meta_owner_idx on (user_id, created_at): the owner audit —
--     "exactly one committed snapshot corpus per user" — reads the metadata
--     rows by owner in creation order.

CREATE INDEX IF NOT EXISTS sync_snapshot_records_snapshot_idx
    ON sync_snapshot_records (snapshot_id);

CREATE INDEX IF NOT EXISTS sync_snapshot_meta_owner_idx
    ON sync_snapshot_meta (user_id, created_at);
