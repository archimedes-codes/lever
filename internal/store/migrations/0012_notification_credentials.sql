-- 0012_notification_credentials.sql — one opaque, encrypted credential per (user, channel).
--
-- Part of the Notifications v2 plan (Task 3). The per-user credentials this
-- table holds are a NEW opaque secret-at-rest class beside user_settings: a
-- Discord/Slack incoming-webhook URL, or a Pushover token and user. They are
-- sealed by internal/notifycred before they are written and opened by it
-- before they are used, so the store below this file never parses them.
--
-- THE STORE MUST NEVER IMPORT THE CIPHER. internal/store stores bytes and an
-- integer version and decides nothing about what the bytes mean
-- (store_settings.go's header states the same boundary, and ARCHITECTURE.md's
-- dependency rule forbids the reverse import). The composition root in
-- cmd/lever performs the key decoding with settings.DecodeMasterKey and hands
-- the bytes to notifycred.New. This file records only what the schema needs to
-- say about itself.

-- 1. THE KEY IS (user_id, channel), AND THE CHANNEL IS THE SECOND HALF OF IT.
--
-- One row per user PER CHANNEL, not one row per user: a user can be reachable
-- on Discord and Slack at once, and each channel's credential is sealed under
-- a different DEK (internal/notifycred derives per (user, channel)), so one
-- row could not hold both without either overwriting one or concatenating two
-- differently-keyed ciphertexts into one value. The composite primary key is
-- the address every statement uses: ReadNotificationCredential takes
-- (user_id, channel), and the website's preferences screen addresses a row by
-- the same pair.
--
-- The channel column carries a CHECK, which is this schema's second CHECK after
-- 0009's status CHECK. It is load-bearing rather than decorative: the set it
-- admits is the set internal/notifycred.Channel.Valid() accepts, and a row
-- whose channel is not in that set could never be opened — it would be
-- sealed-by-nobody data. The CHECK is the schema's answer to "schema for a
-- query that does not exist": the query DOES exist (the resolver reads
-- enabled rows per channel), and the constraint keeps a value it cannot serve
-- out of the table.

-- 2. ON DELETE CASCADE, ON THE SESSIONS SIDE OF THE ASYMMETRY 0006 DREW.
--
-- The transferable test is 0004's and 0009's: is the row MEANINGLESS without
-- its owner? A credential for a deleted user authenticates nobody and notifies
-- nobody — there is no users row to resolve an address from — so it must not
-- survive them. The asymmetry with devices.user_id's ON DELETE SET NULL is
-- structural and is the same one 0006 section 2 names: for devices, "no owner"
-- is a COLUMN VALUE, and a column value is something you can set; for a table
-- keyed on (user_id, channel), "no owner" is the ABSENCE OF THE ROW, and the
-- absence of a row is not something an ON DELETE action can write. A PRIMARY
-- KEY column is implicitly NOT NULL, so SET NULL here is not expressible.

-- 3. `credential jsonb NOT NULL`, AND WHY IT IS OPAQUE.
--
-- The column holds whatever internal/notifycred.Seal returned: a JSON string
-- of base64. jsonb is the container, not a document store — nothing
-- downstream queries into this value, and no key inside it is addressable.
-- What jsonb buys is the same thing 0006 section 4 records for user_settings:
-- the value must be JSON, so a write that is not valid JSON is rejected at
-- the door instead of being stored and discovered on the next read. `text`
-- would accept anything and `bytea` would accept anything at all, so neither
-- gives the check that makes the type worth its storage cost.
--
-- NOT NULL is load-bearing for the same reason 0006 section 3 gives: a
-- nullable blob is a write-loss bug that reports success, and a column that
-- cannot hold NULL cannot lose a write silently.

-- 4. `enabled boolean NOT NULL`, AND WHY IT IS A COLUMN AND NOT A DELETED ROW.
--
-- Disabling a channel must preserve the sealed bytes: the website's "disable"
-- action flips enabled to false and keeps the credential, so re-enabling is a
-- save of the same secret rather than a re-entry of it, and an already-
-- disabled row at the current version is an idempotent success. Deleting the
-- row would throw the ciphertext away and force the user to type the secret
-- again — the one operation this table exists to avoid. DELETE is the "clear"
-- action's answer, and it is a separate verb for a separate intent.

-- 5. `version bigint NOT NULL` and `updated_at timestamptz NOT NULL`.
--
-- version is the CAS counter, written by the statement that proved the version
-- it is replacing — never read into Go and written back. A client echoes it
-- back on the next write, and a write at a version the row has moved past is
-- ErrNotificationCredentialConflict. There is no DEFAULT: a row that exists
-- HAS been written, so its first version is the literal 1 the insert writes,
-- and version 0 means only "no row", which is the create arm's expectedVersion.
--
-- updated_at is the database's clock (now() in both the insert and the update),
-- so it cannot disagree with the version the store wrote. It is NOT NULL with
-- no DEFAULT for the same reason 0006 section 5 gives about the other side of
-- the line 0003 drew: the write itself creates the row, so "written at this
-- instant" is known truth on arrival.

-- 6. NO INDEX BEYOND THE PRIMARY KEY, AND WHY THE KEYSET WALK DOES NOT NEED ONE.
--
-- The one query that is not a primary-key lookup is
-- ListNotificationCredentialsAfter: a strict keyset
-- `(user_id, channel) > ($1, $2) ORDER BY user_id, channel LIMIT $3`, an
-- operator-only walk for the re-wrap tool (Task 6). That is a range scan over
-- the table's OWN primary-key index, in primary-key order, stopping at LIMIT —
-- the same shape 0006 section 7 measured at 3 buffers for user_settings. A
-- second index on (user_id, channel) would be a byte-for-byte duplicate of the
-- primary key's B-tree: identical selectivity, no reason for the planner to
-- prefer it, and permanent write amplification on every INSERT and UPDATE.
--
-- The one index question 0006 section 7 named — PostgreSQL does not index a
-- referencing column, so a query that walks the FK from the parent side scans
-- this table — does not arise here either: no statement joins users to this
-- table, and there is no user-deletion path in the tree that would need one.
-- Add an index when a query needs it, not before; migrations.Down is
-- DownUnsupported, so a duplicate index would be permanent.

-- There is NO down migration. migrations.Down returns DownUnsupported
-- (runner.go), so this table is permanent and rolling back is a forward-fixing
-- migration.
CREATE TABLE IF NOT EXISTS notification_credentials (
    user_id    text        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    channel    text        NOT NULL CHECK (channel IN ('discord', 'slack', 'pushover')),
    credential jsonb       NOT NULL,
    enabled    boolean     NOT NULL,
    version    bigint      NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (user_id, channel)
);
