-- 0007_total_sync.sql — total sync: N sealed records per user, one version
-- sequence per user, and one wrapped recovery key per user.
--
-- Design: docs/research/total-sync-design.md, six research angles dated 2026-12-14, marked
-- `status: current`, resting on local measurement of the Archimedes state DB and of a scratch
-- PostgreSQL 16.16. Decision: docs/decisions/0007-total-sync-e2ee.md. Planning started from the
-- schema fork on purpose, in the same shape 0006_settings_sync.sql opened with:
-- migrations.Down refuses, so every shape decision here is permanent — and `users` is
-- POPULATED now, where ADR 0006's own words were that "every shape decision is free now and
-- none is reversible later". The window has narrowed.
--
-- Three tables and no index, each choice load-bearing. The comments are the deliverable as
-- much as the DDL is: a reader who opens only this file has to be able to tell why each
-- table is what it is, why the sequence advances past versions no row carries, and why the
-- two columns it deliberately does NOT have are not omissions. Four facts in this file are
-- of the "otherwise discovered by failing" class — the monotonic-not-contiguous sequence
-- (section 3), the upsert that creates the sequence row (section 4), the absent `kind` column
-- (section 9) and the absent `nonce` column (section 10) — and each is written into the file
-- rather than left to be rediscovered by the first integration test to trip over it.
--
-- This file was EXTENDED IN PLACE once, after it was written — section 12's foot says why
-- that was legitimate here and why it will not be available again.
--
-- This file touches no existing table: `user_settings`, `GET`/`PUT /v1/settings` and ADR 0006
-- are untouched, and section 12 says so in as many words.

-- 1. `payload bytea`, NOT `jsonb`, AND THE MEASUREMENT THAT MAKES IT NOT A FLIP OF A COIN.
--
-- 0006_settings_sync.sql section 4 chose `jsonb` for user_settings.settings, and the two
-- answers are not in tension — the question was different. There, the column held a JSON
-- *string*, so `jsonb` was a CONTAINER and bought the one check lever had no other way to
-- make: a write that is not valid JSON is refused at the door. Here there is no JSON framing
-- at all. The value is the client's sealed ciphertext, base64'd by the wire and decoded back
-- to bytes before storage, and nothing downstream of lever queries into it. There is no
-- door-check to buy, so the container buys nothing and costs storage.
--
-- base64 in `bytea` is 4/3 the size of base64 in `text` IN A COLUMN — decoded to the raw
-- bytes it encodes, against text stored as its characters — so `bytea` is the smaller of the
-- two spellings of the same value, and it also avoids jsonb's own decompression on every
-- read: a `jsonb` value is TOAST-compressed on write and decompressed whole on every read,
-- and compression of sealed data is a cost paid for a gain that is measured at zero.
--
-- The measured crossover, quoted rather than asserted: a value over ~2 kB goes out-of-line
-- into TOAST at ~2 kB chunks — the exact figure is 2,032 raw bytes in heaptoast.h at 8 kB
-- pages — and TOAST compression buys nothing for sealed data: measured on PG 16.16, 16 MB
-- in, 16 MB out, pglz and lz4 identically. Per-record values (~2.3 kB sealed) sit just above
-- that crossover, which is why the record-granularity the design chose (one record per
-- Archimedes row, not per session — the largest measured main session is 11.56 MB, which
-- sealed and base64'd would be ~20 MB and ~5,900 hidden TOAST rows) is a storage argument
-- and not only a query argument. The store does not know it is holding ciphertext: this is
-- the same opaque bytes user_settings moves, per store_settings.go's file header.

-- 2. `version` ON THE RECORD, AND A SEPARATE `sync_record_versions` SEQUENCE ROW — BOTH, AND
-- THE REASON ONE CANNOT REPLACE THE OTHER.
--
-- The record's `version` is what a client SEES on the row it pulled. The sequence row is what
-- ASSIGNS it. Two tables because two jobs: a row needs its version beside it so the pull can
-- order and filter without a join, and the assignment needs a single counter per user that no
-- concurrent push can race into reusing a number.
--
-- One sequence PER USER, not per record, and the reason is a failure no per-record scheme can
-- express: a record at version 3 is invisible to a client whose cursor is at 100. With one
-- sequence the pull is `WHERE version > $cursor ORDER BY version, record_id LIMIT $n` and is
-- keyset-correct by construction — Firefox SyncStorage's collection-level `version`
-- generalised from one document per user to N records per user. (The design, and section 2 of
-- this record's own ADR, both quote the clause with `ORDER BY version` alone; `record_id` is a
-- TIE-BREAK WITHIN ONE VERSION and not part of the keyset argument. One push writes a block of
-- N versions at once, so a same-version pair is ordinary here rather than exotic, and `ORDER BY
-- version` leaves their relative order to the planner — which is how the manifest
-- read, ordered `(version, record_id)` from the start, could name one pair in the opposite
-- order to this one. `record_id` is the table's second primary key column, it is immutable, and
-- `(user_id, record_id)` is already the access path, so the tie-break costs a comparison and no
-- new scan; `TestSyncManifestAndPullShareAnOrderBy` pins the clause on both reads.)
--
-- The version is OPAQUE:
-- SyncStorage 2.0's own rule is that it "is not guaranteed to increment sequentially, and
-- clients should treat it as an opaque integer", and a client must never assume version 5 is
-- followed by version 6.
--
-- `PRIMARY KEY (user_id, record_id)` is the point read — one record's current state by its
-- natural key — and the client-chosen id is the natural key Archimedes already has
-- (`(session_id, kind, message_key)` for a message, `(session_id, seq)` for a native message,
-- measured as a stable upsert identity, not a content hash). bigint rather than int for the
-- same reason 0006 gives: a sequence is compared and echoed, not summed, and a client that
-- echoes a version back must never meet an overflow.

-- 3. THE VERSION SEQUENCE IS MONOTONIC, NOT CONTIGUOUS, AND THAT IS A PROPERTY OF THE SCHEMA
-- RATHER THAN A BUG IN THE WRITER. This section exists because a reader who assumes
-- contiguity will write a WRONG CLIENT, and the schema is the only place that can say so.
--
-- The sequence advances past versions no row ever carries on the ORDINARY re-push path, not
-- only on a crash. A push of N records allocates a block of N from the sequence
-- (section 4's upsert), and a record that already exists takes a NEW version when it is
-- re-pushed — so a push of 3 records, two of which are re-pushes of rows already stored,
-- moves the sequence by 3 while only 1 row's version visibly changes. Gaps in the sequence
-- are the normal state of the table, and no repair is owed or possible: a gap is not a lost
-- record, it is an allocated number no row carries.
--
-- THE RULE FOR A CLIENT, stated so it cannot be missed: `next_cursor` is "THE LAST VERSION I
-- SAW", and never "the version the next record will have". The pull is
-- `WHERE version > $cursor`, which is correct across gaps by construction; a client that
-- instead computed "cursor + 1" would SKIP RECORDS — every record whose version fell in a
-- gap would be invisible to it forever, with no error anywhere. This is the single most
-- likely client-side bug this schema invites, and it is why the rule is also written into
-- docs/api-v1.md rather than living only in this comment.

-- 4. `sync_record_versions` HAS NO DEFAULT ROW, AND THE WRITER MUST CREATE IT WITH AN UPSERT.
--
-- The table is `PRIMARY KEY (user_id)` with `next_ver bigint NOT NULL DEFAULT 1` and NOTHING
-- seeds a row — no INSERT below, no trigger, no seed in any other migration. So a bare
-- `UPDATE … RETURNING` against a user's first push matches ZERO rows and yields
-- `pgx.ErrNoRows`, which a writer that treats as a database error would turn into a 500 on
-- the most ordinary request in the system. The writer MUST be an upsert:
--
--   INSERT … ON CONFLICT (user_id) DO UPDATE
--     SET next_ver = sync_record_versions.next_ver + $n, updated_at = now()
--     RETURNING next_ver
--
-- where $n is the number of records in the push, and the versions the block allocates are
-- the returned value minus $n, plus 1, through the returned value. Recorded here so the
-- shape is not "discovered" by the first integration test to fail. One sequence per user
-- means one row per user, which is why the primary key is `user_id` and not
-- `(user_id, record_id)`: the counter is per user, not per record (section 2).

-- 5. `sync_record_versions.updated_at` EXISTS SO A STALE SEQUENCE ROW IS DIAGNOSABLE. IT IS
-- WRITTEN ON EVERY ALLOCATION AND READ BY NOBODY IN v1.
--
-- Said plainly, because a column with no reader is otherwise a question a future reader
-- files as a bug: this one is written by section 4's upsert and read by nothing in v1. Its
-- job is diagnostic — if a sequence row's `updated_at` is stale while the table has records
-- with recent versions, the allocation path and the record path have diverged, and that is
-- a bug worth being able to SEE before it is worth being able to explain. 0006_settings_sync.sql's
-- sections 6 and 8 are the precedent for recording an unused column's reason rather than
-- leaving a reader to guess whether it is load-bearing.

-- 6. ON DELETE CASCADE ON ALL THREE TABLES, AND THE ASYMMETRY TEST — WHICH IS 0004's, NOT
-- THIS FILE's.
--
-- 0004_users_provisioning_and_sessions.sql states the transferable test: is the row
-- MEANINGLESS without its owner? A sync record for a user who no longer exists has nothing
-- to be about — there is no client to pull it, no device to authenticate for it, and nothing
-- it could be about — so it lands on the sessions side of that test, like `user_settings`
-- does, and unlike `devices.user_id`'s `ON DELETE SET NULL`. A sequence row for a deleted
-- user assigns numbers to nobody; a wrapped key for a deleted user unlocks nothing.
--
-- The asymmetry is structural and not a difference of taste, so it cannot be "fixed" by
-- making the owner columns agree: for `devices`, "no owner" is a COLUMN VALUE, and a column
-- value is something you can set; for a table keyed by user, "no owner" is the ABSENCE OF
-- THE ROW. And a PRIMARY KEY column is implicitly NOT NULL — 0006 section 2's argument,
-- restated not re-derived here — so `ON DELETE SET NULL` on any of the three `user_id`
-- columns below is not a rejected option: it is inexpressible, and PostgreSQL refuses it at
-- parse time. There is no user-deletion path in the tree, which is also why the CASCADE is
-- unobservable today; it is recorded because it is permanent.

-- 7. NO INDEX BEYOND THE TWO PRIMARY KEYS.
--
-- 0002_users_and_owner.sql's rule: "an index on a column that is NULL for every row today
-- would be pure write amplification. Add one when a query needs it, not before." 0003 and
-- 0005 restate it, and 0006's section 7 is this file's nearest precedent. The primary key
-- `(user_id, record_id)` serves the point read; the pull is served by the
-- sequence-ordered scan Task 4's store statements write, and an index for that scan is
-- added in the commit that first MEASURES a slow pull, not speculatively now. A
-- `(user_id, version)` index is the one a future card will be tempted to add, and this
-- section is the answer when it does: measure first, and the measurement belongs in the
-- commit that adds it.

-- 8. `sync_vault_keys` IS A WRAPPED KEY, AND IT IS NOT A ZERO-KNOWLEDGE CLAIM IN FULL.
--
-- `wrapped_key` is ciphertext the server cannot open but CAN deliver to a device that
-- authenticates. Say so plainly, because the table invites the stronger claim: this is
-- Nextcloud's model — an optional recovery key held server-side — and it is the cost of a
-- recovery key that survives a forgotten password. lever is therefore NOT a zero-knowledge
-- system in the full sense for this column: the server holds something that unlocks the
-- user's corpus for anyone who can present a valid device credential. That is the deliberate
-- trade — a forgotten encryption password otherwise DESTROYS the corpus, and every shipped
-- E2EE product answers the same hole the same way — but it is a trade, and it is recorded
-- as one here and in ADR 0007 rather than sold as purity.
--
-- `kdf_params` is JSON and IT IS NOT `{}` ANY MORE: in v1 it holds `{"iterations":600000}`,
-- the PBKDF2 round count the row's wrapped key was derived at. That number is THE HOME OF
-- THE ITERATION COUNT and it is a decision, stated here so it is not re-litigated: there is
-- deliberately NO third `kdf_iterations` column, because the column would hold one number a
-- v2 KDF does not use while `kdf_params` — which section 8 already promised exists "because a
-- client reading a row must be able to tell which KDF wrapped it without a migration" — is
-- the place a per-KDF parameter set belongs. `internal/sync`'s `KeyParams` type is exactly
-- `{"iterations":…}` and its `Iterations` field's own doc says why it is a field rather than
-- only a package constant: a v2 KDF may choose a different count per row, so a v1 row's count
-- must be recoverable FROM THE ROW. The server stores the JSON VERBATIM and never parses it,
-- so the shape it holds is the client's to decide; the browser is what reads the number out
-- of it (internal/web/static/sync.js, which is forbidden to hardcode one).
--
-- The field exists because a v2 KDF (a memory-hard
-- KDF, say — Argon2 or scrypt, both of which would cost a fifth direct dependency) must be
-- able to coexist with a v1 row: a client reading a row must be able to tell which KDF
-- wrapped it without a migration. Adding the field later would be a migration, and
-- migrations.Down refuses, so the empty object is cheaper than its own absence. WHICH KDF is
-- recorded by `kdf_version` (section 11) rather than by a key inside this JSON, because the
-- version has to be readable WITHOUT parsing what it is a version of.

-- 9. NO `kind` COLUMN, DELIBERATELY. THIS IS THE SECTION THAT STOPS THE SCHEMA AND THE
-- GLOSSARY APPEARING TO CONTRADICT EACH OTHER.
--
-- CONTEXT.md's *Sync record* entry defines a record as "one opaque, sealed,
-- server-unreadable payload with a client-chosen id, a kind, and a server-assigned version" —
-- and there is no `kind` column here. THAT IS CORRECT AND IT IS THE WHOLE DESIGN. lever is a
-- payload-agnostic dumb store: the kind travels INSIDE the ciphertext, where only a client
-- that can open the payload can read it. A `kind` column would be schema for a query lever
-- must never run — it would let the server filter by a value it cannot read, which is both
-- impossible (the server cannot know the value inside the ciphertext) and a metadata leak
-- (an indexable kind is a kind the operator can query over, which is exactly the leak E2EE
-- exists to prevent). The design says it from the other side too: "lever stays a dumb store.
-- It does not parse a payload, does not know a record's kind."
--
-- Adding a `kind` column later is a migration, and migrations.Down refuses. 0006_settings_sync.sql's
-- sections 6 and 8 — "NO `last_synced_at`, DELIBERATELY" and "NO `scope` COLUMN, DELIBERATELY" —
-- are the precedent for recording an absence in the file rather than leaving a future reader
-- to file it as a gap.

-- 10. NO `nonce` COLUMN, DELIBERATELY. THE NONCE IS THE FIRST 12 BYTES OF `payload`.
--
-- internal/sync's blob layout is `nonce(12) ‖ ciphertext ‖ tag(16)` — the same
-- prepended-nonce shape internal/settings' Seal already produces (a fresh random 96-bit
-- nonce per Seal, prepended and stripped on Open). Splitting the nonce out into its own
-- column would mean storing it twice or slicing it in two places, and either is a bug
-- waiting for the day the two copies disagree.
--
-- The layout is recorded HERE so Task 5's export handler knows to slice `payload[:12]`
-- rather than looking for a column that does not exist. A reader who wants the nonce to
-- filter or dedupe on has found the kind-column argument again (section 9): it is inside
-- the ciphertext, and the server has no business reading it.

-- 11. TWO MORE COLUMNS BESIDE `wrapped_key`: `kdf_salt`, WHICH IS NOT A SECRET, AND
-- `kdf_version`, WHICH IS WHAT MAKES SECTION 8's PROMISE CHECKABLE.
--
-- THE BROWSER CANNOT DERIVE A VAULT KEY WITHOUT BOTH, and that is the fact this section
-- exists to record. `wrapped_key` alone is undecryptable: PBKDF2-HMAC-SHA256 takes a password,
-- a SALT and a ROUND COUNT, and a browser holding only the wrapped key can derive any number
-- of keys and has no way to know which one to try. So the two inputs WebCrypto needs were
-- missing from the schema entirely — the round count had nowhere to live at all, and the salt
-- had nowhere to live at all — which made `GET /sync` report `has_vault_key:false` in
-- practice and left the page's unlock control inert. The device half of total sync is
-- unaffected by either gap, and that is why the seam survived: a device holds its own salt and
-- its own round count in its own client, so it never asks lever for them.
--
-- `kdf_salt bytea NOT NULL` IS NOT A SECRET AND IS STORED IN THE CLEAR ON PURPOSE. A salt's
-- job is to make two users' keys differ and to make a rainbow table useless across users; it
-- is not a credential, it does not authenticate anything, and an attacker who has the
-- wrapped_key already has it — so withholding it buys no security and costs the one property
-- that makes recovery possible in more than one place. It is public BY DESIGN, and "public"
-- here means exactly that: readable by any device of the user and by the human's own browser,
-- which is why `GET /v1/sync/vault` returns it and why ADR 0007 says so rather than leaving a
-- reader to guess whether the clear storage is an oversight. What it is NOT is a pepper: no
-- part of lever's security rests on its secrecy, and a future reader must not start treating
-- it as one, because a value treated as a secret gets rotated, and rotating a salt ORPHANS
-- every wrapped key derived with the old one — which under this schema is the corpus.
--
-- `kdf_version smallint NOT NULL DEFAULT 1` IS THE ROW'S KDF IDENTITY, AND IT IS HERE
-- BECAUSE SECTION 8 ALREADY PROMISED IT. That section's words are that `kdf_params` "exists
-- because a v2 KDF must be able to coexist with a v1 row"; a promise about which KDF produced
-- a row cannot be kept inside a JSON blob whose shape the KDF itself defines, so the version
-- is a COLUMN: readable without parsing, comparable without decoding, and — the part that
-- matters operationally — the thing a future migration or a client switch branches on. It is
-- `smallint` and not `int` because it counts KDF generations, which will not reach 32,767 in
-- this schema's lifetime, and NOT NULL with DEFAULT 1 so a v1 row is unambiguous rather than
-- a NULL a client must interpret. Section 8's `kdf_params` stays the per-KDF PARAMETER SET;
-- this column is which parameter set to read. The two together are the whole of section 8's
-- promise, and neither alone is it.
--
-- Both are NOT NULL, and for the table's own reason rather than tidiness: `wrapped_key` is
-- NOT NULL because a row with no wrapped key is not a row, and the same holds one step
-- earlier in the derivation — a row with no salt is a row whose key cannot be derived at all,
-- and a NULL salt would let that row be written and then fail only in a browser.
--
-- THIS FILE TOUCHES NO EXISTING TABLE, AND THE HEADER'S IN-PLACE-EXTENSION PARAGRAPH IS NOT
-- AN EXCEPTION TO IT: `user_settings`, `GET`/`PUT /v1/settings` and ADR 0006 are untouched,
-- and section 12 says so in as many words. Section 11's two columns are added to a table
-- 0007 ITSELF creates, which is the difference the header's paragraph turns on.

-- 12. ADDITIVE ONLY. NO ALTER TO ANY EXISTING TABLE, NO DROP, NO RENAMING OF WHAT EXISTS —
-- AND THAT INCLUDES `user_settings`.
--
-- This file ADDS three tables and touches nothing else. `user_settings` and
-- `GET`/`PUT /v1/settings` are untouched, shipped, tested and ADR'd, and total sync adds
-- tables BESIDE them rather than migrating them — the additive-only way, which keeps ADR
-- 0006 a true record. A future reader must not "tidy" the duplication (two version columns,
-- two timestamp columns, two owner columns) into one table: the settings seam has its own
-- CAS semantics, its own ADR, and its own shipped clients, and merging the two is a
-- migration that would strand every one of them. migrations.Down returns
-- DownUnsupported (runner.go), so every shape in this file is permanent and a rollback is a
-- forward-fixing migration. Card tsk_c397c48b owns this file, and the no-down policy is
-- tsk_013d394a's.
--
-- THE FOUR FORBIDDEN SHAPES THIS SECTION NAMES ARE A CLAIM ABOUT STATEMENTS, AND THIS FILE
-- WAS ITSELF EDITED IN PLACE ONCE — which is worth writing down at the foot of the section
-- that lists them, rather than in a paragraph a reader meets before the section.
--
-- sync_vault_keys was first written with four columns (user_id, kdf_params, wrapped_key,
-- created_at), and the browser's decrypt path then found it could not work: WebCrypto's
-- PBKDF2 needs the round count AND the per-user salt, and `kdf_params` as described in
-- section 8 had nowhere to put either. Two columns were added here rather than a 0008 being
-- written — `kdf_salt` and `kdf_version`, section 11 — and the reason is the header's
-- `users`-is-POPULATED sentence read the other way round. A populated table makes a shape
-- decision PERMANENT once a migration has been APPLIED, because there is a database whose
-- schema_migrations row claims it and whose rows cannot be rewritten. A migration NO
-- DEPLOYMENT has applied is still editable, because there is no such database: editing 0007
-- changes the shape a FRESH database gets and cannot strand an existing one, because none
-- exists. A second migration would have been strictly worse — a widening statement against a
-- table production has never seen, to add columns that table could simply have had — and it
-- would have left two shapes for the same table in the tree forever.
--
-- THE PRIVILEGE DOES NOT REPEAT, and that is the sentence ADR 0007's Consequences also
-- carries. By the time 0008 exists, applying it is the only forward path: a card that finds a
-- missing column in an APPLIED migration forward-fixes with a new file, never by editing the
-- one behind it. This paragraph is the record of the one time, not a standing licence.

CREATE TABLE IF NOT EXISTS sync_records (
    record_id  text        NOT NULL,
    user_id    text        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    payload    bytea       NOT NULL,
    version    bigint      NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, record_id)
);

CREATE TABLE IF NOT EXISTS sync_record_versions (
    user_id    text        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    next_ver   bigint      NOT NULL DEFAULT 1,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id)
);

CREATE TABLE IF NOT EXISTS sync_vault_keys (
    user_id        text        PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    kdf_params     text        NOT NULL,
    kdf_version    smallint    NOT NULL DEFAULT 1,
    kdf_salt       bytea       NOT NULL,
    wrapped_key    bytea       NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);