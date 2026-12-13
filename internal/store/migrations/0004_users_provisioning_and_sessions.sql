-- 0004_users_provisioning_and_sessions.sql — the human front door's schema.
--
-- ADR: docs/decisions/0003-human-session-and-federated-subject-scoping.md (accepted,
-- 2026-12-12). Research: docs/research/oidc-human-front-door.md and the six angle reports
-- beside it, notably oidc-subject-scoping.md (F1-F4) and human-session-designs.md.
--
-- Two things land here because the second needs the first: a `users` row scoped by
-- (provider label, subject) instead of by a bare globally-unique subject, and a `sessions`
-- table holding one row per signed-in browser. This is the card that gives `users` a
-- writer, so it is also the first migration in this repo that changes a column another
-- migration created.
--
-- THERE IS NO DOWN MIGRATION, and statement 3 is the reason that matters most here.
-- migrations.Down returns DownUnsupported (runner.go), so a schema change that removes a
-- constraint is permanent by construction. Everything below was settled before it was
-- written rather than after, because there is no rollback to fall back on.

-- ---------------------------------------------------------------------------------------
-- 1. oidc_issuer_label — the CONFIGURED namespace label, NOT the raw iss claim.
--
-- NOT NULL IS LOAD-BEARING, NOT TIDINESS, AND THE FAILURE MODE IS SILENT. A nullable
-- column in a unique index does not dedupe, because PostgreSQL treats NULLs as distinct
-- from each other and from every value. The upsert is `ON CONFLICT (oidc_issuer_label,
-- oidc_subject)`, so with a NULL label the conflict target never matches, every login
-- inserts a new row, and NOTHING reports an error -- the account table grows one stranger
-- per sign-in forever. Measured on PG 16.16 with the bare-subject constraint from 0002
-- already dropped, which is the state this file leaves the table in:
--
--     two identical upsert(label=NULL, subject='x')  ->  2 rows, 2 distinct ids
--     two identical upsert(label='',  subject='x')   ->  1 row
--
-- A DEFAULT '' plus NOT NULL makes the empty label a legal-but-meaningless value that
-- STILL dedupes, and the writer this migration exists for rejects "" before it reaches the
-- store. So the failure mode is a loud startup-or-request error naming the variable, not a
-- silent duplicate that surfaces months later as a full disk.
--
-- THE DIVERGENCE FROM THE RESEARCH, STATED SO A READER DOES NOT HAVE TO FIND THE DIFF.
-- docs/research/oidc-subject-scoping.md recommends keying on the raw issuer and requiring
-- it NOT NULL -- its closing recommendation is "oidc_issuer (NOT NULL, the configured
-- provider label ...)" plus an "optionally a third non-keyed oidc_iss text for the raw
-- claim value", and its measured retrofit (ADD COLUMN 1.1 ms, ADD CONSTRAINT UNIQUE 2.4 ms,
-- SET NOT NULL 1.0 ms, ~5 ms total on the empty table) includes the SET NOT NULL step. This
-- migration keys on an operator-chosen LABEL under a different column name and keeps the
-- raw `iss` in an unkeyed audit column. The reason the label rather than the claim: `iss`
-- is not stable across proxy re-hosting, trailing-slash drift or Google's scheme variance,
-- while a label chosen once by the operator is. ADR 0003 records that as a change to the
-- decision rather than an implementation detail.
--
-- THE LABEL IS A POLICY, AND THE POLICY IS ONE LABEL PER TRUST ROOT. Two Authentik
-- instances configured under one label collide, and that collision is silent: the second
-- instance's subjects would resolve to the first instance's users. The uniqueness below is
-- exactly as strong as the operator's labelling. This is stated here and in ADR 0003 rather
-- than left implicit, because no constraint can enforce it.
ALTER TABLE users ADD COLUMN IF NOT EXISTS oidc_issuer_label text NOT NULL DEFAULT '';

-- 2. oidc_issuer — the RAW iss claim, FOR AUDIT ONLY, NEVER KEYED. The question it answers
-- is "which exact issuer string did this row's token carry?", which is a question you can
-- only answer after the fact and cannot answer from the label.
--
-- DELIBERATELY NOT NOT NULL. A row minted by internal/cmd/mintpair has no issuer at all:
-- that path creates an owner for a pairing code without any federated login, and a NOT NULL
-- here would either reject it or force a placeholder that then looks like a real issuer in
-- every audit query. This is the one column in the file where NULL is the honest value
-- rather than a hazard, and it is safe precisely because nothing keys on it.
ALTER TABLE users ADD COLUMN IF NOT EXISTS oidc_issuer text;

-- 3. THE IRREVERSIBLE STATEMENT. 0002_users_and_owner.sql declared
-- `oidc_subject text NOT NULL UNIQUE`, so `users` carries a bare globally-unique subject
-- with an AUTO-GENERATED constraint name: measured on PG 16.16, `CREATE TABLE` with an
-- inline UNIQUE names it `users_oidc_subject_key`, contype 'u'. Drop it by that name,
-- guarded with IF EXISTS so a database that never ran 0002 -- or one where a forward-fixing
-- migration already removed it -- still applies cleanly.
--
-- WHAT THIS WEAKENS, AND WHAT IT STRENGTHENS. oidc_subject stops being globally unique, so
-- the same `sub` string may appear under two labels. That is the correct answer, not a
-- regression: RFC 7519 section 4.1.2 and OIDC Core section 5.7 both refuse to grant the
-- property the old column enforced, and the survey in oidc-subject-scoping.md found zero
-- systems among Keycloak, GitLab, Grafana, Ory Kratos and Authentik storing a bare
-- globally-unique `sub`. What replaces it is stronger in the axis that matters -- (label,
-- subject) is unique, so one human cannot be provisioned twice by one provider -- and it is
-- weaker in the axis the old key only appeared to cover, since the pair is only as strong as
-- the operator's labelling. Both halves are in ADR 0003.
--
-- WHY THE TWO-PHASE NOT VALID DANCE 0002 DESCRIBES DOES NOT APPLY HERE. 0002 says an owner
-- column added later "normally needs the two-phase NOT VALID + VALIDATE CONSTRAINT dance".
-- For a UNIQUE constraint that dance DOES NOT EXIST: measured on PG 16.16,
-- `ALTER TABLE ... ADD CONSTRAINT ... UNIQUE ... NOT VALID` fails with "UNIQUE constraints
-- cannot be marked NOT VALID" (the grammar allows NOT VALID for CHECK and FK only). The
-- non-blocking path for a UNIQUE key is CREATE UNIQUE INDEX CONCURRENTLY plus
-- ADD CONSTRAINT ... UNIQUE USING INDEX, which is what 0002's own research corrected.
--
-- WHICH IS MOOT TODAY, AND THAT IS WHY THIS FILE CAN BE SIMPLE. `users` is empty: the only
-- INSERT INTO users anywhere in the tree is a test fixture, and nothing provisions a user
-- yet. The whole retrofit measured ~5 ms on the empty table (1.1 ms for the column, 2.4 ms
-- for the key, 1.0 ms for the NOT NULL), and a fresh CREATE UNIQUE INDEX needs no
-- CONCURRENTLY at all because there is nothing to block. Doing this now is free; doing it
-- after the first sign-in costs a backfill UPDATE measured at 2 129 ms on a 200 000-row
-- table, plus a 134.5 ms dedup scan, plus the label backfill decision nobody has made.
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_oidc_subject_key;

-- 4. THE REPLACEMENT KEY, AND IT MUST BE AN UNQUALIFIED INDEX.
--
-- A unique INDEX rather than a table constraint, so the lookup and the upsert's ON CONFLICT
-- target share one name: `ON CONFLICT (oidc_issuer_label, oidc_subject)` infers this index
-- by its columns, with no need to spell an index name in Go.
--
-- NO WHERE CLAUSE, ON PAIN OF A RUNTIME FAILURE. The ON CONFLICT inference target is a
-- unique index, and PostgreSQL will NOT infer a PARTIAL index unless the query's WHERE
-- clause implies the index's -- which an upsert has no reason to spell. A
-- `WHERE oidc_issuer_label IS NOT NULL` here would look redundant next to statement 1's
-- NOT NULL and would in fact break the upsert with "no unique or exclusion constraint
-- matching the ON CONFLICT specification". TestProvisioningMigrationDoesNotWidenTheBaseline
-- greps this statement for WHERE and fails if it reappears.
CREATE UNIQUE INDEX IF NOT EXISTS users_subject_idx ON users (oidc_issuer_label, oidc_subject);

-- 5. sessions — one row per signed-in browser. ADR 0003's owner decision 1: a human session
-- is a server-side Postgres row, so revocation is deleting a row and expiry is enforced
-- server-side rather than trusted to the client's clock.
--
-- ID_HASH, NOT ID. The session id is a LIVE BEARING CREDENTIAL: whoever holds it is
-- signed in. AGENTS.md says "Hash tokens before storing", and this schema has done that
-- since 0001 -- devices.token_hash, pairing_codes.code_hash. A plaintext sessions.id would
-- mean `SELECT * FROM sessions`, or any leaked backup, hands an attacker every signed-in
-- browser at once.
--
-- WHAT IS STORED, PRECISELY: the lowercase hex SHA-256 of the session id -- the same
-- CONSTRUCTION internal/store's unexported hashToken produces, and byte-identical to
-- internal/auth.HashToken. It is described as a construction rather than a call on purpose:
-- internal/store must NEVER import internal/auth (store_pairing.go and store_errors.go both
-- say so, and it is why hashToken is duplicated there), so nothing here or in the store
-- layer calls into auth. If this value is ever COMPARED rather than looked up by index, use
-- crypto/subtle.ConstantTimeCompare, exactly as auth.TokenMatches does.
--
-- WHY A SESSION CAN BE HASHED WHERE THIS REPO ALREADY HASHES EVERYTHING. A pairing code is
-- shown once and lost, so the user needs the plaintext and the database cannot keep it. A
-- session id is the opposite: the plaintext only ever needs to exist in the cookie, and the
-- browser presents it again on every request, so the human never has to see it a second
-- time. The hash costs nothing in usability and buys the dump-safety above, which is why
-- hashing a session was never actually a question -- a reader who knows device tokens are
-- hashed will otherwise ask.
--
-- ON DELETE CASCADE HERE IS A DELIBERATE ASYMMETRY, NOT AN OVERSIGHT, and 0002's SET NULL
-- on devices.user_id and pairing_codes.user_id stays exactly as it is. A device whose owner
-- was deleted keeps its row and becomes unowned -- 0002's recorded choice, and the only one
-- that keeps a claim working. A session for a deleted user is MEANINGLESS: it authenticates
-- a browser as somebody who no longer exists, so it must not survive them. Two columns, two
-- answers, both deliberate.
--
-- last_seen_at is NULLABLE WITH NO DEFAULT AND NO INDEX, following 0003's reasoning for
-- devices.last_used_at rather than reinventing it: NULL means "never used since this column
-- existed", `DEFAULT now()` would claim every session was just seen, and an index here is
-- write amplification for a column nothing filters on. It is a VISIBILITY signal and
-- nothing branches on it -- no idle timeout, no inactivity expiry.
--
-- NO user_agent AND NO CLIENT ADDRESS. CONTEXT.md is explicit that a client address is an
-- unverified claim about a network path, so it identifies a ROUTE, never a person; storing
-- one per session is a second copy of a claim that was never verified, on a table whose
-- whole job is authentication. A user-agent string has the same problem plus a privacy cost
-- and no reader.
CREATE TABLE IF NOT EXISTS sessions (
    id_hash       text        PRIMARY KEY,
    user_id       text        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    last_seen_at  timestamptz
);

-- The expiry sweep asks "which sessions have lapsed", so this is the one index the table
-- earns: an equality-or-range predicate that runs on every sweep, on rows that are deleted
-- rather than updated, so there is no 0003-style write-amplification argument against it.
CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions (expires_at);

-- users.id generation is NOT decided here. It is `gen_random_uuid()::text`, the pattern the
-- store SQL already uses -- with a correction worth recording because it is easy to misread:
-- that pattern is established in STORE SQL, NOT in migrations. 0001 through 0003 contain no
-- gen_random_uuid call, because migrations create tables and the store inserts rows.
-- gen_random_uuid() is core since PostgreSQL 13, which is this repo's schema floor, and the
-- schema is tested on 16.