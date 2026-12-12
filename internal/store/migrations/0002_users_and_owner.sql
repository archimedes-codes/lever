-- 0002_users_and_owner.sql — users, and the owner columns that reference them.
--
-- ADR: docs/decisions/0001-users-table-and-federated-identity.md (accepted, 2026-12-06).
-- That ADR is binding and its Consequences section is why this file exists rather than a
-- widening of the baseline:
--
--   "0001_init.sql is pinned by internal/store/migrations/migrations_test.go and must not be
--    widened, so `users` and the `devices.user_id` FK land in `0002`, and `pairing_codes`
--    needs its own `user_id` column so the claim can copy the owner onto the device."
--
-- The pin is positional, not lexical: TestReadBaseline reads "0001_init.sql" and asserts seven
-- required substrings and three forbidden ones over THAT FILE ONLY. Nothing in the tree would
-- fail if someone "helpfully" moved this DDL into 0001 — the only enforcement of
-- "do not widen the baseline" is the ADR, ARCHITECTURE.md ("Do not widen a file for a new
-- feature") and reviewer attention. Do not do it.
--
-- Both owner columns are NULLABLE, and that is the point rather than a compromise: signup,
-- OIDC and user provisioning were out of scope for THIS card (ADR 0001) — a note still
-- true of 0002's own time; the writer that populates `users` landed later, with the
-- front door (auth.UserService.Provision, 0004_users_provisioning_and_sessions.sql) —
-- so nothing populated `users` in this
-- card. A NOT NULL on pairing_codes.user_id would make it impossible to mint a code for anyone,
-- which would make the card's own acceptance criteria unreachable. `userID` is a string
-- throughout the Go layer, and "" means "no owner"; the store maps "" to NULL.
--
-- ON DELETE SET NULL is a recorded choice, not a guess: there is no user-deletion path yet, so
-- the behaviour is unobservable today, but it is the only option that keeps a claim working for
-- a device whose owner was deleted. Changing it later needs a forward-fixing migration —
-- migrations.Down refuses (migrations.DownUnsupported), so there is no rollback to fall back on.

-- The `users` table and the two ALTERs that reference it are ONE unit, and the
-- order inside this file is load-bearing rather than cosmetic: `devices.user_id`
-- references `users (id)`, so `users` must be created first. PostgreSQL resolves
-- a REFERENCES target at ALTER time, so an ALTER naming a table that does not
-- exist yet fails with 42P01 — and it does so on a FRESH database, because
-- migrations' TestUpAppliesTheBaseline resets the schema and runs Up from
-- scratch. A live database that already has both tables is unaffected, which is
-- what makes this mistake easy to ship and hard to see locally.
--
-- users is the ownership subject for settings sync (card tsk_e40c702d). It is deliberately
-- minimal: id plus the federated subject, and nothing else.
--
-- No email, no display name, no scope column. The asymmetry that justifies this is from
-- research F8: adding a column later is a cheap additive ALTER on a small table, while adding
-- an owner column later takes a SHARE ROW EXCLUSIVE lock and normally needs the two-phase
-- NOT VALID + VALIDATE CONSTRAINT dance. oidc_subject is UNIQUE now because the federated
-- provider is the only way in, and a UNIQUE constraint added later to a populated table is the
-- expensive direction. Per-device *scope* (user / machine / machine-overridable, per VS Code's
-- model) is a separate dimension and a pure additive ALTER when it is decided.
--
-- CORRECTION, landed with the users writer. The paragraph above generalises research F8's
-- argument two ways too far, and a reader who trusts it draws the wrong conclusion about
-- `oidc_subject text NOT NULL UNIQUE` below. Both corrections are measured, in
-- docs/research/oidc-subject-scoping.md ("The crux, verified: NOT VALID is impossible for
-- UNIQUE") and docs/research/oidc-human-front-door.md:
--
--   1. F8 was arguing about a FOREIGN KEY on `devices` — a SHARE ROW EXCLUSIVE lock plus
--      re-auditing every query for a tenant predicate. Generalising that to a UNIQUENESS KEY
--      on a table with zero rows and zero readers does not follow: there is no query to
--      re-audit, and the two-column retrofit measured ~5 ms on the empty table against
--      seconds on a populated one.
--
--   2. The "two-phase NOT VALID + VALIDATE CONSTRAINT dance" DOES NOT EXIST for a UNIQUE
--      constraint. Re-measured on PG 16.16 while writing this comment:
--
--          ALTER TABLE t ADD CONSTRAINT uq_a UNIQUE (a) NOT VALID;
--          ERROR:  UNIQUE constraints cannot be marked NOT VALID
--          ALTER TABLE t ADD CONSTRAINT ck CHECK (a IS NOT NULL) NOT VALID;
--          ALTER TABLE              -- CHECK can be NOT VALID; UNIQUE cannot
--
--      The non-blocking path for a UNIQUE key is CREATE UNIQUE INDEX CONCURRENTLY plus
--      ADD CONSTRAINT ... UNIQUE USING INDEX, which F8 never considered because it was
--      arguing about FKs.
--
-- ADR: docs/decisions/0003-human-session-and-federated-subject-scoping.md is the decision
-- that acts on this, and 0004_users_provisioning_and_sessions.sql is where it lands: it drops
-- the bare globally-unique key declared below and replaces it with a composite unique index
-- over the configured issuer label and the subject, keying on a label plus the subject rather
-- than on the subject alone.
--
-- The DDL below is NOT changed by this correction, and must not be: a migration that already
-- ran is history, migrations.Down refuses (migrations.DownUnsupported), and 0004 forward-fixes
-- the schema instead. Read the `UNIQUE` below as "the state as of 0002", superseded by 0004.
--
-- This correction deliberately names neither the label column nor the replacement index:
-- TestProvisioningMigrationDoesNotWidenTheBaseline greps THIS FILE for both names and fails if
-- either appears here, because a comment that names them reads like DDL that was moved across
-- files — which is the exact mistake that test exists to catch. Read 0004 for both.
CREATE TABLE IF NOT EXISTS users (
    id            text        PRIMARY KEY,
    oidc_subject  text        NOT NULL UNIQUE,
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- devices.user_id: who owns the machine. NULL means unowned, which is the state every device
-- is in until the website card lands.
ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS user_id text
    REFERENCES users (id) ON DELETE SET NULL;

-- pairing_codes.user_id: the user the code was minted FOR. The claim copies it onto the device
-- it creates, so `RETURNING user_id` on the claim's UPDATE is the only way the claim learns the
-- owner without an extra round trip. This column is what ADR 0001's Consequences section
-- requires; without it the device a code produces would have no owner at all.
ALTER TABLE pairing_codes
    ADD COLUMN IF NOT EXISTS user_id text
    REFERENCES users (id) ON DELETE SET NULL;

-- Index note, for whoever reads this next: `token_hash UNIQUE` (0001_init.sql:31) already
-- serves an equality lookup on its own, so `devices_active_token_idx` (0001_init.sql:39-41) is
-- redundant for that lookup. It is kept deliberately and is NOT worth a schema change: it is a
-- partial index over `WHERE revoked_at IS NULL`, which is a narrower and cheaper structure than
-- the UNIQUE index for the "find an active device by token" hot path, and it is asserted to
-- exist by runner_integration_test.go. Do not "optimise" it away, and do not add a third.
--
-- Both new user_id columns are left unindexed. No query in this card filters or joins on them,
-- and an index on a column that is NULL for every row today would be pure write amplification.
-- Add one when a query needs it, not before.