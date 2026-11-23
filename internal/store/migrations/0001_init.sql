-- 0001_init.sql — lever baseline schema.
--
-- This creates the concepts that device pairing needs in order to exist as a
-- later card: a device that can be authenticated, and a one-time code that can
-- be redeemed for it. It is schema only. No rows are seeded, no feature
-- behaviour is encoded, and nothing for settings sync or notifications is
-- guessed at here — those cards add their own migration rather than widening
-- this one after the fact.
--
-- Credentials are stored hashed. Both token_hash and code_hash hold the
-- lowercase hex SHA-256 produced by internal/auth.HashToken, so a database
-- dump does not hand out anything an attacker can present. The plaintext is
-- shown to the user once and never persisted.

-- schema_migrations records which files in this directory have been applied.
-- The runner creates it before reading it, so it is declared here too for the
-- benefit of anyone inspecting a fresh database by hand.
CREATE TABLE IF NOT EXISTS schema_migrations (
    name        text        PRIMARY KEY,
    applied_at  timestamptz NOT NULL DEFAULT now()
);

-- devices are the Archimedes installations that have paired with this lever.
-- A device authenticates with a bearer token; there are no passwords anywhere
-- in lever. revoked_at is the kill switch for a lost or retired machine: the
-- row stays so audit history survives, but the token stops working.
CREATE TABLE IF NOT EXISTS devices (
    id          text        PRIMARY KEY,
    name        text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    token_hash  text        NOT NULL UNIQUE,
    revoked_at  timestamptz
);

-- The lookup the auth middleware performs on every authenticated request is
-- "find the device whose token hash matches and is not revoked", so it is
-- served by the UNIQUE index on token_hash; this partial index keeps the
-- revoked check out of the hot path as the table grows.
CREATE INDEX IF NOT EXISTS devices_active_token_idx
    ON devices (token_hash)
    WHERE revoked_at IS NULL;

-- pairing_codes are the one-time codes a user pastes from Archimedes to pair a
-- new device. Only the hash is stored, and a code is worthless twice:
-- consumed_at is stamped inside the same transaction that creates the device,
-- which is what makes redemption atomic without needing a separate use log.
CREATE TABLE IF NOT EXISTS pairing_codes (
    code_hash    text        PRIMARY KEY,
    device_name  text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    consumed_at  timestamptz
);

-- Minting and expiry sweeps both ask "which codes are still redeemable", so the
-- index covers the expiry predicate rather than expires_at alone.
CREATE INDEX IF NOT EXISTS pairing_codes_live_idx
    ON pairing_codes (expires_at)
    WHERE consumed_at IS NULL;
