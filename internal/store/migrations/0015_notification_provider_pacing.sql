-- 0015_notification_provider_pacing.sql — durable per-provider/credential pacing state.
--
-- ADR: docs/decisions/0019-notification-queue-nonblocking-provider-pacing.md.
-- Replaces the worker-blocking sleep in internal/notify/queue_loop.go with durable
-- PostgreSQL-backed cooldown and in-flight reservation state so:
--   1. A long Retry-After on one provider never blocks unrelated rows in a batch.
--   2. Cooldowns survive process restarts and coordinate multiple lever processes
--      draining notification_queue concurrently against the same database.
--
-- Pacing keys are opaque, non-secret identifiers ("deployment:<channel>" or
-- "user:<channel>:<instance_id>"). No webhook URL, token, user key, email address,
-- or secret hash is ever stored here.
--
-- cooldown_until and reserved_until are nullable timestamptz columns rather than
-- -infinity defaults to avoid PostgreSQL 16 timestamp-subtraction errors. NULL means
-- "no active cooldown" or "not currently reserved".
--
-- There is NO down migration. migrations.Down returns DownUnsupported (runner.go).
-- The file ends on DDL, not a comment.

CREATE TABLE IF NOT EXISTS notification_provider_pacing (
    pacing_key     text        PRIMARY KEY,
    cooldown_until timestamptz,
    reserved_until timestamptz,
    reserve_token  uuid,
    updated_at     timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS notification_provider_pacing_purge_idx
    ON notification_provider_pacing (updated_at);
