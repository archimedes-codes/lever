-- 0016_notification_queue_control.sql — durable operator pause/resume barrier for notification_queue.
--
-- ADR: docs/decisions/0020-notification-queue-operator-pause-and-credential-revocation.md.
-- Gives operators a queue-only pause control (`lever queue pause|resume|status`)
-- that stops new claims atomically across every lever process, covers rows enqueued
-- during the pause, lets in-flight deliveries finish cleanly, and resumes without
-- modifying any row's not_before retry schedule.
--
-- CHECK (id = 1) enforces a singleton control row. paused_at IS NOT NULL is the
-- atomic barrier evaluated inside claimNotificationsSQL.
--
-- There is NO down migration. migrations.Down returns DownUnsupported (runner.go).
-- The file ends on DDL, not a comment.

CREATE TABLE IF NOT EXISTS notification_queue_control (
    id            smallint    PRIMARY KEY CHECK (id = 1),
    paused_at     timestamptz,
    paused_reason text,
    updated_at    timestamptz NOT NULL DEFAULT now()
);

INSERT INTO notification_queue_control (id)
VALUES (1)
ON CONFLICT (id) DO NOTHING;
