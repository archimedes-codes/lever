// Operator pause/resume control for notification_queue (migration 0016).
//
// PauseNotificationQueue sets paused_at on the singleton control row (id = 1)
// so claimNotificationsSQL stops claiming rows atomically across every lever
// process without touching any row's not_before retry schedule.
// ResumeNotificationQueue clears paused_at so rows resume on their existing
// schedules. NotificationQueueControlStatus reports the current pause state
// along with live in-flight, pending, and dead row counts.

package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// maxPausedReasonLen bounds the operator note persisted in paused_reason so a
// CLI invocation cannot store an unbounded payload in the control table.
const maxPausedReasonLen = 256

// NotificationQueueStatus describes the durable pause state of
// notification_queue together with live row counts for operator inspection.
type NotificationQueueStatus struct {
	Paused       bool
	PausedAt     *time.Time
	PausedReason string
	InFlight     int
	Pending      int
	Dead         int
}

const pauseNotificationQueueSQL = `INSERT INTO notification_queue_control (id, paused_at, paused_reason, updated_at)
VALUES (1, now(), NULLIF($1, ''), now())
ON CONFLICT (id) DO UPDATE
   SET paused_at = COALESCE(notification_queue_control.paused_at, now()),
       paused_reason = COALESCE(NULLIF($1, ''), notification_queue_control.paused_reason),
       updated_at = now()`

const resumeNotificationQueueSQL = `INSERT INTO notification_queue_control (id, paused_at, paused_reason, updated_at)
VALUES (1, NULL, NULL, now())
ON CONFLICT (id) DO UPDATE
   SET paused_at = NULL,
       paused_reason = NULL,
       updated_at = now()`

const notificationQueueControlStatusSQL = `SELECT c.paused_at,
       c.paused_reason,
       (SELECT count(*) FROM notification_queue WHERE status = 'sending') AS in_flight,
       (SELECT count(*) FROM notification_queue WHERE status = 'pending') AS pending,
       (SELECT count(*) FROM notification_queue WHERE status = 'dead') AS dead
  FROM (SELECT 1 AS id) AS singleton
  LEFT JOIN notification_queue_control AS c ON c.id = singleton.id`

// truncateUTF8Bytes trims s to at most maxBytes without splitting a multi-byte
// UTF-8 rune, preventing PostgreSQL SQLSTATE 22021 on non-ASCII operator notes.
func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// PauseNotificationQueue atomically pauses new claims across every worker
// sharing this database. Already-paused calls are idempotent and preserve the
// original paused_at timestamp. No row's not_before schedule is modified.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) PauseNotificationQueue(ctx context.Context, reason string) (NotificationQueueStatus, error) {
	if p.pool == nil {
		return NotificationQueueStatus{}, fmt.Errorf("store: pause notification queue: %w", ErrDisabled)
	}
	reason = truncateUTF8Bytes(strings.TrimSpace(reason), maxPausedReasonLen)

	if _, err := p.pool.Exec(ctx, pauseNotificationQueueSQL, reason); err != nil {
		return NotificationQueueStatus{}, fmt.Errorf("store: pause notification queue: %w", err)
	}
	return p.NotificationQueueControlStatus(ctx)
}

// ResumeNotificationQueue clears the durable pause barrier so workers resume
// claiming rows on their existing not_before schedules. Already-running calls
// are idempotent.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) ResumeNotificationQueue(ctx context.Context) (NotificationQueueStatus, error) {
	if p.pool == nil {
		return NotificationQueueStatus{}, fmt.Errorf("store: resume notification queue: %w", ErrDisabled)
	}

	if _, err := p.pool.Exec(ctx, resumeNotificationQueueSQL); err != nil {
		return NotificationQueueStatus{}, fmt.Errorf("store: resume notification queue: %w", err)
	}
	return p.NotificationQueueControlStatus(ctx)
}

// NotificationQueueControlStatus reads the durable pause state and current
// queue row counts (in-flight sending, pending, dead).
//
// Returns ErrDisabled when no pool exists.
func (p *PG) NotificationQueueControlStatus(ctx context.Context) (NotificationQueueStatus, error) {
	if p.pool == nil {
		return NotificationQueueStatus{}, fmt.Errorf("store: notification queue status: %w", ErrDisabled)
	}

	var (
		pausedAt     sql.NullTime
		pausedReason sql.NullString
		status       NotificationQueueStatus
	)
	err := p.pool.QueryRow(ctx, notificationQueueControlStatusSQL).Scan(
		&pausedAt, &pausedReason, &status.InFlight, &status.Pending, &status.Dead,
	)
	if err != nil {
		return NotificationQueueStatus{}, fmt.Errorf("store: notification queue status: %w", err)
	}
	if pausedAt.Valid {
		t := pausedAt.Time
		status.Paused = true
		status.PausedAt = &t
	}
	if pausedReason.Valid {
		status.PausedReason = pausedReason.String
	}
	return status, nil
}
