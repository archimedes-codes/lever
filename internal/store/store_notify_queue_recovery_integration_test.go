//go:build integration

package store

import (
	"testing"
	"time"
)

// TestRecoveryCounterWritesLandInTheirOwnColumns proves the positional binding
// of both new fenced statements against PostgreSQL.
func TestRecoveryCounterWritesLandInTheirOwnColumns(t *testing.T) {
	p := openLiveNotificationPG(t)
	ctx := t.Context()

	userID := notificationTestUser(t, p, "recovery-columns")
	id, err := p.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}
	claimed, err := p.ClaimNotifications(ctx, 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimNotifications() = %d row(s), %v; want 1 row", len(claimed), err)
	}
	row := claimed[0].(NotificationRow)
	if row.Attempts != 1 || row.SendAttempts != 0 || row.InfraAttempts != 0 {
		t.Fatalf("claimed counters = attempts %d, send %d, infra %d; want 1, 0, 0", row.Attempts, row.SendAttempts, row.InfraAttempts)
	}

	authorized, err := p.MarkSendAttempted(ctx, id, row.Attempts)
	if err != nil || !authorized {
		t.Fatalf("MarkSendAttempted() = %v, %v; want true, nil", authorized, err)
	}
	beforeReschedule := time.Now()
	if err := p.RescheduleInfrastructure(ctx, id, row.Attempts, time.Minute, 3, "infrastructure"); err != nil {
		t.Fatalf("RescheduleInfrastructure() returned an error: %v", err)
	}

	got := readQueueRow(t, p, id)
	if got.sendAttempts != 1 {
		t.Errorf("send_attempts = %d, want 1", got.sendAttempts)
	}
	if got.infraAttempts != 3 {
		t.Errorf("infra_attempts = %d, want 3", got.infraAttempts)
	}
	if !got.notBefore.After(beforeReschedule.Add(45 * time.Second)) {
		t.Errorf("not_before = %v, want roughly 1 minute after %v", got.notBefore, beforeReschedule)
	}
	if got.status != "pending" || got.lockedUntil != nil || got.lastErrClass == nil || *got.lastErrClass != "infrastructure" {
		t.Errorf("rescheduled row = status %q, lease %v, class %v; want pending, NULL, infrastructure", got.status, got.lockedUntil, got.lastErrClass)
	}

	// A stale claim cannot authorize another send or clobber the reschedule.
	authorized, err = p.MarkSendAttempted(ctx, id, row.Attempts+1)
	if err != nil || authorized {
		t.Errorf("stale MarkSendAttempted() = %v, %v; want false, nil", authorized, err)
	}
	if err := p.RescheduleInfrastructure(ctx, id, row.Attempts+1, time.Second, 9, "infrastructure"); err != nil {
		t.Fatalf("stale RescheduleInfrastructure() returned an error: %v", err)
	}
	got = readQueueRow(t, p, id)
	if got.sendAttempts != 1 || got.infraAttempts != 3 || got.status != "pending" {
		t.Errorf("stale writes changed counters/status: send %d, infra %d, status %q", got.sendAttempts, got.infraAttempts, got.status)
	}
}
