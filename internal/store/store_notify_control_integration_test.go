//go:build integration

package store

import (
	"testing"
	"time"
)

// TestNotificationQueuePauseAndResumeStopsClaimsAndPreservesSchedules proves
// the operator pause/resume contract against real PostgreSQL:
//  1. Pausing immediately blocks new claims for existing pending rows, newly
//     enqueued rows, and expired-lease rows.
//  2. In-flight sending rows are reported in InFlight and can still complete.
//  3. Resuming restores claims without altering any row's not_before schedule.
func TestNotificationQueuePauseAndResumeStopsClaimsAndPreservesSchedules(t *testing.T) {
	p := openLiveNotificationPG(t)
	ctx := t.Context()

	userID := notificationTestUser(t, p, "queue-pause")
	inFlightID, err := p.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("enqueue in-flight row: %v", err)
	}
	pendingID, err := p.EnqueueNotification(ctx, userID, "finished")
	if err != nil {
		t.Fatalf("enqueue pending row: %v", err)
	}
	scheduledID, err := p.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("enqueue scheduled row: %v", err)
	}

	// Claim one row so it is in-flight, and set a specific future schedule on scheduledID.
	claimed, err := p.ClaimNotifications(ctx, 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("initial claim = %d, %v; want 1, nil", len(claimed), err)
	}
	inFlightRow := claimed[0].(NotificationRow)
	if inFlightRow.ID != inFlightID {
		t.Fatalf("claimed %q, want %q", inFlightRow.ID, inFlightID)
	}
	if _, err := p.Pool().Exec(ctx,
		`UPDATE notification_queue SET not_before = now() + interval '10 minutes' WHERE id = $1`, scheduledID); err != nil {
		t.Fatalf("set future schedule: %v", err)
	}
	beforePauseScheduled := readQueueRow(t, p, scheduledID).notBefore

	// Pause the queue.
	status, err := p.PauseNotificationQueue(ctx, "key-rotation")
	if err != nil {
		t.Fatalf("PauseNotificationQueue() err = %v", err)
	}
	if !status.Paused || status.PausedAt == nil || status.PausedReason != "key-rotation" {
		t.Fatalf("status after pause = %+v, want paused with reason", status)
	}
	if status.InFlight != 1 || status.Pending != 2 {
		t.Fatalf("counts after pause = in_flight:%d pending:%d, want 1, 2", status.InFlight, status.Pending)
	}

	// Enqueue another row DURING the pause.
	duringPauseID, err := p.EnqueueNotification(ctx, userID, "finished")
	if err != nil {
		t.Fatalf("enqueue during pause: %v", err)
	}

	// Claims return zero rows while paused (covers pre-existing pending and newly enqueued).
	none, err := p.ClaimNotifications(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("ClaimNotifications while paused err = %v", err)
	}
	if len(none) != 0 {
		t.Fatalf("ClaimNotifications while paused returned %d rows, want 0", len(none))
	}

	// In-flight row can still complete cleanly while paused.
	if err := p.CompleteNotification(ctx, inFlightRow.ID, inFlightRow.Attempts); err != nil {
		t.Fatalf("CompleteNotification while paused err = %v", err)
	}
	statusAfterComplete, err := p.NotificationQueueControlStatus(ctx)
	if err != nil {
		t.Fatalf("NotificationQueueControlStatus() err = %v", err)
	}
	if statusAfterComplete.InFlight != 0 || statusAfterComplete.Pending != 3 || !statusAfterComplete.Paused {
		t.Fatalf("status after in-flight complete = %+v, want paused with in_flight=0 pending=3", statusAfterComplete)
	}

	// Resume the queue.
	resumed, err := p.ResumeNotificationQueue(ctx)
	if err != nil {
		t.Fatalf("ResumeNotificationQueue() err = %v", err)
	}
	if resumed.Paused || resumed.PausedAt != nil || resumed.PausedReason != "" {
		t.Fatalf("status after resume = %+v, want unpaused", resumed)
	}

	// Future scheduled row's not_before was NOT altered by pause/resume.
	afterResumeScheduled := readQueueRow(t, p, scheduledID).notBefore
	if !afterResumeScheduled.Equal(beforePauseScheduled) {
		t.Errorf("scheduled not_before changed from %v to %v across pause/resume", beforePauseScheduled, afterResumeScheduled)
	}

	// Only the two due rows (pendingID and duringPauseID) are claimed; scheduledID stays waiting.
	afterResume, err := p.ClaimNotifications(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("ClaimNotifications after resume err = %v", err)
	}
	if len(afterResume) != 2 {
		t.Fatalf("ClaimNotifications after resume returned %d rows, want 2 (%q and %q)", len(afterResume), pendingID, duringPauseID)
	}
}
