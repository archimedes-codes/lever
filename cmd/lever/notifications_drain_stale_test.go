//go:build integration

package main

// Stale-outcome fencing for RescheduleNotification and ParkNotification, against
// a real PostgreSQL. The e2e file pins the stale COMPLETE arm; this file pins the
// two arms that were never asserted end to end: a worker that claimed the row,
// lost its lease, and then tries to RESCHEDULE or PARK it after another worker
// reclaimed it at a higher attempt count.
//
// The fence is the same on all three terminal statements: `AND status = 'sending'
// AND attempts = $N`. A stale worker's statement matches zero rows, which the
// store deliberately returns as nil rather than an error — a stale outcome is a
// no-op, not a failure. What the test proves is that the no-op is REAL: the row
// is still `sending` under the reclaiming worker's lease, its attempts counter is
// still the reclaimed count, and its lease is still the reclaiming worker's.
//
// IT NEEDS A REAL DATABASE and skips without LEVER_DATABASE_URL, in exactly the
// shape notifications_drain_e2e_test.go uses: a private schema per run, migrations
// applied into it, rows built through the real store writers. The helpers
// (openE2ENotificationPG, e2eTestUser, readE2EQueueRow) are shared with that file
// because both live in package main.

import (
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/store"
)

// TestDrainOneStaleRescheduleAfterReclamationIsANoOp pins the stale RESCHEDULE
// arm: worker 1 claims at attempts = 1, loses its lease, worker 2 reclaims at
// attempts = 2, and worker 1's late RescheduleNotification fenced at attempts = 1
// changes nothing — the row stays `sending` under worker 2's lease, with worker
// 2's attempt count and worker 2's lease untouched.
func TestDrainOneStaleRescheduleAfterReclamationIsANoOp(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userID := e2eTestUser(t, pg, "stale-reschedule")
	id, err := pg.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}

	// Worker 1 claims at attempts = 1 with a lease that is about to expire.
	first, err := pg.ClaimNotifications(ctx, 1, time.Millisecond)
	if err != nil {
		t.Fatalf("the first ClaimNotifications() returned an error: %v", err)
	}
	if len(first) != 1 {
		t.Fatalf("the first claim returned %d row(s), want 1", len(first))
	}
	worker1 := first[0].(store.NotificationRow)
	if worker1.Attempts != 1 {
		t.Fatalf("the first claim reported attempts = %d, want 1", worker1.Attempts)
	}

	// The lease expires; worker 2 reclaims at attempts = 2 with a LONG lease.
	time.Sleep(10 * time.Millisecond)
	second, err := pg.ClaimNotifications(ctx, 1, time.Minute)
	if err != nil {
		t.Fatalf("the second ClaimNotifications() returned an error: %v", err)
	}
	if len(second) != 1 {
		t.Fatalf("the second claim returned %d row(s), want 1: the expired lease must be reclaimed", len(second))
	}
	worker2 := second[0].(store.NotificationRow)
	if worker2.Attempts != 2 {
		t.Fatalf("the second claim reported attempts = %d, want 2: a reclaimed row gets no free attempt", worker2.Attempts)
	}
	before := readE2EQueueRow(t, pg, id)
	if before.lockedUntil == nil {
		t.Fatal("the reclaimed row carries no lease: worker 2's claim must have leased it")
	}

	// Worker 1's late reschedule, fenced at attempts = 1, matches zero rows.
	// A stale outcome is a no-op, not an error.
	if err := pg.RescheduleNotification(ctx, id, worker1.Attempts, time.Now().Add(time.Hour), "timeout"); err != nil {
		t.Fatalf("the stale RescheduleNotification() returned an error: %v: a stale outcome is a no-op, not an error", err)
	}

	// The row is UNCHANGED: still `sending`, still at worker 2's attempt count,
	// still under worker 2's lease, with no error class written.
	row := readE2EQueueRow(t, pg, id)
	if row.status != "sending" {
		t.Errorf("after the stale reschedule the row's status is %q, want 'sending': the fence must prevent "+
			"a stale worker from moving a row the reclaiming worker now owns back to 'pending'", row.status)
	}
	if row.attempts != worker2.Attempts {
		t.Errorf("after the stale reschedule attempts = %d, want %d: the stale worker must not touch the counter",
			row.attempts, worker2.Attempts)
	}
	if row.lockedUntil == nil || !row.lockedUntil.Equal(*before.lockedUntil) {
		t.Errorf("after the stale reschedule locked_until = %v, want %v: worker 2's lease must survive untouched",
			row.lockedUntil, before.lockedUntil)
	}
	if row.lastErrClass != nil {
		t.Errorf("after the stale reschedule last_error_class = %v, want NULL: the stale worker's class must not land",
			row.lastErrClass)
	}
	if row.finalizedAt != nil {
		t.Errorf("after the stale reschedule finalized_at = %v, want NULL", row.finalizedAt)
	}

	// Worker 2's own reschedule at attempts = 2 succeeds: the fence lets the
	// CURRENT owner through.
	if err := pg.RescheduleNotification(ctx, id, worker2.Attempts, time.Now().Add(time.Hour), "timeout"); err != nil {
		t.Fatalf("the current RescheduleNotification() returned an error: %v", err)
	}
	row = readE2EQueueRow(t, pg, id)
	if row.status != "pending" {
		t.Errorf("after the current reschedule the row's status is %q, want 'pending'", row.status)
	}
	if row.lockedUntil != nil {
		t.Errorf("after the current reschedule the row is still leased (%v), want NULL", row.lockedUntil)
	}
	if row.lastErrClass == nil || *row.lastErrClass != "timeout" {
		t.Errorf("after the current reschedule last_error_class = %v, want \"timeout\"", row.lastErrClass)
	}
}

// TestDrainOneStaleParkAfterReclamationIsANoOp pins the stale PARK arm: worker 1
// claims at attempts = 1, loses its lease, worker 2 reclaims at attempts = 2, and
// worker 1's late ParkNotification fenced at attempts = 1 changes nothing — the
// row stays `sending` under worker 2's lease, not parked as `dead`.
func TestDrainOneStaleParkAfterReclamationIsANoOp(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userID := e2eTestUser(t, pg, "stale-park")
	id, err := pg.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}

	// Worker 1 claims at attempts = 1 with a lease that is about to expire.
	first, err := pg.ClaimNotifications(ctx, 1, time.Millisecond)
	if err != nil {
		t.Fatalf("the first ClaimNotifications() returned an error: %v", err)
	}
	if len(first) != 1 {
		t.Fatalf("the first claim returned %d row(s), want 1", len(first))
	}
	worker1 := first[0].(store.NotificationRow)
	if worker1.Attempts != 1 {
		t.Fatalf("the first claim reported attempts = %d, want 1", worker1.Attempts)
	}

	// The lease expires; worker 2 reclaims at attempts = 2 with a LONG lease.
	time.Sleep(10 * time.Millisecond)
	second, err := pg.ClaimNotifications(ctx, 1, time.Minute)
	if err != nil {
		t.Fatalf("the second ClaimNotifications() returned an error: %v", err)
	}
	if len(second) != 1 {
		t.Fatalf("the second claim returned %d row(s), want 1: the expired lease must be reclaimed", len(second))
	}
	worker2 := second[0].(store.NotificationRow)
	if worker2.Attempts != 2 {
		t.Fatalf("the second claim reported attempts = %d, want 2: a reclaimed row gets no free attempt", worker2.Attempts)
	}
	before := readE2EQueueRow(t, pg, id)
	if before.lockedUntil == nil {
		t.Fatal("the reclaimed row carries no lease: worker 2's claim must have leased it")
	}

	// Worker 1's late park, fenced at attempts = 1, matches zero rows.
	if err := pg.ParkNotification(ctx, id, worker1.Attempts, "validate"); err != nil {
		t.Fatalf("the stale ParkNotification() returned an error: %v: a stale outcome is a no-op, not an error", err)
	}

	// The row is UNCHANGED: still `sending`, still at worker 2's attempt count,
	// still under worker 2's lease, NOT parked as `dead`.
	row := readE2EQueueRow(t, pg, id)
	if row.status != "sending" {
		t.Errorf("after the stale park the row's status is %q, want 'sending': the fence must prevent a stale "+
			"worker from parking a row the reclaiming worker now owns", row.status)
	}
	if row.attempts != worker2.Attempts {
		t.Errorf("after the stale park attempts = %d, want %d: the stale worker must not touch the counter",
			row.attempts, worker2.Attempts)
	}
	if row.lockedUntil == nil || !row.lockedUntil.Equal(*before.lockedUntil) {
		t.Errorf("after the stale park locked_until = %v, want %v: worker 2's lease must survive untouched",
			row.lockedUntil, before.lockedUntil)
	}
	if row.lastErrClass != nil {
		t.Errorf("after the stale park last_error_class = %v, want NULL: the stale worker's class must not land",
			row.lastErrClass)
	}
	if row.finalizedAt != nil {
		t.Errorf("after the stale park finalized_at = %v, want NULL: a stale park must not finalise the row", row.finalizedAt)
	}

	// Worker 2's own park at attempts = 2 succeeds: the CURRENT owner can park.
	if err := pg.ParkNotification(ctx, id, worker2.Attempts, "validate"); err != nil {
		t.Fatalf("the current ParkNotification() returned an error: %v", err)
	}
	row = readE2EQueueRow(t, pg, id)
	if row.status != "dead" {
		t.Errorf("after the current park the row's status is %q, want 'dead'", row.status)
	}
	if row.finalizedAt == nil {
		t.Error("after the current park finalized_at = nil, want a stamp: a park finalises the row")
	}
	if row.lastErrClass == nil || *row.lastErrClass != "validate" {
		t.Errorf("after the current park last_error_class = %v, want \"validate\"", row.lastErrClass)
	}
}
