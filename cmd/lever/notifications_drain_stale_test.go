//go:build integration

package main

// Stale-outcome fencing for RescheduleNotification, ParkNotification, and the
// two recovery counter writes (MarkSendAttempted and RescheduleInfrastructure),
// against a real PostgreSQL. The e2e file pins the stale COMPLETE arm; this
// file pins the arms that were never asserted end to end: a worker that
// claimed the row, lost its lease, and then tries to RESCHEDULE, PARK, or write
// a recovery counter after another worker reclaimed it at a higher attempt
// count.
//
// The fence is the same on every outcome statement: `AND status = 'sending'
// AND attempts = $N`. A stale worker's statement matches zero rows, which the
// store deliberately returns as nil rather than an error — a stale outcome is a
// no-op, not a failure. What the test proves is that the no-op is REAL: the row
// is still `sending` under the reclaiming worker's lease, its attempts counter
// is still the reclaimed count, and its lease is still the reclaiming worker's.
//
// IT NEEDS A REAL DATABASE and skips without LEVER_DATABASE_URL, in exactly
// the shape notifications_drain_e2e_test.go uses: a private schema per run,
// migrations applied into it, rows built through the real store writers. The
// helpers (openE2ENotificationPG, e2eTestUser, readE2EQueueRow) are shared with
// that file because both live in package main.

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

// TestDrainOneStaleRecoveryCounterWritesAfterReclamationAreNoOps pins the two
// recovery counter writes — MarkSendAttempted (the provider-send authorization)
// and RescheduleInfrastructure (the pre-send infrastructure reschedule) — under
// the same claim fence as the terminal statements. Worker 1 claims at
// attempts = 1, loses its lease, worker 2 reclaims at attempts = 2, and worker
// 1's late counter writes fenced at attempts = 1 change nothing: the row stays
// `sending` under worker 2's lease, send_attempts and infra_attempts stay at
// their reclaimed values, and worker 2's lease survives untouched.
//
// This is the acceptance criterion "stale counter writes cannot clobber the
// reclaiming worker": both new statements carry `AND status = 'sending' AND
// attempts = $n`, so a stale worker's write matches zero rows. MarkSendAttempted
// reports (false, nil) for the lost claim — the worker skips the send without
// recording an infrastructure failure — and RescheduleInfrastructure returns
// nil for the zero-row write, which is a stale-outcome no-op rather than an
// error.
func TestDrainOneStaleRecoveryCounterWritesAfterReclamationAreNoOps(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userID := e2eTestUser(t, pg, "stale-recovery-counters")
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

	// Worker 1's late send authorization, fenced at attempts = 1, matches zero
	// rows and reports the lost claim: (false, nil). No send is authorized and
	// send_attempts is not incremented.
	authorized, err := pg.MarkSendAttempted(ctx, id, worker1.Attempts)
	if err != nil {
		t.Fatalf("the stale MarkSendAttempted() returned an error: %v: a stale outcome is a no-op, not an error", err)
	}
	if authorized {
		t.Error("the stale MarkSendAttempted() = true, want false: the fence must report the lost claim so no send occurs")
	}

	// Worker 1's late infrastructure reschedule, fenced at attempts = 1, also
	// matches zero rows. It is a no-op, not an error, and it writes neither
	// infra_attempts nor last_error_class.
	if err := pg.RescheduleInfrastructure(ctx, id, worker1.Attempts, time.Now().Add(time.Hour), 9, "infrastructure"); err != nil {
		t.Fatalf("the stale RescheduleInfrastructure() returned an error: %v: a stale outcome is a no-op, not an error", err)
	}

	// The row is UNCHANGED: still `sending`, still at worker 2's attempt count,
	// still under worker 2's lease, with both counters at their reclaimed
	// values and no error class written.
	row := readE2EQueueRow(t, pg, id)
	if row.status != "sending" {
		t.Errorf("after the stale recovery writes the row's status is %q, want 'sending': the fence must prevent "+
			"a stale worker from moving a row the reclaiming worker now owns", row.status)
	}
	if row.attempts != worker2.Attempts {
		t.Errorf("after the stale recovery writes attempts = %d, want %d: the stale worker must not touch the counter",
			row.attempts, worker2.Attempts)
	}
	if row.sendAttempts != 0 {
		t.Errorf("after the stale recovery writes send_attempts = %d, want 0: the stale authorization must not increment the provider budget",
			row.sendAttempts)
	}
	if row.infraAttempts != 0 {
		t.Errorf("after the stale recovery writes infra_attempts = %d, want 0: the stale reschedule must not increment the infrastructure count",
			row.infraAttempts)
	}
	if row.lockedUntil == nil || !row.lockedUntil.Equal(*before.lockedUntil) {
		t.Errorf("after the stale recovery writes locked_until = %v, want %v: worker 2's lease must survive untouched",
			row.lockedUntil, before.lockedUntil)
	}
	if row.lastErrClass != nil {
		t.Errorf("after the stale recovery writes last_error_class = %v, want NULL: the stale worker's class must not land",
			row.lastErrClass)
	}
	if row.finalizedAt != nil {
		t.Errorf("after the stale recovery writes finalized_at = %v, want NULL", row.finalizedAt)
	}

	// Worker 2's own send authorization at attempts = 2 succeeds: the fence lets
	// the CURRENT owner through, and send_attempts becomes exactly 1.
	authorized, err = pg.MarkSendAttempted(ctx, id, worker2.Attempts)
	if err != nil {
		t.Fatalf("the current MarkSendAttempted() returned an error: %v", err)
	}
	if !authorized {
		t.Error("the current MarkSendAttempted() = false, want true: the current owner's authorization must land")
	}
	row = readE2EQueueRow(t, pg, id)
	if row.sendAttempts != 1 {
		t.Errorf("after the current authorization send_attempts = %d, want 1: one authorized provider send", row.sendAttempts)
	}
	if row.status != "sending" {
		t.Errorf("after the current authorization status = %q, want 'sending': the authorization does not change the status", row.status)
	}
}
