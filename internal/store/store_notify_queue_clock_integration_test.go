//go:build integration

package store

import (
	"testing"
	"time"
)

// The Postgres-clock reschedule against a real database: the delay is a
// DURATION the store adds to the database's `now()`, a negative delay clamps
// to "due now", and the claim's expired-lease arm carries the `not_before <=
// now()` guard that keeps a rescheduled row's delay honest.
//
// These tests reuse openLiveNotificationPG, notificationTestUser and
// readQueueRow from store_notify_queue_integration_test.go, and skip without
// LEVER_DATABASE_URL exactly like every other integration test in this package.

// TestRescheduleNotificationComputesNotBeforeOnTheDatabaseClock proves that a
// delay of 5 minutes lands `not_before` about 5 minutes in the future, measured
// against the database clock rather than a Go timestamp the caller computed.
func TestRescheduleNotificationComputesNotBeforeOnTheDatabaseClock(t *testing.T) {
	p := openLiveNotificationPG(t)
	ctx := t.Context()

	userID := notificationTestUser(t, p, "clock")
	id, err := p.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}
	claimed, err := p.ClaimNotifications(ctx, 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimNotifications() = %d row(s), %v; want 1 row", len(claimed), err)
	}

	// Read the database's own now() immediately before the reschedule, so the
	// assertion is against the same clock the statement uses.
	var dbNow time.Time
	if err := p.Pool().QueryRow(ctx, `SELECT now()`).Scan(&dbNow); err != nil {
		t.Fatalf("reading the database clock: %v", err)
	}

	const delay = 5 * time.Minute
	if err := p.RescheduleNotification(ctx, id, 1, delay, "timeout"); err != nil {
		t.Fatalf("RescheduleNotification() returned an error: %v", err)
	}

	row := readQueueRow(t, p, id)
	// not_before must be within a generous window around dbNow + delay: the
	// statement runs after dbNow was read, so it can only be later, and the
	// window absorbs any scheduling jitter on a loaded box.
	lower := dbNow.Add(delay).Add(-time.Second)
	upper := dbNow.Add(delay).Add(30 * time.Second)
	if row.notBefore.Before(lower) || row.notBefore.After(upper) {
		t.Errorf("not_before = %v, want within [%v, %v] (db now + %v)",
			row.notBefore, lower, upper, delay)
	}
	if row.status != "pending" {
		t.Errorf("status = %q, want 'pending'", row.status)
	}
	if row.lockedUntil != nil {
		t.Errorf("locked_until = %v, want NULL", row.lockedUntil)
	}
}

// TestRescheduleNotificationClampsANegativeDelayToNow proves that a negative
// delay does not write a timestamp in the past: the GREATEST clamp turns it
// into "due now", and the row is claimable immediately.
func TestRescheduleNotificationClampsANegativeDelayToNow(t *testing.T) {
	p := openLiveNotificationPG(t)
	ctx := t.Context()

	userID := notificationTestUser(t, p, "clamp")
	id, err := p.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}
	claimed, err := p.ClaimNotifications(ctx, 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimNotifications() = %d row(s), %v; want 1 row", len(claimed), err)
	}

	var dbNowBefore time.Time
	if err := p.Pool().QueryRow(ctx, `SELECT now()`).Scan(&dbNowBefore); err != nil {
		t.Fatalf("reading the database clock before reschedule: %v", err)
	}

	if err := p.RescheduleNotification(ctx, id, 1, -time.Hour, "timeout"); err != nil {
		t.Fatalf("RescheduleNotification() with a negative delay returned an error: %v", err)
	}

	row := readQueueRow(t, p, id)
	// The clamp means not_before is >= dbNowBefore (now() + interval '0'), not
	// now() - 1 hour. Comparing against PostgreSQL's own clock avoids false
	// failures under app-to-database clock skew.
	if row.notBefore.Before(dbNowBefore.Add(-time.Second)) {
		t.Errorf("not_before = %v, want >= %v (db now before reschedule) after the negative-delay clamp", row.notBefore, dbNowBefore)
	}

	// And the row IS claimable immediately, which is what "due now" means.
	reclaimed, err := p.ClaimNotifications(ctx, 1, time.Minute)
	if err != nil {
		t.Fatalf("ClaimNotifications() after the clamp returned an error: %v", err)
	}
	if len(reclaimed) != 1 {
		t.Fatalf("the row was not claimable immediately after a negative-delay reschedule: got %d row(s)", len(reclaimed))
	}
}

// TestExpiredLeaseWithFutureNotBeforeIsNotClaimed proves the claim's expired-
// lease arm carries the `not_before <= now()` guard: a `sending` row whose
// lease has expired but whose `not_before` is still in the future is NOT
// reclaimed. Without the guard the reclaim would discard the database clock's
// delay and hand the row to a second worker immediately.
func TestExpiredLeaseWithFutureNotBeforeIsNotClaimed(t *testing.T) {
	p := openLiveNotificationPG(t)
	ctx := t.Context()

	userID := notificationTestUser(t, p, "lease-guard")
	id, err := p.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}
	claimed, err := p.ClaimNotifications(ctx, 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimNotifications() = %d row(s), %v; want 1 row", len(claimed), err)
	}

	// Simulate a reschedule that moved not_before into the future while the
	// lease is still live, then expire the lease by direct SQL. The row is now
	// `sending` with an expired lease AND a future not_before.
	if _, err := p.Pool().Exec(ctx,
		`UPDATE notification_queue SET not_before = now() + interval '1 hour' WHERE id = $1`, id); err != nil {
		t.Fatalf("pushing not_before into the future: %v", err)
	}
	if _, err := p.Pool().Exec(ctx,
		`UPDATE notification_queue SET locked_until = now() - interval '1 minute' WHERE id = $1`, id); err != nil {
		t.Fatalf("expiring the lease: %v", err)
	}

	// The reclaiming claim must NOT take the row: the not_before guard keeps
	// the delay honest even though the lease has expired.
	reclaimed, err := p.ClaimNotifications(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("ClaimNotifications() returned an error: %v", err)
	}
	for _, element := range reclaimed {
		if got := element.(NotificationRow); got.ID == id {
			t.Error("a sending row with an expired lease but a FUTURE not_before was claimed: " +
				"the expired-lease arm must carry `not_before <= now()` or the database clock's delay is discarded")
		}
	}

	// Sanity: once not_before arrives, the expired lease DOES reclaim the row.
	if _, err := p.Pool().Exec(ctx,
		`UPDATE notification_queue SET not_before = now() - interval '1 minute' WHERE id = $1`, id); err != nil {
		t.Fatalf("moving not_before into the past: %v", err)
	}
	reclaimed, err = p.ClaimNotifications(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("the due ClaimNotifications() returned an error: %v", err)
	}
	if len(reclaimed) != 1 {
		t.Fatalf("the row was not reclaimed once not_before arrived: got %d row(s), want 1", len(reclaimed))
	}
}
