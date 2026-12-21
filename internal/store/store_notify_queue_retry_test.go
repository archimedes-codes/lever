//go:build integration

// EXECUTED, on a real PostgreSQL 16, and it found a bug on the way.
//
// This file shipped with the opposite note: "THIS FILE HAS NEVER BEEN EXECUTED — the box
// that wrote it had no Postgres, no docker and no postgres binaries." That is now false.
// The suite has been run against PostgreSQL 16.16 (podman, `postgres:16-alpine`, the same
// image `make db-up` names), and
// TestReschedulePutsTheRowBackInTheQueueAndItIsClaimedASecondTime — the proof of this
// card's central feature, claim → reschedule → the wait elapses → claim again with
// attempts = 2 — PASSES.
//
// THE RUN WAS NOT A RUBBER STAMP. It failed first, and the failures were the point:
//   - migration 0009 had four `//` comment lines, which PostgreSQL cannot parse, so
//     `migrate up` could not create notification_queue AT ALL and lever did not boot
//     against a real database;
//   - rescheduleNotificationSQL numbered its placeholders $1/$3/$4, so every reschedule
//     failed with SQLSTATE 42P18. The retry POLICY ran and was unit-tested; what never
//     happened was its effect on the row — the row stayed `sending` with its lease
//     intact and came back when the lease expired (measured: attempts = 2), so the
//     computed backoff was thrown away and the attempt was lost rather than the
//     notification. See store_sql_placeholders_test.go's header for the precise cost.
// Both are fixed, and both now have a guard that runs WITHOUT a database. Neither was
// findable by reading: the first is a syntax error only a server reports, the second is a
// binding rule that lives in the server's parser rather than in the string.
//
// The lesson the next card in this area should take is the narrow one — a no-database test
// can pin a statement's text and still miss that the server refuses it.

package store

import (
	"testing"
	"time"
)

// TestReschedulePutsTheRowBackInTheQueueIsTheRetry'sEndToEndProof is the assertion whose
// absence let the card's central feature ship broken, and it is written out in full
// because the shorter version of it — "the row is not claimable YET" — passes on code
// where the retry never happens at all.
//
// THE BUG IT PROVES AWAY. RescheduleNotification used to write not_before,
// last_error_class and a cleared lease and NEVER a status, so the row stayed at
// `sending` — and the claim reads `(status = 'pending' AND not_before <= now()) OR
// (status = 'sending' AND locked_until < now())`, so the row was unreachable by every
// statement in the tree: the first arm wants 'pending' and the second wants a lease
// this statement has just cleared. It was not claimable, not `sent`, not `dead`:
// PurgeNotifications never saw it, the dead-letter count never saw it, and the
// notification was gone. A test that stopped at "not claimable yet" cannot tell that
// state from a healthy backoff, because BOTH are "not claimable yet". The missing step
// was the clock.
//
// SO THE TEST DRIVES THE WHOLE CYCLE: claim -> retryable failure -> reschedule -> the
// wait elapses -> claim AGAIN, with attempts = 2 on the second claim. The claim's own
// increment is what makes 2 the right answer and not 1, and asserting it is what proves
// a reclaimed row does not get a free attempt.
//
// IT NEEDS A REAL DATABASE. The state machine here is four statements' WHERE clauses
// and PostgreSQL's own evaluation of them, and an in-memory double would be the test
// asserting its own fixture rather than the store. The clock is advanced by DIRECT
// SQL rather than by sleeping, in the shape TestPurgeNotifications… already uses: no
// store method backdates or forward-dates a row and gains one for a test's benefit.
func TestReschedulePutsTheRowBackInTheQueueAndItIsClaimedASecondTime(t *testing.T) {
	p := openLiveNotificationPG(t)
	ctx := t.Context()

	userID := notificationTestUser(t, p, "retry-cycle")
	id, err := p.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}

	// ATTEMPT 1: the claim, which is also the statement that spends the attempt.
	first, err := p.ClaimNotifications(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("the first ClaimNotifications() returned an error: %v", err)
	}
	if len(first) != 1 {
		t.Fatalf("the first claim returned %d row(s), want 1", len(first))
	}
	row, ok := first[0].(NotificationRow)
	if !ok {
		t.Fatalf("the claimed element is %T, want store.NotificationRow", first[0])
	}
	if row.ID != id {
		t.Fatalf("the first claim took %q, want %q", row.ID, id)
	}
	if row.Attempts != 1 {
		t.Fatalf("the first claim reported attempts = %d, want 1: the claim increments the counter", row.Attempts)
	}

	// THE RETRYABLE FAILURE. This is the shape the worker's RescheduleNotification
	// call has: a `not_before` in the future and a CLASS rather than an error's text.
	if err := p.RescheduleNotification(ctx, id, 1, time.Now().Add(5*time.Second), "timeout"); err != nil {
		t.Fatalf("RescheduleNotification() returned an error: %v", err)
	}

	// The row is BACK IN THE QUEUE and not merely "unleased". This is the assertion
	// the shipped code failed: `sending` here means no statement can ever claim it.
	rescheduled := readQueueRow(t, p, id)
	if rescheduled.status != "pending" {
		t.Fatalf("after RescheduleNotification the row's status is %q, want 'pending': the claim "+
			"reads `status = 'pending'`, so a row left at 'sending' is orphaned — not claimable, not "+
			"terminal, invisible to PurgeNotifications and to the dead-letter count", rescheduled.status)
	}
	if rescheduled.finalizedAt != nil {
		t.Errorf("after RescheduleNotification the row carries finalized_at %v, want NULL: a row "+
			"scheduled for a second attempt is not finished, and 0009's CHECK would reject the pair",
			rescheduled.finalizedAt)
	}
	if rescheduled.lockedUntil != nil {
		t.Errorf("after RescheduleNotification the row is still leased (%v), want NULL", rescheduled.lockedUntil)
	}
	if rescheduled.attempts != 1 {
		t.Errorf("after RescheduleNotification attempts = %d, want 1: the CLAIM counts an attempt "+
			"and a reschedule must not count the same one twice", rescheduled.attempts)
	}
	if rescheduled.lastErrClass == nil || *rescheduled.lastErrClass != "timeout" {
		t.Errorf("after RescheduleNotification last_error_class = %v, want a pointer to \"timeout\"",
			rescheduled.lastErrClass)
	}
	if !rescheduled.notBefore.After(time.Now()) {
		t.Errorf("after RescheduleNotification not_before = %v, want a time in the future", rescheduled.notBefore)
	}

	// NOT CLAIMABLE YET, which is the backoff being honoured rather than the row being
	// broken — the half the shorter test asserted, kept because it is true and because
	// it is what makes the assertion below mean something.
	notYet, err := p.ClaimNotifications(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("the not-yet-due claim returned an error: %v", err)
	}
	for _, element := range notYet {
		if got := element.(NotificationRow); got.ID == id {
			t.Error("a row rescheduled five seconds into the future was claimed immediately: the " +
				"backoff is not being honoured")
		}
	}

	// THE CLOCK MOVES, by direct SQL, in the shape this file already uses for a
	// finalized_at the store cannot write.
	if _, err := p.Pool().Exec(ctx,
		`UPDATE notification_queue SET not_before = now() - interval '1 minute' WHERE id = $1`, id); err != nil {
		t.Fatalf("moving the row's not_before into the past: %v", err)
	}

	// ATTEMPT 2, and the two facts that make it a retry rather than a second enqueue:
	// the row comes back at all, and it comes back having SPENT two attempts.
	second, err := p.ClaimNotifications(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("the second ClaimNotifications() returned an error: %v", err)
	}
	if len(second) != 1 {
		t.Fatalf("the second claim returned %d row(s), want 1: a rescheduled row has to become "+
			"claimable once not_before arrives, which is the whole of retry", len(second))
	}
	reclaimed, ok := second[0].(NotificationRow)
	if !ok {
		t.Fatalf("the reclaimed element is %T, want store.NotificationRow", second[0])
	}
	if reclaimed.ID != id {
		t.Fatalf("the second claim took %q, want %q", reclaimed.ID, id)
	}
	if reclaimed.Attempts != 2 {
		t.Errorf("the reclaimed row reports attempts = %d, want 2: the claim increments, so a "+
			"reschedule-and-reclaim cycle spends two attempts and a reclaimed row gets no free one",
			reclaimed.Attempts)
	}
	if reclaimed.UserID != userID || reclaimed.Kind != "question" {
		t.Errorf("the reclaimed row is %+v, want the same owner and kind it was enqueued with", reclaimed)
	}

	// AND THE ROW IS LEASED AGAIN, so a second worker cannot take it while this one
	// works it — the invariant 0009's section 6 says replaces the SKIP LOCKED ban.
	leased := readQueueRow(t, p, id)
	if leased.status != "sending" || leased.lockedUntil == nil {
		t.Errorf("the reclaimed row is (%q, lease %v), want ('sending', a lease): a reclaimed row "+
			"is owned by the worker that reclaimed it", leased.status, leased.lockedUntil)
	}

	// FINALLY, completing it is a terminal transition the purge can see — which is
	// the property an orphaned row never reached: a row stuck at `sending` forever is
	// not purgable and not countable.
	if err := p.CompleteNotification(ctx, id, 2); err != nil {
		t.Fatalf("CompleteNotification() returned an error: %v", err)
	}
	done := readQueueRow(t, p, id)
	if done.status != "sent" || done.finalizedAt == nil {
		t.Errorf("the retried row finished as (%q, finalized_at %v), want ('sent', a stamp)",
			done.status, done.finalizedAt)
	}
}

// WHAT THIS FILE IS, AND WHY IT IS A FILE OF ITS OWN.
//
// It holds the two row-level claims that prove the queue's CENTRAL feature works — a
// rescheduled row comes back and is claimed a SECOND time, and a row whose lease
// expired is reclaimed — and they are split out of
// store_notify_queue_integration_test.go for the reason AGENTS.md gives for splitting
// rather than as a preference: that file crossed 800 lines the moment the review's
// blocking findings demanded an end-to-end retry proof, and a file about to cross is
// split in the same commit that grows it, "while the reason for it is still obvious".
//
// THE SEAM IS THE SUBJECT, and each half is a property only a real PostgreSQL can
// state:
//
//   - store_notify_queue_retry_test.go  RETRY. A row is claimed, fails retryably, is
//     rescheduled, becomes claimable once `not_before` arrives, and is claimed AGAIN
//     with attempts = 2. This is the assertion whose absence let the card's central
//     feature ship broken: RescheduleNotification wrote three columns and never a
//     status, so the row stayed at `sending` where the claim — which reads
//     `status = 'pending'` — could never see it again. Not claimable, not terminal,
//     invisible to PurgeNotifications and to the dead-letter count.
//   - store_notify_queue_integration_test.go  THE LEASE. A row whose `locked_until`
//     has passed is reclaimed and one whose lease is live is not, which is the only
//     reader `locked_until` has in the tree.
//
// BOTH FILES carry the `integration` build tag AND skip without LEVER_DATABASE_URL, so
// `go test ./...` needs no database; the helpers they share (openLiveNotificationPG,
// notificationTestURL, freshNotificationSchema, notificationTestUser, queueRow,
// readQueueRow) live in store_notify_queue_integration_test.go and are package-private,
// so this file reaches them without an import and without a second spelling of any of
// them. Run both with `make test-integration`.
//
// IT DOES NOT IMPORT internal/auth, and must not: the rule
// store_pairing_integration_test.go records is package-wide.
