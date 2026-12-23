// The queue loop's behaviour WHEN THE STORE FAILS, split out of queue_loop_test.go under
// AGENTS.md's file-size rule: that file crossed the 600-line breakpoint in the same commit
// that added TestDrainOneRecordsAFailedRescheduleRatherThanSwallowingIt, and the rule is
// "a file you are about to grow past ~600 lines is split in the same commit that grows
// it" — not in a follow-up card.
//
// ONE SUBJECT, and it is narrower than "the loop": what happens to a ROW when the store
// answers with an error mid-pass. queue_loop_test.go keeps the loop's own contract —
// DrainOne's rules, the batch and the lease, what a pass returns, and what Run does
// between passes. This file holds the two tests whose subject is a store failure rather
// than a row's outcome:
//
//   - TestDrainOneStoreErrorEndsThePassWithoutParking, the six rules' store-error half:
//     which failures end the pass and which are logged and worked past;
//   - TestDrainOneRecordsAFailedRescheduleRatherThanSwallowingIt, the assertion that was
//     MISSING when rescheduleNotificationSQL's placeholder bug made every reschedule fail:
//     a failure the journal cannot see is a failure that loses notifications quietly.
//
// They are together because they are the same question from two sides — "the database
// blinked, now what?" — and because separating them would put two tests about one subject
// in two files. The fakes both need are in queue_fake_test.go.

package notify

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

// The two halves of rule 6 differ in what they RETURN, and both are asserted below:
// the claim and the purge failed before or after any row was touched, so their error
// is returned; the completion, the reschedule and the park failed while a row was
// being worked, so their error is logged and the batch continues. Parking one because
// the database blinked would lose a notification the lease was going to rescue.
// TestDrainOneStoreErrorEndsThePassWithoutParking is rule 6, in five directions. It
// asserts the property the rule is FOR rather than the shape of the return value: no
// row is ever PARKED because the database blinked, because a parked row is gone and a
// row whose lease merely expired comes back.
//
// This is the second half of rule 6 and the two halves differ in what they RETURN: the
// claim and the purge failed before or after any row was touched, so their error is
// returned; the completion, the reschedule and the park failed while a row was being
// worked, so their error is logged and the batch continues.
func TestDrainOneStoreErrorEndsThePassWithoutParking(t *testing.T) {
	t.Run("the claim fails", func(t *testing.T) {
		store := &fakeQueueStore{claimErr: errors.New("pq: could not connect")}
		q := newTestQueue(store, &fakeQueueAddress{}, &recordingNotifier{})
		worked, err := q.DrainOne(context.Background())
		if err == nil {
			t.Fatal("a failing claim returned no error")
		}
		if worked != 0 {
			t.Errorf("worked = %d, want 0", worked)
		}
		if _, parked, _ := store.snapshot(); len(parked) != 0 {
			t.Errorf("parked = %+v, want nothing", parked)
		}
	})

	t.Run("the completion fails", func(t *testing.T) {
		store := &fakeQueueStore{
			rows:        []any{queueRow("row-1", "user-1", "question", 1)},
			completeErr: errors.New("pq: connection reset"),
		}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		q := newTestQueue(store, address, &recordingNotifier{})
		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("a failing completion should not fail the pass: %v", err)
		}
		if _, parked, _ := store.snapshot(); len(parked) != 0 {
			t.Errorf("parked = %+v, want nothing — the lease rescues the row", parked)
		}
	})

	t.Run("the reschedule fails", func(t *testing.T) {
		store := &fakeQueueStore{
			rows:       []any{queueRow("row-1", "user-1", "question", 1)},
			reschedule: errors.New("pq: connection reset"),
		}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		inner := &recordingNotifier{err: &causeCarrierError{out: QueueOutcome{Cause: CauseHTTP5xx}}}
		q := newTestQueue(store, address, inner)
		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("a failing reschedule should not fail the pass: %v", err)
		}
		if _, parked, _ := store.snapshot(); len(parked) != 0 {
			t.Errorf("parked = %+v, want nothing", parked)
		}
	})

	t.Run("the purge fails", func(t *testing.T) {
		store := &fakeQueueStore{purgeErr: errors.New("pq: connection reset")}
		q := newTestQueue(store, &fakeQueueAddress{}, &recordingNotifier{})
		if _, err := q.DrainOne(context.Background()); err == nil {
			t.Fatal("a failing purge returned no error")
		}
	})

	t.Run("the park fails", func(t *testing.T) {
		store := &fakeQueueStore{
			rows:    []any{queueRow("row-1", "user-1", "sms", 1)},
			parkErr: errors.New("pq: connection reset"),
		}
		q := newTestQueue(store, &fakeQueueAddress{}, &recordingNotifier{})
		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("a failing park should not fail the pass: %v", err)
		}
	})
}

// TestDrainOneRecordsAFailedRescheduleRatherThanSwallowingIt closes the seam that
// rescheduleNotificationSQL's placeholder bug lived in, and it is the one assertion the
// rest of the suite does not make.
//
// WHY THE EXISTING "the reschedule fails" CASE IS NOT ENOUGH. That case proves the pass
// survives and the row is not parked. It does not prove anybody NOTICE. The queue's
// logger is slog.DiscardHandler in the test fixture, so a reschedule that fails is
// indistinguishable from a reschedule that succeeds as far as the fixture is concerned —
// and in production the same shape holds one level down: the row is not completed, not
// parked and not rescheduled, so it sits at `sending` until its LEASE expires and the
// claim's second arm picks it up. The lease is what makes that survivable, and "the lease
// rescues it" is a real answer — but it is an answer that depends on a 120s timer and a
// log line nobody is guaranteed to read.
//
// So this asserts the thing that was missing when a 42P18 made EVERY reschedule fail and
// the only evidence was one ERROR line per row: a failed reschedule is OBSERVABLE. It
// goes to the logger with the row's identity, and the row is not silently parked.
//
// No database is involved and none is needed: the failure under test is the store's
// answer, and the store is the fake.
func TestDrainOneRecordsAFailedRescheduleRatherThanSwallowingIt(t *testing.T) {
	store := &fakeQueueStore{
		rows:       []any{queueRow("row-1", "user-1", "question", 1)},
		reschedule: errors.New("pq: could not determine data type of parameter $2"),
	}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	inner := &recordingNotifier{err: &causeCarrierError{out: QueueOutcome{Cause: CauseHTTP5xx}}}

	var buf bytes.Buffer
	q := NewQueue(store, address, fakeQueueProse{}, inner, newTestLogger(&buf))
	q.sleep = noSleep

	worked, err := q.DrainOne(context.Background())
	if err != nil {
		t.Fatalf("a failing reschedule should not fail the pass: %v", err)
	}
	if worked == 0 {
		t.Error("worked = 0, want the row counted as attempted")
	}
	if _, parked, _ := store.snapshot(); len(parked) != 0 {
		t.Errorf("parked = %+v, want nothing: the lease rescues a row whose reschedule failed, "+
			"and dead-lettering it because the database blinked would lose a notification", parked)
	}

	// THE ASSERTION THAT WAS MISSING. The journal must SAY the reschedule failed, and
	// carry enough to diagnose it: the kind, the owner and the attempt count.
	//
	// THE ERROR IS LOGGED BY TYPE AND NEVER BY TEXT (Spec Decision 8 and the
	// notifications_log_test.go rule). The fake's text — "pq: could not determine
	// data type of parameter $2" — is the sentinel driver message this test used to
	// require in the log, and requiring it was the bug: it pinned the queue to
	// logging raw driver text, which is exactly the leak the type-only rule exists
	// to prevent. The assertions below require the TYPE (*errors.errorString for
	// errors.New) and FORBID the driver text, so a mutation that reverted the log
	// to `err` fails here on the negative assertion.
	//
	// THE ROW ID IS NOT ASSERTED, AND THAT IS AN OPEN QUESTION RATHER THAN A RULE. No
	// journal line in the tree carries notification_queue's id today, but that is an
	// absence nobody decided, not a convention anyone declined — and the id is to hand:
	// the claim's RETURNING populates QueueRow.ID, RescheduleNotification already takes
	// it, and the store's own error wrapper already formats it into the string. With
	// QueueBatchLimit at 20, kind + user_id does not identify WHICH row failed.
	//
	// This test pins the identity fields that ARE logged and leaves the id alone, so
	// adding it to the log line is a change this test will not resist. Logging it is
	// worth doing — one ERROR line per row in a batch of 20 is otherwise unattributable
	// — but it is a decision about every queue log line, and pre-empting it here would
	// be deciding it in the wrong place.
	logged := buf.String()
	for _, required := range []string{"could not reschedule", "question", "user-1",
		"*errors.errorString"} {
		if !strings.Contains(logged, required) {
			t.Errorf("the journal lacks %q, so a failed reschedule would be invisible or its "+
				"cause unattributable:\n%s", required, logged)
		}
	}
	if strings.Contains(logged, "could not determine data type of parameter") {
		t.Errorf("the journal carries the driver error's TEXT (\"could not determine data type "+
			"of parameter\") rather than its type alone: the type-only rule exists because a "+
			"driver's wording can name a database user, and raw driver text is the leak it prevents:\n%s",
			logged)
	}

	// THE LEVEL IS ASSERTED BECAUSE THE WORDING ALONE IS NOT ENOUGH, and a mutation
	// proved it: demoting this line from Error to Debug left the test passing, because
	// newTestLogger writes at LevelDebug and the text was still in the buffer. A line at
	// Debug is a line no operator sees at the level lever runs in production
	// (LEVER_LOG_LEVEL defaults to info), so "it logged something" and "it logged this"
	// are different claims and only the second one is worth having.
	if !strings.Contains(logged, `"level":"ERROR"`) {
		t.Errorf("the reschedule failure was not logged at ERROR, so at the production log "+
			"level it would not appear at all:\n%s", logged)
	}
}
