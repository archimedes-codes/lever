package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// Tests for the queue's LOOP: DrainOne's six rules and Run's contract, each driven
// against the fakes in queue_fake_test.go.
//
// IT IS A FILE OF ITS OWN, and the split is the one AGENTS.md asks for rather than a
// preference: queue_test.go holds the POLICY's tests — QueueNext's eight rules,
// fullJitter's bound, classOf's thirteen strings — queue_fake_test.go holds the four
// fakes, and this file holds the loop's assertions, whose subject is a store, an
// address resolver, a prose pair and a notifier rather than an arithmetic table. A
// single 1,200-line test file covering all three subjects would be the "two files"
// AGENTS.md warns about, and the seams here are the ones the code already has.
//
// Nothing here carries //go:build integration and nothing needs an environment
// variable: the store is in memory and the sleeps are counted rather than waited.

// TestDrainOneCompletesASuccessfulRow is rule 3: a send that succeeds completes the
// row, and the message it sent carries the resolved address and the prose pair.
func TestDrainOneCompletesASuccessfulRow(t *testing.T) {
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", 1)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	inner := &recordingNotifier{}
	q := newTestQueue(store, address, inner)

	worked, err := q.DrainOne(context.Background())
	if err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	if worked != 1 {
		t.Errorf("DrainOne worked on %d rows, want 1", worked)
	}
	completed, parked, _ := store.snapshot()
	if len(completed) != 1 || completed[0] != "row-1" {
		t.Errorf("completed = %v, want [row-1]", completed)
	}
	if len(parked) != 0 {
		t.Errorf("parked = %+v, want nothing", parked)
	}
	sent := inner.msgs
	if len(sent) != 1 {
		t.Fatalf("inner.Send was reached %d times, want 1", inner.count())
	}
	if sent[0].To != "human@example.com" {
		t.Errorf("To = %q, want the resolved address", sent[0].To)
	}
	if sent[0].Kind != KindQuestion {
		t.Errorf("Kind = %q, want question", sent[0].Kind)
	}
	if sent[0].Subject != "Session blocked" || sent[0].Body != "A question needs an answer." {
		t.Errorf("the prose pair did not reach the message: %+v", sent[0])
	}
}

// TestDrainOneClaimsTheDocumentedBatchAndLease pins rule 1's arguments: the batch is
// QueueBatchLimit and the lease is QueueLease, both passed rather than assumed.
func TestDrainOneClaimsTheDocumentedBatchAndLease(t *testing.T) {
	store := &fakeQueueStore{}
	q := newTestQueue(store, &fakeQueueAddress{}, &recordingNotifier{})
	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	if store.batch != QueueBatchLimit {
		t.Errorf("claim limit = %d, want QueueBatchLimit (%d)", store.batch, QueueBatchLimit)
	}
	if store.lastLease() != QueueLease {
		t.Errorf("claim lease = %v, want QueueLease (%v)", store.lastLease(), QueueLease)
	}
}

// TestDrainOneZeroRowsIsNotAnError is rule 1's other half: an empty batch is the
// common case on an idle deployment, not a failure — and the retention sweep still
// runs, because a sweep that only ran after work would never purge anything.
func TestDrainOneZeroRowsIsNotAnError(t *testing.T) {
	store := &fakeQueueStore{}
	q := newTestQueue(store, &fakeQueueAddress{}, &recordingNotifier{})
	worked, err := q.DrainOne(context.Background())
	if err != nil {
		t.Fatalf("an empty claim returned %v, want no error", err)
	}
	if worked != 0 {
		t.Errorf("worked = %d, want 0", worked)
	}
	if store.purgeCount() != 1 {
		t.Errorf("purge was called %d times, want 1 — the retention runs after every batch", store.purgeCount())
	}
}

// TestDrainOneParksAnInvalidKindWithoutSending is rule 2's first arm: a row whose
// kind is not one lever emits is unsendable and will never become sendable, so it
// parks with class "validate" and inner.Send is never reached.
func TestDrainOneParksAnInvalidKindWithoutSending(t *testing.T) {
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "sms", 1)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	inner := &recordingNotifier{}
	q := newTestQueue(store, address, inner)

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	_, parked, _ := store.snapshot()
	if len(parked) != 1 {
		t.Fatalf("parked = %+v, want one row", parked)
	}
	if parked[0].class != "validate" {
		t.Errorf("class = %q, want %q", parked[0].class, "validate")
	}
	if inner.count() != 0 {
		t.Errorf("inner.Send was reached %d times, want 0", inner.count())
	}
	if address.calls != 0 {
		t.Errorf("NotifyAddress was reached %d times, want 0 — the kind is checked first", address.calls)
	}
}

// TestDrainOneParksAnAddressMissWithoutSending is rule 2's second arm: no address is
// the same permanent fact as no credential, so it parks with class "config" and
// inner.Send is never reached.
func TestDrainOneParksAnAddressMissWithoutSending(t *testing.T) {
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", 1)}}
	address := &fakeQueueAddress{miss: map[string]bool{"user-1": true}}
	inner := &recordingNotifier{}
	q := newTestQueue(store, address, inner)

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	_, parked, _ := store.snapshot()
	if len(parked) != 1 {
		t.Fatalf("parked = %+v, want one row", parked)
	}
	if parked[0].class != "config" {
		t.Errorf("class = %q, want %q", parked[0].class, "config")
	}
	if inner.count() != 0 {
		t.Errorf("inner.Send was reached %d times, want 0", inner.count())
	}
}

// TestDrainOneReschedulesOnARetryableFailure is rule 4: a retryable failure
// reschedules the row with the class QueueNext returned, and the sleep is what makes
// Retry-After mean "not before" rather than "log a number nobody acts on".
func TestDrainOneReschedulesOnARetryableFailure(t *testing.T) {
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", 1)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	inner := &recordingNotifier{err: &causeCarrierError{
		out: QueueOutcome{Cause: CauseHTTP429, RetryAfter: 65 * time.Second},
	}}

	var slept []time.Duration
	q := newTestQueue(store, address, inner)
	q.sleep = func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		return nil
	}

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	_, _, rescheduled := store.snapshot()
	if len(rescheduled) != 1 {
		t.Fatalf("rescheduled = %+v, want one row", rescheduled)
	}
	if rescheduled[0].class != "http_429" {
		t.Errorf("class = %q, want %q", rescheduled[0].class, "http_429")
	}
	if rescheduled[0].notBefore.Before(time.Now().Add(60 * time.Second)) {
		t.Errorf("notBefore = %v, want at least 60 s out — the 65 s wait is a floor", rescheduled[0].notBefore)
	}
	if len(slept) != 1 || slept[0] < 65*time.Second {
		t.Errorf("slept = %v, want one pause of at least 65 s", slept)
	}
}

// TestDrainOneParksOnAPermanentFailure is rule 4's other arm: a permanent verdict
// parks the row with the class QueueNext returned, and nothing is rescheduled.
func TestDrainOneParksOnAPermanentFailure(t *testing.T) {
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", 1)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	inner := &recordingNotifier{err: &causeCarrierError{out: QueueOutcome{Cause: CauseHTTP4xx}}}
	q := newTestQueue(store, address, inner)

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	_, parked, rescheduled := store.snapshot()
	if len(parked) != 1 {
		t.Fatalf("parked = %+v, want one row", parked)
	}
	if parked[0].class != "http_4xx" {
		t.Errorf("class = %q, want %q", parked[0].class, "http_4xx")
	}
	if len(rescheduled) != 0 {
		t.Errorf("rescheduled = %+v, want nothing", rescheduled)
	}
}

// TestDrainOneRetriesAnUnclassifiedFailure is rule 7 end to end: an error that
// carries no Cause is CauseTransport, and rule 7 RETRIES it. This is the owner's
// at-least-once flip, proved through the loop rather than through the table.
func TestDrainOneRetriesAnUnclassifiedFailure(t *testing.T) {
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", 1)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	inner := &recordingNotifier{err: errors.New("notify: discord: something nobody has seen")}
	q := newTestQueue(store, address, inner)

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	_, parked, rescheduled := store.snapshot()
	if len(parked) != 0 {
		t.Errorf("parked = %+v, want nothing — an unclassified failure is retried", parked)
	}
	if len(rescheduled) != 1 {
		t.Fatalf("rescheduled = %+v, want one row", rescheduled)
	}
	if rescheduled[0].class != "transport" {
		t.Errorf("class = %q, want %q", rescheduled[0].class, "transport")
	}
}

// TestDrainOneParksAtTheAttemptBudget is rule 8 end to end: a row on its last
// attempt parks even when its cause is retryable.
func TestDrainOneParksAtTheAttemptBudget(t *testing.T) {
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", QueueMaxAttempts)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	inner := &recordingNotifier{err: &causeCarrierError{out: QueueOutcome{Cause: CauseHTTP5xx}}}
	q := newTestQueue(store, address, inner)

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	_, parked, rescheduled := store.snapshot()
	if len(parked) != 1 {
		t.Fatalf("parked = %+v, want one row", parked)
	}
	if parked[0].class != "http_5xx" {
		t.Errorf("class = %q, want %q", parked[0].class, "http_5xx")
	}
	if len(rescheduled) != 0 {
		t.Errorf("rescheduled = %+v, want nothing — the budget is spent", rescheduled)
	}
}

// TestDrainOnePurgesAfterEveryBatch is rule 5, and it is the acceptance criterion
// stated as its own test: the retention is CALLED, with now - QueueDeadLetterRetention,
// after every batch rather than only when rows were worked.
func TestDrainOnePurgesAfterEveryBatch(t *testing.T) {
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", 1)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	q := newTestQueue(store, address, &recordingNotifier{})

	before := time.Now()
	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	cutoff := store.purgeCutoff()
	if cutoff.IsZero() {
		t.Fatal("PurgeNotifications was never called")
	}
	earliest := before.Add(-QueueDeadLetterRetention)
	latest := time.Now().Add(-QueueDeadLetterRetention)
	if cutoff.Before(earliest) || cutoff.After(latest) {
		t.Errorf("purge cutoff = %v, want between %v and %v", cutoff, earliest, latest)
	}
	if store.purgeCount() != 1 {
		t.Errorf("purge was called %d times, want 1", store.purgeCount())
	}

	// And on an EMPTY batch, which is the case a retention sweep that only ran after
	// work would miss.
	empty := &fakeQueueStore{}
	q2 := newTestQueue(empty, address, &recordingNotifier{})
	if _, err := q2.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne over an empty batch failed: %v", err)
	}
	if empty.purgeCount() != 1 {
		t.Errorf("purge was called %d times on an empty batch, want 1", empty.purgeCount())
	}
}

// TestDrainOneStoreErrorEndsThePassWithoutParking is rule 6, in five directions. It
// asserts the property the rule is FOR rather than the shape of the return value: no
// row is ever PARKED because the database blinked, because a parked row is gone and a
// row whose lease merely expired comes back.
//
// The two halves of rule 6 differ in what they RETURN, and both are asserted below:
// the claim and the purge failed before or after any row was touched, so their error
// is returned; the completion, the reschedule and the park failed while a row was
// being worked, so their error is logged and the batch continues. Parking one because
// the database blinked would lose a notification the lease was going to rescue.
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

// TestDrainOneRejectsARowThatIsNotAQueueRow is rule 1's store-error half: an element
// that is not this queue's shape ends the pass rather than parking a row for it —
// parking a bug would be dead-lettering something no row caused.
func TestDrainOneRejectsARowThatIsNotAQueueRow(t *testing.T) {
	store := &fakeQueueStore{rows: []any{"not a row at all"}}
	q := newTestQueue(store, &fakeQueueAddress{}, &recordingNotifier{})
	worked, err := q.DrainOne(context.Background())
	if err == nil {
		t.Fatal("a row of the wrong shape returned no error")
	}
	if worked != 0 {
		t.Errorf("worked = %d, want 0", worked)
	}
	if _, parked, _ := store.snapshot(); len(parked) != 0 {
		t.Errorf("parked = %+v, want nothing", parked)
	}
}

// TestDrainOneMissingTableReturnsTheSentinel is addendum N: the claim's first call
// branches on SQLSTATE 42P01 and returns ErrQueueTableMissing, so cmd/lever can log
// it once rather than crash-loop a process whose database is simply behind.
func TestDrainOneMissingTableReturnsTheSentinel(t *testing.T) {
	pgErr := &fakePgError{code: SQLSTATEUndefinedTable, message: `relation "notification_queue" does not exist`}
	store := &fakeQueueStore{claimErr: fmt.Errorf("store: claim: %w", pgErr)}
	q := newTestQueue(store, &fakeQueueAddress{}, &recordingNotifier{})

	if _, err := q.DrainOne(context.Background()); !errors.Is(err, ErrQueueTableMissing) {
		t.Fatalf("DrainOne returned %v, want it to wrap ErrQueueTableMissing", err)
	}

	// A different SQLSTATE is an ordinary store error and must NOT be confused with
	// a missing table.
	other := &fakeQueueStore{claimErr: fmt.Errorf("store: claim: %w", &fakePgError{code: "42501", message: "permission denied"})}
	q2 := newTestQueue(other, &fakeQueueAddress{}, &recordingNotifier{})
	if _, err := q2.DrainOne(context.Background()); errors.Is(err, ErrQueueTableMissing) {
		t.Error("a permission error was reported as a missing table")
	}
}

// TestDrainOneLogsNoAddressAndNoErrorText is Spec Decision 8 asserted at the loop:
// the one ERROR line a park writes carries the kind, the user id, the attempt count
// and the class, and NEITHER the recipient's address NOR the error's text. Both
// omissions are the same decision seen from two sides — a retained dead row is
// durable PII, and url.Error.Error() embeds the full request URL, which for Discord
// and Slack IS the token.
func TestDrainOneLogsNoAddressAndNoErrorText(t *testing.T) {
	var buf bytes.Buffer
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", 1)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	leaky := fmt.Errorf("Post https://discord.com/api/webhooks/%s/%s: 403", secretFixture, userKeyFixture)
	inner := &recordingNotifier{err: &causeCarrierError{
		out: QueueOutcome{Cause: CauseHTTP4xx, Err: leaky},
	}}

	q := NewQueue(store, address, fakeQueueProse{}, inner, newTestLogger(&buf))
	q.sleep = noSleep
	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}

	logged := buf.String()
	for _, forbidden := range []string{"human@example.com", secretFixture, userKeyFixture, "discord.com", leaky.Error()} {
		if strings.Contains(logged, forbidden) {
			t.Errorf("the log line carries %q:\n%s", forbidden, logged)
		}
	}
	for _, required := range []string{"question", "user-1", "http_4xx"} {
		if !strings.Contains(logged, required) {
			t.Errorf("the log line lacks %q:\n%s", required, logged)
		}
	}
	// The attempt count is in the line, because "parked on attempt 1" and "parked on
	// attempt 8" are different facts for an operator.
	if !strings.Contains(logged, "attempts") {
		t.Errorf("the log line lacks the attempt count:\n%s", logged)
	}
}

// THE TWO LOOP CONTRACTS Run USED TO PROVE, RE-EXPRESSED AGAINST THE LOOP THAT
// ACTUALLY SHIPS. Run was deleted rather than wired: cmd/lever's runNotifyQueue ticks
// on LEVER_NOTIFY_QUEUE_INTERVAL and calls DrainOne, so Run was a second loop with no
// production caller and its tests were pinning a contract nothing had. Each property
// below is asserted here at the level where it is true — DrainOne is the pass, and
// cmd/lever owns the ticker, the join and the shutdown drain — so nothing is lost by
// the deletion.
//
// THE MISSING-TABLE STOP is the one that matters most and it is asserted in cmd/lever
// rather than here, because the layer that decides to STOP is cmd/lever's:
// TestRunNotifyQueueTreatsAMissingTableAsDisabled asserts the worker's own nil return
// and TestRunBackgroundSweepersTreatsAMissingTableAsDisabled asserts the journal an
// operator actually reads. What is asserted HERE is the half internal/notify owns: that
// DrainOne turns SQLSTATE 42P01 into the sentinel and turns nothing else into it, which
// TestDrainOneMissingTableReturnsTheSentinel does.

// TestDrainOneIsTheLoopUnitAndStopsOnACancelledContext is the property Run's first and
// third tests proved — "the loop can be driven to completion, and it ends when the
// context ends" — stated at the level that ships. DrainOne is ONE pass and it is safe
// to call again immediately: an empty claim is a normal answer, the retention sweep
// runs on every pass, and no state carries over between passes. That is what makes
// cmd/lever's ticker correct rather than merely frequent.
func TestDrainOneIsTheLoopUnitAndStopsOnACancelledContext(t *testing.T) {
	store := &fakeQueueStore{}
	q := newTestQueue(store, &fakeQueueAddress{}, &recordingNotifier{})

	for range 3 {
		worked, err := q.DrainOne(t.Context())
		if err != nil {
			t.Fatalf("DrainOne over an empty queue returned %v, want nil: an idle deployment is "+
				"the common case and not a failure", err)
		}
		if worked != 0 {
			t.Fatalf("DrainOne worked on %d rows from an empty queue, want 0", worked)
		}
	}
	if store.purgeCount() != 3 {
		t.Errorf("the retention sweep ran %d time(s) over 3 passes, want 3: a sweep that ran only "+
			"after work would never purge anything", store.purgeCount())
	}

	// AND A CANCELLED CONTEXT STOPS THE PASS RATHER THAN SPINNING ON IT, which is the
	// half of Run's contract a ticker depends on: cmd/lever cancels at shutdown and
	// the pass in flight has to end. No row is parked and none is completed, because a
	// shutdown is not a reason to dead-letter a row — its lease expires and the next
	// process re-claims it.
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	store2 := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", 1)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "x@example.com"}}
	inner := &recordingNotifier{}
	q2 := newTestQueue(store2, address, inner)
	if _, err := q2.DrainOne(cancelled); !errors.Is(err, context.Canceled) {
		t.Errorf("DrainOne on a cancelled context = %v, want context.Canceled", err)
	}
	if _, parked, _ := store2.snapshot(); len(parked) != 0 {
		t.Errorf("parked = %+v, want nothing: a shutdown is not a reason to dead-letter a row", parked)
	}
	if inner.count() != 0 {
		t.Errorf("inner.Send was reached %d time(s) on a cancelled context, want 0", inner.count())
	}
}

// TestDrainOneKeepsGoingAfterAFailedPass is rule 6's loop half, and it is the property
// Run's third test proved: a pass that failed is the CALLER'S decision to retry, and
// DrainOne neither parks a row nor gives up because the database blinked. The lease
// expires and the next pass re-claims the row, which is the at-least-once behaviour the
// owner bought.
//
// It is asserted as THREE passes rather than as a loop, because the loop is cmd/lever's:
// what internal/notify owes is that one failed pass leaves the next one able to run.
func TestDrainOneKeepsGoingAfterAFailedPass(t *testing.T) {
	store := &flakyQueueStore{failFirst: 2}
	q := newTestQueue(store, &fakeQueueAddress{}, &recordingNotifier{})

	for pass := 1; pass <= 2; pass++ {
		if _, err := q.DrainOne(t.Context()); err == nil {
			t.Fatalf("pass %d returned no error, want the claim's failure", pass)
		}
	}
	if _, err := q.DrainOne(t.Context()); err != nil {
		t.Fatalf("the third pass returned %v, want nil: a failed pass does not poison the next one", err)
	}
	if store.claims() != 3 {
		t.Errorf("the claim was reached %d time(s), want 3", store.claims())
	}
}

// TestNewQueueDefaultsAreTheDocumentedOnes pins the two knobs NewQueue installs, so
// a change to either is a change made on purpose. The batch and the budget are
// constants rather than parameters, and the reason is retry.go's own: nothing reads
// them as a decision input.
func TestNewQueueDefaultsAreTheDocumentedOnes(t *testing.T) {
	q := NewQueue(&fakeQueueStore{}, &fakeQueueAddress{}, fakeQueueProse{}, &recordingNotifier{},
		slog.New(slog.DiscardHandler))
	if q.batch != QueueBatchLimit {
		t.Errorf("batch = %d, want QueueBatchLimit (%d)", q.batch, QueueBatchLimit)
	}
	if q.max != QueueMaxAttempts {
		t.Errorf("max = %d, want QueueMaxAttempts (%d)", q.max, QueueMaxAttempts)
	}
	if q.sleep == nil {
		t.Error("sleep is nil, so a retry would not pause")
	}
	if q.logger == nil {
		t.Error("logger is nil, so a park would panic rather than log")
	}
}
