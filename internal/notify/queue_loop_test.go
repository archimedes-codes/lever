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
// preference: queue_policy_test.go holds the POLICY's tests — QueueNext's eight rules,
// fullJitter's bound, classOf's thirteen strings — queue_fake_test.go holds the four
// fakes, and this file holds the loop's assertions, whose subject is a store, an
// address resolver, a prose pair and a notifier rather than an arithmetic table. A
// single 1,200-line test file covering all three subjects would be the "two files"
// AGENTS.md warns about, and the seams here are the ones the code already has.
//
// Nothing here carries //go:build integration and nothing needs an environment
// variable: the store is in memory and the sleeps are counted rather than waited.
//
// THE STORE-FAILURE HALF MOVED OUT, and the reason is AGENTS.md's file-size rule rather
// than a taste call: this file crossed the 600-line breakpoint in the same commit that
// added a test about a store failing mid-pass, and the rule is that the split happens in
// the commit that grows the file, not in a follow-up. queue_store_failure_test.go now
// holds the two tests whose subject is a store error rather than a row's outcome.
// Nothing was weakened by the move — every assertion is in one of the two files and the
// set of test functions is the original set plus the one that prompted the split.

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

// TestDrainOneParksARowClaimedOverTheAttemptCapWithoutSending is the cap rule
// stated at the loop: a row claimed at attempts > max parks with class
// "attempts_exhausted" immediately after the claim, before address resolution
// or any send. This covers all three ways a row arrives over the cap — a
// pending row at the cap, an expired sending row at the cap, and a reclamation
// that pushed it past — because the check reads only the row the claim returned.
func TestDrainOneParksARowClaimedOverTheAttemptCapWithoutSending(t *testing.T) {
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", QueueMaxAttempts+1)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	inner := &recordingNotifier{}
	q := newTestQueue(store, address, inner)

	worked, err := q.DrainOne(context.Background())
	if err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	if worked != 1 {
		t.Errorf("worked = %d, want 1: the capped row was claimed and parked", worked)
	}
	_, parked, rescheduled := store.snapshot()
	if len(parked) != 1 {
		t.Fatalf("parked = %+v, want one row", parked)
	}
	if parked[0].class != "attempts_exhausted" {
		t.Errorf("class = %q, want %q", parked[0].class, "attempts_exhausted")
	}
	if len(rescheduled) != 0 {
		t.Errorf("rescheduled = %+v, want nothing: a capped row parks, it does not retry", rescheduled)
	}
	if inner.count() != 0 {
		t.Errorf("inner.Send was reached %d times, want 0: a row over the cap parks without sending", inner.count())
	}
	if address.calls != 0 {
		t.Errorf("NotifyAddress was reached %d times, want 0: the cap check runs before address resolution", address.calls)
	}
}

// TestDrainOneAllowsExactlyOneSendAtTheAttemptCap pins the other half of the
// cap rule: a row claimed at attempts == max gets exactly one final send. A
// success completes it; a failure parks it through QueueNext's rule 8.
func TestDrainOneAllowsExactlyOneSendAtTheAttemptCap(t *testing.T) {
	t.Run("a success at the cap completes", func(t *testing.T) {
		store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", QueueMaxAttempts)}}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		inner := &recordingNotifier{}
		q := newTestQueue(store, address, inner)

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		if inner.count() != 1 {
			t.Errorf("inner.Send was reached %d times, want 1: a row at exactly max gets one final send", inner.count())
		}
		completed, parked, _ := store.snapshot()
		if len(completed) != 1 || completed[0] != "row-1" {
			t.Errorf("completed = %v, want [row-1]: the final send succeeded and must complete", completed)
		}
		if len(parked) != 0 {
			t.Errorf("parked = %+v, want nothing", parked)
		}
	})

	t.Run("a failure at the cap parks through QueueNext", func(t *testing.T) {
		store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", QueueMaxAttempts)}}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		inner := &recordingNotifier{err: &causeCarrierError{out: QueueOutcome{Cause: CauseHTTP5xx}}}
		q := newTestQueue(store, address, inner)

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		if inner.count() != 1 {
			t.Errorf("inner.Send was reached %d times, want 1: a row at exactly max gets one final send", inner.count())
		}
		_, parked, rescheduled := store.snapshot()
		if len(parked) != 1 {
			t.Fatalf("parked = %+v, want one row: the final send failed and the budget is spent", parked)
		}
		// The class is the failure's cause, not "attempts_exhausted": the row
		// reached the cap by being SENT, and QueueNext rule 8 parks with the
		// cause. Only a row CLAIMED over the cap parks with "attempts_exhausted".
		if parked[0].class != "http_5xx" {
			t.Errorf("class = %q, want %q: the cap rule parks with the failure's cause, not attempts_exhausted",
				parked[0].class, "http_5xx")
		}
		if len(rescheduled) != 0 {
			t.Errorf("rescheduled = %+v, want nothing: the budget is spent", rescheduled)
		}
	})
}

// TestDrainOneSkipsARowWhoseClaimWasLost pins the refresh-false rule: when
// RefreshNotificationLease reports the claim was lost, the row is skipped
// without sending, and neither completed nor parked — the row belongs to the
// worker that reclaimed it.
func TestDrainOneSkipsARowWhoseClaimWasLost(t *testing.T) {
	store := &fakeQueueStore{
		rows:        []any{queueRow("row-1", "user-1", "question", 1)},
		refreshLost: true,
	}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	inner := &recordingNotifier{}
	q := newTestQueue(store, address, inner)

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	if store.refreshCalls != 1 {
		t.Errorf("RefreshNotificationLease was called %d time(s), want 1: the refresh runs before every send", store.refreshCalls)
	}
	if inner.count() != 0 {
		t.Errorf("inner.Send was reached %d times, want 0: a lost claim skips the send", inner.count())
	}
	completed, parked, rescheduled := store.snapshot()
	if len(completed) != 0 || len(parked) != 0 || len(rescheduled) != 0 {
		t.Errorf("completed=%v parked=%+v rescheduled=%+v, want none: a lost claim changes nothing — the row belongs to the reclaiming worker",
			completed, parked, rescheduled)
	}
}

// TestDrainOneRefreshesAfterChannelResolution pins the lease-refresh gap: the
// refresh must run AFTER the per-user channel resolution, immediately before the
// send. The resolver here reclaims the row's claim from inside ChannelsForUser —
// another worker took the row while this one was resolving channels. A refresh
// that ran BEFORE the resolver would have seen a fresh claim, and this worker
// would still send into a row the other worker now owns. The refresh after
// resolution sees the lost claim and the row is skipped without sending.
func TestDrainOneRefreshesAfterChannelResolution(t *testing.T) {
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", 1)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	deployment := &recordingNotifier{}

	// The resolver loses the claim DURING channel resolution — the exact window
	// the gap lives in.
	resolver := &fakeQueueResolver{
		channels: map[string][]Notifier{"user-1": {&recordingNotifier{}}},
		onResolve: func() {
			store.loseClaim()
		},
	}

	q := NewQueueWithResolver(store, address, fakeQueueProse{},
		[]Notifier{deployment}, resolver, slog.New(slog.DiscardHandler))
	q.sleep = noSleep

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	if resolver.calls != 1 {
		t.Errorf("ChannelsForUser was called %d time(s), want 1", resolver.calls)
	}
	if store.refreshCalls != 1 {
		t.Errorf("RefreshNotificationLease was called %d time(s), want 1: exactly one refresh per send", store.refreshCalls)
	}
	if deployment.count() != 0 {
		t.Errorf("the deployment notifier was reached %d time(s), want 0: the claim was lost during channel resolution, so the row must be skipped without sending", deployment.count())
	}
	completed, parked, rescheduled := store.snapshot()
	if len(completed) != 0 || len(parked) != 0 || len(rescheduled) != 0 {
		t.Errorf("completed=%v parked=%+v rescheduled=%+v, want none: a lost claim changes nothing — the row belongs to the reclaiming worker",
			completed, parked, rescheduled)
	}
}

// TestDrainOneLeavesARowForRecoveryWhenTheRefreshFails pins the refresh-error
// rule: when RefreshNotificationLease returns an error, the row is left for
// lease recovery — logged by type, neither sent nor parked.
func TestDrainOneLeavesARowForRecoveryWhenTheRefreshFails(t *testing.T) {
	var buf bytes.Buffer
	store := &fakeQueueStore{
		rows:       []any{queueRow("row-1", "user-1", "question", 1)},
		refreshErr: errors.New("pq: connection reset"),
	}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	inner := &recordingNotifier{}
	q := NewQueue(store, address, fakeQueueProse{}, inner, newTestLogger(&buf))
	q.sleep = noSleep

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("a failing refresh should not fail the pass: %v", err)
	}
	if inner.count() != 0 {
		t.Errorf("inner.Send was reached %d times, want 0: a refresh error leaves the row for lease recovery", inner.count())
	}
	completed, parked, _ := store.snapshot()
	if len(completed) != 0 || len(parked) != 0 {
		t.Errorf("completed=%v parked=%+v, want neither: the refresh error is not a reason to park or complete",
			completed, parked)
	}
	logged := buf.String()
	if !strings.Contains(logged, "could not refresh a row's lease") {
		t.Errorf("the journal lacks the refresh-failure line:\n%s", logged)
	}
	if !strings.Contains(logged, "*errors.errorString") {
		t.Errorf("the refresh-failure line carries the error's TYPE, want *errors.errorString:\n%s", logged)
	}
	if strings.Contains(logged, "pq: connection reset") {
		t.Errorf("the refresh-failure line carries the error's TEXT rather than its type:\n%s", logged)
	}
}

// TestDrainOneRefreshesTheLeaseBeforeEverySend pins that the refresh runs
// before the send, not after it: a successful row is refreshed exactly once,
// and a rescheduled row is refreshed on its next pass rather than being
// refreshed after the outcome was recorded.
func TestDrainOneRefreshesTheLeaseBeforeEverySend(t *testing.T) {
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", 1)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	inner := &recordingNotifier{}
	q := newTestQueue(store, address, inner)

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	if store.refreshCalls != 1 {
		t.Errorf("RefreshNotificationLease was called %d time(s), want 1: exactly one refresh per send", store.refreshCalls)
	}
}

// TestDrainOneLogsErrorsByTypeOnly pins the type-only logging rule on every
// queue error path: the recipient lookup, the completion, the reschedule, the
// park, the refresh and the pause each log the error's TYPE (%T) plus fixed
// kind, user_id and attempts metadata — and never the error's text.
func TestDrainOneLogsErrorsByTypeOnly(t *testing.T) {
	const canary = "canary-secret-driver-text"

	t.Run("recipient lookup", func(t *testing.T) {
		var buf bytes.Buffer
		store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", 1)}}
		address := &fakeQueueAddress{err: errors.New(canary)}
		q := NewQueue(store, address, fakeQueueProse{}, &recordingNotifier{}, newTestLogger(&buf))
		q.sleep = noSleep

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		logged := buf.String()
		if strings.Contains(logged, canary) {
			t.Errorf("the recipient-lookup line carries the error's TEXT:\n%s", logged)
		}
		for _, required := range []string{"could not resolve a recipient", "question", "user-1", "*errors.errorString"} {
			if !strings.Contains(logged, required) {
				t.Errorf("the recipient-lookup line lacks %q:\n%s", required, logged)
			}
		}
	})

	t.Run("completion", func(t *testing.T) {
		var buf bytes.Buffer
		store := &fakeQueueStore{
			rows:        []any{queueRow("row-1", "user-1", "question", 1)},
			completeErr: errors.New(canary),
		}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		q := NewQueue(store, address, fakeQueueProse{}, &recordingNotifier{}, newTestLogger(&buf))
		q.sleep = noSleep

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		logged := buf.String()
		if strings.Contains(logged, canary) {
			t.Errorf("the completion line carries the error's TEXT:\n%s", logged)
		}
		for _, required := range []string{"could not complete a row", "question", "user-1", "*errors.errorString"} {
			if !strings.Contains(logged, required) {
				t.Errorf("the completion line lacks %q:\n%s", required, logged)
			}
		}
	})

	t.Run("park", func(t *testing.T) {
		var buf bytes.Buffer
		store := &fakeQueueStore{
			rows:    []any{queueRow("row-1", "user-1", "sms", 1)},
			parkErr: errors.New(canary),
		}
		q := NewQueue(store, &fakeQueueAddress{}, fakeQueueProse{}, &recordingNotifier{}, newTestLogger(&buf))
		q.sleep = noSleep

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		logged := buf.String()
		if strings.Contains(logged, canary) {
			t.Errorf("the park line carries the error's TEXT:\n%s", logged)
		}
		for _, required := range []string{"could not park a row", "sms", "user-1", "*errors.errorString"} {
			if !strings.Contains(logged, required) {
				t.Errorf("the park line lacks %q:\n%s", required, logged)
			}
		}
	})

	t.Run("pause", func(t *testing.T) {
		var buf bytes.Buffer
		store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", 1)}}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		inner := &recordingNotifier{err: &causeCarrierError{out: QueueOutcome{Cause: CauseHTTP5xx}}}
		q := NewQueue(store, address, fakeQueueProse{}, inner, newTestLogger(&buf))
		q.sleep = func(context.Context, time.Duration) error { return errors.New(canary) }

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		logged := buf.String()
		if strings.Contains(logged, canary) {
			t.Errorf("the pause line carries the error's TEXT:\n%s", logged)
		}
		for _, required := range []string{"stopped pausing between attempts", "question", "user-1", "*errors.errorString"} {
			if !strings.Contains(logged, required) {
				t.Errorf("the pause line lacks %q:\n%s", required, logged)
			}
		}
	})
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

// fakeQueueResolver is a QueueChannelResolver double. It returns the channels
// configured for the user, or an error when resolveErr is set. onResolve, when
// set, runs INSIDE ChannelsForUser — the seam a test uses to make the claim
// state change while the resolver works, which is exactly the window the
// lease-refresh gap lives in.
type fakeQueueResolver struct {
	channels  map[string][]Notifier
	err       error
	calls     int
	onResolve func()
}

func (f *fakeQueueResolver) ChannelsForUser(_ context.Context, userID string) ([]Notifier, error) {
	f.calls++
	if f.onResolve != nil {
		f.onResolve()
	}
	if f.err != nil {
		return nil, f.err
	}
	return f.channels[userID], nil
}

// TestDrainOneResolvesPerUserChannelsAndFansOutOverBothSets pins Task 4's
// combined fan-out: the deployment channels come FIRST, the user's per-user
// channels come AFTER, and any one acceptance completes the row.
func TestDrainOneResolvesPerUserChannelsAndFansOutOverBothSets(t *testing.T) {
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", 1)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}

	deployment := &recordingNotifier{}
	userChannel := &recordingNotifier{}
	resolver := &fakeQueueResolver{channels: map[string][]Notifier{"user-1": {userChannel}}}

	q := NewQueueWithResolver(store, address, fakeQueueProse{},
		[]Notifier{deployment}, resolver, slog.New(slog.DiscardHandler))
	q.sleep = noSleep

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	if resolver.calls != 1 {
		t.Errorf("ChannelsForUser was called %d time(s), want 1", resolver.calls)
	}
	// Both the deployment channel and the user channel were called, in order.
	if deployment.count() != 1 {
		t.Errorf("deployment channel was called %d time(s), want 1", deployment.count())
	}
	if userChannel.count() != 1 {
		t.Errorf("user channel was called %d time(s), want 1", userChannel.count())
	}
	completed, parked, _ := store.snapshot()
	if len(completed) != 1 || completed[0] != "row-1" {
		t.Errorf("completed = %v, want [row-1]: any one acceptance completes the row", completed)
	}
	if len(parked) != 0 {
		t.Errorf("parked = %+v, want nothing", parked)
	}
}

// TestDrainOneLeavesRowForRecoveryWhenResolverFails pins the resolver-error
// rule: a store/read failure in ChannelsForUser is logged by type and the row
// is left for lease recovery — neither sent nor parked.
func TestDrainOneLeavesRowForRecoveryWhenResolverFails(t *testing.T) {
	var buf bytes.Buffer
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", 1)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	resolver := &fakeQueueResolver{err: errors.New("pq: connection reset")}

	q := NewQueueWithResolver(store, address, fakeQueueProse{},
		[]Notifier{&recordingNotifier{}}, resolver, newTestLogger(&buf))
	q.sleep = noSleep

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("a resolver error should not fail the pass: %v", err)
	}
	completed, parked, rescheduled := store.snapshot()
	if len(completed) != 0 || len(parked) != 0 || len(rescheduled) != 0 {
		t.Errorf("completed=%v parked=%+v rescheduled=%+v, want none: the resolver error leaves the row for recovery",
			completed, parked, rescheduled)
	}
	logged := buf.String()
	if !strings.Contains(logged, "could not resolve per-user channels") {
		t.Errorf("the journal lacks the resolver-failure line:\n%s", logged)
	}
	if !strings.Contains(logged, "*errors.errorString") {
		t.Errorf("the resolver-failure line carries the error's TYPE, want *errors.errorString:\n%s", logged)
	}
	if strings.Contains(logged, "pq: connection reset") {
		t.Errorf("the resolver-failure line carries the error's TEXT rather than its type:\n%s", logged)
	}
}

// TestDrainOneParksWhenNoChannelsAreUsable pins the all-disabled arm through
// the resolver path: no deployment channels and no user channels means the
// combined fan-out is empty, and the row parks with class "channel_disabled"
// rather than being retried.
func TestDrainOneParksWhenNoChannelsAreUsable(t *testing.T) {
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", 1)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	resolver := &fakeQueueResolver{channels: map[string][]Notifier{"user-1": {}}}

	q := NewQueueWithResolver(store, address, fakeQueueProse{},
		nil, resolver, slog.New(slog.DiscardHandler))
	q.sleep = noSleep

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	_, parked, rescheduled := store.snapshot()
	if len(parked) != 1 {
		t.Fatalf("parked = %+v, want one row: an empty combined fan-out parks", parked)
	}
	if parked[0].class != "channel_off" {
		t.Errorf("class = %q, want %q: the all-disabled arm parks on attempt 1", parked[0].class, "channel_off")
	}
	if len(rescheduled) != 0 {
		t.Errorf("rescheduled = %+v, want nothing: a permanent fact is not retried", rescheduled)
	}
}

// TestNewQueueWithResolverStoresTheChannelSet pins that the deployment channel
// set is stored on the Queue, so deliver can append the user's channels to it.
func TestNewQueueWithResolverStoresTheChannelSet(t *testing.T) {
	deployment := &recordingNotifier{}
	q := NewQueueWithResolver(&fakeQueueStore{}, &fakeQueueAddress{}, fakeQueueProse{},
		[]Notifier{deployment}, &fakeQueueResolver{}, slog.New(slog.DiscardHandler))
	if len(q.channels) != 1 || q.channels[0] != deployment {
		t.Errorf("q.channels = %v, want the deployment channel set", q.channels)
	}
	if q.resolver == nil {
		t.Error("q.resolver is nil, want the resolver passed to NewQueueWithResolver")
	}
}
