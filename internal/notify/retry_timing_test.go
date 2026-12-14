// The retry decorator's TIMING subject: how the pause behaves between attempts,
// whether the documented production budget is still the documented one, and what
// backoffFor computes.
//
// WHY THIS IS A NEW FILE RATHER THAN ADDITIONS TO retry_test.go. retry_test.go
// crossed AGENTS.md's 600-line tripwire at 628, and the rule for a file that
// crossed it is a split, not more appends: "a file that crosses it gets split,
// not appended to". The seam it was split on is the DECORATOR'S TWO HALVES —
// retry_test.go keeps WHAT THE DECIDER DECIDES (the classification table: which
// failures are retried at all, and which are terminal) while this file keeps HOW
// IT RETRIES (the pause between attempts, and the budget the pauses are drawn
// from). The two are separate halves of retry.go too: retryable() and
// dataAccepted() against Send's re-attempt loop, backoffFor(), sleepCtx() and
// NewRetry's sleepForTests seam.
//
// The tests in this file were MOVED from retry_test.go, not written here: the
// bodies are byte-for-byte what they were, and only this header is new. The
// recording notifier and the test helpers stay in retry_test.go, which is their
// subject too — they are how a classification test reaches the transport, and
// every one of this file's tests reaches it through them as well.

package notify

import (
	"context"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

// TestRetryPausesBetweenAttempts proves the backoff actually runs, that EVERY
// re-attempt is delayed, and that the pause grows rather than staying flat: a
// decorator that retried with no pause would hammer a relay that just asked it
// to stop, and one that retried twice back-to-back would not survive a blink.
func TestRetryPausesBetweenAttempts(t *testing.T) {
	const base = 100 * time.Millisecond

	var pauses []time.Duration
	inner := &recordingNotifier{err: &textproto.Error{Code: 451, Msg: "try again"}}
	r := NewRetry(inner, 3, base)
	r.sleepForTests = func(_ context.Context, d time.Duration) error {
		pauses = append(pauses, d)
		return nil
	}

	if err := r.Send(t.Context(), testMessage()); err == nil {
		t.Fatal("Retry.Send() returned nil for a transport that always fails")
	}
	if len(pauses) != 2 {
		t.Fatalf("took %d pauses across 3 attempts, want 2: there is no pause after the last attempt", len(pauses))
	}
	// The pauses sit between attempt 1→2 and 2→3, and BOTH are real: the first is
	// one base plus at most half of it as jitter, the second is two bases plus at
	// most half of it. The first used to be zero, which contradicted NewRetry's
	// own doc and spent one of the three attempts immediately after a failure.
	for i, grown := range []time.Duration{base, 2 * base} {
		if pauses[i] < grown || pauses[i] > grown+grown/2 {
			t.Errorf("pause %d = %v, want [%v, %v]: the pause before re-attempt %d is %d bases plus jitter",
				i, pauses[i], grown, grown+grown/2, i+1, i+1)
		}
	}
	if pauses[0] == pauses[1] && pauses[1] != 0 {
		t.Errorf("both pauses are %v, want the second one grown: the backoff is linear in the re-attempt number", pauses[1])
	}
}

// TestRetryHonoursTheDocumentedProductionBudget is a PIN, not a suite: it asserts
// the DOCUMENTED production figures — RetryAttempts and RetryBackoff — against a
// build of the decorator that names those same constants, and it is the only test
// that does. TestRetryPausesBetweenAttempts bounds each pause against its own
// 100 ms test base and would stay green while the constants changed, which would
// leave retry.go's headline figure — "three attempts, RetryBackoff of 500 ms, a
// worst case of 2.25 s of pausing on top of three sends" — as prose nothing
// checks. If someone edits a constant, this test fails until the doc is updated
// with it, which is the point.
//
// The budget is built over the RECORDING notifier with the production constants
// and the sleeping made free through the same test seam the sibling test uses, so
// the assertion costs no wall-clock time while still measuring the pauses the
// production build would wait.
func TestRetryHonoursTheDocumentedProductionBudget(t *testing.T) {
	// The documented worst-case total, spelled as the figure retry.go's NewRetry
	// doc states rather than derived from RetryBackoff: re-attempt 1 pauses
	// base+jitter (≤ 1.5 bases) and re-attempt 2 pauses 2*base+jitter (≤ 3
	// bases), so the two sum to ≤ 4.5 bases — 2.25 s at RetryBackoff. Deriving
	// the bound from the constant would let a raised constant pass by moving the
	// bound with it, which is exactly the drift this pin exists to stop; the
	// floor side (the pauses grow rather than stay flat) is TestRetryPausesBetween
	// Attempts' assertion and is not repeated here.
	documentedPausingWorstCase := 2250 * time.Millisecond

	var pauses []time.Duration
	inner := &recordingNotifier{err: &textproto.Error{Code: 451, Msg: "try again"}}
	r := NewRetry(inner, RetryAttempts, RetryBackoff)
	r.sleepForTests = func(_ context.Context, d time.Duration) error {
		pauses = append(pauses, d)
		return nil
	}

	if err := r.Send(t.Context(), testMessage()); err == nil {
		t.Fatal("Retry.Send() returned nil for a transport that always fails")
	}
	if got := inner.count(); got != RetryAttempts {
		t.Fatalf("the transport was reached %d times, want RetryAttempts (%d): the documented budget is three sends, the first one included", got, RetryAttempts)
	}
	if len(pauses) != RetryAttempts-1 {
		t.Fatalf("took %d pauses across %d attempts, want %d: there is no pause after the last attempt", len(pauses), RetryAttempts, RetryAttempts-1)
	}

	var total time.Duration
	for _, p := range pauses {
		total += p
	}
	if total > documentedPausingWorstCase {
		t.Fatalf("the two pauses total %v, want ≤ %v: retry.go documents a worst case of 2.25 s of pausing on top of three sends, so RetryAttempts or RetryBackoff moved without its doc", total, documentedPausingWorstCase)
	}
}

// TestRetryStopsPausingWhenTheContextIsDone covers the pause's own cancellation:
// a caller that goes away during a backoff must not be made to wait it out.
func TestRetryStopsPausingWhenTheContextIsDone(t *testing.T) {
	inner := &recordingNotifier{err: &textproto.Error{Code: 451, Msg: "try again"}}
	r := NewRetry(inner, 5, time.Hour)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := r.Send(ctx, testMessage())
	if err == nil {
		t.Fatal("Retry.Send() with a cancelled context returned nil, want the cancellation reported")
	}
	if got := inner.count(); got != 1 {
		t.Errorf("inner was reached %d times with a cancelled context, want 1", got)
	}
	if !strings.Contains(err.Error(), "attempt") {
		t.Errorf("Retry.Send() = %q, want it to report how far it got", err)
	}
}

// TestRetryForwardsTheMessageUntouched proves the decorator is a decorator: it
// adds policy and nothing else, so what the transport receives is what the caller
// sent.
func TestRetryForwardsTheMessageUntouched(t *testing.T) {
	inner := &recordingNotifier{err: &textproto.Error{Code: 451, Msg: "try again"}}
	r := newTestRetry(inner, 2)

	msg := testMessage()
	_ = r.Send(t.Context(), msg)

	inner.mu.Lock()
	defer inner.mu.Unlock()
	if len(inner.msgs) != 2 {
		t.Fatalf("transport saw %d messages, want 2", len(inner.msgs))
	}
	for i := range inner.msgs {
		if inner.msgs[i] != msg {
			t.Errorf("message %d = %+v, want %+v", i, inner.msgs[i], msg)
		}
	}
}

// TestRetryDefaultsAreTheDocumentedOnes pins the two constants the type doc
// names, so a change to either has to be a change made on purpose.
func TestRetryDefaultsAreTheDocumentedOnes(t *testing.T) {
	if RetryAttempts != 3 {
		t.Errorf("RetryAttempts = %d, want 3", RetryAttempts)
	}
	if RetryBackoff != 500*time.Millisecond {
		t.Errorf("RetryBackoff = %v, want 500ms", RetryBackoff)
	}

	r := NewRetry(&recordingNotifier{}, RetryAttempts, RetryBackoff)
	if r.attempts != RetryAttempts || r.backoff != RetryBackoff {
		t.Errorf("NewRetry kept attempts=%d backoff=%v, want the defaults", r.attempts, r.backoff)
	}
	if r.sleep == nil {
		t.Error("NewRetry installed no sleep function, want sleepCtx")
	}
	if r.sleepForTests != nil {
		t.Error("NewRetry installed a test sleep hook, want none in production")
	}
}

// TestBackoffForGrowsAndJitters covers the shape of the pause: linear growth in
// the RE-ATTEMPT number, jitter of at most half of it, and no pause at all for a
// zero base or an attempt number that is not a re-attempt.
//
// The first row is the one that changed. Attempt 1 IS a re-attempt — Send never
// calls backoffFor before the first attempt, because the pause only happens after
// a failure — so it pauses one base plus jitter, and the old "attempt 1 is not
// preceded by a failure" justification described a call site that does not exist.
func TestBackoffForGrowsAndJitters(t *testing.T) {
	base := 100 * time.Millisecond

	if got := backoffFor(0, 1); got != 0 {
		t.Errorf("backoffFor(0, 1) = %v, want 0", got)
	}
	if got := backoffFor(base, 0); got != 0 {
		t.Errorf("backoffFor(base, 0) = %v, want 0: attempt 0 is not a re-attempt", got)
	}
	if got := backoffFor(base, -1); got != 0 {
		t.Errorf("backoffFor(base, -1) = %v, want 0: a negative attempt number is not a re-attempt", got)
	}
	// The first re-attempt pauses one base plus at most half of it as jitter —
	// never zero, which is what made the first re-attempt immediate.
	for range 20 {
		if got := backoffFor(base, 1); got < base || got > base+base/2 {
			t.Fatalf("backoffFor(base, 1) = %v, want [%v, %v]", got, base, base+base/2)
		}
	}
	for attempt := 2; attempt <= 5; attempt++ {
		grown := base * time.Duration(attempt)
		for range 20 {
			got := backoffFor(base, attempt)
			if got < grown || got > grown+grown/2 {
				t.Fatalf("backoffFor(base, %d) = %v, want [%v, %v]", attempt, got, grown, grown+grown/2)
			}
		}
	}
}
