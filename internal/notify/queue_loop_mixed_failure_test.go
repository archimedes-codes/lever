package notify

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

// The worker-level regression for the mixed fan-out: a row whose combined
// fan-out has one permanent 401 channel and one transient 429 channel with a
// 65 s RetryAfter must RESCHEDULE seven times under class http_429 (the
// transient cause wins), park under http_429 on the eighth provider attempt
// (QueueNext rule 8, with the provider's cause), and park under
// attempts_exhausted on a ninth claim at the durable cap WITHOUT another send.
//
// mixedFailureStore is fakeQueueStore with two overrides: ClaimNotifications
// synthesises the row from the store's own durable counters (claims and
// sendAttempts), and MarkSendAttempted increments the durable sendAttempts
// exactly once per authorization. Every other QueueStore method is promoted
// from the embedded fake, and both overrides use the SAME embedded mutex so
// the store stays race-clean. The shared fakeQueueStore is not altered.

type mixedFailureStore struct {
	fakeQueueStore
	claims       int
	sendAttempts int
}

var _ QueueStore = (*mixedFailureStore)(nil)

func (s *mixedFailureStore) ClaimNotifications(_ context.Context, _ int, _ time.Duration) ([]any, error) {
	s.mu.Lock()
	s.claimCalls++
	s.claims++
	claims, sendAttempts := s.claims, s.sendAttempts
	s.mu.Unlock()
	// queueRow returns `any` already; the row is NOT a bare any literal, so the
	// queue's own type assertion to QueueRow is the real one.
	return []any{queueRow("row-1", "user-1", "question", claims, sendAttempts)}, nil
}

func (s *mixedFailureStore) MarkSendAttempted(_ context.Context, id string, attempts int) (bool, error) {
	s.mu.Lock()
	// Append directly to the embedded marked slice rather than calling the
	// embedded locking method while holding the mutex, and increment the
	// durable send count exactly once here — nowhere else.
	s.marked = append(s.marked, markedRow{id: id, attempts: attempts})
	s.sendAttempts++
	s.mu.Unlock()
	return true, nil
}

// TestDrainOneMixedFailureRetriesThenParksAtTheCap drives eight provider
// attempts plus one capped ninth claim and pins the whole budget curve.
func TestDrainOneMixedFailureRetriesThenParksAtTheCap(t *testing.T) {
	store := &mixedFailureStore{}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}

	permanent := mixedChannel("discord", QueueOutcome{Cause: CauseHTTP4xx}, "notify: discord: http 401 (http_4xx)")
	transient := mixedChannel("slack", QueueOutcome{Cause: CauseHTTP429, RetryAfter: 65 * time.Second}, "notify: slack: http 429 (http_429)")

	var buf bytes.Buffer
	logger := newTestLogger(&buf)
	fanout := NewFanout(logger, permanent, transient)
	q := newTestQueue(store, address, fanout)
	q.logger = logger

	// Attempts 1-7: each provider failure reschedules under the transient
	// cause, with the 65 s RetryAfter as a floor over the full-jitter backoff.
	for attempt := 1; attempt <= 7; attempt++ {
		before := time.Now()
		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("attempt %d: DrainOne failed: %v", attempt, err)
		}
		after := time.Now()

		store.mu.Lock()
		rescheduled := append([]rescheduledRow(nil), store.rescheduled...)
		store.mu.Unlock()
		if len(rescheduled) != attempt {
			t.Fatalf("attempt %d: rescheduled rows = %d, want %d", attempt, len(rescheduled), attempt)
		}
		row := rescheduled[attempt-1]
		if row.class != "http_429" {
			t.Errorf("attempt %d: reschedule class = %q, want %q: the transient cause must win over the permanent one",
				attempt, row.class, "http_429")
		}
		// The 65 s wait is a FLOOR: notBefore can never be earlier than the
		// vendor's own wait, measured from immediately before the pass.
		if row.notBefore.Before(before.Add(65 * time.Second)) {
			t.Errorf("attempt %d: notBefore = %v, before the 65s floor %v", attempt, row.notBefore, before.Add(65*time.Second))
		}
		// ... and it is bounded above by the full-jitter ceiling max(jitter,
		// RetryAfter): min(cap, base*2^(attempt-1)) computed here in the test,
		// with no production helper added for the test's sake. From attempt 3
		// onward the jitter ceiling exceeds 65 s, so a valid draw may sit above
		// the floor; an unbounded delay fails here.
		ceiling := QueueBackoffCap
		if scaled := QueueBackoffBase * time.Duration(1<<(attempt-1)); scaled < ceiling {
			ceiling = scaled
		}
		latest := after.Add(maxDuration(ceiling, 65*time.Second))
		if row.notBefore.After(latest) {
			t.Errorf("attempt %d: notBefore = %v, after the jitter ceiling bound %v (ceiling %v)",
				attempt, row.notBefore, latest, ceiling)
		}
	}

	// Attempt 8: the eighth provider failure parks under the SELECTED
	// provider class (http_429), not attempts_exhausted — the row reached the
	// cap by being SENT, and QueueNext rule 8 parks with the cause.
	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("attempt 8: DrainOne failed: %v", err)
	}
	store.mu.Lock()
	parked := append([]parkedRow(nil), store.parked...)
	rescheduled := append([]rescheduledRow(nil), store.rescheduled...)
	sendAttempts := store.sendAttempts
	store.mu.Unlock()
	if len(parked) != 1 {
		t.Fatalf("attempt 8: parked rows = %+v, want one row", parked)
	}
	if parked[0].class != "http_429" {
		t.Errorf("attempt 8: park class = %q, want %q: the eighth failure parks with the selected provider class, not attempts_exhausted",
			parked[0].class, "http_429")
	}
	if len(rescheduled) != 7 {
		t.Errorf("attempt 8: rescheduled rows = %d, want 7: the eighth failure parks rather than rescheduling", len(rescheduled))
	}
	if sendAttempts != 8 {
		t.Errorf("attempt 8: durable sendAttempts = %d, want 8", sendAttempts)
	}

	// Ninth claim at the durable cap: attempts_exhausted, and NO additional
	// address resolution, send authorization, or channel send.
	address.mu.Lock()
	addressCallsBefore := address.calls
	address.mu.Unlock()
	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("ninth claim: DrainOne failed: %v", err)
	}
	address.mu.Lock()
	addressCallsAfter := address.calls
	address.mu.Unlock()
	store.mu.Lock()
	parked = append([]parkedRow(nil), store.parked...)
	marked := append([]markedRow(nil), store.marked...)
	sendAttempts = store.sendAttempts
	purgeCalls := store.purgeCalls
	store.mu.Unlock()
	if len(parked) != 2 {
		t.Fatalf("ninth claim: parked rows = %+v, want two rows", parked)
	}
	if parked[1].class != "attempts_exhausted" {
		t.Errorf("ninth claim: park class = %q, want %q: a row claimed at the durable cap parks without a ninth send",
			parked[1].class, "attempts_exhausted")
	}
	if len(marked) != 8 {
		t.Errorf("ninth claim: MarkSendAttempted calls = %d, want 8: no send is authorized at a spent budget", len(marked))
	}
	if sendAttempts != 8 {
		t.Errorf("ninth claim: durable sendAttempts = %d, want 8: the cap claim must not consume budget", sendAttempts)
	}
	if addressCallsAfter != addressCallsBefore {
		t.Errorf("ninth claim: NotifyAddress calls grew from %d to %d, want no change: the cap check runs before address resolution",
			addressCallsBefore, addressCallsAfter)
	}
	if permanent.callCount() != 8 || transient.callCount() != 8 {
		t.Errorf("channel sends = (%d, %d), want (8, 8): exactly eight provider sends, no ninth",
			permanent.callCount(), transient.callCount())
	}

	// The retention sweep runs once per pass, nine passes, nine purges.
	if purgeCalls != 9 {
		t.Errorf("purgeCalls = %d, want 9: one retention sweep per DrainOne", purgeCalls)
	}

	// Credential safety through the worker's own logs: no token, host, path,
	// recipient address, or channel error text. The direct aggregate-error
	// assertions live in fanout_mixed_test.go.
	logged := buf.String()
	if !strings.Contains(logged, "notify: queue parked a row") {
		t.Errorf("the queue worker's parked-row log is missing:\n%s", logged)
	}
	for _, forbidden := range []string{
		fakeToken, discordHost, discordWebhookPath, "hooks.slack.com", "dev@example.com", "human@example.com",
		"401 unauthorized", "http 401", "http 429",
	} {
		if strings.Contains(logged, forbidden) {
			t.Errorf("the worker logs carry %q:\n%s", forbidden, logged)
		}
	}
}
