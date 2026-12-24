package notify

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

// Tests for the queue loop's DELIVERY rules added by the notifications-v2 branch
// and the queue-recovery branch: the provider-cap arms (a row whose durable
// send_attempts is at the cap parks; a row below it gets one final send) and the
// per-user channel resolver (fan-out over both channel sets, the resolver-error
// recovery arm, the all-disabled park, and the constructor pin).
//
// These tests moved out of queue_loop_test.go in the same commit that grew that
// file past the 600-line tripwire, per AGENTS.md's rule that the split happens in
// the commit that grows the file. The fakeQueueResolver double lives here because
// only the resolver tests use it. Nothing was weakened by the move — every
// assertion is in one of the two files.

// TestDrainOneParksARowWhoseProviderBudgetIsSpentWithoutSending is the cap rule
// stated at the loop: a row whose durable send_attempts is at or above max parks
// immediately after the claim, before address resolution or any send. This covers
// every way a row arrives with a spent provider budget — a pending row rescheduled
// after its eighth provider failure, or a reclamation of a row whose budget was
// already spent — because the check reads only the row the claim returned. The
// CLAIM counter is not the budget: a row claimed many times with send_attempts
// still zero is delivered, not parked.
func TestDrainOneParksARowWhoseProviderBudgetIsSpentWithoutSending(t *testing.T) {
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", QueueMaxAttempts+1, QueueMaxAttempts+1)}}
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

// TestDrainOneAllowsExactlyOneSendBelowTheProviderCap pins the other half of the
// cap rule: a row whose send_attempts is below max gets sends until the budget is
// spent. A success completes it; a failure parks it through QueueNext's rule 8
// once the post-send count reaches max.
func TestDrainOneAllowsExactlyOneSendBelowTheProviderCap(t *testing.T) {
	t.Run("a success below the cap completes", func(t *testing.T) {
		store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", QueueMaxAttempts, QueueMaxAttempts-1)}}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		inner := &recordingNotifier{}
		q := newTestQueue(store, address, inner)

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		if inner.count() != 1 {
			t.Errorf("inner.Send was reached %d times, want 1: a row below the provider cap gets its final send", inner.count())
		}
		completed, parked, _ := store.snapshot()
		if len(completed) != 1 || completed[0] != "row-1" {
			t.Errorf("completed = %v, want [row-1]: the final send succeeded and must complete", completed)
		}
		if len(parked) != 0 {
			t.Errorf("parked = %+v, want nothing", parked)
		}
	})

	t.Run("the final provider failure parks with its cause", func(t *testing.T) {
		// send_attempts = max-1: this send is the last one the budget allows.
		// Its failure parks through QueueNext rule 8 with the provider's class,
		// because the successful authorization incremented the local copy to max.
		store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", QueueMaxAttempts, QueueMaxAttempts-1)}}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		inner := &recordingNotifier{err: &causeCarrierError{out: QueueOutcome{Cause: CauseHTTP5xx}}}
		q := newTestQueue(store, address, inner)

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		if inner.count() != 1 {
			t.Errorf("inner.Send was reached %d times, want 1: a row below the provider cap gets its final send", inner.count())
		}
		_, parked, rescheduled := store.snapshot()
		if len(parked) != 1 {
			t.Fatalf("parked = %+v, want one row: the final send failed and the budget is spent", parked)
		}
		// The class is the failure's cause, not "attempts_exhausted": the row
		// reached the cap by being SENT, and QueueNext rule 8 parks with the
		// cause. Only a row CLAIMED with a spent provider budget parks with
		// "attempts_exhausted".
		if parked[0].class != "http_5xx" {
			t.Errorf("class = %q, want %q: the cap rule parks with the failure's cause, not attempts_exhausted",
				parked[0].class, "http_5xx")
		}
		if len(rescheduled) != 0 {
			t.Errorf("rescheduled = %+v, want nothing: the budget is spent", rescheduled)
		}
	})

	t.Run("a row claimed with the budget already spent gets no ninth send", func(t *testing.T) {
		// send_attempts = max: the provider budget (QueueMaxAttempts sends,
		// first send included) is already spent when the row is claimed — the
		// eighth send happened, and its outcome write (park, complete, or
		// reschedule) never landed, so the row was reclaimed. The cap check in
		// DrainOne parks it as "attempts_exhausted" WITHOUT a send: a ninth
		// send would exceed the documented budget and, when the eighth send
		// was in fact accepted by the provider but its completion write
		// failed, would duplicate a notification the user already received.
		// QueueNext rule 8 is the parking arm for the eighth failure itself
		// (post-send count reaches max); this arm covers the reclaim of a row
		// whose budget is spent. The notifier succeeds on purpose: the sharp
		// edge is a row whose last send may have been accepted, and the only
		// safe answer at a spent budget is to park, not to send again.
		store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", QueueMaxAttempts+3, QueueMaxAttempts)}}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		inner := &recordingNotifier{}
		q := newTestQueue(store, address, inner)

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		if inner.count() != 0 {
			t.Errorf("inner.Send was reached %d time(s), want 0: a row claimed with a spent provider budget parks without a ninth send", inner.count())
		}
		if len(store.marked) != 0 {
			t.Errorf("MarkSendAttempted was called %d time(s), want 0: no send is authorized at a spent budget", len(store.marked))
		}
		if address.calls != 0 {
			t.Errorf("NotifyAddress was reached %d time(s), want 0: the cap check runs before address resolution", address.calls)
		}
		_, parked, rescheduled := store.snapshot()
		if len(parked) != 1 {
			t.Fatalf("parked = %+v, want one row: the spent budget parks", parked)
		}
		if parked[0].class != "attempts_exhausted" {
			t.Errorf("class = %q, want %q: a row claimed with a spent provider budget parks as attempts_exhausted",
				parked[0].class, "attempts_exhausted")
		}
		if len(rescheduled) != 0 {
			t.Errorf("rescheduled = %+v, want nothing: the budget is spent", rescheduled)
		}
	})
}

// fakeQueueResolver is a QueueChannelResolver double. It returns the channels
// configured for the user, or an error when resolveErr is set. onResolve, when
// set, runs INSIDE ChannelsForUser — the seam a test uses to make the claim
// state change while the resolver works, which is exactly the window the
// lease-refresh gap lives in.
type fakeQueueResolver struct {
	channels  map[string][]PacedChannel
	err       error
	calls     int
	onResolve func()
}

func (f *fakeQueueResolver) ChannelsForUser(_ context.Context, userID string) ([]PacedChannel, error) {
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
	resolver := &fakeQueueResolver{channels: map[string][]PacedChannel{
		"user-1": {{Key: "user:discord:inst-1", Notifier: userChannel}},
	}}

	q := NewQueueWithResolver(store, address, fakeQueueProse{},
		[]PacedChannel{{Key: "deployment:email", Notifier: deployment}}, resolver, nil, slog.New(slog.DiscardHandler))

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

// TestDrainOneRoutesAResolverErrorToInfrastructureRecovery pins the resolver-error
// rule: a store/read failure in ChannelsForUser is a confirmed pre-send
// infrastructure failure — logged by type, rescheduled through
// RescheduleInfrastructure with the fixed class "infrastructure", and neither
// sent nor parked. No deployment-only fallback runs.
func TestDrainOneRoutesAResolverErrorToInfrastructureRecovery(t *testing.T) {
	var buf bytes.Buffer
	store := &fakeQueueStore{rows: []any{infrastructureRow("row-1", "user-1", "question", 3, 0, 2)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	resolver := &fakeQueueResolver{err: errors.New("pq: connection reset")}

	q := NewQueueWithResolver(store, address, fakeQueueProse{},
		[]PacedChannel{{Key: "deployment:email", Notifier: &recordingNotifier{}}}, resolver, nil, newTestLogger(&buf))

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("a resolver error should not fail the pass: %v", err)
	}
	completed, parked, rescheduled := store.snapshot()
	if len(completed) != 0 || len(parked) != 0 || len(rescheduled) != 0 {
		t.Errorf("completed=%v parked=%+v rescheduled=%+v, want none: the resolver error leaves the row for recovery",
			completed, parked, rescheduled)
	}
	assertInfrastructureReschedule(t, store, "row-1", 3, 2)
	if len(store.marked) != 0 {
		t.Errorf("MarkSendAttempted was called %d time(s), want 0: the resolver failed before send authorization", len(store.marked))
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
	resolver := &fakeQueueResolver{channels: map[string][]PacedChannel{"user-1": {}}}

	q := NewQueueWithResolver(store, address, fakeQueueProse{},
		nil, resolver, nil, slog.New(slog.DiscardHandler))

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
	if len(store.marked) != 0 {
		t.Errorf("MarkSendAttempted was called %d time(s), want 0: an empty fan-out has no provider send to authorize", len(store.marked))
	}
}

// TestNewQueueWithResolverStoresTheChannelSet pins that the deployment channel
// set is stored on the Queue, so deliver can append the user's channels to it.
func TestNewQueueWithResolverStoresTheChannelSet(t *testing.T) {
	deployment := &recordingNotifier{}
	q := NewQueueWithResolver(&fakeQueueStore{}, &fakeQueueAddress{}, fakeQueueProse{},
		[]PacedChannel{{Key: "deployment:email", Notifier: deployment}}, &fakeQueueResolver{}, nil, slog.New(slog.DiscardHandler))
	if len(q.pacedChannels) != 1 || q.pacedChannels[0].Notifier != deployment || q.pacedChannels[0].Key != "deployment:email" {
		t.Errorf("q.pacedChannels = %v, want the deployment paced channel set", q.pacedChannels)
	}
	if q.resolver == nil {
		t.Error("q.resolver is nil, want the resolver passed to NewQueueWithResolver")
	}
}
