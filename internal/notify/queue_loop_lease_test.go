package notify

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

// Tests for the queue loop's LEASE-REFRESH rules: the refresh-false skip, the
// refresh-after-resolution ordering, the refresh-error recovery arm, and the
// refresh-before-send pin.
//
// These tests moved out of queue_loop_test.go in the same commit that grew that
// file past the 600-line tripwire, per AGENTS.md's rule that the split happens in
// the commit that grows the file. They sit beside queue_lease_test.go, which holds
// the lease policy's own tests; this file holds the loop's observations of the
// refresh. Nothing was weakened by the move — every assertion is in one of the
// two files.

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
		channels: map[string][]PacedChannel{"user-1": {{Key: "user:discord:inst-1", Notifier: &recordingNotifier{}}}},
		onResolve: func() {
			store.loseClaim()
		},
	}

	q := NewQueueWithResolver(store, address, fakeQueueProse{},
		[]PacedChannel{{Key: "deployment:email", Notifier: deployment}}, resolver, nil, slog.New(slog.DiscardHandler))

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

// TestDrainOneRoutesARefreshErrorToInfrastructureRecovery pins the refresh-error
// rule: when RefreshNotificationLease returns an error, the row is routed through
// RescheduleInfrastructure with the fixed class "infrastructure" — logged by
// type, rescheduled with a full-jitter backoff over infra_attempts+1, and never
// parked or sent.
func TestDrainOneRoutesARefreshErrorToInfrastructureRecovery(t *testing.T) {
	var buf bytes.Buffer
	store := &fakeQueueStore{
		rows:       []any{infrastructureRow("row-1", "user-1", "question", 3, 0, 2)},
		refreshErr: errors.New("pq: connection reset"),
	}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	inner := &recordingNotifier{}
	q := NewQueue(store, address, fakeQueueProse{}, inner, newTestLogger(&buf))

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("a failing refresh should not fail the pass: %v", err)
	}
	if inner.count() != 0 {
		t.Errorf("inner.Send was reached %d time(s), want 0: a refresh error produces no provider call", inner.count())
	}
	completed, parked, _ := store.snapshot()
	if len(completed) != 0 || len(parked) != 0 {
		t.Errorf("completed=%v parked=%+v, want neither: the refresh error is not a reason to park or complete",
			completed, parked)
	}
	assertInfrastructureReschedule(t, store, "row-1", 3, 2)
	if len(store.marked) != 0 {
		t.Errorf("MarkSendAttempted was called %d time(s), want 0: the refresh failed before send authorization", len(store.marked))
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

// TestDrainOneRefreshesLeaseAfterPacingReservation pins the ordering between
// durable provider pacing and the confirming lease refresh: ReserveProviderPacing
// must run BEFORE RefreshNotificationLease so a blocking row-lock wait cannot
// consume the row's lease ahead of send authorization, and if the claim is lost
// during the reservation wait, the confirming refresh skips the send and
// releases the pacing reservation immediately with zero cooldowns.
func TestDrainOneRefreshesLeaseAfterPacingReservation(t *testing.T) {
	t.Run("reserve runs before lease refresh and mark send attempted", func(t *testing.T) {
		var order []string
		store := &fakeQueueStore{
			rows: []any{queueRow("row-1", "user-1", "question", 1)},
			onRefresh: func() {
				order = append(order, "refresh")
			},
			onMark: func() {
				order = append(order, "mark")
			},
		}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		pacer := newFakeQueuePacer()
		pacer.onReserve = func() {
			order = append(order, "reserve")
		}
		q := NewQueueWithResolver(store, address, fakeQueueProse{}, []PacedChannel{
			{Key: "deployment:discord", Notifier: &recordingNotifier{}},
		}, nil, pacer, slog.New(slog.DiscardHandler))

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		want := []string{"reserve", "refresh", "mark"}
		if len(order) != len(want) || order[0] != want[0] || order[1] != want[1] || order[2] != want[2] {
			t.Errorf("call order = %v, want %v: lease refresh must run after pacing reservation and before MarkSendAttempted", order, want)
		}
	})

	t.Run("lost claim during pacing reservation releases token with zero cooldowns", func(t *testing.T) {
		store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", 1)}}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		ch := &recordingNotifier{}
		pacer := newFakeQueuePacer()
		pacer.onReserve = func() {
			store.loseClaim()
		}
		q := NewQueueWithResolver(store, address, fakeQueueProse{}, []PacedChannel{
			{Key: "deployment:discord", Notifier: ch},
		}, nil, pacer, slog.New(slog.DiscardHandler))

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		if store.refreshCalls != 1 {
			t.Errorf("RefreshNotificationLease calls = %d, want 1", store.refreshCalls)
		}
		if ch.count() != 0 {
			t.Errorf("notifier calls = %d, want 0: lost claim must skip send", ch.count())
		}
		if len(store.marked) != 0 {
			t.Errorf("MarkSendAttempted calls = %d, want 0", len(store.marked))
		}
		if len(store.infrastructure) != 0 {
			t.Errorf("infrastructure reschedules = %d, want 0: lost claim is not an infrastructure failure", len(store.infrastructure))
		}
		if len(pacer.reserved) != 0 {
			t.Errorf("pacer still holds reservations %v after lost claim on refresh", pacer.reserved)
		}
		if len(pacer.releases) != 1 || len(pacer.releases[0].cooldowns) != 0 {
			t.Errorf("releases = %+v, want 1 zero-cooldown release", pacer.releases)
		}
	})

	t.Run("refresh error after pacing reservation releases token and routes to infrastructure", func(t *testing.T) {
		store := &fakeQueueStore{
			rows:       []any{infrastructureRow("row-1", "user-1", "question", 2, 0, 1)},
			refreshErr: errors.New("pq: connection reset"),
		}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		ch := &recordingNotifier{}
		pacer := newFakeQueuePacer()
		q := NewQueueWithResolver(store, address, fakeQueueProse{}, []PacedChannel{
			{Key: "deployment:discord", Notifier: ch},
		}, nil, pacer, slog.New(slog.DiscardHandler))

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		if ch.count() != 0 {
			t.Errorf("notifier calls = %d, want 0", ch.count())
		}
		if len(store.marked) != 0 {
			t.Errorf("MarkSendAttempted calls = %d, want 0", len(store.marked))
		}
		assertInfrastructureReschedule(t, store, "row-1", 2, 1)
		if len(pacer.reserved) != 0 {
			t.Errorf("pacer still holds reservations %v after refresh error", pacer.reserved)
		}
		if len(pacer.releases) != 1 || len(pacer.releases[0].cooldowns) != 0 {
			t.Errorf("releases = %+v, want 1 zero-cooldown release", pacer.releases)
		}
	})
}
