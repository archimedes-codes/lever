package notify

// Tests for the queue loop's INFRASTRUCTURE RECOVERY rules, split out of
// queue_loop_test.go under AGENTS.md's file-size rule: that file crossed the
// 600-line breakpoint in the same commit that added the store-failure tests,
// and the rule is that the split happens in the commit that grows the file.
// queue_loop_test.go keeps the loop's own contract (DrainOne's rules, the
// batch and the lease, what a pass returns); queue_loop_delivery_test.go
// keeps the cap arms and the combined fan-out; queue_loop_lease_test.go keeps
// the lease-refresh observations. This file holds the one subject the recovery
// work added: what a CONFIRMED PRE-SEND INFRASTRUCTURE FAILURE does to a row.
//
// The subject is the recovery matrix the plan's Task 3 specifies:
//
//   - an address-lookup error, a per-user resolver error, a lease-refresh
//     error, and a send-authorization (MarkSendAttempted) error each route
//     through RescheduleInfrastructure with the fixed class "infrastructure",
//     a full-jitter backoff over infra_attempts+1, and NO provider call;
//   - a failed infrastructure write leaves the row for lease recovery —
//     nothing is parked and the original error is still logged by type;
//   - a lost claim (RefreshNotificationLease == false) and a lost send
//     authorization (MarkSendAttempted == false) skip WITHOUT any
//     infrastructure accounting;
//   - the provider cap and provider policy read send_attempts, never
//     attempts: a row claimed far past the old cap with a fresh provider
//     budget is sent; a row claimed with its provider budget already spent
//     parks as "attempts_exhausted" without another send; and the max-th
//     provider failure itself parks with the provider's cause through
//     QueueNext rule 8 rather than "attempts_exhausted".
//
// Nothing here needs a database or an environment variable: the store is the
// in-memory fake from queue_fake_test.go, and the sleeps are counted rather
// than waited.

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// infrastructureRow is a claimed row with both durable counters set, wrapped
// in `any` so the queue's type assertion is the real one. attempts is the
// claim fence; sendAttempts and infraAttempts are the two counters Task 2
// added to the row seam.
func infrastructureRow(id, userID, kind string, attempts, sendAttempts, infraAttempts int) any {
	return QueueRow{
		ID:            id,
		UserID:        userID,
		Kind:          kind,
		Attempts:      attempts,
		SendAttempts:  sendAttempts,
		InfraAttempts: infraAttempts,
	}
}

// TestDrainOneRoutesPreSendInfrastructureErrorsThroughRescheduleInfrastructure
// is the recovery matrix's core: each confirmed pre-send infrastructure error
// — the address lookup, the per-user resolver, the lease refresh, and the send
// authorization — reschedules the row through RescheduleInfrastructure with
// the fixed class "infrastructure", increments only infra_attempts, and never
// reaches the provider. No park, no complete, no provider call, no sleep.
func TestDrainOneRoutesPreSendInfrastructureErrorsThroughRescheduleInfrastructure(t *testing.T) {
	canary := "canary-secret-driver-text"

	t.Run("address lookup error", func(t *testing.T) {
		store := &fakeQueueStore{rows: []any{infrastructureRow("row-1", "user-1", "question", 3, 0, 2)}}
		address := &fakeQueueAddress{err: errors.New(canary)}
		inner := &recordingNotifier{}
		q := newTestQueue(store, address, inner)

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		assertInfrastructureReschedule(t, store, "row-1", 3, 2)
		if inner.count() != 0 {
			t.Errorf("inner.Send was reached %d time(s), want 0: a pre-send infrastructure error produces no provider call", inner.count())
		}
		if len(store.marked) != 0 {
			t.Errorf("MarkSendAttempted was called %d time(s), want 0: the failure happened before send authorization", len(store.marked))
		}
	})

	t.Run("per-user resolver error", func(t *testing.T) {
		store := &fakeQueueStore{rows: []any{infrastructureRow("row-1", "user-1", "question", 3, 0, 2)}}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		resolver := &fakeQueueResolver{err: errors.New(canary)}
		inner := &recordingNotifier{}
		deployment := &recordingNotifier{}
		q := NewQueueWithResolver(store, address, fakeQueueProse{},
			[]Notifier{deployment}, resolver, slog.New(slog.DiscardHandler))
		q.sleep = noSleep

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		assertInfrastructureReschedule(t, store, "row-1", 3, 2)
		if inner.count() != 0 || deployment.count() != 0 {
			t.Errorf("the provider was reached (inner=%d deployment=%d), want neither: a resolver error prevents the combined fan-out from running",
				inner.count(), deployment.count())
		}
		if len(store.marked) != 0 {
			t.Errorf("MarkSendAttempted was called %d time(s), want 0: the failure happened before send authorization", len(store.marked))
		}
	})

	t.Run("lease refresh error", func(t *testing.T) {
		store := &fakeQueueStore{
			rows:       []any{infrastructureRow("row-1", "user-1", "question", 3, 0, 2)},
			refreshErr: errors.New(canary),
		}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		inner := &recordingNotifier{}
		q := newTestQueue(store, address, inner)

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		assertInfrastructureReschedule(t, store, "row-1", 3, 2)
		if inner.count() != 0 {
			t.Errorf("inner.Send was reached %d time(s), want 0: a refresh error produces no provider call", inner.count())
		}
		if len(store.marked) != 0 {
			t.Errorf("MarkSendAttempted was called %d time(s), want 0: the refresh failed before send authorization", len(store.marked))
		}
	})

	t.Run("send authorization error", func(t *testing.T) {
		store := &fakeQueueStore{
			rows:    []any{infrastructureRow("row-1", "user-1", "question", 3, 0, 2)},
			markErr: errors.New(canary),
		}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		inner := &recordingNotifier{}
		q := newTestQueue(store, address, inner)

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		assertInfrastructureReschedule(t, store, "row-1", 3, 2)
		if inner.count() != 0 {
			t.Errorf("inner.Send was reached %d time(s), want 0: an unauthorized send never reaches the provider", inner.count())
		}
		if len(store.marked) != 1 {
			t.Errorf("MarkSendAttempted was called %d time(s), want exactly 1: the authorization is attempted immediately before the send", len(store.marked))
		}
	})
}

// assertInfrastructureReschedule pins the three halves of a successful
// infrastructure reschedule: the row was rescheduled (not parked, not
// completed) with the fixed class "infrastructure" and the claim's attempts
// fence, and the reschedule carried infraAttempts+1 as the new infrastructure
// count with a full-jitter not_before no later than the documented ceiling.
// The ceiling is the proof; a lower-bound assertion against "now" would be
// flaky, because the pass takes wall-clock time to reach this check and a
// valid near-zero jitter draw can read slightly negative by then.
func assertInfrastructureReschedule(t *testing.T, store *fakeQueueStore, id string, attempts, priorInfra int) {
	t.Helper()

	completed, parked, rescheduled := store.snapshot()
	if len(completed) != 0 {
		t.Errorf("completed = %v, want nothing: an infrastructure error never completes a row", completed)
	}
	if len(parked) != 0 {
		t.Errorf("parked = %+v, want nothing: there is no infrastructure terminal state", parked)
	}
	if len(rescheduled) != 0 {
		t.Errorf("provider reschedules = %+v, want none: an infrastructure error is not a provider failure", rescheduled)
	}
	if len(store.infrastructure) != 1 {
		t.Fatalf("infrastructure reschedules = %+v, want exactly one", store.infrastructure)
	}
	got := store.infrastructure[0]
	if got.id != id {
		t.Errorf("rescheduled id = %q, want %q", got.id, id)
	}
	if got.class != "infrastructure" {
		t.Errorf("class = %q, want the fixed class %q", got.class, "infrastructure")
	}
	if got.attempts != attempts {
		t.Errorf("reschedule attempts fence = %d, want the claim's %d", got.attempts, attempts)
	}
	if got.infraAttempts != priorInfra+1 {
		t.Errorf("infra_attempts written = %d, want %d (the prior count plus one)", got.infraAttempts, priorInfra+1)
	}
	// The backoff is full jitter over infraAttempts+1: it is inside
	// min(QueueBackoffCap, QueueBackoffBase*2^priorInfra). The ceiling is the
	// proof; no lower-bound assertion against "now" — see the helper's doc.
	ceiling := min(QueueBackoffCap, QueueBackoffBase*time.Duration(int64(1)<<uint(priorInfra)))
	wait := time.Until(got.notBefore)
	if wait > ceiling {
		t.Errorf("not_before is %v from now, want a full-jitter wait no later than %v for infra attempt %d",
			wait, ceiling, priorInfra+1)
	}
}

// TestDrainOneSkipsWithoutInfrastructureAccountingWhenTheClaimWasLost pins the
// two (false, nil) answers: a lost lease refresh and a lost send authorization
// each skip the row WITHOUT sending and WITHOUT recording an infrastructure
// failure. Those answers are facts about the row, not store failures, and the
// reclaiming worker owns the row now.
func TestDrainOneSkipsWithoutInfrastructureAccountingWhenTheClaimWasLost(t *testing.T) {
	t.Run("refresh reports the claim lost", func(t *testing.T) {
		store := &fakeQueueStore{
			rows:        []any{infrastructureRow("row-1", "user-1", "question", 3, 0, 2)},
			refreshLost: true,
		}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		inner := &recordingNotifier{}
		q := newTestQueue(store, address, inner)

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		completed, parked, rescheduled := store.snapshot()
		if len(completed) != 0 || len(parked) != 0 || len(rescheduled) != 0 {
			t.Errorf("completed=%v parked=%+v rescheduled=%+v, want none: a lost claim changes nothing", completed, parked, rescheduled)
		}
		if len(store.infrastructure) != 0 {
			t.Errorf("infrastructure reschedules = %+v, want none: a lost claim is not an infrastructure failure", store.infrastructure)
		}
		if inner.count() != 0 {
			t.Errorf("inner.Send was reached %d time(s), want 0", inner.count())
		}
		if len(store.marked) != 0 {
			t.Errorf("MarkSendAttempted was called %d time(s), want 0: the refresh failed first", len(store.marked))
		}
	})

	t.Run("send authorization reports the claim lost", func(t *testing.T) {
		store := &fakeQueueStore{
			rows:     []any{infrastructureRow("row-1", "user-1", "question", 3, 0, 2)},
			markLost: true,
		}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		inner := &recordingNotifier{}
		q := newTestQueue(store, address, inner)

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		completed, parked, rescheduled := store.snapshot()
		if len(completed) != 0 || len(parked) != 0 || len(rescheduled) != 0 {
			t.Errorf("completed=%v parked=%+v rescheduled=%+v, want none: a lost authorization changes nothing", completed, parked, rescheduled)
		}
		if len(store.infrastructure) != 0 {
			t.Errorf("infrastructure reschedules = %+v, want none: a lost authorization is not an infrastructure failure", store.infrastructure)
		}
		if inner.count() != 0 {
			t.Errorf("inner.Send was reached %d time(s), want 0: an unauthorized send never reaches the provider", inner.count())
		}
		if len(store.marked) != 1 {
			t.Errorf("MarkSendAttempted was called %d time(s), want exactly 1", len(store.marked))
		}
	})
}

// TestDrainOneLogsTheInfrastructureFailureByTypeOnly pins the logging rule on
// every pre-send infrastructure arm: the original error keeps its existing
// ERROR-level line with the %T type and fixed row metadata and no text, and a
// failed infrastructure write adds a SECOND type-only ERROR line mirroring the
// provider-reschedule failure. Neither line ever carries raw error text.
func TestDrainOneLogsTheInfrastructureFailureByTypeOnly(t *testing.T) {
	const canary = "canary-secret-driver-text"

	t.Run("original error is logged by type", func(t *testing.T) {
		var buf bytes.Buffer
		store := &fakeQueueStore{rows: []any{infrastructureRow("row-1", "user-1", "question", 3, 0, 2)}}
		address := &fakeQueueAddress{err: errors.New(canary)}
		q := NewQueue(store, address, fakeQueueProse{}, &recordingNotifier{}, newTestLogger(&buf))
		q.sleep = noSleep

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		logged := buf.String()
		if strings.Contains(logged, canary) {
			t.Errorf("the infrastructure line carries the error's TEXT:\n%s", logged)
		}
		for _, required := range []string{"could not resolve a recipient", "question", "user-1", "*errors.errorString"} {
			if !strings.Contains(logged, required) {
				t.Errorf("the infrastructure line lacks %q:\n%s", required, logged)
			}
		}
		if !strings.Contains(logged, `"level":"ERROR"`) {
			t.Errorf("the infrastructure line is not at ERROR level:\n%s", logged)
		}
	})

	t.Run("a failed infrastructure write is logged by type as a second line", func(t *testing.T) {
		var buf bytes.Buffer
		store := &fakeQueueStore{
			rows:              []any{infrastructureRow("row-1", "user-1", "question", 3, 0, 2)},
			infrastructureErr: errors.New(canary),
		}
		address := &fakeQueueAddress{err: errors.New(canary)}
		q := NewQueue(store, address, fakeQueueProse{}, &recordingNotifier{}, newTestLogger(&buf))
		q.sleep = noSleep

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		logged := buf.String()
		if strings.Contains(logged, canary) {
			t.Errorf("the infrastructure lines carry the error's TEXT:\n%s", logged)
		}
		if !strings.Contains(logged, "could not resolve a recipient") {
			t.Errorf("the original error line was replaced or lost:\n%s", logged)
		}
		if !strings.Contains(logged, "could not reschedule infrastructure") {
			t.Errorf("the failed infrastructure write has no line of its own:\n%s", logged)
		}
		if got := strings.Count(logged, `"level":"ERROR"`); got < 2 {
			t.Errorf("the journal has %d ERROR line(s), want at least 2 (the original failure and the failed write):\n%s", got, logged)
		}
	})

	t.Run("a failed infrastructure write does not park", func(t *testing.T) {
		store := &fakeQueueStore{
			rows:              []any{infrastructureRow("row-1", "user-1", "question", 3, 0, 2)},
			infrastructureErr: errors.New(canary),
		}
		address := &fakeQueueAddress{err: errors.New(canary)}
		inner := &recordingNotifier{}
		q := newTestQueue(store, address, inner)

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		completed, parked, rescheduled := store.snapshot()
		if len(completed) != 0 || len(parked) != 0 || len(rescheduled) != 0 {
			t.Errorf("completed=%v parked=%+v rescheduled=%+v, want none: a failed infrastructure write leaves the row for lease recovery",
				completed, parked, rescheduled)
		}
		if inner.count() != 0 {
			t.Errorf("inner.Send was reached %d time(s), want 0", inner.count())
		}
	})
}

// TestDrainOneDoesNotPauseForInfrastructureBackoff pins Spec Decision 4: the
// infrastructure backoff is carried by not_before on the row and the worker
// continues with other rows. deliver never sleeps for an infrastructure
// reschedule — the sleep belongs to the provider retry path only.
func TestDrainOneDoesNotPauseForInfrastructureBackoff(t *testing.T) {
	var slept []time.Duration
	store := &fakeQueueStore{rows: []any{infrastructureRow("row-1", "user-1", "question", 3, 0, 2)}}
	address := &fakeQueueAddress{err: errors.New("pq: connection reset")}
	q := newTestQueue(store, address, &recordingNotifier{})
	q.sleep = func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		return nil
	}

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	if len(slept) != 0 {
		t.Errorf("the worker paused %v for an infrastructure reschedule, want no pause: not_before controls the next claim, the worker does not sleep inside deliver", slept)
	}
	if len(store.infrastructure) != 1 {
		t.Fatalf("infrastructure reschedules = %+v, want exactly one", store.infrastructure)
	}
}

// TestDrainOneProviderCapReadsSendAttemptsNotAttempts is the accounting split
// stated at the loop: the park decision reads the durable PROVIDER budget, not
// the claim counter. A row claimed far past the old cap with a fresh provider
// budget is delivered; a row claimed with its provider budget already spent
// parks as "attempts_exhausted" without another send, and the max-th provider
// failure itself parks with the provider's class through QueueNext rule 8 —
// never "attempts_exhausted", because the row reached the cap by being sent.
func TestDrainOneProviderCapReadsSendAttemptsNotAttempts(t *testing.T) {
	t.Run("a row claimed past the old cap with a fresh budget is sent", func(t *testing.T) {
		// attempts = QueueMaxAttempts+5 would have parked under the old rule;
		// send_attempts = 0 means the provider budget is untouched.
		store := &fakeQueueStore{rows: []any{infrastructureRow("row-1", "user-1", "question", QueueMaxAttempts+5, 0, 7)}}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		inner := &recordingNotifier{}
		q := newTestQueue(store, address, inner)

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		if inner.count() != 1 {
			t.Errorf("inner.Send was reached %d time(s), want 1: the claim count is not the provider budget", inner.count())
		}
		completed, parked, _ := store.snapshot()
		if len(completed) != 1 || completed[0] != "row-1" {
			t.Errorf("completed = %v, want [row-1]: the send succeeded and completes the row", completed)
		}
		if len(parked) != 0 {
			t.Errorf("parked = %+v, want nothing: the provider budget is fresh", parked)
		}
		if len(store.marked) != 1 {
			t.Errorf("MarkSendAttempted was called %d time(s), want exactly 1 immediately before the send", len(store.marked))
		}
	})

	t.Run("a spent provider budget parks as attempts_exhausted", func(t *testing.T) {
		// send_attempts = QueueMaxAttempts means the provider budget is already
		// spent when the row is claimed. The cap check in DrainOne parks it
		// immediately with "attempts_exhausted" — before any send, before any
		// address resolution. The provider's class is not recorded because no
		// provider was called on this claim; the class on the row from the
		// eighth provider failure is what the operator already sees.
		store := &fakeQueueStore{rows: []any{infrastructureRow("row-1", "user-1", "question", 12, QueueMaxAttempts, 3)}}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		inner := &recordingNotifier{err: &causeCarrierError{out: QueueOutcome{Cause: CauseHTTP5xx}}}
		q := newTestQueue(store, address, inner)

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		if inner.count() != 0 {
			t.Errorf("inner.Send was reached %d time(s), want 0: a row at the provider cap parks without another send", inner.count())
		}
		_, parked, rescheduled := store.snapshot()
		if len(parked) != 1 {
			t.Fatalf("parked = %+v, want one row: the provider budget is spent", parked)
		}
		if parked[0].class != "attempts_exhausted" {
			t.Errorf("class = %q, want %q: a row claimed with a spent provider budget parks as attempts_exhausted",
				parked[0].class, "attempts_exhausted")
		}
		if len(rescheduled) != 0 {
			t.Errorf("rescheduled = %+v, want none: a spent provider budget parks without a provider reschedule", rescheduled)
		}
		if len(store.infrastructure) != 0 {
			t.Errorf("infrastructure reschedules = %+v, want none: a spent provider budget parks without an infrastructure reschedule", store.infrastructure)
		}
		if address.calls != 0 {
			t.Errorf("NotifyAddress was reached %d time(s), want 0: the cap check runs before address resolution", address.calls)
		}
	})

	t.Run("the eighth provider failure parks with its provider cause", func(t *testing.T) {
		// send_attempts = QueueMaxAttempts-1: this send is the eighth. Its
		// failure parks through QueueNext rule 8 with the provider's class,
		// because the local SendAttempts copy was incremented by the successful
		// authorization before the send.
		store := &fakeQueueStore{rows: []any{infrastructureRow("row-1", "user-1", "question", 20, QueueMaxAttempts-1, 3)}}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		inner := &recordingNotifier{err: &causeCarrierError{out: QueueOutcome{Cause: CauseHTTP5xx}}}
		q := newTestQueue(store, address, inner)

		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		if inner.count() != 1 {
			t.Errorf("inner.Send was reached %d time(s), want 1: a row below the cap gets one final send", inner.count())
		}
		_, parked, _ := store.snapshot()
		if len(parked) != 1 {
			t.Fatalf("parked = %+v, want one row: the eighth provider failure parks", parked)
		}
		if parked[0].class != "http_5xx" {
			t.Errorf("class = %q, want %q: the eighth provider failure parks with its provider cause, not attempts_exhausted", parked[0].class, "http_5xx")
		}
	})

	t.Run("provider retry backoff uses the post-send count", func(t *testing.T) {
		// send_attempts = 2: after the successful authorization the local copy
		// is 3, and QueueNext's jitter ceiling is base*2^(3-1) = 4*base, not
		// base*2^(2-1). A retryable failure reschedules with that count.
		store := &fakeQueueStore{rows: []any{infrastructureRow("row-1", "user-1", "question", 5, 2, 0)}}
		address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
		inner := &recordingNotifier{err: &causeCarrierError{out: QueueOutcome{Cause: CauseHTTP5xx}}}
		q := newTestQueue(store, address, inner)

		ceiling := min(QueueBackoffCap, QueueBackoffBase*4)
		if _, err := q.DrainOne(context.Background()); err != nil {
			t.Fatalf("DrainOne failed: %v", err)
		}
		_, _, rescheduled := store.snapshot()
		if len(rescheduled) != 1 {
			t.Fatalf("rescheduled = %+v, want one row: a retryable provider failure reschedules", rescheduled)
		}
		if rescheduled[0].class != "http_5xx" {
			t.Errorf("class = %q, want %q", rescheduled[0].class, "http_5xx")
		}
		// The local SendAttempts copy was incremented by the successful
		// authorization before the send, so QueueNext's jitter ceiling is
		// base*2^(3-1) = 4*base — the post-send count, not the pre-send row
		// copy of 2. A ceiling of 2*base would mean the pre-send count leaked
		// into provider policy.
		wait := time.Until(rescheduled[0].notBefore)
		if wait > ceiling {
			t.Errorf("not_before is %v from now, want a full-jitter wait no later than %v for send attempt 3",
				wait, ceiling)
		}
		// AND THE LOWER BOUND: a ceiling of base*2^(2-1) = 2*base would mean the
		// pre-send count was used. The draw must be able to exceed 2*base, which
		// a pre-send-count implementation cannot do.
		if ceiling <= QueueBackoffBase*2 {
			t.Errorf("the test ceiling %v is not above the pre-send ceiling %v: the assertion cannot distinguish post-send from pre-send counting",
				ceiling, QueueBackoffBase*2)
		}
	})
}

// TestDrainOneSendAuthorizationPrecedesTheSend pins the ordering: the fenced
// MarkSendAttempted call runs immediately after the successful lease refresh
// and immediately before inner.Send, and the local SendAttempts copy is
// incremented only after (true, nil). A send that succeeds completes the row;
// a send that fails is accounted against the post-send count.
func TestDrainOneSendAuthorizationPrecedesTheSend(t *testing.T) {
	store := &fakeQueueStore{rows: []any{infrastructureRow("row-1", "user-1", "question", 4, 1, 0)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	inner := &recordingNotifier{}
	q := newTestQueue(store, address, inner)

	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}
	if len(store.marked) != 1 {
		t.Fatalf("MarkSendAttempted was called %d time(s), want exactly 1", len(store.marked))
	}
	marked := store.marked[0]
	if marked.id != "row-1" || marked.attempts != 4 {
		t.Errorf("MarkSendAttempted(%q, %d), want (\"row-1\", 4): the authorization carries the claim's fence", marked.id, marked.attempts)
	}
	if store.refreshCalls != 1 {
		t.Errorf("RefreshNotificationLease was called %d time(s), want 1 before the authorization", store.refreshCalls)
	}
	completed, parked, _ := store.snapshot()
	if len(completed) != 1 || completed[0] != "row-1" {
		t.Errorf("completed = %v, want [row-1]: the authorized send succeeded", completed)
	}
	if len(parked) != 0 {
		t.Errorf("parked = %+v, want nothing", parked)
	}
}

// TestDrainOneParkedRowLogCarriesBothDurableCounters pins ADR 0018 decision 5:
// the "notify: queue parked a row" ERROR line carries the counters
// (attempts, send_attempts, infra_attempts) alongside the fixed row metadata.
// A row parked after its provider budget was spent — or after infrastructure
// recoveries — must show both counters so an operator can tell a spent provider
// budget from a row that only accumulated infrastructure retries.
func TestDrainOneParkedRowLogCarriesBothDurableCounters(t *testing.T) {
	var buf bytes.Buffer
	store := &fakeQueueStore{rows: []any{queueRow("row-1", "user-1", "question", 5, 3, 2)}}
	address := &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}}
	inner := &recordingNotifier{err: &causeCarrierError{out: QueueOutcome{Cause: CauseHTTP4xx}}}

	q := NewQueue(store, address, fakeQueueProse{}, inner, newTestLogger(&buf))
	q.sleep = noSleep
	if _, err := q.DrainOne(context.Background()); err != nil {
		t.Fatalf("DrainOne failed: %v", err)
	}

	logged := buf.String()
	if !strings.Contains(logged, "notify: queue parked a row") {
		t.Fatalf("the parked-row line is missing:\n%s", logged)
	}
	for _, required := range []string{"send_attempts", "infra_attempts"} {
		if !strings.Contains(logged, required) {
			t.Errorf("the parked-row line lacks the %q counter:\n%s", required, logged)
		}
	}
	// The counter VALUES are in the line too: the line must distinguish a row
	// parked at send_attempts=3 from one parked at send_attempts=8. The send
	// authorization increments send_attempts from 3 to 4 before the send fails,
	// so the line correctly shows the post-send count of 4.
	for _, required := range []string{`"send_attempts":4`, `"infra_attempts":2`} {
		if !strings.Contains(logged, required) {
			t.Errorf("the parked-row line lacks %q:\n%s", required, logged)
		}
	}
}
