//go:build integration

package main

// Real-Postgres proof of the queue recovery contract: repeated per-user
// credential resolver/store failures no longer consume the provider send
// budget or dead-letter an accepted notification. Unit fakes cannot prove
// SQL claim/reclaim behaviour — the claim's two predicate arms, the fenced
// counter writes, and the not_before backoff are all database statements —
// so this file drives the real *store.PG through the adapter the composition
// root wires, exactly like notifications_drain_e2e_test.go does.
//
// WHAT IT COVERS, one test per acceptance criterion:
//
//   - TestResolverOutageNeverParksBeyondTheOldClaimCap: a resolver that always
//     returns a store error drives the row through more than
//     QueueMaxAttempts+1 claims. Every claim is a confirmed pre-send
//     infrastructure failure: the row is rescheduled with class
//     "infrastructure", infra_attempts increases, send_attempts stays zero,
//     and no provider is ever called. The row remains claimable and
//     nonterminal on the ninth claim — the first claim that would have
//     parked it under the old claim-count cap. After each reschedule the
//     test proves not_before is honoured by direct SQL clock movement: a
//     future row is not claimed until not_before is advanced, following
//     store_notify_queue_retry_test.go's in-tree pattern. Expiring
//     locked_until alone can take the claim's second arm and does not prove
//     backoff.
//   - TestResolverRecoveryDeliversCombinedFanOutOnce: the resolver fails
//     initially and then returns a usable per-user channel. After the
//     outage the combined deployment + user fan-out runs, send_attempts
//     becomes exactly 1, and the row completes through the existing
//     attempts fence.
//   - TestProviderCapStillParksOnRealProviderFailures: a control proving
//     actual provider failures still enforce the existing cap. The eighth
//     provider failure parks with its provider cause (http_5xx), not
//     "attempts_exhausted"; send_attempts == QueueMaxAttempts; a subsequent
//     claim of the manually re-opened row must not reach Send.
//
// IT NEEDS A REAL DATABASE and skips without LEVER_DATABASE_URL, in exactly
// the shape notifications_drain_e2e_test.go uses: a private schema per run,
// migrations applied into it, rows built through the real store writers.
// The helpers (openE2ENotificationPG, e2eTestUser, readE2EQueueRow,
// e2eRecordingNotifier, e2eQuietLogger) are shared with that file because
// both live in package main.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/store"
)

// recoveryResolver is a notify.QueueChannelResolver that can be told to fail
// with a store error and later to return a usable per-user channel. It stands
// in for the composition root's notifyCredentialResolver: the queue's contract
// is that a resolver error is a pre-send infrastructure failure, and this fake
// lets the test drive that path without sealing real credentials.
type recoveryResolver struct {
	// err, when non-nil, is returned by every ChannelsForUser call.
	err error
	// channels are returned when err is nil.
	channels []notify.PacedChannel
	// calls counts ChannelsForUser invocations.
	calls int
}

func (r *recoveryResolver) ChannelsForUser(_ context.Context, _ string) ([]notify.PacedChannel, error) {
	r.calls++
	if r.err != nil {
		return nil, r.err
	}
	return r.channels, nil
}

// advanceNotBefore moves a row's not_before into the past by direct SQL, in
// the shape store_notify_queue_retry_test.go uses for the same purpose: no
// store method backdates or forward-dates a row and gains one for a test's
// benefit. This is how the test proves the infrastructure backoff is honoured
// — a row with a future not_before is not claimable until the clock moves.
func advanceNotBefore(t *testing.T, pg *store.PG, id string) {
	t.Helper()
	if _, err := pg.Pool().Exec(t.Context(),
		`UPDATE notification_queue SET not_before = now() - interval '1 minute' WHERE id = $1`, id); err != nil {
		t.Fatalf("moving the row's not_before into the past: %v", err)
	}
}

// drainOneWorked calls DrainOne and fails the test unless exactly one row was
// worked. Every scenario in this file enqueues a single row, so a pass that
// worked zero rows means the row was not claimable — which is either the
// backoff being honoured (expected right after a reschedule) or a bug.
func drainOneWorked(ctx context.Context, t *testing.T, queue *notify.Queue) int {
	t.Helper()
	worked, err := queue.DrainOne(ctx)
	if err != nil {
		t.Fatalf("DrainOne() returned an error: %v", err)
	}
	return worked
}

// TestResolverOutageNeverParksBeyondTheOldClaimCap is the card's central
// proof. A resolver that always returns a store error drives one row through
// more than QueueMaxAttempts+1 claims. Under the old accounting, the claim
// counter alone would have parked the row as attempts_exhausted on the ninth
// claim without any provider having been tried. Under the new accounting:
//
//   - every claim is a confirmed pre-send infrastructure failure — the
//     resolver error routes through RescheduleInfrastructure;
//   - last_error_class is "infrastructure" and infra_attempts increases by
//     one per claim;
//   - send_attempts stays zero throughout — no provider send is authorized;
//   - no provider is ever called (the recording notifier stays empty);
//   - the row remains claimable and nonterminal on the ninth claim.
//
// After each reschedule the test proves not_before is honoured: a direct
// claim while not_before is in the future returns no row for this id, and the
// row becomes claimable only after the clock is moved by direct SQL.
func TestResolverOutageNeverParksBeyondTheOldClaimCap(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userID := e2eTestUser(t, pg, "outage")
	id, err := pg.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}

	// The resolver always fails with a store error. The recording notifier is
	// the deployment channel; the resolver is per-user. A resolver error
	// prevents the combined fan-out from running, so neither is ever sent.
	resolver := &recoveryResolver{err: errors.New("pq: connection reset")}
	inner := &e2eRecordingNotifier{}
	queue := notify.NewQueueWithResolver(newQueueStoreAdapter(pg), pg, notify.Prose{},
		[]notify.PacedChannel{{Key: "deployment:email", Notifier: inner}}, resolver, pg, e2eQuietLogger())

	// Drive more than QueueMaxAttempts+1 claims. Each iteration:
	//   1. the row is due (not_before advanced by direct SQL);
	//   2. DrainOne claims it, the resolver fails, and the row is
	//      rescheduled with infrastructure backoff;
	//   3. the row's counters are read back and asserted.
	claims := notify.QueueMaxAttempts + 2 // the ninth claim is claim #9
	for claim := 1; claim <= claims; claim++ {
		// Prove the backoff from the PREVIOUS reschedule is honoured: a
		// direct claim now must not return this row while not_before is in
		// the future. On the first iteration there is no prior
		// reschedule, so the row is due immediately.
		if claim > 1 {
			notYet, err := pg.ClaimNotifications(ctx, 1, time.Minute)
			if err != nil {
				t.Fatalf("the not-yet-due ClaimNotifications() returned an error: %v", err)
			}
			for _, element := range notYet {
				if got := element.(store.NotificationRow); got.ID == id {
					t.Fatalf("claim %d: the row was claimed while not_before was still in the future: "+
						"the infrastructure backoff is not being honoured", claim)
				}
			}
			advanceNotBefore(t, pg, id)
		}

		worked := drainOneWorked(ctx, t, queue)
		if worked != 1 {
			t.Fatalf("claim %d: DrainOne worked on %d row(s), want 1: the row must be claimable and nonterminal", claim, worked)
		}

		row := readE2EQueueRow(t, pg, id)
		if row.status != "pending" {
			t.Errorf("claim %d: after the infrastructure reschedule status = %q, want 'pending': "+
				"an infrastructure failure never parks or completes a row", claim, row.status)
		}
		if row.attempts != claim {
			t.Errorf("claim %d: attempts = %d, want %d: the claim counter increments on every claim", claim, row.attempts, claim)
		}
		if row.sendAttempts != 0 {
			t.Errorf("claim %d: send_attempts = %d, want 0: a resolver outage never consumes the provider budget", claim, row.sendAttempts)
		}
		if row.infraAttempts != claim {
			t.Errorf("claim %d: infra_attempts = %d, want %d: each infrastructure failure increments the count", claim, row.infraAttempts, claim)
		}
		if row.lastErrClass == nil || *row.lastErrClass != "infrastructure" {
			t.Errorf("claim %d: last_error_class = %v, want \"infrastructure\"", claim, row.lastErrClass)
		}
		if row.finalizedAt != nil {
			t.Errorf("claim %d: finalized_at = %v, want NULL: a nonterminal row is never finalized", claim, row.finalizedAt)
		}
		if !row.notBefore.After(time.Now()) {
			t.Errorf("claim %d: not_before = %v, want a time in the future: the infrastructure backoff must be scheduled", claim, row.notBefore)
		}
		if row.lockedUntil != nil {
			t.Errorf("claim %d: locked_until = %v, want NULL: the reschedule clears the lease", claim, row.lockedUntil)
		}
	}

	// The acceptance criterion, stated at the ninth claim: the row is still
	// nonterminal and no provider was ever called. Under the old claim-count
	// cap this row would have parked as attempts_exhausted.
	row := readE2EQueueRow(t, pg, id)
	if row.status == "dead" || row.status == "sent" {
		t.Errorf("after %d claims the row is %q, want nonterminal: repeated resolver failures must never park a row", claims, row.status)
	}
	if len(inner.msgs) != 0 {
		t.Errorf("the deployment notifier was sent %d message(s), want 0: a resolver outage produces no provider call", len(inner.msgs))
	}
	if resolver.calls != claims {
		t.Errorf("the resolver was called %d time(s), want %d: every claim attempted resolution", resolver.calls, claims)
	}
}

// TestResolverRecoveryDeliversCombinedFanOutOnce proves the recovery half of
// the contract: the resolver fails initially and then returns a usable
// per-user channel. After the outage the combined deployment + user fan-out
// runs, send_attempts becomes exactly 1, and the row completes through the
// existing attempts fence.
func TestResolverRecoveryDeliversCombinedFanOutOnce(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userID := e2eTestUser(t, pg, "recovery")
	id, err := pg.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}

	// The outage: the resolver fails, so the row is rescheduled with
	// infrastructure backoff and no provider is called.
	resolver := &recoveryResolver{err: errors.New("pq: connection reset")}
	deployment := &e2eRecordingNotifier{}
	userChannel := &e2eRecordingNotifier{}
	queue := notify.NewQueueWithResolver(newQueueStoreAdapter(pg), pg, notify.Prose{},
		[]notify.PacedChannel{{Key: "deployment:email", Notifier: deployment}}, resolver, pg, e2eQuietLogger())

	worked := drainOneWorked(ctx, t, queue)
	if worked != 1 {
		t.Fatalf("the outage DrainOne worked on %d row(s), want 1", worked)
	}
	row := readE2EQueueRow(t, pg, id)
	if row.status != "pending" || row.sendAttempts != 0 || row.infraAttempts != 1 {
		t.Fatalf("after the outage the row is (status %q, send %d, infra %d), want (pending, 0, 1)",
			row.status, row.sendAttempts, row.infraAttempts)
	}
	if len(deployment.msgs) != 0 || len(userChannel.msgs) != 0 {
		t.Fatalf("during the outage the providers were sent (%d, %d) message(s), want neither",
			len(deployment.msgs), len(userChannel.msgs))
	}

	// The recovery: the resolver now returns a usable per-user channel. The
	// combined fan-out is deployment-first, per-user-second, and any one
	// acceptance completes the row.
	resolver.err = nil
	resolver.channels = []notify.PacedChannel{{Key: "user:discord:recovery-inst", Notifier: userChannel}}
	advanceNotBefore(t, pg, id)

	worked = drainOneWorked(ctx, t, queue)
	if worked != 1 {
		t.Fatalf("the recovery DrainOne worked on %d row(s), want 1", worked)
	}
	if len(deployment.msgs) != 1 {
		t.Errorf("the deployment notifier was sent %d message(s), want 1: the combined fan-out runs after recovery", len(deployment.msgs))
	}
	if len(userChannel.msgs) != 1 {
		t.Errorf("the per-user notifier was sent %d message(s), want 1: the resolver's channel joins the fan-out", len(userChannel.msgs))
	}

	row = readE2EQueueRow(t, pg, id)
	if row.status != "sent" || row.finalizedAt == nil {
		t.Errorf("after recovery the row is (%q, finalized_at %v), want ('sent', a stamp): the combined fan-out completed the row",
			row.status, row.finalizedAt)
	}
	if row.sendAttempts != 1 {
		t.Errorf("after recovery send_attempts = %d, want exactly 1: one authorized provider send", row.sendAttempts)
	}
	if row.infraAttempts != 1 {
		t.Errorf("after recovery infra_attempts = %d, want 1: the outage's one infrastructure failure is preserved", row.infraAttempts)
	}
	if row.attempts != 2 {
		t.Errorf("after recovery attempts = %d, want 2: the outage claim and the recovery claim", row.attempts)
	}
}

// TestEmptyCombinedFanOutParksWithoutConsumingTheProviderBudget proves the
// empty deployment + per-user channel set is a deterministic channel_off
// outcome, not a provider send. The real store row must remain at
// send_attempts = 0 after the row is parked.
func TestEmptyCombinedFanOutParksWithoutConsumingTheProviderBudget(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userID := e2eTestUser(t, pg, "empty-fanout")
	id, err := pg.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}

	queue := notify.NewQueueWithResolver(newQueueStoreAdapter(pg), pg, notify.Prose{},
		nil, &recoveryResolver{channels: nil}, pg, e2eQuietLogger())
	worked := drainOneWorked(ctx, t, queue)
	if worked != 1 {
		t.Fatalf("DrainOne worked on %d row(s), want 1", worked)
	}

	row := readE2EQueueRow(t, pg, id)
	if row.status != "dead" || row.lastErrClass == nil || *row.lastErrClass != "channel_off" {
		t.Errorf("after DrainOne the row is (%q, class %v), want ('dead', \"channel_off\")",
			row.status, row.lastErrClass)
	}
	if row.sendAttempts != 0 {
		t.Errorf("send_attempts = %d, want 0: an empty fan-out makes no provider send", row.sendAttempts)
	}
}

// TestProviderCapStillParksOnRealProviderFailures is the control: actual
// provider failures still enforce the existing cap. A recording notifier that
// always fails with a classified 5xx drives the row through provider sends.
// The eighth provider failure parks with its provider cause (http_5xx), not
// "attempts_exhausted"; send_attempts == QueueMaxAttempts; and a subsequent
// claim of the manually re-opened row must not reach Send — the row parks in
// DrainOne's cap check before the send authorization.
//
// The provider retry path sleeps inside deliver for the full-jitter backoff
// (up to QueueBackoffCap), and the queue's sleep seam is unexported — an
// external test package cannot replace it. Each DrainOne call therefore runs
// under a short-timeout context: the claim, lease refresh, send
// authorization, provider send and provider reschedule are all local Postgres
// statements that complete in milliseconds, well inside the timeout, while
// the backoff sleep is cut short by the context deadline. sleepCtx reports
// the cancellation as ctx.Err(), deliver logs it by type and returns — the
// same path a cancelled worker takes. The reschedule has already landed
// before the sleep, so the row's state is exactly what the provider policy
// decided.
func TestProviderCapStillParksOnRealProviderFailures(t *testing.T) {
	pg := openE2ENotificationPG(t)

	userID := e2eTestUser(t, pg, "provider-cap")
	id, err := pg.EnqueueNotification(t.Context(), userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}

	// A notifier that always fails with a classified 5xx. The error carries
	// the Cause on the error, never inferred from its text — the same
	// outcomeCarrier contract a real channel's classifyTransport produces.
	inner := &e2eRecordingNotifier{err: &recoveryCauseError{}}
	queue := notify.NewQueue(newQueueStoreAdapter(pg), pg, notify.Prose{}, inner, e2eQuietLogger())

	// drainProviderSend runs one DrainOne pass under a short-timeout
	// context. A purge failure caused by the cancelled context is expected
	// (the sleep was cut short) and is not a test failure; any other error
	// is. The timeout is one second: the local Postgres round-trips complete
	// in milliseconds, so there is a wide margin before the deadline, while
	// the backoff sleep (up to QueueBackoffCap) is cut short rather than
	// waited out.
	drainProviderSend := func() int {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		worked, err := queue.DrainOne(ctx)
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("DrainOne() returned an error: %v", err)
		}
		return worked
	}

	// Each provider failure reschedules the row with a provider backoff.
	// Advance not_before by direct SQL between claims so the next claim is
	// due, and drive exactly QueueMaxAttempts provider sends.
	for send := 1; send <= notify.QueueMaxAttempts; send++ {
		if send > 1 {
			advanceNotBefore(t, pg, id)
		}
		worked := drainProviderSend()
		if worked != 1 {
			t.Fatalf("provider send %d: DrainOne worked on %d row(s), want 1", send, worked)
		}
		row := readE2EQueueRow(t, pg, id)
		if row.sendAttempts != send {
			t.Errorf("provider send %d: send_attempts = %d, want %d: each authorized send increments the provider budget", send, row.sendAttempts, send)
		}
		if send < notify.QueueMaxAttempts {
			if row.status != "pending" {
				t.Errorf("provider send %d: status = %q, want 'pending': a retryable 5xx reschedules before the cap", send, row.status)
			}
			if row.lastErrClass == nil || *row.lastErrClass != "http_5xx" {
				t.Errorf("provider send %d: last_error_class = %v, want \"http_5xx\"", send, row.lastErrClass)
			}
		}
	}

	// The eighth provider failure parked with its provider cause.
	row := readE2EQueueRow(t, pg, id)
	if row.status != "dead" {
		t.Errorf("after the eighth provider failure status = %q, want 'dead': the provider budget is spent", row.status)
	}
	if row.lastErrClass == nil || *row.lastErrClass != "http_5xx" {
		t.Errorf("after the eighth provider failure last_error_class = %v, want \"http_5xx\": the eighth failure parks with its provider cause, not attempts_exhausted",
			row.lastErrClass)
	}
	if row.sendAttempts != notify.QueueMaxAttempts {
		t.Errorf("after the eighth provider failure send_attempts = %d, want %d", row.sendAttempts, notify.QueueMaxAttempts)
	}
	sends := len(inner.msgs)
	if sends != notify.QueueMaxAttempts {
		t.Errorf("the notifier was sent %d message(s), want %d: one per authorized provider send", sends, notify.QueueMaxAttempts)
	}

	// A subsequent claim must not reach Send: the row is already dead, so the
	// claim returns nothing. To prove the cap check itself (rather than the
	// terminal status) blocks a send, re-open the row as sending at the cap
	// by direct SQL and claim once more. This is a simulated subsequent claim of
	// the manually re-opened, already-dead row, not the original ninth claim.
	// The cap check parks immediately — no sleep is involved on this path, so the
	// context is never cut short.
	if _, err := pg.Pool().Exec(t.Context(),
		`UPDATE notification_queue SET status = 'sending', finalized_at = NULL, locked_until = now() - interval '1 minute' WHERE id = $1`, id); err != nil {
		t.Fatalf("re-opening the capped row for the ninth-claim probe: %v", err)
	}
	worked := drainProviderSend()
	if worked != 1 {
		t.Fatalf("the ninth-claim probe worked on %d row(s), want 1: the capped row is claimed and parked", worked)
	}
	if len(inner.msgs) != sends {
		t.Errorf("the ninth claim reached Send: the notifier now holds %d message(s), want %d: a spent provider budget parks without another send",
			len(inner.msgs), sends)
	}
	row = readE2EQueueRow(t, pg, id)
	if row.status != "dead" || row.lastErrClass == nil || *row.lastErrClass != "attempts_exhausted" {
		t.Errorf("after the ninth claim the row is (%q, class %v), want ('dead', \"attempts_exhausted\"): the cap check parks a row claimed with a spent budget",
			row.status, row.lastErrClass)
	}
}

// recoveryCauseError is the error a provider channel returns for a classified
// failure: it carries the Cause on the error, never inferred from its text,
// which is the outcomeCarrier contract the queue reads.
type recoveryCauseError struct{}

func (e *recoveryCauseError) Error() string { return "notify: a classified 5xx failure" }

// QueueOutcome implements the queue's outcomeCarrier interface, so the queue
// reads CauseHTTP5xx off this error rather than degrading to CauseTransport.
func (e *recoveryCauseError) QueueOutcome() notify.QueueOutcome {
	return notify.QueueOutcome{Cause: notify.CauseHTTP5xx}
}
