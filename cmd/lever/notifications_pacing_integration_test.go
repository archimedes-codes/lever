//go:build integration

package main

// Real-Postgres proof of the durable provider-pacing gate: the queue reserves
// every channel key before it authorizes a send, defers a row whose key is
// still cooling down with the fixed class "provider_pace" and zero
// send_attempts/infra_attempts moved, and releases each key's cooldown after
// the row's outcome commits. Unit fakes cannot prove the row locks, the token
// fence or the monotonic cooldown — those are database statements — so this
// file drives the real *store.PG through the adapter the composition root
// wires, exactly like notifications_drain_e2e_test.go does.
//
// WHAT IT COVERS, one test per acceptance criterion:
//
//   - TestPacingDefersASameCredentialRowAndDeliversAnUnrelatedOne: user A's
//     second row defers with class "provider_pace" and zero attempts while
//     user B's row for a DIFFERENT credential delivers in the same pass.
//   - TestPacingSerializesTwoWorkersSharingAKey: two Queue workers over the
//     same database and deployment key cannot send concurrently — the second
//     reservation sees the first worker's live reservation and defers.
//   - TestPacingCooldownSurvivesARestart: a NEW Queue instance over the same
//     database sees the cooldown the old one recorded, so the deferral is
//     durable rather than in-memory.
//   - TestSpentProviderBudgetParksWithoutReservingPacing: a row that reaches the provider cap
//     parks without reserving pacing or making a ninth send.
//   - TestBuildNotifyQueueNilReturnsNil: the no-database boot stays healthy.
//
// IT NEEDS A REAL DATABASE and skips without LEVER_DATABASE_URL, in exactly
// the shape notifications_drain_e2e_test.go uses: a private schema per run,
// migrations applied into it, rows built through the real store writers. The
// helpers (openE2ENotificationPG, e2eTestUser, readE2EQueueRow,
// e2eRecordingNotifier, e2eQuietLogger, advanceNotBefore, drainOneWorked) are
// shared with the other integration files because they all live in package
// main.

import (
	"context"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/store"
)

// pacingResolver is a notify.QueueChannelResolver that returns one fixed
// per-user channel per user, keyed by "user:<user>:<channel>" so two users'
// credentials are DIFFERENT pacing identities. It stands in for the
// composition root's notifyCredentialResolver without sealing real
// credentials.
type pacingResolver struct {
	channels map[string][]notify.PacedChannel
}

func (r *pacingResolver) ChannelsForUser(_ context.Context, userID string) ([]notify.PacedChannel, error) {
	return r.channels[userID], nil
}

// pacingCauseError is an error carrying a Cause and a RetryAfter, so a
// recording notifier can simulate a provider 429 that named a wait. It
// implements the queue's outcomeCarrier contract the same way a real
// channel's classifyTransport produces.
type pacingCauseError struct {
	cause      notify.Cause
	retryAfter time.Duration
}

func (e *pacingCauseError) Error() string { return "notify: a classified 429 failure" }

func (e *pacingCauseError) QueueOutcome() notify.QueueOutcome {
	return notify.QueueOutcome{Cause: e.cause, RetryAfter: e.retryAfter}
}

// readPacingRow reads one pacing row's cooldown_until and reserved_until, so a
// test can assert what the gate recorded without trusting a method to
// describe it.
func readPacingRow(t *testing.T, pg *store.PG, key string) (cooldownUntil *time.Time, reservedUntil *time.Time) {
	t.Helper()
	var cooldown, reserved *time.Time
	err := pg.Pool().QueryRow(t.Context(),
		`SELECT cooldown_until, reserved_until FROM notification_provider_pacing WHERE pacing_key = $1`, key).
		Scan(&cooldown, &reserved)
	if err != nil {
		t.Fatalf("reading notification_provider_pacing row %q: %v", key, err)
	}
	return cooldown, reserved
}

// TestPacingDefersASameCredentialRowAndDeliversAnUnrelatedOne is the gate's
// central proof: after user A's first row earns a 5-minute cooldown on the
// "user:A:discord" key, user A's SECOND row defers with class "provider_pace"
// and zero send_attempts/infra_attempts moved — while user B's row for a
// DIFFERENT credential delivers in the SAME pass.
func TestPacingDefersASameCredentialRowAndDeliversAnUnrelatedOne(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userA := e2eTestUser(t, pg, "pacing-a")
	userB := e2eTestUser(t, pg, "pacing-b")

	// User A's first row: the discord channel fails with a 429 that named a
	// 5-minute wait, so the release records a 5m cooldown on A's key.
	idA1, err := pg.EnqueueNotification(ctx, userA, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification(A1) returned an error: %v", err)
	}
	// User A's second row and user B's row are claimed in the SAME pass.
	idA2, err := pg.EnqueueNotification(ctx, userA, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification(A2) returned an error: %v", err)
	}
	idB1, err := pg.EnqueueNotification(ctx, userB, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification(B1) returned an error: %v", err)
	}

	discordA := &e2eRecordingNotifier{err: &pacingCauseError{cause: notify.CauseHTTP429, retryAfter: 5 * time.Minute}}
	slackA := &e2eRecordingNotifier{}
	slackB := &e2eRecordingNotifier{}
	resolver := &pacingResolver{channels: map[string][]notify.PacedChannel{
		userA: {
			{Key: "user:A:discord", Notifier: discordA},
			{Key: "user:A:slack", Notifier: slackA},
		},
		userB: {{Key: "user:B:slack", Notifier: slackB}},
	}}
	queue := notify.NewQueueWithResolver(newQueueStoreAdapter(pg), pg, notify.Prose{},
		nil, resolver, pg, e2eQuietLogger())

	worked := drainOneWorked(ctx, t, queue)
	if worked != 3 {
		t.Fatalf("DrainOne worked on %d row(s), want 3", worked)
	}

	// Row A1: the partial success (Slack accepted, Discord 429) completes the
	// row, and the release records Discord 5m / Slack 0.
	rowA1 := readE2EQueueRow(t, pg, idA1)
	if rowA1.status != "sent" {
		t.Errorf("row A1 status = %q, want 'sent': the partial success completes the row", rowA1.status)
	}
	cooldownA, _ := readPacingRow(t, pg, "user:A:discord")
	if cooldownA == nil || time.Until(*cooldownA) < 4*time.Minute {
		t.Errorf("A's discord cooldown_until = %v, want about 5m in the future: the provider's Retry-After is recorded", cooldownA)
	}
	cooldownASlack, _ := readPacingRow(t, pg, "user:A:slack")
	if cooldownASlack != nil && time.Until(*cooldownASlack) > time.Minute {
		t.Errorf("A's slack cooldown_until = %v, want zero or past: a channel that accepted is not paced", cooldownASlack)
	}

	// Row A2: its combined set includes the cooling Discord key, so it defers
	// with class "provider_pace" and zero attempts moved.
	rowA2 := readE2EQueueRow(t, pg, idA2)
	if rowA2.status != "pending" {
		t.Errorf("row A2 status = %q, want 'pending': a pacing deferral is not a dead letter", rowA2.status)
	}
	if rowA2.lastErrClass == nil || *rowA2.lastErrClass != notify.QueueClassProviderPace {
		t.Errorf("row A2 last_error_class = %v, want %q", rowA2.lastErrClass, notify.QueueClassProviderPace)
	}
	if rowA2.sendAttempts != 0 || rowA2.infraAttempts != 0 {
		t.Errorf("row A2 counters = (send %d, infra %d), want (0, 0): a deferral moves neither counter", rowA2.sendAttempts, rowA2.infraAttempts)
	}
	if !rowA2.notBefore.After(time.Now()) {
		t.Errorf("row A2 not_before = %v, want a time in the future: the deferral is scheduled on the database clock", rowA2.notBefore)
	}

	// Row B1: a DIFFERENT credential is not paced by A's cooldown, and delivers.
	rowB1 := readE2EQueueRow(t, pg, idB1)
	if rowB1.status != "sent" {
		t.Errorf("row B1 status = %q, want 'sent': an unrelated credential delivers in the same pass", rowB1.status)
	}
	if len(slackB.msgs) != 1 {
		t.Errorf("user B's slack notifier was sent %d message(s), want 1", len(slackB.msgs))
	}
}

// TestPacingSerializesTwoWorkersSharingAKey proves the reservation half: two
// Queue workers over the SAME database and the SAME deployment key cannot send
// concurrently. The second worker's reservation sees the first worker's live
// reserved_until and defers the whole row with class "provider_pace".
func TestPacingSerializesTwoWorkersSharingAKey(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userID := e2eTestUser(t, pg, "pacing-race")
	id, err := pg.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}

	// Hold the key's reservation the way a first worker mid-send would: reserve
	// it directly through the store with a long lease, then have a second
	// Queue try to deliver the row.
	token, wait, acquired, err := pg.ReserveProviderPacing(ctx, []string{"deployment:email"}, time.Minute)
	if err != nil || !acquired || token == "" || wait != 0 {
		t.Fatalf("ReserveProviderPacing() = (%q, %v, %v, %v), want an acquired reservation", token, wait, acquired, err)
	}
	defer func() { _ = pg.ReleaseProviderPacing(context.WithoutCancel(ctx), token, nil) }()

	inner := &e2eRecordingNotifier{}
	resolver := &pacingResolver{channels: map[string][]notify.PacedChannel{
		userID: {{Key: "deployment:email", Notifier: inner}},
	}}
	queue := notify.NewQueueWithResolver(newQueueStoreAdapter(pg), pg, notify.Prose{},
		nil, resolver, pg, e2eQuietLogger())

	worked := drainOneWorked(ctx, t, queue)
	if worked != 1 {
		t.Fatalf("DrainOne worked on %d row(s), want 1", worked)
	}
	row := readE2EQueueRow(t, pg, id)
	if row.status != "pending" || row.lastErrClass == nil || *row.lastErrClass != notify.QueueClassProviderPace {
		t.Errorf("the row is (%q, class %v), want ('pending', %q): the second worker must defer, not send",
			row.status, row.lastErrClass, notify.QueueClassProviderPace)
	}
	if row.sendAttempts != 0 {
		t.Errorf("send_attempts = %d, want 0: a deferred row authorizes no send", row.sendAttempts)
	}
	if len(inner.msgs) != 0 {
		t.Errorf("the notifier was sent %d message(s), want 0: two workers cannot send concurrently over one key", len(inner.msgs))
	}
}

// TestPacingCooldownSurvivesARestart proves the gate is DURABLE: a NEW Queue
// instance over the same database sees the cooldown the old one recorded. The
// deferral is not in-memory state — it lives on notification_provider_pacing
// and survives a process restart.
func TestPacingCooldownSurvivesARestart(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userID := e2eTestUser(t, pg, "pacing-restart")
	id, err := pg.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}

	// The first worker's send earns a cooldown.
	first := &e2eRecordingNotifier{err: &pacingCauseError{cause: notify.CauseHTTP429, retryAfter: 5 * time.Minute}}
	resolver := &pacingResolver{channels: map[string][]notify.PacedChannel{
		userID: {{Key: "user:restart:discord", Notifier: first}},
	}}
	queueOne := notify.NewQueueWithResolver(newQueueStoreAdapter(pg), pg, notify.Prose{},
		nil, resolver, pg, e2eQuietLogger())
	drainOneWorked(ctx, t, queueOne)
	row := readE2EQueueRow(t, pg, id)
	if row.status != "pending" {
		t.Fatalf("after the first worker the row is %q, want 'pending': the 429 reschedules", row.status)
	}
	cooldown, _ := readPacingRow(t, pg, "user:restart:discord")
	if cooldown == nil {
		t.Fatal("the first worker recorded no cooldown on the key")
	}

	// A SECOND row for the same user, and a BRAND NEW Queue instance over the
	// same database: it must see the cooldown and defer without sending.
	// The first row's not_before is about five minutes in the future (its
	// provider reschedule honoured the 429's Retry-After), so only the second
	// row — enqueued now — is due, and the pass works exactly that one.
	id2, err := pg.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() for the second row returned an error: %v", err)
	}
	second := &e2eRecordingNotifier{}
	resolverTwo := &pacingResolver{channels: map[string][]notify.PacedChannel{
		userID: {{Key: "user:restart:discord", Notifier: second}},
	}}
	queueTwo := notify.NewQueueWithResolver(newQueueStoreAdapter(pg), pg, notify.Prose{},
		nil, resolverTwo, pg, e2eQuietLogger())

	worked := drainOneWorked(ctx, t, queueTwo)
	if worked != 1 {
		t.Fatalf("the restarted worker worked on %d row(s), want 1: the first row's provider backoff keeps it out of the claim", worked)
	}
	row2 := readE2EQueueRow(t, pg, id2)
	if row2.status != "pending" || row2.lastErrClass == nil || *row2.lastErrClass != notify.QueueClassProviderPace {
		t.Errorf("the restarted worker left the row (%q, class %v), want ('pending', %q): the cooldown must survive a restart",
			row2.status, row2.lastErrClass, notify.QueueClassProviderPace)
	}
	if row2.sendAttempts != 0 {
		t.Errorf("send_attempts = %d, want 0", row2.sendAttempts)
	}
	if len(second.msgs) != 0 {
		t.Errorf("the restarted worker sent %d message(s), want 0: the cooldown survived the restart", len(second.msgs))
	}
}

// TestSpentProviderBudgetParksWithoutReservingPacing proves the cap check runs
// before the pacing gate: a row whose provider budget is spent parks as
// "attempts_exhausted" in DrainOne's cap check BEFORE the gate ever reserves,
// so no pacing reservation or ninth send happens even when the key is free.
func TestSpentProviderBudgetParksWithoutReservingPacing(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userID := e2eTestUser(t, pg, "pacing-cap")
	id, err := pg.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}
	// Re-open the row as sending at the provider cap with a fresh claim fence,
	// the shape a reclamation of an eighth-send row takes.
	if _, err := pg.Pool().Exec(ctx,
		`UPDATE notification_queue SET status = 'sending', send_attempts = $2, locked_until = now() - interval '1 minute' WHERE id = $1`,
		id, notify.QueueMaxAttempts); err != nil {
		t.Fatalf("re-opening the capped row: %v", err)
	}

	inner := &e2eRecordingNotifier{}
	resolver := &pacingResolver{channels: map[string][]notify.PacedChannel{
		userID: {{Key: "user:cap:discord", Notifier: inner}},
	}}
	queue := notify.NewQueueWithResolver(newQueueStoreAdapter(pg), pg, notify.Prose{},
		nil, resolver, pg, e2eQuietLogger())

	worked := drainOneWorked(ctx, t, queue)
	if worked != 1 {
		t.Fatalf("DrainOne worked on %d row(s), want 1: the capped row is claimed and parked", worked)
	}
	row := readE2EQueueRow(t, pg, id)
	if row.status != "dead" || row.lastErrClass == nil || *row.lastErrClass != "attempts_exhausted" {
		t.Errorf("the row is (%q, class %v), want ('dead', 'attempts_exhausted')", row.status, row.lastErrClass)
	}
	if len(inner.msgs) != 0 {
		t.Errorf("the notifier was sent %d message(s), want 0: a spent provider budget parks without a ninth send", len(inner.msgs))
	}
}

// TestBuildNotifyQueueNilReturnsNil pins the no-database boot: with no
// *store.PG there is no queue and no pacer, and the constructor returns a real
// nil rather than a queue that would panic on its first pass.
func TestBuildNotifyQueueNilReturnsNil(t *testing.T) {
	if got := buildNotifyQueue(nil, e2eQuietLogger(), nil, nil); got != nil {
		t.Errorf("buildNotifyQueue(nil, …) = %v, want nil: the no-database boot stays healthy", got)
	}
}
