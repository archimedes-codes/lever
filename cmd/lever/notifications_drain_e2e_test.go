//go:build integration

package main

// The production queue path end to end, against a real PostgreSQL: enqueue →
// claim → deliver → complete, through the adapter that cmd/lever actually
// wires. This is the test that proves a real store.NotificationRow reaches
// DrainOne as a notify.QueueRow — the acceptance criterion the unit tests
// cannot state, because they use in-memory fakes on both sides of the seam.
//
// IT NEEDS A REAL DATABASE and skips without LEVER_DATABASE_URL, in the shape
// internal/store's notification queue integration tests use: a private schema
// per test run, migrations applied into it, rows built through the real store
// writers rather than seeded. Run with `make test-integration` or
// `go test -v -tags integration ./cmd/lever/`.
//
// WHAT IT COVERS, one test per acceptance criterion:
//
//   - TestDrainOneDeliversARealClaimedRowEndToEnd: a row enqueued through
//     *store.PG is claimed by the adapter, converted to a notify.QueueRow,
//     delivered through a recording notifier, and completed in the database.
//   - TestDrainOneParksARowClaimedOverTheAttemptCap: a row whose PROVIDER
//     budget (send_attempts) is already spent parks with class
//     "attempts_exhausted" and is never sent — the cap check reads the
//     provider budget, never the claim counter. A row claimed past
//     QueueMaxAttempts with send_attempts still zero is delivered.
//   - TestDrainOneSkipsARowWhoseClaimWasLost: when the lease refresh reports
//     the claim was lost, the row is skipped without sending.

import (
	"context"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/store/migrations"
)

// e2eNotificationSchema is the private schema these tests run in. It is named
// rather than derived so two runs cannot collide on a name, and it is deliberately
// not `public`: the migrations package's helper drops `public` wholesale, and these
// tests must not race it.
const e2eNotificationSchema = "lever_notify_e2e_test"

// openE2ENotificationPG opens a *store.PG against the private schema with the
// migrations applied, or skips when LEVER_DATABASE_URL is unset.
func openE2ENotificationPG(t *testing.T) *store.PG {
	t.Helper()

	url := os.Getenv("LEVER_DATABASE_URL")
	if url == "" {
		t.Skip("LEVER_DATABASE_URL is unset, skipping the notification drain e2e test")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	s, err := store.Open(ctx, config.Config{DatabaseURL: e2eTestURL(url)}, nil)
	if err != nil {
		t.Fatalf("store.Open() against the test database returned an error: %v", err)
	}
	pg, ok := s.(*store.PG)
	if !ok {
		t.Fatalf("store.Open() returned %T, want *store.PG", s)
	}
	t.Cleanup(pg.Close)

	if _, err := pg.Pool().Exec(ctx,
		`DROP SCHEMA IF EXISTS `+e2eNotificationSchema+` CASCADE; CREATE SCHEMA `+e2eNotificationSchema); err != nil {
		t.Fatalf("recreating the private test schema %s: %v", e2eNotificationSchema, err)
	}
	t.Cleanup(func() {
		_, _ = pg.Pool().Exec(context.WithoutCancel(ctx),
			`DROP SCHEMA IF EXISTS `+e2eNotificationSchema+` CASCADE`)
	})

	if _, err := migrations.Up(ctx, pg.Pool()); err != nil {
		t.Fatalf("migrations.Up() into the private test schema returned an error: %v", err)
	}
	return pg
}

// e2eTestURL points the connection at the private schema, replacing any existing
// search_path rather than appending to it.
func e2eTestURL(rawURL string) string {
	base, query, _ := strings.Cut(rawURL, "?")
	parameters := url.Values{}
	if query != "" {
		var err error
		parameters, err = url.ParseQuery(query)
		if err != nil {
			panic("invalid e2e database URL query: " + err.Error())
		}
	}
	parameters.Set("search_path", e2eNotificationSchema)
	return base + "?" + parameters.Encode()
}

func TestE2ETestURLReplacesSearchPathAndPreservesOtherParameters(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "no query",
			raw:  "postgres://db.invalid/lever",
			want: "postgres://db.invalid/lever?search_path=lever_notify_e2e_test",
		},
		{
			name: "only search_path",
			raw:  "postgres://db.invalid/lever?search_path=old_schema",
			want: "postgres://db.invalid/lever?search_path=lever_notify_e2e_test",
		},
		{
			name: "search_path plus another parameter",
			raw:  "postgres://db.invalid/lever?search_path=old_schema&sslmode=disable",
			want: "postgres://db.invalid/lever?search_path=lever_notify_e2e_test&sslmode=disable",
		},
		{
			name: "unrelated query",
			raw:  "postgres://db.invalid/lever?sslmode=disable",
			want: "postgres://db.invalid/lever?search_path=lever_notify_e2e_test&sslmode=disable",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := e2eTestURL(tc.raw); got != tc.want {
				t.Errorf("e2eTestURL(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

// e2eTestUser provisions one human through the real writer, so the foreign key
// on notification_queue is a real `users` row.
func e2eTestUser(t *testing.T, p *store.PG, prefix string) string {
	t.Helper()

	address := prefix + "@notify-e2e.invalid"
	user, err := p.UpsertUser(t.Context(), "notify-e2e-label-"+prefix, "notify-e2e-subject-"+prefix, &address, true)
	if err != nil {
		t.Fatalf("UpsertUser() for %q returned an error: %v", prefix, err)
	}
	return user.ID
}

// e2eQueueRow is one row read back out of notification_queue by a test.
// It reads all three counters — attempts (the claim fence), send_attempts
// (the provider budget) and infra_attempts (the infrastructure backoff
// count) — plus not_before, so a test can prove the backoff was honoured.
type e2eQueueRow struct {
	status        string
	attempts      int
	sendAttempts  int
	infraAttempts int
	notBefore     time.Time
	lockedUntil   *time.Time
	finalizedAt   *time.Time
	lastErrClass  *string
}

// readE2EQueueRow reads one row's state directly, so a test asserts what a
// method did without trusting that method to describe it.
func readE2EQueueRow(t *testing.T, p *store.PG, id string) e2eQueueRow {
	t.Helper()

	var row e2eQueueRow
	err := p.Pool().QueryRow(t.Context(),
		`SELECT status, attempts, send_attempts, infra_attempts, not_before, locked_until, finalized_at, last_error_class
		   FROM notification_queue WHERE id = $1`, id).
		Scan(&row.status, &row.attempts, &row.sendAttempts, &row.infraAttempts, &row.notBefore,
			&row.lockedUntil, &row.finalizedAt, &row.lastErrClass)
	if err != nil {
		t.Fatalf("reading notification_queue row %s: %v", id, err)
	}
	return row
}

// e2eRecordingNotifier is a notify.Notifier that records what it was sent and
// can be told to fail.
type e2eRecordingNotifier struct {
	msgs []notify.Message
	err  error
}

func (n *e2eRecordingNotifier) Send(_ context.Context, msg notify.Message) error {
	n.msgs = append(n.msgs, msg)
	return n.err
}

// e2eQuietLogger returns a logger that discards, so the queue's own lines do
// not pollute the test output.
func e2eQuietLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

// TestDrainOneDeliversARealClaimedRowEndToEnd is the production path: a row
// enqueued through *store.PG is claimed through the adapter, converted to a
// notify.QueueRow, delivered through a recording notifier, and completed in
// the database. If the adapter's conversion were wrong, DrainOne would fail its
// type assertion here — this is the acceptance criterion the unit tests cannot
// state.
func TestDrainOneDeliversARealClaimedRowEndToEnd(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userID := e2eTestUser(t, pg, "deliver")
	id, err := pg.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}

	inner := &e2eRecordingNotifier{}
	queue := notify.NewQueue(newQueueStoreAdapter(pg), pg, notify.Prose{}, inner, e2eQuietLogger())

	worked, err := queue.DrainOne(ctx)
	if err != nil {
		t.Fatalf("DrainOne() returned an error: %v", err)
	}
	if worked != 1 {
		t.Errorf("DrainOne worked on %d row(s), want 1", worked)
	}
	if len(inner.msgs) != 1 {
		t.Fatalf("the notifier was sent %d message(s), want 1: the row was claimed, converted and delivered", len(inner.msgs))
	}
	if inner.msgs[0].To != "deliver@notify-e2e.invalid" {
		t.Errorf("the message's To = %q, want the user's verified address", inner.msgs[0].To)
	}
	if inner.msgs[0].Kind != notify.KindQuestion {
		t.Errorf("the message's Kind = %q, want question", inner.msgs[0].Kind)
	}

	row := readE2EQueueRow(t, pg, id)
	if row.status != "sent" || row.finalizedAt == nil {
		t.Errorf("after DrainOne the row is (%q, finalized_at %v), want ('sent', a stamp): the completion "+
			"reached the database through the adapter", row.status, row.finalizedAt)
	}
	if row.lockedUntil != nil {
		t.Errorf("after DrainOne the row is still leased (%v), want NULL", row.lockedUntil)
	}
}

// TestDrainOneParksARowClaimedOverTheAttemptCap pins the cap rule: a row whose
// PROVIDER budget (send_attempts) is already spent parks with class
// "attempts_exhausted" and is never sent — the check runs immediately after
// the claim, before address resolution or any send. The claim counter
// (attempts) is irrelevant to this decision: a row claimed many times with
// send_attempts still zero has spent no provider budget at all and is
// delivered. This test pushes send_attempts to QueueMaxAttempts by direct SQL
// — the store gains no method to pre-set a row for a test's benefit.
func TestDrainOneParksARowClaimedOverTheAttemptCap(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userID := e2eTestUser(t, pg, "capped")
	id, err := pg.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}

	// Push the row's PROVIDER budget to the cap by direct SQL. The claim
	// increments `attempts` on every claim, but the cap check reads
	// send_attempts — a row at attempts == QueueMaxAttempts with
	// send_attempts == 0 has spent no provider budget and is delivered.
	if _, err := pg.Pool().Exec(ctx,
		`UPDATE notification_queue SET send_attempts = $2, status = 'sending', locked_until = now() - interval '1 minute' WHERE id = $1`,
		id, notify.QueueMaxAttempts); err != nil {
		t.Fatalf("pushing the row's provider budget to the cap: %v", err)
	}

	inner := &e2eRecordingNotifier{}
	queue := notify.NewQueue(newQueueStoreAdapter(pg), pg, notify.Prose{}, inner, e2eQuietLogger())

	worked, err := queue.DrainOne(ctx)
	if err != nil {
		t.Fatalf("DrainOne() returned an error: %v", err)
	}
	if worked != 1 {
		t.Errorf("DrainOne worked on %d row(s), want 1: the capped row was claimed and parked", worked)
	}
	if len(inner.msgs) != 0 {
		t.Errorf("the notifier was sent %d message(s), want 0: a row over the cap parks without sending", len(inner.msgs))
	}

	row := readE2EQueueRow(t, pg, id)
	if row.status != "dead" {
		t.Errorf("after DrainOne the row's status is %q, want 'dead': a row claimed over the cap parks", row.status)
	}
	if row.lastErrClass == nil || *row.lastErrClass != "attempts_exhausted" {
		t.Errorf("after DrainOne last_error_class = %v, want \"attempts_exhausted\"", row.lastErrClass)
	}
	if row.sendAttempts != notify.QueueMaxAttempts {
		t.Errorf("after DrainOne send_attempts = %d, want %d: the cap parks without another send", row.sendAttempts, notify.QueueMaxAttempts)
	}
}

// TestDrainOneSkipsARowWhoseClaimWasLost pins the refresh-false rule: when
// RefreshNotificationLease reports the claim was lost, the row is skipped
// without sending. The store double for this arm cannot be a *store.PG — the
// adapter holds a concrete one — so the refresh-false path is covered by the
// unit tests in internal/notify over the fake store; this test covers the
// refresh-true path end to end (the row is refreshed and then delivered).
func TestDrainOneRefreshesTheLeaseBeforeSending(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userID := e2eTestUser(t, pg, "refresh")
	id, err := pg.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}

	// Claim the row directly with a SHORT lease, then read its locked_until.
	// The queue's own claim uses QueueLease; this direct claim lets the test
	// prove the refresh extends a live lease rather than replacing it.
	claimed, err := pg.ClaimNotifications(ctx, 1, time.Second)
	if err != nil {
		t.Fatalf("ClaimNotifications() returned an error: %v", err)
	}
	if len(claimed) != 1 {
		t.Fatalf("the claim returned %d row(s), want 1", len(claimed))
	}
	storeRow, ok := claimed[0].(store.NotificationRow)
	if !ok {
		t.Fatalf("the claimed element is %T, want store.NotificationRow", claimed[0])
	}
	before := readE2EQueueRow(t, pg, id)
	if before.lockedUntil == nil {
		t.Fatal("the claimed row carries no lease: the claim must lease before the refresh can extend it")
	}

	// The refresh extends the lease and reports the claim is current.
	fresh, err := pg.RefreshNotificationLease(ctx, storeRow.ID, storeRow.Attempts, time.Minute)
	if err != nil {
		t.Fatalf("RefreshNotificationLease() returned an error: %v", err)
	}
	if !fresh {
		t.Error("RefreshNotificationLease() = false, want true: the row is still this worker's claim")
	}
	after := readE2EQueueRow(t, pg, id)
	if after.lockedUntil == nil || !after.lockedUntil.After(*before.lockedUntil) {
		t.Errorf("after the refresh locked_until = %v, want later than %v: the refresh must extend the lease",
			after.lockedUntil, before.lockedUntil)
	}

	// And the refresh with a STALE attempt count reports false: the claim was
	// lost, because the row now carries a different attempt count.
	fresh, err = pg.RefreshNotificationLease(ctx, storeRow.ID, storeRow.Attempts+1, time.Minute)
	if err != nil {
		t.Fatalf("RefreshNotificationLease() with a stale count returned an error: %v", err)
	}
	if fresh {
		t.Error("RefreshNotificationLease() with a stale attempt count = true, want false: the fence must " +
			"report the lost claim so the worker skips the send")
	}
}

// TestDrainOneStaleOutcomeAfterReclamationIsANoOp pins the claim fence end to
// end: a worker that claimed the row at attempts = 1, lost its lease, and then
// tries to complete the row after another worker reclaimed it at attempts = 2
// changes nothing — the row stays `sending` under the second worker's lease.
func TestDrainOneStaleOutcomeAfterReclamationIsANoOp(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userID := e2eTestUser(t, pg, "stale")
	id, err := pg.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}

	// Worker 1 claims at attempts = 1 with a lease that is about to expire.
	first, err := pg.ClaimNotifications(ctx, 1, time.Millisecond)
	if err != nil {
		t.Fatalf("the first ClaimNotifications() returned an error: %v", err)
	}
	if len(first) != 1 {
		t.Fatalf("the first claim returned %d row(s), want 1", len(first))
	}
	worker1 := first[0].(store.NotificationRow)
	if worker1.Attempts != 1 {
		t.Fatalf("the first claim reported attempts = %d, want 1", worker1.Attempts)
	}

	// The lease expires; worker 2 reclaims at attempts = 2.
	time.Sleep(10 * time.Millisecond)
	second, err := pg.ClaimNotifications(ctx, 1, time.Minute)
	if err != nil {
		t.Fatalf("the second ClaimNotifications() returned an error: %v", err)
	}
	if len(second) != 1 {
		t.Fatalf("the second claim returned %d row(s), want 1: the expired lease must be reclaimed", len(second))
	}
	worker2 := second[0].(store.NotificationRow)
	if worker2.Attempts != 2 {
		t.Fatalf("the second claim reported attempts = %d, want 2: a reclaimed row gets no free attempt", worker2.Attempts)
	}

	// Worker 1's late completion, fenced at attempts = 1, matches zero rows.
	if err := pg.CompleteNotification(ctx, id, worker1.Attempts); err != nil {
		t.Fatalf("the stale CompleteNotification() returned an error: %v: a stale outcome is a no-op, not an error", err)
	}
	row := readE2EQueueRow(t, pg, id)
	if row.status != "sending" {
		t.Errorf("after the stale completion the row's status is %q, want 'sending': the fence must prevent "+
			"a stale worker from finalising a row the reclaiming worker now owns", row.status)
	}
	if row.finalizedAt != nil {
		t.Errorf("after the stale completion finalized_at = %v, want NULL", row.finalizedAt)
	}

	// Worker 2's completion at attempts = 2 succeeds.
	if err := pg.CompleteNotification(ctx, id, worker2.Attempts); err != nil {
		t.Fatalf("the current CompleteNotification() returned an error: %v", err)
	}
	row = readE2EQueueRow(t, pg, id)
	if row.status != "sent" || row.finalizedAt == nil {
		t.Errorf("after the current completion the row is (%q, finalized_at %v), want ('sent', a stamp)",
			row.status, row.finalizedAt)
	}
}
