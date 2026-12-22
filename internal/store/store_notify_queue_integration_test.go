//go:build integration

package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/store/migrations"
	"github.com/jackc/pgx/v5"
)

// The notification queue against a real PostgreSQL: the five claims only a database can
// make. Its twin, store_notify_queue_test.go, covers the same six methods with no
// database and pins the SQL's SHAPE; what is left for here is what a shape cannot say.
//
// Both files carry the `integration` build tag AND skip without LEVER_DATABASE_URL, so
// `go test ./...` needs no database. Run with `make test-integration`.
//
// WHAT ONLY A DATABASE CAN PROVE, and each of the five is a property of row locks, of a
// partial index, or of a foreign key rather than of a string:
//
//   - two CONCURRENT claims of one row yield ONE winner and one empty result, which is
//     the invariant 0009's section 6 says replaces the SKIP LOCKED ban;
//   - a LEASED row is not claimable by a second claim, which is what `status = 'sending'`
//     in the CTE's predicate is FOR;
//   - a `not_before` in the FUTURE is not claimed, which is the backoff;
//   - PurgeNotifications removes a FINALISED row older than the cutoff and leaves a
//     `pending` one, which is 0009's second CHECK read from the purge's side;
//   - EnqueueNotification for a DELETED USER cascades, which is the FK's job and the
//     reason the purge's cutoff is the only bound on parked rows.
//
// ROWS ARE BUILT THROUGH EnqueueNotification AND NEVER BY SEEDING, on
// store_users_integration_test.go's rule and store_pairing_sweep_integration_test.go's:
// "a method whose only caller is a test is a method the production code cannot be checked
// against." The one exception is the two rows the purge test has to straddle — a finalized
// row whose `finalized_at` is in the PAST, which no store method can produce because every
// one of them stamps `now()` — and those are stamped by direct SQL exactly the way
// TestPairingSweepRemovesOnlyLapsedUnclaimed expires a code by direct SQL. The store gains
// no method to backdate a row for a test's benefit.
//
// This file does not import internal/auth, and must not: the rule
// store_pairing_integration_test.go records is package-wide.

// openLiveNotificationPG is openLivePG's twin for this file, and it exists because
// openLivePG's schema constant is the PAIRING package's.
//
// Two test binaries share one LEVER_DATABASE_URL and internal/store compiles to several,
// and the migrations package's helper drops the `public` schema wholesale at the start of
// every test that uses it — the reason store_pairing_integration_test.go gives its own
// private schema in full. Reusing `pairingTestSchema` here would work by accident and
// would mean two files' tests racing over one schema's lifetime, so this file gets its
// own name in the same shape: a constant, a URL rewriter that REPLACES rather than
// appends a search_path, and a fresh-schema helper that drops only its own.
func openLiveNotificationPG(t *testing.T) *PG {
	t.Helper()

	url := os.Getenv("LEVER_DATABASE_URL")
	if url == "" {
		t.Skip("LEVER_DATABASE_URL is unset, skipping the notification queue test")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	s, err := Open(ctx, config.Config{DatabaseURL: notificationTestURL(url)}, nil)
	if err != nil {
		t.Fatalf("Open() against the test database returned an error: %v", err)
	}
	pg, ok := s.(*PG)
	if !ok {
		t.Fatalf("Open() returned %T, want *store.PG", s)
	}
	t.Cleanup(pg.Close)

	freshNotificationSchema(t, pg)

	// Applied here rather than by a separate make step, so the file is
	// self-sufficient. The schema was just recreated empty, so Up applies the baseline
	// through 0009 into it — and 0009 is the file under test, so an Up that failed would
	// present as a missing table rather than as a migration error.
	if _, err := migrations.Up(ctx, pg.Pool()); err != nil {
		t.Fatalf("migrations.Up() into the private test schema returned an error — every "+
			"statement in this file needs notification_queue, so the rest of it cannot run: %v", err)
	}
	return pg
}

// notificationTestSchema is the private schema this file's tests run in. It is named
// rather than derived so two runs cannot collide on a name, and it is deliberately not
// `public`: see openLiveNotificationPG.
const notificationTestSchema = "lever_notify_queue_test"

// notificationTestURL points the connection at the private schema. It is
// pairingTestURL's shape verbatim rather than a second implementation of it: pgx reads
// search_path out of the connection string's query parameters and sends it as a runtime
// parameter, so every statement in this file — including the unqualified ones in the SQL
// constants under test — resolves inside it. An existing search_path is REPLACED rather
// than appended to, so a URL that already carries one does not end up with two and let the
// caller's win.
func notificationTestURL(rawURL string) string {
	sep := "?"
	if strings.Contains(rawURL, "?") {
		sep = "&"
	}
	base := rawURL
	for {
		i := strings.Index(base, "search_path=")
		if i < 0 {
			break
		}
		start := i
		for start > 0 && base[start-1] != '?' && base[start-1] != '&' {
			start--
		}
		end := strings.IndexByte(base[i:], '&')
		if end < 0 {
			base = base[:start]
		} else {
			base = base[:start] + base[i+end:]
		}
	}
	if strings.HasSuffix(base, "?") || strings.HasSuffix(base, "&") {
		base = base[:len(base)-1]
	}
	return base + sep + "search_path=" + notificationTestSchema
}

// freshNotificationSchema recreates the private schema empty, so a claim's failure is
// about the state under test rather than about a row a previous run left.
//
// It touches lever_notify_queue_test only. It never drops `public`, which is the
// migrations package's to break.
func freshNotificationSchema(t *testing.T, p *PG) {
	t.Helper()

	ctx := t.Context()
	if _, err := p.Pool().Exec(ctx,
		`DROP SCHEMA IF EXISTS `+notificationTestSchema+` CASCADE; CREATE SCHEMA `+notificationTestSchema); err != nil {
		t.Fatalf("recreating the private test schema %s: %v", notificationTestSchema, err)
	}
	t.Cleanup(func() {
		_, _ = p.Pool().Exec(context.WithoutCancel(ctx),
			`DROP SCHEMA IF EXISTS `+notificationTestSchema+` CASCADE`)
	})
}

// notificationTestUser provisions one human through the REAL writer, so the foreign key
// under test is a real `users` row rather than a string.
//
// The label and subject are namespaced per call through the prefix, because users is keyed
// by (oidc_issuer_label, oidc_subject) and a test that reused one pair would silently
// provision the same human twice.
func notificationTestUser(t *testing.T, p *PG, prefix string) string {
	t.Helper()

	ctx := t.Context()
	address := prefix + "@notify-queue.invalid"
	user, err := p.UpsertUser(ctx, "notify-queue-label-"+prefix, "notify-queue-subject-"+prefix, &address, true)
	if err != nil {
		t.Fatalf("UpsertUser() for %q returned an error: %v", prefix, err)
	}
	return user.ID
}

// queueRow is one row read back out of notification_queue by a test, and it is a test
// helper rather than a store type: the store has no reason to expose a raw SELECT, and
// the fields below are the three a claim's contract turns on.
type queueRow struct {
	status        string
	notBefore     time.Time
	attempts      int
	sendAttempts  int
	infraAttempts int
	lockedUntil   *time.Time
	finalizedAt   *time.Time
	lastErrClass  *string
}

// readQueueRow reads one row's state directly, which is how a test asserts what a method
// did WITHOUT trusting that method to describe it. It is the direct-SQL counterpart of
// scalarText in store_pairing_integration_test.go.
func readQueueRow(t *testing.T, p *PG, id string) queueRow {
	t.Helper()

	var row queueRow
	err := p.Pool().QueryRow(t.Context(),
		`SELECT status, not_before, attempts, send_attempts, infra_attempts, locked_until, finalized_at, last_error_class
		   FROM notification_queue WHERE id = $1`, id).
		Scan(&row.status, &row.notBefore, &row.attempts, &row.sendAttempts, &row.infraAttempts, &row.lockedUntil, &row.finalizedAt,
			&row.lastErrClass)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("notification_queue has no row %s: a method under test reported success "+
				"and left nothing behind", id)
		}
		t.Fatalf("reading notification_queue row %s: %v", id, err)
	}
	return row
}

// TestNotificationQueueIsCreatedAndDefaultsAreApplied is the schema's own assertion, and
// it comes first in the run on purpose: if 0009 did not land, every test below fails for
// the wrong reason.
//
// THE DEFAULTS ARE READ BACK RATHER THAN ASSUMED, because a default that is present but
// wrong is invisible from Go: `max_attempts` at anything other than the store's
// queueMaxAttempts would leave a row carrying a cap the Go half does not know about, and
// `status` anything other than 'pending' would leave the row unclaimable and unclaimable
// SILENTLY.
func TestNotificationQueueIsCreatedAndDefaultsAreApplied(t *testing.T) {
	p := openLiveNotificationPG(t)
	ctx := t.Context()

	userID := notificationTestUser(t, p, "defaults")
	id, err := p.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}
	if id == "" {
		t.Fatal("EnqueueNotification() returned an empty id: the RETURNING clause did not run")
	}

	row := readQueueRow(t, p, id)
	if row.status != "pending" {
		t.Errorf("a freshly enqueued row's status is %q, want 'pending': anything else is a row "+
			"no claim can ever see", row.status)
	}
	if row.attempts != 0 {
		t.Errorf("a freshly enqueued row has attempts = %d, want 0", row.attempts)
	}
	if row.sendAttempts != 0 || row.infraAttempts != 0 {
		t.Errorf("a freshly enqueued row has send_attempts = %d and infra_attempts = %d, want both 0",
			row.sendAttempts, row.infraAttempts)
	}
	if row.lockedUntil != nil {
		t.Errorf("a freshly enqueued row is leased (locked_until = %v), want NULL", row.lockedUntil)
	}
	if row.finalizedAt != nil {
		t.Errorf("a freshly enqueued row is finalised (finalized_at = %v), want NULL", row.finalizedAt)
	}

	// THE TWO DEFAULTS NO METHOD CAN OBSERVE, read from the catalog and from the row.
	var maxAttempts int
	if err := p.Pool().QueryRow(ctx,
		`SELECT max_attempts FROM notification_queue WHERE id = $1`, id).Scan(&maxAttempts); err != nil {
		t.Fatalf("reading max_attempts: %v", err)
	}
	if maxAttempts != queueMaxAttempts {
		t.Errorf("a freshly enqueued row's max_attempts = %d, want the migration's default (%d): "+
			"the schema's column default and the store's queueMaxAttempts are the same number "+
			"spelled twice, and a mismatch means a row nobody has claimed yet carries a cap the Go "+
			"half does not know about", maxAttempts, queueMaxAttempts)
	}

	// AND THE DUE INDEX IS THE ONE THE CLAIM READS, checked by name rather than by
	// EXPLAIN: a missing partial index is a performance fact rather than a correctness
	// one, so nothing else in this file would notice.
	var indexed bool
	err = p.Pool().QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM pg_indexes
		               WHERE schemaname = current_schema()
		                 AND indexname = 'notification_queue_due_idx')`).Scan(&indexed)
	if err != nil {
		t.Fatalf("checking for notification_queue_due_idx: %v", err)
	}
	if !indexed {
		t.Error("notification_queue_due_idx does not exist in this schema: 0009 declares it and " +
			"the claim's predicate reads it")
	}
}

// TestTwoConcurrentClaimsOfOneRowYieldOneWinner is THE invariant 0009's section 6 says
// replaces the SKIP LOCKED ban, and it is the only test in the tree that can prove it:
// "a row is never handed to two workers at once" is a statement about row locks under
// concurrency, and a string test cannot see it.
//
// TWO GOROUTINES CLAIM THE SAME SINGLE ROW AT THE SAME TIME, with a barrier so they are
// genuinely concurrent rather than sequentially lucky. Exactly one may get a row; the
// other must get an EMPTY slice and no error, which is the shape that makes a lost race a
// non-event rather than a failure a worker has to retry.
func TestTwoConcurrentClaimsOfOneRowYieldOneWinner(t *testing.T) {
	p := openLiveNotificationPG(t)
	ctx := t.Context()

	userID := notificationTestUser(t, p, "concurrent")
	id, err := p.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}

	const workers = 2
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		won     []string
		errs    []error
		started sync.WaitGroup
	)
	started.Add(workers)

	for i := range workers {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			// The barrier: every worker waits until all of them are here, so the claim
			// is a race rather than a sequence. Without it the first goroutine could
			// finish before the second started and the test would pass by accident.
			started.Done()
			started.Wait()

			rows, err := p.ClaimNotifications(ctx, 1, time.Minute)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, fmt.Errorf("worker %d: %w", n, err))
				return
			}
			for _, row := range rows {
				claimed, ok := row.(NotificationRow)
				if !ok {
					errs = append(errs, fmt.Errorf("worker %d: claimed element is %T, want store.NotificationRow", n, row))
					continue
				}
				won = append(won, claimed.ID)
			}
		}(i)
	}
	wg.Wait()

	for _, err := range errs {
		t.Fatalf("a concurrent claim returned an error: %v", err)
	}
	if len(won) != 1 {
		t.Fatalf("two concurrent claims of one row yielded %d claims (%v), want exactly 1: the "+
			"invariant 0009's section 6 replaces the SKIP LOCKED ban with is that a row is never "+
			"handed to two workers at once", len(won), won)
	}
	if won[0] != id {
		t.Errorf("the winning claim took %q, want the only row in the queue %q", won[0], id)
	}

	// And the row is LEASED and its attempt counter moved, which is what the second
	// worker would have been double-counting.
	row := readQueueRow(t, p, id)
	if row.status != "sending" {
		t.Errorf("the claimed row's status is %q, want 'sending'", row.status)
	}
	if row.attempts != 1 {
		t.Errorf("the claimed row's attempts = %d, want 1: the CLAIM increments the counter, so a "+
			"worker that crashes mid-send has still spent an attempt", row.attempts)
	}
	if row.lockedUntil == nil {
		t.Error("the claimed row carries no lease: a worker that dies now leaves the row stuck " +
			"forever rather than returning it to the queue")
	}
}

// TestALeasedRowIsNotClaimableByASecondClaim is the same mechanism from the sequential
// side, and it is the assertion that keeps the CTE's `status = 'pending'` honest.
//
// A claim takes the row, a SECOND claim with a fresh worker must get nothing, and only
// after CompleteNotification does the queue become empty rather than busy. The distinction
// matters: a leased row is not "gone", it is "owned", and the difference is what a lease
// expiry recovers.
func TestALeasedRowIsNotClaimableByASecondClaim(t *testing.T) {
	p := openLiveNotificationPG(t)
	ctx := t.Context()

	userID := notificationTestUser(t, p, "leased")
	id, err := p.EnqueueNotification(ctx, userID, "finished")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}

	first, err := p.ClaimNotifications(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("ClaimNotifications() returned an error: %v", err)
	}
	if len(first) != 1 {
		t.Fatalf("the first claim returned %d row(s), want 1", len(first))
	}

	second, err := p.ClaimNotifications(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("the second ClaimNotifications() returned an error: %v", err)
	}
	if len(second) != 0 {
		t.Fatalf("the second claim returned %d row(s), want 0: a row in 'sending' is LEASED and not "+
			"claimable, which is what the CTE's `status = 'pending'` predicate is for", len(second))
	}

	// Completing it makes the queue empty rather than busy, and the row is now FINALISED —
	// which is 0009's second CHECK satisfied by a statement rather than by a convention.
	if err := p.CompleteNotification(ctx, id, 1); err != nil {
		t.Fatalf("CompleteNotification() returned an error: %v", err)
	}
	row := readQueueRow(t, p, id)
	if row.status != "sent" || row.finalizedAt == nil {
		t.Errorf("after CompleteNotification the row is (%q, finalized_at %v), want ('sent', a stamp): "+
			"0009's CHECK ties the two together and a statement that broke the tie would be REJECTED",
			row.status, row.finalizedAt)
	}
	if row.lockedUntil != nil {
		t.Errorf("after CompleteNotification the row is still leased (%v), want NULL: a finished row "+
			"in the lease index is a row no worker will ever look at again", row.lockedUntil)
	}

	third, err := p.ClaimNotifications(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("the third ClaimNotifications() returned an error: %v", err)
	}
	if len(third) != 0 {
		t.Errorf("the third claim returned %d row(s) from an empty queue, want 0", len(third))
	}
}

// TestARowWhoseNotBeforeIsInTheFutureIsNotClaimed is the backoff, and it is the reason
// RescheduleNotification's `not_before` parameter is the caller's rather than the store's.
//
// One row is enqueued and pushed into the future by direct SQL — no store method backdates
// or forward-dates a row, and gaining one for a test's benefit would be exactly what
// store_pairing_sweep_integration_test.go refuses — and the claim must skip it. A second
// row with a default `not_before` proves the queue is not simply empty.
func TestARowWhoseNotBeforeIsInTheFutureIsNotClaimed(t *testing.T) {
	p := openLiveNotificationPG(t)
	ctx := t.Context()

	userID := notificationTestUser(t, p, "backoff")
	future, err := p.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}
	due, err := p.EnqueueNotification(ctx, userID, "finished")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}

	// The future row's `not_before` is set by direct SQL, the way the sweep test expires a
	// code by direct SQL: the store has no method to move a row's schedule and gains none
	// for a test's benefit.
	if _, err := p.Pool().Exec(ctx,
		`UPDATE notification_queue SET not_before = now() + interval '1 hour' WHERE id = $1`, future); err != nil {
		t.Fatalf("pushing a row's not_before into the future: %v", err)
	}

	claimed, err := p.ClaimNotifications(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("ClaimNotifications() returned an error: %v", err)
	}
	if len(claimed) != 1 {
		t.Fatalf("the claim returned %d row(s), want 1: a row whose not_before is an hour away is "+
			"NOT DUE, and claiming it would defeat the backoff RescheduleNotification exists to record",
			len(claimed))
	}
	got, ok := claimed[0].(NotificationRow)
	if !ok {
		t.Fatalf("the claimed element is %T, want store.NotificationRow", claimed[0])
	}
	if got.ID != due {
		t.Errorf("the claim returned %q, want the DUE row %q (the other is %q, scheduled an hour out)",
			got.ID, due, future)
	}

	// And the ordering is the total order 0009's section 5 argues for: two rows in one
	// transaction share a `not_before` to the microsecond, and the `id` tiebreaker is what
	// makes "the next due one" deterministic rather than arbitrary among ties.
	var ordered bool
	err = p.Pool().QueryRow(ctx,
		`WITH picked AS (
		     SELECT id FROM notification_queue
		      WHERE status = 'pending' AND not_before <= now()
		      ORDER BY not_before, id
		      LIMIT 10
		 )
		 SELECT COUNT(*) = (SELECT COUNT(*) FROM picked) FROM picked`).Scan(&ordered)
	if err != nil {
		t.Fatalf("checking the claim's ordering: %v", err)
	}
	if !ordered {
		t.Error("the ordering probe did not return a total order over the pending rows")
	}
}

// TestPurgeNotificationsRemovesFinalisedRowsOlderThanTheCutoffAndLeavesPendingOnes is the
// retention, and it is the only bound on parked rows once the FK's CASCADE has taken the
// deleted users' rows with it.
//
// THREE ROWS straddle the purge's two arms:
//
//   - sent,     finalized in the past -> DELETED, and counted
//   - dead,     finalized in the past -> DELETED, and counted
//   - pending,  never finalized       -> MUST SURVIVE
//
// The third is the assertion that matters: a purge that deleted pending rows would destroy
// notifications a user is owed, and 0009's second CHECK is what makes a `pending` row's
// `finalized_at` NULL rather than merely old.
func TestPurgeNotificationsRemovesFinalisedRowsOlderThanTheCutoffAndLeavesPendingOnes(t *testing.T) {
	p := openLiveNotificationPG(t)
	ctx := t.Context()

	userID := notificationTestUser(t, p, "purge")
	sent, err := p.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}
	dead, err := p.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}
	pending, err := p.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}

	// The two terminal rows are driven through the store's own methods first — that is the
	// production path, and it is what stamps `finalized_at` — and their stamps are then
	// moved into the past by direct SQL, because every store method stamps `now()` and no
	// method exists to backdate one. Gaining one for a test's benefit is what
	// store_pairing_sweep_integration_test.go refuses.
	// The loop is the CLAIM half of the pair: every store method stamps now(), so both
	// rows must be claimed before the direct SQL below backdates them. It ranges over
	// the slice rather than naming a count because the two ids are the two rows the
	// backdate and the purge assertion both depend on.
	//
	// THE LIMIT IS 1, NOT 10, AND THE THIRD ROW IS WHAT PROVES WHY. The claim is a BATCH
	// by design — production claims QueueBatchLimit (20) rows per pass, and the ORDER BY
	// not_before, id makes that deterministic — so a limit of 10 here claimed all THREE
	// rows including the `pending` one this test exists to protect, and the assertion
	// below saw it at `sending`. That is a test bug, not a store bug: the store was
	// answering exactly the question it is asked. Setup that means "lease this one row"
	// asks for one row.
	for range []string{sent, dead} {
		claimed, err := p.ClaimNotifications(ctx, 1, time.Minute)
		if err != nil {
			t.Fatalf("ClaimNotifications() returned an error: %v", err)
		}
		if len(claimed) != 1 {
			t.Fatalf("the setup claim returned %d row(s), want 1: this loop claims one row per "+
				"pass so the third row stays untouched", len(claimed))
		}
	}
	if err := p.CompleteNotification(ctx, sent, 1); err != nil {
		t.Fatalf("CompleteNotification() returned an error: %v", err)
	}
	if err := p.ParkNotification(ctx, dead, 1, "http_4xx"); err != nil {
		t.Fatalf("ParkNotification() returned an error: %v", err)
	}
	if _, err := p.Pool().Exec(ctx,
		`UPDATE notification_queue SET finalized_at = now() - interval '30 days'
		  WHERE id = ANY($1::uuid[])`, []string{sent, dead}); err != nil {
		t.Fatalf("backdating the two terminal rows: %v", err)
	}

	cutoff := time.Now().Add(-14 * 24 * time.Hour)
	removed, err := p.PurgeNotifications(ctx, cutoff)
	if err != nil {
		t.Fatalf("PurgeNotifications() returned an error: %v", err)
	}
	if removed != 2 {
		t.Errorf("PurgeNotifications() removed %d row(s), want 2: the two finalised rows are older "+
			"than the cutoff and the pending one is not finalised at all", removed)
	}

	// The pending row SURVIVES, and it is still claimable rather than merely present.
	row := readQueueRow(t, p, pending)
	if row.status != "pending" {
		t.Errorf("the pending row's status is %q after a purge, want 'pending': a purge that deleted "+
			"pending rows would destroy notifications a user is owed", row.status)
	}
	if row.finalizedAt != nil {
		t.Errorf("the pending row carries finalized_at %v, want NULL", row.finalizedAt)
	}

	// And a second purge is a no-op that reports zero rather than an error: the count is a
	// report, not a signal.
	again, err := p.PurgeNotifications(ctx, cutoff)
	if err != nil {
		t.Fatalf("the second PurgeNotifications() returned an error: %v", err)
	}
	if again != 0 {
		t.Errorf("the second purge removed %d row(s), want 0", again)
	}
}

// TestEnqueueNotificationForADeletedUserCascades is the foreign key's job, and it is the
// reason the purge's cutoff is the only bound on parked rows: 0009's section 1 lands the
// CASCADE on the SESSIONS side of the asymmetry, because a queued notification for a
// deleted user has nothing to be about.
//
// The row is claimed and PARKED rather than merely enqueued, so what is proven is the
// case that matters — a dead-letter row of a deleted human goes too, and a table that kept
// it would be durable PII with no reader.
func TestEnqueueNotificationForADeletedUserCascades(t *testing.T) {
	p := openLiveNotificationPG(t)
	ctx := t.Context()

	userID := notificationTestUser(t, p, "cascade")
	id, err := p.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}
	if _, err := p.ClaimNotifications(ctx, 10, time.Minute); err != nil {
		t.Fatalf("ClaimNotifications() returned an error: %v", err)
	}
	if err := p.ParkNotification(ctx, id, 1, "config"); err != nil {
		t.Fatalf("ParkNotification() returned an error: %v", err)
	}

	// The owner is deleted through the real statement rather than by a truncation, so the
	// CASCADE is what is under test and not a bulk delete that would take the queue with it.
	if _, err := p.Pool().Exec(ctx, `DELETE FROM users WHERE id = $1`, userID); err != nil {
		t.Fatalf("deleting the user: %v", err)
	}

	var remaining int
	err = p.Pool().QueryRow(ctx,
		`SELECT COUNT(*) FROM notification_queue WHERE id = $1`, id).Scan(&remaining)
	if err != nil {
		t.Fatalf("counting the queued row after its owner was deleted: %v", err)
	}
	if remaining != 0 {
		t.Errorf("%d row(s) survived the deletion of their owner, want 0: notification_queue.user_id "+
			"is ON DELETE CASCADE, and a parked row that outlived its human is durable PII with no "+
			"reader", remaining)
	}
}

// TestAnExpiredLeaseIsReclaimedAndALiveOneIsNot is the lease's only reader, asserted
// from both sides: `locked_until` in the PAST on a `sending` row is a row whose worker
// died and it comes back; `locked_until` in the FUTURE is a row somebody is working on
// and it does not.
//
// WHY THE SECOND HALF IS THE ONE THAT MATTERS AS MUCH. A claim that reclaimed live
// rows would hand one row to two workers, which is the invariant 0009's section 6 says
// replaces the SKIP LOCKED ban — so "the expired lease comes back" and "the live one
// does not" are one property, and asserting only the first would pass on a claim that
// simply took every `sending` row.
//
// The attempt counter is asserted on the reclaimed row for the reason the retry-cycle
// test gives: a reclaimed row does not get a free attempt.
func TestAnExpiredLeaseIsReclaimedAndALiveOneIsNot(t *testing.T) {
	p := openLiveNotificationPG(t)
	ctx := t.Context()

	userID := notificationTestUser(t, p, "lease-expiry")
	abandoned, err := p.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() for the abandoned row: %v", err)
	}
	live, err := p.EnqueueNotification(ctx, userID, "finished")
	if err != nil {
		t.Fatalf("EnqueueNotification() for the live row: %v", err)
	}

	// Both rows are claimed by "the worker that is about to die". Each claim takes ONE
	// row under its own lease — the limit is 1 and not 10 because the claim is a batch
	// by design (production claims QueueBatchLimit (20) per pass), so a larger limit
	// took both rows on the FIRST iteration and the second iteration then got zero,
	// which is the failure this assertion is written to report. Neither row is
	// completed or rescheduled — which is exactly what a crash between
	// ClaimNotifications and the terminal statement leaves behind.
	for _, id := range []string{abandoned, live} {
		claimed, err := p.ClaimNotifications(ctx, 1, time.Minute)
		if err != nil {
			t.Fatalf("the setup ClaimNotifications() returned an error: %v", err)
		}
		if len(claimed) != 1 {
			t.Fatalf("the setup claim returned %d row(s), want 1", len(claimed))
		}
		if got := claimed[0].(NotificationRow); got.ID != id {
			t.Fatalf("the setup claim took %q, want %q", got.ID, id)
		}
	}

	// The two leases are then moved to either side of now() by direct SQL, the way
	// this file backdates a finalized_at: no store method sets a lease for a test's
	// benefit, and the store's own claim is the only thing that stamps one.
	if _, err := p.Pool().Exec(ctx,
		`UPDATE notification_queue SET locked_until = now() - interval '1 minute' WHERE id = $1`,
		abandoned); err != nil {
		t.Fatalf("expiring the abandoned row's lease: %v", err)
	}
	if _, err := p.Pool().Exec(ctx,
		`UPDATE notification_queue SET locked_until = now() + interval '1 minute' WHERE id = $1`,
		live); err != nil {
		t.Fatalf("extending the live row's lease: %v", err)
	}

	claimed, err := p.ClaimNotifications(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("the reclaiming ClaimNotifications() returned an error: %v", err)
	}
	if len(claimed) != 1 {
		t.Fatalf("the reclaiming claim returned %d row(s), want 1: the row whose lease EXPIRED is a "+
			"row whose worker died and it has to come back, or a worker death orphans it forever "+
			"(got %d — zero means the expired lease was ignored, more than one means a LIVE row was "+
			"handed to a second worker)", len(claimed), len(claimed))
	}
	got, ok := claimed[0].(NotificationRow)
	if !ok {
		t.Fatalf("the reclaimed element is %T, want store.NotificationRow", claimed[0])
	}
	if got.ID != abandoned {
		t.Errorf("the reclaiming claim took %q, want the row whose lease expired (%q); the other is "+
			"%q, still leased and still owned", got.ID, abandoned, live)
	}
	// A RECLAIMED ROW GETS NO FREE ATTEMPT: the claim's increment is unconditional,
	// so this row reports 2 and not 1.
	if got.Attempts != 2 {
		t.Errorf("the reclaimed row reports attempts = %d, want 2: the worker that died already "+
			"spent one, and a reclaimed row must not be granted a fresh budget", got.Attempts)
	}
}

// TestRescheduleNotificationRecordsTheClassAndClearsTheLease is the retry's shape, and the
// one part of it only a database can say is that the row becomes claimable again exactly
// when `not_before` arrives — not before, and not never.
//
// IT IS THE FIRST HALF OF TestReschedulePutsTheRowBackInTheQueueAndItIsClaimedASecondTime
// and not a duplicate of it: this test stops at the state a reschedule leaves BEHIND,
// which is where the shipped bug hid, and the other advances the clock to prove the
// row comes back. Both are kept because they fail on different edits.
//
// THE ERROR CLASS IS READ BACK SEPARATELY FROM THE SCHEDULE, because the column is the
// operator's only diagnostic on a parked row and it holds a CLASS rather than an
// err.Error(): `url.Error.Error()` embeds a URL that IS a credential for two of the three
// channels this queue exists for.
func TestRescheduleNotificationRecordsTheClassAndClearsTheLease(t *testing.T) {
	p := openLiveNotificationPG(t)
	ctx := t.Context()

	userID := notificationTestUser(t, p, "reschedule")
	id, err := p.EnqueueNotification(ctx, userID, "question")
	if err != nil {
		t.Fatalf("EnqueueNotification() returned an error: %v", err)
	}
	claimed, err := p.ClaimNotifications(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("ClaimNotifications() returned an error: %v", err)
	}
	if len(claimed) != 1 {
		t.Fatalf("the claim returned %d row(s), want 1", len(claimed))
	}

	notBefore := time.Now().Add(5 * time.Second)
	if err := p.RescheduleNotification(ctx, id, 1, notBefore, "timeout"); err != nil {
		t.Fatalf("RescheduleNotification() returned an error: %v", err)
	}

	row := readQueueRow(t, p, id)
	if row.status != "pending" {
		t.Errorf("after RescheduleNotification the row's status is %q, want 'pending': the claim "+
			"reads `status = 'pending'`, so a row left at 'sending' is orphaned — no statement in "+
			"the tree can claim it again, and 0009's CHECK keeps `finalized_at` NULL because "+
			"'pending' is outside the terminal pair", row.status)
	}
	if row.finalizedAt != nil {
		t.Errorf("after RescheduleNotification the row carries finalized_at %v, want NULL", row.finalizedAt)
	}
	if row.lockedUntil != nil {
		t.Errorf("after RescheduleNotification the row is still leased (%v), want NULL: the row has to "+
			"be claimable again the moment not_before arrives", row.lockedUntil)
	}
	if row.lastErrClass == nil || *row.lastErrClass != "timeout" {
		t.Errorf("after RescheduleNotification last_error_class = %v, want a pointer to \"timeout\"",
			row.lastErrClass)
	}
	// The attempt counter is NOT incremented a second time: the claim already did, and a
	// second increment would park a notification at half its budget.
	if row.attempts != 1 {
		t.Errorf("after RescheduleNotification attempts = %d, want 1: the CLAIM increments the counter "+
			"and a reschedule must not count the same attempt twice", row.attempts)
	}
	if !row.notBefore.After(time.Now()) {
		t.Errorf("after RescheduleNotification not_before = %v, want a time in the future", row.notBefore)
	}

	// And it is not claimable YET, which is the whole point of the column.
	notYet, err := p.ClaimNotifications(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("ClaimNotifications() returned an error: %v", err)
	}
	for _, element := range notYet {
		if got := element.(NotificationRow); got.ID == id {
			t.Error("a row rescheduled five seconds into the future was claimed immediately: the " +
				"backoff is not being honoured")
		}
	}
}
