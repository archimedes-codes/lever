package store

import (
	"context"
	"fmt"
	"time"
)

// The notification queue's CLAIM and its REQUEUE: the two statements that move a row
// rather than finish it, the two methods that own them, and the one number the schema's
// attempt cap defaults to.
//
// WHY THE SUBJECT IS SPLIT ACROSS TWO FILES, and it is AGENTS.md's tripwire doing its
// job rather than a style preference. This file crossed 600 lines the moment the claim
// grew its second predicate arm and the reschedule grew its `status = 'pending'`, and
// the rule is that a file about to cross is split in the same commit that grows it,
// "while the reason for it is still obvious". The seam taken here is the one the file's
// own header argues for — interface the seam, then split along it:
//
//	store_notify_queue.go        the STATEMENT that takes work and the statement that
//                              gives it back (claim, reschedule), plus the attempt cap
//	store_notify_queue_rows.go   the ROW's shape, the ENQUEUE, and the three statements
//                              that take a row OUT of the queue (complete, park, purge)
//
// Both are package-private, so nothing about the methods' signatures or their
// caller's view of them changes, and each file reads in one pass.
//
// THE PACKAGE DOC IS ON store_notify_queue_rows.go AND THAT IS NOT AN ODDITY: Go
// allows exactly one doc comment per package and `go doc` prints whichever file the
// tooling picks, so the package's own argument — why the methods are on *PG rather
// than on the Store interface, why the row carries no address, why the seam across
// internal/notify is `any` and must not be typed — sits at the top of the file that
// holds the row and the statements a reader meets first. This file's doc is about
// THIS file's statements and the number the schema's cap defaults to.

// QueueMaxAttempts is the total provider-send budget per row, first send included.
// It caps `send_attempts`, not the claim counter `attempts`.
//
// IT IS UNEXPORTED AND NOT EXPORTED, and the reason is a caller that does not exist:
// this constant's doc used to say "the one caller that needs it is in cmd/lever", and
// `grep -rn "store.QueueMaxAttempts"` outside a test file returns NOTHING. What
// cmd/lever reads is notify.QueueMaxAttempts, the queue's own copy, so there were two
// exported constants, the same value, no connection between them and a justification
// for one of them that was false.
//
// THE MIGRATION'S DEFAULT IS THE SINGLE SPELLING. 0009_notification_queue.sql carries
// `max_attempts integer NOT NULL DEFAULT 8`, nothing in the Go tree writes that column
// (enqueueNotificationSQL deliberately names no defaulted column), and no statement
// ever COMPARES against it — the cap is a decision the worker makes in Go, comparing
// it with the durable `send_attempts` provider-send count, never the attempt count
// the claim returns, so the number that governs behaviour is notify.QueueMaxAttempts
// and this one exists only to say what the column defaults to for a row nobody has
// claimed yet. TestQueueMaxAttemptsMatchesTheMigrationDefault in
// store_notify_queue_test.go reads both and pins the two together.
//
// IT IS EIGHT AND NOT THREE, and the difference is the card's whole subject.
// Three is internal/notify's RETRY budget — retry.go's RetryAttempts — chosen so
// its worst case, 2.25 s of pausing, stays "inside any handler budget". A queue has
// no handler to budget against, and the three channels it exists for each document a
// wait LONGER than that budget: Slack's own example is `Retry-After: 30`, Discord's
// documented example is 65 s, and Pushover's floor after a 5xx is 5 s. The
// per-row provider-send cap IS the retry budget here, the same thing SQS's
// maxReceiveCount is — an extra token bucket would bound a load that cannot occur at
// single-digit notifications per hour.
//
// IT IS A CONSTANT AND NOT A LEVER_ VARIABLE, on the ground notify's own
// sendTimeout states: nothing branches on the value, so a knob would buy
// configurability for a number no decision reads, at the cost of a variable's seven
// registration points. A WORKER TICK INTERVAL is the one queue number that would earn
// a knob, because both existing sweepers read theirs from config — that is a
// sweeper card's decision, not this file's.
const queueMaxAttempts = 8

// claimNotificationsSQL takes up to $1 DUE rows, leases them for $2, and returns
// them. It is the one statement in the tree that uses `SKIP LOCKED`, and the
// scoping of that ban is 0009's section 6.
//
// THE PREDICATE IS TWO ARMS AND NOT ONE, and the second arm is what makes the lease a
// lease rather than a lock nobody reads:
//
//	(status = 'pending' AND not_before <= now())
//	OR (status = 'sending' AND locked_until IS NOT NULL AND locked_until < now())
//
// The first arm is the queue: a row that is due. The SECOND is the recovery of a row a
// worker claimed and never finished — a crash between this statement and the terminal
// one leaves the row at `sending` with a lease, and without the second arm that row is
// unreachable forever, because the only statement that moves a row out of `sending`
// without finalising it is rescheduleNotificationSQL below and a dead worker does not
// run one. `locked_until` is written by three statements in this package and this is
// its only reader in the tree, which is what earns notification_queue_lease_idx an
// index: 0009's section 5's standing rule is "add one when a query needs it", and the
// query that needs it is here.
//
// A RECLAIMED ROW DOES NOT RESET ITS CLAIM FENCE. The UPDATE below increments
// `attempts` unconditionally, so a row whose first worker died is claimed at 2 and
// not at 1. That count is the stale-worker fence, not the provider budget: QueueNext
// rule 8 parks a failed send when the post-send `send_attempts` count reaches the
// provider cap, however many claims the row has consumed. The at-least-once flip
// still accepts the duplicate-send window; the claim fence prevents a stale worker
// from overwriting the newer claim.
//
// THE SHAPE IS A CTE AND NOT A SCALAR SUBQUERY, and the reason is 0009's section 7: a
// subquery carrying `FOR UPDATE` may be RE-EXECUTED PER OUTER ROW, so the outer
// UPDATE can affect MORE rows than the subquery's LIMIT — Tom Lane, on exactly this
// shape, "you're using FOR UPDATE on a table that's being modified concurrently
// (including by this query itself), and therefore the guarantee disappears." The CTE
// is evaluated once, the UPDATE joins against its frozen row set, and the batch
// bound is the LIMIT rather than a number the planner may re-derive.
//
// ORDER BY not_before, id AND NOT not_before ALONE. The `id` is the TIEBREAKER and a
// tiebreaker is what makes "the next due one" a TOTAL ORDER: two rows with the same
// `not_before` — which every row inserted in the same transaction has, because
// `not_before DEFAULT now()` is one timestamp for the whole statement — would
// otherwise be an arbitrary pick among ties. River's own claim is
// `ORDER BY priority, scheduled_at, id`.
//
// NO OFFSET. PostgreSQL warns that "rows skipped over by OFFSET will get locked", so
// a claim that paged with OFFSET would lock the rows it was trying to skip over —
// the opposite of what SKIP LOCKED is for. A queue's head changes under it, so
// pagination over it was never going to mean anything.
//
// THE LOCKS ARE RELEASED WHEN THIS STATEMENT ENDS, and that is the point of
// ClaimNotifications not taking a transaction: `FOR UPDATE SKIP LOCKED` in a bare
// statement under autocommit takes the row locks for the duration of the statement
// and releases them on commit, so the lease is the durability mechanism rather than
// the lock. Holding a transaction open across a SEND is the mistake this shape avoids
// — see the method's own doc for the arithmetic.
//
// `$2::interval` AND NOT A BARE `$2`: the parameter's type has to be inferable from
// somewhere, and `now() + $2` alone leaves PostgreSQL to guess between interval and
// time from context. The cast is the cast deviceSQL's placeholder numbering warns
// about in a different key — a statement whose types cannot be inferred fails with
// SQLSTATE 42P18, and only against a real database.
const claimNotificationsSQL = `WITH ctrl AS (
    SELECT paused_at
      FROM notification_queue_control
     WHERE id = 1
       FOR SHARE
),
next AS (
    SELECT id FROM notification_queue
     WHERE NOT EXISTS (
               SELECT 1 FROM ctrl WHERE paused_at IS NOT NULL
           )
       AND (
               (status = 'pending' AND not_before <= now())
            OR (status = 'sending' AND not_before <= now() AND locked_until IS NOT NULL AND locked_until < now())
           )
     ORDER BY not_before, id
     LIMIT $1
     FOR UPDATE SKIP LOCKED
)
UPDATE notification_queue AS q
   SET status = 'sending',
       locked_until = now() + $2::interval,
       attempts = q.attempts + 1
  FROM next
 WHERE q.id = next.id
RETURNING q.id, q.user_id, q.kind, q.attempts, q.send_attempts, q.infra_attempts`

// rescheduleNotificationSQL records one failed attempt, puts the row BACK IN THE
// QUEUE, and says when to try again.
//
// THE ROW GOES BACK TO `pending` AND THE LEASE IS CLEARED, and BOTH halves are what
// make a retry a retry rather than a delay. `status = 'pending'` is the half that
// matters most and its absence was the card's blocking bug: the claim at
// claimNotificationsSQL reads `WHERE (status = 'pending' AND not_before <= now()) OR
// (…locked_until < now())`, and a row left at `'sending'` with its lease cleared is a
// row the first arm cannot see and the second arm does not, because the second arm
// reads `locked_until < now()` and this statement has just set it to NULL. It is
// therefore unreachable by every statement in the tree — not claimable, not `sent`,
// not `dead`, invisible to PurgeNotifications and to the dead-letter count, which is
// to say orphaned forever and a notification silently dropped.
//
// `locked_until = NULL` is the other half and it is not optional either: a row left
// leased would be excluded by the first arm's `status` and would only come back
// through the SECOND arm, which is the crash-recovery path — a healthy worker's retry
// would wait out its own lease before being retried, and a retry that waits for the
// lease it just released is a retry with a floor nobody chose.
//
// `pending` IS ALSO THE ONLY STATUS THAT KEEPS 0009's SECOND CHECK SATISFIED. It is
// outside the terminal pair, so `finalized_at` stays NULL and the CHECK
// ((status IN ('sent','dead')) = (finalized_at IS NOT NULL)) holds by construction
// rather than by care. A reschedule that stamped `finalized_at` would be REJECTED by
// that CHECK, and correctly so — a row scheduled for a second attempt is not finished.
//
// `attempts` IS NOT IN THIS STATEMENT AND THAT IS DELIBERATE, worth restating here
// because 0009's section 8 used to map this method to "not_before, attempts,
// last_error_class" and the word `attempts` there was a lie about the SQL below. The
// CLAIM increments the counter (claimNotificationsSQL's `attempts = q.attempts + 1`)
// and it is the only statement that does; a second increment per attempt would
// double-count and park a notification at half its budget. The counter is a property
// of CLAIMS and not of outcomes, so this statement writes no attempt count at all —
// the claim fence below re-adds it as a WHERE predicate.
//
// `not_before` IS EVALUATED ON POSTGRESQL'S CLOCK (`now() + GREATEST($2::interval, interval '0')`).
// The caller supplies a delay duration (exponential backoff with jitter or provider
// Retry-After floor) rather than an application time.Time, so app-to-database clock
// skew can never place a durable wait in the past (ADR 0019).
//
// THE PLACEHOLDERS ARE $1, $2, $3, $4 AND THE NUMBERING IS CONTIGUOUS. pgx binds
// positional arguments by ORDER, so the i-th argument becomes $i whatever digits the
// text happens to use: a statement that skips a number asks PostgreSQL to type a
// parameter no caller supplies, and the server REJECTS the statement with SQLSTATE
// 42P18 ("could not determine data type of parameter $2"). This statement shipped as
// $1/$3/$4 — the numbering of a five-argument draft, kept after `attempts` was dropped
// from the SET list — so EVERY reschedule failed. The claim fence below re-adds the
// attempt count as a WHERE predicate, and the numbering is kept contiguous by putting
// it last rather than renumbering the SET list.
//
// THE POLICY RAN; ITS EFFECT DID NOT. QueueNext computes the retry decision in Go
// BEFORE this statement is reached, so QueueMaxAttempts, QueueBackoffBase, the full
// jitter and the Retry-After floor were all evaluated and unit-tested. What never
// happened is their effect on the row: the row stayed `sending` with its lease INTACT,
// so the claim's second arm re-claimed it when the lease expired — MEASURED, it comes
// back at attempts = 2 — and the computed backoff was never what decided that.
//
// The damage is therefore a lost attempt and a delay bounded by the lease, not a dropped
// notification, and the honest one-liner is "the retry policy decided a backoff that was
// then thrown away". Do not write the stronger version: "retry never happened" implies a
// loss this table does not have, and a comment that overstates a defect is the same
// mistake in the other direction — it trains the next reader to discount the ones that
// are real.
//
// Found by running the integration suite against a real PostgreSQL for the first time;
// no no-database test can see it, because a placeholder's arity is a property of the
// SERVER's parser and not of the string.
// TestStoreStatementsUseContiguousPlaceholders is the guard; it reads this package's Go
// source with go/parser, which is why it needs no database.
//
// `last_error_class` IS A CLASS AND NEVER err.Error(), and the citation is
// 0009's section 2 plus notifications_log_test.go's own reason: `url.Error.Error()`
// embeds the full request URL, and for Discord and Slack that URL IS the credential.
// errLogNotifyFailed already renders the type and none of the text for a journal
// line; this column is the same rule at rest.
//
// THE PLACEHOLDERS ARE $1, $2, $3, $4 AND THE NUMBERING IS CONTIGUOUS. pgx binds
// positional arguments by ORDER, so the i-th argument becomes $i whatever digits the
// text happens to use: a statement that skips a number asks PostgreSQL to type a
// parameter no caller supplies, and the server REJECTS the statement with SQLSTATE
// 42P18 ("could not determine data type of parameter $2"). This statement shipped as
// $1/$3/$4 — the numbering of a five-argument draft, kept after `attempts` was dropped
// from the SET list — so EVERY reschedule failed. The claim fence below re-adds the
// attempt count as a WHERE predicate, and the numbering is kept contiguous by putting
// it last rather than renumbering the SET list.
//
// `AND attempts = $4` IS THE CLAIM FENCE, and it is the reason this statement
// takes the attempt count the claim returned. A row's lease can expire while a
// worker is still working it; a second worker then reclaims the row and the
// claim increments `attempts`. The first worker's late reschedule must then be
// a NO-OP rather than a clobber of the row the second worker now owns, and the
// fence is what makes that true in the database rather than in a check the
// caller could forget. Zero rows affected is the stale-outcome signal and it is
// NOT an error — the same mechanism completeNotificationSQL's doc gives.
const rescheduleNotificationSQL = `UPDATE notification_queue
     SET status = 'pending',
         not_before = now() + GREATEST($2::interval, interval '0'),
         last_error_class = $3,
         locked_until = NULL
   WHERE id = $1
     AND status = 'sending'
     AND attempts = $4`

// refreshNotificationLeaseSQL extends one claimed row's lease, and it is the
// statement that keeps a long sequential batch from sharing one expiring lease.
//
// THE PREDICATE IS THE SAME FENCE AS THE OUTCOME STATEMENTS, read from the other
// side. `status = 'sending'` says the row is still in the worker's hands, and
// `attempts = $3` says it is still the claim THIS worker took: a row whose lease
// expired and was reclaimed by another worker now carries a higher attempt count,
// and this statement matches zero rows. The bool the method returns is that zero
// rows answer, and it is the worker's cue to skip the send rather than deliver
// into a row another worker owns.
//
// NO `locked_until = NULL` AND NO TERMINAL STAMP: a refresh only moves the lease
// forward, and 0009's second CHECK ties the terminal statuses to `finalized_at`
// rather than to the lease, so a statement that stamped one would break the tie.
// The lease column is the only thing this statement writes.
//
// THE PLACEHOLDERS ARE $1, $2, $3 AND CONTIGUOUS, for the reason
// rescheduleNotificationSQL's doc gives: pgx binds by order, and a gap is
// SQLSTATE 42P18 on the server rather than anything a no-database test can see.
const refreshNotificationLeaseSQL = `UPDATE notification_queue
     SET locked_until = now() + $2::interval
   WHERE id = $1
     AND status = 'sending'
     AND attempts = $3`

// markSendAttemptedSQL authorizes one provider send for the claim that owns the
// row. send_attempts is the provider budget; attempts remains the claim fence.
const markSendAttemptedSQL = `UPDATE notification_queue SET send_attempts = send_attempts + 1 WHERE id = $1 AND status = 'sending' AND attempts = $2`

// rescheduleInfrastructureSQL returns a row to pending after a confirmed
// pre-send infrastructure failure. It records the infrastructure count and
// backoff without consuming the provider budget or parking the row.
const rescheduleInfrastructureSQL = `UPDATE notification_queue
     SET status = 'pending',
         not_before = now() + GREATEST($3::interval, interval '0'),
         infra_attempts = $4,
         last_error_class = $5,
         locked_until = NULL
   WHERE id = $1
     AND status = 'sending'
     AND attempts = $2`

// ClaimNotifications takes up to `limit` rows the queue owes — the DUE ones plus any
// whose lease has EXPIRED — leases each for `lease`, and returns them. An empty slice
// is a real answer — the queue is empty or everything due is already leased — and it
// is not an error.
//
// THE TWO ARMS OF THE PREDICATE ARE THE TWO WAYS A ROW IS WORKABLE, and both are
// needed. A `pending` row whose `not_before` has arrived is the queue; a `sending` row
// whose `locked_until` has PASSED is a row some other worker claimed and never
// finished, and this statement is the only reader `locked_until` has in the tree —
// which is what the lease index is for. Without the second arm a worker death between
// the claim and the terminal statement orphans the row permanently: it is not `pending`
// so nothing claims it, it is not terminal so PurgeNotifications never sees it and the
// dead-letter count never counts it, and the notification is gone with no line in any
// journal. See claimNotificationsSQL.
//
// WHY `SKIP LOCKED` IS RIGHT HERE AND WHERE IT IS WRONG, and the full argument is
// 0009's section 6 because the ban it scopes lives in three test files that read as
// contradictions otherwise. In one line: store_pairing.go and store_settings.go both
// say "SKIP LOCKED is wrong (it would silently take a DIFFERENT row)" and both are
// right, because a claim of ONE KNOWN CODE and a CAS are both key-addressed; PostgreSQL
// itself sanctions the token for "a queue-like table"; and River draws the same line —
// `FOR UPDATE SKIP LOCKED` for JobGetAvailable, plain `FOR UPDATE` for JobCancel and
// JobDelete. The invariant that replaces the ban is that A ROW IS NEVER HANDED TO TWO
// WORKERS AT ONCE, and the second arm upholds it rather than weakening it: a row is
// only reclaimed once its lease has PASSED, which is the database's statement that
// nobody is working on it. Every other statement in this package names a row by id and
// carries no locking clause at all.
//
// THE CLAIM COMMITS BEFORE THE SEND, and the arithmetic is why this method takes no
// transaction and returns rows rather than holding a lock: MaxConns = 10 (store.go's
// poolConfig) and a 10 s send deadline (notify's sendTimeout) mean holding a claim
// transaction across a notifier's Data()+Close() pins 1 OF 10 CONNECTIONS per
// notification AND pins the xmin horizon behind it — ten concurrent sends would
// exhaust the pool, and PostgreSQL's own docs make the general point that "a
// long-lived transaction will tie up a Postgres backend while it's open, and will
// contribute to database bloat". The lease column is what survives a worker dying
// between the claim and the send, so no transaction has to stay open to notice.
//
// THE LEASE IS THE CALLER'S NUMBER AND NOT A CONSTANT HERE, because the right value
// depends on the send path's true worst case — which is NOT "one 10 s send": the
// fan-out is SEQUENTIAL over every configured channel, and the email channel carries
// notify.Retry, so one row's delivery can be 3×20 s of SMTP plus 2.25 s of pausing
// with three webhook channels behind it. notify.QueueLease is the number that covers
// that and queue_policy.go's doc carries the arithmetic; a lease below a live send is a
// duplicate generator. River's warning governs it: "Setting a value too low will
// result in more duplicate executions" — and a lease far above it means a crashed
// worker's row waits for the length of the lease before this statement's second arm
// will take it back.
//
// `statement_timeout` IS THE ONLY BOUND ON A STALLED QUERY HERE. store.go's poolConfig
// states that NONE OF ITS FOUR pool values bounds a slow query, and that the
// server-side `statement_timeout` (LEVER_DATABASE_TIMEOUT) is what does — so a worker
// that hangs is bounded by configuration rather than by anything in this file.
//
// THE RETURNED ROWS ARE `any` AND NOT []NotificationRow. The reason is on
// NotificationRow and it is not negotiable: Go matches signatures by type identity,
// and internal/notify may not import internal/store. cmd/lever's row-seam test is the
// pin that the two shapes agree.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) ClaimNotifications(ctx context.Context, limit int, lease time.Duration) ([]any, error) {
	if p.pool == nil {
		return nil, fmt.Errorf("store: claim notifications: %w", ErrDisabled)
	}
	if limit <= 0 {
		// Refused rather than passed through. `LIMIT 0` is a legal statement that
		// returns nothing, so a caller passing zero would get an empty slice and no
		// indication that its configuration was wrong — and a negative limit is a
		// SQL syntax error whose text names nothing about the cause.
		return nil, fmt.Errorf("store: claim notifications: limit must be positive, got %d", limit)
	}

	rows, err := p.pool.Query(ctx, claimNotificationsSQL, limit, lease)
	if err != nil {
		return nil, fmt.Errorf("store: claim notifications: %w", err)
	}
	defer rows.Close()

	// `any` per element, because the slice's element type is the seam — see the
	// type's doc. A typed slice would be the wrong type on the far side of it
	// however identical the fields are.
	claimed := []any{}
	for rows.Next() {
		var row NotificationRow
		if err := rows.Scan(&row.ID, &row.UserID, &row.Kind, &row.Attempts, &row.SendAttempts, &row.InfraAttempts); err != nil {
			return nil, fmt.Errorf("store: claim notifications: scan: %w", err)
		}
		claimed = append(claimed, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: claim notifications: iterate: %w", err)
	}
	return claimed, nil
}

// RescheduleNotification records one failed attempt and says when to try again: the
// row goes BACK TO `pending`, its `not_before` moves to notBefore, the failure's CLASS
// is recorded, and its lease is cleared.
//
// THE STATUS TRANSITION IS THE METHOD'S WHOLE POINT, and it is worth saying plainly
// because the method's name says "reschedule" and not "requeue". The row is `sending`
// while a worker holds it, and the claim reads `WHERE status = 'pending'`, so a
// reschedule that left the status alone produced a row no statement in the tree could
// reach again. This one writes `status = 'pending'`; see rescheduleNotificationSQL for
// the argument and for the two ways it can be got wrong.
//
// errorClass is a SMALL FIXED VOCABULARY — "timeout", "dns", "http_429", "validate",
// "config", and so on — and IT IS NEVER err.Error(). The citation is 0009's section 2
// and notifications_log_test.go's subject: `url.Error.Error()` embeds the full request
// URL, and for the two channels whose credentials travel in the URL that string IS the
// secret. errLogNotifyFailed renders an error's TYPE and none of its text for a journal
// line; this column is the same rule at rest, and the column is the operator's only
// diagnostic on a parked row.
//
// delay is evaluated against PostgreSQL's own now() clock (clamped at >= 0) so
// application-to-database clock skew cannot place a durable wait in the past.
//
// attempts is the count the CLAIM returned, and it is the fence: the statement's
// `AND attempts = $4` matches only while the row is still this worker's claim. A
// worker whose lease expired and whose row was reclaimed at a higher count writes
// zero rows, which is a stale-outcome no-op rather than an error.
//
// Zero rows affected means the row was not `sending` at this attempt count, and it
// is not an error, for the reason CompleteNotification's doc gives.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) RescheduleNotification(ctx context.Context, id string, attempts int, delay time.Duration, errorClass string) error {
	if p.pool == nil {
		return fmt.Errorf("store: reschedule notification: %w", ErrDisabled)
	}

	if _, err := p.pool.Exec(ctx, rescheduleNotificationSQL, id, delay, errorClass, attempts); err != nil {
		return fmt.Errorf("store: reschedule notification %s: %w", id, err)
	}
	return nil
}

// RefreshNotificationLease extends one claimed row's lease to now() + lease, and
// reports whether the row is still THIS worker's claim.
//
// THE BOOL IS THE FENCE'S ANSWER, and it is why the method returns (bool, error)
// rather than only an error. The statement's `AND status = 'sending' AND
// attempts = $3` matches only while the row is still `sending` at the attempt
// count this worker claimed. Zero rows affected means the claim was lost — the
// lease expired, another worker reclaimed the row and the claim incremented
// `attempts`, or the row reached a terminal state — and the worker must skip the
// send rather than deliver into a row it no longer owns. That is the difference
// between (false, nil), which is a fact about the row, and an error, which is the
// store failing to answer at all and leaves the row for lease recovery.
//
// NO TRANSACTION IS HELD ACROSS THE SEND: the refresh is its own committed
// statement, exactly like the claim, so the pool is never pinned by a worker
// that is mid-network-send. See ClaimNotifications' doc for the arithmetic.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) RefreshNotificationLease(ctx context.Context, id string, attempts int, lease time.Duration) (bool, error) {
	if p.pool == nil {
		return false, fmt.Errorf("store: refresh notification lease: %w", ErrDisabled)
	}

	tag, err := p.pool.Exec(ctx, refreshNotificationLeaseSQL, id, lease, attempts)
	if err != nil {
		return false, fmt.Errorf("store: refresh notification lease %s: %w", id, err)
	}
	return tag.RowsAffected() > 0, nil
}

// MarkSendAttempted authorizes one provider send while the row is still this
// worker's claim. The boolean reports whether the fenced write changed a row.
func (p *PG) MarkSendAttempted(ctx context.Context, id string, attempts int) (bool, error) {
	if p.pool == nil {
		return false, fmt.Errorf("store: mark send attempted: %w", ErrDisabled)
	}

	tag, err := p.pool.Exec(ctx, markSendAttemptedSQL, id, attempts)
	if err != nil {
		return false, fmt.Errorf("store: mark send attempted %s: %w", id, err)
	}
	return tag.RowsAffected() > 0, nil
}

// RescheduleInfrastructure records a confirmed pre-send infrastructure failure
// and returns the row to pending with infrastructure backoff. Zero rows affected
// is a stale-outcome no-op, not an error.
func (p *PG) RescheduleInfrastructure(ctx context.Context, id string, attempts int, delay time.Duration, infraAttempts int, errorClass string) error {
	if p.pool == nil {
		return fmt.Errorf("store: reschedule infrastructure: %w", ErrDisabled)
	}

	if _, err := p.pool.Exec(ctx, rescheduleInfrastructureSQL, id, attempts, delay, infraAttempts, errorClass); err != nil {
		return fmt.Errorf("store: reschedule infrastructure %s: %w", id, err)
	}
	return nil
}
