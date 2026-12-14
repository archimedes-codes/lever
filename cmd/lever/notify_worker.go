// The fifth background goroutine: the notification queue's worker, and the wiring
// that decides whether one exists.
//
// WHY THIS FILE IS A FILE OF ITS OWN. main.go is the composition root and it is
// close to AGENTS.md's 600-line breakpoint, so the rule this file follows is the one
// notifications.go's header states: buildNotifier gains ONE call and every other new
// line lands here. notify_worker.go is that file — the conversion, the capability
// shape, the goroutine's body, and the two boot-time facts about the queue.
//
// WHAT IS NOT HERE, AND IT IS THE INTERESTING ABSENCE. NO SECOND LOOP, AND THERE IS
// NO notify.Queue.Run TO CALL. cmd/lever's runNotifyQueue owns the TICK — the
// goroutine, the interval from LEVER_NOTIFY_QUEUE_INTERVAL, the join and the bounded
// final drain on the way out — and it calls notify.Queue.DrainOne once per tick.
// DrainOne IS the one pass: it claims a batch, delivers each row through the fan-out
// and records the outcome, and it is the only loop in the tree. An earlier draft of
// this file said "notify.Queue.Run owns the claiming and the idle tick", and Run was
// deleted rather than wired: a second loop that nothing starts is a second loop that
// ships nowhere, and the property Run's missing-table arm proved is proved here, on
// the loop that actually runs (TestRunNotifyQueueTreatsAMissingTableAsDisabled, over
// runBackgroundSweepers).
//
// THE SIX STATEMENTS DrainOne REACHES THROUGH ARE NOT HERE EITHER. Two of them — the
// claim and the reschedule — live in internal/store/store_notify_queue.go and four in
// store_notify_queue_rows.go, split along that seam when the first file crossed
// AGENTS.md's 600-line tripwire.
//
// NO notifyQueue INTERFACE IS RE-DECLARED HERE EITHER. An earlier draft of this card
// did, and it duplicated notify.QueueStore — two interfaces for one seam. The seam is
// notify.QueueStore and notify.QueueAddress, *store.PG satisfies both structurally,
// and the compiler checks it at the one call to notify.NewQueue below.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/store"
)

// THE SEAM IS `any` ON BOTH SIDES, AND THE CHECK THAT THE TWO ROW SHAPES AGREE IS A
// TEST RATHER THAN A LITERAL — notifications_row_seam_test.go, in this package, the
// one that may name both. It reflects over store.NotificationRow and notify.QueueRow
// and pins the field NAME, the ORDER and the TYPE of each, and it fails when either
// side moves.
//
// WHAT WAS HERE INSTEAD, AND WHY IT IS GONE: a `var _ = func() store.NotificationRow
// { return store.NotificationRow{…} }`, whose own comment conceded the only thing it
// proved — "a struct is assignable to itself". It could not fail on any edit, so it
// was a comment wearing a declaration, and the review that found it was right that a
// check that cannot fail is worse than no check: it reads as coverage. The reflection
// loop above it is the real seam check and it has always been the real one.

// notifyQueueFor converts a store.Store into the *store.PG the notify.Queue needs, or
// nil when there is no database.
//
// WHY A FUNCTION AND NOT AN INLINED ASSERTION is pairingSweeperFor's argument verbatim
// (sweepers.go:163-176), and both halves of it apply unchanged:
//
//   - It is TESTABLE. The assertion this replaces was unreachable by every test in
//     cmd/lever, and neutralising it left the suite green. As a named function with a
//     type in its signature, both halves of the conversion are one call away from a
//     test: TestNotifyQueueForPinsTheTypedNilConversion asserts a *store.Disabled
//     yields nil and a *store.PG does not.
//   - run() already does the identical thing for the pairing sweeper one line away,
//     and a second inlined assertion would be a second place to get it wrong.
//
// WHAT THE NIL MEANS, and why it is not defensive noise: the conversion IS the
// no-database case. store.Open returns a *store.Disabled exactly when
// LEVER_DATABASE_URL is unset, and a Disabled has no queue at all — the six methods
// are on *PG and not on the Store interface. Assigning that nil *store.PG straight
// into an interface field would make the field NON-nil while holding a nil pointer,
// and runBackgroundSweepers would start a goroutine to drain a store that has no
// table.
//
// The guard is DEFENSIVE rather than load-bearing today, for the reason run's own
// comment gives about pairingSweeperFor: store.Open is the only constructor of a
// Store in the tree. It exists so the conversion is checkable now.
func notifyQueueFor(st store.Store) *store.PG {
	if st == nil {
		return nil
	}
	pg, ok := st.(*store.PG)
	if !ok {
		return nil
	}
	return pg
}

// buildNotifyQueue is the ONE call main.go's buildApp makes into this file, and it
// returns nil for the one cause that makes a queue impossible: no database.
//
// THE FIVE ARGUMENTS ARE *store.PG PASSED TWICE, and that is not a typo. notify's two
// seams are different interfaces over the same object: QueueStore is the five
// queue statements and QueueAddress is NotifyAddress, which resolves a row's recipient
// AT DELIVERY rather than at submission (0009's section 2 — a `to` column would void
// the at-rest property for one column). *store.PG satisfies both structurally, so
// there is no adapter and there must not be one: the NotifierAddress precedent in
// notifications.go argues the same case for the same store.
//
// THE PROSE IS notify.Prose{}, the empty struct that holds the only two fixed
// subject/body pairs in the tree, and inner is the fan-out over every configured
// channel — which on a deployment with no channel configured is a fan-out whose Send
// parks the row rather than pretending it was delivered.
//
// THE CLAIM COMMITS BEFORE THE SEND AND THAT IS NOT THIS FILE'S PROPERTY TO ENFORCE.
// ClaimNotifications is its own committed transaction, so DrainOne sends with NO
// transaction open; store.go's MaxConns of 10 against notify's 10 s send bound would
// otherwise make a held claim a pinned connection per notification. store_notify_queue.go
// (the claim) and queue_loop.go (DrainOne, which sends after the claim has committed)
// are the two files that enforce it, and the comment is recorded here because this is
// the file that wires them together.
func buildNotifyQueue(pg *store.PG, logger *slog.Logger, channels []notify.Notifier) *notify.Queue {
	if pg == nil {
		// The no-database case, and it is NOT logged here: store.Open has already
		// warned at Warn level that LEVER_DATABASE_URL is unset, and a second line
		// would be the same fact twice — the reason buildPairing's and
		// buildNotifierAddress's nil is silent too.
		return nil
	}
	return notify.NewQueue(pg, pg, notify.Prose{}, notify.NewFanout(logger, channels...), logger)
}

// buildNotifyChannels is the fan-out's channel set, and it is ONE call into
// internal/notify rather than a second spelling of the credential check.
//
// The order and the omission rule live in ChannelConfig.Channels; what this function
// adds is the log line an operator needs at boot — WHICH channels are on — and
// nothing else. It is called from buildNotifier rather than from buildApp so that the
// probe and the queue are built from the same configuration in the same pass, and so
// main.go's edit is one line rather than two.
func buildNotifyChannels(cfg *config.Config, logger *slog.Logger) []notify.Notifier {
	channels := notify.ChannelChannels(*cfg, logger)
	if len(channels) == 0 {
		// The no-channel deployment is NOT LOGGED HERE, and the silence is load-bearing:
		// buildNotifier's empty-set branch writes the same fact one layer up, at Warn —
		// "you configured nothing and notifications will not be sent" is a Warn's worth of
		// severity, and TWO lines for ONE fact at two levels is the class of defect
		// notify_worker.go's missing-table arm argues against at length ("an operator in
		// front of TWO lines for one fact"). So this function logs only the positive case
		// it exists for, and the empty-set fact is buildNotifier's alone.
		return nil
	}
	logger.Info("notifications: channels configured", "count", len(channels))
	return channels
}

// defaultShutdownDrainTimeout is the ceiling the final drain works inside when the
// Config carries no usable one, and it MATCHES server.go's defaultShutdownTimeout
// (10 s) and config.Load's default for LEVER_SHUTDOWN_TIMEOUT.
//
// It is a fallback and not a second source: run()'s call site passes
// cfg.ShutdownTimeout, and config.Load REJECTS a non-positive LEVER_SHUTDOWN_TIMEOUT,
// so a deployment never reaches this number. What reaches it is a hand-built Config in
// a test, and server.shutdownTimeout uses the same fallback shape for the same reason —
// a zero deadline would make the final drain return before it touched a single row,
// which is the unbounded-drain bug read from the other side.
const defaultShutdownDrainTimeout = 10 * time.Second

// runNotifyQueue is the fifth background goroutine's body: it ticks on interval and
// calls queue.DrainOne, and on ctx.Done() it performs ONE FINAL DRAIN and returns
// ctx.Err().
//
// THE FIVE RULES IT HAS TO SATISFY, each one a test in notify_worker_test.go:
//
//  1. IT BLOCKS UNTIL ctx IS DONE AND RETURNS ctx.Err(). That is ratelimit/sweep.go's
//     contract and it is what joinSweeper tolerates: joinSweeper accepts
//     context.Canceled and reports anything else, so a store failure that ended every
//     pass is a line in the journal rather than a silent goroutine.
//  2. IT IS STARTED AND JOINED BY runBackgroundSweepers — a fifth `chan error` and a
//     fifth joinSweeper, with the queue joined FIRST because it holds pool references.
//     sweepers.go:16-20 is the rule it obeys: internal/server must never start one of
//     these, because a sweeper started there would outlive the store it sweeps.
//  3. IT IS NIL-ABLE WITH A LOGGED NO-OP AND DOES NOT PANIC ON A ZERO INTERVAL.
//     time.NewTicker(0) PANICS, and runSessionSweepLoop's zero-interval branch
//     (sweepers.go:71-76) is the shape copied here line for line: wait on ctx, drain
//     once on the way out, return ctx.Err().
//  4. IT IS REACHED THROUGH notifyQueueFor, the named conversion above, so a nil
//     *store.PG can never become a non-nil interface holding a nil pointer.
//  5. IT DRAINS RATHER THAN DROPS, AND THE FINAL DRAIN IS BOUNDED BY
//     LEVER_SHUTDOWN_TIMEOUT — the same number the graceful-shutdown path reads.
//     context.WithoutCancel ALONE IS NOT A BOUND: run's context is a bare
//     signal.NotifyContext with no deadline, so WithoutCancel leaves the drain with
//     nothing to select on, and deliver's pause can sleep up to QueueBackoffCap
//     (15 MINUTES) per row against a batch of QueueBatchLimit (20). The measured
//     worst case was 15.9 s for ONE row against a 10 s budget, after which systemd
//     SIGKILLs mid-drain — which is the loss the drain exists to prevent. So
//     drainOnTheWayOut wraps WithoutCancel in a deadline and both the send and the
//     pause inherit it, which means a row that cannot finish is RESCHEDULED with a
//     not_before rather than slept on: the next process picks it up, which is
//     exactly what the claim's expired-lease arm and the reschedule's
//     `status = 'pending'` are for.
//
// THE MISSING-TABLE ARM IS THE ONE ARM THIS FILE OWNS, AND IT IS AN INFO LINE RATHER
// THAN AN ERROR. run() never calls migrations.Up (main.go does, only under -migrate),
// so a deployment can boot against a schema with no notification_queue table, and the
// worker must treat that as DISABLED rather than crash-looping a process whose database
// is simply behind. The detection is internal/notify's — DrainOne's first claim reads
// SQLSTATE 42P01 and returns notify.ErrQueueTableMissing — and this is the other half
// of the two-half answer queue.go's sentinel doc describes: notify returns the
// sentinel, cmd/lever logs it at Info and stays quiet.
//
// THE ARM RETURNS NIL, AND THE REASON IS joinSweeper RATHER THAN TASTE. joinSweeper
// logs ERROR for anything that is not context.Canceled, so an error returned here put
// an operator in front of TWO lines for one fact — the INFO line above and an ERROR
// line saying the sweeper stopped before shutdown. The worker has already said what
// an operator needs (the table is missing, the fix is `lever -migrate up`), there is
// nothing to retry, and the process keeps serving, so the goroutine ends cleanly and
// the journal carries exactly one line. Two tests assert it and they are not
// duplicates: TestRunBackgroundSweepersTreatsAMissingTableAsDisabled drives the layer
// that ACTUALLY JOINS, which is the layer the old test could not see, and
// TestRunNotifyQueueTreatsAMissingTableAsDisabled pins the goroutine's own NIL return,
// which is the value that keeps joinSweeper quiet.
//
// sweepPairingCodes' store.ErrDisabled-at-Info arm (sweepers.go:262-265) is the
// precedent for the LEVEL, and its argument for logging PER PASS rather than once per
// process is the one that decides the shape here too — except that this worker does
// not re-log per tick, because the sentinel STOPS the worker rather than returning it
// to the loop. So the line is printed once, at the exit, and the goroutine ends:
// polling a table that does not exist would log the same line forever, and the
// operator's fix is to run the migration, not to wait.
//
// shutdownTimeout is the ceiling the final drain works inside, from
// cfg.ShutdownTimeout (LEVER_SHUTDOWN_TIMEOUT) and the same number server.go's
// graceful-shutdown path reads. A non-positive one — a hand-built Config, which
// config.Load never produces — falls back to defaultShutdownDrainTimeout, the same
// fallback shape server.shutdownTimeout uses for the same reason.
func runNotifyQueue(ctx context.Context, logger *slog.Logger, queue *notify.Queue,
	interval time.Duration, shutdownTimeout time.Duration) error {
	if logger == nil {
		logger = slog.Default()
	}
	if queue == nil {
		// The no-database case, and it is a logged no-op rather than a silent return:
		// "the queue is not running" is a fact an operator has to be able to see, and
		// runSessionSweeper's nil-service arm is the same line for the same reason.
		//
		// THE NIL CHECK SITS ABOVE THE LOGGER DEFAULT AND NOT BELOW IT, and the order is
		// not cosmetic: runSessionSweeper dereferences `logger` in this arm before it
		// could default one, so a nil logger here is a nil-pointer dereference in the
		// no-database boot path — the one path this function exists to keep alive.
		logger.Info("notify queue: not started (no database is configured)")
		return nil
	}

	if shutdownTimeout <= 0 {
		// The hand-built-Config fallback, and it is server.shutdownTimeout's shape
		// for the same reason: config.Load rejects a non-positive
		// LEVER_SHUTDOWN_TIMEOUT, so this arm is the belt to that braces' braces —
		// and a zero deadline would make the final drain return before it touched
		// a single row, which is the unbounded-drain bug read from the other side.
		shutdownTimeout = defaultShutdownDrainTimeout
	}

	if interval <= 0 {
		// time.NewTicker(0) PANICS, so a hand-built Config with a zero interval waits
		// on ctx instead of constructing one — runSessionSweepLoop's branch, copied
		// line for line, including the final drain. config.Load rejects a zero
		// LEVER_NOTIFY_QUEUE_INTERVAL, so this arm is the belt to that braces' braces.
		<-ctx.Done()
		return drainOnTheWayOut(ctx, logger, queue, shutdownTimeout)
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return drainOnTheWayOut(ctx, logger, queue, shutdownTimeout)
		case <-ticker.C:
			worked, err := queue.DrainOne(ctx)
			if err != nil {
				if errors.Is(err, notify.ErrQueueTableMissing) {
					// THE MISSING-TABLE ARM. The sentinel stops the worker rather than
					// returning it to the loop: the line is printed once, the goroutine
					// ends, and the process keeps serving. A crash-loop would take the
					// whole process down for a migration that has not run.
					logger.Info("notify queue: not draining — the notification queue table "+
						"is missing, run the migrations",
						"hint", "lever -migrate up")
					// NIL, AND NOT AN ERROR NAMING THE TABLE, because the only reader
					// of this return value is joinSweeper and it logs ERROR for anything
					// that is not context.Canceled. Returning an error here put an
					// operator in front of TWO lines for one fact. The INFO line above is
					// the whole of what an operator needs — the table is missing and the
					// fix is the migration — so the goroutine ends CLEANLY and the
					// journal carries exactly one line. runNotifyQueue is not the
					// process's exit status either way: nothing crashes, nothing is
					// retried, and the store is still serving every other route.
					//
					// ctx.Err() IS STILL RETURNED WHENEVER IT IS SET, and that is not
					// the same thing: a shutdown that cancels mid-pass is a
					// cancellation, which is what joinSweeper tolerates, and returning
					// it keeps rule 1 true rather than reporting a clean stop as a
					// failure.
					if ctx.Err() != nil {
						return ctx.Err()
					}
					return nil
				}
				// Anything else is a pass that failed. It is logged rather than returned
				// so the worker keeps going: the claim's lease expires and the next pass
				// re-claims the row, which is the at-least-once behaviour the owner
				// bought. Run logs the same fact for its own passes; this line is the
				// goroutine's, and joinSweeper reports anything that ends it early.
				// THE CONTEXT WENT AWAY MID-PASS, which is a SHUTDOWN and not a failure:
				// DrainOne returns the cancellation as its error, and logging it at Error
				// would print an alert on every clean restart. Returning here rather than
				// continuing is also what keeps rule 1 true — joinSweeper tolerates only
				// context.Canceled, and this path returns ctx.Err().
				if ctx.Err() != nil {
					// THE RETURN IS ctx.Err() AND NOT A SECOND DRAIN, and the second one
					// would hang rather than help: drainOnTheWayOut runs its pass under
					// context.WithoutCancel, which drops the cancellation, so a pass
					// started here is a pass that cannot be interrupted by the shutdown
					// that called it. The rows already claimed are the rows this arm is
					// about to lose — their lease expires and the next process re-claims
					// them, which is rule 5's at-least-once answer and not a loss.
					return ctx.Err()
				}
				// THE ERROR'S TYPE AND NONE OF ITS TEXT, because this error came out
				// of a database driver and pgconn.ConnectError.Error() prefixes
				// "failed to connect to `user=%s database=%s`" — a whole driver error
				// through a journal line writes the DB user and the database name.
				// errLogNotifyFailed in internal/server is the sibling discipline and
				// nothing is lost: the class is on the row, and the missing-table arm
				// above already branched on the SQLSTATE rather than on any text.
				logger.Error("notify queue: pass failed", "error", fmt.Errorf("notify: %T", err))
				continue
			}
			if worked > 0 {
				logger.Debug("notify queue: drained rows", "worked", worked)
			}
		}
	}
}

// drainOnTheWayOut performs the ONE final drain the shutdown arm owes, bounded by
// shutdownTimeout, and it returns the worker's own error so rule 1 holds on every
// exit path.
//
// THE CONTEXT IS THE CANCELLED ONE AND THE DRAIN STILL RUNS, which looks wrong and is
// the point: DrainOne checks ctx.Err() per row, so a drained-with-no-rows-left answer
// is what a shutdown at rest produces, and a claimed row is left claimed rather than
// parked — its lease expires and the next process re-claims it. That is rule 5, and
// the alternative (dropping the batch) is a notification lost rather than delayed.
//
// THE BOUND IS THE FIX FOR THE UNBOUNDED DRAIN, and the measurement that demanded it:
// WithoutCancel on run's signal context leaves the pass with NOTHING to select on,
// and deliver's pause can sleep up to notify.QueueBackoffCap — 15 MINUTES — per row
// against a batch of notify.QueueBatchLimit, 20. One row's worst case measured 15.9 s
// against a 10 s LEVER_SHUTDOWN_TIMEOUT, after which systemd SIGKILLs mid-drain,
// which is the loss the drain exists to prevent. So the deadline is wrapped AROUND
// WithoutCancel and both the send and the pause inherit it: a row that cannot finish
// inside the budget is rescheduled with a not_before rather than slept on, and the
// next process picks it up. That is the at-least-once answer the claim's
// expired-lease arm and the reschedule's `status = 'pending'` exist to make real.
func drainOnTheWayOut(ctx context.Context, logger *slog.Logger, queue *notify.Queue,
	shutdownTimeout time.Duration) error {
	// THE CANCELLATION IS DROPPED AND THE DEADLINE IS ADDED, and the two halves are
	// separate statements because they are separate facts. A pass started at shutdown
	// has rows claimed, and a pass handed an already-cancelled context returns before
	// it touches a single one — so WithoutCancel is what makes "drain, not drop" mean
	// anything on this path. WithoutCancel alone is NOT a bound: it keeps a deadline
	// its parent had, and run's parent has none.
	drainCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()

	drained, err := queue.DrainOne(drainCtx)
	if err != nil && !errors.Is(err, notify.ErrQueueTableMissing) && !errors.Is(err, context.Canceled) &&
		!errors.Is(err, context.DeadlineExceeded) {
		// Logged rather than returned: the caller is returning ctx.Err() regardless,
		// and joinSweeper tolerates only context.Canceled — a store error here would
		// otherwise be reported as "the worker stopped before shutdown", which is the
		// wrong diagnosis for a database that blinked on the way out.
		//
		// THE TYPE AND NOT THE TEXT, for the reason the pass-failed arm above gives:
		// this error came out of a driver, and a driver's wording can name a database
		// user. A context.DeadlineExceeded is NOT logged at all and is filtered above,
		// because "the drain ran out of its budget" is the expected answer when a row
		// wanted a long pause — it is rule 5 working, not a failure.
		logger.Error("notify queue: the final drain failed", "error", fmt.Errorf("notify: %T", err))
	}
	if drained > 0 {
		logger.Debug("notify queue: drained rows on the way out", "worked", drained)
	}
	return ctx.Err()
}

// deadLetterCountSQL is logDeadLetters' query, named because it is the ONE place this
// file's prose makes a claim that a compiler cannot check: 'dead' is
// 0009_notification_queue.sql's CHECK vocabulary, and a rename THERE is a compile-clean
// change HERE that silently reports zero. The const gives the predicate a name a test
// can point at (TestLogDeadLettersQueryPinsTheDeadPredicate in notify_worker_test.go);
// without it the string lives inline in a method body and no test can see it.
const deadLetterCountSQL = `SELECT count(*) FROM notification_queue WHERE status = 'dead'`

// logDeadLetters reads the parked-row count ONCE at boot and prints it beside
// logStartup's line.
//
// IT IS THE OPERATOR'S ONLY SIGNAL AND IT NEEDS NO METRICS. lever has none today (board
// card #15 is open), and the research's answer to "how does an operator see the dead
// letters" is two greppable lines rather than a UI: one ERROR line per parked row, which
// notify.Queue.park writes, and a fixed `dead_letters: N` in the boot line, which is
// this function. A second restart therefore tells an operator whether anything is
// waiting without a query and without a dashboard.
//
// THE QUERY IS cmd/lever's AND NOT internal/store's, and the reason is that a
// dead-letter INSPECTOR is a new statement on the store seam for a number one log line
// reads — 0009's section 6 names the absence deliberately ("a dead-letter INSPECTOR
// would be the reader for WHERE status = 'dead'"), and this is not that. The SQLSTATE
// arm is the same missing-table fact as the worker's: a deployment that has not run the
// migration gets a zero and a hint rather than a boot failure, because run() never
// applies migrations itself.
//
// IT IS ALSO THE ONE PLACE THIS FILE NAMES THE TABLE'S STATUS VOCABULARY, and that is
// recorded rather than hidden: 'dead' is 0009_notification_queue.sql's CHECK, and a
// rename there is a compile-clean change here that silently reports zero.
func logDeadLetters(ctx context.Context, logger *slog.Logger, pg *store.PG) {
	if pg == nil {
		// No database, no queue, no dead letters — and no line either, for the reason
		// buildNotifyQueue's nil is silent.
		return
	}
	if pg.Pool() == nil {
		// A *PG with no pool is not a state production reaches — store.Open is the only
		// constructor and pgxpool.NewWithConfig would already have failed on an unusable
		// config — but Pool() hands back the nil pointer rather than refusing, so the
		// guard is here rather than in a caller that cannot see it. Ping answers
		// store.ErrDisabled for exactly this case, and this is the same answer.
		logger.Info("notify queue: the dead-letter count is unavailable (no pool)")
		return
	}

	var count int
	err := pg.Pool().QueryRow(ctx, deadLetterCountSQL).Scan(&count)
	if err != nil {
		// The error can name a table and nothing else, and it is logged rather than
		// returned: a boot line missing a number is not a reason to refuse to serve.
		logger.Info("notify queue: the dead-letter count is unavailable", "error", err)
		return
	}

	logger.Info("notify queue: dead letters parked", "dead_letters", count)
}

// THERE IS NO SENTINEL IN THIS FILE FOR "THE QUEUE IS OFF", AND THE ABSENCE IS A
// DECISION rather than an omission: AGENTS.md wants a sentinel for a failure a caller
// branches on, and nothing branches on "the queue is switched off", because that state
// is represented by a nil *notify.Queue rather than by an error. The one sentinel this
// file branches on is notify.ErrQueueTableMissing, declared in the package that detects
// it — and the arm that branches on it returns NIL, because joinSweeper would turn any
// other return into a second ERROR line for a fact the INFO line above already told
// the operator once.
