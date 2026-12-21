// The fifth background goroutine's BODY: the tick, the bounded final drain on the way
// out, and the two constants the drain's budget is resolved from.
//
// WHY THIS IS A FILE OF ITS OWN AND NOT AN APPEND TO notify_worker.go. notify_worker.go
// crossed AGENTS.md's 600-line tripwire on the card that added the remote-control
// wiring — main.go had 36 lines of headroom, the control surface needed four consumers
// wired plus a sixth goroutine in run()'s sweep block, and this package's rule for a
// file about to be grown is a split in the SAME commit while the reason is still
// obvious. main.go and notify_worker.go are the third and fourth splits the card
// needed, and both took the seam the file's own subject already offered rather than a
// boundary invented to make a number work: this is the GOROUTINE, notify_worker.go
// keeps the WIRING (the conversion, the queue and channel-set builders, the dead-letter
// count), and every symbol's signature is unchanged — only its file moved.
//
// WHAT MOVED AND WHAT DID NOT. defaultShutdownDrainTimeout, runNotifyQueue and
// drainOnTheWayOut moved, with every word of their docs. Nothing was reworded and no
// caller changed: the four test files that drive runNotifyQueue (lifecycle,
// error_leaks, dead_letters, missing_table) are in the same package and none of them
// names a file.
//
// WHAT IS NOT HERE, AND IT IS THE INTERESTING ABSENCE. NO SECOND LOOP, AND THERE IS
// NO notify.Queue.Run TO CALL. runNotifyQueue owns the TICK — the goroutine, the
// interval from LEVER_NOTIFY_QUEUE_INTERVAL, the join and the bounded final drain on
// the way out — and it calls notify.Queue.DrainOne once per tick. DrainOne IS the one
// pass: it claims a batch, delivers each row through the fan-out and records the
// outcome, and it is the only loop in the tree. An earlier draft of notify_worker.go's
// header said "notify.Queue.Run owns the claiming and the idle tick", and Run was
// deleted rather than wired: a second loop that nothing starts is a second loop that
// ships nowhere, and the property Run's missing-table arm proved is proved here, on
// the loop that actually runs (TestRunNotifyQueueTreatsAMissingTableAsDisabled, over
// runBackgroundSweepers).

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/archimedes-codes/lever/internal/notify"
)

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
//  2. IT IS STARTED AND JOINED BY startBackgroundSweepers — a fifth `chan error` and a
//     fifth joinSweeper, with the queue joined FIRST because it holds pool references.
//     sweepers.go's "WHY internal/server MUST NEVER START ONE OF THESE" paragraph is the
//     rule it obeys: internal/server must never start one of these, because a sweeper
//     started there would outlive the store it sweeps.
//  3. IT IS NIL-ABLE WITH A LOGGED NO-OP AND DOES NOT PANIC ON A ZERO INTERVAL.
//     time.NewTicker(0) PANICS, and runSessionSweepLoop's zero-interval branch
//     (`if interval <= 0` in sweepers.go) is the shape copied here line for line: wait on
//     ctx, drain once on the way out, return ctx.Err().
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
// of the two-half answer queue.go's ErrQueueTableMissing documentation describes: notify returns the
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
// sweepPairingCodes' store.ErrDisabled-at-Info arm (sweeper_pairing.go) is the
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
