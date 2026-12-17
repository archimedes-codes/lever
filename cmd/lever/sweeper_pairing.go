// THE PAIRING-CODE SWEEPER: the capability interface that names the method the
// background sweeper set needs, the typed-nil guard that converts a Store into it,
// and the loop that drives it.
//
// SPLIT OUT OF sweepers.go for the reason AGENTS.md gives for a split at all — "a file
// you are about to grow past ~600 lines is split in the same commit that grows it" —
// and for the seam the tree already uses: sweeper_claim.go is ONE limiter's eviction in
// a file named for it, and this is ONE sweeper of the SET in a file named for it. What
// stays in sweepers.go is the SET (backgroundSweepers), the function that starts it
// (startBackgroundSweepers) and the session sweeper, whose shape this file's
// loop copies line for line. The JOINS are no longer there either: they moved into
// sweepers_join.go together with the group they perform, which is the second half of the
// same seam.
//
// WHY THE PAIRING HALF AND NOT THE SESSION HALF. The two are the same shape seen from two
// tables and the comment on sweepPairingCodes says so rather than pretending otherwise, so
// either would have been a valid seam; the pairing block is the one with the typed-nil
// conversion attached to it, which is a subject in its own right (pairingSweeperFor's
// comment argues at length for it) and the one whose test file — sweeper_pairing_test.go —
// was already named for it.
//
// THE TESTS MOVED WITH THE PRODUCTION CODE THE WAY sweeper_claim.go's did: the pairing
// sweeper's tests are in sweeper_pairing_test.go, which keeps its name and its subject.
package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/archimedes-codes/lever/internal/store"
)

// pairingSweeper is the capability runBackgroundSweepers needs in order to own
// a pairing-code sweep: the METHOD, not a concrete type, the same move
// sessionSweeper makes for the session sweep. *store.PG satisfies it
// structurally, so cmd/lever needs no adapter and no type assertion beyond the
// one buildPairing already performs.
type pairingSweeper interface {
	// DeleteExpiredPairingCodes deletes lapsed, unclaimed pairing codes and
	// reports how many went.
	DeleteExpiredPairingCodes(ctx context.Context, now time.Time) (int, error)
}

// pairingSweeperFor converts a store.Store into the pairingSweeper capability
// run()'s background sweepers need, or nil when the store has no pairing sweep.
//
// WHY A FUNCTION RATHER THAN THE TYPE ASSERTION INLINED IN run. Two reasons, and
// the first is the one that matters:
//
//   - It is TESTABLE. The assertion it replaces was unreachable by every test in
//     cmd/lever: TestRunPairingSweeperWithoutAStoreIsANoOp passes a literal nil
//     INTERFACE, which never exercises a conversion, and every unit test that
//     drives run() uses a config with no DatabaseURL, so a.store is a
//     *store.Disabled and the assertion's success path never ran. Neutralising the
//     assertion left the whole cmd/lever suite green. As a named function with a
//     type in its signature, both halves of the conversion are one call away from
//     a test: TestThePairingSweeperTypedNilGuardKeepsADisabledStoreOutOfThe-
//     Interface asserts a *store.Disabled yields nil and a *store.PG does not.
//   - run() already does the identical thing one line above for sessionService,
//     and a comment on that line did not mention the duplication. One helper for
//     the store side removes it.
//
// WHAT THE NIL MEANS, and why it is not defensive noise: the conversion is the
// no-database case. store.Open returns a *store.Disabled exactly when
// LEVER_DATABASE_URL is unset, and a Disabled has no pairing sweep at all — the
// method is on *PG and not on the Store interface, so there is nothing to adapt.
// Assigning that nil *store.PG straight into an interface field would make the
// field NON-nil while holding a nil pointer, and runBackgroundSweepers would start
// a goroutine to sweep it.
//
// The guard is DEFENSIVE rather than load-bearing today, for the reason run's own
// comment gives: store.Open is the only constructor of a Store in the tree, and a
// *PG it returns always has a pool. This function exists so the conversion is
// checkable now, before a second Store implementation makes it matter.
func pairingSweeperFor(st store.Store) pairingSweeper {
	if st == nil {
		// A nil Store has no sweep. Reachable only from a caller that skipped
		// store.Open, which main never does — but the alternative is handing
		// runBackgroundSweepers an interface holding a nil pointer, which is the
		// exact shape this conversion exists to prevent.
		return nil
	}
	pg, ok := st.(*store.PG)
	if !ok {
		return nil
	}
	return pg
}

// sweepPairingCodes performs one pairing sweep and logs the outcome. It is
// sweepSessions line for line, quirks included and deliberately so — the two
// sweeps have the same subject seen from two tables, and a reader who has
// learned one should not have to re-learn the other:
//
//   - a context derived from the caller's rather than a fresh one, and not
//     cancellable by it, so a sweep already in flight at shutdown is
//     deliberately NOT cancelled. Half a DELETE is the worst outcome available
//     here: the statement is atomic, so the choice is really "finish or never",
//     and finishing is the one that leaves the table bounded. That guarantee is
//     CONDITIONAL, though — WithoutCancel keeps a deadline, so it holds only
//     while the caller's context has none, which is true of run's
//     signal.NotifyContext and not a property of the expression. sweepSessions
//     states the condition; this function inherits it.
//   - a failure logged at Error rather than returned, because the sweeper's job
//     is to keep running and one failed sweep is not a reason to stop deleting.
//   - a non-zero count logged at Debug, and nothing at all when the count is
//     zero.
//
// What the two share beyond the shape is the secret policy: the only value in
// either record is the COUNT. No pairing code, no code hash and no row content
// reaches a log line, which is also true of the store method — its statement
// binds nothing, so there is no credential anywhere near the error text.
//
// See sweepSessions for what the context parameter is and why the sweep does not
// run under it directly.
func sweepPairingCodes(ctx context.Context, logger *slog.Logger, sweeper pairingSweeper, now time.Time) {
	// Without cancel, deliberately: ctx is runPairingSweeperLoop's, cancelled at
	// exactly the moment the shutdown arm runs this, so the sweep in flight at
	// shutdown finishes rather than being aborted mid-statement.
	deleted, err := sweeper.DeleteExpiredPairingCodes(context.WithoutCancel(ctx), now)
	if err != nil {
		// ErrDisabled is a CONFIGURATION, not a fault, and telling the two apart is
		// the whole reason this arm exists. sweepSessions' analogue is a nil service
		// checked once at the top of runSessionSweeper and reported at Info; this
		// sweep has no such entry point — runBackgroundSweepers starts it and nothing
		// else — so the same fact has to be recognised where it surfaces.
		//
		// WHY AN INFO LINE RATHER THAN LEAVING IT AT ERROR: an Error per tick is an
		// alert that says nothing actionable. A deployment that reached this state
		// needs "your pairing sweeper cannot run, here is the variable" once and
		// does not need it every 24 hours (the default cadence) forever, mixed in
		// with the errors that mean the table is growing.
		//
		// Logged PER SWEEP rather than once per process on purpose. A once-per-process
		// latch needs mutable state on this function, and a latched record is the
		// worse failure: it goes stale on a restart, so the one time an operator
		// looks at a freshly booted process the line is missing. Every level of
		// deduplication on a log line trades a missing line for a stale one, and a
		// missing diagnostic is the one that gets a card written about it.
		//
		// UNREACHABLE FROM PRODUCTION TODAY, stated so nobody reads this as a live
		// path: pairingSweeperFor only ever yields a *store.PG that store.Open built
		// from a configured URL, and that pool is non-nil by construction — see
		// main.go's note on the guard. It becomes reachable the day a second Store
		// implementation or a pool-less *PG appears, and this is the arm that should
		// be waiting for it.
		if errors.Is(err, store.ErrDisabled) {
			logger.Info("pairing sweeper: not sweeping (no database is configured)")
			return
		}
		// The error carries the store's text, which names a table. It is logged,
		// never rendered, and no code or hash is anywhere near it.
		logger.Error("pairing sweeper: sweep failed", "error", err)
		return
	}
	if deleted > 0 {
		logger.Debug("pairing sweeper: deleted lapsed pairing codes", "deleted", deleted)
	}
}

// runPairingSweeperLoop is the ticker runBackgroundSweepers' pairing goroutine
// runs. It is runSessionSweepLoop copied line for line, including the zero-interval
// branch's reason for existing: time.NewTicker(0) PANICS, so a hand-built Config
// with a zero interval must wait on ctx instead of constructing a ticker. That
// branch sweeps once on the way out and returns ctx.Err(), which is the same
// contract ratelimit.Memory.Run holds and the same contract the session loop holds.
func runPairingSweeperLoop(ctx context.Context, logger *slog.Logger, sweeper pairingSweeper, interval time.Duration) error {
	if interval <= 0 {
		<-ctx.Done()
		sweepPairingCodes(ctx, logger, sweeper, time.Now())
		return ctx.Err()
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			sweepPairingCodes(ctx, logger, sweeper, time.Now())
			return ctx.Err()
		case tick := <-ticker.C:
			sweepPairingCodes(ctx, logger, sweeper, tick)
		}
	}
}
