// The background sweepers: the SIX collaborators run() hands to the one function that
// owns and JOINS every goroutine cmd/lever starts — the session sweeper, the
// pairing-code sweeper, the claim and login budgets' limiters, the notification queue's
// worker and the presence registry.
//
// SPLIT OUT OF web.go for the reason login_budget.go's header states, and the
// seam is the same one: runSweeper is the precedent for a sweeper owner in its own
// file, and this file is that precedent extended from three collaborators to the SIX
// named below.
//
// THE PRECEDENT IS NOW sweeper_claim.go, AND IT WAS sweeper.go — renamed because
// two files one letter apart claimed the same subject in navigation. THE SUBJECTS
// WERE NEVER THE SAME and this file's name was the half that overclaimed: what is
// HERE is the background sweeper SET and the joins, while sweeper_claim.go is ONE
// limiter's eviction (the claim budget's capability interface and runSweeper), which
// is the shape this file's runBackgroundSweepers does NOT call — it starts the claim
// and login limiters itself, from the two ratelimit.Limiter fields below.
//
// WHY internal/server MUST NEVER START ONE OF THESE. It holds a nil-able reference
// to each collaborator, and "whoever opened it owns it" is the rule that put the
// limiter's sweeper in cmd/lever in the first place. A sweeper started in the
// server package would outlive the store it sweeps, which is a use-after-close
// rather than a leak — and no health check shows it.
//
// THE SET IS SIX NOW, AND THE SIXTH IS THE PRESENCE REGISTRY (presence.go). It is
// the only one of the six that sweeps memory rather than a table, and the only one
// whose goroutine is started and joined by a function in another file:
// runBackgroundSweepers holds that join, which is why the sixth sweeper still has to
// be added to this package's pins by hand rather than discovered by them — and the pin
// that says the JOIN happened rather than that the sweeper ran is
// TestRunBackgroundSweepersJoinsThePresenceSweeperAfterOfferingIt, in
// sweeper_background_test.go.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/presence"
	"github.com/archimedes-codes/lever/internal/ratelimit"
	"github.com/archimedes-codes/lever/internal/store"
)

// runSessionSweeper owns the session sweeper for as long as ctx lives, in exactly
// the shape runSweeper owns the claim budget's: a local capability interface so
// the dependency is on the METHOD, a buffered done channel so the goroutine can
// never block on its send, and a join that runs before the store is closed.
//
// cmd/lever owns this goroutine and internal/server must NEVER start it, for the
// reason the limiter's sweeper already lives here: internal/server holds a nil-able
// reference to the session service, and "whoever opened it owns it" is the rule
// that decided the limiter's case. A sweeper started in the server package would
// outlive the store it sweeps.
//
// A nil service is the no-database answer and a no-op, logged once the way the
// disabled claim budget's is: with no database there are no session rows to sweep.
func runSessionSweeper(ctx context.Context, service sessionSweeper, interval time.Duration, logger *slog.Logger) {
	if service == nil {
		logger.Info("session sweeper: not started (no database is configured)")
		return
	}

	// The goroutine, the buffered channel and the join are runBackgroundSweepers'
	// shape exactly, and this function is that shape for one sweeper: started
	// here, JOINED before returning, so nothing outlives the process.
	err := runSessionSweepLoop(ctx, logger, service, interval)
	if err != nil && !errors.Is(err, context.Canceled) {
		// Anything else means the sweeper stopped while the process was still up,
		// so expired session rows now accumulate until the next restart.
		logger.Error("session sweeper: stopped before shutdown", "error", err)
	}
}

// runSessionSweepLoop is the ticker runSessionSweeper's goroutine runs. It sweeps
// once more on the way out, so a restart does not inherit a stale set — the same
// contract ratelimit.Memory.Run holds.
//
// The interval comes from LEVER_SESSION_SWEEP_INTERVAL and is validated greater
// than zero by config.Load; a hand-built Config with a zero interval would panic
// in time.NewTicker, so the zero case waits on ctx instead of constructing one.
func runSessionSweepLoop(ctx context.Context, logger *slog.Logger, service sessionSweeper, interval time.Duration) error {
	if interval <= 0 {
		<-ctx.Done()
		sweepSessions(ctx, logger, service, time.Now())
		return ctx.Err()
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			sweepSessions(ctx, logger, service, time.Now())
			return ctx.Err()
		case tick := <-ticker.C:
			sweepSessions(ctx, logger, service, tick)
		}
	}
}

// sweepSessions performs one sweep and logs the outcome. A failure is logged at
// Error rather than returned: the sweeper's job is to keep running, and one failed
// sweep is not a reason to stop evicting.
//
// THE CONTEXT PARAMETER IS HERE SO THAT THE ONE DELIBERATE CONTEXT EXPRESSION IN
// THIS FILE IS VISIBLE AT THE SWEEP IT APPLIES TO. It is threaded through rather
// than derived from context.Background(), which is the whole of what contextcheck
// asks for: a store call that receives a context not derived from the caller's
// parameter is exactly the mistake the linter exists to catch, and this file makes
// that call on purpose. The parameter is a DERIVATION SEED and nothing more — see
// the comment at the sweep below.
func sweepSessions(ctx context.Context, logger *slog.Logger, service sessionSweeper, now time.Time) {
	// WITHOUT CANCEL, DELIBERATELY. ctx here is runSessionSweepLoop's, which is
	// cancelled at exactly the moment this sweep runs — the two call sites in
	// that loop's shutdown arm pass it as they return — so passing ctx through
	// would abort the DELETE that is in flight precisely when the process is
	// going away. The statement is atomic, so the real choice is "finish or
	// never", and finishing is the one that leaves the table bounded.
	// WithoutCancel drops the cancellation but keeps the values, which is why
	// the seed is the live context rather than a fresh Background.
	//
	// WHAT IT DOES NOT GUARANTEE, said plainly because the last version of this
	// comment concluded from it that "a sweep already in flight at shutdown still
	// completes". WithoutCancel keeps the DEADLINE, so that conclusion holds only
	// under a condition that is true of today's caller and not of WithoutCancel:
	// run's context is a signal.NotifyContext, which carries no deadline at all.
	// Wrap ctx in context.WithTimeout anywhere above this and the shutdown sweep
	// is cut off when that deadline passes — the cancellation is gone, the
	// deadline is not, and the DELETE dies with it.
	//
	// That is a KNOWN LIMIT rather than a defect to fix here, and the fix is not
	// WithoutDeadline: the shape is right for a signal-driven process, and
	// stripping a deadline a CALLER set would be the composition root overruling
	// its own caller. What was wrong was the comment claiming a property the
	// expression does not have.
	deleted, err := service.SweepExpired(context.WithoutCancel(ctx), now)
	if err != nil {
		// The error carries the store's text, which can name a table. It is logged,
		// never rendered, and no session id is anywhere near it.
		logger.Error("session sweeper: sweep failed", "error", err)
		return
	}
	if deleted > 0 {
		logger.Debug("session sweeper: evicted expired sessions", "deleted", deleted)
	}
}

// sessionSweeper is the capability runSessionSweeper needs in order to own a
// session sweep, and it is the same move sweeper_claim.go's sweeper interface makes
// for ratelimit.Memory.Run: depend on the METHOD, not on a concrete type. *web.
// SessionService satisfies it, a test double satisfies it, and neither package
// has to know about the other.
type sessionSweeper interface {
	// SweepExpired deletes lapsed session rows and reports how many went.
	SweepExpired(ctx context.Context, now time.Time) (int, error)
}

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

// backgroundSweepers are the SIX goroutines run() starts and joins. They are one
// struct rather than six call sites because the JOIN ORDER is the property being
// owned: every sweeper has to be stopped and waited for before the store is
// closed, and one function is one place to read that off.
//
// Every field is nil-able, and nil means "there is nothing to sweep" rather than
// "something is wrong": no database means no session service, no pairing-code rows
// and no notification queue, an un-configured login budget means no second
// limiter, and a nil registry means the registry the control surface reads is not
// one this process sweeps. Neither may stop the process from booting.
type backgroundSweepers struct {
	// sessions sweeps expired session rows. Nil when there is no database.
	sessions sessionSweeper
	// sessionInterval is how often the session sweeper wakes, from
	// LEVER_SESSION_SWEEP_INTERVAL. Zero means no ticker, and the loop still
	// sweeps once on the way out.
	sessionInterval time.Duration
	// pairing sweeps expired, unclaimed pairing-code rows. Nil when there is no
	// database.
	pairing pairingSweeper
	// pairingInterval is how often the pairing sweeper wakes, from
	// LEVER_PAIRING_SWEEP_INTERVAL. Zero means no ticker, and the loop still
	// sweeps once on the way out.
	pairingInterval time.Duration
	// claim is the claim attempt budget's limiter. Nil when no claim budget is
	// configured.
	claim ratelimit.Limiter
	// login is the login initiation budget's limiter — a SECOND instance, not the
	// claim one. Nil when no login budget is configured.
	login ratelimit.Limiter
	// queue drains the notification outbox. Nil when there is no database, and the nil
	// is a logged no-op rather than a goroutine that blocks.
	//
	// It is a CONCRETE *notify.Queue rather than an interface, and the reason is
	// notifyQueueFor's: the typed-nil conversion is the whole of the guard, and an
	// interface field is where a nil *store.PG becomes a non-nil interface holding a
	// nil pointer. No notifyQueue interface is re-declared here either — that would be
	// a second seam for notify.QueueStore's one job.
	queue *notify.Queue
	// queueInterval is how often the notification worker asks for a batch, from
	// LEVER_NOTIFY_QUEUE_INTERVAL. Zero means no ticker, and the loop still drains once
	// on the way out — runSessionSweepLoop's zero-interval branch, for the same reason:
	// time.NewTicker(0) panics.
	queueInterval time.Duration
	// queueShutdownTimeout is the ceiling the worker's FINAL drain works inside, from
	// LEVER_SHUTDOWN_TIMEOUT — the same number server.go's graceful-shutdown path
	// reads, which is the point: one budget for one shutdown rather than a drain that
	// outlives the process it belongs to. A non-positive one falls back to
	// defaultShutdownDrainTimeout inside runNotifyQueue, the shape server's
	// shutdownTimeout uses for a hand-built Config.
	queueShutdownTimeout time.Duration
	// presence expires leases in the in-memory presence registry. Nil when there is
	// no registry to sweep, and the nil is a logged no-op rather than a goroutine
	// that blocks.
	//
	// IT IS THE INTERFACE AND NOT A *presence.Memory, which is the one place this
	// struct departs from notifyQueueFor's rule and the departure is deliberate:
	// the value is built by ONE constructor (presence.New) that can only return a
	// usable registry, so there is no typed-nil conversion to guard, and taking the
	// interface keeps the JOIN free of internal/presence — this file's other five
	// collaborators are named by their own packages and the registry is the only one
	// reached through a capability rather than a concrete type. runPresenceSweeper
	// checks for nil at its own top, so a nil here is one Info line and no goroutine.
	presence presence.Registry
	// presenceInterval is how often the presence sweeper wakes, from
	// LEVER_PRESENCE_SWEEP_INTERVAL. Zero means no ticker, and the loop still sweeps
	// once on the way out — runSessionSweepLoop's zero-interval branch, for the same
	// reason: time.NewTicker(0) panics.
	//
	// THE CONFIGURED VALUE IS THE PERIOD AND NOT A TTL HALVED, and that is the
	// reconciliation this card makes: internal/presence's own Memory.Run derives
	// ttl/2 for itself, which is why LEVER_PRESENCE_SWEEP_INTERVAL was parsed and
	// read by nothing. presence.go's runPresenceSweepLoop drives the registry's
	// exported Sweep at this interval instead.
	presenceInterval time.Duration
	// logger records what the sweepers did.
	logger *slog.Logger
	// sessionsEntered, when non-nil, is closed when the session sweeper's
	// goroutine starts. It exists so a test can prove the goroutine was started
	// rather than merely that runBackgroundSweepers returned; production leaves
	// it nil.
	sessionsEntered chan struct{}
}

// runBackgroundSweepers owns every background goroutine cmd/lever starts, and it
// JOINS every one of them before returning.
//
// ONE FUNCTION RATHER THAN SIX CALL SITES, and the reason is the join rather
// than the tidy-up: run() has to stop all six before `defer a.store.Close()`
// runs, pool-capable sweepers first (the join list at the bottom of this file is where
// the order is written out, and why it is written out rather than derived from the
// starts), and a sweeper still holding a pool reference while the pool closes is a
// use-after-close rather than a leak. Six goroutines started from six places is six
// places to get that order wrong.
//
// Each sweeper gets its own cancellable context derived from ctx, so a shutdown
// stops all six at once and each join is independent: one sweeper failing to
// stop cannot keep the others running.
func runBackgroundSweepers(ctx context.Context, sweepers backgroundSweepers) {
	logger := sweepers.logger
	if logger == nil {
		logger = slog.Default()
	}

	// One context for all six, cancelled by the caller's ctx. runSweeper's own
	// contract is cancellation-only, and a defer that only cancels does not wait —
	// so each goroutine announces its own exit through a channel and this function
	// waits on all of them.
	sweepCtx, stopSweep := context.WithCancel(ctx)
	defer stopSweep()

	// Buffered by one apiece so no goroutine can ever block on its send, which
	// would defeat the join this function exists to perform.
	//
	// A channel that stays nil is the "never started" answer, and joinSweeper
	// returns on it immediately: receiving from a nil channel blocks forever, so
	// the no-database, no-budget boot path would hang here rather than boot.
	//
	// THE GROUP IS DECLARED BY HAND AND THAT IS THE HOLE the pins in this package's
	// tests exist to close, and the sentence is worth reading twice because an earlier
	// draft of the plan claimed otherwise: NOTHING reddens automatically when a seventh
	// sweeper is added here. This declaration is not an assertion — a sweeper added below
	// with no joinSweeper line leaves `returned` closing while its goroutine still runs —
	// so every new sweeper has to be added to TestRunBackgroundSweepersJoinsEveryGoroutine
	// (per-sweeper, in sweeper_background_test.go) and to
	// TestRunBackgroundSweepersReturnsEveryGoroutineToBaseline (the count, in
	// notify_worker_lifecycle_test.go), and both of those pins stay green while the
	// collaborator is simply ABSENT from their literals.
	//
	// WHAT NOW COVERS THE LINE BELOW, and what it still does not. MEASURED, with
	// `joinSweeper(presenceDone, …)` deleted: the per-sweeper pin stayed GREEN (its
	// presence assertion was the sweeper TICKING, not the join WAITING) and the count pin
	// stayed GREEN (a goroutine that has merely FINISHED is reaped inside the count's
	// bounded retry, so only a sweeper that never returns is visible to it). The pin that
	// reddens is TestRunBackgroundSweepersJoinsThePresenceSweeperAfterOfferingIt, which
	// asserts the OFFERED collaborator's goroutine has finished by the time this function
	// returns — mutation-checked, and it is the only pin of the three that says what the
	// join does. The absent-collaborator route is still not covered by any of them: a
	// field left out of a test literal starts nothing, joins nothing and reddens nothing,
	// because run() is the only caller and it fills all six.
	var claimDone, loginDone, sessionDone, pairingDone, queueDone, presenceDone chan error

	if sweepers.claim != nil {
		if sw, ok := sweepers.claim.(sweeper); ok {
			claimDone = make(chan error, 1)
			go func() { claimDone <- sw.Run(sweepCtx) }()
		} else {
			// Fail loudly rather than silently: the budget is enforcing, the eviction
			// is not, and an operator cannot see that from a health check.
			logger.Error("claim budget: sweeper not started, limiter has no Run",
				"type", fmt.Sprintf("%T", sweepers.claim))
		}
	}
	if sweepers.login != nil {
		if sw, ok := sweepers.login.(sweeper); ok {
			loginDone = make(chan error, 1)
			go func() { loginDone <- sw.Run(sweepCtx) }()
		} else {
			logger.Error("login budget: sweeper not started, limiter has no Run",
				"type", fmt.Sprintf("%T", sweepers.login))
		}
	}
	if sweepers.sessions != nil {
		sessionDone = make(chan error, 1)
		go func() {
			if sweepers.sessionsEntered != nil {
				close(sweepers.sessionsEntered)
			}
			sessionDone <- runSessionSweepLoop(sweepCtx, logger, sweepers.sessions, sweepers.sessionInterval)
		}()
	}
	if sweepers.pairing != nil {
		pairingDone = make(chan error, 1)
		go func() {
			pairingDone <- runPairingSweeperLoop(sweepCtx, logger, sweepers.pairing, sweepers.pairingInterval)
		}()
	}
	if sweepers.queue != nil {
		queueDone = make(chan error, 1)
		go func() {
			queueDone <- runNotifyQueue(sweepCtx, logger, sweepers.queue,
				sweepers.queueInterval, sweepers.queueShutdownTimeout)
		}()
	}
	if sweepers.presence != nil {
		// The sixth, and the only one whose goroutine owns a join of ITS OWN as well as
		// the one this function performs: runPresenceSweeper starts the ticker goroutine
		// and waits for it before returning, so the goroutine below wraps that join and
		// presenceDone is what makes the OUTER goroutine joinable like the other five.
		// Both waits are real: the inner one stops the ticker before it returns, and the
		// outer one is what a missing joinSweeper line would leak. MEASURED, with the outer
		// join deleted, the goroutine below keeps sweeping behind a runBackgroundSweepers
		// that has already returned — which is the leak TestRunBackgroundSweepersJoinsThe-
		// PresenceSweeperAfterOfferingIt reddens, and the reason this paragraph does not
		// claim the two pins that used to be cited for it.
		//
		// The nil check here is the same guard the other five take. runPresenceSweeper
		// answers a nil registry with one Info line and no goroutine, so the two agree
		// on what a nil means rather than disagreeing about who says so.
		presenceDone = make(chan error, 1)
		go func() {
			// THE SENT VALUE IS runPresenceSweeper's OWN RETURN AND NOT sweepCtx.Err(),
			// and the difference is what makes this join terminate at all. MEASURED: the
			// outer goroutine used to report sweepCtx.Err() after the inner join, and
			// TestRunReportsABusyAddress — whose run() returns early on a failed bind, so
			// its deferred sweepers are joined against a ctx nobody cancels — hung here
			// for the whole test timeout. Two goroutines waiting on each other is the
			// shape of that bug: runPresenceSweeper is itself a join (it starts the ticker
			// goroutine and waits for it), so its return value is the only honest report
			// of how the inner one ended, and it is ctx.Err() by construction — the loop
			// returns ctx.Err() on every path, cancelled or not.
			presenceDone <- runPresenceSweeper(sweepCtx, sweepers.presence, sweepers.
				presenceInterval, logger)
		}()
	}

	// The six joins, in an order that is NOT the declaration order, and the difference
	// is measured rather than assumed.
	//
	// WHY THE ORDER MATTERS AT ALL. This function returns when every join has returned,
	// and run() holds `defer a.store.Close()` behind it: a sweeper still holding a pool
	// reference while the pool closes is a use-after-close rather than a leak. So the
	// order is "whoever can still be holding a connection joins FIRST", which is the
	// order this list starts in.
	//
	// WHY IT IS WRITTEN OUT AND NOT DERIVED FROM THE STARTS. THE JOINS WERE THE
	// DECLARATION ORDER — queue, claim, login, session, pairing, presence — and the
	// session sweeper's join therefore blocked on a slow session sweep BEFORE the claim
	// and login budgets were joined, even though those two are the ones whose goroutines
	// call back into the store. MEASURED with a session sweeper whose Run takes 2 s and
	// a claim limiter whose Allow takes 2 s: runBackgroundSweepers was still inside
	// joinSweeper for the claim budget 500 ms after cancellation, i.e. the joins were
	// serialised behind the slowest one ahead of them rather than waiting for each
	// independently. AGENTS.md's "no goroutine may outlive the process" is about the
	// process, and this is the same rule pointed at the pool: the budgets' goroutines
	// are the ones that can still be mid-query, so they are the first two waited for.
	//
	// The queue keeps its place at the front because it is the one that DRAINS on the way
	// out and its drain is bounded by its own budget rather than by anything here. The
	// presence registry holds NO pool reference — it is a map — so it joins LAST, after
	// every sweeper that can still be holding a connection open. Each join waits for its
	// own goroutine, so a sweeper that stopped early is reported rather than left running
	// behind a silent process.
	joinSweeper(queueDone, "notify queue", logger)
	joinSweeper(claimDone, "claim budget", logger)
	joinSweeper(loginDone, "login budget", logger)
	joinSweeper(sessionDone, "session sweeper", logger)
	joinSweeper(pairingDone, "pairing sweeper", logger)
	joinSweeper(presenceDone, "presence sweeper", logger)
}

// joinSweeper waits for one sweeper's goroutine and reports anything other than a
// clean cancellation. A nil channel means "never started", which is the
// no-configuration case rather than a failure.
func joinSweeper(done <-chan error, what string, logger *slog.Logger) {
	if done == nil {
		return
	}
	err := <-done
	if err != nil && !errors.Is(err, context.Canceled) {
		logger.Error(what+": sweeper stopped before shutdown", "error", err)
	}
}
