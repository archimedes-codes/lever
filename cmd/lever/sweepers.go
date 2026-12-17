// The background sweepers: the SEVEN collaborators run() hands to the one function that
// owns and JOINS every goroutine cmd/lever starts — the session sweeper, the
// pairing-code sweeper, the claim and login budgets' limiters, the notification queue's
// worker, the presence registry and the storage tripwire.
//
// SPLIT OUT OF web.go for the reason login_budget.go's header states, and the
// seam is the same one: runSweeper is the precedent for a sweeper owner in its own
// file, and this file is that precedent extended from three collaborators to the SEVEN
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
// THE SET IS SEVEN NOW, AND THE SEVENTH IS THE STORAGE TRIPWIRE (sweeper_storage.go). It
// is the only one of the seven whose subject is a CATALOG READ rather than a row or a
// piece of memory, and the only one that carries a DEADLINE of its own
// (storageStatTimeout), because pg_relation_size takes ACCESS SHARE and so blocks behind
// any ACCESS EXCLUSIVE holder. The presence registry remains the only one that sweeps
// memory rather than a table, and the only one whose goroutine is started and joined by a
// function in another file: runBackgroundSweepers holds that join, which is why a new
// sweeper still has to be added to this package's pins by hand rather than discovered by
// them.
//
// THE PIN THAT SAYS THE SEVEN JOINS HAPPEN IS TestRunBackgroundSweepersJoinsEverySweeper-
// InDocumentedOrder, in sweeper_background_test.go: it observes the seven joinSweeper calls
// through the `joined` seam on backgroundSweepers and asserts the sequence, so a join
// DELETED or REORDERED reddens it. Each announcement and its join are ONE closure call at
// the bottom of runBackgroundSweepers rather than an `if` guard beside each joinSweeper,
// because the paired statements were only a proxy for the sequence — see what that refactor
// closed, recorded in the "WHAT THAT PIN DOES NOT SAY" block there. What is NOT pinned, and
// the measurement that forbids pinning it, is recorded where the presence goroutine is
// started below.
//
// THE PAIRING-CODE SWEEPER IS NOT IN THIS FILE ANYMORE. pairingSweeper, pairingSweeperFor,
// sweepPairingCodes and runPairingSweeperLoop are in sweeper_pairing.go, which is the
// split this file's growth demanded — see that file's header for the seam and this one's
// for what stayed. What stays here is the SET and the JOINS (backgroundSweepers,
// runBackgroundSweepers, joinSweeper) and the session sweeper, whose shape the pairing
// loop copies line for line. The storage tripwire's four declarations are in
// sweeper_storage.go by the same rule, and the storage sweeper's own tests are in
// sweeper_storage_test.go.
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

// THE PAIRING-CODE SWEEPER IS NOT HERE, and the pointer is rather than the subject:
// pairingSweeper, pairingSweeperFor, sweepPairingCodes and runPairingSweeperLoop are in
// sweeper_pairing.go, which is the same subject the tree already names in
// sweeper_pairing_test.go. runBackgroundSweepers below starts that loop from the
// `pairing` and `pairingInterval` fields, exactly as it starts this file's session loop.

// backgroundSweepers are the SEVEN goroutines run() starts and joins. They are one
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
	// storage is the storage tripwire's probe of sync_records' catalog state. Nil when
	// there is no database, and the nil is syncStorageSweeperFor's typed-nil guard rather
	// than a nil check at the start block — the same conversion pairingSweeperFor makes for
	// the pairing sweep, for the same reason.
	//
	// IT IS THE INTERFACE AND NOT A *store.PG, which puts it on the presence field's side of
	// the struct's one departure from notifyQueueFor's rule, and the reason is the pairing
	// field's: the value is built by ONE conversion that can only yield a usable *PG or nil,
	// so there is no typed-nil hole left for an interface field to hide, and taking the
	// capability keeps runStorageStatLoop's four arms testable against a double.
	storage syncStorageSweeper
	// storageInterval is how often the storage tripwire probes, from
	// LEVER_STORAGE_STAT_INTERVAL (default 1h). Zero means no ticker, and the loop still
	// probes once on the way out — runPairingSweeperLoop's zero-interval branch, for the
	// same reason: time.NewTicker(0) panics.
	//
	// THE PROBE IT DRIVES IS BOUNDED AT storageStatTimeout REGARDLESS OF THIS VALUE, and
	// the two numbers are independent on purpose: this one is how OFTEN the table is read,
	// that one is how long one read may take before it is abandoned. The deadline is what
	// earns this sweeper its place third in the join order rather than last, which the join
	// list states.
	storageInterval time.Duration
	// logger records what the sweepers did.
	logger *slog.Logger
	// started, when non-nil, is closed once every goroutine has been STARTED and before
	// the joins are handed back. It is the handoff a caller needs when it has to know the
	// workers are up rather than merely configured: a test asserting on a worker's own log
	// line waits for it before cancelling, because the line is written before the join
	// returns and the join is what a test would otherwise wait on.
	//
	// Production leaves it nil and the close is nil-guarded, for the reason `joined`'s own
	// comment gives: an unguarded close of a nil channel panics, and run() does not fill it.
	started chan struct{}
	// joined, when non-nil, receives the NAME of every sweeper at the moment its join
	// BEGINS, in the order the seven joinSweeper calls at the bottom of
	// runBackgroundSweepers make. It exists so the order that comment states is a
	// property a test can assert rather than a sentence a reader has to trust: a join
	// deleted or reordered reddens it, because the name either never arrives or arrives
	// out of sequence.
	//
	// Production leaves it NIL and run() — the only caller — never fills it, so every
	// send is guarded by a nil check: an unguarded send to a nil channel blocks forever,
	// which would hang the process rather than go unobserved. The field is the sixth seam
	// of this struct that a test fills (sessionsEntered is the first) and the only one
	// whose whole purpose is the ORDER rather than a single sweeper's exit.
	joined chan<- string
	// sessionsEntered, when non-nil, is closed when the session sweeper's
	// goroutine starts. It exists so a test can prove the goroutine was started
	// rather than merely that runBackgroundSweepers returned; production leaves
	// it nil.
	sessionsEntered chan struct{}
}

// startBackgroundSweepers owns every background goroutine cmd/lever starts, and the
// handle it returns JOINS every one of them.
//
// ONE FUNCTION RATHER THAN SEVEN CALL SITES, and the reason is the join rather
// than the tidy-up: run() has to stop all seven before `defer a.store.Close()`
// runs, pool-capable sweepers first (the join list at the bottom of this file is where
// the order is written out, and why it is written out rather than derived from the
// starts), and a sweeper still holding a pool reference while the pool closes is a
// use-after-close rather than a leak. Seven goroutines started from seven places is
// seven places to get that order wrong.
//
// Each sweeper gets its own cancellable context derived from ctx, so a shutdown
// stops all seven at once and each join is independent: one sweeper failing to
// stop cannot keep the others running.
//
// IT STARTS THE GOROUTINES AND IT DOES NOT WAIT FOR THEM, and the split is the
// difference between a sweeper that runs and a sweeper that runs at shutdown. The
// work used to be one function called as `defer runBackgroundSweepers(...)`: a defer
// runs its function when the enclosing function RETURNS, so all six goroutines were
// started on the way out and none of them swept while the server served — the
// notification outbox drained only once the process was already going away, and the
// presence leases this card added never expired at all. Start and join are two
// operations with two moments, so they are two functions and the handle is what
// carries the second one.
//
// THE JOIN ORDER IS UNCHANGED and it is still pool-capable-first, for the reason the
// join list states: the goroutines that can still be mid-query are the ones waited
// for first.
func startBackgroundSweepers(ctx context.Context, sweepers backgroundSweepers) backgroundSweeperGroup {
	logger := sweepers.logger
	if logger == nil {
		logger = slog.Default()
	}

	// One context for all seven, cancelled by the CALLER and by no one here.
	//
	// THERE IS NO `defer stopSweep()` IN THIS FUNCTION, and its absence is half of the fix
	// this file exists for. A defer in a function that STARTS goroutines cancels them the
	// moment the function RETURNS, which is before any of them has swept: the six goroutines
	// were born into an already-cancelled context, took the ctx.Done() arm of their own
	// loops on their first select, and never ticked. MEASURED, with a log line at the top
	// of the notify worker's goroutine: sweepCtx.Err() was `context canceled` when the
	// worker began, and it went straight to its shutdown drain.
	//
	// The cancel function is HANDED TO THE CALLER THROUGH THE GROUP rather than kept here,
	// because the caller is the one that knows when the process is going away — and because
	// a caller that cancels before it joins has cancelled every goroutine that was then
	// waited for, which is the use-after-cancel run()'s own comment describes. Join stops
	// and then waits, in that order, so there is no window in which a goroutine is
	// cancelled and unjoined.
	sweepCtx, stopSweep := context.WithCancel(ctx)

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
	// bounded retry, so only a sweeper that never returns is visible to it). Round 1
	// replaced the first of those with a pin of its own and reported it mutation-verified;
	// re-measured on this tree, that replacement could not fail either, and the reason is
	// worth more than the pin was:
	//
	// MEASURED, on this tree with the join present, the interval between this function
	// returning and the presence goroutine's last sweep completing is 160 ns to 1.35 µs
	// across five runs. The goroutine outlives the join by well under two microseconds, so
	// ANY observable placed after it — a channel close, a counter, a goroutine-count
	// sample — lands in a window too small to assert on without the assertion itself being
	// a race. A timing pin for "the join waits" is not unproven here, it is unbuildable,
	// and the card that tried one deleted it rather than ship a second false green.
	//
	// WHAT IS PINNED INSTEAD, and it does not touch the clock:
	// TestRunBackgroundSweepersJoinsEverySweeperInTheDocumentedOrder observes the seven
	// joinSweeper calls through the `joined` seam on backgroundSweepers and asserts the
	// sequence queue, claim, login, SYNC STORAGE, session, pairing, presence. MEASURED by
	// mutation on this tree: deleting the presence join line — together with its
	// announcement, which is the only way the seam can see a join that is not there —
	// reddens it at -count=5 under -race with "runBackgroundSweepers made 5 joins, want 6",
	// and swapping the claim and login joins reddens it with "join 2 of 6 was \"login
	// budget\", want \"claim budget\"". Both mutations were restored, and the storage join
	// was measured the same way by the card that added it: deleting
	// `join("sync storage sweeper", storageDone)` reddens the pin with "made 6 joins, want
	// 7", and moving it after the presence join reddens it with the sequence.
	//
	// WHAT THAT PIN DOES NOT SAY, recorded rather than papered over: it cannot express
	// "this join waits for a slow collaborator", because the observation is the join's
	// ORDER and not its DURATION. The property it protects is the one this function's own
	// comment argues for at length, and it is the property a later card can break by
	// accident; the duration property is the one the measurement above shows no test can
	// hold.
	//
	// WHAT A LATER CARD CLOSED HERE, and what it left. The six joins used to be an
	// `if joined != nil { joined <- name }` guard followed by its joinSweeper, and that
	// PAIR was only a proxy for the sequence: a joinSweeper moved above its announcement,
	// the six announcements batched ahead of the joins, or the pairs factored into a helper
	// taking the name once all left the pin GREEN while the documented join no longer
	// happened at that point. MEASURED, the first of them: with the pairs restored to the
	// old shape and the presence joinSweeper moved ABOVE its announcement, the pin reported
	// `ok` at -count=5 under -race — the false green is real, not hypothetical. announce+join
	// is one closure call now (`join(name, done)` sends and then joins), so the pairing is
	// no longer something a reader has to check and each sweeper's name is spelled once
	// instead of twice.
	//
	// WHAT THE REFACTOR STILL PINS, re-measured on the new shape: deleting one `join(...)`
	// line reddens the pin at -count=5 under -race with "runBackgroundSweepers made 5 joins,
	// want 6", and swapping the claim and login lines reddens it with "join 2 of 6 was
	// \"login budget\", want \"claim budget\"". Both mutations were restored. WHAT REMAINS
	// UNPINNED is the DURATION gap above; the pairing hole is closed rather than documented,
	// and the absent-collaborator route at the end of this block is still open.
	//
	// The absent-collaborator route is still not covered by any of them: a
	// field left out of a test literal starts nothing, joins nothing and reddens nothing,
	// because run() is the only caller and it fills all seven.
	var claimDone, loginDone, sessionDone, pairingDone, queueDone, presenceDone, storageDone chan error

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
		// presenceDone is what makes the OUTER goroutine joinable like the other five
		// (the storage sweeper, started below this one, is the seventh).
		// Both waits are real: the inner one stops the ticker before it returns, and the
		// outer one is what a missing joinSweeper line would leak.
		//
		// WHAT THE OUTER JOIN IS WORTH, stated without the claim this paragraph used to
		// make. It used to say that MEASURING the deletion showed the goroutine below
		// "keeps sweeping behind a runBackgroundSweepers that has already returned" and
		// that a named pin reddened it. The measurement was false and the pin could not
		// fail: the send below is BUFFERED by one, and runPresenceSweeper's own join means
		// the send never blocks, so on a cancel the inner loop returns, the wrapper's send
		// succeeds immediately and the wrapper exits before the last join is reached —
		// the leak is real in principle and invisible in practice, which is why no pin in
		// this package caught it.
		//
		// WHAT IS OBSERVABLE INSTEAD, and it is not what this paragraph used to claim.
		// It used to say a slow sweep outliving the cancellation was the observable and
		// that a named pin reddened on its deletion. Both halves were wrong, and the
		// second measurement is the one worth keeping:
		//
		//   - runPresenceSweepLoop's shutdown arm runs its final sweep SYNCHRONOUSLY
		//     before returning, so a cancelled sweeper is never "mid-sweep" from outside
		//     the package — it is either sweeping, and the context is not yet cancelled,
		//     or it has returned. There is no in-flight window to park a test in.
		//   - MEASURED, the interval between runBackgroundSweepers returning and this
		//     goroutine's last sweep completing is 160 ns to 1.35 µs across five runs. The
		//     goroutine outlives the join by well under two microseconds, so any
		//     observable placed after it lands in a window too small to assert on without
		//     the assertion itself being a race.
		//
		// So the property that IS held is the order and presence of the seven joins, by
		// TestRunBackgroundSweepersJoinsEverySweeperInTheDocumentedOrder, and the duration
		// property is a KNOWN GAP recorded in the hand-declared-group block above rather
		// than a pin that passes for the wrong reason.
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
	if sweepers.storage != nil {
		// THE SEVENTH, STARTED LAST AND JOINED THIRD, and the two orders are not the same
		// fact: the start order is append-at-the-end because nothing depends on it, and the
		// join order is the pool-capable half because that is the one with a reason behind
		// it (the join list at the bottom of this file states the rule).
		//
		// THE SENT VALUE IS runStorageStatLoop's OWN RETURN, for the reason the presence
		// block above records: the loop returns ctx.Err() on every path, cancelled or not,
		// and sending sweepCtx.Err() from a goroutine that has already returned is the
		// shape that hung TestRunReportsABusyAddress for its whole timeout.
		//
		// A PROBE IN FLIGHT AT THIS MOMENT IS NOT ABORTED BY THE CANCELLATION, and the
		// guarantee is bounded rather than absolute: sweepStorageStat wraps its query
		// context in WithoutCancel AND in storageStatTimeout, so the shutdown probe runs
		// to completion or to a two-second ceiling — never to a cancellation from below.
		// That is the difference between this join costing a sample and this join costing
		// the shutdown.
		storageDone = make(chan error, 1)
		go func() {
			storageDone <- runStorageStatLoop(sweepCtx, logger, sweepers.storage,
				sweepers.storageInterval)
		}()
	}

	// THE SEVEN JOINS LIVE ON THE RETURNED HANDLE AND NOT HERE, and the handle is the
	// only thing that can perform them: this function has returned by the time a
	// shutdown happens, and the joins are what a shutdown performs.
	//
	// THE HANDOFF IS `started`, when non-nil, and it is closed AFTER the goroutines are
	// started and BEFORE the joins are set up. Two callers need it and for opposite
	// reasons, which is why it is one seam and not two:
	//
	//   - a test that asserts on a worker's OWN log line has to know the worker has run
	//     before it cancels, because the join is what returns and the line is written
	//     before the return;
	//   - run() wants the same handoff for a reason that is not about tests at all: the
	//     goroutines are started HERE, before the server is built, and the log line that
	//     follows this call ("lever listening") should be able to say the background
	//     workers are up rather than merely configured.
	//
	// Production leaves it nil and every send is nil-guarded, the same way `joined` is.
	//
	// The order is unchanged and it is NOT the declaration order, and the difference is
	// measured rather than assumed.
	//
	// WHY THE ORDER MATTERS AT ALL. The join returns when every join has returned, and
	// run() holds `defer a.store.Close()` behind it: a sweeper still holding a pool
	// reference while the pool closes is a use-after-close rather than a leak. So the
	// order is "whoever can still be holding a connection joins FIRST" (the sentence at
	// :590-594, and the paragraph after it is a DIFFERENT subject — why the order is
	// written out rather than derived from the starts), which is the
	// order this list starts in.
	//
	// WHY IT IS WRITTEN OUT AND NOT DERIVED FROM THE STARTS. THE JOINS WERE THE
	// DECLARATION ORDER — queue, claim, login, session, pairing, presence — and the
	// session sweeper's join therefore blocked on a slow session sweep BEFORE the claim
	// and login budgets were joined, even though those two are the ones whose goroutines
	// call back into the store. MEASURED with a session sweeper whose Run takes 2 s and
	// a claim limiter whose Allow takes 2 s: the join was still inside joinSweeper for
	// the claim budget 500 ms after cancellation, i.e. the joins were serialised behind
	// the slowest one ahead of them rather than waiting for each independently.
	// AGENTS.md's "no goroutine may outlive the process" is about the process, and this
	// is the same rule pointed at the pool: the budgets' goroutines are the ones that
	// can still be mid-query, so they are the first two waited for.
	//
	// The queue keeps its place at the front because it is the one that DRAINS on the way
	// out and its drain is bounded by its own budget rather than by anything here. The
	// presence registry holds NO pool reference — it is a map — so it joins LAST, after
	// every sweeper that can still be holding a connection open. Each join waits for its
	// own goroutine, so a sweeper that stopped early is reported rather than left running
	// behind a silent process.
	//
	// WHERE THE STORAGE TRIPWIRE GOES AND WHY THIRD RATHER THAN LAST, which is the one
	// position in this list that had to be argued for. The rule it is placed under is
	// "whoever can still be holding a connection joins FIRST" (:537-539 above), and a
	// catalog read HOLDS A POOL REFERENCE for as long as its statement runs — so it is on
	// the pool-capable half of the list, not the memory half the presence registry is on.
	// THE CITATION FOR THIS RULE IS :590-594, the sentence that states it, and not the
	// wider span around it: the paragraph that follows is a different subject (why the
	// order is written out rather than derived from the starts).
	//
	// THE THIRD POSITION IS ONLY SAFE BECAUSE OF storageStatTimeout, and without that
	// deadline the join would have had to go LAST and would still have been a hazard, only
	// a quieter one. The hazard is a hang rather than a delay, and the reason it is a hang
	// is two facts about code outside this list:
	//
	//   - joinSweeper (:760-768) waits on its channel with NO TIMEOUT, so a join is either
	//     answered or waited for forever;
	//   - main.go runs `defer sweepers.Join()` BEFORE `defer a.store.Close()`, so the
	//     process does not exit on its own and only SIGKILL escapes.
	//
	// A probe blocked behind ACCESS EXCLUSIVE (pg_relation_size takes ACCESS SHARE, so a
	// `VACUUM FULL sync_records`, a `REINDEX TABLE` or an `ALTER TABLE` blocks it) would
	// therefore stall EVERY join behind it: all seven are serial, and a lock-dependent read
	// in a serial join chain is a hang, not a delay. With a 2 s deadline the worst-case
	// shutdown cost is bounded and known, which is what earns the position; the deadline is
	// sweeper_storage.go's and TestSweepStorageStatDoesNotOutliveItsDeadline is what holds
	// it.
	//
	// THE ORDER IS PINNED, and the pin is TestRunBackgroundSweepersJoinsEverySweeperIn-
	// DocumentedOrder in sweeper_background_test.go. It cannot live in this file's tests
	// alone: an observer has to be called from HERE, so the sends inside the join closure
	// below are the observation point and the test records what it sees. The send is
	// guarded by a nil check rather than relied on to block, because a send to a nil
	// channel blocks FOREVER and every production caller leaves the field nil — an
	// unguarded send would hang the process rather than go unobserved.
	//
	// THE NAME IS ARGUMENTS OF ONE CALL AND NOT A LITERAL TWICE, and the shape is the fix
	// for the hole the hand-declared-group block above records. As that paragraph was
	// written, each sweeper was an `if joined != nil { joined <- name }` guard followed
	// by its joinSweeper, so the pair was a PROXY for the join sequence and the proxy
	// held only while the two statements stayed adjacent: moving a joinSweeper above its
	// announcement, batching the six announcements ahead of the joins, or factoring the
	// pairs into a helper that took the name ONCE left the pin GREEN while the documented
	// join no longer happened at that point. announce+join is one unit now, so the seam
	// sees the name at the only place the join can happen. It also removes six duplicated
	// literals — each name was spelled twice and only the first occurrence was pinned —
	// and the mutation check for the refactor is recorded where the pin is documented.
	joined := sweepers.joined
	join := func(name string, done chan error) {
		if joined != nil {
			joined <- name
		}
		joinSweeper(done, name, logger)
	}
	if sweepers.started != nil {
		close(sweepers.started)
	}
	g := backgroundSweeperGroup{
		// stopSweep rides on the GROUP and not on a defer in this function, for the
		// reason the WithCancel above states: a defer here would cancel every sweeper
		// before they had swept. Join cancels FIRST and then waits, which is the order the
		// hand-declared-group block argues for — the goroutines are told to stop and
		// then waited for, one after the other rather than both at once.
		stop: stopSweep,
		joinFn: func() {
			join("notify queue", queueDone)
			join("claim budget", claimDone)
			join("login budget", loginDone)
			// THIRD, AND NOT LAST, which is the position the paragraph above argues for:
			// a catalog read holds a pool reference, so this sweeper is on the
			// pool-capable half of the list. It is safe there only because
			// sweepStorageStat bounds its own query at storageStatTimeout — without that
			// deadline a probe blocked behind ACCESS EXCLUSIVE would stall every join
			// behind it, and the joins are serial.
			join("sync storage sweeper", storageDone)
			join("session sweeper", sessionDone)
			join("pairing sweeper", pairingDone)
			join("presence sweeper", presenceDone)
		},
	}
	return g
}

// backgroundSweeperGroup is what startBackgroundSweepers hands back. Calling its Join
// cancels every sweeper and then waits for every goroutine it started, in the order the
// group was built.
//
// IT IS A STRUCT WITH TWO FIELDS AND NOT A BARE FUNC, so the operation is named at the
// call site the way it is: `defer group.Join()` reads as "stop and join on the way out"
// rather than as a function value invoked by parentheses. `stop` is the context's cancel
// function and it lives HERE rather than in a defer inside startBackgroundSweepers for
// the reason that function's WithCancel states.
//
// THE ZERO VALUE WAITS FOR NOTHING, which is the shape a caller that started nothing
// keeps: nil fields are the "no goroutine was started" answer rather than a panic, and it
// is the same nil-is-an-answer habit the seven `chan error` declarations take.
type backgroundSweeperGroup struct {
	// stop cancels every sweeper. Join performs it unless a caller has REPLACED it — which is
	// how run() hands its own cancel function to the group rather than deferring one
	// beside it, and how a test can let the workers tick before the join stops them.
	// One canceller, one place that performs it: that is what keeps a goroutine from being
	// cancelled and then waited for, which is the use-after-cancel this split exists to
	// prevent.
	stop func()
	// joinFn waits for each started goroutine, in the order the group was built.
	joinFn func()
}

// Join stops every started sweeper and waits for each one, in the order the group was
// built.
//
// IT IS MEANT TO BE CALLED ONCE, and the reason is mechanical rather than a rule for its
// own sake: each joinSweeper reads its own channel exactly once, so a second Join on the
// same group blocks on a channel nobody will ever write again. run() defers it once and
// every test that needs it calls it once; a caller that wants to join twice wants a second
// group, not a second pass over these channels.
func (g backgroundSweeperGroup) Join() {
	if g.stop != nil {
		g.stop()
	}
	if g.joinFn != nil {
		g.joinFn()
	}
}

// startAndJoinSweepers is the test-side pair of the two production calls, and it exists so
// the call sites in this package perform them in ONE order rather than several.
//
// WHAT IT REPLICATES IS run()'s OWN SHAPE: start in a goroutine of its own, and join before
// that goroutine announces it is done. The join has to be INSIDE the goroutine and ahead of
// `close(returned)`, because a test that waited on `returned` and then joined would be
// waiting on a signal that the join has not yet performed — and a test that joined in the
// parent would race the goroutine that starts them.
//
// THE CANCELLATION IS THE TEST'S OWN ctx AND NOT THE GROUP'S, and the reason is the order
// the two have to happen in. The group's Join stops and then waits, which is right for a
// process going away; a test that wants a worker to DO something first — a ticker to fire,
// a claim to be made — cancels through the ctx it was given and lets the join wait. A
// cancel performed before the join has cancelled every goroutine that was then waited for,
// and one whose first act is to take the ctx.Done() arm of its loop never ticks at all.
func startAndJoinSweepers(ctx context.Context, sweepers backgroundSweepers,
	returned chan<- struct{},
) {
	go func() {
		defer close(returned)
		group := startBackgroundSweepers(ctx, sweepers)
		// The group's stop is left NIL on purpose: the test cancels through ctx, so the
		// join's job here is the WAIT and not the signal.
		group.stop = nil
		group.Join()
	}()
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
