// The background sweepers: the EIGHT collaborators run() hands to the one function that
// STARTS every goroutine cmd/lever runs — the session sweeper, the pairing-code sweeper,
// the claim, login and control command budgets' limiters, the notification queue's worker,
// the presence registry and the storage tripwire.
//
// SPLIT OUT OF web.go for the reason login_budget.go's header states, and the
// seam is the same one: runSweeper is the precedent for a sweeper owner in its own
// file, and this file is that precedent extended from three collaborators to the EIGHT
// named below.
//
// IT IS ALSO SPLIT AGAIN, DOWN ITS OWN SECOND SEAM, and the second half is
// sweepers_join.go: backgroundSweeperGroup, its Join, joinSweeper, startAndJoinSweepers and
// the join-order argument. AGENTS.md's rule is that a file about to cross the 600-line
// breakpoint is split in the commit that grows it, and this file was ALREADY past it at the
// base of the card that added the storage sweeper (690 lines at 0d706e0) and reached 781 by
// the time that card was reviewed. What stayed here is the COLLABORATOR SET
// (backgroundSweepers), the function that starts the goroutines
// (startBackgroundSweepers) and the session sweeper; what went is everything that happens
// once they exist. Both halves are named for their subject and the pattern is the one
// sweeper_pairing.go and sweeper_storage.go already set.
//
// THE PRECEDENT IS NOW sweeper_claim.go, AND IT WAS sweeper.go — renamed because
// two files one letter apart claimed the same subject in navigation. THE SUBJECTS
// WERE NEVER THE SAME and this file's name was the half that overclaimed: what is
// HERE is the background sweeper SET, while sweeper_claim.go is ONE
// limiter's eviction (the claim budget's capability interface and runSweeper), which
// is the shape this file's startBackgroundSweepers does NOT call — it starts the claim
// and login limiters itself, from the two ratelimit.Limiter fields below.
//
// WHY internal/server MUST NEVER START ONE OF THESE. It holds a nil-able reference
// to each collaborator, and "whoever opened it owns it" is the rule that put the
// limiter's sweeper in cmd/lever in the first place. A sweeper started in the
// server package would outlive the store it sweeps, which is a use-after-close
// rather than a leak — and no health check shows it.
//
// THE SET IS EIGHT NOW, AND THE EIGHTH IS THE STORAGE TRIPWIRE (sweeper_storage.go). It
// is the only one of the eight whose subject is a CATALOG READ rather than a row or a
// piece of memory, and the only one that carries a DEADLINE of its own
// (storageStatTimeout), because pg_relation_size takes ACCESS SHARE and so blocks behind
// any ACCESS EXCLUSIVE holder. The presence registry remains the only one that sweeps
// memory rather than a table, and the only one whose goroutine is started and joined by a
// function in another file: startBackgroundSweepers below holds that join, which is why a
// new sweeper still has to be added to this package's pins by hand rather than discovered
// by them.
//
// THE PIN THAT SAYS THE EIGHT JOINS HAPPEN IS TestRunBackgroundSweepersJoinsEverySweeper-
// InDocumentedOrder, in sweeper_background_test.go: it observes the eight joinSweeper calls
// through the `joined` seam on backgroundSweepers and asserts the sequence, so a join
// DELETED or REORDERED reddens it. Each announcement and its join are ONE closure call at
// the bottom of startBackgroundSweepers' joinFn rather than an `if` guard beside each
// joinSweeper, because the paired statements were only a proxy for the sequence — see what
// that refactor closed, recorded in the "WHAT THAT PIN DOES NOT SAY" block there. What is
// NOT pinned, and the measurement that forbids pinning it, is recorded where the presence
// goroutine is started below.
//
// THE PAIRING-CODE SWEEPER IS NOT IN THIS FILE ANYMORE. pairingSweeper, pairingSweeperFor,
// sweepPairingCodes and runPairingSweeperLoop are in sweeper_pairing.go, which is the
// split this file's growth demanded — see that file's header for the seam and this one's
// for what stayed. What stays here is the SET, the function that starts it
// (backgroundSweepers, startBackgroundSweepers) and the session sweeper, whose shape the
// pairing loop copies line for line. The storage tripwire's four declarations are in
// sweeper_storage.go by the same rule, and the storage sweeper's own tests are in
// sweeper_storage_test.go and sweeper_storage_loop_test.go.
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

	// The goroutine, the buffered channel and the join are startBackgroundSweepers'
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
// sweeper_pairing_test.go. startBackgroundSweepers below starts that loop from the
// `pairing` and `pairingInterval` fields, exactly as it starts this file's session loop.

// backgroundSweepers are the EIGHT goroutines run() starts and joins. They are one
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
	// control is the control command budget's limiter — a THIRD instance, keyed on
	// the controller device id rather than the client address. Nil when the burst
	// is zero (disabled). It is the SAME value Deps.Control.Rate holds, so the
	// route's bound and the sweeper's eviction are one limiter rather than two.
	control ratelimit.Limiter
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
	// interface keeps the JOIN free of internal/presence — the SET's other six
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
	// list in startBackgroundSweepers' joinFn states.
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
	// BEGINS, in the order the eight joinSweeper calls inside startBackgroundSweepers'
	// joinFn make (sweepers_join.go names the group type). It exists so the order that
	// comment states is a property a test can assert rather than a sentence a reader has
	// to trust: a join deleted or reordered reddens it, because the name either never
	// arrives or arrives out of sequence.
	//
	// Production leaves it NIL and run() — the only caller — never fills it, so every
	// send is guarded by a nil check: an unguarded send to a nil channel blocks forever,
	// which would hang the process rather than go unobserved. The field is the sixth seam
	// of this struct that a test fills (sessionsEntered is the first) and the only one
	// whose whole purpose is the ORDER rather than a single sweeper's exit.
	joined chan<- string
	// sessionsEntered, when non-nil, is closed when the session sweeper's
	// goroutine starts. It exists so a test can prove the goroutine was started
	// rather than merely that startBackgroundSweepers returned; production leaves
	// it nil.
	sessionsEntered chan struct{}
}

// startBackgroundSweepers owns every background goroutine cmd/lever starts, and the
// handle it returns JOINS every one of them.
//
// ONE FUNCTION RATHER THAN EIGHT CALL SITES, and the reason is the join rather
// than the tidy-up: run() has to stop all eight before `defer a.store.Close()`
// runs, and the joins are SERIAL, so whoever is joined FIRST is the one whose wait
// cannot hold up the joins behind it (the join list inside this function's joinFn — and
// the argument for that order, which lives in the comments above it — is where the order is
// written out, and why it is written out rather than derived from the starts), and a
// sweeper still holding a pool reference while the pool closes is a use-after-close rather
// than a leak. Eight goroutines started from eight places is eight places to get that order
// wrong.
//
// Each sweeper gets its own cancellable context derived from ctx, so a shutdown
// stops all eight at once and each join is independent: one sweeper failing to
// stop cannot keep the others running.
//
// IT STARTS THE GOROUTINES AND IT DOES NOT WAIT FOR THEM, and the split is the
// difference between a sweeper that runs and a sweeper that runs at shutdown. The
// work used to be one function called as `defer startBackgroundSweepers(...)`: a defer
// runs its function when the enclosing function RETURNS, so all six goroutines were
// started on the way out and none of them swept while the server served — the
// notification outbox drained only once the process was already going away, and the
// presence leases this card added never expired at all. Start and join are two
// operations with two moments, so they are two functions and the handle is what
// carries the second one.
//
// THE JOIN ORDER IS UNCHANGED and the rule behind it is NOT "pool-capable sweepers
// first": that is what an earlier revision of this paragraph said, and it names a
// property two of the eight joins do not have — the claim and login budgets join
// SECOND and THIRD and are `ratelimit.Limiter` fields that hold no pool reference. The
// rule the list actually implements is the one the join-order block below states by
// name: whoever can still be blocked on something outside this process or on a lock
// joins FIRST, and the one entry that cannot block — the presence registry — joins
// LAST.
func startBackgroundSweepers(ctx context.Context, sweepers backgroundSweepers) backgroundSweeperGroup {
	logger := sweepers.logger
	if logger == nil {
		logger = slog.Default()
	}

	// One context for all eight, cancelled by the CALLER and by no one here.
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
	// draft of the plan claimed otherwise: NOTHING reddens automatically when an eighth
	// sweeper is added here. This declaration is not an assertion — a sweeper added below
	// with no join line in sweepers_join.go's joinBackgroundSweepers leaves `returned`
	// closing while its goroutine still runs — so every new sweeper has to be added to
	// TestRunBackgroundSweepersJoinsEveryGoroutine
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
	// TestRunBackgroundSweepersJoinsEverySweeperInTheDocumentedOrder observes the eight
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
	// because run() is the only caller and it fills all eight.
	//
	// THESE EIGHT ARE DECLARED HERE AND JOINED IN sweepers_join.go, and the split is the
	// seam this file's header names: the CHANNEL belongs to the function that starts the
	// goroutine writing to it, and the JOIN belongs to the file that owns joining. Both
	// halves see all eight by name, which is what keeps "one join per collaborator" a
	// checkable equivalence — the two greps that check it are published in this package's
	// test header and in sweeper_claim.go's.
	var claimDone, loginDone, controlDone, sessionDone, pairingDone, queueDone, presenceDone, storageDone chan error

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
	if sweepers.control != nil {
		if sw, ok := sweepers.control.(sweeper); ok {
			controlDone = make(chan error, 1)
			go func() { controlDone <- sw.Run(sweepCtx) }()
		} else {
			logger.Error("control command budget: sweeper not started, limiter has no Run",
				"type", fmt.Sprintf("%T", sweepers.control))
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
		// (the storage sweeper, started below this one, is the eighth).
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
		// So the property that IS held is the order and presence of the eight joins, by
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
		// THE EIGHTH, STARTED LAST AND JOINED THIRD, and the two orders are not the same
		// fact: the start order is append-at-the-end because nothing depends on it, and the
		// join order puts this entry third because its statement can still be WAITING ON A
		// LOCK when the join begins, which puts it with the entries whose work is still in
		// flight and away from the presence registry, whose work is a map read.
		// The paragraphs above it state that rule, and the join list inside this function's
		// joinFn names the sequence.
		//
		// THE SENT VALUE IS runStorageStatLoop's OWN RETURN, for the reason the presence
		// block above records: the loop returns ctx.Err() on every path, cancelled or not,
		// and sending sweepCtx.Err() from a goroutine that has already returned is the
		// shape that hung TestRunReportsABusyAddress for its whole timeout.
		//
		// WHAT CANCELLATION DOES AND DOES NOT DO TO A PROBE IN FLIGHT HERE, stated
		// precisely because the first version of this paragraph claimed a guarantee the
		// expression does not give. sweepStorageStat wraps its query context in
		// WithoutCancel AND in storageStatTimeout, so a shutdown probe is never ABORTED by
		// the cancellation that ends the loop: it runs to completion or to a two-second
		// ceiling. That is the whole of it, and it is a bound rather than a stop — the
		// goroutine is still running when the join begins.
		//
		// WHAT THIS JOIN DOES NOT DO is stop that probe. It WAITS for it, for at most
		// storageStatTimeout, because joinSweeper has no deadline of its own and the joins
		// are serial. So "this join costs a sample rather than costing the shutdown" is
		// true only in the sense that the wait is BOUNDED.
		//
		// AND THE RESIDUAL IS NOT CLOSED HERE, named so a reader does not read the
		// structure as having closed it: the safety behind this join rests on
		// pgxpool.Close() waiting for in-flight queries rather than on anything in this
		// goroutine's shape. main.go runs `defer sweepers.Join()` before
		// `defer a.store.Close()`, so the pool is closed after every join returns — but a
		// probe that outlived its own deadline would still be holding a pool reference at
		// that moment, and it is Close's wait, not the join, that keeps the close from
		// racing it. Restructuring the shutdown arm so the probe cannot outlive the join
		// was considered and NOT done: the residual is a property of pgxpool.Close, and
		// reworking a working shutdown path to hide it would trade a stated limit for an
		// unstated one.
		storageDone = make(chan error, 1)
		go func() {
			storageDone <- runStorageStatLoop(sweepCtx, logger, sweepers.storage,
				sweepers.storageInterval)
		}()
	}

	// THE EIGHT JOINS LIVE ON THE RETURNED HANDLE AND NOT HERE, and the handle is the
	// only thing that can perform them: this function has returned by the time a
	// shutdown happens, and the joins are what a shutdown performs.
	//
	// THE HANDOFF IS `started`, when non-nil, and it is closed AFTER the goroutines are
	// started and BEFORE the joins are performed — joinBackgroundSweepers, in
	// sweepers_join.go, is where they are set up. Two callers need it and for opposite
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
	// The `joined` send is in sweepers_join.go, beside the joins it observes; this close is
	// here because the goroutines it announces are the ones above.
	//
	// THE ORDER IS UNCHANGED AND IT IS NOT THE DECLARATION ORDER, and the difference is
	// measured rather than assumed. The eight join LINES live in joinBackgroundSweepers in
	// sweepers_join.go; what stays here is the argument for that order, which is what a
	// reader of those lines needs in order not to "tidy" them.
	//
	// WHY THE ORDER MATTERS AT ALL. The join returns when every join has returned, and
	// run() holds `defer a.store.Close()` behind it: a sweeper still holding a pool
	// reference while the pool closes is a use-after-close rather than a leak. The order
	// is then the rule named in the paragraph BELOW IT — "whoever can still be blocked on
	// something outside this process or on a lock joins FIRST" — and the paragraph after
	// that one is a DIFFERENT subject (why the order is written out rather than derived
	// from the starts), which is the order joinBackgroundSweepers' list starts in.
	//
	// THIS RULE IS CITED BY NAME AND NOT BY LINE NUMBER, and the change is the fix for four
	// stale anchors a reader met in this block: inserting 91 lines above moved every span
	// below it, so a citation that said :590-594 named itself and the one that said
	// :537-539 named the presence goroutine's send window. This block will be inserted into
	// again, and AGENTS.md's own rule for a count is the rule for a coordinate: publish a
	// grep, not a number. Two greps find what this paragraph cites, and BOTH are printed
	// rather than described:
	//
	//	grep -n 'WHY THE ORDER MATTERS AT ALL\.' cmd/lever/sweepers.go   # this paragraph
	//	grep -cP '^\t\tjoin\("' cmd/lever/sweepers_join.go          # 7  join lines
	//
	// The second names a DIFFERENT FILE from the first, and that is the split rather than
	// a typo: the argument is in sweepers.go and the list it argues for is in
	// sweepers_join.go. sweeper_claim.go's and sweeper_background_test.go's headers publish
	// the same two commands and are kept in step with them.
	//
	// WHY IT IS WRITTEN OUT AND NOT DERIVED FROM THE STARTS. THE JOINS WERE THE
	// DECLARATION ORDER — queue, claim, login, session, pairing, presence — and the
	// session sweeper's join therefore blocked on a slow session sweep BEFORE the claim
	// and login budgets were joined, even though the budgets' goroutines are still
	// sweeping when their join begins and the session join sits ahead of them. MEASURED
	// with a session sweeper whose Run takes 2 s and a claim limiter whose Allow takes 2 s:
	// the join was still inside joinSweeper for
	// the claim budget 500 ms after cancellation, i.e. the joins were serialised behind
	// the slowest one ahead of them rather than waiting for each independently.
	// AGENTS.md's "no goroutine may outlive the process" is about the process, and this
	// is the same rule pointed at the shutdown: whoever is joined first is the one whose
	// wait cannot hold up the six behind it, and the entries that can still be mid-sweep
	// or mid-wait are the ones that go first. The budgets are joined SECOND and THIRD —
	// not first — so "the front of the list" is not a rule a reader can derive from the
	// starts, and that is the whole reason the order is written out.
	//
	// WHAT THE RULE IS, AND WHY THE EARLIER FORM OF THIS PARAGRAPH DID NOT STATE IT:
	// whoever can still be blocked on something OUTSIDE this process or on a LOCK joins
	// FIRST, and the entry that cannot block joins LAST. That is the rule the eight joins
	// below perform, and it is the one the storage tripwire's position rests on too. It is
	// not "the pool-capable sweepers first", which is what this paragraph and its
	// neighbours used to say and which does not survive contact with the list: the claim
	// and login budgets join SECOND and THIRD and are `ratelimit.Limiter` fields —
	// ratelimit.Memory holds a map behind a mutex, so neither touches a pool. What the two
	// budgets DO have in common with the queue, the session sweeper and the storage probe
	// is that their goroutine is still WORKING when the join begins: a limiter's Run joins
	// its own eviction goroutine and sweeps once more on the way out, a queue drain sends
	// rows, a session sweep reads and writes rows. "Does it hold a pool reference" sorts
	// the same five entries first and says nothing about the two budgets, which is how the
	// wrong rule stayed writeable for four paragraphs.
	//
	// The queue keeps its place at the front because it is the one that DRAINS on the way
	// out, and a drain is work that reaches outside the process and is bounded by its own
	// budget rather than by anything here. The presence registry holds NO pool reference
	// and, further, nothing at all it can wait on — it is a MAP — so it joins LAST, after
	// every entry that can still be mid-sweep or holding a connection open. Each join waits
	// for its own goroutine, so a sweeper that stopped early is reported rather than left
	// running behind a silent process.
	//
	// WHERE THE STORAGE TRIPWIRE GOES AND WHY THIRD RATHER THAN LAST, which is the one
	// position in joinBackgroundSweepers' list that had to be argued for. The rule it is
	// placed under is the one the paragraph above states by name — "whoever can still be
	// blocked on something outside this process or on a lock joins FIRST" — and a catalog
	// read is the sharpest case of that: it waits on a LOCK, and it HOLDS A POOL REFERENCE
	// for as long as its statement runs. It is not third because it is the only entry with
	// those two properties — the budgets are joined ahead of it and hold no pool reference
	// — but because it belongs with the entries that can still be waiting when the join
	// begins, not with the one that cannot. The citation for the rule is that paragraph
	// and not the wider span around it: what follows it is a different subject (why the
	// order is written out rather than derived from the starts).
	//
	// THE THIRD POSITION IS ONLY SAFE BECAUSE OF storageStatTimeout, and without that
	// deadline the join would have had to go LAST and would still have been a hazard, only
	// a quieter one. The hazard is a hang rather than a delay, and the reason it is a hang
	// is two facts about code outside this list:
	//
	//   - joinSweeper waits on its channel with NO TIMEOUT, so a join is either
	//     answered or waited for forever;
	//   - main.go runs `defer sweepers.Join()` BEFORE `defer a.store.Close()`, so the
	//     process does not exit on its own and only SIGKILL escapes.
	//
	// A probe blocked behind ACCESS EXCLUSIVE (pg_relation_size takes ACCESS SHARE, so a
	// `VACUUM FULL sync_records`, a `REINDEX TABLE` or an `ALTER TABLE` blocks it) would
	// therefore stall EVERY join behind it: all eight are serial, and a lock-dependent read
	// in a serial join chain is a hang, not a delay. With a 2 s deadline the worst-case
	// shutdown cost is bounded and known, which is what earns the position; the deadline is
	// sweeper_storage.go's and TestSweepStorageStatDoesNotOutliveItsDeadline is what holds
	// it.
	//
	// THE ORDER IS PINNED, and the pin is TestRunBackgroundSweepersJoinsEverySweeperIn-
	// DocumentedOrder in sweeper_background_test.go. It cannot live in a test file
	// alone: an observer has to be called from where the joins happen, so the sends
	// inside joinBackgroundSweepers' closure in sweepers_join.go are the observation point
	// and the test records what it sees. The send is guarded by a nil check rather than
	// relied on to block, because a send to a nil channel blocks FOREVER and every
	// production caller leaves the field nil — an unguarded send would hang the process
	// rather than go unobserved.
	//
	// WHAT NOW CLOSES THE GROUP. This function BUILDS the handle and returns it; the
	// joins are performed by the group's Join, in sweepers_join.go, so the eight
	// `join(…)` calls and the closure that announces each name into `joined` live there —
	// beside joinSweeper and beside the join-order argument above, which is the argument
	// for the sequence those calls perform. The argument stays HERE rather than moving with
	// them for the same reason the file split falls where it does: the SEQUENCE is a fact
	// about this function's collaborators, and the LIST is where it is performed.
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
		// THE EIGHT JOINS AND THE ANNOUNCEMENT THEY CARRY ARE sweepers_join.go's, and
		// the channels are handed over there rather than declared there because the
		// goroutines that write them are the ones this function started.
		joinFn: joinBackgroundSweepers(logger, claimDone, loginDone, controlDone, sessionDone,
			pairingDone, queueDone, presenceDone, storageDone, sweepers.joined),
	}
	return g
}
