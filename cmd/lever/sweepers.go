// The background sweepers: the session sweeper and the one function that owns and
// JOINS every goroutine cmd/lever starts.
//
// SPLIT OUT OF web.go for the reason login_budget.go's header states, and the
// seam is the same one: main.go's runSweeper is the precedent for a sweeper owner
// in its own file, and this file is that precedent extended to three.
//
// WHY internal/server MUST NEVER START ONE OF THESE. It holds a nil-able reference
// to each collaborator, and "whoever opened it owns it" is the rule that put the
// limiter's sweeper in cmd/lever in the first place. A sweeper started in the
// server package would outlive the store it sweeps, which is a use-after-close
// rather than a leak — and no health check shows it.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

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
		sweepSessions(logger, service, time.Now())
		return ctx.Err()
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			sweepSessions(logger, service, time.Now())
			return ctx.Err()
		case tick := <-ticker.C:
			sweepSessions(logger, service, tick)
		}
	}
}

// sweepSessions performs one sweep and logs the outcome. A failure is logged at
// Error rather than returned: the sweeper's job is to keep running, and one failed
// sweep is not a reason to stop evicting.
func sweepSessions(logger *slog.Logger, service sessionSweeper, now time.Time) {
	deleted, err := service.SweepExpired(context.WithoutCancel(context.Background()), now)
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
// session sweep, and it is the same move main.go's sweeper interface makes for
// ratelimit.Memory.Run: depend on the METHOD, not on a concrete type. *web.
// SessionService satisfies it, a test double satisfies it, and neither package
// has to know about the other.
type sessionSweeper interface {
	// SweepExpired deletes lapsed session rows and reports how many went.
	SweepExpired(ctx context.Context, now time.Time) (int, error)
}

// backgroundSweepers are the three goroutines run() starts and joins. They are one
// struct rather than three call sites because the JOIN ORDER is the property being
// owned: every sweeper has to be stopped and waited for before the store is
// closed, and one function is one place to read that off.
//
// Every field is nil-able, and nil means "there is nothing to sweep" rather than
// "something is wrong": no database means no session service, and an un-configured
// login budget means no second limiter. Neither may stop the process from booting.
type backgroundSweepers struct {
	// sessions sweeps expired session rows. Nil when there is no database.
	sessions sessionSweeper
	// sessionInterval is how often the session sweeper wakes, from
	// LEVER_SESSION_SWEEP_INTERVAL. Zero means no ticker, and the loop still
	// sweeps once on the way out.
	sessionInterval time.Duration
	// claim is the claim attempt budget's limiter. Nil when no claim budget is
	// configured.
	claim ratelimit.Limiter
	// login is the login initiation budget's limiter — a SECOND instance, not the
	// claim one. Nil when no login budget is configured.
	login ratelimit.Limiter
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
// ONE FUNCTION RATHER THAN THREE CALL SITES, and the reason is the join rather
// than the tidy-up: run() has to stop all three before `defer a.store.Close()`
// runs, in reverse order of their start, and a sweeper still holding a pool
// reference while the pool closes is a use-after-close rather than a leak. Three
// goroutines started from three places is three places to get that order wrong.
//
// Each sweeper gets its own cancellable context derived from ctx, so a shutdown
// stops all three at once and each join is independent: one sweeper failing to
// stop cannot keep the others running.
func runBackgroundSweepers(ctx context.Context, sweepers backgroundSweepers) {
	logger := sweepers.logger
	if logger == nil {
		logger = slog.Default()
	}

	// One context for all three, cancelled by the caller's ctx. runSweeper's own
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
	var claimDone, loginDone, sessionDone chan error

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

	// The three joins. Each waits for its own goroutine, so a sweeper that stopped
	// early is reported rather than left running behind a silent process.
	joinSweeper(claimDone, "claim budget", logger)
	joinSweeper(loginDone, "login budget", logger)
	joinSweeper(sessionDone, "session sweeper", logger)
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
