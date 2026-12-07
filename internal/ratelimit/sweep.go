package ratelimit

import (
	"context"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// maxSweepThreshold is the largest eviction window sweepThreshold will return.
//
// It is 2^62 nanoseconds, about 146 years -- a window no budget means and no
// entry lives to see, chosen only because it is far below time.Duration's ceiling
// so that halving it for the ticker cannot overflow. See sweepThreshold for why
// the product needs a cap at all.
const maxSweepThreshold = time.Duration(1) << 62

// maxSweepInterval caps the ticker interval Run derives, and the cap is a
// consequence of the eviction window rather than an independent policy.
//
// The sweeper wakes every sweepThreshold / 2, so the cap is
// maxSweepThreshold / 2 expressed as a literal: writing it as a division of the
// threshold would put the overflow back into the very guard meant to remove it.
// A budget whose window is clamped therefore ticks at the cap, which is no more
// often than the clamped window's own half.
const maxSweepInterval = maxSweepThreshold / 2

// sweepThreshold is how long an entry may go untouched before Sweep deletes it:
// one full refill, Burst x Interval (600s at the design's default budget).
//
// The window is exactly a refill so that eviction is lossless: an entry idle for
// a full refill holds a full bucket, so re-creating it on the next attempt costs
// the address nothing it had already earned.
//
// Derived from the budget rather than configured, which is what keeps the design's
// "three LEVER_ keys" claim true -- no fourth key is needed for the sweeper.
//
// The product is guarded, because Burst x Interval can overflow time.Duration and
// a wrapped product is not a large window, it is a NEGATIVE one: Sweep compares
// now.Sub(lastSeen) > threshold, so a negative threshold evicts every entry on
// every pass and the eviction arithmetic silently becomes "delete everything".
//
// This is layer two of the fail-open fix and it does not assume layer one. The
// config ceiling on LEVER_CLAIM_INTERVAL is 365 days, but LEVER_CLAIM_BURST has
// no upper bound at all, so Burst: math.MaxInt32 with the ceiling interval is a
// legal configuration whose product is about 2.8e23 ns against a ceiling of
// 9.2e18. Clamping to maxSweepThreshold makes the window "at least this long",
// which errs toward keeping an entry -- the lossless direction -- instead of
// discarding a client's budget.
func sweepThreshold(b config.PairingBudget) time.Duration {
	// A disabled budget has no window to speak of. Returning the zero duration
	// keeps sweepInterval's documented "zero means no ticker" shape intact,
	// which Run depends on: clamping this case to maxSweepThreshold would start
	// a ticker for a limiter that does nothing.
	if b.Burst <= 0 || b.Interval <= 0 {
		return 0
	}
	// Divided before multiplied, so the test cannot itself overflow: for any
	// Burst above the burst count that fits, the product is at or past the cap.
	if b.Burst > int(maxSweepThreshold/b.Interval) {
		return maxSweepThreshold
	}
	if threshold := time.Duration(b.Burst) * b.Interval; threshold > 0 {
		return threshold
	}
	// Only reachable if the division above rounds in the wrong direction on some
	// future Interval, so the guard is redundant with the one before it. It is
	// kept because the consequence of being wrong is silent mass eviction
	// rather than a compile error.
	return maxSweepThreshold
}

// sweepInterval is how often Run sweeps: half the eviction threshold (300s at the
// design's default budget).
//
// One wake-up per half window bounds steady-state memory at about 1.5x the live
// address set, which is the cheapest bound that still evicts before an entry can
// idle for a full refill and be counted twice. A shorter interval "to be safe"
// buys nothing and makes the sweeper contend with the request path for the same
// per-entry mutex.
//
// Like the threshold this derives from the budget, so no fourth LEVER_ key is
// needed. NOTE the zero result: a disabled budget (Burst <= 0 or Interval <= 0)
// yields 0 here, because zero multiplied by anything is zero. Run must treat 0 as
// "no ticker at all", and that is the right shape -- a limiter with no budget has
// nothing to sweep, so the next reader must NOT "fix" this by clamping to a
// minimum interval, which would start a ticker for a limiter that does nothing.
//
// Capped at maxSweepInterval because Run hands this value to time.NewTicker: an
// overflowed or non-positive interval there is the hazard the guard exists to
// remove, and a wrapped positive one is a ticker that fires at a rate nothing
// derived it from.
func sweepInterval(b config.PairingBudget) time.Duration {
	interval := sweepThreshold(b) / 2
	if interval > maxSweepInterval {
		return maxSweepInterval
	}
	return interval
}

// Sweep deletes every entry idle for longer than one full refill and returns how
// many it evicted.
//
// Deleting is lossless rather than a truncation of somebody's budget: an entry
// idle for Burst x Interval holds a full bucket by the arithmetic of a refill, so
// the next attempt from that address is treated exactly as if it had never been
// seen. The comparison is strictly greater, so an entry sitting at precisely the
// threshold survives one more pass.
//
// A disabled budget returns 0 without touching the map: nothing was ever
// created, so there is nothing to evict, and a hand-built zero Config must not
// sweep a map it never wrote.
func (m *Memory) Sweep(now time.Time) int {
	if m.budget.Burst <= 0 || m.budget.Interval <= 0 {
		return 0
	}

	threshold := sweepThreshold(m.budget)

	m.mu.Lock()
	defer m.mu.Unlock()

	evicted := 0
	for key, e := range m.entries {
		if now.Sub(e.lastSeen) > threshold {
			delete(m.entries, key)
			evicted++
		}
	}
	return evicted
}

// Run owns the sweeper's lifecycle and blocks until ctx is done, sweeping once
// more on the way out so a restart does not inherit a stale set. It JOINS its
// goroutine before returning -- nothing of the limiter is touched afterwards --
// and returns ctx.Err(), which is how the caller tells a clean shutdown from a
// crash. The goroutine announces its own exit through a channel, in the shape
// internal/server's Serve watcher uses.
//
// With the budget disabled there is NO ticker: sweepInterval is 0 there and
// Run waits on ctx.Done() only, still sweeping once on the way out. That branch
// is not a tidiness measure. time.NewTicker panics on a non-positive interval and
// a panic in this goroutine is unrecovered, so a disabled budget would take the
// whole process down on the first Run -- including the no-configuration boot path
// AGENTS.md promises still runs.
//
// cmd/lever owns this goroutine and joins it, exactly as it owns the store it
// opens; Server.Shutdown does not close Deps.Store, because whoever opened a
// resource owns closing it.
func (m *Memory) Run(ctx context.Context) error {
	interval := sweepInterval(m.budget)
	done := make(chan struct{})

	go func() {
		defer close(done)
		if interval <= 0 {
			// The budget is disabled, so sweepInterval is zero and there is
			// nothing to sweep on a schedule. Still sweep once on the way
			// out: it is a no-op on an empty map, and it keeps this branch
			// identical to the ticked one. NEVER construct a ticker here --
			// 0 panics, and this goroutine has no recover.
			<-ctx.Done()
			_ = m.Sweep(time.Now())
			return
		}

		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = m.Sweep(time.Now())
				return
			case tick := <-t.C:
				_ = m.Sweep(tick)
			}
		}
	}()

	<-done
	return ctx.Err()
}
