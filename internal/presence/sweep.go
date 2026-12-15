package presence

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// maxSweepInterval caps the ticker interval sweepInterval derives.
//
// It is 2^62 nanoseconds, about 146 years, which is the cap ratelimit's own
// maxSweepInterval uses and the reason for its shape: it is far below
// time.Duration's ceiling, so a ticker period derived from it cannot overflow.
// Writing it as `maxSweepThreshold / 2` instead would put the overflow back into the
// very guard meant to remove it, which is why the constant is spelled out.
//
// THE CAP IS CARRIED FOR SHAPE'S SAKE, AND SAYING SO IS THE POINT OF THIS PARAGRAPH.
// For sweepInterval it can never bind. The largest TTL time.Duration can hold is
// maxInt64, whose half is maxInt64/2 = 2^62 - 1, which is ONE NANOSECOND BELOW this
// cap; the smallest TTL that would make the half exceed it is 2 x 2^62 + 1, which no
// time.Duration can express. So `ttl / 2 > maxSweepInterval` is false for every
// expressible input, and TestSweepIntervalHalvesTheTTLAndIsCapped pins that as the
// reason the table has no clamping row rather than leaving a reader to assume the cap
// is load-bearing.
//
// What the cap DOES protect against is the value it stands in for: Run hands its
// result straight to time.NewTicker, which panics on a non-positive or overflowed
// interval. A future caller that derives an interval from something other than a
// plain halving -- a product, a sum, a config value already in nanoseconds -- gets a
// bound to clamp against instead of a panic, and ratelimit needs the same bound for
// exactly that reason.
const maxSweepInterval = time.Duration(1) << 62

// sweepInterval is how often Run sweeps: half the lease TTL.
//
// One wake-up per half window bounds steady-state memory at about 1.5x the live
// device set and evicts a lease well before it is stale enough to matter, which is
// the same trade ratelimit makes with half its eviction threshold. A shorter interval
// "to be safe" buys nothing and makes the sweeper contend with the beat path for the
// same per-device mutex.
//
// CAPPED, and the cap is honest about what it does and does not do. It cannot bind
// for a plain halving: the largest TTL time.Duration holds is maxInt64, whose half is
// one nanosecond below the cap, so no expressible TTL is ever clamped (see
// maxSweepInterval, and the table in the tests that says so rather than implying a
// clamp that never happens). The cap is there for a future caller deriving an
// interval some other way, and for the hazard it stands in for.
//
// What a halving CAN produce, and what Run's guard is for, is a NEGATIVE interval. A
// TTL above about 585 years -- which is half of roughly 1170 years, so within the
// expressible range -- halves to a negative duration, and a negative interval is the
// failure mode this package exists to prevent rather than a crash: it lands in Run's
// own `interval <= 0` branch and silently becomes "sweep never", so every lease ever
// written stays in the map forever and the registry reports devices that stopped
// beating months ago. A wrapped POSITIVE interval is the same trap from the other
// side: a TTL of 2^62 + 1 nanoseconds is inexpressible as a positive duration and
// reads as about 146 years, a ticker that fires at a rate nothing derived it from.
//
// So no upper bound can be the whole answer here, which is why Run refuses a
// non-positive ttl outright instead of inheriting ratelimit's "zero means no ticker"
// reading. The cap handles the case a value can reach; Run's guard handles the case a
// value cannot.
//
// config.Load already rejects a non-positive LEVER_PRESENCE_SWEEP_INTERVAL, so
// overflow is unreachable through configuration; the guard is what makes the package
// safe against a hand-built value, which is the only way this function can still be
// handed something it exists to refuse.
func sweepInterval(ttl time.Duration) time.Duration {
	interval := ttl / 2
	if interval > maxSweepInterval {
		return maxSweepInterval
	}
	return interval
}

// Run owns the sweeper's lifecycle and blocks until ctx is done, sweeping once more
// on the way out so a restart does not inherit a stale set. It JOINS its goroutine
// before returning -- nothing of the registry is touched afterwards -- and returns
// ctx.Err(), which is how the caller tells a clean shutdown from a crash.
//
// This is ratelimit.Memory.Run's shape exactly: a done channel, an inner goroutine,
// an `interval <= 0` branch that waits on ctx.Done() and sweeps once on the way out
// rather than constructing a zero ticker, a time.NewTicker with defer t.Stop(), a
// final sweep on ctx.Done(), and return ctx.Err(). The goroutine announces its own
// exit through a channel, in the shape internal/server's Serve watcher uses.
//
// It is a METHOD on *Memory rather than a method on Registry for the same reason
// ratelimit.Memory.Run is not on Limiter: internal/server's Deps slot needs only the
// read methods, and cmd/lever owns the goroutine.
//
// ttl is passed in rather than read from config or from a field, for the same reason
// the TTL is a Beat argument: the package imports nothing of ours, so it cannot look
// up its own sweep period and cmd/lever hands it the one it configured.
//
// A NON-POSITIVE ttl returns an error rather than falling into the `interval <= 0`
// branch, and that is the one place this file departs from ratelimit.Memory.Run --
// on purpose, and the departure is the whole point. There, a zero interval means a
// DISABLED budget: a limiter with nothing to enforce has nothing to sweep, so "no
// ticker" is the correct answer and the branch guards a real configuration. Here a
// zero TTL has no such reading. cmd/lever only starts this goroutine when Targets are
// being registered, so a zero or negative sweep period means the registry is swept
// never while leases are being written to it -- the fail-open presence registry, and
// "no such thing as a registry that never sweeps" is a property worth stating at boot
// rather than discovering in a heap profile. A presence registry that stops sweeping
// does not fail closed, it fails STALE, so there is no safe way to accept it.
//
// The `interval <= 0` branch below is therefore unreachable from a successful call.
// It is kept because it is Run's documented shape and because the no-ticker path must
// not depend on a caller having checked something this function can no longer
// re-check.
func (m *Memory) Run(ctx context.Context, ttl time.Duration) error {
	if ttl <= 0 {
		return fmt.Errorf("presence: a sweep interval derived from a TTL of %v, want a positive "+
			"one: a registry that never sweeps keeps every expired lease forever", ttl)
	}

	interval := sweepInterval(ttl)
	done := make(chan struct{})

	go func() {
		defer close(done)
		if interval <= 0 {
			// Unreachable above -- Run has already refused the TTL that would
			// reach it -- but the branch is Run's shape, and the consequence of
			// being wrong here is a panic in a goroutine nothing recovers. STILL
			// sweep once on the way out: it is a no-op on an empty map, and it
			// keeps this branch identical to the ticked one. NEVER construct a
			// ticker here -- 0 panics, and this goroutine has no recover.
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

// Start is the package-level entry point: it blocks running m's sweeper until ctx is
// done, exactly as (*Memory).Run does.
//
// It exists because Run is a method on *Memory, and a caller that would rather write
// `presence.Start(ctx, m, ttl)` beside the other sweepers it starts can do so without
// naming the type in an expression -- the same reach-across-the-package shape
// ratelimit needs its sweeper_claim.go `sweeper` interface for. Both forms are the
// same goroutine, the same join and the same error, and Start is a one-line
// delegation rather than a second copy of the loop, so there is only ever one
// lifecycle to reason about.
//
// A nil registry is refused rather than passed through: *Memory's methods take pointer
// receivers, so a nil one reaches the first map access and panics inside a goroutine
// nothing recovers.
func Start(ctx context.Context, m *Memory, ttl time.Duration) error {
	if m == nil {
		return errors.New("presence: start a sweeper over a nil registry")
	}
	return m.Run(ctx, ttl)
}
