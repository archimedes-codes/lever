// Package ratelimit is the per-client-address attempt budget lever puts in front
// of POST /v1/pairing/claim — the one route in /v1 an unauthenticated client
// can reach with no session and no device token. (The website's front-door
// routes in internal/web are credential-free pre-session too; they are not
// /v1, and this package serves no one but the claim route's server package.)
//
// The package holds no HTTP. It decides and returns a Decision; rendering it as
// a JSON 429 with a Retry-After header is internal/server's job, and the split is
// the one auth.RequireDeviceToken already makes. It never imports net/http.
//
// Policy and rendering are separated because internal/server deliberately does
// not own business rules (ARCHITECTURE.md, the package-owner table).
//
// What the budget buys is a resource bound, not immunity from guessing: a wrong
// guess costs two round trips plus a transaction against a pool with no query
// deadline, and the budget stops one address from spending that without limit.
// It does not make codes easier or harder to find.
package ratelimit

import (
	"context"
	"math"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/archimedes-codes/lever/internal/config"
)

// Decision is what a Limiter decided about one attempt.
type Decision struct {
	// Allowed reports whether this attempt is within the budget: true exactly
	// when RetryAfter is zero. That equivalence is the whole of the control --
	// a false Allowed is what the caller renders as a 429, so the two fields
	// can never disagree.
	Allowed bool
	// RetryAfter is how long the client should wait before its next attempt.
	//
	// The value has exactly two shapes, and that is all there is: it is zero
	// when Allowed is true, and a finite, positive wait when Allowed is false.
	// DelayFrom returns rate.InfDuration only from its `!r.ok` branch, and
	// reserveN sets ok = true for every n = 1 reservation this package can build
	// (it compares the wait against ReserveN's maxFutureReserve, which is
	// InfDuration), so that branch is unreachable through Allow.
	//
	// InfDuration is nevertheless NOT an impossible value overall, and the earlier
	// claim that it was is corrected here. Allow substitutes a wait of its own
	// when durationFromTokens' float arithmetic wraps waitDuration to a negative
	// at the top of the duration range -- see the guard in Allow, which records
	// the measured mechanism -- and for the degenerate intervals in that band the
	// substitute IS math.MaxInt64, which is what InfDuration equals. Both are
	// unreachable from a loaded Config, because internal/config caps
	// LEVER_CLAIM_INTERVAL at 365 days.
	//
	// What the invariant guarantees without exception is the part that matters:
	// a denial never carries a zero or negative wait, which is the only shape that
	// would make Allowed and RetryAfter disagree. The wait is bounded by
	// durationFromTokens' own cap at roughly 292 years for every budget value, and
	// by Allow's clamp above that.
	//
	// internal/server still caps the header as defence in depth on a value that
	// is already finite; the cap is not what makes the header safe.
	RetryAfter time.Duration
}

// Limiter bounds how many attempts one client address may make in lever's
// pairing-claim budget. It has exactly two methods: Run, on the concrete type,
// owns the sweeper's lifecycle and is deliberately not part of this interface,
// because internal/server's dependency slot needs only the nil check.
type Limiter interface {
	// Allow reports whether key may make one more attempt, spending one of its
	// budget when it may.
	//
	// key is the client address, resolved by the caller: this package consumes
	// the string it is handed and never produces it. internal/server resolves it
	// with its own resolver, which believes X-Forwarded-For only from a peer in
	// LEVER_TRUSTED_PROXIES and walks the chain right-to-left — so with no
	// allowlist configured, the default, the key is the TCP peer and a header
	// cannot rename it. Behind a configured proxy the key is the address that
	// proxy connected from, which is the best any address-keyed control can do:
	// a client address is an unverified claim about a network path, so this is a
	// rate bound and never an identity.
	//
	// The signature takes a string rather than a resolved type on purpose. The
	// resolution is lever's policy and lives in one place; making this interface
	// know about prefixes would spread that policy into every budget.
	//
	// now is passed in rather than read from the clock because the two sets the
	// library offers are disjoint: seven x/time/rate functions that decide take
	// a time.Time and none of them takes a context.Context. Carrying now
	// explicitly makes the decision a pure function of (state, now), so the
	// tests drive a value instead of sleeping and no fake clock is needed.
	//
	// The only error Allow can return is ctx.Err(), checked before the bucket is
	// touched: on that path the Decision is the zero value and no token is
	// spent, so a request that is already over costs the client nothing.
	Allow(ctx context.Context, key string, now time.Time) (Decision, error)
	// Sweep drops entries idle for longer than the budget's refill window and
	// returns how many it evicted.
	Sweep(now time.Time) int
}

// Memory is Limiter: one token bucket per client address, held in a map behind
// a mutex. It is safe for concurrent use.
//
// Each bucket is a *rate.Limiter held by POINTER, never by value: rate.Limiter
// embeds a sync.Mutex, so a value-holding struct cannot be copied without tripping
// govet's copylocks, which is enabled here via enable-all.
type Memory struct {
	mu      sync.Mutex
	budget  config.AttemptBudget
	entries map[string]*entry
}

// entry is one address's state: the bucket itself and when it was last touched.
//
// The two together run to about 112 bytes per address -- rate.Limiter is roughly
// 80 bytes (a mutex, two floats, two time.Time values and an int) and lastSeen is
// another 24, plus the map slot. At 10,000 addresses that is about 1.1 MB, which
// is what keeps an unbounded key space affordable; the design's ~64 B figure is
// wrong by about 60% because time.Time is 24 bytes and rate.Limiter carries two
// of them.
type entry struct {
	lim      *rate.Limiter
	lastSeen time.Time
}

// newEntry builds one address's bucket. It is the ONLY place a *rate.Limiter is
// constructed in this package, and that is load-bearing.
//
// rate.NewLimiter starts tokens at burst and leaves last as the zero time.Time;
// advance clamps `last` up to t but never writes lim.last. A bucket built per
// call therefore has elapsed = 0 against its own construction instant, tokens
// still at burst, and it grants burst attempts on every single call forever --
// a limiter that looks like it works and never drains.
//
// The same clamp is why a bucket that IS kept starts full at any given instant:
// the first advance against the zero `last` sees an elapsed time that saturates
// at time.maxDuration, and the resulting delta is capped at burst. Callers may
// therefore treat a fresh or long-idle entry as a full bucket, which is what
// makes an idle eviction lossless.
func newEntry(b config.AttemptBudget, now time.Time) *entry {
	return &entry{
		lim:      rate.NewLimiter(rate.Every(b.Interval), b.Burst),
		lastSeen: now,
	}
}

// New builds a Limiter enforcing b's budget. A zero or negative Burst, or a zero
// or negative Interval, DISABLES the budget: every Allow permits with a zero
// RetryAfter, Sweep evicts nothing, and Run starts no ticker. That matches how an
// unset LEVER_DATABASE_URL means no store, and it keeps lever's "boots with no
// configuration" property true for a hand-built zero Config.
//
// The disabled case is decided here and deliberately not delegated to the
// library: rate.Every(0) is Inf, and reserveN returns ok = true for any n under
// an Inf limit, so an accidental Every(0) would silently permit unlimited
// attempts -- precisely the failure this package exists to prevent.
func New(b config.AttemptBudget) Limiter {
	return &Memory{
		budget:  b,
		entries: make(map[string]*entry),
	}
}

// Allow reports whether key may make one more attempt at now, spending one unit
// of its budget when it may. See Limiter.Allow for the key's precondition and
// for why now is a parameter.
func (m *Memory) Allow(ctx context.Context, key string, now time.Time) (Decision, error) {
	// Checked first, before the bucket is touched, so a request whose context is
	// already dead costs the client no budget. rate has no non-blocking path that
	// takes a context, so this part is ours.
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}

	// A disabled budget permits everything. Retained separately from the bucket
	// because the library cannot express it safely (see New).
	if m.budget.Burst <= 0 || m.budget.Interval <= 0 {
		return Decision{Allowed: true}, nil
	}

	m.mu.Lock()
	e, ok := m.entries[key]
	if !ok {
		e = newEntry(m.budget, now)
		m.entries[key] = e
	}
	// Set unconditionally, on denied attempts as well as allowed ones: an address
	// that stays over budget and stops knocking must still age out, or it is
	// budget-free forever.
	e.lastSeen = now
	// One token. ReserveN rather than AllowN because AllowN returns a bare bool
	// and RetryAfter needs the wait, which only a Reservation carries.
	r := e.lim.ReserveN(now, 1)
	m.mu.Unlock()

	// The wait is the decision, and it is computed once so both fields cannot
	// disagree: DelayFrom returns timeToAct - now, and reserveN sets timeToAct
	// from the wait it charged for, so a nonzero delay means the bucket could not
	// cover this attempt.
	//
	// Never decide from the reservation's OK predicate here. reserveN's ok is
	// n <= burst && wait <= maxFutureReserve with maxFutureReserve = InfDuration
	// and n = 1, so ok is unconditionally true even on a denial: it is the
	// library's throttle predicate ("may this ever be granted, if you wait"),
	// and mapping it would ship a control that reports true on every attempt and
	// never answers 429. And never the reservation's no-argument Delay either --
	// that is DelayFrom(time.Now()) and would disagree with the clock the
	// reservation was made against.
	delay := r.DelayFrom(now)

	// A zero delay from a bucket that is already in debt is not a permission.
	//
	// The cause is a FLOAT ROUNDING BOUNDARY at the top of the duration range, and
	// an earlier note here described a different mechanism that does not happen.
	// Corrected from measurements of the pinned golang.org/x/time v0.15.0, so the
	// next reader does not go looking for a bug that is not there.
	//
	// What actually happens, at an interval of math.MaxInt64 or within a
	// MICROSECOND of it: durationFromTokens converts the shortfall to a wait
	// through an intermediate float64 -- (tokens / float64(limit)) *
	// float64(time.Second) -- and that product lands exactly on the boundary of
	// float64(math.MaxInt64). Depending on the rounding it comes out either just
	// under 2^63, which the `duration > float64(math.MaxInt64)` cap catches and
	// returns as InfDuration, or just over it, and the conversion of a float64 of
	// 2^63 to int64 OVERFLOWS to math.MinInt64. waitDuration is then negative.
	//
	// A negative waitDuration is what breaks the decision, and it breaks it
	// silently:
	//   - ok is `n <= burst && waitDuration <= maxFutureReserve`, and maxFutureReserve
	//     is InfDuration, so a negative wait SATISFIES it. ok stays TRUE, the
	//     `if ok` block runs, and the bucket IS DEBITED -- lim.tokens goes
	//     5, 4, 3, 2, 1, 0, -0.999987, -1.999987 as normal. An earlier version of
	//     this comment claimed the opposite -- that reserveN "leaves the bucket
	//     UNDEBITED" and "the bucket stays full forever". That is FALSE. A future
	//     reader must not go looking for an undrained bucket; it drains exactly as
	//     it always does.
	//   - r.timeToAct = t.Add(waitDuration) is now t.Add(math.MinInt64), which is
	//     exactly t -- the negative offset cancels the addition.
	//   - DelayFrom(t) therefore computes timeToAct.Sub(t) == 0, and
	//     `Allowed: delay == 0` reads that as PERMISSION. That is the fail-open.
	//
	// So the bucket is debited, ok is true, and the delay is zero. All three are
	// true at once, and that combination -- not a full bucket -- is the signature.
	//
	// The band is narrow and its edges are measured, not estimated:
	//   - math.MaxInt64            -> wait wraps to MinInt64, delay 0, FAILS OPEN
	//   - math.MaxInt64 - 100ns    -> identical, FAILS OPEN
	//   - math.MaxInt64 - 1us      -> wait 9223372036854774784, positive, denies
	//   - math.MaxInt64 - 1s       -> positive wait, denies
	//   - 365 days, 1000h, 2m      -> positive exact waits, deny correctly
	// Roughly ONE MICROSECOND wide at the very top of the range. An earlier note
	// here said "roughly 146 years and up"; that is FALSE -- 146 years is
	// math.MaxInt64 in years, and every interval from a few years up to
	// MaxInt64 - 1us denies correctly. The corruption is confined to the top.
	//
	// Because the exact wait is not computable at a rounding boundary, this guard
	// is a HEURISTIC and not a precise recovery: it can only say "the library's
	// number here is not a number", and substitute a wait of its own. It is not a
	// repair of the reservation, and it does not pretend to be.
	//
	// Detecting it needs the tokens reserveN left behind, and Limiter.Tokens is
	// the only read the package has. The signature below is what separates the two
	// cases that can both report a zero-ish delay: an honest drain always leaves
	// the bucket in (-1, 0] -- measured -0.996162 at 365 days and -0.966382 at
	// 1000h, because a single n = 1 debit cannot take a float64 that far -- while
	// the wrapped case reads -0.999987 at math.MaxInt64, which is in that same
	// band. Tokens() cannot separate them on its own; what does separate them is
	// the delay, and the bound is kept at <= 0 for the reason recorded on the
	// comparison just below.
	//
	// The substituted wait is one interval, or the largest count of intervals that
	// fits in a positive time.Duration when one interval would not. The bound is
	// maxInt64/interval, and it exists because rate.InfDuration IS math.MaxInt64:
	// for an interval above roughly 292 years a single interval is exactly the
	// sentinel Decision.RetryAfter documents as impossible.
	//
	// What the clamp therefore guarantees is finite, positive and non-wrapping --
	// never zero, which DelayFrom would read as permission. It does NOT guarantee
	// "not the sentinel": at the very top of the range the largest honest wait IS
	// MaxInt64, and refusing to say so would mean admitting the attempt instead.
	// internal/server caps the rendered header at 600s, so the sentinel never
	// reaches the wire; what this protects is the Decision's own contract.
	//
	// The bound is `<= 0` and NOT `< -1`, deliberately. Tightening it to `< -1`
	// would read as "only corruption can be below -1", but the corruption itself
	// reads -0.999987, which is ABOVE -1: measured across math.MaxInt64,
	// MaxInt64-100ns, MaxInt64-1ns, -2ns, -10ns, -50ns, -99ns, -100ns and -101ns,
	// and across bursts of 1, 3, 5 and 100, Tokens() reads -0.999987 every single
	// time. `< -1` misses the corruption on every one of them, re-admits the
	// over-budget attempt, and fails all three regression tests in this package.
	// The false-positive it was meant to remove cannot occur: a LEGITIMATE drain
	// never reports a zero delay, because reserveN charges it a positive wait, so
	// the `delay == 0` half already excludes it. See
	// TestAllowDoesNotMistakeADrainedBucketForTheOverflowGuard.
	if delay == 0 && e.lim.Tokens() <= 0 {
		delay = time.Duration(maxSafeMultiple(m.budget.Interval)) * m.budget.Interval
		// One interval of an interval at the top of the range IS math.MaxInt64,
		// which is what rate.InfDuration equals, so the substitute is the sentinel
		// there however the multiple is computed -- maxSafeMultiple(MaxInt64) is 1,
		// and 1 x MaxInt64 is MaxInt64. Leaving it would be a lie in the other
		// direction: the honest wait really is that long, and the alternative to
		// saying so is admitting the attempt. Neither is reachable from a loaded
		// Config: LEVER_CLAIM_INTERVAL is capped at 365 days.
		if delay <= 0 {
			delay = rate.InfDuration
		}
	}

	return Decision{Allowed: delay == 0, RetryAfter: delay}, nil
}

// maxSafeMultiple is the largest count of intervals that multiplies out to a
// positive time.Duration, and it is what keeps Allow's overflow guard from
// substituting a wait that is itself a wrapped negative.
//
// The division is the bound: for any n above maxInt64/interval the product
// time.Duration(n) * interval leaves the positive range, because rate.InfDuration
// IS math.MaxInt64 and the next multiple above it is negative.
//
// The `n < 1` case is NOT a clamp to 1 and no longer reads as one. It is reached
// only when interval > maxInt64, which no time.Duration can express, so n can
// never come out below 1 for a real interval; returning 1 is simply the value
// the quotient already has, and there is nothing being raised to it. An earlier
// version of this comment said the clamp existed "so an interval at the very top
// of the range still yields a wait rather than a zero that reads as permission".
// That was wrong twice over: one interval at the top of the range is not zero,
// and at math.MaxInt64 the quotient is already 1, so 1 x MaxInt64 = MaxInt64 --
// the sentinel the caller then has to handle. Keeping the branch is still right,
// because a helper that could return 0 or a negative multiple would be a trap for
// the next caller; it just is not doing any work here, and it must not be
// described as if it were.
func maxSafeMultiple(interval time.Duration) int64 {
	if interval <= 0 {
		return 1
	}
	n := int64(math.MaxInt64) / int64(interval)
	if n < 1 {
		return 1
	}
	return n
}
