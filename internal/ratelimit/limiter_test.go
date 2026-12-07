package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/archimedes-codes/lever/internal/config"
)

// testNow is the fixed instant every test in this package drives. No test reads
// the wall clock to advance the budget: Allow takes `now`, and the seven
// x/time/rate functions that decide all take a time.Time, so the whole budget is
// a pure function of (state, now) and the tests carry no fake clock and no
// sleep. The convention comes from internal/store/store_pairing_test.go.
var testNow = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

// testKey is the address the single-key tests hammer.
const testKey = "192.0.2.1:1234"

// newTestLimiter builds a Limiter over the design's default budget: five
// attempts at once, then one per two minutes.
func newTestLimiter() Limiter {
	return New(config.PairingBudget{Burst: 5, Interval: 2 * time.Minute})
}

// TestAllowDrainsTheBurstThenGivesAnExactRetryAfter is the arithmetic contract.
//
// Every row is re-derivable from x/time/rate's reserveN, advance and
// durationFromTokens, and each is pinned here on purpose: if a library bump
// moves the budget, this test fails instead of lever silently shipping a
// different one. The numbers assume the bucket is FULL at testNow, which is
// true because rate.NewLimiter leaves Limiter.last as the zero time.Time and
// advance clamps `last` up to t without writing it -- so the first advance sees
// an elapsed time that saturates at time.maxDuration and a delta clamped to
// Burst. No "warm up the bucket" call is needed, and the rows are
// testNow-independent.
//
// Rows 6 and 7 are the two to be careful with. Row 6 is the first denial: the
// wait is exactly one interval, and the bucket is left at -1 rather than 0. Row
// 7 therefore waits two intervals, NOT one -- attempt 6's reservation *was* ok
// (ok is unconditionally true for n=1), so reserveN wrote lim.tokens = -1 inside
// its `if ok` block and attempt 7 is two tokens short. A test asserting 2m for
// row 7 encodes the wrong arithmetic and would pass only against a limiter that
// does not persist the shortfall.
//
// wantAllowed is asserted as carefully as wantRetryAfter: a Decision whose
// Allowed came from the reservation's OK predicate satisfies every RetryAfter
// figure in this table while denying nothing, because that predicate reads true
// on every over-budget attempt.
func TestAllowDrainsTheBurstThenGivesAnExactRetryAfter(t *testing.T) {
	tests := []struct {
		name           string
		calls          int
		offset         time.Duration
		wantAllowed    bool
		wantRetryAfter time.Duration
	}{
		{
			name:           "row 1 of 5: first attempt is inside the burst",
			calls:          1,
			offset:         0,
			wantAllowed:    true,
			wantRetryAfter: 0,
		},
		{
			name:           "rows 2-4 of 5: still inside the burst",
			calls:          4,
			offset:         0,
			wantAllowed:    true,
			wantRetryAfter: 0,
		},
		{
			name:           "row 5 of 5: the burst is exactly spent",
			calls:          5,
			offset:         0,
			wantAllowed:    true,
			wantRetryAfter: 0,
		},
		{
			name:           "row 6: the 6th immediate attempt waits one full interval",
			calls:          6,
			offset:         0,
			wantAllowed:    false,
			wantRetryAfter: 2 * time.Minute,
		},
		{
			name:           "row 7: the 7th immediate attempt waits two intervals, not one",
			calls:          7,
			offset:         0,
			wantAllowed:    false,
			wantRetryAfter: 4 * time.Minute,
		},
		{
			name:           "row 8: the 6th attempt one interval later waits a single interval",
			calls:          6,
			offset:         time.Minute,
			wantAllowed:    false,
			wantRetryAfter: time.Minute,
		},
		{
			name:           "row 9: the 6th attempt a full refill later is allowed again",
			calls:          6,
			offset:         10 * time.Minute,
			wantAllowed:    true,
			wantRetryAfter: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := newTestLimiter()

			// Rows whose offset is nonzero drain the burst at testNow and put
			// only the examined call at the offset -- that is what the figures
			// table means by "the 6th attempt at t0+1m". Making every call in
			// the row land on the offset would instead give one instant five
			// refills of refill before the sixth call, which is a different
			// experiment.
			warm := tc.calls - 1
			for i := range warm {
				if _, err := l.Allow(t.Context(), testKey, testNow); err != nil {
					t.Fatalf("warm-up call %d: Allow() = %v, want a nil error", i+1, err)
				}
			}

			at := testNow.Add(tc.offset)
			got, err := l.Allow(t.Context(), testKey, at)
			if err != nil {
				t.Fatalf("call at +%v: Allow() = %v, want a nil error", tc.offset, err)
			}

			if got.Allowed != tc.wantAllowed {
				t.Errorf("call %d at +%v: got.Allowed = %v, want %v",
					tc.calls, tc.offset, got.Allowed, tc.wantAllowed)
			}
			if got.RetryAfter != tc.wantRetryAfter {
				t.Errorf("call %d at +%v: got.RetryAfter = %v (%d ns), want %v (%d ns)",
					tc.calls, tc.offset, got.RetryAfter, int64(got.RetryAfter),
					tc.wantRetryAfter, int64(tc.wantRetryAfter))
			}
			// The invariant that makes the control fire, asserted on every row
			// as well as on its own below.
			if got.Allowed != (got.RetryAfter == 0) {
				t.Errorf("call %d: Allowed = %v but RetryAfter = %v; the two must agree",
					tc.calls, got.Allowed, got.RetryAfter)
			}
		})
	}
}

// TestAllowDeniesWithAllowedFalseNotJustANonZeroRetryAfter is the C1 regression
// test, deliberately kept tiny so it fails with the clearest possible message.
//
// golang.org/x/time/rate's reservation OK predicate looks like "was this allowed"
// and is not: reserveN computes ok = n <= burst && waitDuration <=
// maxFutureReserve, ReserveN passes maxFutureReserve = InfDuration, and with
// n = 1 and burst >= 1 that is unconditionally true -- a denied attempt returns a
// nonzero wait WITHOUT flipping ok. Mapping Decision.Allowed from that predicate
// therefore reports true on every attempt and nothing ever answers 429: a
// control that is inert while looking implemented. Burst: 1 means the second call
// is denied, so such an implementation fails here on the second row rather than
// hiding behind a table of RetryAfter figures it would satisfy anyway.
func TestAllowDeniesWithAllowedFalseNotJustANonZeroRetryAfter(t *testing.T) {
	l := New(config.PairingBudget{Burst: 1, Interval: 2 * time.Minute})

	first, err := l.Allow(t.Context(), testKey, testNow)
	if err != nil {
		t.Fatalf("first Allow() = %v, want a nil error", err)
	}
	if !first.Allowed || first.RetryAfter != 0 {
		t.Errorf("first Allow() = %+v, want {Allowed:true RetryAfter:0}", first)
	}

	second, err := l.Allow(t.Context(), testKey, testNow)
	if err != nil {
		t.Fatalf("second Allow() = %v, want a nil error", err)
	}
	if second.Allowed {
		t.Errorf("second Allow(): got.Allowed = true, want false -- the burst is spent, so " +
			"this attempt must be denied (an Allowed derived from the reservation's OK " +
			"predicate is true here)")
	}
	if second.RetryAfter != 2*time.Minute {
		t.Errorf("second Allow(): got.RetryAfter = %v, want %v", second.RetryAfter, 2*time.Minute)
	}

	// A third denial keeps accruing: the bucket is at -1 after the second call,
	// so this one is two tokens short and waits two intervals.
	third, err := l.Allow(t.Context(), testKey, testNow)
	if err != nil {
		t.Fatalf("third Allow() = %v, want a nil error", err)
	}
	if third.Allowed {
		t.Error("third Allow(): got.Allowed = true, want false")
	}
	if third.RetryAfter != 4*time.Minute {
		t.Errorf("third Allow(): got.RetryAfter = %v, want %v (one more interval than the second)",
			third.RetryAfter, 4*time.Minute)
	}
}

// TestDecisionIsSelfConsistent pins the property internal/server will branch on:
// a Decision is allowed exactly when its RetryAfter is zero. It is asserted
// independently of the table above because it is the invariant the 429 rendering
// rests on, and because it must hold on every path -- allowed, denied, disabled
// budget and cancelled context, where both fields are zero because the Decision
// is the zero value.
func TestDecisionIsSelfConsistent(t *testing.T) {
	cases := []struct {
		name   string
		budget config.PairingBudget
		calls  int
		offset time.Duration
	}{
		{name: "default budget, inside the burst", budget: config.PairingBudget{Burst: 5, Interval: 2 * time.Minute}, calls: 5},
		{name: "default budget, past the burst", budget: config.PairingBudget{Burst: 5, Interval: 2 * time.Minute}, calls: 8},
		{name: "default budget, after a refill", budget: config.PairingBudget{Burst: 5, Interval: 2 * time.Minute}, calls: 6, offset: 10 * time.Minute},
		{name: "single-attempt budget", budget: config.PairingBudget{Burst: 1, Interval: 2 * time.Minute}, calls: 3},
		{name: "absurd budget", budget: config.PairingBudget{Burst: 1, Interval: 1000 * time.Hour}, calls: 3},
		{name: "disabled budget, all zero", budget: config.PairingBudget{}, calls: 10},
		{name: "disabled budget, burst only", budget: config.PairingBudget{Burst: 0, Interval: 2 * time.Minute}, calls: 10},
		{name: "disabled budget, interval only", budget: config.PairingBudget{Burst: 5}, calls: 10},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := New(tc.budget)
			at := testNow.Add(tc.offset)
			for i := 1; i <= tc.calls; i++ {
				got, err := l.Allow(t.Context(), testKey, at)
				if err != nil {
					t.Fatalf("call %d: Allow() = %v, want a nil error", i, err)
				}
				if got.Allowed != (got.RetryAfter == 0) {
					t.Errorf("call %d: Allowed = %v but RetryAfter = %v", i, got.Allowed, got.RetryAfter)
				}
				// Nothing this package produces may be the library's sentinel.
				if got.RetryAfter == rate.InfDuration {
					t.Fatalf("call %d: RetryAfter = rate.InfDuration (%d ns); every Decision "+
						"this package returns must be a finite, header-safe duration", i, int64(got.RetryAfter))
				}
			}
		})
	}
}

// TestRetryAfterIsFiniteEvenForAnAbsurdBudget proves the two-value shape of
// Decision.RetryAfter from the other end: even a budget no config produces still
// yields a finite, exact wait, so there is no "infinite" case for internal/server
// to plan a header path around.
//
// The equality is exact but only because of truncation. limit = 1/3.6e6 per
// second, so durationFromTokens(1) = (1/limit) x 1e9 lands on 3600000000000000.5
// in float64 and Go's float-to-int conversion truncates toward zero to
// 3600000000000000 ns -- precisely 1000h, and far below math.MaxInt64, so
// neither of InfDuration's branches is taken. The assertion is therefore written
// as 1000 * time.Hour and never as a literal nanosecond count.
func TestRetryAfterIsFiniteEvenForAnAbsurdBudget(t *testing.T) {
	l := New(config.PairingBudget{Burst: 1, Interval: 1000 * time.Hour})

	first, err := l.Allow(t.Context(), testKey, testNow)
	if err != nil {
		t.Fatalf("first Allow() = %v, want a nil error", err)
	}
	if !first.Allowed || first.RetryAfter != 0 {
		t.Errorf("first Allow() = %+v, want {Allowed:true RetryAfter:0}", first)
	}

	got, err := l.Allow(t.Context(), testKey, testNow)
	if err != nil {
		t.Fatalf("second Allow() = %v, want a nil error", err)
	}
	if got.Allowed {
		t.Errorf("second Allow(): got.Allowed = true, want false -- Burst is 1 and it is spent")
	}
	if got.RetryAfter != 1000*time.Hour {
		t.Errorf("second Allow(): got.RetryAfter = %v, want exactly %v", got.RetryAfter, 1000*time.Hour)
	}
	if got.RetryAfter == rate.InfDuration {
		t.Fatal("RetryAfter must be finite: an absurd budget still yields an exact wait, and a " +
			"caller cannot cap the sentinel without special-casing it")
	}
}

// TestAllowPermitsEverythingWhenTheBudgetIsZero covers the "zero disables the
// budget" rule, which matches how an unset LEVER_DATABASE_URL means no store.
//
// The guard is in our code and deliberately not in the library's:
// rate.NewLimiter(rate.Every(0), 0) yields limit = Inf with burst 0, and
// reserveN returns ok = true for ANY n under Inf -- so an accidental Every(0)
// would silently permit unlimited attempts, the exact failure this package
// exists to prevent. Never rely on the library for the disabled case.
func TestAllowPermitsEverythingWhenTheBudgetIsZero(t *testing.T) {
	cases := []struct {
		name   string
		budget config.PairingBudget
	}{
		{name: "the all-zero PairingBudget a hand-built Config carries", budget: config.PairingBudget{}},
		{name: "a burst of zero with a real interval", budget: config.PairingBudget{Burst: 0, Interval: 2 * time.Minute}},
		{name: "a real burst with no interval", budget: config.PairingBudget{Burst: 5}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := New(tc.budget)
			for i := 1; i <= 10; i++ {
				got, err := l.Allow(t.Context(), testKey, testNow)
				if err != nil {
					t.Fatalf("call %d: Allow() = %v, want a nil error", i, err)
				}
				if !got.Allowed {
					t.Errorf("call %d: got.Allowed = false, want true -- a disabled budget permits everything", i)
				}
				if got.RetryAfter != 0 {
					t.Errorf("call %d: got.RetryAfter = %v, want 0", i, got.RetryAfter)
				}
			}
		})
	}
}

// TestAllowReportsACancelledContextAndSpendsNothing pins the ctx check's
// ordering. It runs first, before the bucket is touched, so a request that is
// already over spends no token: the caller gets context.Canceled and the client's
// budget is untouched.
func TestAllowReportsACancelledContextAndSpendsNothing(t *testing.T) {
	t.Run("a cancelled context", func(t *testing.T) {
		l := New(config.PairingBudget{Burst: 1, Interval: 2 * time.Minute})

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		got, err := l.Allow(ctx, testKey, testNow)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Allow() error = %v, want context.Canceled", err)
		}
		if got != (Decision{}) {
			t.Errorf("Allow() = %+v, want the zero Decision on the error path", got)
		}

		// The part that matters: the cancelled call consumed nothing, so the
		// single-token burst is still whole.
		live, err := l.Allow(t.Context(), testKey, testNow)
		if err != nil {
			t.Fatalf("Allow() after cancel = %v, want a nil error", err)
		}
		if !live.Allowed || live.RetryAfter != 0 {
			t.Errorf("Allow() on a live context = %+v, want {Allowed:true RetryAfter:0}: "+
				"the cancelled call must not have spent the token", live)
		}
	})

	t.Run("an expired deadline", func(t *testing.T) {
		l := New(config.PairingBudget{Burst: 1, Interval: 2 * time.Minute})

		ctx, cancel := context.WithTimeout(t.Context(), 0)
		defer cancel()

		got, err := l.Allow(ctx, testKey, testNow)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Allow() error = %v, want context.DeadlineExceeded", err)
		}
		if got != (Decision{}) {
			t.Errorf("Allow() = %+v, want the zero Decision on the error path", got)
		}
	})
}

// TestAllowKeysByClientAddress is the test that fails if newEntry is ever changed
// to build a bucket per call: a per-call bucket re-anchors to its own
// construction instant every call (advance clamps `last` up to t but never writes
// lim.last), so it would grant Burst attempts on every single call and the second
// call for the same key would be allowed. It also fails if Allowed were derived
// from the reservation's OK predicate, for the same reason as
// TestAllowDeniesWithAllowedFalseNotJustANonZeroRetryAfter.
func TestAllowKeysByClientAddress(t *testing.T) {
	l := New(config.PairingBudget{Burst: 1, Interval: 2 * time.Minute})
	const other = "198.51.100.7:9"

	first, err := l.Allow(t.Context(), testKey, testNow)
	if err != nil {
		t.Fatalf("first Allow() = %v, want a nil error", err)
	}
	if !first.Allowed || first.RetryAfter != 0 {
		t.Errorf("first Allow(%q) = %+v, want {Allowed:true RetryAfter:0}", testKey, first)
	}

	second, err := l.Allow(t.Context(), testKey, testNow)
	if err != nil {
		t.Fatalf("second Allow() = %v, want a nil error", err)
	}
	if second.Allowed {
		t.Error("second Allow() for the same address: got.Allowed = true, want false")
	}
	if second.RetryAfter != 2*time.Minute {
		t.Errorf("second Allow(): got.RetryAfter = %v, want %v", second.RetryAfter, 2*time.Minute)
	}

	// A different address has its own bucket, untouched, at the same instant.
	otherAddr, err := l.Allow(t.Context(), other, testNow)
	if err != nil {
		t.Fatalf("Allow(%q) = %v, want a nil error", other, err)
	}
	if !otherAddr.Allowed || otherAddr.RetryAfter != 0 {
		t.Errorf("Allow(%q) = %+v, want {Allowed:true RetryAfter:0}: the budget is per address",
			other, otherAddr)
	}
}

// TestAllowIsSafeForConcurrentCallers is the concurrency pin. A map without the
// mutex, or a rate.Limiter held by value and copied, fails here and nowhere else,
// so it is written to be run under -race: 32 goroutines over 250 addresses, all
// through one Limiter.
func TestAllowIsSafeForConcurrentCallers(t *testing.T) {
	l := New(config.PairingBudget{Burst: 1000, Interval: time.Minute})

	const (
		workers     = 32
		callsPer    = 25
		addressPool = 250
	)

	errs := make(chan error, workers*callsPer)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range callsPer {
				key := fmt.Sprintf("192.0.2.%d:%d", (worker*callsPer+i)%addressPool, 8080+i%50)
				if _, err := l.Allow(t.Context(), key, testNow); err != nil {
					errs <- fmt.Errorf("worker %d, call %d: %w", worker, i, err)
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Error(err)
	}
}
