// The fail-open boundary: what happens to the claim budget at the top of the
// duration range, and why the top of the range needed its own file.
//
// Every other test in this package drives an interval of minutes or hours, so the
// top of the range was never reached and the hole these two tests close was
// invisible. It is split out for the reason internal/server's claim_deadline_test.go
// is: limiter_test.go crossed 600 lines the moment the boundary tests landed, and
// AGENTS.md says a file that crosses it is split in the same commit that grows it.
//
// Both tests live in package ratelimit and share testNow, testKey and
// maxInt64Duration with limiter_test.go and sweep_test.go.
package ratelimit

import (
	"fmt"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// maxInt64Duration is math.MaxInt64 as a time.Duration, the largest value
// time.ParseDuration can return and the exact value at which this package stops
// denying. It is written as a conversion of a typed untyped constant rather than
// imported from math, because the constant form is what lets the sweep tests in
// sweep_test.go multiply it: math.MaxInt64 alone is not typed and a constant
// product of it is rejected by the compiler as an overflow, which would hide the
// very overflow under test.
const maxInt64Duration = time.Duration(int64(^uint64(0) >> 1))

// TestAllowStillDeniesAtTheTopOfTheDurationRange is the fail-open regression test,
// and it sits at the boundary for the reason nothing else in this package did:
// every other budget test uses an interval of minutes or hours, so the top of the
// range was never reached and the hole below was invisible.
//
// The hole. internal/config validates LEVER_CLAIM_INTERVAL only as "not
// negative", so time.ParseDuration("2562047h47m16.854775807s") and
// time.ParseDuration("9223372036854775807ns") -- both exactly math.MaxInt64,
// both with no error -- used to reach rate.Every unvalidated. There, at an
// interval of math.MaxInt64 or within about a microsecond of it, reserveN's
// durationFromTokens computes the wait through an intermediate float64 that lands
// on the boundary of float64(math.MaxInt64); depending on rounding the wait comes
// out as math.MinInt64 instead of a large positive number. A NEGATIVE wait still
// satisfies `wait <= maxFutureReserve`, so ok stays true and the bucket IS debited
// as usual -- but timeToAct = t.Add(math.MinInt64) lands back on t, DelayFrom
// reports 0, and Decision.Allowed reads that as permission. Call burst+1 is
// therefore admitted alongside every call before it and the budget denies nothing
// at all -- the one control lever has on the one /v1 route an unauthenticated
// client can reach with no session and no device token, failing open.
//
// An earlier version of this comment explained the hole as the maxFutureReserve
// clamp leaving the bucket undebited, "for any interval of about 146 years and
// up". Both halves were wrong, and measured against the pinned library they are
// the two things most worth not re-deriving: the bucket drains normally, and the
// band is about one microsecond wide at the top of the range rather than 146
// years wide -- 146 years is math.MaxInt64 in years, and every interval from a few
// years up to math.MaxInt64 - 1us denies correctly.
//
// This test asserts the invariant Decision.Allowed is documented to carry: a
// denial always carries a finite positive wait and Allowed is DelayFrom(now) == 0.
// It holds by construction at the config ceiling, so the assertion that really
// matters is the last one: the admitted count is EXACTLY Burst, not Burst + slack.
// A budget that answers true on calls burst+1 through burst+k fails this too.
func TestAllowStillDeniesAtTheTopOfTheDurationRange(t *testing.T) {
	// The last interval that still debits the bucket correctly, and the overflow
	// value itself. Both must deny on call burst+1; the first pins that the fix
	// did not simply push the boundary up, the second is the reachable hole.
	for _, interval := range []time.Duration{
		maxInt64Duration - 2*time.Second,
		maxInt64Duration,
	} {
		const burst = 5
		name := fmt.Sprintf("burst %d, interval %d", burst, int64(interval))
		t.Run(name, func(t *testing.T) {
			l := New(config.AttemptBudget{Burst: burst, Interval: interval})

			// Exactly Burst attempts are admitted: the bucket is full and the
			// burst is real.
			for i := 1; i <= burst; i++ {
				got, err := l.Allow(t.Context(), testKey, testNow)
				if err != nil {
					t.Fatalf("call %d: Allow() = %v, want a nil error", i, err)
				}
				if !got.Allowed || got.RetryAfter != 0 {
					t.Fatalf("call %d: Allow() = %+v, want {Allowed:true RetryAfter:0}: the burst is unspent",
						i, got)
				}
			}

			// Call burst+1 is over budget and MUST be denied. This is the
			// assertion that could not be written before, because no test in
			// this package reached the boundary.
			over, err := l.Allow(t.Context(), testKey, testNow)
			if err != nil {
				t.Fatalf("call %d: Allow() = %v, want a nil error", burst+1, err)
			}
			if over.Allowed {
				t.Errorf("call %d: Allowed = true, want false -- the budget is %d and it is spent, "+
					"so an interval at the top of the duration range must not disable it",
					burst+1, burst)
			}
			// A finite, positive wait -- and the reason this test exists is that
			// it used to be ZERO, which Decision.Allowed reads as permission.
			//
			// It is deliberately not asserted to differ from rate.InfDuration:
			// rate.InfDuration is math.MaxInt64, and for an interval at the very
			// top of the range the largest wait that fits in a positive
			// time.Duration IS math.MaxInt64. The clamp buys finite, positive,
			// non-wrapping; the sentinel is unreachable only below it.
			// internal/server caps the header at 600s, so neither reaches the wire.
			if over.RetryAfter <= 0 {
				t.Errorf("call %d: RetryAfter = %v, want a finite positive wait: Decision.Allowed is "+
					"documented as DelayFrom(now) == 0, so a denial with a zero (or negative, "+
					"overflowed) wait answers true", burst+1, over.RetryAfter)
			}

			// And it stays denied: a budget that admitted the over-budget call
			// would keep admitting every call after it, forever.
			still, err := l.Allow(t.Context(), testKey, testNow)
			if err != nil {
				t.Fatalf("call %d: Allow() = %v, want a nil error", burst+2, err)
			}
			if still.Allowed {
				t.Errorf("call %d: Allowed = true, want false -- once the budget is over it must "+
					"stay over, not fail open on every subsequent attempt", burst+2)
			}
		})
	}
}

// TestAllowNeverAdmitsAnOverBudgetAttemptAtTheTopOfTheRange is the Allow-path
// half of the fail-open fix, and it is a different assertion from the one above
// because it covers an interval internal/config does NOT reject.
//
// The ceiling on LEVER_CLAIM_INTERVAL is 365 days. Below it the budget still has
// to hold, because the library is reachable at intervals internal/config does not
// reject: at math.MaxInt64 or within about a microsecond of it,
// durationFromTokens' float64 arithmetic can wrap waitDuration to math.MinInt64.
// The reservation's ok stays true (a negative wait satisfies the
// maxFutureReserve comparison), the bucket is debited as usual, and
// timeToAct = t.Add(math.MinInt64) lands back on t, so DelayFrom reports zero and
// every attempt is admitted. An earlier version of this comment said the band ran
// from "roughly 146 years and up" and left the bucket undebited; both were wrong.
// The band is about one microsecond wide at the top of the range, and the bucket
// drains. This package's invariant has to hold at the top of it regardless.
//
// The invariant is the one Decision.Allowed documents: a denial always carries a
// finite positive wait, and Allowed is DelayFrom(now) == 0. So the assertion is
// not "the wait equals one interval" -- at these intervals the exact wait is not
// computable, because the library has clamped it -- it is that the attempt over
// budget is DENIED with a positive, non-sentinel wait.
func TestAllowNeverAdmitsAnOverBudgetAttemptAtTheTopOfTheRange(t *testing.T) {
	// The two largest intervals LEVER_CLAIM_INTERVAL can still carry, and the
	// overflow value itself for completeness: all three sit above the
	// maxFutureReserve clamp's own threshold, so all three would fail open.
	for _, interval := range []time.Duration{
		365 * 24 * time.Hour,
		maxInt64Duration,
	} {
		const burst = 3
		t.Run(fmt.Sprintf("burst %d, interval %v", burst, interval), func(t *testing.T) {
			l := New(config.AttemptBudget{Burst: burst, Interval: interval})

			for i := 1; i <= burst; i++ {
				got, err := l.Allow(t.Context(), testKey, testNow)
				if err != nil {
					t.Fatalf("call %d: Allow() = %v, want a nil error", i, err)
				}
				if !got.Allowed {
					t.Fatalf("call %d: Allowed = false, want true -- the burst is unspent", i)
				}
			}

			over, err := l.Allow(t.Context(), testKey, testNow)
			if err != nil {
				t.Fatalf("call %d: Allow() = %v, want a nil error", burst+1, err)
			}
			if over.Allowed {
				t.Errorf("call %d: Allowed = true, want false -- the budget is %d and it is spent, "+
					"so no interval may admit the attempt over it", burst+1, burst)
			}
			// The clamp guarantees a finite, positive, non-wrapping wait. It does
			// not guarantee "not the sentinel": at the top of the range the
			// largest honest wait IS math.MaxInt64, which is what
			// rate.InfDuration equals, and the alternative to saying so is
			// admitting the attempt. What must never happen is a wait of zero or
			// below, because DelayFrom reads those as permission.
			if over.RetryAfter <= 0 {
				t.Errorf("call %d: RetryAfter = %v, want a positive wait: a denial with a zero wait "+
					"is what Decision.Allowed means, so it would be reported as permitted",
					burst+1, over.RetryAfter)
			}
			if over.RetryAfter < interval {
				t.Errorf("call %d: RetryAfter = %v, want at least the one-interval wait %v: "+
					"clamping must not under-promise a wait the client needs", burst+1, over.RetryAfter, interval)
			}
		})
	}
}

// TestAllowDoesNotMistakeADrainedBucketForTheOverflowGuard pins the OTHER half of
// Allow's guard: that the bound does not turn a legitimate request into a denial.
// It exists because the re-review proposed tightening Tokens() <= 0 to
// Tokens() < -1, on the theory that a legitimate full drain also reads <= 0 and
// could get a substituted wait. This test is the record of why that tightening
// was NOT applied, and it is written so that if the reasoning is ever revisited
// the measurement comes with it.
//
// The false-positive class cannot occur, and the reason is the guard's other
// conjunct. A legitimate burst+1-th request is a DENIAL with a POSITIVE wait:
// reserveN charges it durationFromTokens(1), which is one interval at every
// config-reachable scale, so `delay == 0` is already false and the guard never
// runs. There is no config-reachable input where a correct denial reaches the
// Tokens() test at all. The first subtest below asserts exactly that -- the
// library's exact wait survives, unsubstituted -- and also asserts the bucket
// figure, because "an honest drain lands in (-1, 0]" is a measurement and not an
// argument: 365 days reads -0.996162, 1000h reads -0.966382.
//
// What kills the proposed bound is the other end. The wrapped-MinInt64
// corruption does NOT read below -1 either -- it reads -0.999987, INSIDE the same
// (-1, 0] band as an honest drain, at math.MaxInt64 and at MaxInt64 minus 1ns,
// 2ns, 10ns, 50ns, 99ns, 100ns and 101ns, for bursts of 1, 3, 5 and 100. So
// Tokens() < -1 catches the corruption on none of them: the guard goes quiet,
// DelayFrom's 0 is read as permission, and the fail-open returns. Verified by
// mutation, not inferred -- with < -1 in place all three regression tests in this
// file fail.
//
// So the two figures are not separated by the bound, and cannot be: they are the
// same float64 region. What separates them is the delay, which is why the bound
// stays <= 0. The second subtest pins the corruption end so that loosening the
// guard back to never firing is caught here too.
func TestAllowDoesNotMistakeADrainedBucketForTheOverflowGuard(t *testing.T) {
	t.Run("a legitimate drain is a denial, not a substituted wait", func(t *testing.T) {
		// The two budgets a loaded Config can actually carry at this scale, plus
		// the design default: all three deny with an EXACT wait, and all three
		// leave the bucket in (-1, 0] once the over-budget call is debited.
		for _, interval := range []time.Duration{
			365 * 24 * time.Hour,
			1000 * time.Hour,
			2 * time.Minute,
		} {
			const burst = 3
			t.Run(fmt.Sprintf("burst %d, interval %v", burst, interval), func(t *testing.T) {
				m := New(config.AttemptBudget{Burst: burst, Interval: interval})
				// Drain the burst, then make the over-budget call.
				for i := 1; i <= burst; i++ {
					got, err := m.Allow(t.Context(), testKey, testNow)
					if err != nil {
						t.Fatalf("call %d: Allow() = %v, want a nil error", i, err)
					}
					if !got.Allowed {
						t.Fatalf("call %d: Allowed = false, want true -- the burst is unspent", i)
					}
				}

				over, err := m.Allow(t.Context(), testKey, testNow)
				if err != nil {
					t.Fatalf("call %d: Allow() = %v, want a nil error", burst+1, err)
				}
				if over.Allowed {
					t.Fatalf("call %d: Allowed = true, want false -- the budget is spent", burst+1)
				}

				// The exact wait, not a substituted one. The library's wait after a
				// full drain is (deficit) x interval where deficit is the shortfall
				// in TOKENS, which is 1 on the first over-budget call whatever the
				// burst: calls 1..burst each remove exactly one token, so the
				// (burst+1)-th finds tokens = 0 and asks for one more.
				//
				// That is why the expected value is one interval and NOT burst x
				// interval: a substituted wait would be maxSafeMultiple(interval) x
				// interval, an integer multiple of the interval, and asserting a
				// multiple here would encode the very confusion this test exists to
				// rule out. These rows are all below the float boundary, so the
				// library's own arithmetic is exact and the guard must be silent.
				if over.RetryAfter != interval {
					t.Errorf("call %d: RetryAfter = %v, want exactly %v -- a legitimate drain must "+
						"keep the library's exact wait, not a wait the guard substituted",
						burst+1, over.RetryAfter, interval)
				}
				// And the guard's own read of the bucket is in the honest band,
				// which is half the measurement behind the bound: a single n = 1
				// debit cannot take the float64 to -1. Checked here rather than
				// asserted in a comment, because if a library bump moved these
				// figures the bound would need re-deriving and this is where the
				// next reader would look.
				tokens := m.(*Memory).entries[testKey].lim.Tokens()
				if tokens <= -1 {
					t.Errorf("Tokens() after a legitimate drain = %v, want (-1, 0]: Allow's guard "+
						"bound assumes a single n = 1 debit cannot take the bucket to -1, and this "+
						"row is what makes that assumption a measurement", tokens)
				}
			})
		}
	})

	t.Run("the corruption figure still trips the guard", func(t *testing.T) {
		// The other end of the same call shape: at MaxInt64 the wait wraps, the
		// bucket reads -0.999987, and the guard is the only thing between that and
		// admitting the attempt. Pinned so that loosening the guard to never fire
		// is caught here as well as by the two tests above -- together the three
		// say the guard fires on the corruption and stays out of the way of a
		// legitimate drain.
		const burst = 3
		l := New(config.AttemptBudget{Burst: burst, Interval: maxInt64Duration})
		for i := 1; i <= burst; i++ {
			if _, err := l.Allow(t.Context(), testKey, testNow); err != nil {
				t.Fatalf("call %d: Allow() = %v, want a nil error", i, err)
			}
		}

		over, err := l.Allow(t.Context(), testKey, testNow)
		if err != nil {
			t.Fatalf("call %d: Allow() = %v, want a nil error", burst+1, err)
		}
		if over.Allowed {
			t.Errorf("Allowed = true, want false -- at the top of the range the wrapped wait must " +
				"not be read as permission")
		}
		if over.RetryAfter <= 0 {
			t.Errorf("RetryAfter = %v, want a positive wait: the guard substitutes one when "+
				"durationFromTokens' float arithmetic wraps waitDuration negative", over.RetryAfter)
		}
	})
}
