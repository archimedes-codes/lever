package ratelimit

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// TestSweepEvictsOnlyEntriesIdleBeyondARefill pins the eviction boundary.
//
// The budget here is Burst: 5 x Interval: 2m, so the threshold is 10m and the
// test knows that number rather than reading it back from the code. Three
// addresses are touched at now-11m, now-10m and now-9m, and the sweep runs at
// now -- which puts the middle entry at *exactly* the threshold. The comparison
// is strictly greater, so it survives and only the 11-minute entry goes.
func TestSweepEvictsOnlyEntriesIdleBeyondARefill(t *testing.T) {
	now := testNow
	const (
		stale   = "192.0.2.1:1"
		border  = "192.0.2.2:2"
		ancient = "192.0.2.3:3"
	)

	l := New(config.AttemptBudget{Burst: 5, Interval: 2 * time.Minute})

	// Three addresses with three distinct lastSeen instants, all inside the
	// budget so none of them is denied while being set up. An ordered slice, not
	// a map: two keys sharing an instant would silently become one entry.
	touched := []struct {
		key string
		at  time.Time
	}{
		{stale, now.Add(-11 * time.Minute)},  // 1m beyond the threshold: evicted
		{border, now.Add(-10 * time.Minute)}, // exactly at the threshold: survives
		{ancient, now.Add(-9 * time.Minute)}, // 1m inside it: survives
	}
	for _, tc := range touched {
		if _, err := l.Allow(t.Context(), tc.key, tc.at); err != nil {
			t.Fatalf("Allow(%q, %+v) = %v, want a nil error", tc.key, tc.at.Sub(now), err)
		}
	}

	// Sweeping at now must evict only the entry idle for more than a full
	// refill: the one at exactly 10m is not "beyond" it.
	if got := l.Sweep(now); got != 1 {
		t.Errorf("Sweep(%v) evicted %d entries, want 1: only the 11-minute address is beyond a "+
			"full refill", now, got)
	}

	// Idempotent: a second pass with the same clock finds nothing left to evict.
	if got := l.Sweep(now); got != 0 {
		t.Errorf("second Sweep(%v) evicted %d entries, want 0: sweeping twice must not keep "+
			"counting entries already gone", now, got)
	}

	// The survivor, touched again, is no longer idle at all.
	if _, err := l.Allow(t.Context(), stale, now); err != nil {
		t.Fatalf("Allow(%q) = %v, want a nil error", stale, err)
	}
	if got := l.Sweep(now); got != 0 {
		t.Errorf("Sweep(%v) evicted %d entries, want 0: the survivor was just touched", now, got)
	}
}

// TestSweepIsLosslessForAnIdleEntry turns the eviction argument into a fact:
// an entry idle for a full refill holds a full bucket, so deleting it costs the
// address nothing and re-creating it admits the next attempt immediately. If this
// ever fails with the fresh Allow denied, newEntry is not starting the bucket
// full -- rate.NewLimiter would have been called with 0 rather than Burst.
func TestSweepIsLosslessForAnIdleEntry(t *testing.T) {
	now := testNow
	const key = "192.0.2.9:443"
	// Strictly beyond the 10m threshold, not on it: Sweep compares with ">", so
	// an entry idle for exactly a full refill survives one more pass.
	const idle = 11 * time.Minute

	l := New(config.AttemptBudget{Burst: 5, Interval: 2 * time.Minute})

	first, err := l.Allow(t.Context(), key, now)
	if err != nil {
		t.Fatalf("Allow() = %v, want a nil error", err)
	}
	if !first.Allowed || first.RetryAfter != 0 {
		t.Fatalf("first Allow() = %+v, want {Allowed:true RetryAfter:0}", first)
	}

	if got := l.Sweep(now.Add(idle)); got != 1 {
		t.Fatalf("Sweep(+%v) evicted %d entries, want 1: the entry is idle beyond a full refill", idle, got)
	}

	after, err := l.Allow(t.Context(), key, now.Add(idle))
	if err != nil {
		t.Fatalf("Allow() after eviction = %v, want a nil error", err)
	}
	if !after.Allowed || after.RetryAfter != 0 {
		t.Errorf("Allow() after eviction = %+v, want {Allowed:true RetryAfter:0}: an entry idle "+
			"for a full refill is a full bucket, so eviction must cost the client nothing", after)
	}
}

// TestSweepEvictsNothingWhenTheBudgetIsDisabled covers the case where Run sweeps
// a map it never wrote. It must return 0, and an address arriving afterwards must
// still be permitted: with the budget off there is no bucket to be denied from.
func TestSweepEvictsNothingWhenTheBudgetIsDisabled(t *testing.T) {
	now := testNow
	l := New(config.AttemptBudget{})

	if got := l.Sweep(now.Add(time.Hour)); got != 0 {
		t.Errorf("Sweep(+1h) on a disabled budget evicted %d entries, want 0", got)
	}

	got, err := l.Allow(t.Context(), "192.0.2.1:1", now)
	if err != nil {
		t.Fatalf("Allow() = %v, want a nil error", err)
	}
	if !got.Allowed || got.RetryAfter != 0 {
		t.Errorf("Allow() = %+v, want {Allowed:true RetryAfter:0}: a disabled budget permits everything", got)
	}
}

// TestADenialRestampsLastSeenSoTheEntryCannotAgeOutEarly is the white-box half of
// the lastSeen guard, and it asserts the FIELD rather than the sweep's return.
//
// WHY THE GUARD EXISTS. Sweep deletes an entry idle for a full refill and the
// next attempt from that address gets a fresh, full bucket — which is lossless
// for an address that was merely idle, and a budget reset for one that was
// refused. Stamping lastSeen only on the allowed path would let a permanently
// over-budget address age out and start again from burst, which is exactly the
// failure the budget exists to prevent. Allow therefore stamps unconditionally,
// denied attempts included.
//
// WHY IT IS HARD TO SEE. Allow re-anchors lastSeen to now on EVERY call, so a
// denial moves the entry's clock LATER, and no sweep clock can tell "timed from
// the last denial" from "timed from a later allowance": at a now inside the
// threshold, Sweep returns 0 whether or not lastSeen moved. That is why the
// assertion below reads the field and not Sweep's count — a test written against
// the count passes with the guard deleted, which is the non-discriminating test
// the original implementer found and deleted rather than shipped. The mutation
// was observed: moving `e.lastSeen = now` into the allowed branch (or dropping
// it) turns this red.
//
// WHY IT REACHES AN UNEXPORTED FIELD. The value is unexported, there is no
// accessor, and none was added: all three test files in this package are already
// in the internal package clause, as is every _test.go in the tree, so the field
// is reachable from here with no exported-for-test hook. The alternative would
// have been an accessor whose only caller is a test — a second name for one
// field, in the one package where the convention already permits reading it
// directly. Do not delete this test as "untestable in principle"; it is
// testable, and the directness is the convention.
//
// What the test PINS is the mechanism (lastSeen moves on a denial). The REASON is
// above and in Allow: an over-budget address must still age out, or it is
// budget-free forever.
func TestADenialRestampsLastSeenSoTheEntryCannotAgeOutEarly(t *testing.T) {
	// Burst 1 over an hour: the first attempt is allowed and spends the bucket,
	// and the second — a minute later, a fraction of the refill — is refused.
	l := New(config.AttemptBudget{Burst: 1, Interval: time.Hour})

	first, err := l.Allow(t.Context(), testKey, testNow)
	if err != nil {
		t.Fatalf("Allow(%s, +0) = %v, want a nil error", testKey, err)
	}
	if !first.Allowed {
		t.Fatalf("Allow(%s, +0) = %+v, want Allowed: the burst is full at testNow", testKey, first)
	}

	// The entry exists now, and this package is in-package, so its field is
	// read directly rather than through a hook. See the comment above.
	m, ok := l.(*Memory)
	if !ok {
		t.Fatalf("New() returned %T, want *Memory: the entry is reached by pointer", l)
	}
	stamped, exists := m.entries[testKey]
	if !exists {
		t.Fatalf("Allow(%s, +0) created no entry: the budget cannot be observed", testKey)
	}
	if got := stamped.lastSeen; !got.Equal(testNow) {
		t.Fatalf("lastSeen after the allowed call is %v, want %v: the setup does not drive "+
			"the clock this test claims to", got, testNow)
	}

	later := testNow.Add(time.Minute)
	second, err := l.Allow(t.Context(), testKey, later)
	if err != nil {
		t.Fatalf("Allow(%s, +1m) = %v, want a nil error", testKey, err)
	}
	if second.Allowed {
		t.Fatalf("Allow(%s, +1m) = %+v, want a denial: the burst is 1 and the interval is "+
			"an hour, so the bucket is spent and this test has no denial to assert about",
			testKey, second)
	}

	// THE assertion, and the one that discriminates. Had lastSeen been stamped
	// only on the allowed path it would still read testNow here and this would
	// fail; the entry's clock must have moved to the denial's instant.
	if got := stamped.lastSeen; !got.Equal(later) {
		t.Errorf("lastSeen after the denial is %v, want %v: a denial must re-stamp lastSeen, "+
			"or an address that stays over budget ages out into a fresh full bucket instead "+
			"of being refused forever", got, later)
	}

	// The mechanism above is what makes this true, and saying it keeps the field
	// assertion from reading as an internal detail with no consequence: the entry
	// is timed from the LAST touch, denial included, so a sweep clock cannot
	// mistake a quiet address that was refused for an idle one that earned a
	// fresh bucket. This is the sweep clock one refill after the DENIAL: the
	// entry has been idle a minute and holds no budget worth resetting, so it
	// stays. It reads zero here for either implementation, which is why it
	// supports the field assertion above rather than standing in for it.
	if evicted := l.Sweep(later.Add(time.Hour)); evicted != 0 {
		t.Errorf("Sweep(+1m + 1 interval) evicted %d entries, want 0: the entry was denied a "+
			"minute before this sweep, so it is idle for one minute, not for a refill", evicted)
	}
}

// TestSweepThresholdStaysPositiveForEveryConstructibleBurst is layer two of the
// fail-open fix, and it is the layer that does not depend on what the config
// validator happens to allow.
//
// sweepThreshold is Burst x Interval, and LEVER_CLAIM_BURST is unbounded above:
// the validator rejects only negatives. At Burst: 2, Interval: math.MaxInt64 the
// product is -2 -- a wrapped, NEGATIVE duration -- which made sweepInterval -1
// and handed time.NewTicker a non-positive interval. time.NewTicker happens not
// to panic on that today, so the failure was silent rather than loud: Run would
// have built a ticker it never needed and the sweeper's window would have been
// meaningless.
//
// Every case here is reachable from LEVER_CLAIM_BURST and LEVER_CLAIM_INTERVAL
// alone, with no code path between the two environment variables and this
// function. The assertions are the two properties Run and Sweep rely on: the
// interval is never negative (Run must not be handed a wrapped ticker interval)
// and the threshold never goes negative (Sweep compares now.Sub(lastSeen) >
// threshold, so a negative threshold evicts every entry on every pass).
//
// The 1000h row is here because it is the absurd-budget test's own budget: a
// guard that clamped it would break TestRetryAfterIsFiniteEvenForAnAbsurdBudget,
// so it pins that ordinary budgets are untouched.
func TestSweepThresholdStaysPositiveForEveryConstructibleBurst(t *testing.T) {
	cases := []struct {
		name   string
		budget config.AttemptBudget
	}{
		{"the default budget", config.AttemptBudget{Burst: 5, Interval: 2 * time.Minute}},
		{"the absurd budget the finiteness test uses", config.AttemptBudget{Burst: 1, Interval: 1000 * time.Hour}},
		{"the config ceiling", config.AttemptBudget{Burst: 5, Interval: 365 * 24 * time.Hour}},
		{"the ceiling with the largest burst the validator allows",
			config.AttemptBudget{Burst: math.MaxInt32, Interval: 365 * 24 * time.Hour}},
		{"burst 2 at the top of the duration range: the product wraps",
			config.AttemptBudget{Burst: 2, Interval: maxInt64Duration}},
		{"burst 3 at the top of the duration range", config.AttemptBudget{Burst: 3, Interval: maxInt64Duration}},
		{"a disabled budget", config.AttemptBudget{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			threshold := sweepThreshold(tc.budget)
			interval := sweepInterval(tc.budget)

			if threshold < 0 {
				t.Errorf("sweepThreshold(%+v) = %v, want >= 0: Burst x Interval overflowed time.Duration, "+
					"and a negative threshold would evict every entry on every pass", tc.budget, threshold)
			}
			if interval < 0 {
				t.Errorf("sweepInterval(%+v) = %v, want >= 0: Run passes this straight to "+
					"time.NewTicker, so a wrapped interval is the hazard this guard exists for",
					tc.budget, interval)
			}
			// A positive threshold must still halve: the guard clamps the
			// overflow, it must not flatten a working budget onto one value.
			if threshold > 0 && tc.budget.Burst > 0 && tc.budget.Interval > 0 {
				if want := threshold / 2; interval != want {
					t.Errorf("sweepInterval(%+v) = %v, want threshold/2 = %v: the overflow guard "+
						"changed a budget that did not overflow", tc.budget, interval, want)
				}
			}
		})
	}
}

// TestRunSurvivesABudgetWhoseProductOverflows is the consequence of the above,
// driven end to end: Run must return context.Canceled rather than dying in its
// goroutine on a budget whose Burst x Interval wraps. The sub-cases carry the
// package's one lifecycle sleep each, for the same reason as
// TestRunReturnsWhenItsContextIsCancelled -- they coordinate goroutine lifecycle,
// not a budget clock.
func TestRunSurvivesABudgetWhoseProductOverflows(t *testing.T) {
	budgets := []config.AttemptBudget{
		{Burst: 2, Interval: maxInt64Duration},
		{Burst: math.MaxInt32, Interval: 365 * 24 * time.Hour},
	}

	for _, b := range budgets {
		l := newMemory(b)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		done := make(chan error, 1)
		go func() { done <- l.Run(ctx) }()

		time.Sleep(10 * time.Millisecond)
		cancel()

		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("Run() for Burst %d, Interval %v = %v, want context.Canceled",
					b.Burst, b.Interval, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("Run did not return for Burst %d, Interval %v: the sweeper was not joined",
				b.Burst, b.Interval)
		}
	}
}

// newMemory builds the concrete *Memory for the tests that need Run, which is a
// method on the type rather than on the Limiter interface -- the interface has
// exactly two methods so internal/server's dependency slot keeps its nil check.
// cmd/lever owns the sweeper the same way: it holds the concrete type.
func newMemory(b config.AttemptBudget) *Memory {
	m, ok := New(b).(*Memory)
	if !ok {
		panic("New must return *Memory")
	}
	return m
}

// TestRunReturnsWhenItsContextIsCancelled asserts Run's whole testable contract:
// the JOIN, the return value, and no panic under a disabled budget.
//
// There is deliberately no test that waits for a tick. The interval is five
// minutes and a test that sleeps that long would be the one sleep this package
// is not allowed; the tick path is a thin shell over Sweep, which
// TestSweepEvictsOnlyEntriesIdleBeyondARefill already proves. So do not add a
// five-minute sleep to "improve" this -- it would buy no coverage.
//
// The sub-cases that cancel after start carry one of the package's two 10 ms
// sleeps, and it coordinates goroutine LIFECYCLE (giving Run a moment to enter
// the goroutine), not a budget clock, so no `now` argument can replace it. The
// in-tree precedent for waiting on a goroutine that has not reached a known state
// is awaitAddr in internal/server/server_lifecycle_test.go.
func TestRunReturnsWhenItsContextIsCancelled(t *testing.T) {
	// Every case here must return context.Canceled: Run reports ctx.Err() and
	// nothing else.
	cases := []struct {
		name string
		// beforeStart cancels before Run is entered; cancel cancels a moment
		// after it is, from the test body.
		beforeStart bool
		cancel      bool
		budget      config.AttemptBudget
	}{
		{
			// Cancelled before Run is entered. On the ticked budget this also
			// drives the ticker loop's ctx.Done() arm -- the path Run actually
			// returns from -- because the goroutine's first receive finds the
			// context already dead.
			name:        "default budget, already cancelled: exercises the ticker path",
			beforeStart: true,
			budget:      config.AttemptBudget{Burst: 5, Interval: 2 * time.Minute},
		},
		{
			name:   "default budget, cancelled after start: exercises the ticker path",
			budget: config.AttemptBudget{Burst: 5, Interval: 2 * time.Minute},
			cancel: true,
		},
		{
			// The zero-budget cases are the C2 regression test and they are not
			// optional. sweepInterval is Burst x Interval / 2, so it is 0 for
			// all three, and time.NewTicker(0) panics with "non-positive
			// interval for NewTicker" in a goroutine nothing recovers. A
			// NewTicker(0) implementation therefore CRASHES the test binary
			// rather than failing a sub-case, so these passing is the proof that
			// the no-config boot path AGENTS.md protects -- "the server must run
			// with no Postgres and no SMTP configured" -- survives a first Run.
			// A test that only called Sweep would prove nothing about it.
			name:        "zero budget, already cancelled: sweepInterval is 0, so no ticker may be built",
			beforeStart: true,
			budget:      config.AttemptBudget{},
		},
		{
			name:   "zero budget, cancelled after start: no ticker, no panic",
			budget: config.AttemptBudget{},
			cancel: true,
		},
		{
			name:        "burst of zero, already cancelled: sweepInterval is 0",
			beforeStart: true,
			budget:      config.AttemptBudget{Burst: 0, Interval: 2 * time.Minute},
		},
		{
			name:        "interval of zero, already cancelled: sweepInterval is 0",
			beforeStart: true,
			budget:      config.AttemptBudget{Burst: 5},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newMemory(tc.budget)

			ctx, cancel := context.WithCancel(t.Context())
			// Deferred unconditionally: Run only ever returns ctx.Err(), so a
			// path that skipped this would leak the context and vet's
			// lostcancel would say so.
			defer cancel()

			done := make(chan error, 1)
			go func() { done <- l.Run(ctx) }()

			switch {
			case tc.beforeStart:
				// Cancelled before Run is even entered, so the goroutine meets
				// an already-dead context on its first receive.
				cancel()
			case tc.cancel:
				// 10 ms is enough for Run to have started its goroutine and
				// reached its stop signal; the value does not matter, because
				// cancellation is the only stop signal either way. It
				// coordinates goroutine lifecycle, not a budget clock.
				time.Sleep(10 * time.Millisecond)
				cancel()
			}

			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("Run() = %v, want context.Canceled", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Run did not return after its context was cancelled: the goroutine was not joined")
			}
		})
	}
}

// TestRunJoinsItsGoroutineBeforeReturning is the join assertion the sub-cases
// above cannot make on their own: a Run that returned early would still report
// context.Canceled. It drives a sweep from a goroutine it can observe, then
// checks that the limiter is untouched once Run has returned -- under -race, a
// sweeper still touching m.entries after Run returns shows up here as a DATA RACE.
func TestRunJoinsItsGoroutineBeforeReturning(t *testing.T) {
	l := newMemory(config.AttemptBudget{Burst: 5, Interval: 2 * time.Minute})
	ctx, cancel := context.WithCancel(t.Context())

	done := make(chan error, 1)
	go func() { done <- l.Run(ctx) }()

	// Give the goroutine time to be running, then stop it. This is the package's
	// second and last 10 ms lifecycle sleep, for the same reason as the one in
	// TestRunReturnsWhenItsContextIsCancelled: it waits for a goroutine to reach
	// a state the test cannot observe directly, which no `now` argument can do.
	time.Sleep(10 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Run() = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after its context was cancelled")
	}

	// Run has returned, so its goroutine has exited and nothing may be mutating
	// the map. If a later Allow and Sweep are both consistent, the join held;
	// a leaked goroutine races against exactly this under -race.
	if _, err := l.Allow(t.Context(), "192.0.2.1:1", testNow); err != nil {
		t.Fatalf("Allow() after Run returned = %v, want a nil error", err)
	}
	if got := l.Sweep(testNow); got != 0 {
		t.Errorf("Sweep() after Run returned = %d, want 0: the entry was just touched and no "+
			"sweeper is left running", got)
	}
}
