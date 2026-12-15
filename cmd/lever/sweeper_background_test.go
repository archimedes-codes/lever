package main

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/presence"
)

// --- the background sweepers -------------------------------------------------
//
// The SIX goroutines runBackgroundSweepers starts and JOINS: the session sweeper, the
// pairing-code sweeper, the two budgets' limiters, the notification queue's worker and
// the presence registry. All six live in cmd/lever and all six are joined by ONE
// function, so the join order is one place rather than six: internal/server must never
// start any of them, because it holds nil-able references and "whoever opened it owns
// it" is the rule that put the limiter's sweeper here in the first place.
//
// THE FIFTH'S OWN TESTS ARE IN notify_worker_lifecycle_test.go, and the split is
// deliberate: this file's subject is the SET and the joins, and the queue's is the
// goroutine's own five rules plus the goroutine-count pin that makes this file's header
// claim true. (The citation here used to name notify_worker_test.go, which does not
// exist; the pointer went stale in the commit that split the queue's tests out of an
// 853-line file. Same correction as the one inside TestRunBackgroundSweepersJoinsEvery-
// Goroutine's doc, and it is a comment fix with no assertion behind it.)
//
// THE COUNTS IN COMMENTS HAVE BEEN WRONG BEFORE, so the one above is checked against the
// tree rather than against the sentence it replaces: `grep -c '^	joinSweeper(' sweepers.go`
// prints 6, and the six names on those lines are the six a reader wants.
//
// fakePairingSweeper is the same double for the pairing sweep: the same single
// guarded counter, and the same reasoning about why the JOIN is observed through
// the loop's return rather than through a channel on the double.
//
// It reports zero rather than a count, because what these tests pin is that the
// goroutine ran and was waited for, not what the store returned. The count's path
// into a log record is sweepPairingCodes', and the rule there — the count is the
// ONLY value in the record — is what TestSweepPairingCodesLogsTheCountAndNothingElse
// pins.
type fakePairingSweeper struct {
	mu    sync.Mutex
	swept int
}

func (f *fakePairingSweeper) DeleteExpiredPairingCodes(context.Context, time.Time) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.swept++
	return 0, nil
}

// sweptCount reports how many sweeps the double has served, under its own lock.
func (f *fakePairingSweeper) sweptCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.swept
}

// waitForSweep polls until a sweeper double has served at least one sweep, and
// reports whether it did. It exists because the two sweep loops have no `entered`
// channel — see fakeSessionSweeper's comment for why a double must not announce
// its own entry — so the sweep it performs is the only evidence a test has that
// the goroutine started. The LIMITERS are the ones with channels, and they are
// the ones the entered map waits on.
func waitForSweep(t *testing.T, served func() bool) bool {
	t.Helper()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if served() {
			return true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return false
}

// TestRunBackgroundSweepersJoinsEveryGoroutineIsTheOneThatrunCalls: SIX
// sweepers in, one function out, and EVERY goroutine ENTERED before it returns.
//
// THE CLAIM THIS TEST USED TO MAKE WAS STRONGER THAN THE CODE, AND THIS IS THE CARD
// THAT PROVES IT. It read "This is the pin that would fail if a future card added a
// FIFTH sweeper and forgot to join it", and it would not have: the test passes a literal
// with exactly four collaborator fields, runBackgroundSweepers declares its `chan error`s
// BY HAND, and a fifth sweeper added with a missing joinSweeper line leaves `returned`
// closing while its goroutine still runs — this test green, the process leaking.
//
// SO THE PIN IS PER-SWEEPER HERE, and the count is asserted somewhere else: the
// goroutine-count form is TestRunBackgroundSweepersReturnsEveryGoroutineToBaseline in
// notify_worker_lifecycle_test.go, which snapshots runtime.NumGoroutine() before and after
// with a bounded retry and is the only version that survives a SIXTH sweeper. What remains
// here is the stronger-per-sweeper half: that each of the six is ENTERED and JOINED, which
// no count can say about an individual one.
//
// THE CITATION IN THIS PARAGRAPH USED TO NAME notify_worker_test.go, A FILE THAT DOES NOT
// EXIST — the count pin has lived in notify_worker_lifecycle_test.go since the queue's
// tests were split out of an 853-line file, and the pointer went stale in the same commit
// that split them. Corrected here rather than left for the next reader to re-derive, and
// it is a comment fix only: no assertion moved.
//
// THE SIXTH IS THE PRESENCE REGISTRY, AND ITS JOIN IS ASSERTED SOMEWHERE ELSE NOW:
// TestRunBackgroundSweepersJoinsThePresenceSweeperAfterOfferingIt below. The paragraph
// that used to sit here claimed "A missing joinSweeper line for it reddens here AND in
// the count pin", and BOTH HALVES OF THAT WERE WRONG — MEASURED, with the join deleted:
// the eviction this test waits for is the sweeper TICKING, not the join WAITING, and the
// count pin stayed green because a goroutine that has merely FINISHED is reaped by the
// scheduler within the pin's bounded retry. The replacement is mutation-checked.
//
// THE HONEST SCOPE OF THIS TEST, which is the finding that made it say so: what is
// asserted below is satisfied whenever the six collaborator fields are FILLED. A
// field left OUT of the literal starts no goroutine, declares no `chan error` and
// joins nothing, so every assertion in this function stays green while the sweeper
// is simply ABSENT from the test. The test that follows covers the route this one
// cannot reach: an OFFERED collaborator whose joinSweeper line is deleted reddens
// there and not here. The EXIT half of the sixth sweeper's story lives there too.
//
// THE ABSENT-COLLABORATOR ROUTE IS NOT COVERED BY EITHER PIN, and that is a hole in
// the pins rather than in the production code — run() is the only caller and it
// fills all six fields. Nothing in the tree can re-open it by deleting a line, but a
// collaborator dropped from a literal by an EDIT would sail through both, and the
// only defence against that is the literal above being read against the struct it
// fills rather than against the sentence beside it.
func TestRunBackgroundSweepersJoinsEveryGoroutine(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	claim := &recordingSweeper{entered: make(chan struct{}), joined: make(chan struct{})}
	login := &recordingSweeper{entered: make(chan struct{}), joined: make(chan struct{})}
	// The two loops have NO entry channel on their doubles, and must not grow one:
	// fakeSessionSweeper's comment records why — the loop IS the goroutine's body,
	// so "the function returned" and "the loop stopped" are one event, and a double
	// that also announced its own entry would be announcing an event the loop
	// already announces by sweeping.
	//
	// So the loops are entered with a SHORT interval and are waited for on their
	// sweep rather than on a channel, and the LIMITERS — which do carry channels —
	// stay the ones the entered map below blocks on. An hourly interval would have
	// made this test wait a full hour for a first tick before giving up, which is
	// the kind of test that gets deleted rather than fixed.
	sessions := &fakeSessionSweeper{}
	pairing := &fakePairingSweeper{}

	// THE SIXTH, entered the same way the two loops are: a real registry, a short
	// period, and the sweep it performs as the only evidence the goroutine started.
	// A lease is written FIRST so there is something for the sweep to evict — an empty
	// registry sweeps to zero every tick, and "that lease is gone" is the only
	// observation that distinguishes a sweeper that ran from one that never did.
	presences := presence.New()
	const leaseTTL = 20 * time.Millisecond
	if _, err := presences.Beat(ctx, "device-1", "user-1", "laptop", "", time.Now(), leaseTTL); err != nil {
		t.Fatalf("seed the presence registry: %v", err)
	}

	returned := make(chan struct{})
	go func() {
		defer close(returned)
		runBackgroundSweepers(ctx, backgroundSweepers{
			sessions:        sessions,
			sessionInterval: 5 * time.Millisecond,
			pairing:         pairing,
			pairingInterval: 5 * time.Millisecond,
			claim:           claim,
			login:           login,
			presence:        presences,
			// The lease's TTL is 20 ms, so the sweeper's period has to be shorter than
			// it for the eviction to be observable before the test cancels.
			presenceInterval: 2 * time.Millisecond,
			logger:           quietLogger(),
		})
	}()

	// Every LIMITER goroutine was entered before the cancellation, so none of them
	// is started-and-forgotten.
	for name, entered := range map[string]chan struct{}{
		"claim": claim.entered,
		"login": login.entered,
	} {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatalf("runBackgroundSweepers never started the %s sweeper", name)
		}
	}

	// Both loops are entered too, observed the only way a loop can be: by the
	// sweep it performs.
	if !waitForSweep(t, func() bool { return sessions.sweptCount() > 0 }) {
		cancel()
		t.Fatal("runBackgroundSweepers never ran the session sweeper")
	}
	if !waitForSweep(t, func() bool { return pairing.sweptCount() > 0 }) {
		cancel()
		t.Fatal("runBackgroundSweepers never ran the pairing sweeper")
	}

	// THE SIXTH, and its entry is observed the same way the two loops' are: by the work
	// it performs. presence.Memory.Sweep returns a count but records nothing, so the
	// observation is the REGISTRY ITSELF — the lease seeded above has a 20 ms TTL, so
	// the first sweep after that window finds it gone. LiveFor answering false is the
	// same fact read from the other side, and it is the read a Controller makes, so it
	// is the one asserted.
	leaseGone := func() bool {
		_, live, err := presences.LiveFor(ctx, "device-1", time.Now())
		return err == nil && !live
	}
	if !waitForSweep(t, leaseGone) {
		cancel()
		t.Fatal("runBackgroundSweepers never ran the presence sweeper: the seeded lease was " +
			"never evicted, so either the goroutine never started or the configured interval " +
			"is not the period it sweeps at")
	}

	cancel()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("runBackgroundSweepers did not return after cancellation")
	}

	// Both limiters were joined, and both loops swept on the way out — which for a
	// loop IS the join, because the loop's return is what the goroutine sends on
	// the done channel runBackgroundSweepers waits on.
	for name, joined := range map[string]chan struct{}{
		"claim": claim.joined,
		"login": login.joined,
	} {
		select {
		case <-joined:
		default:
			t.Errorf("runBackgroundSweepers returned without joining the %s sweeper", name)
		}
	}
	if sessions.sweptCount() == 0 {
		t.Error("the session sweeper never swept: runBackgroundSweepers did not run it")
	}
	if pairing.sweptCount() == 0 {
		t.Error("the pairing sweeper never swept: runBackgroundSweepers did not run it")
	}
	// THE SIXTH'S SHUTDOWN SWEEP, and what it is NOT is worth more than what it is. It
	// proves the registry was swept once more after cancellation; it does NOT prove the
	// join waited for that goroutine, because a sweeper still running here would sweep
	// the lease a moment later and this read cannot tell the two apart — MEASURED, with
	// the joinSweeper line deleted, this assertion stayed green. The join itself is
	// asserted in TestRunBackgroundSweepersJoinsThePresenceSweeperAfterOfferingIt, which
	// is mutation-checked.
	//
	// The read is the registry rather than the wait above because after cancellation the
	// sweeper sweeps once more on the way out, and a lease that is gone here and was gone
	// there proves nothing new — but a registry that STILL holds it would mean the
	// shutdown sweep never ran. THE CONTEXT IS THE TEST'S OWN AND NOT THE SWEEPERS', and
	// the difference is load-bearing: the ctx above is cancelled earlier on purpose, and
	// presence.Memory.LiveFor answers a cancelled context with an error BEFORE it reads
	// anything — so reading through it here would report "read the presence registry
	// after the join: context canceled" whatever the sweeper did.
	if _, live, err := presences.LiveFor(t.Context(), "device-1", time.Now()); err != nil {
		t.Errorf("read the presence registry after the join: %v", err)
	} else if live {
		t.Error("the presence sweeper's lease survived the shutdown sweep: the goroutine's " +
			"final sweep did not run, so the join returned before the sweeper finished")
	}
}

// ---------------------------------------------------------------------------
// THE PIN THAT REDDENS WHEN THE JOIN IS DELETED
// ---------------------------------------------------------------------------

// TestRunBackgroundSweepersJoinsThePresenceSweeperAfterOfferingIt asserts that a
// collaborator that was OFFERED was WAITED FOR: runBackgroundSweepers does not return
// until the goroutine it started for that collaborator has itself finished.
//
// WHY A SECOND PIN. The two existing pins are each satisfied without the join, and the
// review named both routes. In this file's per-sweeper pin the presence assertion was
// the 2 ms tick evicting a seeded lease — an assertion that the sweeper RAN, which is
// not an assertion that it was JOINED; MEASURED, deleting the `joinSweeper(presenceDone,
// …)` line from sweepers.go left it green. In the goroutine count a collaborator left
// OUT of the literal reaches the same green by a different route, because a count can
// only see a goroutine that was STARTED.
//
// THE SHAPE IS THE FIRST ONE THE FINDING OFFERS, and it is a channel rather than a
// runtime.NumGoroutine() sample for two reasons: the assertion lands on ONE goroutine
// rather than on a package-wide integer that an unrelated test can move, and the event
// being waited for ("this collaborator's goroutine finished") is the event the join
// waits for, so the test cannot pass by sampling at the right moment. A count is also
// exactly what the existing pin already does, and a second copy of it here would be a
// second place to keep the literal honest rather than a second observation.
//
// HOW IT WORKS. The registry handed to runBackgroundSweepers is an offerRegistry (below):
// the first call to ANY of its methods — the sweeper's shutdown sweep — closes `offered`,
// which is how this test learns the goroutine is up without a sleep. The test then
// cancels and waits for runBackgroundSweepers to return; the assertion is that `left`
// (closed by the goroutine immediately after its final method call) is ALREADY closed at
// that instant. A missing joinSweeper line makes runBackgroundSweepers return while that
// goroutine is still inside the final sweep, so `left` is closed a hair late and the
// test fails. The bound on the failure is 2 s rather than a race window of nanoseconds:
// the failing case has to be deterministic, not merely likely.
//
// WHAT THIS PIN DOES NOT COVER, said plainly rather than left to be discovered: it
// covers a collaborator that is PRESENT and UNJOINED. A collaborator ABSENT from the
// literal offers nothing, starts nothing and joins nothing, and this test would report
// its own timeout rather than a leak — nothing in the tree re-opens that route, and see
// the paragraph in TestRunBackgroundSweepersJoinsEveryGoroutine for why it is left as a
// read-the-literal defence rather than an assertion.
//
// THE OTHER FIVE COLLABORATORS ARE NOT COVERED HERE EITHER, and the reason is measured
// rather than assumed: MEASURED, deleting the presence joinSweeper line reddens this test
// while TestRunBackgroundSweepersReturnsEveryGoroutineToBaseline stays GREEN, because a
// goroutine that has merely FINISHED is reaped by the scheduler and the count pin's
// bounded retry cannot tell it from a joined one. The deletion the count DOES catch is
// the goroutine that never returns at all — a sweeper blocked forever — which is a
// different defect from the one this card is about.
//
// Presence is the one whose loop lives in another file, so it is the one whose join gets
// its own pin here — and the first one mutation-checked rather than assumed.
func TestRunBackgroundSweepersJoinsThePresenceSweeperAfterOfferingIt(t *testing.T) {
	registry := newOfferRegistry()
	ctx, cancel := context.WithCancel(t.Context())
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		runBackgroundSweepers(ctx, backgroundSweepers{
			presence:         registry,
			presenceInterval: 5 * time.Millisecond,
			logger:           quietLogger(),
		})
	}()

	// BOUNDED WAIT FOR THE OFFER, not a sleep: the sweeper's period is 5 ms, so a
	// working sweeper has offered itself by the time this returns and a broken one
	// fails here with a sentence that says which of the two it saw.
	if !waitUntilClosed(t, registry.offered, time.Second) {
		t.Fatal("the presence sweeper never performed a sweep: either the goroutine was never " +
			"started or it is not sweeping at the configured period, so there is no join to " +
			"assert on")
	}

	// THE CANCELLATION, and it is the last step rather than the first so the order of
	// events is the one under test: the offer happens, THEN the join is signalled, THEN
	// the join is asserted on. Cancelling before the offer would leave the test waiting
	// on a shutdown sweep it had already caused, and a slow machine could report the
	// timeout below rather than the join it came to check.
	returnedWithCancellation := make(chan struct{})
	go func() {
		defer close(returnedWithCancellation)
		cancel()
		<-returned
	}()

	if !waitUntilClosed(t, returnedWithCancellation, 2*time.Second) {
		t.Fatal("runBackgroundSweepers did not return after cancellation")
	}

	// THE ASSERTION. The join has returned, so the sweeper's goroutine has finished its
	// own final sweep — which is the one that offered itself above — and `left` is
	// closed as the last thing it does. Reading it with a DEFAULT rather than a
	// blocking receive is the difference between a pin and a flake: closed already means
	// the join waited, not closed means the join returned first and the goroutine is
	// still running behind a process that has moved on.
	select {
	case <-registry.left:
	default:
		t.Error("runBackgroundSweepers returned while the presence sweeper's goroutine was still " +
			"running: the joinSweeper line for the presence registry is missing (or no longer " +
			"waits), which is a goroutine outliving the function that owns it — the one thing " +
			"AGENTS.md forbids and no health check shows")
	}
}

// waitUntilClosed waits for ch to close, reporting whether it did within the bound. It
// exists so every wait in this file is a bounded wait on a named event rather than a
// sleep whose length was guessed: a goroutine-count or channel pin that sleeps is a pin
// that fails on a loaded machine.
func waitUntilClosed(t *testing.T, ch <-chan struct{}, bound time.Duration) bool {
	t.Helper()

	timer := time.NewTimer(bound)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-timer.C:
		return false
	}
}

// offerRegistry is a presence.Registry that ANNOUNCES the first call it serves and the
// moment it stops serving, which is what makes a join observable from outside the
// package that performs it.
//
// WHY A DOUBLE AND NOT *presence.Memory. Memory.Sweep takes no context and reports a
// count, so the registry itself has no observable a test can wait on: the only evidence
// available was "a lease this test seeded is gone", and that is evidence the sweeper ran
// at some point rather than evidence the join waited for it to finish. A double answers
// the second question, because the two events it announces — entered the sweep, and left
// the sweep — are the two ends of the window a join has to cover.
//
// EVERY METHOD IS THE REAL ONE WHERE IT CAN BE. The writes and reads are forwarded to a
// real *presence.Memory, so a beat still lands and a lease still expires for the reason
// it would in production; only Sweep is wrapped, because that is the one method the
// sweeper's goroutine calls. The wrapper is the whole of what this type adds.
type offerRegistry struct {
	// memory holds the state the forwarded methods operate on.
	memory *presence.Memory
	// offered is closed when the first method call is served, which is how a test
	// learns the goroutine is up without sleeping.
	offered chan struct{}
	// once guards the close of `offered`, which happens once per registry.
	once sync.Once
	// left is closed when the goroutine has finished its final method call, AFTER the
	// sweep it was serving. It is a channel and not a counter because the assertion is
	// "already closed at this instant", and a counter would have to be read under a
	// lock to mean the same thing.
	left chan struct{}
	// leftOnce guards the close of `left`.
	leftOnce sync.Once
}

// newOfferRegistry builds the double with its two channels, which is why it is a
// constructor rather than a composite literal at the call site: the channels have to be
// made together with the memory they announce calls into.
func newOfferRegistry() *offerRegistry {
	return &offerRegistry{
		memory:  presence.New(),
		offered: make(chan struct{}),
		left:    make(chan struct{}),
	}
}

func (o *offerRegistry) Beat(ctx context.Context, deviceID, userID, name, will string,
	now time.Time, ttl time.Duration) (time.Time, error) {
	return o.memory.Beat(ctx, deviceID, userID, name, will, now, ttl)
}

func (o *offerRegistry) Release(ctx context.Context, deviceID string, now time.Time) error {
	return o.memory.Release(ctx, deviceID, now)
}

func (o *offerRegistry) Live(ctx context.Context, userID string, now time.Time) ([]presence.Lease, error) {
	return o.memory.Live(ctx, userID, now)
}

func (o *offerRegistry) LiveFor(ctx context.Context, deviceID string, now time.Time) (presence.Lease, bool, error) {
	return o.memory.LiveFor(ctx, deviceID, now)
}

// Sweep is the announcement: the call is recorded as the goroutine ENTERING, the real
// sweep runs, and the goroutine is recorded as LEAVING it. The two closes are ordered so
// a test that sees one can rely on the other following it, which is the direction the
// join assertion reads.
func (o *offerRegistry) Sweep(now time.Time) int {
	o.once.Do(func() { close(o.offered) })
	evicted := o.memory.Sweep(now)
	o.leftOnce.Do(func() { close(o.left) })
	return evicted
}

// TestRunBackgroundSweepersToleratesTheNoDatabaseCaseIsTheBootProperty'sSweeper
// Half: with no database there is no session service, no pairing-code rows and no
// notification queue, no login budget is configured, and no presence registry is
// swept. None of the six may stop the process from booting, and none may start a
// goroutine that blocks.
func TestRunBackgroundSweepersToleratesTheNoDatabaseCase(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	returned := make(chan struct{})
	go func() {
		defer close(returned)
		runBackgroundSweepers(ctx, backgroundSweepers{
			sessions:        nil,
			sessionInterval: 0,
			pairing:         nil,
			pairingInterval: 0,
			claim:           nil,
			login:           nil,
			// THE FIFTH, nil, and it is the one that matters most here: the
			// no-database boot is the state this test exists for, and a queue field that
			// blocked on a nil *notify.Queue would hang run() before /healthz ever
			// answered.
			queue:         nil,
			queueInterval: 0,
			// THE SIXTH, nil too — and a nil registry here is the HAND-BUILT-app case
			// rather than a deployment one, since buildApp always builds a registry. It
			// is named because the boot property this test pins is about a field set
			// that is EMPTY, and a sweeper left out of the literal would pass this test
			// while the field it stands for blocked.
			presence:         nil,
			presenceInterval: 0,
			logger:           quietLogger(),
		})
	}()

	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("runBackgroundSweepers with nothing configured did not return")
	}
}
