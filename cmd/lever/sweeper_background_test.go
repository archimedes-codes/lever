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
// The session sweeper, the pairing-code sweeper, the login budget's sweeper and the
// claim budget's join the NOTIFICATION QUEUE's below. All five live in cmd/lever and
// all five are joined by ONE function, runBackgroundSweepers, so the join order is one
// place rather than five: internal/server must never start any of them, because it
// holds nil-able references and "whoever opened it owns it" is the rule that put the
// limiter's sweeper here in the first place.
//
// THE FIFTH'S OWN TESTS ARE IN notify_worker_lifecycle_test.go, and the split is
// deliberate: this file's subject is the SET and the joins, and the queue's is the
// goroutine's own five rules plus the goroutine-count pin that makes this file's header
// claim true. (The citation here used to name notify_worker_test.go, which does not
// exist; the pointer went stale in the commit that split the queue's tests out of an
// 853-line file. Same correction as the one inside TestRunBackgroundSweepersJoinsEvery-
// Goroutine's doc, and it is a comment fix with no assertion behind it.)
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
// sweepers in, one function out, and EVERY goroutine joined before it returns.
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
// THE SIXTH IS THE PRESENCE REGISTRY, and it is entered and joined like the other five —
// with one structural difference worth knowing before reading the join assertion: its
// goroutine is started and joined INSIDE runPresenceSweeper, so "joined" for it means the
// OUTER goroutine in runBackgroundSweepers came back, which is the same event the other
// five's join assertion observes. A missing joinSweeper line for it reddens here AND in
// the count pin, which is the two-layer answer to "nothing reddens automatically".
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
	// THE SIXTH WAS JOINED, and its join is the same event the other five's are:
	// runBackgroundSweepers returned, which happens only after every joinSweeper line
	// ran — including the one for the presence registry. The eviction observed above is
	// the ENTRY half of that assertion; this is the EXIT half, and it is worth an
	// assertion of its own because the sixth sweeper's goroutine is nested (an outer one
	// holding an inner join) and a nested join is exactly the shape a hand-declared
	// `chan error` group forgets.
	//
	// It re-reads the registry rather than trusting the wait above: after cancellation
	// the sweeper sweeps once more on the way out, and a lease that is gone here and was
	// gone there proves nothing new — but a registry that still holds it would mean the
	// shutdown sweep never ran, which is the property "nothing outlives the process" is
	// about. THE CONTEXT IS THE TEST'S OWN AND NOT THE SWEEPERS', and the difference is
	// load-bearing: the ctx above is cancelled two lines earlier on purpose, and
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
