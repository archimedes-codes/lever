package main

import (
	"context"
	"sync"
	"testing"
	"time"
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
// THE FIFTH'S OWN TESTS ARE IN notify_worker_test.go, and the split is deliberate: this
// file's subject is the SET and the joins, and the queue's is the goroutine's own five
// rules plus the goroutine-count pin that makes this file's header claim true.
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

// TestRunBackgroundSweepersJoinsEveryGoroutineIsTheOneThatrunCalls: four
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
// notify_worker_test.go, which snapshots runtime.NumGoroutine() before and after with a
// bounded retry and is the only version that survives a SIXTH sweeper. What remains here
// is the stronger-per-sweeper half: that each of the four is ENTERED and JOINED, which no
// count can say about an individual one.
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
			logger:          quietLogger(),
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
}

// TestRunBackgroundSweepersToleratesTheNoDatabaseCaseIsTheBootProperty'sSweeper
// Half: with no database there is no session service, no pairing-code rows and no
// notification queue, and with no login budget configured there is no second limiter.
// None of the four may stop the process from booting, and none may start a goroutine
// that blocks.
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
			logger:        quietLogger(),
		})
	}()

	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("runBackgroundSweepers with nothing configured did not return")
	}
}
