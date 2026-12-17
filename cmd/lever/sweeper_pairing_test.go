package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/store"
)

// TestRunPairingSweeperWithoutAStoreIsANoOp is the no-database boot path for the
// fourth goroutine. It has no session-sweeper twin, and the asymmetry is the point:
// the SESSION sweeper owns a public entry point (runSessionSweeper) that logs
// "not started (no database is configured)", while the pairing sweeper has no such
// entry point — runBackgroundSweepers starts it and nothing else. So the property
// "with no database no pairing goroutine is started" is asserted here through
// runBackgroundSweepers itself rather than through a function of its own.
//
// What makes it worth a test rather than a comment is the shape of the failure it
// rules out. The goroutine starts only when the field is non-nil, and a nil
// *store.PG assigned straight to an interface field is NON-nil — so without run()'s
// typed-nil guard a goroutine would start against a nil pool and the boot would
// block here rather than answer /healthz. There is no "not started" log line for
// this sweeper either, unlike the session one: store.Open has already warned at
// Warn level that LEVER_DATABASE_URL is unset, and a second line would say the same
// thing twice.
func TestRunPairingSweeperWithoutAStoreIsANoOp(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	returned := make(chan struct{})
	startAndJoinSweepers(ctx, backgroundSweepers{
		pairing:         nil,
		pairingInterval: time.Hour,
		// AND THE SEVENTH IS DELIBERATELY ABSENT, which is the one omission in this
		// package's literals that is a decision rather than an oversight: this test is
		// about the ABSENT-PAIRING-COLLABORATOR path and says so in its own doc, and a
		// collaborator this test has no opinion about would only make the literal longer.
		// A nil field starts nothing and reddens nothing, which is exactly why the pins in
		// sweeper_background_test.go and notify_worker_lifecycle_test.go have to carry the
		// new field by hand — a partial literal like this one is covered by none of them.
		logger: quietLogger(),
	}, returned)

	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("runBackgroundSweepers with no pairing sweeper did not return, want the " +
			"no-database path to start no goroutine at all")
	}
}

// TestThePairingSweeperTypedNilGuardKeepsADisabledStoreOutOfTheInterface is the
// conversion pin, and it exists because the conversion had no test at all.
//
// WHAT WAS UNPROVEN. run() converted a.store into a pairingSweeper with a bare
// type assertion, and NEITHER half of it was exercised:
//
//   - TestRunPairingSweeperWithoutAStoreIsANoOp passes `pairing: nil` — a literal
//     nil INTERFACE. Handing a nil interface to runBackgroundSweepers never goes
//     through a conversion, so it says nothing about what a Disabled store
//     converts TO.
//   - Every unit test that drives run() uses a config with no DatabaseURL, so
//     a.store is a *store.Disabled and the assertion's SUCCESS path — the
//     *store.PG arm — never ran at all.
//
// So neutralising the assertion (making it always yield nil, or dropping the
// check) left the whole cmd/lever suite green.
//
// pairingSweeperFor is the named function that makes both halves checkable: the
// Disabled arm must yield nil so no goroutine is started against a store with no
// sweep, and the *PG arm must yield a non-nil capability so a configured database
// actually gets its sweeper. The second row is the one that catches the mutation
// in the other direction — a conversion that always returns nil would boot fine
// and silently never prune pairing_codes.
func TestThePairingSweeperTypedNilGuardKeepsADisabledStoreOutOfTheInterface(t *testing.T) {
	// THE DISABLED ARM. A *store.Disabled is what store.Open returns when
	// LEVER_DATABASE_URL is unset, and it must convert to a nil pairingSweeper:
	// runBackgroundSweepers starts the pairing goroutine only for a non-nil field,
	// so a non-nil result here would mean a goroutine sweeping a store that has no
	// sweep, on the boot path that must not fail.
	if got := pairingSweeperFor(store.NewDisabled()); got != nil {
		t.Errorf("pairingSweeperFor(store.NewDisabled()) = %v, want nil: a Disabled store has no "+
			"pairing sweep, and a non-nil capability here starts a goroutine against it on the "+
			"no-database boot path", got)
	}

	// THE *PG ARM, asserted as an interface holding a non-nil *store.PG rather than
	// merely "not nil". &store.PG{} is a legal zero value — its pool is nil, which
	// DeleteExpiredPairingCodes answers with ErrDisabled — and it is the concrete
	// type the assertion has to accept.
	got := pairingSweeperFor(&store.PG{})
	if got == nil {
		t.Fatal("pairingSweeperFor(&store.PG{}) = nil, want a non-nil pairingSweeper: a " +
			"configured database would boot and then never prune pairing_codes, silently")
	}
	if _, ok := got.(*store.PG); !ok {
		t.Errorf("pairingSweeperFor(&store.PG{}) holds %T, want *store.PG: the capability is the "+
			"concrete store, not an adapter built around it", got)
	}

	// And the nil STORE, which is the shape that would otherwise put a nil pointer
	// inside a non-nil interface — the exact defect the conversion exists to
	// prevent. main never passes one; the helper refuses it anyway.
	if got := pairingSweeperFor(nil); got != nil {
		t.Errorf("pairingSweeperFor(nil) = %v, want nil: handing runBackgroundSweepers an "+
			"interface that holds a nil pointer is what this conversion is for", got)
	}
}

// fakeFailingPairingSweeper is a pairingSweeper whose sweep always fails, for the
// one branch of sweepPairingCodes that a successful double cannot reach: the
// sweeper logs the failure and KEEPS RUNNING rather than returning it.
type fakeFailingPairingSweeper struct{}

func (fakeFailingPairingSweeper) DeleteExpiredPairingCodes(context.Context, time.Time) (int, error) {
	return 0, errors.New("store: delete expired pairing codes: dial tcp: connection refused")
}

// countingPairingSweeper is a pairingSweeper that reports a NON-zero count, so
// sweepPairingCodes' Debug branch is reachable: the zero case logs nothing at all,
// which is correct and is what every other double in this file exercises.
type countingPairingSweeper struct{ deleted int }

func (f countingPairingSweeper) DeleteExpiredPairingCodes(context.Context, time.Time) (int, error) {
	return f.deleted, nil
}

// TestSweepPairingCodesLogsTheCountAndNothingElse is the secret rule, asserted on
// the record rather than on the code: the ONLY value sweepPairingCodes may put in a
// log line is the count. No pairing code, no code hash and no row content — and
// because sweepPairingCodes never sees a row (its statement binds nothing), the
// rule is really about what the sweeper is allowed to do with the store's error
// text, which names a table and nothing else.
//
// recordingLogger is at LevelDebug, so a record that should NOT be there cannot
// hide by being below the level.
func TestSweepPairingCodesLogsTheCountAndNothingElse(t *testing.T) {
	var buf bytes.Buffer
	sweepPairingCodes(t.Context(), recordingLogger(&buf), countingPairingSweeper{deleted: 3}, time.Now())

	out := buf.String()
	if !strings.Contains(out, `"deleted":3`) {
		t.Errorf("the sweep record does not carry the count: %s", out)
	}
	for _, forbidden := range []string{"code_hash", "lever_dev_", "pairing_codes", "pair_orderProof"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("the sweep record carries %q; only the COUNT may reach a log line: %s", forbidden, out)
		}
	}

	// A zero count logs NOTHING, which is the quiet path: an idle control plane
	// must not emit a record per sweep.
	buf.Reset()
	sweepPairingCodes(t.Context(), recordingLogger(&buf), countingPairingSweeper{deleted: 0}, time.Now())
	if buf.Len() != 0 {
		t.Errorf("a sweep that deleted nothing still logged: %s", buf.String())
	}
}

// TestSweepPairingCodesKeepsRunningAfterAFailure is the branch a successful double
// cannot reach, and the reason sweepPairingCodes does not return an error: one
// failed sweep is not a reason to stop deleting. The failure is logged at Error —
// an operator has to be able to see that the table is growing — and the function
// returns either way.
func TestSweepPairingCodesKeepsRunningAfterAFailure(t *testing.T) {
	var buf bytes.Buffer
	sweepPairingCodes(t.Context(), recordingLogger(&buf), fakeFailingPairingSweeper{}, time.Now())

	out := buf.String()
	if !strings.Contains(out, `"level":"ERROR"`) {
		t.Errorf("a failed sweep was not logged at Error: %s", out)
	}
	if !strings.Contains(out, "pairing sweeper") {
		t.Errorf("the failure record does not say which sweeper failed: %s", out)
	}
	// And it says nothing about a count, because there is no count to report.
	if strings.Contains(out, "deleted") {
		t.Errorf("a failed sweep reported a count: %s", out)
	}
}

// disabledPairingSweeper is a pairingSweeper that answers ErrDisabled the way
// (*store.PG).DeleteExpiredPairingCodes does when its pool is nil: a WRAPPED
// sentinel, not a bare one and not a string. The wrap is what sweepPairingCodes'
// errors.Is has to see through, and a double that returned the sentinel bare would
// not be the shape the real store returns.
type disabledPairingSweeper struct{}

func (disabledPairingSweeper) DeleteExpiredPairingCodes(context.Context, time.Time) (int, error) {
	return 0, fmt.Errorf("store: delete expired pairing codes: %w", store.ErrDisabled)
}

// TestSweepPairingCodesReportsADisabledStoreAtInfoNotError is the F8 decision,
// recorded as a test rather than left as a comment.
//
// THE BRANCH AND WHY IT IS HERE. sweepPairingCodes' ErrDisabled arm is unreachable
// from production today — pairingSweeperFor only yields a *store.PG that store.Open
// built from a configured URL, and that pool is non-nil by construction — but IF it
// became reachable, logging every sweep at Error would be an alert that says
// nothing actionable, on the default 24h cadence, forever, mixed in with the errors
// that mean the table is actually growing. runSessionSweeper handles the analogous
// case with a deliberate Info line at the top of its entry point; this sweep has no
// entry point of its own, so the fact is recognised where it surfaces.
//
// WHAT IS ASSERTED IS THE DISTINCTION, in both directions, because the failure this
// rules out is a configuration being reported as a fault:
//
//   - ErrDisabled -> Info, and NOT Error.
//   - any other error -> Error (TestSweepPairingCodesKeepsRunningAfterAFailure), so
//     the arm cannot swallow the failures that matter.
func TestSweepPairingCodesReportsADisabledStoreAtInfoNotError(t *testing.T) {
	var buf bytes.Buffer
	sweepPairingCodes(t.Context(), recordingLogger(&buf), disabledPairingSweeper{}, time.Now())

	out := buf.String()
	if !strings.Contains(out, `"level":"INFO"`) {
		t.Errorf("a disabled store was not reported at Info: %s", out)
	}
	if strings.Contains(out, `"level":"ERROR"`) {
		t.Errorf("a disabled store was reported at Error: an alert per tick that says nothing "+
			"actionable, forever, indistinguishable from a table that is genuinely growing: %s", out)
	}
	if !strings.Contains(out, "pairing sweeper") {
		t.Errorf("the record does not say which sweeper it means: %s", out)
	}
	// And it says nothing about a count, because there is no count to report.
	if strings.Contains(out, "deleted") {
		t.Errorf("a disabled sweep reported a count: %s", out)
	}
}

// TestDeleteExpiredPairingCodesAnswersErrDisabledIsTheContractTheInfoArmBranchesOn
// pins the SENTINEL from the store side, so sweepPairingCodes' errors.Is is not
// branching on a coincidence.
//
// The two halves of this card meet here and nowhere else: cmd/lever decides how to
// report a disabled sweep, and internal/store decides what a disabled sweep
// returns. Neither can import the other's test, so the shared fact is the sentinel
// itself — asserted on the store's own method here, and branched on by
// TestSweepPairingCodesReportsADisabledStoreAtInfoNotError there.
//
// A pool-less *store.PG is a legal value (TestPGZeroValueIsSafe pins that it answers
// ErrDisabled from Ping rather than nil-dereferencing), so this is the shape the
// Info arm would meet if it ever became reachable.
func TestDeleteExpiredPairingCodesAnswersErrDisabled(t *testing.T) {
	_, err := (&store.PG{}).DeleteExpiredPairingCodes(t.Context(), time.Now())
	if !errors.Is(err, store.ErrDisabled) {
		t.Fatalf("(*store.PG{}).DeleteExpiredPairingCodes() err = %v, want it to wrap "+
			"store.ErrDisabled: cmd/lever's sweepPairingCodes branches on that sentinel to tell "+
			"a configuration apart from a fault", err)
	}
}

// TestRunPairingSweeperLoopSweepsOnEachTickAndOnTheWayOut is the loop's contract:
// it sweeps on every tick AND once more on the way out, so a restart does not
// inherit a stale table. The zero-interval branch has its own test below, because
// it is a different contract — no ticker at all.
//
// THE SHUTDOWN SWEEP IS COUNTED, NOT EMERGENT, and the difference is the whole
// point of the rewrite. This used to assert `swept >= 2` after cancelling, which a
// future edit raising the 10ms ticker could satisfy with Ticks alone: the sweep on
// the way out could be deleted and the assertion would still hold. It is pinned
// today (deleting the shutdown sweep does redden this test), but "pinned today" is
// a fact about today's ticker constant, not about the assertion.
//
// So the count is recorded the instant the first tick lands, before the
// cancellation, and the assertion after the join is that EXACTLY ONE more sweep
// followed. That is the shutdown sweep and nothing else: a raised ticker interval
// cannot add one, and neither can a deleted one.
func TestRunPairingSweeperLoopSweepsOnEachTickAndOnTheWayOut(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	sweeper := &fakePairingSweeper{}
	returned := make(chan error, 1)
	go func() { returned <- runPairingSweeperLoop(ctx, quietLogger(), sweeper, 10*time.Millisecond) }()

	// At least one tick lands before the cancellation.
	if !waitForSweep(t, func() bool { return sweeper.sweptCount() > 0 }) {
		cancel()
		t.Fatal("runPairingSweeperLoop never swept on a tick")
	}

	// THE BASELINE, taken HERE rather than after the join: whatever the ticker has
	// managed by now is a tick, and this is the count the shutdown sweep is
	// measured against. Recording it before cancel() is what keeps the assertion
	// below about the shutdown arm rather than about the scheduler.
	beforeCancel := sweeper.sweptCount()

	cancel()

	select {
	case err := <-returned:
		// The loop returns ctx.Err(), which joinSweeper treats as a clean stop.
		if !errors.Is(err, context.Canceled) {
			t.Errorf("runPairingSweeperLoop returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runPairingSweeperLoop did not return after cancellation: the goroutine leaked")
	}

	// EXACTLY ONE more sweep than the baseline: the one the shutdown arm performs
	// before it returns. The join above ordered this read, so no lock is needed
	// beyond sweptCount's own — the goroutine that incremented it has returned.
	//
	// `==` and not `>=`, and both directions matter. Zero more means the shutdown
	// arm is gone and a restart inherits a stale table; two or more means the loop
	// swept somewhere it should not have, which on a 10ms ticker is the sign that
	// something is racing the cancellation.
	//
	// KNOWN RACE, AND WHY THE WINDOW IS ACCEPTED RATHER THAN CLOSED. runPairingSweeperLoop
	// has ONE select with two arms and Go picks uniformly at random among the cases
	// that are ready, so the shutdown arm is not guaranteed to win a tick that is
	// already buffered on ticker.C. Whether that changes the count depends on WHERE
	// the pending tick was:
	//
	//   - A tick that went unread while the goroutine was still sweeping the FIRST
	//     tick is already counted in beforeCancel, and the shutdown sweep brings the
	//     delta to 1. Clean.
	//   - A tick delivered AFTER the baseline read but BEFORE cancel() is read by
	//     the next select's tick arm, so that iteration sweeps and loops; the
	//     following select has both arms ready and one of them sweeps. The delta is
	//     then 2 — a tick sweep the test counted as "before" only because it landed
	//     in the microsecond window between the two statements — and this assertion
	//     reddens on a count that is not a regression.
	//
	// The second window is a handful of microseconds wide against a 10ms ticker, and
	// 31/31 runs were clean when it was measured. It is left open because the exact
	// count IS the property under test: `>= 1` is the weakening the previous round
	// removed, and loosening the assertion to accommodate a scheduler would give up
	// the thing this test exists for.
	//
	// WHAT WOULD MAKE IT AIRTIGHT, in the order worth doing them:
	//
	//   1. In production, give the shutdown arm priority — a non-blocking check of
	//      ctx.Done() before the select, or a second select that prefers Done. Then
	//      "one sweep on the way out" becomes a property of the code and not of the
	//      scheduler, and this assertion would not need the caveat. That is a change
	//      to cmd/lever/sweepers.go, which is not this card's to make.
	//   2. In the test, close the window instead: drain ticker.C, or inject a
	//      controlled ticker channel, so no tick can be pending across the
	//      baseline read. Both need a seam runPairingSweeperLoop does not have
	//      today, and a seam added only to satisfy a test is its own cost.
	//
	// Until one of those lands, a failure here reporting 2 is this race and not a
	// regression: re-run before believing it.
	if after := sweeper.sweptCount(); after-beforeCancel != 1 {
		t.Errorf("runPairingSweeperLoop served %d sweeps before cancellation and %d after, so %d "+
			"swept on the way out: want exactly 1, the sweep runPairingSweeperLoop's shutdown arm "+
			"performs before it returns ctx.Err()", beforeCancel, after, after-beforeCancel)
	}
}

// TestRunPairingSweeperLoopWithZeroIntervalStillSweepsOnTheWayOut is the panic
// guard. The branch waits on ctx rather than building a ticker, sweeps once, and
// returns ctx.Err() — so a zero interval degrades to "sweep at shutdown" instead of
// taking the process down.
func TestRunPairingSweeperLoopWithZeroIntervalStillSweepsOnTheWayOut(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	sweeper := &fakePairingSweeper{}
	returned := make(chan error, 1)
	go func() { returned <- runPairingSweeperLoop(ctx, quietLogger(), sweeper, 0) }()

	// Nothing has been cancelled yet, so nothing may have swept: the goroutine is
	// parked on ctx.Done(), and a sweep here would mean it built a ticker anyway.
	time.Sleep(20 * time.Millisecond)
	if served := sweeper.sweptCount(); served != 0 {
		cancel()
		t.Fatalf("the zero-interval loop swept %d time before shutdown; it is supposed to wait", served)
	}

	cancel()
	select {
	case err := <-returned:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("runPairingSweeperLoop returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the zero-interval loop did not return after cancellation")
	}
	if served := sweeper.sweptCount(); served != 1 {
		t.Errorf("the zero-interval loop served %d sweeps, want exactly 1: the sweep on the way out", served)
	}
}
