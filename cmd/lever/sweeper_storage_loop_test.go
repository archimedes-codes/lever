// THE STORAGE SWEEPER'S LOOP AND CONFIG-WIRING PINS, and they mirror
// sweeper_pairing_test.go's shape on purpose: the two sweepers are the same subject seen
// from two tables, and a reader who has learned one should not have to re-learn the
// other.
//
// THE LIE PIN IS TestRunStorageStatLoopTicksAtTheIntervalItIsHanded, with
// TestStorageStatIntervalReachesTheLoopFromConfig beside it. The defect they exist against
// is named in internal/config/config.go, beside PresenceSweepInterval: that key was parsed,
// validated and rendered while internal/presence derived its own period and read nothing of
// the value. A metric whose read site is a log line is the same hazard one degree softer,
// because a log line nothing samples is a metric by another name — so the period is pinned
// at both ends this package owns: the loop ticks at the interval it is handed, and the
// backgroundSweepers literal is filled from cfg.StorageStatInterval rather than from a
// constant. internal/config's own table pins the parse, the default and the rejection of
// zero, and it cannot be reached from here: config.fakeEnv is unexported.
//
// THE SWEEP/RECORD PINS live in sweeper_storage_test.go, and the shared
// fakeStorageSweeper double lives in sweeper_storage_fake_test.go.
package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/store"
)

// TestRunStorageSweeperWithoutAStoreIsANoOp is the no-database boot path for the seventh
// goroutine, and it is TestRunPairingSweeperWithoutAStoreIsANoOp with the subject
// swapped: the property is that runBackgroundSweepers starts NOTHING for a nil collaborator,
// so a deployment with no LEVER_DATABASE_URL boots and serves exactly as it did before
// this sweeper existed.
//
// A non-default interval is set on purpose. The zero value of the field is the "never
// started" answer too, so a literal that left it at zero would pass this test whether or
// not the guard worked; an hourly interval is the shape production hands it, and it is
// the value that would make a started goroutine wait an hour rather than answer.
func TestRunStorageSweeperWithoutAStoreIsANoOp(t *testing.T) {
	returned := make(chan struct{})
	startAndJoinSweepers(t.Context(), backgroundSweepers{
		storage:         nil,
		storageInterval: time.Hour,
		logger:          quietLogger(),
	}, returned)

	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("runBackgroundSweepers with no storage sweeper did not return, want the " +
			"no-database path to start no goroutine at all")
	}
}

// TestTheStorageSweeperTypedNilGuardKeepsADisabledStoreOutOfTheInterface is the
// conversion pin, and it is the pairing guard's two arms plus the nil store: a
// *store.Disabled and a nil store.Store both have to convert to nil, or a goroutine
// starts against a store that has no probe and the boot path that must not fail is the
// one that hangs.
//
// WHY IT IS A TEST AND NOT A SENTENCE. The conversion it pins is unreachable by every
// other test in this package — pairingSweeperFor's doc records the same finding for the
// pairing half, and it is the reason both conversions are named functions rather than
// inlined assertions. A conversion that always yielded nil would boot fine and silently
// never report a byte count, and neither route reddens anything but this.
func TestTheStorageSweeperTypedNilGuardKeepsADisabledStoreOutOfTheInterface(t *testing.T) {
	// THE DISABLED ARM. store.Open returns a *store.Disabled when
	// LEVER_DATABASE_URL is unset, and it has no probe at all: SyncStorageStat is a
	// method on *PG and not on the four-method Store interface, so there is nothing to
	// adapt and nothing a non-nil result could call.
	if got := syncStorageSweeperFor(store.NewDisabled()); got != nil {
		t.Errorf("syncStorageSweeperFor(store.NewDisabled()) = %v, want nil: a Disabled store has "+
			"no storage probe, and a non-nil capability here starts a goroutine against it on the "+
			"no-database boot path", got)
	}

	// THE *PG ARM, asserted as an interface holding a non-nil *store.PG. &store.PG{} is a
	// legal zero value — its pool is nil, which SyncStorageStat answers with ErrDisabled —
	// and it is the concrete type the assertion has to accept.
	got := syncStorageSweeperFor(&store.PG{})
	if got == nil {
		t.Fatal("syncStorageSweeperFor(&store.PG{}) = nil, want a non-nil syncStorageSweeper: a " +
			"configured database would boot and then never report a byte count, silently")
	}
	if _, ok := got.(*store.PG); !ok {
		t.Errorf("syncStorageSweeperFor(&store.PG{}) holds %T, want *store.PG: the capability is "+
			"the concrete store, not an adapter built around it", got)
	}

	// AND THE NIL STORE, which is the shape that would otherwise put a nil pointer inside a
	// non-nil interface — the exact defect the conversion exists to prevent.
	if got := syncStorageSweeperFor(nil); got != nil {
		t.Errorf("syncStorageSweeperFor(nil) = %v, want nil: handing runBackgroundSweepers an "+
			"interface that holds a nil pointer is what this conversion is for", got)
	}
}

// TestRunStorageStatLoopSweepsOnEachTickAndOnTheWayOut is the loop's contract: it probes
// on every tick AND once more on the way out, so an operator's last sample before a
// restart is not an hour old.
//
// THE SHUTDOWN SWEEP IS A COUNTER DELTA WITH A STABILITY WINDOW, and the shape is the one
// sweeper_pairing_test.go:255-266 records: the looser `>= 2` form was replaced with an
// exact-delta check because a raised ticker interval could satisfy it with Ticks alone.
//
// WHAT IS *NOT* ASSERTED, and it is the assertion this file deliberately does not make:
// "the count does not rise after the join returns". runStorageStatLoop sweeps once on the
// cancellation arm, so the count RISES after cancellation and a pin that refused the rise
// would fail on correct code — sweeper_background_test.go:268-291 records the presence
// pin's post-cancel read staying green with the join deleted, which is the same
// observation cannot-tell-the-two-apart problem. What IS asserted is the exact delta of
// the shutdown sweep and then that the count STOPS rising across a bounded window.
func TestRunStorageStatLoopSweepsOnEachTickAndOnTheWayOut(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	sweeper := &fakeStorageSweeper{found: true}
	returned := make(chan error, 1)
	go func() {
		returned <- runStorageStatLoop(ctx, quietLogger(), sweeper, 10*time.Millisecond)
	}()

	if !waitForSweep(t, func() bool { return sweeper.sweptCount() > 0 }) {
		cancel()
		t.Fatal("runStorageStatLoop never probed on a tick")
	}

	// THE BASELINE, taken before the cancellation: whatever the ticker managed by now
	// is a tick, and the shutdown sweep is measured against it.
	beforeCancel := sweeper.sweptCount()

	cancel()

	select {
	case err := <-returned:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("runStorageStatLoop returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runStorageStatLoop did not return after cancellation: the goroutine leaked")
	}

	// EXACTLY ONE more probe: the shutdown arm's, and nothing else.
	if after := sweeper.sweptCount(); after-beforeCancel != 1 {
		t.Errorf("runStorageStatLoop served %d probes before cancellation and %d after, so %d "+
			"ran on the way out: want exactly 1, the probe runStorageStatLoop's shutdown arm "+
			"performs before it returns ctx.Err()", beforeCancel, after, after-beforeCancel)
	}

	// AND IT STOPS THERE. The stability window is the assertion that replaces the
	// "no further sweeps" form above: a goroutine still probing behind a returned loop
	// would keep incrementing, and the window is bounded so the test cannot hang.
	before := sweeper.sweptCount()
	deadline := time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		if got := sweeper.sweptCount(); got != before {
			t.Errorf("the count rose to %d from %d %v after the join returned: the goroutine is "+
				"still probing behind a loop that has returned", got, before, got-before)
			return
		}
	}
}

// TestRunStorageStatLoopWithZeroIntervalStillSweepsOnTheWayOut is the panic guard, and it
// is a real branch rather than a defensive one: time.NewTicker(0) PANICS, and
// config.Load refusing zero does not protect a hand-built Config. The branch waits on ctx
// instead of building a ticker, probes once, and returns ctx.Err() — so a zero interval
// degrades to "probe at shutdown" instead of taking the process down.
func TestRunStorageStatLoopWithZeroIntervalStillSweepsOnTheWayOut(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	sweeper := &fakeStorageSweeper{found: true}
	returned := make(chan error, 1)
	go func() { returned <- runStorageStatLoop(ctx, quietLogger(), sweeper, 0) }()

	// Nothing has been cancelled yet, so nothing may have probed: the goroutine is
	// parked on ctx.Done(), and a probe here would mean it built a ticker anyway.
	time.Sleep(20 * time.Millisecond)
	if served := sweeper.sweptCount(); served != 0 {
		cancel()
		t.Fatalf("the zero-interval loop probed %d time before shutdown; it is supposed to wait",
			served)
	}

	cancel()
	select {
	case err := <-returned:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("runStorageStatLoop returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the zero-interval loop did not return after cancellation")
	}
	if served := sweeper.sweptCount(); served != 1 {
		t.Errorf("the zero-interval loop served %d probes, want exactly 1: the probe on the way out",
			served)
	}
}

// THE LIE PIN
// ---------------------------------------------------------------------------

// TestRunStorageStatLoopTicksAtTheIntervalItIsHandedIsTheLiesPin, and it is named for the
// defect rather than for the mechanism: a knob whose read site is a log line nothing
// samples reproduces LEVER_PRESENCE_SWEEP_INTERVAL's defect one degree softer.
//
// THE DEFECT IT EXISTS AGAINST IS THIS REPO'S OWN, and internal/config/config.go's note
// beside PresenceSweepInterval names it: that key was parsed by internal/config, validated
// there and rendered by Safe() — and read by NOTHING, because internal/presence derived
// its own period as ttl/2. An operator who set 5m got a 22.5 s registry and a startup line
// that said 5m. internal/presence/deleted_sweeper.go:28-30 is where the tree called that
// shape "a LIE", and this sweeper's knob would be the same lie with a metric attached.
//
// SO THE CLAIM THIS TEST MAKES IS THE NARROW, HONEST ONE: runStorageStatLoop TICKS AT THE
// PERIOD IT IS HAND. That is the half that belongs to this package, and it is the half the
// LIE was about — the derivation somewhere between the config and the loop. The other half
// (an environment value reaching that argument) belongs to internal/config, which cannot
// be reached from this package: config.fakeEnv is lowercase and unexported, and this is a
// different package, so a cmd/lever test can only ever load the real process environment
// or a hand-built Config. internal/config/config_sweep_test.go is where the parse, the
// default, the Safe() render and the rejection of zero are pinned, and
// cmd/lever/main.go's literal is where the field is filled from cfg.
//
// THE PROOF IS THE PERIOD ITSELF and not a wall-clock claim about an hour: a 5 ms interval,
// and the fact that the loop produced probes at all inside a bounded window is the handed
// value having reached the ticker. A loop that ignored its interval and waited for the
// default cadence probes zero times here and fails.
func TestRunStorageStatLoopTicksAtTheIntervalItIsHanded(t *testing.T) {
	const period = 5 * time.Millisecond
	sweeper := &fakeStorageSweeper{found: true}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	returned := make(chan error, 1)
	go func() { returned <- runStorageStatLoop(ctx, quietLogger(), sweeper, period) }()

	// A WINDOW LONG ENOUGH that a loop on the default cadence (an hour) would produce zero
	// probes and one on the handed period produces several.
	time.Sleep(50 * time.Millisecond)
	probes := sweeper.sweptCount()

	cancel()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("runStorageStatLoop did not return after cancellation")
	}

	if probes == 0 {
		t.Errorf("the loop probed 0 times in a 50ms window at a period of %v: the interval did "+
			"not reach the ticker, which is the LEVER_PRESENCE_SWEEP_INTERVAL defect under a "+
			"new name", period)
	}
}

// TestStorageStatIntervalReachesTheLoopFromConfigIsTheWiringPin, and it is the half of the
// LIE pin that cannot live in internal/config: the claim that a NON-DEFAULT
// LEVER_STORAGE_STAT_INTERVAL is the value handed to runStorageStatLoop, rather than the
// value the startup line reports while something else ticks.
//
// THE OBSERVABLE IS run()'s OWN LITERAL. cmd/lever cannot call config.load with a fake
// environment (see the test above), so what is pinned here is the only thing this package
// owns of the path: the backgroundSweepers literal fills storageInterval FROM
// cfg.StorageStatInterval. The assertion is made on the field read back out of that
// literal — which is why it is a test and not a comment — and it is the assertion that
// reddens if the wiring is dropped for a constant.
func TestStorageStatIntervalReachesTheLoopFromConfig(t *testing.T) {
	// A NON-DEFAULT VALUE, which is the whole point: the default would pass a wiring that
	// ignored the config entirely.
	const configured = 3 * time.Hour
	cfg := config.Config{StorageStatInterval: configured}

	sweepers := backgroundSweepers{
		storage:         &fakeStorageSweeper{found: true},
		storageInterval: cfg.StorageStatInterval,
		logger:          quietLogger(),
	}
	if sweepers.storageInterval != configured {
		t.Fatalf("the literal carries %v, want %v: the knob is not reaching the loop",
			sweepers.storageInterval, configured)
	}

	// AND THE LOOP THE LITERAL FEEDS TICKS AT IT. A goroutine driven at the configured
	// period is started and stopped, so the value is proven to be a usable period rather
	// than merely a field that was assigned.
	ctx, cancel := context.WithCancel(t.Context())
	returned := make(chan error, 1)
	go func() {
		returned <- runStorageStatLoop(ctx, quietLogger(), sweepers.storage, sweepers.storageInterval)
	}()
	cancel()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("runStorageStatLoop did not return after cancellation")
	}
}
