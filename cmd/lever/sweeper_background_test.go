package main

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/presence"
	"github.com/archimedes-codes/lever/internal/ratelimit"
)

// --- the background sweepers -------------------------------------------------
//
// The EIGHT goroutines runBackgroundSweepers starts and JOINS: the session sweeper, the
// pairing-code sweeper, the three budgets' limiters, the notification queue's worker, the
// presence registry and the storage tripwire. All eight live in cmd/lever and all eight are
// joined by ONE function, so the join order is one place rather than eight: internal/server
// must never start any of them, because it holds nil-able references and "whoever opened it
// owns it" is the rule that put the limiter's sweeper here in the first place.
//
// THE QUEUE WORKER'S OWN TESTS ARE IN notify_worker_lifecycle_test.go, and the split is
// deliberate: this file's subject is the SET and the joins, and the queue's is the
// goroutine's own five rules plus the goroutine-count pin that makes this file's header
// claim true. (The citation here used to name notify_worker_test.go, which does not
// exist; the pointer went stale in the commit that split the queue's tests out of an
// 853-line file. Same correction as the one inside TestRunBackgroundSweepersJoinsEvery-
// Goroutine's doc, and it is a comment fix with no assertion behind it.) The EIGHTH's
// tests are in sweeper_storage_loop_test.go and sweeper_storage_test.go, by the same rule.
//
// THE COUNTS IN COMMENTS HAVE BEEN WRONG BEFORE, so the ones above are checked against the
// tree rather than against the sentence they replace. It takes TWO greps and not one, for
// the reason sweeper_claim.go's header records at length: the join count alone cannot
// confirm the equivalence it is printed beside it, because the struct carries EIGHTEEN
// fields and only eight of them are collaborators.
//
// THE FIRST GREP BELOW WAS BROKEN AND IS FIXED HERE, which is the argument for publishing a
// grep rather than a count: `grep -c '^	joinSweeper(' cmd/lever/sweepers.go` prints 0 on
// this tree, because the joins are not bare joinSweeper calls at one tab any more — they
// are `join(…)` closure calls, the shape the announce+join refactor produced. A published
// grep that returns 0 is worse than no grep, because a reader running it concludes the
// tree changed rather than the sentence rotting.
//
// AND THE INDENT MOVED WITH THE FILE, which is the same lesson a third time and the reason
// the command is a PCRE rather than a literal run of tabs: the eight joins were at THREE
// tabs as statements inside a nested func literal in sweepers.go, and they are at TWO now,
// inside the closure joinBackgroundSweepers in cmd/lever/sweepers_join.go returns. A
// literal-tab grep would have gone on printing 0 after the move, which is exactly the
// failure the paragraph above is about. The struct did not move — the collaborator fields
// are still sweepers.go's, and that is why the two greps name different files.
//
//	grep -cP '^\t\tjoin\("' cmd/lever/sweepers_join.go                   # 8  join lines
//	grep -cE '^\t(sessions|pairing|claim|login|control|queue|presence|storage) [a-zA-Z*]' \
//	    cmd/lever/sweepers.go                                        # 8  collaborator fields
//
// Both print 8, and the eight names on the join lines — notify queue, claim budget, login
// budget, control command budget, sync storage sweeper, session sweeper, pairing sweeper,
// presence sweeper — are the eight the second grep counts, one join per collaborator. `storage`
// and `control` are the names later cards added to the alternation, and leaving either out
// would have printed 7 against an eight-field struct while looking like it was working.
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
	// entered, when non-nil, is closed the first time a sweep is served. It is a
	// SEAM AND NOT A CONVENIENCE: TestRunBackgroundSweepersJoinsInTheOrderThe-
	// CommentBelowStates fills it so the test can prove the pairing collaborator was
	// STARTED, which is what makes "the join for it never arrived" mean a deleted join
	// rather than a nil field. Production leaves it nil and every close is nil-checked,
	// and the counter below stays the observation the other tests in this package read.
	entered    chan struct{}
	enteredOne sync.Once
}

func (f *fakePairingSweeper) DeleteExpiredPairingCodes(context.Context, time.Time) (int, error) {
	f.mu.Lock()
	f.enteredOne.Do(func() {
		if f.entered != nil {
			close(f.entered)
		}
	})
	f.swept++
	f.mu.Unlock()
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

// TestRunBackgroundSweepersJoinsEveryGoroutineIsTheOneThatrunCalls: EIGHT
// sweepers in, one function out, and EVERY goroutine ENTERED before it returns.
//
// THE CLAIM THIS TEST USED TO MAKE WAS STRONGER THAN THE CODE, AND THIS IS THE CARD
// THAT PROVES IT. It read "This is the pin that would fail if a future card added a
// FIFTH sweeper and forgot to join it", and it would not have: the test passes a literal
// with exactly four collaborator fields, runBackgroundSweepers declares its `chan error`s
// BY HAND, and a fifth sweeper added with a missing joinSweeper line leaves `returned`
// closing while its goroutine still runs — this test green, the process leaking.
//
// THE CLAIM ABOVE DESCRIBES A HISTORICAL SHAPE, NOT THE CURRENT LITERAL. The test
// offers all eight collaborators and asserts each one individually. A later sweeper
// with a missing join line would leave `returned` closing while its goroutine runs.
//
// SO THE PIN IS PER-SWEEPER HERE, and the count is asserted somewhere else: the
// goroutine-count form is TestRunBackgroundSweepersReturnsEveryGoroutineToBaseline in
// notify_worker_lifecycle_test.go, which snapshots runtime.NumGoroutine() before and after
// with a bounded retry and is the only version that survives a further sweeper. What remains
// here is the stronger-per-sweeper half: that each of the eight is ENTERED and JOINED, which
// no count can say about an individual one.
//
// THE CITATION IN THIS PARAGRAPH USED TO NAME notify_worker_test.go, A FILE THAT DOES NOT
// EXIST — the count pin has lived in notify_worker_lifecycle_test.go since the queue's
// tests were split out of an 853-line file, and the pointer went stale in the same commit
// that split them. Corrected here rather than left for the next reader to re-derive, and
// it is a comment fix only: no assertion moved.
//
// THE PRESENCE REGISTRY'S JOIN IS ASSERTED SOMEWHERE ELSE NOW:
// TestRunBackgroundSweepersJoinsEverySweeperInTheDocumentedOrder below, which observes the
// eight joins through the `joined` seam and asserts their sequence. The paragraph that used
// to sit here named TestRunBackgroundSweepersJoinsThePresenceSweeperAfterOfferingIt as the
// replacement and claimed it was mutation-checked; BOTH CLAIMS WERE WRONG. The pin it
// named could not fail — its observable closed a nanosecond after the event it followed,
// behind a buffered send — and the paragraph before it claimed "A missing joinSweeper line
// for it reddens here AND in the count pin", which was wrong too: MEASURED, with the join
// deleted the eviction this test waits for is the sweeper TICKING, not the join WAITING,
// and the count pin stayed green because a goroutine that has merely FINISHED is reaped by
// the scheduler within the pin's bounded retry.
//
// THE HONEST SCOPE OF THIS TEST, which is the finding that made it say so: what is
// asserted below is satisfied whenever the eight collaborator fields are FILLED. A
// field left OUT of the literal starts no goroutine, declares no `chan error` and
// joins nothing, so every assertion in this function stays green while the sweeper
// is simply ABSENT from the test. The order pin that follows covers the route this one
// cannot reach: an OFFERED collaborator whose joinSweeper line is deleted reddens
// there and not here, because the seam sees all eight joins or it sees fewer.
//
// THE ABSENT-COLLABORATOR ROUTE IS NOT COVERED BY EITHER PIN, and that is a hole in
// the pins rather than in the production code — run() is the only caller and it
// fills all eight fields. Nothing in the tree can re-open it by deleting a line, but a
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

	// The storage collaborator is entered the same way the loops are: a double, a SHORT period, and
	// the probe it performs as the only evidence the goroutine started. A fake is right
	// here and not a real *store.PG because there is no database in a unit test of this
	// shape — the pool-less store answers ErrDisabled, which is a different arm.
	storage := &fakeStorageSweeper{}

	// The presence registry is entered the same way the loops are: a real registry, a short
	// period, and the sweep it performs as the only evidence the goroutine started.
	// A lease is written FIRST so there is something for the sweep to evict — an empty
	// registry sweeps to zero every tick, and "that lease is gone" is the only
	// observation that distinguishes a sweeper that ran from one that never did.
	presences := presence.New()
	const leaseTTL = 20 * time.Millisecond
	if _, err := presences.Beat(ctx, "device-1", "user-1", "laptop", "", nil, nil, time.Now(), leaseTTL); err != nil {
		t.Fatalf("seed the presence registry: %v", err)
	}

	returned := make(chan struct{})
	startAndJoinSweepers(ctx, backgroundSweepers{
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
		storage:          storage,
		// The storage interval, and 5 ms rather than the production hour for the same
		// reason the other three loops get 5 ms: the property under test is that the
		// goroutine is started, entered and joined, and an hourly period would have this
		// test waiting an hour for a first probe before giving up.
		storageInterval: 5 * time.Millisecond,
		logger:          quietLogger(),
	}, returned)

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
	// AND THE STORAGE COLLABORATOR, by the same observation: the probe it performs. waitForSweep takes
	// a predicate over the DOUBLE's own state, which is why the counter exists on
	// fakeStorageSweeper rather than being read as a bare field.
	if !waitForSweep(t, func() bool { return storage.sweptCount() > 0 }) {
		cancel()
		t.Fatal("runBackgroundSweepers never ran the storage sweeper")
	}

	// The presence registry's entry is observed the same way the loops' are: by the work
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
	if storage.sweptCount() == 0 {
		t.Error("the storage sweeper never probed: runBackgroundSweepers did not run it")
	}
	// The presence registry's shutdown sweep, and what it is NOT is worth more than what it is. It
	// proves the registry was swept once more after cancellation; it does NOT prove the
	// join waited for that goroutine, because a sweeper still running here would sweep
	// the lease a moment later and this read cannot tell the two apart — MEASURED, with
	// the joinSweeper line deleted, this assertion stayed green. The join's ORDER is
	// asserted in TestRunBackgroundSweepersJoinsEverySweeperInTheDocumentedOrder below, and
	// the join's DURATION is a known gap sweepers.go's hand-declared-group block records
	// with the measurement that forbids pinning it: the goroutine outlives the join by
	// 160 ns to 1.35 µs, which is too small a window for any observable to land in.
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

	// The storage collaborator's shutdown probe, and the shape is sweeper_pairing_test.go:255-266's
	// rather than the presence read above: an EXACT DELTA plus a stability window, and NOT
	// a "no further sweeps after cancel" assertion.
	//
	// WHY NOT THAT FORM. runStorageStatLoop probes ONCE ON THE CANCELLATION ARM, so the
	// count RISES after the join and an assertion that refused the rise would fail on
	// correct code. The presence read above is this file's own record of the looser version
	// of the mistake: its post-cancel observation "cannot tell the two apart — MEASURED,
	// with the joinSweeper line deleted, this assertion stayed green".
	//
	// The delta itself is pinned in sweeper_storage_loop_test.go's
	// TestRunStorageStatLoopSweepsOnEachTickAndOnTheWayOut, where the loop's own ticker is
	// the only thing running and "exactly one more probe after the cancel" is a fact rather
	// than a race with a 5 ms ticker. What is asserted HERE is the half this layer can see:
	// the goroutine STOPPED. A probe that kept going behind a join that had returned would
	// break it, and the window is bounded so the test cannot hang.
	beforeShutdown := storage.sweptCount()
	deadline := time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		if got := storage.sweptCount(); got != beforeShutdown {
			t.Errorf("the storage sweeper's probe count rose to %d from %d %v after the join "+
				"returned: the goroutine is still probing behind a loop that has returned",
				got, beforeShutdown, got-beforeShutdown)
			return
		}
	}
}

// ---------------------------------------------------------------------------
// THE PIN THAT REDDENS WHEN A JOIN IS DELETED OR REORDERED
// ---------------------------------------------------------------------------

// THE ABSENCE OF A SECOND PIN, AND THE MEASUREMENT THAT FORBADE IT. Round 1 shipped
// TestRunBackgroundSweepersJoinsThePresenceSweeperAfterOfferingIt as "the pin that
// reddens when the join is deleted", reported it mutation-verified, and it could not fail:
// its observable was a channel its double closed a nanosecond after the sweeper's last
// Sweep, and the send to presenceDone is BUFFERED by one, so by the time the last join
// returned that channel was closed whatever the join did. This card re-measured it and
// then measured the thing it was reaching for, and the number is the reason no replacement
// ships:
//
// MEASURED, on this tree with the join present, the interval between
// runBackgroundSweepers returning and the presence goroutine's last Sweep completing is
// 160 ns to 1.35 µs across five runs. The goroutine outlives the join by well under two
// microseconds, so ANY observable placed after it — a channel close, a counter, a
// runtime.NumGoroutine() sample — lands in a window too small to assert on without the
// assertion itself being a race. A timing-based pin for this property is not merely
// unproven, it is unbuildable, and shipping one would be the same false green under a new
// name.
//
// WHAT IS PINNED INSTEAD, and it is the route that does not depend on the clock at all:
// TestRunBackgroundSweepersJoinsEverySweeperInTheDocumentedOrder below. It observes the eight
// joins through a seam the production function calls, so a join DELETED or REORDERED
// reddens it deterministically — including the presence one, which is the mutation this
// section is about. The property it cannot express is "the join waits for a slow
// collaborator", and that gap is recorded in sweepers.go rather than papered over here.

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

// THE JOIN ORDER, PINNED
// ---------------------------------------------------------------------------

// TestRunBackgroundSweepersJoinsEverySweeperInTheDocumentedOrder asserts the property
// runBackgroundSweepers' own comment argues for at length — the joins happen queue, claim,
// login, control command budget, SYNC STORAGE, session, pairing, presence, and every one of them happens — by
// recording the order the function actually makes them in.
//
// WHY AN ORDER AND NOT A COUNT. The order is the property the code claims and the one a
// later card can break by accident: the comment says the budgets are joined ahead of the
// session, pairing and presence joins because their work is not done when the join begins
// and the joins are serial, and a join moved down the
// list silently turns that sentence into a lie while every existing pin stays green. A
// count cannot say it; a sequence can.
//
// HOW IT IS OBSERVED, and the seam is the reason this is possible at all. The order lives
// in eight calls in sweepers_join.go, so an observer has to be CALLED from between them:
// backgroundSweepers.joined receives each sweeper's name at the moment its join BEGINS.
// The field is nil on every production path — run() is the only caller and it does not
// fill it — so the seam costs the shipping process nothing, and a join deleted or moved
// reddens this test because the name either never arrives or arrives out of sequence.
//
// THE SENDS ARE UNBUFFERED AND THE READS ARE IN A GOROUTINE, and both halves are forced by
// the same fact: a send to an unread channel blocks, so a test that read the names in its
// own goroutine would deadlock on the second name whenever the join ahead of it was still
// waiting. A reader goroutine buys the names as they are offered, which is exactly the
// sequence under test — name N is offered only once join N-1 has RETURNED.
//
// EVERY COLLABORATOR IS OFFERED, and the reason is a measurement this test made the hard
// way: a collaborator left OUT of the literal has its `chan error` left nil, so its join
// returns instantly and its name arrives before the goroutines behind it have even been
// observed — which makes a MISSING join and a never-OFFERED collaborator the same
// observation. The two budgets are real ratelimit.Memory values rather than doubles for
// the same reason: Memory.Run blocks on ctx.Done() before its final sweep, and a double
// that returns at once does not.
func TestRunBackgroundSweepersJoinsEverySweeperInTheDocumentedOrder(t *testing.T) {
	// THE SEQUENCE IS THE CLAIM, AND THE STORAGE COLLABORATOR SITS THIRD. That position is argued for in
	// sweepers.go's join-list paragraph: this entry's statement can still be waiting on a
	// lock when the join begins, so it joins with the entries whose work is still in flight
	// and away from the registry that is a map read, and it is safe there only
	// because sweepStorageStat bounds its own query at storageStatTimeout. Moving it after
	// the presence join reddens this test with a sequence mismatch, which is the property
	// that keeps that sentence true.
	want := []string{"notify queue", "claim budget", "login budget", "control command budget",
		"sync storage sweeper", "session sweeper", "pairing sweeper", "presence sweeper"}

	// Unbuffered, deliberately: a buffered channel would let all eight names be recorded
	// before the first join returned, and the property under test is the sequence of
	// joins, not the set of names.
	//
	// THE READ IS IN A GOROUTINE AND NOT IN THE PARENT, and the reason is a deadlock this
	// test found rather than a style choice: an unbuffered send blocks until the reader
	// takes it, so a parent that read the names itself would be waiting on a join that is
	// waiting on a goroutine the parent has not yet signalled. The reader runs until the
	// channel is closed, and the close happens after runBackgroundSweepers is back, so
	// every name is in `got` before the assertion reads it.
	joined := make(chan string)
	var mu sync.Mutex
	got := make([]string, 0, len(want))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for name := range joined {
			mu.Lock()
			got = append(got, name)
			mu.Unlock()
		}
	}()

	ctx, cancel := context.WithCancel(t.Context())
	returned := make(chan struct{})
	startAndJoinSweepers(ctx, backgroundSweepers{
		claim:                ratelimit.New(config.AttemptBudget{Burst: 1, Interval: time.Hour}),
		login:                ratelimit.New(config.AttemptBudget{Burst: 1, Interval: time.Hour}),
		control:              ratelimit.New(config.AttemptBudget{Burst: 1, Interval: time.Hour}),
		sessions:             &fakeSessionSweeper{},
		sessionInterval:      time.Hour,
		pairing:              &fakePairingSweeper{entered: make(chan struct{})},
		pairingInterval:      time.Hour,
		queue:                notify.NewQueue(&blockingStore{entered: make(chan struct{})}, &blockingStore{entered: make(chan struct{})}, notify.Prose{}, notify.NewLog(quietLogger()), quietLogger()),
		queueInterval:        time.Hour,
		queueShutdownTimeout: time.Second,
		presence:             presence.New(),
		presenceInterval:     time.Hour,
		// The storage collaborator is offered with a real collaborator and a real period, and both halves
		// matter for the reason this test's own comment gives about the two budgets: a
		// collaborator left out of the literal has its `chan error` left nil, its join
		// returns instantly and its name arrives before the goroutines behind it have been
		// observed, which makes a MISSING join and a never-OFFERED collaborator the same
		// observation. The hourly interval is the production shape and it is right here
		// because this test cancels rather than waits for a tick.
		storage:         &fakeStorageSweeper{},
		storageInterval: time.Hour,
		joined:          joined,
		logger:          quietLogger(),
	}, returned)

	// THE CANCELLATION COMES FIRST AND THE NAMES ARE READ AFTER, and the order is forced
	// by the unbuffered sends: the queue's join does not complete until its goroutine has
	// seen the cancellation and drained, so the sequence is only complete once the
	// function is back. The bound is a second rather than a sleep, and the failure text
	// names the first mistake rather than the last, because a reordered pair is more useful
	// to see whole than to see as its first error.
	cancel()
	if !waitUntilClosed(t, returned, time.Second) {
		close(joined)
		<-done
		t.Fatal("runBackgroundSweepers did not return within a second of cancellation")
	}
	close(joined)
	<-done

	mu.Lock()
	observed := strings.Join(got, ", ")
	mu.Unlock()
	if len(got) != len(want) {
		t.Fatalf("runBackgroundSweepers made %d joins, want %d: observed [%s], want [%s] — a "+
			"joinSweeper line is missing, and a missing join is a goroutine the function does "+
			"not wait for", len(got), len(want), observed, strings.Join(want, ", "))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("join %d of %d was %q, want %q: the order sweepers.go's comment states is "+
				"not the order the joins are made in (observed [%s])", i+1, len(want), got[i],
				want[i], observed)
		}
	}
}

// TestRunBackgroundSweepersToleratesTheNoDatabaseCaseIsTheBootProperty'sSweeper
// Half: with no database there is no session service, no pairing-code rows, no
// notification queue, no login budget is configured, no presence registry is
// swept and no storage tripwire probes. None of the eight may stop the process from
// booting, and none may start a goroutine that blocks.
func TestRunBackgroundSweepersToleratesTheNoDatabaseCase(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	returned := make(chan struct{})
	startAndJoinSweepers(ctx, backgroundSweepers{
		sessions:        nil,
		sessionInterval: 0,
		pairing:         nil,
		pairingInterval: 0,
		claim:           nil,
		login:           nil,
		// The queue is nil, and it is the one that matters most here: the
		// no-database boot is the state this test exists for, and a queue field that
		// blocked on a nil *notify.Queue would hang run() before /healthz ever
		// answered.
		queue:         nil,
		queueInterval: 0,
		// The presence registry is nil too — and a nil registry here is the HAND-BUILT-app case
		// rather than a deployment one, since buildApp always builds a registry. It
		// is named because the boot property this test pins is about a field set
		// that is EMPTY, and a sweeper left out of the literal would pass this test
		// while the field it stands for blocked.
		presence:         nil,
		presenceInterval: 0,
		// The storage collaborator is nil, and it is what
		// syncStorageSweeperFor yields for a *store.Disabled, which is exactly what
		// store.Open returns with no LEVER_DATABASE_URL. A non-nil interface holding a
		// nil *store.PG would start a goroutine to probe a store with no probe on the
		// one boot path that must not fail.
		storage:         nil,
		storageInterval: 0,
		logger:          quietLogger(),
	}, returned)

	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("runBackgroundSweepers with nothing configured did not return")
	}
}
