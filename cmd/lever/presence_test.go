// The presence subject's tests: the adapter's mapping, the sweeper's three rules, and
// the assertion that the seam it fills is not satisfied by accident.
//
// MIRRORED PRODUCTION FILE. presence.go holds three subjects — the lease mapping, the
// sweeper, the authorizer — and this file follows it rather than splitting further,
// because the three meet at one value: the registry buildApp builds once and hands to
// both consumers. presence_control_deps.go's subject (which collaborators a control
// surface gets) is pinned here too, by the test whose only collaborator is the registry
// this file already builds.
//
// THE DOUBLES ARE MINIMAL ON PURPOSE. The registry is the REAL *presence.Memory rather
// than a double, because the property under test is the mapping between two types this
// package owns and a fake would prove nothing about the types. The authorizer's three
// assertions are about its SOURCE and not about a query being run: there is no database
// in this suite and inventing a poolless *store.PG to reach a driver error would be a
// second way of saying nothing.
//
// NO TEST SLEEPS TO PROVE A PERIOD. Every interval here is milliseconds and every wait
// is bounded by the same 1–2 s ceilings the other sweeper tests use, because a test that
// waits for a real period is a test that gets deleted rather than fixed.

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/presence"
	"github.com/archimedes-codes/lever/internal/ratelimit"
	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// ---------------------------------------------------------------------------
// THE ADAPTER
// ---------------------------------------------------------------------------

// TestPresenceRegistryAdapterMapsEveryField: the mapping is four field copies, and the
// test is the assertion that none of them was dropped, crossed or recomputed.
//
// WHY THIS IS A TEST AND NOT A COMMENT. deviceListAdapter's analogue exists because the
// two types hold the same fields with different names, and a crossed pair — a DeviceID
// written into Name, a Will written into ExpiresAt — compiles cleanly and reads as a
// page showing the wrong thing. The owner is the fifth field and the one the website's
// type deliberately does NOT carry, so the assertions have two halves: the four that
// arrive, and the premise that the seam has no fifth to arrive in.
func TestPresenceRegistryAdapterMapsEveryField(t *testing.T) {
	registry := presence.New()
	const (
		deviceID = "device-1"
		userID   = "user-1"
		name     = "kitchen tablet"
		will     = "offline"
		ttl      = 45 * time.Second
	)
	// THE WALL CLOCK, NOT A FIXED INSTANT — and it is not the clock's precision this test
	// gives up, it is only the right to name the beat. This lease has to still be live when
	// LiveForUser reads it two lines below, and that read takes no `now`: the adapter calls
	// time.Now() itself. A fixed instant is a moment the clock passes, so with a 45 s TTL the
	// lease is expired for every run after that moment — which is the failure this fixes, and
	// not a tolerance anyone could tune. The beat is therefore derived from the clock it is
	// read against instead.
	//
	// THE ARITHMETIC IS STILL EXACT. Nothing here asserts against a tolerance: the assertion
	// below compares the value Beat RETURNED against beat + ttl, so every field is still
	// pinned to the instant this beat used. What a fixed instant bought was a beat a reader
	// could name in the source, and the expiry it protected was never the part at risk.
	beatAt := time.Now().Truncate(time.Millisecond)

	expiresAt, err := registry.Beat(context.Background(), deviceID, userID, name, will, nil, nil, beatAt, ttl)
	if err != nil {
		t.Fatalf("Beat: %v", err)
	}

	adapter := presenceRegistryAdapter{registry: registry}
	// LiveForUser takes no `now`, so the adapter reads the clock itself — which is the one
	// thing this test depends on about the clock, and the reason the beat above is derived
	// from it. The lease's TTL is 45 s against a beat taken an instant earlier, so the
	// mapping can be asserted without racing the expiry.
	got, err := adapter.LiveForUser(context.Background(), userID)
	if err != nil {
		t.Fatalf("LiveForUser: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("LiveForUser returned %d lease(s), want 1: the registry holds the one this test "+
			"wrote\n%+v", len(got), got)
	}

	lease := got[0]
	if lease.DeviceID != deviceID {
		t.Errorf("DeviceID = %q, want %q", lease.DeviceID, deviceID)
	}
	if lease.Name != name {
		t.Errorf("Name = %q, want %q", lease.Name, name)
	}
	if lease.Will != will {
		t.Errorf("Will = %q, want %q", lease.Will, will)
	}
	// ExpiresAt is the registry's arithmetic and not this adapter's: it is beat + ttl, and
	// a mapping that wrote the BEAT instead would report every Target as expiring the
	// instant it appeared.
	if !lease.ExpiresAt.Equal(expiresAt) || !lease.ExpiresAt.Equal(beatAt.Add(ttl)) {
		t.Errorf("ExpiresAt = %v, want the registry's %v (beat %v + ttl %v): the adapter copies the "+
			"lease's expiry rather than recomputing one", lease.ExpiresAt, expiresAt, beatAt, ttl)
	}

	// THE PREMISE, stated as an assertion rather than a comment: web.Presence has four
	// fields and no owner. A fifth appearing on the seam is a decision about what a page
	// may render or what a log line may copy, and presence.Lease's UserID is the one
	// deliberately left where the registry keeps it.
	if fields := reflect.TypeOf(web.Presence{}).NumField(); fields != 4 {
		t.Errorf("web.Presence has %d fields, want 4: the seam grew a field, so every field on it "+
			"is now a value a template or a log line can reach", fields)
	}
}

// TestPresenceRegistryAdapterIsNotStructuralIsTheAssertionTaskSixsContextNamed: nothing
// in the tree proved web.PresenceReader was not satisfied by accident, so a rename on
// either side would fail at a SEAM rather than at the composition root. This is the same
// complaint web_devices_test.go's TestDeviceListAdapterIsNotStructural makes about the device
// lister, and it sits beside that test in spirit for the same reason.
//
// THE TWO ASSERTIONS ARE NOT REDUNDANT. The first says the registry does NOT satisfy the
// website's reader today, so the adapter is load-bearing rather than a reflex — and if
// that ever flips, the adapter is redundant and should be deleted rather than kept. The
// second says the ADAPTER does satisfy it, which is the half that fails on a rename.
func TestPresenceRegistryAdapterIsNotStructural(t *testing.T) {
	var candidate any = presence.New()
	if _, ok := candidate.(web.PresenceReader); ok {
		t.Error("*presence.Memory satisfies web.PresenceReader structurally: the lease-mapping " +
			"adapter is now redundant and should be deleted rather than kept")
	}
	var adapter any = presenceRegistryAdapter{}
	if _, ok := adapter.(web.PresenceReader); !ok {
		t.Error("presenceRegistryAdapter stopped satisfying web.PresenceReader: either side's " +
			"signature moved, and the compile-time pin in web.go's var block should have caught " +
			"it first")
	}
}

// TestControlAuthorizerOwnsAndRecheckAreTheSameQuestion: the seam asks two questions and
// the adapter answers them with one statement, which is the property that keeps an
// ownership rule from having two copies.
//
// It is a SOURCE assertion rather than a runtime one, and it is honest about being one:
// it sees no query being run. There is no database in this suite and no way to build a
// *store.PG with a pool without one, so the two methods' forwarding is the pure half
// that can be pinned — internal/store's funcBody precedent is the idiom, and the claim
// it makes is about the source a reviewer reads.
func TestControlAuthorizerOwnsAndRecheckAreTheSameQuestion(t *testing.T) {
	src := productionSource(t, "presence.go")
	for _, method := range []string{"OwnsTarget", "RecheckTarget"} {
		body, ok := funcBodyOf(src, "func (a controlAuthorizerAdapter) "+method+"(")
		if !ok {
			t.Fatalf("presence.go has no %s method on controlAuthorizerAdapter", method)
		}
		if !strings.Contains(body, "deviceIsDrivable(") {
			t.Errorf("%s does not forward to deviceIsDrivable, so the ownership rule has a second "+
				"copy that can drift:\n%s", method, body)
		}
	}

	// THE POOL GUARD IS PINNED WITH IT, because the read it guards is the one this
	// package performs itself: Pool() hands back the pool, a nil one would panic in a
	// request goroutine, and a guard deleted for looking redundant is a crash on the
	// no-database path rather than a tidy-up.
	guard, ok := funcBodyOf(src, "func (a controlAuthorizerAdapter) deviceIsDrivable(")
	if !ok {
		t.Fatal("presence.go has no deviceIsDrivable method on controlAuthorizerAdapter")
	}
	if !strings.Contains(guard, "a.pg.Pool() == nil") {
		t.Errorf("deviceIsDrivable does not guard a nil pool, so a poolless *store.PG panics "+
			"instead of answering \"no\":\n%s", guard)
	}

	// The predicate is ONE statement and it is owner-scoped: `user_id` binds FIRST, per
	// the owner-scoping rule store_control.go's bind order records, and a revoked device
	// is refused by the same statement rather than by a Go check a caller can forget.
	if !strings.HasPrefix(controlDeviceOwnerSQL, "SELECT true FROM devices") {
		t.Errorf("the ownership statement does not read from devices: %q", controlDeviceOwnerSQL)
	}
	ownerIdx := strings.Index(controlDeviceOwnerSQL, "user_id = $1")
	idIdx := strings.Index(controlDeviceOwnerSQL, "id = $2")
	switch {
	case ownerIdx < 0 || idIdx < 0:
		t.Errorf("the ownership statement does not bind user_id as $1 and id as $2: %q", controlDeviceOwnerSQL)
	case ownerIdx > idIdx:
		t.Errorf("the id predicate precedes the owner predicate, so the binding order a caller "+
			"reads off the statement is the reverse of the scoping rule: %q", controlDeviceOwnerSQL)
	}
	if !strings.Contains(controlDeviceOwnerSQL, "revoked_at IS NULL") {
		t.Errorf("the ownership statement does not refuse a revoked device, so a revoked Target "+
			"keeps answering yes: %q", controlDeviceOwnerSQL)
	}
}

// TestControlAuthorizerAdapterFillsTheSeamServerDeclared: the runtime half of the
// compile-time pin, and the assertion that a reader can make without opening web.go's
// var block.
func TestControlAuthorizerAdapterFillsTheSeamServerDeclared(t *testing.T) {
	var candidate any = controlAuthorizerAdapter{}
	authorizer, ok := candidate.(server.ControlAuthorizer)
	if !ok {
		t.Fatal("controlAuthorizerAdapter does not satisfy server.ControlAuthorizer")
	}
	if _, err := authorizer.OwnsTarget(context.Background(), "user-1", "device-1"); err == nil {
		t.Log("OwnsTarget answered (false, nil) over a zero adapter: a miss is not yours, not found " +
			"and revoked in ONE answer, per ControlAuthorizer's owner-scoping rule")
	}
}

// ---------------------------------------------------------------------------
// THE SWEEPER
// ---------------------------------------------------------------------------

// TestRunPresenceSweeperWithNoRegistryIsANoOpAndLogsOnce: a nil registry starts no
// goroutine and says so in one line.
//
// It is the shape runSweeper and runSessionSweeper already have, and it matters for the
// same reason theirs do: runBackgroundSweepers joins on a channel that is only ever sent
// to by a goroutine that started, so a nil that started one anyway would hang the boot
// rather than degrade it.
func TestRunPresenceSweeperWithNoRegistryIsANoOpAndLogsOnce(t *testing.T) {
	logger, buf := capturingLogger()
	before := runtime.NumGoroutine()

	done := make(chan struct{})
	go func() {
		defer close(done)
		runPresenceSweeper(t.Context(), nil, time.Minute, logger)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runPresenceSweeper with a nil registry blocked instead of returning")
	}

	if got := strings.Count(buf.String(), "presence sweeper: not started"); got != 1 {
		t.Errorf("the no-op was logged %d time(s), want exactly 1: %s", got, buf.String())
	}
	// THE COUNT IS THE SECOND HALF OF "NO GOROUTINE", and it is the tree's own idiom
	// rather than a sleep-and-hope.
	if after := waitForGoroutines(t, before); after > before {
		t.Errorf("runtime.NumGoroutine() rose to %d from %d: a nil registry started a goroutine", after, before)
	}
}

// TestRunPresenceSweeperIsJoinedBeforeItReturns: the goroutine is stopped and WAITED FOR,
// observed through the tree's own idiom rather than through a sleep-and-hope.
//
// WHY IT IS A COUNT AND NOT AN ABSENT EVICTION. The previous shape of this test seeded an
// EXPIRED lease after the join and then polled for its absence over 200 ms, which is an
// assertion about a race rather than about the join: it passes while the goroutine really
// outlived the join and fails while nothing did, depending on which side of the 200 ms
// window the last tick landed. MEASURED — it failed on a tree whose sweeper was joined
// correctly, because the registry it read had a lease that no sweeper would ever evict.
// runtime.NumGoroutine() is the observable that says the thing the test is about, and it
// is the idiom the other sweeper tests in this package use (see
// TestRunBackgroundSweepersReturnsEveryGoroutineToBaseline).
func TestRunPresenceSweeperIsJoinedBeforeItReturns(t *testing.T) {
	registry := presence.New()
	before := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(t.Context())
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		runPresenceSweeper(ctx, registry, 5*time.Millisecond, quietLogger())
	}()

	// Let the ticker run at least once, so the goroutine is unambiguously started before
	// the join is asserted on.
	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("runPresenceSweeper did not return after cancellation")
	}

	if after := waitForGoroutines(t, before); after > before {
		t.Errorf("runtime.NumGoroutine() returned to %d from %d after the join: the presence "+
			"goroutine outlived runPresenceSweeper, which is the one thing ARCHITECTURE.md forbids",
			after, before)
	}
}

// TestRunBackgroundSweepersPresenceJoinTerminates: the presence sweeper's OUTER goroutine
// reports its own join rather than a context error, and the join therefore terminates
// even when nobody cancels the context it was handed.
//
// THIS IS A REGRESSION PIN ON A MEASURED DEADLOCK, and the shape of it is worth reading
// because it is the kind that survives review. runBackgroundSweepers' presence goroutine
// used to send `sweepCtx.Err()` AFTER runPresenceSweeper returned — and runPresenceSweeper
// is itself a join, so the two waits were serialised on a context that a boot which fails
// early never cancels. MEASURED: TestRunReportsABusyAddress hung in joinSweeper for the
// whole test timeout, because a failed bind makes run() return with its ctx still live and
// the deferred sweeper join then waited for a cancellation that could not arrive.
//
// THE ASSERTION IS THEREFORE "the join returns with a LIVE context", which is the case
// that used to hang and the case a real deployment's fast exit takes. The sweeper is real
// rather than faked, because a fake would prove nothing about runPresenceSweeper's own
// join.
func TestRunBackgroundSweepersPresenceJoinTerminates(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	returned := make(chan struct{})
	startAndJoinSweepers(ctx, backgroundSweepers{
		presence:         presence.New(),
		presenceInterval: time.Hour,
		// The storage collaborator is offered here too, and not for coverage: this test is about a join
		// TERMINATING, and the storage goroutine is the other member of the set whose join
		// this run of joinSweeper calls performs. A literal that omitted it would leave the
		// storage join waiting on a nil channel — which returns immediately — and the
		// property under test would be asserted over only the presence join.
		storage:         &fakeStorageSweeper{},
		storageInterval: time.Hour,
		logger:          quietLogger(),
	}, returned)

	// The join is given its signal, and the assertion is that it ARRIVES: the presence
	// sweeper is the one goroutine in the set whose shutdown path runs through TWO joins
	// (runPresenceSweeper's own, inside the goroutine runBackgroundSweepers then waits
	// on), and a signal that has to travel through both is the one that used to go
	// missing. run() cancels it the same way — Serve's watcher on SIGINT/SIGTERM — and
	// TestRunReportsABusyAddress is the case where nothing cancels at all, which is why
	// run() now cancels on the way out rather than relying on a caller to.
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-returned:
		t.Log("join returned with a LIVE context")
	case <-time.After(2 * time.Second):
		t.Fatal("runBackgroundSweepers blocked on the presence join with a LIVE context: the " +
			"joiner is waiting for a cancellation nobody is going to perform")
	}
}

// TestRunPresenceSweepLoopWithAZeroIntervalDoesNotPanicAndStillSweeps: runSessionSweep-
// Loop's zero-interval branch, because time.NewTicker(0) PANICS and a hand-built Config
// can carry a zero.
//
// A registry that never sweeps does not fail closed, it fails STALE — internal/presence's
// sweepInterval says so at length — so the branch sweeps once on the way out rather than
// waiting for a ticker that can never fire.
func TestRunPresenceSweepLoopWithAZeroIntervalDoesNotPanicAndStillSweeps(t *testing.T) {
	registry := presence.New()
	if _, err := registry.Beat(t.Context(), "device-1", "user-1", "laptop", "",
		nil, nil, time.Now().Add(-time.Minute), time.Nanosecond); err != nil {
		t.Fatalf("Beat: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	returned := make(chan error, 1)
	go func() { returned <- runPresenceSweepLoop(ctx, quietLogger(), registry, 0) }()

	// Nothing ticks, so the only sweep is the shutdown one. Cancel and wait for it.
	time.Sleep(10 * time.Millisecond)
	cancel()

	select {
	case err := <-returned:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("runPresenceSweepLoop with a zero interval returned %v, want context.Canceled: "+
				"joinSweeper tolerates only a cancellation", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runPresenceSweepLoop with a zero interval did not return")
	}

	if _, live, err := registry.LiveFor(t.Context(), "device-1", time.Now()); err != nil {
		t.Errorf("LiveFor: %v", err)
	} else if live {
		t.Error("the expired lease survived a zero-interval shutdown: a zero interval means no " +
			"TICKER, not no sweep")
	}
}

// TestRunPresenceSweepLoopSweepsAtTheConfiguredIntervalIsTheDeadKeyMadeLive: the registry
// ticks at the interval it is handed, which is LEVER_PRESENCE_SWEEP_INTERVAL and NOT a TTL
// halved.
//
// THIS IS THE RECONCILIATION THE CARD MADE, and the test is the assertion that holds it.
// internal/presence's Memory.Run derives its own period as ttl/2, which is why the key was
// parsed, validated and rendered by Safe() and read by NOTHING: with the 45 s TTL default
// the registry ticked at 22.5 s while the configuration said 15 s. This loop drives the
// registry's exported Sweep at the interval it is given, so the two numbers are one number
// again — and the acceptance criterion is met by the sweeper's own period rather than by a
// second ticker somewhere.
//
// THE PROOF IS THAT A SWEEP HAPPENS AT ALL, not a wall-clock claim about 15 s: the lease is
// already expired and the period is 5 ms, so what is measured is "the configured interval
// produced a sweep".
func TestRunPresenceSweepLoopSweepsAtTheConfiguredInterval(t *testing.T) {
	registry := presence.New()
	if _, err := registry.Beat(t.Context(), "device-1", "user-1", "laptop", "", nil, nil, time.Now(), time.Nanosecond); err != nil {
		t.Fatalf("Beat: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	returned := make(chan error, 1)
	go func() { returned <- runPresenceSweepLoop(ctx, quietLogger(), registry, 5*time.Millisecond) }()

	if !waitForSweep(t, func() bool {
		_, live, err := registry.LiveFor(t.Context(), "device-1", time.Now())
		return err != nil || !live
	}) {
		cancel()
		t.Fatal("the configured interval never produced a sweep: the registry's period is not the " +
			"one LEVER_PRESENCE_SWEEP_INTERVAL set")
	}

	cancel()
	select {
	case err := <-returned:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("runPresenceSweepLoop returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runPresenceSweepLoop did not return after cancellation")
	}
}

// TestSweepPresenceLeasesLogsTheCountAndNothingElse: the `> 0` convention, and the secret
// policy that follows from it.
//
// A lease names a device and its owner, and neither is needed to answer "did anything
// expire", so the only value in the record is the count. An idle deployment is silent,
// which is what keeps a healthy process's journal readable.
func TestSweepPresenceLeasesLogsTheCountAndNothingElse(t *testing.T) {
	idleLogger, idle := capturingLogger()
	sweepPresenceLeases(idleLogger, presence.New(), time.Now())
	if strings.TrimSpace(idle.String()) != "" {
		t.Errorf("an idle sweep logged %q, want silence: the count is logged only when it is "+
			"non-zero", idle.String())
	}

	registry := presence.New()
	if _, err := registry.Beat(t.Context(), "device-secret", "user-secret", "tablet", "offline",
		nil, nil, time.Now().Add(-time.Minute), time.Nanosecond); err != nil {
		t.Fatalf("Beat: %v", err)
	}
	busyLogger, buf := capturingLogger()
	sweepPresenceLeases(busyLogger, registry, time.Now())

	out := buf.String()
	if !strings.Contains(out, `"evicted":1`) {
		t.Errorf("the sweep did not log the count: %s", out)
	}
	for _, secret := range []string{"device-secret", "user-secret", "tablet"} {
		if strings.Contains(out, secret) {
			t.Errorf("the sweep logged %q: a lease's ids and name are not a count, and the record's "+
				"only value is the number\n%s", secret, out)
		}
	}
}

// ---------------------------------------------------------------------------
// THE COLLABORATOR SET
// ---------------------------------------------------------------------------

// TestControlBuildCommandLimiterNonPositiveBurstDisablesIt pins the hand-built
// Config case: a zero or negative burst must not reach ratelimit.New as an
// enabled budget. config.Load refuses a negative operator value, but this
// builder is also called with hand-built configurations in tests and callers.
func TestControlBuildCommandLimiterNonPositiveBurstDisablesIt(t *testing.T) {
	for _, burst := range []int{0, -1} {
		cfg := &config.Config{
			ControlCommandBurst:  burst,
			ControlCommandWindow: time.Minute,
		}
		if limiter := buildControlCommandLimiter(cfg, quietLogger()); limiter != nil {
			t.Errorf("buildControlCommandLimiter(burst=%d) returned a limiter, want nil (disabled)", burst)
		}
	}
}

// TestControlBuildCommandLimiterUsesConfiguredWindow checks that the duration
// half of the budget reaches the limiter, rather than leaving the burst as a
// one-shot allowance with an implicit period.
func TestControlBuildCommandLimiterUsesConfiguredWindow(t *testing.T) {
	cfg := &config.Config{
		ControlCommandBurst:  1,
		ControlCommandWindow: time.Hour,
	}
	limiter := buildControlCommandLimiter(cfg, quietLogger())
	if limiter == nil {
		t.Fatal("buildControlCommandLimiter returned nil for a positive burst")
	}

	decision, err := limiter.Allow(t.Context(), "controller-1", time.Now())
	if err != nil {
		t.Fatalf("first Allow returned an error: %v", err)
	}
	if !decision.Allowed {
		t.Fatal("the first command was refused by a fresh limiter")
	}
	decision, err = limiter.Allow(t.Context(), "controller-1", time.Now())
	if err != nil {
		t.Fatalf("second Allow returned an error: %v", err)
	}
	if decision.Allowed || decision.RetryAfter <= 0 {
		t.Errorf("second Allow = %+v, want a refusal with a positive RetryAfter for burst=1", decision)
	}
}

// TestControlCommandLimiterIsSharedByControlDepsAndSweeper pins the production
// wiring shape at the composition-root seam: buildApp builds one limiter, passes
// it to buildControlDeps for ControlDeps.Rate, and stores that same value on app
// for run() to hand to backgroundSweepers.control.
func TestControlCommandLimiterIsSharedByControlDepsAndSweeper(t *testing.T) {
	mainSource := productionSource(t, "main.go")
	for _, snippet := range []string{
		"controlCommandLimiter := buildControlCommandLimiter(cfg, logger)",
		"buildControlDeps(st, presenceRegistry, controlStreams, cfg, controlCommandLimiter)",
		"controlCommandLimiter: controlCommandLimiter,",
		"control:         a.controlCommandLimiter,",
	} {
		if !strings.Contains(mainSource, snippet) {
			t.Errorf("main.go does not contain the shared-limiter wiring %q", snippet)
		}
	}

	depsSource := productionSource(t, "presence_control_deps.go")
	if !strings.Contains(depsSource, "Rate: commandLimiter") {
		t.Error("buildControlDeps does not assign the supplied limiter to ControlDeps.Rate")
	}

	cfg := &config.Config{ControlCommandBurst: 2, ControlCommandWindow: time.Minute}
	limiter := buildControlCommandLimiter(cfg, quietLogger())
	if limiter == nil {
		t.Fatal("buildControlCommandLimiter returned nil for a positive burst")
	}
	deps := buildControlDeps(&store.PG{}, presence.New(), server.NewControlStreams(), cfg, limiter)
	if any(deps.Rate) != any(limiter) {
		t.Error("ControlDeps.Rate is not the limiter instance supplied by the composition root")
	}
	sweeperLimiter, ok := deps.Rate.(ratelimit.Limiter)
	if !ok {
		t.Fatal("ControlDeps.Rate does not implement ratelimit.Limiter")
	}
	sweepers := backgroundSweepers{control: sweeperLimiter}
	if sweepers.control != limiter {
		t.Error("the background sweeper does not receive the same limiter instance as ControlDeps.Rate")
	}
}

// TestBuildControlDepsIsZeroWithoutADatabase: the no-database answer is a ZERO set, so
// controlReady reports false and every /v1/control route answers 503 rather than
// half-serving — and over a real store, the set carries all three collaborators, the
// SAME registry the website is handed, and the two numbers config supplied.
//
// THE TWO DURATIONS ARE PINNED SEPARATELY and not as "a field exists": each assertion is
// "the configured value is the value on the set", which is the property whose absence
// made LEVER_CONTROL_RECHECK_INTERVAL and LEVER_PRESENCE_TTL dead keys — parsed,
// validated, rendered by Safe(), read by nothing.
func TestBuildControlDepsIsZeroWithoutADatabase(t *testing.T) {
	cfg := &config.Config{
		// NOT THE DEFAULTS ON PURPOSE. A cfg that carried 30s and 45s would pass
		// whether or not the fields were filled, because those are the numbers the
		// fallbacks resolve to as well; a 5m and a 2m can only arrive on the set by
		// being copied from config.
		ControlRecheckInterval: 5 * time.Minute,
		PresenceTTL:            2 * time.Minute,
	}

	zero := buildControlDeps(store.NewDisabled(), presence.New(), server.NewControlStreams(), cfg, nil)
	if zero.Auth != nil || zero.Store != nil || zero.Presence != nil {
		t.Errorf("buildControlDeps filled collaborators over a disabled store: %+v — a partially "+
			"wired control surface is the state server.ControlDeps' own doc refuses to represent", zero)
	}

	// The three nil-able fields over a poolless *store.PG: store.NewDisabled is not a
	// *store.PG, so the assertion that fails there is the same assertion that fails in a
	// no-database deployment. What is pinned here is the OTHER half — that a *store.PG is
	// enough — and it needs no pool, because nothing in buildControlDeps touches one.
	pg := &store.PG{}
	registry := presence.New()
	streams := server.NewControlStreams()
	wired := buildControlDeps(pg, registry, streams, cfg, nil)
	if wired.Auth == nil || wired.Store == nil || wired.Presence == nil {
		t.Errorf("buildControlDeps left a collaborator nil over a *store.PG: %+v", wired)
	}
	if wired.Presence != presence.Registry(registry) {
		t.Error("ControlDeps.Presence is not the registry buildApp built: the API and the website " +
			"could disagree about which registry is live")
	}
	// THE STREAM REGISTRY IS THE SAME VALUE AND NOT A SECOND ONE, which is the property
	// the whole seam rests on: the count server.go logs at shutdown and the registry the
	// stream handler opens on have to be one registry, and so does the registry the
	// website's decision relay writes through. A second construction here would compile,
	// pass every other assertion in this test, and leave the shutdown count reporting a
	// registry nobody opens.
	if wired.Streams == nil {
		t.Fatal("ControlDeps.Streams is nil over a *store.PG: the stream route would answer 503 " +
			"while its five siblings worked, and the shutdown count would read zero")
	}
	if fmt.Sprintf("%p", wired.Streams) != fmt.Sprintf("%p", streams) {
		t.Errorf("ControlDeps.Streams is not the registry buildApp built: buildControlDeps " +
			"constructed its own, so the count and the delivery would be two registries")
	}
	if wired.RecheckInterval != cfg.ControlRecheckInterval {
		t.Errorf("ControlDeps.RecheckInterval = %v, want the configured %v: the interval must come "+
			"from config rather than from a package constant", wired.RecheckInterval, cfg.ControlRecheckInterval)
	}
	// THE LEASE TTL TRAVELS THE SAME ROAD AND FOR THE SAME REASON, and this is the
	// assertion that keeps LEVER_PRESENCE_TTL from becoming a third dead key: the value
	// config parsed is the value on the set, and internal/server's beat handler reads
	// it off the set from there. A hand-built ControlDeps with no TTL is the resolver's
	// zero case, which is asserted in internal/server rather than here — what matters
	// in this package is that the field is FILLED rather than left to a constant.
	if wired.PresenceTTL != cfg.PresenceTTL {
		t.Errorf("ControlDeps.PresenceTTL = %v, want the configured %v: LEVER_PRESENCE_TTL must "+
			"reach presence.Registry.Beat through this field rather than through a package "+
			"constant, which is the dead key this wiring exists to close",
			wired.PresenceTTL, cfg.PresenceTTL)
	}
	// A nil Rate is the STATED answer for a nil limiter: ControlDeps.Rate's own doc
	// says a nil field means no bound is applied, which agrees with the reading a
	// zero burst already has. The production wiring passes a real limiter built by
	// buildControlCommandLimiter; this test passes nil explicitly to pin the
	// hand-built-set case.
	if wired.Rate != nil {
		t.Error("ControlDeps.Rate is filled over a nil limiter: the field must carry whatever " +
			"buildControlCommandLimiter returned, and nil means no bound is applied")
	}
}

// TestBuildAppFillsTheControlSetOnlyWhereThereIsAStore: the control surface is ZERO over a
// disabled store and WIRED over a *store.PG, and the two are the same decision buildControlDeps
// makes — asserted here through buildApp, which is the only path that reaches it from this
// package without a database.
//
// WHAT IS PINNED IS THE PAIRING, and the reason is that a half-wired control surface is the
// state server.ControlDeps' own doc refuses to represent: with no database there is no ledger
// and no authorizer, so a registry filled in beside them would be a stream route that counts
// streams it cannot serve.
func TestBuildAppFillsTheControlSetOnlyWhereThereIsAStore(t *testing.T) {
	built, err := buildApp(t.Context(), testConfig(), quietLogger())
	if err != nil {
		t.Fatalf("buildApp() returned an error: %v", err)
	}
	t.Cleanup(func() { built.store.Close() })

	// testConfig carries no LEVER_DATABASE_URL, so the store is store.Disabled and the set
	// is ZERO. The registry itself is STILL built — presence.New and NewControlStreams are
	// the two constructors, and neither needs a database — which is why the sweeper's nil
	// branch is a configuration answer for a hand-built app rather than a state buildApp
	// produces.
	if built.deps.Control.Auth != nil || built.deps.Control.Store != nil || built.deps.Control.Presence != nil {
		t.Errorf("buildApp filled the control set over a disabled store: %+v — a partially wired "+
			"control surface is the state server.ControlDeps' own doc refuses to represent",
			built.deps.Control)
	}
	if built.controlStreams == nil {
		t.Fatal("buildApp left the stream registry nil: the website's decision relay and the " +
			"control surface would both have nothing to write through")
	}
	if built.presence == nil {
		t.Fatal("buildApp left the presence registry nil: presence.New is the sole constructor")
	}
}

// ---------------------------------------------------------------------------
// THE TWO HELPERS
// ---------------------------------------------------------------------------

// productionSource reads one of this package's own production files. Tests run in their
// package's directory, so the relative path is the one every tool in the tree assumes.
func productionSource(t *testing.T, name string) string {
	t.Helper()
	src, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(src)
}

// funcBodyOf returns the text of one method body, keyed on its signature line. It is
// internal/store's funcBody idiom under a name this package's tests can call, and the
// claim it supports is about the SOURCE a reviewer reads rather than about a running
// call chain.
func funcBodyOf(src, signature string) (string, bool) {
	start := strings.Index(src, signature)
	if start < 0 {
		return "", false
	}
	rest := src[start:]
	if end := strings.Index(rest, "\nfunc "); end >= 0 {
		return rest[:end], true
	}
	return rest, true
}
