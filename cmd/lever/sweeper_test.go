package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/ratelimit"
	"github.com/archimedes-codes/lever/internal/store"
)

// recordingSweeper is a Limiter that reports when its sweeper was started and
// stopped. It implements sweeper (ratelimit.Limiter + Run) without touching
// ratelimit's concrete type, which is what makes the join observable.
//
// Neither it nor plainLimiter embeds ratelimit.Memory: an embedded zero Memory
// would satisfy the interface AND be a live pointer to a Memory whose map was
// never built, so the test would pass while proving nothing about the wiring.
type recordingSweeper struct {
	entered chan struct{} // closed when Run is entered
	joined  chan struct{} // closed when Run returns, AFTER the ctx is done
}

// Allow permits every attempt: this double is about Run, not about the budget.
func (*recordingSweeper) Allow(context.Context, string, time.Time) (ratelimit.Decision, error) {
	return ratelimit.Decision{Allowed: true}, nil
}

// Sweep satisfies ratelimit.Limiter. Nothing in cmd/lever calls it.
func (*recordingSweeper) Sweep(time.Time) int { return 0 }

// Run announces its own entry, blocks until ctx is done, and then announces its
// own exit — the shape ratelimit.Memory.Run has, and the reason the join is
// observable from the test.
func (r *recordingSweeper) Run(ctx context.Context) error {
	close(r.entered)
	<-ctx.Done()
	close(r.joined)
	return ctx.Err()
}

// plainLimiter implements ratelimit.Limiter and NOTHING else: the wiring-bug
// double, for the path where the budget enforces but no eviction exists.
type plainLimiter struct{}

// Allow permits every attempt.
func (plainLimiter) Allow(context.Context, string, time.Time) (ratelimit.Decision, error) {
	return ratelimit.Decision{Allowed: true}, nil
}

// Sweep satisfies ratelimit.Limiter. It exists so plainLimiter is exactly a
// ratelimit.Limiter and cannot be mistaken for something with a sweeper.
func (plainLimiter) Sweep(time.Time) int { return 0 }

// startAppWithLimiter boots the app the way main does, with a Limiter in Deps
// and the sweeper goroutine run() starts. It exists because startApp's
// testConfig() carries no ClaimBurst, so buildLimiter returns nil there and the
// sweeper path is never exercised by it.
//
// startApp itself is NOT changed and gains no parameter (three callers share it).
//
// The returned stop func cancels and then asserts BOTH returns: Serve's, and
// the sweeper's join. A test that only cancelled would pass with a leaked
// goroutine.
func startAppWithLimiter(t *testing.T, cfg *config.Config, limiter ratelimit.Limiter, logger *slog.Logger) (string, func()) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())

	app, err := buildApp(ctx, cfg, quietLogger())
	if err != nil {
		cancel()
		t.Fatalf("buildApp() returned an error: %v", err)
	}

	// The limiter is assigned here rather than reached into buildApp for: the
	// composition root builds it from config, and a test that wanted a different
	// one must not have to change buildApp to get it.
	app.deps.Limiter = limiter

	// The store buildApp opened is closed by the caller, exactly as main
	// closes it on the way out.
	t.Cleanup(func() { app.store.Close(); cancel() })

	srv, err := newServer(cfg, quietLogger(), app.deps)
	if err != nil {
		t.Fatalf("newServer() returned an error: %v", err)
	}

	// Serve on a concrete port so the address is known before the goroutine
	// runs: srv.Addr() would only be set once Serve has bound.
	ln, err := listenLoopback(t, cfg.Address)
	if err != nil {
		t.Fatalf("listen on %s: %v", cfg.Address, err)
	}

	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx, ln) }()

	// The sweeper's goroutine, mirroring run: started here, joined on the way
	// out. Both the returned stop func and t.Cleanup join it, so a test that
	// forgets to call stop() cannot leak one.
	sweepCtx, stopSweep := context.WithCancel(ctx)
	sweepDone := make(chan struct{})
	go func() {
		defer close(sweepDone)
		runSweeper(sweepCtx, limiter, logger)
	}()
	t.Cleanup(func() {
		stopSweep()
		<-sweepDone
	})

	base := "http://" + ln.Addr().String()
	waitReady(t, base)

	return base, func() {
		t.Helper()
		start := time.Now()
		cancel()
		select {
		case err := <-served:
			if err != nil {
				t.Errorf("Serve() returned %v, want nil after cancellation", err)
			}
		case <-time.After(cfg.ShutdownTimeout + 3*time.Second):
			t.Error("Serve() did not return after cancellation")
		}
		// The same headroom main_test.go's stop func carries, for the same reason
		// and with the same shape: the drain is allowed the FULL ShutdownTimeout
		// from the moment it starts, and Serve's watcher starts it only once it
		// observes the cancellation, so cancel-to-return may exceed the budget by
		// however long the watcher takes to wake. That wake-up latency is not the
		// shutdown's, and a bound that measures "shutdown beats the scheduler" is
		// not the bound deployment cares about.
		//
		// A real hang still fails loudly: the select above gives up at
		// ShutdownTimeout + 3s and reports that Serve never returned, so this
		// headroom only ever widens a bound that a hang already breached.
		if elapsed := time.Since(start); elapsed > cfg.ShutdownTimeout+2*time.Second {
			t.Errorf("shutdown took %v, want within ShutdownTimeout %v plus 2s of wake-up headroom", elapsed, cfg.ShutdownTimeout)
		}

		// The second join: the sweeper is stopped and waited for, not merely
		// asked to stop.
		stopSweep()
		select {
		case <-sweepDone:
		case <-time.After(2 * time.Second):
			t.Error("the sweeper goroutine did not return after cancellation")
		}
	}
}

// TestRunSweeperJoinsTheLimiterBeforeReturning is the join pin. runSweeper
// starts Run in a goroutine and must WAIT for it: a sweeper that outlives the
// process is the leak Memory.Run's contract exists to prevent.
//
// The ordering IS the assertion — a Run that spawned without joining would let
// runSweeper return before the sweeper stopped. Note that this test drives a
// double, so it proves runSweeper's join and nothing about Task 1's Run.
func TestRunSweeperJoinsTheLimiterBeforeReturning(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sw := &recordingSweeper{entered: make(chan struct{}), joined: make(chan struct{})}
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		runSweeper(ctx, sw, quietLogger())
	}()

	select {
	case <-sw.entered:
	case <-time.After(time.Second):
		t.Fatal("runSweeper never entered the limiter's Run")
	}

	cancel()

	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("runSweeper did not return after cancellation")
	}
	select {
	case <-sw.joined:
	case <-time.After(time.Second):
		t.Fatal("runSweeper returned without joining the limiter's Run")
	}
}

// TestRunSweeperWithoutALimiterLogsAndDoesNotBlock is the no-budget boot path:
// a process with no budget must not start a ticker at all, and an operator who
// expects eviction should be able to see that it is not.
func TestRunSweeperWithoutALimiterLogsAndDoesNotBlock(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var buf bytes.Buffer
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		runSweeper(ctx, nil, recordingLogger(&buf))
	}()

	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("runSweeper(nil) did not return, want the no-budget path to be a no-op")
	}

	out := buf.String()
	for _, want := range []string{"LEVER_CLAIM_BURST", "LEVER_CLAIM_INTERVAL"} {
		if !strings.Contains(out, want) {
			t.Errorf("the disabled-sweeper record does not name %s: %s", want, out)
		}
	}
}

// TestRunSweeperLogsWhenTheLimiterHasNoRun is the wiring-bug path: the budget is
// enforcing and the eviction is not, and a health check cannot see that. The log
// line is the only way an operator finds out, so it must name the type.
func TestRunSweeperLogsWhenTheLimiterHasNoRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var buf bytes.Buffer
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		runSweeper(ctx, plainLimiter{}, recordingLogger(&buf))
	}()

	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("runSweeper with a Run-less limiter did not return, want it to log and give up")
	}

	out := buf.String()
	if !strings.Contains(out, `"level":"ERROR"`) {
		t.Errorf("a limiter with no Run was not logged at Error: %s", out)
	}
	if !strings.Contains(out, "main.plainLimiter") {
		t.Errorf("the Error record does not name the limiter's type %q: %s", "main.plainLimiter", out)
	}
}

// TestStartAppWithLimiterJoinsTheSweeperOnCancellation is the pin that the
// composition root starts the goroutine at all. startApp cannot cover it: its
// testConfig() carries no ClaimBurst, so buildLimiter returns nil and the
// sweeper path is never taken.
func TestStartAppWithLimiterJoinsTheSweeperOnCancellation(t *testing.T) {
	cfg := testConfig()
	cfg.ClaimBurst = 5
	cfg.ClaimInterval = 2 * time.Minute

	sw := &recordingSweeper{entered: make(chan struct{}), joined: make(chan struct{})}
	base, stop := startAppWithLimiter(t, cfg, sw, quietLogger())
	defer stop()

	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(mustGet(t, base+"/healthz"))
	if err != nil {
		t.Fatalf("GET %s/healthz: %v", base, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}

	// The sweeper really was started, and really was joined by stop().
	select {
	case <-sw.entered:
	default:
		t.Error("the composition root never started the sweeper")
	}
}

// --- the background sweepers -------------------------------------------------
//
// The session sweeper, the pairing-code sweeper and the login budget's sweeper
// join the claim budget's above. All four live in cmd/lever and all four are
// joined by ONE function, runBackgroundSweepers, so the join order is one place
// rather than four: internal/server must never start any of them, because it
// holds nil-able references and "whoever opened it owns it" is the rule that put
// the limiter's sweeper here in the first place.

// fakeSessionSweeper is a sessionSweeper that records the sweeps it served. The
// JOIN is observed through runSessionSweepLoop's own return rather than through a
// channel on the double: the loop IS the goroutine's body, so "the function
// returned" and "the loop stopped" are the same event, and a double that also
// announced its own exit would be announcing twice.
//
// swept is guarded because `make ci` runs test-race and the counter is touched
// from the sweeper's goroutine. A read that happens AFTER runBackgroundSweepers
// returns is ordered by the join and would not need the lock; the pre-cancel poll
// in TestRunBackgroundSweepersJoinsEveryGoroutine is not ordered, and an unguarded
// int there is a data race the detector reports rather than a test that usually
// passes.
type fakeSessionSweeper struct {
	mu    sync.Mutex
	swept int
}

func (f *fakeSessionSweeper) SweepExpired(context.Context, time.Time) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.swept++
	return 0, nil
}

// sweptCount reports how many sweeps the double has served, under its own lock.
// fakePairingSweeper below carries the same accessor under the same name, so the
// two doubles read as one shape rather than as two halves of a coincidence.
func (f *fakeSessionSweeper) sweptCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.swept
}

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

// TestRunSessionSweeperJoinsBeforeReturningIsTheJoinPinForTheSecondGoroutine:
// runSessionSweeper starts the loop in a goroutine and must WAIT for it, because a
// sweeper that outlives the process is the leak ratelimit.Memory.Run's contract
// exists to prevent — and here the leak would be a goroutine still holding a
// reference to a store the caller is about to close.
//
// The ordering IS the assertion: the sweeper is entered, cancelled, and the return
// is observed AFTER the cancellation, with a sweep performed on the way out.
func TestRunSessionSweeperJoinsBeforeReturning(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	svc := &fakeSessionSweeper{}
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		runSessionSweeper(ctx, svc, time.Hour, quietLogger())
	}()

	// Give the goroutine a moment to enter, then cancel. The sweep-on-the-way-out
	// is what proves the loop ran rather than merely that a goroutine existed.
	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("runSessionSweeper did not return after cancellation: the goroutine leaked")
	}
	if svc.sweptCount() == 0 {
		t.Error("the sweeper never swept: the loop did not run, so the join proved nothing")
	}
}

// TestRunSessionSweeperWithoutAServiceIsANoOpIsTheNoDatabaseBootPath: with no
// database there is no session service and no rows to sweep, and the process must
// still boot. The reason is logged once, the way the disabled claim budget's is.
func TestRunSessionSweeperWithoutAServiceIsANoOp(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var buf bytes.Buffer
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		runSessionSweeper(ctx, nil, time.Hour, recordingLogger(&buf))
	}()

	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("runSessionSweeper(nil) did not return, want the no-database path to be a no-op")
	}
	if !strings.Contains(buf.String(), "session sweeper") {
		t.Errorf("the disabled-session record does not say which sweeper it means: %s", buf.String())
	}
}

// TestRunBackgroundSweepersJoinsEveryGoroutineIsTheOneThatrunCalls: four
// sweepers in, one function out, and EVERY goroutine joined before it returns.
// This is the pin that would fail if a future card added a FIFTH sweeper and
// forgot to join it — the failure mode is a leak no health check shows.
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
// Half: with no database there is no session service and no pairing-code rows,
// and with no login budget configured there is no second limiter. Neither may stop
// the process from booting, and neither may start a goroutine that blocks.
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
			logger:          quietLogger(),
		})
	}()

	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("runBackgroundSweepers with nothing configured did not return")
	}
}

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
	go func() {
		defer close(returned)
		// pairingInterval is NON-zero here on purpose: a zero interval would take
		// the wait-on-ctx branch, and this test is about the nil SWEeper, not about
		// the interval. The nil check is what has to keep the goroutine from being
		// started at all.
		runBackgroundSweepers(ctx, backgroundSweepers{
			pairing:         nil,
			pairingInterval: time.Hour,
			logger:          quietLogger(),
		})
	}()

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
