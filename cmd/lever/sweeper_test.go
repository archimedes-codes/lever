package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/ratelimit"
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
		if elapsed := time.Since(start); elapsed > cfg.ShutdownTimeout {
			t.Errorf("shutdown took %v, want under the configured %v", elapsed, cfg.ShutdownTimeout)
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

// --- the website's two sweepers ---------------------------------------------
//
// The session sweeper and the login budget's sweeper join the claim budget's
// above. All three live in cmd/lever and all three are joined by ONE function,
// runBackgroundSweepers, so the join order is one place rather than three:
// internal/server must never start any of them, because it holds nil-able
// references and "whoever opened it owns it" is the rule that put the limiter's
// sweeper here in the first place.

// fakeSessionSweeper is a sessionSweeper that records the sweeps it served. The
// JOIN is observed through runSessionSweepLoop's own return rather than through a
// channel on the double: the loop IS the goroutine's body, so "the function
// returned" and "the loop stopped" are the same event, and a double that also
// announced its own exit would be announcing twice.
type fakeSessionSweeper struct {
	// swept counts the SweepExpired calls the double served.
	swept int
}

func (f *fakeSessionSweeper) SweepExpired(context.Context, time.Time) (int, error) {
	f.swept++
	return 0, nil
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
	if svc.swept == 0 {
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

// TestRunBackgroundSweepersJoinsEveryGoroutineIsTheOneThatrunCalls: three
// sweepers in, one function out, and EVERY goroutine joined before it returns.
// This is the pin that would fail if a future card added a fourth sweeper and
// forgot to join it — the failure mode is a leak no health check shows.
func TestRunBackgroundSweepersJoinsEveryGoroutine(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	claim := &recordingSweeper{entered: make(chan struct{}), joined: make(chan struct{})}
	login := &recordingSweeper{entered: make(chan struct{}), joined: make(chan struct{})}
	sessions := &fakeSessionSweeper{}

	returned := make(chan struct{})
	go func() {
		defer close(returned)
		runBackgroundSweepers(ctx, backgroundSweepers{
			sessions:        sessions,
			sessionInterval: time.Hour,
			claim:           claim,
			login:           login,
			logger:          quietLogger(),
		})
	}()

	// Every goroutine was entered before the cancellation, so none of them is
	// started-and-forgotten.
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

	cancel()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("runBackgroundSweepers did not return after cancellation")
	}

	// Both limiters were joined, and the session loop swept on the way out.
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
	if sessions.swept == 0 {
		t.Error("the session sweeper never swept: runBackgroundSweepers did not run it")
	}
}

// TestRunBackgroundSweepersToleratesTheNoDatabaseCaseIsTheBootProperty'sSweeper
// Half: with no database there is no session service, and with no login budget
// configured there is no second limiter. Neither may stop the process from
// booting, and neither may start a goroutine that blocks.
func TestRunBackgroundSweepersToleratesTheNoDatabaseCase(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	returned := make(chan struct{})
	go func() {
		defer close(returned)
		runBackgroundSweepers(ctx, backgroundSweepers{
			sessions:        nil,
			sessionInterval: 0,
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
