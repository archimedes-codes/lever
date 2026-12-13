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
