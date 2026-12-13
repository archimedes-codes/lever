package main

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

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
