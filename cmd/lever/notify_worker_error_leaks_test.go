package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/notify"
)

// THE LEAK SWEEPS: the pass-failed line and the final-drain line each carry the error's
// TYPE and NONE OF ITS TEXT, and these are the two %T pins over that discipline. The
// error came out of a driver and a driver's wording can name a database user, so
// reverting either fmt.Errorf("notify: %T", err) to `err` writes the DB user to the
// journal.
//
// SPLIT OUT OF notify_worker_test.go, which held five subjects in one 853-line file. Its
// siblings, each named for one subject: notify_worker_lifecycle_test.go (the goroutine's
// lifecycle and its shutdown drain), notify_worker_conversion_test.go (the typed-nil
// conversion), notify_worker_missing_table_test.go (the deployment arm) and
// notify_worker_dead_letters_test.go (the boot count).

// ---------------------------------------------------------------------------
// THE PASS-FAILED LINE CARRIES THE TYPE AND NONE OF THE TEXT
// ---------------------------------------------------------------------------

// driverCanaryStore's fake driver error, and the canary is spelled here once so both
// tests that use it (the pass-failed arm below and the final-drain arm) fail for the
// same reason if it ever changes shape.
const driverCanary = "canary-secret-dbuser"

// failingClaimStore is the queue's STORE double whose every claim fails with a fake
// DRIVER error carrying a canary username — the same shape pgconn.ConnectError has on
// the one axis that matters here (its Error() text carries the DB user and database
// name), and the canary is what a mutation that logged err.Error() instead of
// fmt.Errorf("notify: %T", err) would write to the journal.
type failingClaimStore struct{ failingClaimStoreInner }

// failingClaimStoreInner is embedded so the double satisfies BOTH of notify's seams
// (QueueStore and QueueAddress) from one object, the way *store.PG does in production.
// The error's TYPE as it reaches the log line is *fmt.wrapError, not *errors.errorString:
// DrainOne wraps the claim's error ("notify: queue: claim: %w") before returning it, so
// what the worker's line renders is the wrapper — still a type, still no text, and the
// canary below is what a mutation that logged err.Error() would write instead.
type failingClaimStoreInner struct{}

func (failingClaimStoreInner) ClaimNotifications(context.Context, int, time.Duration) ([]any, error) {
	return nil, errors.New("failed to connect to `user=" + driverCanary + " database=lever`")
}

// NotifyAddress is never reached: the claim never returns a row.
func (failingClaimStoreInner) NotifyAddress(context.Context, string) (string, bool, error) {
	return "", false, nil
}
func (failingClaimStoreInner) CompleteNotification(context.Context, string, int) error { return nil }
func (failingClaimStoreInner) RescheduleNotification(context.Context, string, int, time.Duration, string) error {
	return nil
}
func (failingClaimStoreInner) ParkNotification(context.Context, string, int, string) error {
	return nil
}
func (failingClaimStoreInner) RefreshNotificationLease(context.Context, string, int, time.Duration) (bool, error) {
	return true, nil
}
func (failingClaimStoreInner) MarkSendAttempted(context.Context, string, int) (bool, error) {
	return true, nil
}
func (failingClaimStoreInner) RescheduleInfrastructure(context.Context, string, int, time.Duration, int, string) error {
	return nil
}
func (failingClaimStoreInner) PurgeNotifications(context.Context, time.Time) (int, error) {
	return 0, nil
}

// TestRunNotifyQueueLogsThePassFailedErrorByTypeOnly is the pin over the pass-failed
// arm's fmt.Errorf("notify: %T", err), and the mutation it catches is reverting that
// to `err`: the error DrainOne returns is the WRAPPED driver error
// ("notify: queue: claim: failed to connect to `user=… database=…`"), and a journal
// line built from its TEXT writes the DB user and the database name — the exact leak
// the arm's comment exists to prevent, and the exact class fanout_test.go pins for the
// fan-out's equivalent line.
//
// THE TYPE MUST BE PRESENT TOO, because the assertion's two halves are one property:
// "the type and none of the text". A line that dropped the error entirely would
// satisfy the absence half and tell an operator nothing about what failed.
func TestRunNotifyQueueLogsThePassFailedErrorByTypeOnly(t *testing.T) {
	st := failingClaimStore{}
	queue := notify.NewQueue(st, st, notify.Prose{}, notify.NewLog(quietLogger()), quietLogger())

	logger, buf := capturingLogger()
	// A SHORT INTERVAL: the arm under test is reached on a TICK, and an hourly one
	// would leave the test waiting for a first tick it must not wait an hour for.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	returned := make(chan error, 1)
	go func() { returned <- runNotifyQueue(ctx, logger, queue, 5*time.Millisecond, time.Minute) }()

	// Wait for the arm to have run at least once, then cancel and join. The wait is
	// on the journal itself, not on a sleep: the line under test is the assertion's
	// subject, so polling for it is both the synchronisation and the read.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(buf.String(), "notify queue: pass failed") {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-returned:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("runNotifyQueue = %v, want context.Canceled: the pass-failed arm logs and "+
				"continues, so a clean shutdown is the only thing that ends the worker", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runNotifyQueue did not return after the context was cancelled")
	}

	logged := buf.String()
	if strings.Contains(logged, driverCanary) {
		t.Errorf("the pass-failed line carries the driver error's TEXT — including the DB user "+
			"%q — rather than its type alone:\n%s", driverCanary, logged)
	}
	if !strings.Contains(logged, "notify: *fmt.wrapError") {
		t.Errorf("the pass-failed line does not carry the error's TYPE, so an operator cannot "+
			"tell what failed:\n%s", logged)
	}
	if !strings.Contains(logged, "notify queue: pass failed") {
		t.Fatalf("the pass-failed line never appeared: the worker did not log a failing pass:\n%s", logged)
	}
}

// TestRunNotifyQueueLogsTheFinalDrainErrorByTypeOnly is the second of the two %T pins
// (the pass-failed arm's is the test above): drainOnTheWayOut's log line is the same
// discipline for the same reason — the error came out of a driver and a driver's
// wording can name a database user — and reverting ITS fmt.Errorf("notify: %T", err)
// to `err` was the second mutation survivor.
//
// It drives drainOnTheWayOut DIRECTLY rather than through runNotifyQueue, because the
// shutdown path is the function under test: a zero interval makes the worker take the
// drain-on-the-way-out branch, and calling the function with an already-cancelled
// context is the same shutdown with the synchronisation taken out. The claim fails
// with the canary-carrying driver error, so DrainOne returns it wrapped, and the
// assertion is the one above's: the type present, the canary absent.
func TestRunNotifyQueueLogsTheFinalDrainErrorByTypeOnly(t *testing.T) {
	st := failingClaimStore{}
	queue := notify.NewQueue(st, st, notify.Prose{}, notify.NewLog(quietLogger()), quietLogger())

	logger, buf := capturingLogger()
	// The context is cancelled before the drain: WithoutCancel inside
	// drainOnTheWayOut drops the cancellation, so the drain still runs and its failing
	// claim is still the error under test. The RETURN is therefore context.Canceled —
	// the drain's own error is logged, not returned (rule 1) — whatever the drain did.
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	err := drainOnTheWayOut(cancelled, logger, queue, time.Minute)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("drainOnTheWayOut = %v, want context.Canceled: the drain's error is logged, "+
			"not returned (rule 1)", err)
	}

	logged := buf.String()
	if strings.Contains(logged, driverCanary) {
		t.Errorf("the final-drain line carries the driver error's TEXT — including the DB user "+
			"%q — rather than its type alone:\n%s", driverCanary, logged)
	}
	// The type is *fmt.wrapError, not *errors.errorString: DrainOne wraps the claim's
	// error ("notify: queue: claim: %w") before returning it, so the value reaching
	// this line is a wrapper. The wrapper is STILL a type and carries no text, which
	// is the property under test — the canary absence below is the half that proves
	// the wrapper's own message was not logged with it.
	if !strings.Contains(logged, "notify: *fmt.wrapError") {
		t.Errorf("the final-drain line does not carry the error's TYPE, so an operator cannot "+
			"tell what failed:\n%s", logged)
	}
	if !strings.Contains(logged, "notify queue: the final drain failed") {
		t.Fatalf("the final-drain failure line never appeared: the drain did not log its "+
			"failure:\n%s", logged)
	}
}
