package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/notify"
)

// THE MISSING-TABLE ARM, ASSERTED AT THE LAYER THAT ACTUALLY JOINS, which is the
// property in this file that is about a deployment rather than about a goroutine:
// run() never calls migrations.Up, so a deployment can boot against a schema with no
// notification_queue table, and the worker must treat that as DISABLED rather than
// crash-looping the process.
//
// WHY IT RUNS runBackgroundSweepers AND NOT runNotifyQueue ALONE. The test this
// replaced called runNotifyQueue directly and asserted zero ERROR lines, and it passed
// while an operator saw TWO lines: joinSweeper logs ERROR for anything that is not
// context.Canceled, so an error returned by the missing-table arm reached the journal
// as "notify queue: sweeper stopped before shutdown" on top of the INFO line the worker
// wrote. A test that observes the goroutine without the join observes a layer
// illusion — the review caught exactly that — so this one starts the sweeper through
// the function that joins it and asserts the journal an operator would actually read.
//
// The detection is internal/notify's (DrainOne's first claim reads SQLSTATE 42P01 and
// returns notify.ErrQueueTableMissing, declared in internal/notify/queue.go), and this is
// the other half of that sentinel's documentation: notify returns the sentinel, cmd/lever
// logs it at INFO and ends the goroutine CLEANLY, because there is nothing to retry and
// the process keeps serving.
//
// SPLIT OUT OF notify_worker_test.go, which held five subjects in one 853-line file. Its
// siblings, each named for one subject: notify_worker_lifecycle_test.go (the goroutine's
// lifecycle and its shutdown drain), notify_worker_conversion_test.go (the typed-nil
// conversion), notify_worker_dead_letters_test.go (the boot count) and
// notify_worker_error_leaks_test.go (the two %T pins).

// TestRunBackgroundSweepersTreatsAMissingTableAsDisabled is the arm above, driven
// through the join. It asserts the two things that matter to an operator: exactly ONE
// line, and it is not an ERROR line.
func TestRunBackgroundSweepersTreatsAMissingTableAsDisabled(t *testing.T) {
	st := &missingTableStore{}
	// THE CAPTURING LOGGER IS BUILT FIRST AND HANDS IT TO THE QUEUE, and the order it used
	// to be in is why this test could pass for the wrong reason. notify.NewQueue's FOURTH
	// argument is the channel fan-out and its FIFTH is the queue's own logger, and the
	// worker's missing-table line is written by the FIFTH — the one this test reads. The
	// fourth was a quietLogger() and stays one: it is the fan-out, and nothing in this arm
	// delivers a row, so it has nothing to say.
	logger, buf := capturingLogger()
	queue := notify.NewQueue(st, st, notify.Prose{}, notify.NewLog(quietLogger()), logger)
	// A SHORT INTERVAL, because the arm under test is reached on a TICK: with an
	// hourly one the worker would still be waiting for its first tick when the test
	// gave up. What the test proves is that the arm STOPS the worker rather than
	// logging the same line forever, and an hourly interval cannot show that.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	returned := make(chan struct{})
	// THE CLAIM IS OBSERVED BEFORE THE CANCEL, and the reason is a race the test's own
	// ordering cannot win by luck. The missing-table arm is reached on a TICK: the worker
	// claims, sees the sentinel, writes its ONE line and RETURNS. runNotifyQueue's loop is
	// `select { case <-ctx.Done(): … case <-ticker.C: … }`, so a cancel that lands before
	// the first 5 ms tick takes the ctx.Done() arm and the worker drains instead of
	// reporting — MEASURED, the journal carried the shutdown drain's lines and zero
	// "not draining" ones, at 0.00 s per run.
	//
	// So the test waits for the CLAIM, which is the worker proving it ticked, and only then
	// cancels — through the ctx it was given, NOT through the group: the group's Join is
	// what waits, and a cancel performed before the join has cancelled six goroutines that
	// were then waited for. `stopped` is the group's report that the six are up.
	started := make(chan struct{})
	st.onClaim = func() {
		select {
		case <-started:
		default:
			close(started)
		}
	}
	startAndJoinSweepers(ctx, backgroundSweepers{
		queue:                queue,
		queueInterval:        5 * time.Millisecond,
		queueShutdownTimeout: time.Minute,
		// THE SEVENTH, and it is here for the reason this file's own subject argues: a
		// collaborator left out of a backgroundSweepers literal PASSES SILENTLY, which is
		// the same hole sweepers.go's hand-declared-group block names for the whole set.
		// This test asserts on the JOURNAL — zero ERROR lines and exactly one INFO line —
		// so a sweeper absent from the literal would leave those counts untouched and the
		// test green while the field it stands for did something else entirely. The
		// interval is the production hour rather than a tick period on purpose: this test
		// counts lines, and a probe that fired every 5 ms would write one.
		storage:         &fakeStorageSweeper{},
		storageInterval: time.Hour,
		logger:          logger,
	}, returned)

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("the notify worker never claimed: the missing-table arm is reached on a tick, " +
			"so a worker that never ticks cannot report it")
	}
	cancel()

	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("the notify queue's join did not return: the missing-table arm did not stop the worker")
	}

	// ONE LINE, AND IT IS NOT AN ERROR. This is the assertion the layer illusion hid:
	// the worker writes the INFO line, and joinSweeper — which this test now runs —
	// would write an ERROR line for any return that is not context.Canceled.
	if got := strings.Count(buf.String(), `"level":"ERROR"`); got != 0 {
		t.Errorf("the missing-table path logged %d ERROR line(s), want 0: an operator sees the "+
			"worker's INFO line AND a joinSweeper alert for one fact:\n%s", got, buf.String())
	}
	if got := strings.Count(buf.String(), "notify queue: not draining"); got != 1 {
		t.Errorf("the missing-table arm logged %d line(s), want exactly 1: a crash-loop would log "+
			"the same line on every tick\n%s", got, buf.String())
	}
	if !strings.Contains(buf.String(), "notification queue table") {
		t.Errorf("the missing-table arm did not say what is missing:\n%s", buf.String())
	}
	// AND THE JOIN'S OWN LINE IS ABSENT, by the same count: "sweeper stopped before
	// shutdown" is joinSweeper's wording, so it can only appear through an ERROR line,
	// which the count above already refuses. Named here because it is the exact line
	// the old test could not see.
	if strings.Contains(buf.String(), "sweeper stopped before shutdown") {
		t.Errorf("the join reported the missing table as a sweeper that stopped early:\n%s",
			buf.String())
	}
	// ONE CLAIM AND THEN NOTHING. The bound matters as much as the line: a worker
	// that treated the sentinel as a transient failure would claim again on the next
	// tick and print the same INFO line forever, which is the crash-loop-by-log this
	// arm exists to refuse.
	if got := st.claimCount(); got != 1 {
		t.Errorf("the worker claimed %d time(s), want exactly 1: the sentinel stops the worker "+
			"rather than making it poll a table that is not there", got)
	}
}

// TestRunNotifyQueueTreatsAMissingTableAsDisabled is the same arm at the goroutine,
// and it is kept because it asserts the one thing the join test cannot: the worker's
// own RETURN VALUE. It is nil, and nil is what keeps joinSweeper quiet — the pair of
// tests is the property, not either half of it.
func TestRunNotifyQueueTreatsAMissingTableAsDisabled(t *testing.T) {
	st := &missingTableStore{}
	queue := notify.NewQueue(st, st, notify.Prose{}, notify.NewLog(quietLogger()), quietLogger())

	logger, buf := capturingLogger()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	err := runNotifyQueue(ctx, logger, queue, 5*time.Millisecond, time.Minute)
	// NIL, AND THAT IS THE FIX RATHER THAN A GAP: joinSweeper logs ERROR for anything
	// that is not context.Canceled, so an error here is a SECOND line for a fact the
	// INFO line below already told the operator once. The worker has said what an
	// operator needs — the table is missing and the fix is `lever -migrate up` —
	// there is nothing to retry, and the process keeps serving.
	if err != nil {
		t.Errorf("runNotifyQueue returned %v after the table went missing, want nil: joinSweeper "+
			"would turn it into an ERROR line on top of the INFO line the worker wrote", err)
	}
	if got := strings.Count(buf.String(), `"level":"ERROR"`); got != 0 {
		t.Errorf("the missing-table arm logged %d ERROR line(s), want 0: a deployment whose database "+
			"is behind needs one INFO line and a hint, not an alert per tick", got)
	}
	if !strings.Contains(buf.String(), "notification queue table") {
		t.Errorf("the missing-table arm did not say what is missing: %s", buf.String())
	}
	if got := st.claimCount(); got != 1 {
		t.Errorf("the worker claimed %d time(s), want exactly 1: the sentinel stops the worker "+
			"rather than making it poll a table that is not there", got)
	}
}

// missingTableStore answers the claim with the SQLSTATE internal/notify detects, and
// every other statement succeeds.
type missingTableStore struct {
	mu   sync.Mutex
	seen int
	// onClaim, when set, is called the first time a claim is served. It is a SEAM AND
	// NOT A CONVENIENCE: the worker's missing-table arm is reached on a TICK, and a test
	// that cancels before the first tick observes the shutdown drain instead, so the test
	// waits on this to know the worker has ticked before it cancels. Production leaves it
	// nil and the call is nil-guarded.
	onClaim   func()
	announced bool
}

func (m *missingTableStore) ClaimNotifications(context.Context, int, time.Duration) ([]any, error) {
	m.mu.Lock()
	m.seen++
	first := !m.announced
	m.announced = true
	onClaim := m.onClaim
	m.mu.Unlock()
	if first && onClaim != nil {
		onClaim()
	}
	return nil, errors.New("pq: relation \"notification_queue\" does not exist (SQLSTATE 42P01)")
}

func (m *missingTableStore) claimCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.seen
}

// NotifyAddress is the second seam the same *store.PG satisfies in production.
func (m *missingTableStore) NotifyAddress(context.Context, string) (string, bool, error) {
	return "", false, nil
}

func (m *missingTableStore) CompleteNotification(context.Context, string, int) error { return nil }
func (m *missingTableStore) RescheduleNotification(context.Context, string, int, time.Duration, string) error {
	return nil
}
func (m *missingTableStore) ParkNotification(context.Context, string, int, string) error { return nil }
func (m *missingTableStore) RefreshNotificationLease(context.Context, string, int, time.Duration) (bool, error) {
	return true, nil
}
func (m *missingTableStore) MarkSendAttempted(context.Context, string, int) (bool, error) {
	return true, nil
}
func (m *missingTableStore) RescheduleInfrastructure(context.Context, string, int, time.Duration, int, string) error {
	return nil
}
func (m *missingTableStore) PurgeNotifications(context.Context, time.Time) (int, error) {
	return 0, nil
}
