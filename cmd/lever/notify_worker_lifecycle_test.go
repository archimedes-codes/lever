package main

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/presence"
	"github.com/archimedes-codes/lever/internal/ratelimit"
)

// THE SIXTH BACKGROUND GOROUTINE'S LIFECYCLE PINS, one test per rule on runNotifyQueue's
// doc, plus the two pins that are about the goroutine rather than about one rule: the
// shutdown drain's budget, and the count of goroutines the join leaves behind.
//
// SPLIT OUT OF notify_worker_test.go, which held five subjects in one 853-line file. Its
// siblings, each named for one subject: notify_worker_conversion_test.go (the typed-nil
// conversion), notify_worker_missing_table_test.go (the deployment arm),
// notify_worker_dead_letters_test.go (the boot count) and notify_worker_error_leaks_test.go
// (the two %T pins). Every double below belongs to a test in THIS file; none is shared,
// so there is no support file.
//
// WHY THESE LIVE IN cmd/lever AND NOT IN internal/notify. The LOOP is Task 2's and its
// contract is pinned by queue_loop_test.go over an in-memory QueueStore. What is pinned
// HERE is the goroutine: that it is started and joined, that it returns ctx.Err(), that
// a nil queue starts nothing, that a zero interval does not panic, and that the typed-nil
// conversion cannot put a nil *store.PG inside an interface.
//
// THE PARKED-ROW ERROR LINE IS DELIBERATELY NOT ASSERTED HERE. notify.Queue.park writes
// it, so its test is internal/notify's queue_loop_test.go, and asserting it from cmd/lever
// would assert internal/notify's contract from the wrong package — the rule
// notifications_log_test.go states for the notifier's own behaviour.

// Rule 1: the worker BLOCKS UNTIL ctx IS DONE and returns ctx.Err().
//
// That is ratelimit/sweep.go's contract and it is what joinSweeper tolerates —
// joinSweeper accepts context.Canceled and reports anything else, so a worker that
// returned anything else would print "the notify queue sweeper stopped before shutdown"
// on every clean restart.
func TestRunNotifyQueueReturnsCtxErrOnCancellation(t *testing.T) {
	st := &blockingStore{entered: make(chan struct{})}
	queue := notify.NewQueue(st, st, notify.Prose{}, notify.NewLog(quietLogger()), quietLogger())

	// A SHORT INTERVAL: the property under test is that the worker keeps WORKING until
	// the context is done, and an hourly one would leave this test waiting an hour for a
	// first tick before it could cancel anything.
	ctx, cancel := context.WithCancel(t.Context())
	returned := make(chan error, 1)
	go func() { returned <- runNotifyQueue(ctx, quietLogger(), queue, 5*time.Millisecond, time.Minute) }()

	select {
	case <-st.entered:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("runNotifyQueue never performed a drain")
	}

	cancel()
	select {
	case err := <-returned:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("runNotifyQueue returned %v, want context.Canceled: joinSweeper tolerates only "+
				"a cancellation, and anything else reads as \"stopped before shutdown\"", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runNotifyQueue did not return after cancellation")
	}
}

// Rule 3, first half: a NIL queue starts no goroutine, logs ONCE, and returns.
//
// The no-database boot depends on this: store.Open returns store.Disabled, notifyQueueFor
// yields nil, and runBackgroundSweepers must return rather than hang on a join.
func TestRunNotifyQueueWithNoQueueIsANoOpAndLogsOnce(t *testing.T) {
	logger, buf := capturingLogger()
	done := make(chan error, 1)
	go func() { done <- runNotifyQueue(t.Context(), logger, nil, 0, time.Minute) }()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("runNotifyQueue with a nil queue returned %v, want nil: there is nothing to drain", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runNotifyQueue with a nil queue blocked instead of returning")
	}

	if got := strings.Count(buf.String(), "notify queue: not started"); got != 1 {
		t.Errorf("the no-op was logged %d time(s), want exactly 1: %s", got, buf.String())
	}
}

// Rule 3, second half: a ZERO interval does not panic and STILL DRAINS ONCE on the way
// out — runSessionSweepLoop's contract (sweepers.go, its `if interval <= 0` branch),
// because time.NewTicker(0) panics and a hand-built Config can carry a zero.
func TestRunNotifyQueueWithAZeroIntervalDoesNotPanicAndStillDrains(t *testing.T) {
	st := &blockingStore{entered: make(chan struct{})}
	queue := notify.NewQueue(st, st, notify.Prose{}, notify.NewLog(quietLogger()), quietLogger())

	ctx, cancel := context.WithCancel(t.Context())
	returned := make(chan error, 1)
	go func() { returned <- runNotifyQueue(ctx, quietLogger(), queue, 0, time.Minute) }()

	// Nothing ticks, so the only drain is the shutdown one. Cancel, and the worker must
	// perform it and return ctx.Err().
	cancel()
	select {
	case err := <-returned:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("runNotifyQueue with a zero interval returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runNotifyQueue with a zero interval did not return")
	}

	if st.drainCount() == 0 {
		t.Error("the worker never drained: a zero interval means no TICKER, not no drain")
	}
}

// THE GOROUTINE-COUNT PIN, and it lives here rather than in sweeper_background_test.go
// only because that file is the sweepers' test file and this is the queue's — the
// assertion itself is the one 4f option (b) asks for: snapshot runtime.NumGoroutine()
// before and after, with a bounded retry, and prove the delta returns to baseline.
//
// WHY THE COUNT RATHER THAN AN EIGHTH FIELD ENUMERATION. The existing pin enumerates four
// fixed fields, so a NINTH sweeper added unjoined leaves it green: the test passes while
// a goroutine leaks. The goroutine count is the only observable the test has that the
// struct does not already spell out, and it is therefore the only version that survives
// the next card.
//
// "...AND IT SURVIVES ONLY IF EVERY SWEEPER IS PASSED TO IT", which is the fact the
// remote-control card had to act on rather than read. A count can only see a goroutine
// that was STARTED, and a literal that omits a collaborator starts none — so this pin
// was green while the presence sweeper shipped unjoined, and it stays green while the
// next sweeper ships unjoined unless the collaborator is added HERE by hand. That is
// what the `presence` field below is: not coverage of the presence sweeper (that is
// sweeper_background_test.go's per-sweeper pin and presence_test.go's own tests), but
// the seventh goroutine in the count, so a missing joinSweeper line for IT reddens this.
// The `control` field is the same addition for the third budget, and the `storage` field is
// the same addition for the eighth, and the storage card's own note on it is what the
// paragraph above predicted. This literal offers only a subset of the full set, so it is
// a regression pin for the collaborators it names rather than proof that every sweeper ran.
//
// The interval is short for the same reason the queue's is: the property under test is
// that the goroutine is started AND reaped, and a 15 s sweep period would leave this
// test waiting on a tick it never needs.
func TestRunBackgroundSweepersReturnsEveryGoroutineToBaseline(t *testing.T) {
	// A baseline is taken with a little slack and re-sampled, because a goroutine from
	// an unrelated test can still be finishing. t.Parallel is not used in this package,
	// so no sibling inflates it deliberately.
	baseline := waitForGoroutines(t, runtime.NumGoroutine())

	ctx, cancel := context.WithCancel(t.Context())
	returned := make(chan struct{})
	startAndJoinSweepers(ctx, backgroundSweepers{
		queue:         notify.NewQueue(&blockingStore{entered: make(chan struct{})}, &blockingStore{entered: make(chan struct{})}, notify.Prose{}, notify.NewLog(quietLogger()), quietLogger()),
		queueInterval: 5 * time.Millisecond,
		control:       ratelimit.New(config.AttemptBudget{Burst: 1, Interval: time.Hour}),
		// THE SEVENTH, and it is the real registry rather than a double: the goroutine
		// under test is runBackgroundSweepers' own, and what this pin counts is that
		// goroutine and the one inside runPresenceSweeper. A fake would prove the
		// same thing about a type this package does not start.
		presence:         presence.New(),
		presenceInterval: 5 * time.Millisecond,
		// THE EIGHTH, and for the reason the seventh is here rather than for coverage of
		// the sweeper (that is sweeper_background_test.go's per-sweeper pin and
		// sweeper_storage_loop_test.go's own tests): a COUNT can only see a goroutine that was
		// STARTED, so a literal that omits a collaborator starts none and this pin stays
		// green while the next sweeper ships unjoined unless it is added HERE by hand.
		storage:         &fakeStorageSweeper{},
		storageInterval: 5 * time.Millisecond,
		logger:          quietLogger(),
	}, returned)

	cancel()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("runBackgroundSweepers did not return after cancellation")
	}

	// Bounded retry rather than a single sample: the join has happened when this
	// function returned, but a goroutine that was JOINED may still be a hair from being
	// reaped by the scheduler.
	if after := waitForGoroutines(t, baseline); after > baseline {
		t.Errorf("runtime.NumGoroutine() returned to %d after cancellation, baseline was %d: a "+
			"sweeper was started and not joined, which is a leak no health check shows", after, baseline)
	}
}

// waitForGoroutines polls until the count stops EXCEEDING want, or 2 s pass.
func waitForGoroutines(t *testing.T, want int) int {
	t.Helper()

	deadline := time.Now().Add(2 * time.Second)
	count := runtime.NumGoroutine()
	for count > want && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
		count = runtime.NumGoroutine()
	}
	return count
}

// THE SHUTDOWN DRAIN IS BOUNDED BY THE SHUTDOWN BUDGET, which is the assertion that
// stands in for the 15.9-second measurement the review took: a row that wants a long
// pause must not hold the process past LEVER_SHUTDOWN_TIMEOUT, because after that
// systemd SIGKILLs mid-drain and the drain has lost the very rows it existed to finish.
//
// THE DOUBLE IS THE POINT. pauseRowWantsALongPause's Send answers a retryable failure
// and its NOTIFIER is a plain one — the pause the queue takes afterwards is
// notify.QueueBackoffCap's, 15 MINUTES, and the store's RescheduleNotification records
// it rather than failing. So the only thing that can end the drain is the deadline,
// and the test asserts that it does: the pass returns inside the budget, the row is
// RESCHEDULED with a not_before rather than slept on, and the next process picks it up.
//
// BEFORE THE BOUND THIS TEST WAS IMPOSSIBLE TO WRITE, because drainOnTheWayOut handed
// DrainOne a context.WithoutCancel of a context with no deadline — nothing to select
// on, so the drain ran as long as the rows it was given wanted to.
func TestShutdownDrainReturnsInsideTheBudgetWhenARowWantsALongPause(t *testing.T) {
	const budget = 250 * time.Millisecond

	store := &reschedulingStore{}
	inner := &recordingQueueNotifier{err: &classifiedQueueError{cause: notify.CauseHTTP5xx}}
	queue := notify.NewQueue(store, &fakeQueueAddress{addresses: map[string]string{"user-1": "human@example.com"}},
		notify.Prose{}, inner, quietLogger())

	logger, buf := capturingLogger()
	// The context is a bare cancel context, which is run's shape: a signal.NotifyContext
	// carries NO deadline, so WithoutCancel inside drainOnTheWayOut leaves the pass with
	// nothing to select on unless the drain wraps its own.
	ctx, cancel := context.WithCancel(t.Context())

	returned := make(chan error, 1)
	started := time.Now()
	go func() {
		returned <- runNotifyQueue(ctx, logger, queue, 0, budget)
	}()
	// Let the worker reach its first tick so a row is claimed, then shut it down. The
	// interval is long enough that the tick is the only thing that puts a row in play.
	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case err := <-returned:
		elapsed := time.Since(started)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("runNotifyQueue returned %v, want context.Canceled: rule 1 holds on every "+
				"exit path and joinSweeper tolerates only a cancellation", err)
		}
		// THE BOUND, with slack for the scheduler and none for the bug: 15 minutes of
		// pause would pass this test's ceiling by four orders of magnitude, so the
		// number is not what is load-bearing — the fact that the drain ENDED is.
		if elapsed > budget+2*time.Second {
			t.Errorf("the shutdown drain took %v against a %v budget: a row that wants a long "+
				"pause held the process past LEVER_SHUTDOWN_TIMEOUT, which is the SIGKILL-mid-drain "+
				"loss the drain exists to prevent", elapsed, budget)
		}
	case <-time.After(budget + 10*time.Second):
		t.Fatalf("the shutdown drain never returned: the pause is not inheriting the budget")
	}

	// THE ROW WAS RESCHEDULED RATHER THAN DROPPED, which is the at-least-once answer:
	// a row that cannot finish inside the budget is put back with a not_before and the
	// NEXT process claims it. Nothing is parked and nothing is completed.
	if got := len(store.rescheduled); got != 1 {
		t.Errorf("the store recorded %d reschedule(s), want 1: a row that could not finish is put "+
			"back in the queue rather than lost\nlog:\n%s", got, buf.String())
	}
	if got := len(store.completed) + len(store.parked); got != 0 {
		t.Errorf("the drain completed %d and parked %d row(s), want neither: the budget ran out "+
			"mid-row and the row belongs to the next process", len(store.completed), len(store.parked))
	}
}

// ---------------------------------------------------------------------------
// blockingStore AND ITS OWN GUARD
// ---------------------------------------------------------------------------

// blockingStore is the queue's STORE double, and it stands in for *store.PG on both of
// notify's seams: it counts claims and its first claim blocks until the worker's context
// is done, which is what makes "the worker was entered" and "the worker stopped" two
// observable events.
//
// THE BLOCK HAS A BOUND, AND THE BOUND IS WHAT MAKES THE FINAL DRAIN TESTABLE.
//
// context.WithoutCancel DROPS THE CANCELLATION AND KEEPS THE DEADLINE — and its Done()
// channel is nil when the parent had no deadline, so a store double that waits on
// ctx.Done() waits on a NIL CHANNEL forever. That is not a hypothetical: an earlier
// version of this double did exactly that and deadlocked the worker's shutdown drain,
// which is the same expression drainOnTheWayOut uses. The bound makes the double return
// rather than hang, and "the worker was entered" is still observable through `entered`.
type blockingStore struct {
	mu        sync.Mutex
	claims    int
	entered   chan struct{}
	enterOnce sync.Once
	// bound is how long a claim waits before answering with no rows. It is a field so
	// a test can make the wait short without the test sleeping.
	bound time.Duration
}

func (b *blockingStore) ClaimNotifications(ctx context.Context, _ int, _ time.Duration) ([]any, error) {
	b.enterOnce.Do(func() { close(b.entered) })
	b.mu.Lock()
	b.claims++
	bound := b.bound
	b.mu.Unlock()
	if bound <= 0 {
		bound = 10 * time.Millisecond
	}
	timer := time.NewTimer(bound)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, nil
	}
}

func (b *blockingStore) claimCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.claims
}

// NotifyAddress resolves a row's recipient. It is never reached by these tests, which
// never claim a row — but notify.NewQueue takes a QueueAddress as well as a QueueStore,
// and *store.PG satisfies both from one object, so the double does too.
func (b *blockingStore) NotifyAddress(context.Context, string) (string, bool, error) {
	return "", false, nil
}

func (b *blockingStore) CompleteNotification(context.Context, string, int) error { return nil }
func (b *blockingStore) RescheduleNotification(context.Context, string, int, time.Duration, string) error {
	return nil
}
func (b *blockingStore) ParkNotification(context.Context, string, int, string) error { return nil }
func (b *blockingStore) RefreshNotificationLease(context.Context, string, int, time.Duration) (bool, error) {
	return true, nil
}
func (b *blockingStore) MarkSendAttempted(context.Context, string, int) (bool, error) {
	return true, nil
}
func (b *blockingStore) RescheduleInfrastructure(context.Context, string, int, time.Duration, int, string) error {
	return nil
}
func (b *blockingStore) PurgeNotifications(context.Context, time.Time) (int, error) {
	return 0, nil
}

func (b *blockingStore) drainCount() int {
	return b.claimCount()
}

// A guard against the one regression this file's double would hide: a store that never
// answers would make every test above pass for the wrong reason (a worker that spun on
// a nil channel looks identical to one that drained). It pins the double's own contract
// — it answers, and it announces its entry exactly once.
func TestBlockingStoreDoubleAnswersAndAnnouncesItsEntry(t *testing.T) {
	st := &blockingStore{entered: make(chan struct{}), bound: 5 * time.Millisecond}

	done := make(chan error, 1)
	go func() {
		_, err := st.ClaimNotifications(t.Context(), 1, time.Second)
		done <- err
	}()

	select {
	case <-st.entered:
	case <-time.After(time.Second):
		t.Fatal("ClaimNotifications never announced its entry")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("ClaimNotifications = %v, want a clean empty answer: an idle deployment is "+
				"the common case and not an error", err)
		}
	case <-time.After(time.Second):
		t.Fatal("ClaimNotifications never answered")
	}

	// And a CANCELLED context returns at once rather than waiting out the bound, which
	// is the half a cancelled worker depends on.
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := st.ClaimNotifications(cancelled, 1, time.Second); !errors.Is(err, context.Canceled) {
		t.Errorf("ClaimNotifications on a cancelled context = %v, want context.Canceled", err)
	}
}

// ---------------------------------------------------------------------------
// THE SHUTDOWN-DRAIN TEST'S DOUBLES
// ---------------------------------------------------------------------------

// recordingQueueNotifier is a Notifier that answers a scripted error and counts, which
// is the shape the shutdown-drain test needs: the failure has to be RETRYABLE so the
// queue reschedules rather than parks, and the pause afterwards is the queue's own.
type recordingQueueNotifier struct {
	err   error
	mu    sync.Mutex
	calls int
}

func (n *recordingQueueNotifier) Send(context.Context, notify.Message) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls++
	return n.err
}

// classifiedQueueError is an error carrying a Cause, built the way a channel's own
// error is: the queue reads the Cause off the error and never off its text.
type classifiedQueueError struct{ cause notify.Cause }

func (e *classifiedQueueError) Error() string { return "notify: a classified failure" }
func (e *classifiedQueueError) QueueOutcome() notify.QueueOutcome {
	return notify.QueueOutcome{Cause: e.cause}
}

// reschedulingStore is a QueueStore whose one row is always due, and it records what
// the drain did to it. It exists so the shutdown test can assert the row's FATE rather
// than the wall clock alone: rescheduled, completed and parked are three different
// answers and only one of them survives a SIGKILL.
type reschedulingStore struct {
	mu          sync.Mutex
	rows        []any
	completed   []string
	parked      []string
	rescheduled []string
}

func (s *reschedulingStore) ClaimNotifications(_ context.Context, _ int, _ time.Duration) ([]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rows == nil {
		// One row, and the attempt counter is what the queue's budget reads.
		s.rows = []any{notify.QueueRow{ID: "row-1", UserID: "user-1", Kind: "question", Attempts: 1}}
	}
	return s.rows, nil
}

func (s *reschedulingStore) CompleteNotification(_ context.Context, id string, _ int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.completed = append(s.completed, id)
	return nil
}

func (s *reschedulingStore) RescheduleNotification(_ context.Context, id string, _ int, _ time.Duration, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rescheduled = append(s.rescheduled, id)
	return nil
}

func (s *reschedulingStore) ParkNotification(_ context.Context, id string, _ int, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.parked = append(s.parked, id)
	return nil
}

func (s *reschedulingStore) RefreshNotificationLease(context.Context, string, int, time.Duration) (bool, error) {
	return true, nil
}

func (s *reschedulingStore) MarkSendAttempted(context.Context, string, int) (bool, error) {
	return true, nil
}

func (s *reschedulingStore) RescheduleInfrastructure(context.Context, string, int, time.Duration, int, string) error {
	return nil
}

func (s *reschedulingStore) PurgeNotifications(context.Context, time.Time) (int, error) {
	return 0, nil
}

// THE ROW SHAPE ACROSS THE SEAM IS NOT PINNED HERE ANY MORE, AND THE ABSENCE IS THE
// POINT. This file used to carry TestNotifyQueueRowShapeIsPinnedByNameOrderAndType,
// which compared two locally-declared []string literals — {"ID","UserID","Kind",
// "Attempts"} on one side and the identical literal on the other — to each other. It
// could not fail on any edit to production code, because it read nothing from
// production: two copies of the same list compared to one another, plus an assertion
// that a struct round-trips its own fields.
//
// THE REAL CHECK IS notifications_row_seam_test.go, in this package, and it reflects
// over store.NotificationRow and notify.QueueRow and pins the field NAME, the ORDER and
// the TYPE of each. It is the one whose whole subject is the two packages meeting, and
// it fails when either side moves. A test that cannot fail is not coverage; it is a
// comment wearing one, and the review was right to name it.

// fakeQueueAddress resolves a row's recipient. It is declared here rather than in
// internal/notify because cmd/lever cannot reach another package's test doubles, and
// it is the same shape: an address map and a miss set.
type fakeQueueAddress struct {
	mu        sync.Mutex
	addresses map[string]string
}

func (f *fakeQueueAddress) NotifyAddress(_ context.Context, userID string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	address, ok := f.addresses[userID]
	return address, ok, nil
}
