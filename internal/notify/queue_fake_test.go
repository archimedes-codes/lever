package notify

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
)

// The fakes the queue's loop tests drive: an in-memory store that can be told to
// fail, an address resolver, a prose pair, a notifier, and a driver error whose
// SQLSTATE the missing-table arm reads.
//
// THEY ARE A FILE OF THEIR OWN for the same reason the loop's tests are: a fake that
// one subject uses is better read beside its assertions. They are read by
// queue_loop_test.go and queue_store_failure_test.go — the latter split out of the
// former under AGENTS.md's file-size rule, and it reuses these fakes rather than
// defining any of its own. The plan names one test file for the queue, and this is
// the second half of that file's subject split the way AGENTS.md asks — the seams
// here, the assertions there — rather than a 1,200-line test file covering two
// subjects.
//
// None of them is production code and none carries a build tag: the store is in
// memory, so the loop's tests need no Postgres and no environment variable.

// fakeQueueStore is an in-memory QueueStore. It records every call, and each of
// the methods can be made to fail so a test can prove rule 6 — that a store
// error ends the pass WITHOUT parking the row.
type fakeQueueStore struct {
	mu sync.Mutex

	// rows is what ClaimNotifications returns, as []any so the queue's type
	// assertion is the real one rather than a fixture's convenience.
	rows []any

	claimErr    error
	completeErr error
	reschedule  error
	parkErr     error
	purgeErr    error

	// markErr makes MarkSendAttempted fail; markLost makes it report that the
	// claim was lost (false, nil), so the send is skipped without accounting.
	// The zero value authorizes the send: (true, nil).
	markErr  error
	markLost bool

	// infrastructureErr makes RescheduleInfrastructure fail.
	infrastructureErr error

	// claimCalls counts the claims, and lease is the last lease the claim asked
	// for — the assertion behind QueueLease being passed rather than assumed. The
	// count is read by TestDrainOneIsTheLoopUnitAndStopsOnACancelledContext, which
	// asserts the retention sweep ran once per pass.
	claimCalls int
	lease      time.Duration
	batch      int

	completed   []string
	rescheduled []rescheduledRow
	parked      []parkedRow
	// purgedAt is the cutoff the last purge asked for, and purgedCalls counts them.
	purgedAt   time.Time
	purged     int
	purgeCalls int

	// marked records every MarkSendAttempted call, and infrastructure records
	// every RescheduleInfrastructure call, so a test can assert the send was
	// authorized exactly once and the infrastructure count moved by exactly one.
	marked         []markedRow
	infrastructure []infrastructureRowRecord

	// refreshCalls counts RefreshNotificationLease calls, refreshLost makes the
	// refresh report that the claim was lost (false, nil), and refreshErr makes it
	// fail. The zero value is a current claim: (true, nil). onRefresh and onMark
	// are optional callbacks for ordering assertions.
	refreshCalls int
	refreshLost  bool
	refreshErr   error
	onRefresh    func()
	onMark       func()
}

type rescheduledRow struct {
	id       string
	attempts int
	delay    time.Duration
	class    string
}

type parkedRow struct {
	id    string
	class string
}

// markedRow is one MarkSendAttempted call: the row id and the claim fence it
// carried.
type markedRow struct {
	id       string
	attempts int
}

// infrastructureRowRecord is one RescheduleInfrastructure call: the row id, the
// claim fence, the new infrastructure count, the backoff delay and the fixed class.
type infrastructureRowRecord struct {
	id            string
	attempts      int
	infraAttempts int
	delay         time.Duration
	class         string
}

func (f *fakeQueueStore) ClaimNotifications(_ context.Context, limit int, lease time.Duration) ([]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claimCalls++
	f.batch = limit
	f.lease = lease
	if f.claimErr != nil {
		return nil, f.claimErr
	}
	return f.rows, nil
}

func (f *fakeQueueStore) CompleteNotification(_ context.Context, id string, _ int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.completeErr != nil {
		return f.completeErr
	}
	f.completed = append(f.completed, id)
	return nil
}

func (f *fakeQueueStore) RescheduleNotification(_ context.Context, id string, attempts int, delay time.Duration, errorClass string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reschedule != nil {
		return f.reschedule
	}
	f.rescheduled = append(f.rescheduled, rescheduledRow{id: id, attempts: attempts, delay: delay, class: errorClass})
	return nil
}

func (f *fakeQueueStore) ParkNotification(_ context.Context, id string, _ int, errorClass string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.parkErr != nil {
		return f.parkErr
	}
	f.parked = append(f.parked, parkedRow{id: id, class: errorClass})
	return nil
}

// refreshResult is what RefreshNotificationLease answers, and refreshErr is its
// error. The default (zero value) is (true, nil) — the claim is current — so a
// test that does not care about the refresh is not forced to configure it.
func (f *fakeQueueStore) RefreshNotificationLease(_ context.Context, _ string, _ int, _ time.Duration) (bool, error) {
	f.mu.Lock()
	f.refreshCalls++
	onRefresh := f.onRefresh
	refreshErr := f.refreshErr
	refreshLost := f.refreshLost
	f.mu.Unlock()
	if onRefresh != nil {
		onRefresh()
	}
	if refreshErr != nil {
		return false, refreshErr
	}
	return !refreshLost, nil
}

// MarkSendAttempted records the fenced send authorization. markErr makes it
// fail; otherwise it answers markAuthorized — true authorizes the send, false
// means the claim was lost and the send is skipped without any accounting.
func (f *fakeQueueStore) MarkSendAttempted(_ context.Context, id string, attempts int) (bool, error) {
	f.mu.Lock()
	f.marked = append(f.marked, markedRow{id: id, attempts: attempts})
	onMark := f.onMark
	markErr := f.markErr
	markLost := f.markLost
	f.mu.Unlock()
	if onMark != nil {
		onMark()
	}
	if markErr != nil {
		return false, markErr
	}
	return !markLost, nil
}

// RescheduleInfrastructure records a confirmed pre-send infrastructure failure.
// infrastructureErr makes the write fail; otherwise the call is recorded with
// the new infrastructure count, the backoff and the fixed class.
func (f *fakeQueueStore) RescheduleInfrastructure(_ context.Context, id string, attempts int, delay time.Duration, infraAttempts int, errorClass string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.infrastructureErr != nil {
		return f.infrastructureErr
	}
	f.infrastructure = append(f.infrastructure, infrastructureRowRecord{
		id: id, attempts: attempts, infraAttempts: infraAttempts, delay: delay, class: errorClass,
	})
	return nil
}

func (f *fakeQueueStore) PurgeNotifications(_ context.Context, before time.Time) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.purgedAt = before
	f.purgeCalls++
	if f.purgeErr != nil {
		return 0, f.purgeErr
	}
	return f.purged, nil
}

// snapshot copies the recorded calls, so an assertion does not race a worker.
func (f *fakeQueueStore) snapshot() (completed []string, parked []parkedRow, rescheduled []rescheduledRow) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.completed...), append([]parkedRow(nil), f.parked...),
		append([]rescheduledRow(nil), f.rescheduled...)
}

func (f *fakeQueueStore) purgeCutoff() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.purgedAt
}

func (f *fakeQueueStore) purgeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.purgeCalls
}

// loseClaim simulates another worker reclaiming the row: every refresh after
// this point reports the claim lost. A resolver calls it from inside
// ChannelsForUser to prove the queue refreshes AFTER channel resolution — a
// refresh that ran before the resolver would have seen a fresh claim and the
// worker would send into a row the other worker now owns.
func (f *fakeQueueStore) loseClaim() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refreshLost = true
}

func (f *fakeQueueStore) lastLease() time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lease
}

// fakeQueueAddress resolves a user id to an address, and can be told to miss or to
// fail.
type fakeQueueAddress struct {
	mu        sync.Mutex
	addresses map[string]string
	miss      map[string]bool
	err       error
	calls     int
}

func (f *fakeQueueAddress) NotifyAddress(_ context.Context, userID string) (string, bool, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	if f.err != nil {
		return "", false, f.err
	}
	if f.miss[userID] {
		return "", false, nil
	}
	address, ok := f.addresses[userID]
	if !ok {
		return "", false, nil
	}
	return address, true, nil
}

// fakeQueueProse returns the two fixed pairs, which is what the real composition
// will do once the pairs move into this package.
type fakeQueueProse struct{}

func (fakeQueueProse) Prose(kind Kind) (string, string) {
	switch kind {
	case KindFinished:
		return "Session finished", "The build completed."
	default:
		return "Session blocked", "A question needs an answer."
	}
}

// causeCarrierError is the error a channel returns: it carries a Cause and no URL,
// which is the outcomeCarrier contract the queue reads.
type causeCarrierError struct {
	out QueueOutcome
}

func (e *causeCarrierError) Error() string              { return "notify: a classified failure" }
func (e *causeCarrierError) QueueOutcome() QueueOutcome { return e.out }

// newTestQueue builds a queue over the fakes, with the sleeps free and the logger
// discarded.
func newTestQueue(store QueueStore, address QueueAddress, inner Notifier) *Queue {
	return NewQueue(store, address, fakeQueueProse{}, inner, slog.New(slog.DiscardHandler))
}

// queueRow is one claimed row as the fixture hands it over, wrapped in an `any` so
// the queue's type assertion is the real one. The optional counters keep existing
// four-argument fixtures source-compatible while allowing recovery fixtures to
// provide both durable counters.
func queueRow(id, userID, kind string, attempts int, counters ...int) any {
	row := QueueRow{ID: id, UserID: userID, Kind: kind, Attempts: attempts}
	if len(counters) > 0 {
		row.SendAttempts = counters[0]
	}
	if len(counters) > 1 {
		row.InfraAttempts = counters[1]
	}
	return row
}

// fakePgError is the shape of a driver error whose SQLSTATE the queue reads. It is
// not the driver's type — internal/notify does not import the driver — and that is
// the point: missingTable asserts an interface, so any error that can report a
// SQLSTATE satisfies it.
type fakePgError struct {
	code    string
	message string
}

func (e *fakePgError) Error() string    { return e.message + " (SQLSTATE " + e.code + ")" }
func (e *fakePgError) SQLState() string { return e.code }

// flakyQueueStore fails its first N claims and then succeeds, which is what proves
// Run's loop keeps going after a pass that failed.
type flakyQueueStore struct {
	mu         sync.Mutex
	failFirst  int
	claimsSeen int
}

func (f *flakyQueueStore) ClaimNotifications(_ context.Context, _ int, _ time.Duration) ([]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claimsSeen++
	if f.claimsSeen <= f.failFirst {
		return nil, errors.New("pq: connection reset")
	}
	return nil, nil
}

func (f *flakyQueueStore) CompleteNotification(context.Context, string, int) error { return nil }
func (f *flakyQueueStore) RescheduleNotification(context.Context, string, int, time.Duration, string) error {
	return nil
}
func (f *flakyQueueStore) ParkNotification(context.Context, string, int, string) error { return nil }
func (f *flakyQueueStore) RefreshNotificationLease(context.Context, string, int, time.Duration) (bool, error) {
	return true, nil
}
func (f *flakyQueueStore) MarkSendAttempted(context.Context, string, int) (bool, error) {
	return true, nil
}
func (f *flakyQueueStore) RescheduleInfrastructure(context.Context, string, int, time.Duration, int, string) error {
	return nil
}
func (f *flakyQueueStore) PurgeNotifications(context.Context, time.Time) (int, error) {
	return 0, nil
}

// THE COMPILE-TIME PINS. Both fakes are handed to notify.NewQueue, which takes a
// QueueStore, so a signature drift on either side fails here rather than at the
// first DrainOne.
var _ QueueStore = (*fakeQueueStore)(nil)
var _ QueueStore = (*flakyQueueStore)(nil)

func (f *flakyQueueStore) claims() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.claimsSeen
}
