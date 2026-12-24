package main

// Tests for queueStoreAdapter, the composition root's half of the notify seam.
//
// WHY THESE LIVE IN cmd/lever AND NOT IN internal/notify OR internal/store: the
// adapter is the one place the two packages meet, and only package main may name
// both store.NotificationRow and notify.QueueRow. internal/notify cannot import
// internal/store (ARCHITECTURE.md's rule), and internal/store cannot import
// internal/notify for the same reason — so the conversion is tested where both
// types are nameable, exactly as notifications_row_seam_test.go tests the shapes.
//
// The adapter's contract, one assertion per rule:
//
//   1. queueRowFromStore converts each store.NotificationRow into a
//      notify.QueueRow, field for field, in the pinned order;
//   2. an element that is not a store.NotificationRow passes through unchanged,
//      so the queue's own assertion reports it as a store error rather than the
//      adapter hiding it;
//   3. every outcome and purge method delegates to the store — a zero-value
//      *store.PG (no pool) answers ErrDisabled, which proves the call reached
//      the store method rather than being swallowed by the adapter;
//   4. newQueueStoreAdapter returns nil for a nil *store.PG, keeping a typed
//      nil out of the interface;
//   5. the compile-time assertion in notify_queue_adapter.go is the pin that
//      the adapter satisfies notify.QueueStore — these tests prove the
//      behaviour, the assertion proves the signature.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/store"
)

// TestNewQueueStoreAdapterReturnsNilForANilPG pins the typed-nil guard: a nil
// *store.PG yields a nil notify.QueueStore, not an interface holding a nil
// pointer. The same guard notifyQueueFor gives at the call site, kept here so
// the constructor is safe on its own.
func TestNewQueueStoreAdapterReturnsNilForANilPG(t *testing.T) {
	if got := newQueueStoreAdapter(nil); got != nil {
		t.Errorf("newQueueStoreAdapter(nil) = %v, want nil: a typed nil inside the interface would "+
			"make every call panic rather than return ErrDisabled", got)
	}
}

// TestQueueStoreAdapterSatisfiesTheQueueStoreSeam is the compile-time pin made
// executable: the assertion in notify_queue_adapter.go fails the build if any
// method drifts, and this test fails at runtime if the adapter is nil where a
// queue would need it.
func TestQueueStoreAdapterSatisfiesTheQueueStoreSeam(t *testing.T) {
	var _ notify.QueueStore = (*queueStoreAdapter)(nil)

	pg := &store.PG{} // zero value: no pool
	adapter := newQueueStoreAdapter(pg)
	if adapter == nil {
		t.Fatal("newQueueStoreAdapter(&store.PG{}) returned nil, want the adapter")
	}
}

// TestQueueStoreAdapterDelegatesOutcomesToTheStore pins rule 3: every outcome
// and purge method reaches the store. A zero-value *store.PG has no pool, so
// each call returns the ErrDisabled wrap — which proves the call was made and
// reached the store method rather than being swallowed by the adapter. The
// attempt count is passed through; the fence is the store SQL's business.
func TestQueueStoreAdapterDelegatesOutcomesToTheStore(t *testing.T) {
	pg := &store.PG{}
	adapter := newQueueStoreAdapter(pg)
	ctx := context.Background()

	if err := adapter.CompleteNotification(ctx, "row-1", 3); !errors.Is(err, store.ErrDisabled) {
		t.Errorf("CompleteNotification() err = %v, want ErrDisabled: the call did not reach the store", err)
	}
	if err := adapter.RescheduleNotification(ctx, "row-1", 3, time.Second, "timeout"); !errors.Is(err, store.ErrDisabled) {
		t.Errorf("RescheduleNotification() err = %v, want ErrDisabled: the call did not reach the store", err)
	}
	if err := adapter.ParkNotification(ctx, "row-1", 3, "http_4xx"); !errors.Is(err, store.ErrDisabled) {
		t.Errorf("ParkNotification() err = %v, want ErrDisabled: the call did not reach the store", err)
	}
	if _, err := adapter.RefreshNotificationLease(ctx, "row-1", 3, time.Minute); !errors.Is(err, store.ErrDisabled) {
		t.Errorf("RefreshNotificationLease() err = %v, want ErrDisabled: the call did not reach the store", err)
	}
	if _, err := adapter.(*queueStoreAdapter).MarkSendAttempted(ctx, "row-1", 3); !errors.Is(err, store.ErrDisabled) {
		t.Errorf("MarkSendAttempted() err = %v, want ErrDisabled: the call did not reach the store", err)
	}
	if err := adapter.(*queueStoreAdapter).RescheduleInfrastructure(ctx, "row-1", 3, time.Second, 2, "infrastructure"); !errors.Is(err, store.ErrDisabled) {
		t.Errorf("RescheduleInfrastructure() err = %v, want ErrDisabled: the call did not reach the store", err)
	}
	if _, err := adapter.PurgeNotifications(ctx, time.Now()); !errors.Is(err, store.ErrDisabled) {
		t.Errorf("PurgeNotifications() err = %v, want ErrDisabled: the call did not reach the store", err)
	}
	if _, err := adapter.ClaimNotifications(ctx, 1, time.Minute); !errors.Is(err, store.ErrDisabled) {
		t.Errorf("ClaimNotifications() err = %v, want ErrDisabled: the call did not reach the store", err)
	}
}

// TestQueueRowFromStoreConvertsAStoreRowToAQueueRow pins rule 1: a
// store.NotificationRow becomes a notify.QueueRow with the same row fields
// (id, user id, kind, attempts, send_attempts, infra_attempts), and the result
// is the queue's OWN type — the queue's type assertion in
// DrainOne is the real one, not a fixture's convenience.
func TestQueueRowFromStoreConvertsAStoreRowToAQueueRow(t *testing.T) {
	storeRow := store.NotificationRow{ID: "row-1", UserID: "user-1", Kind: "question", Attempts: 2, SendAttempts: 3, InfraAttempts: 4}

	converted := queueRowFromStore(storeRow)
	queueRow, ok := converted.(notify.QueueRow)
	if !ok {
		t.Fatalf("queueRowFromStore(store.NotificationRow) = %T, want notify.QueueRow: the adapter must "+
			"hand the queue its own row type, or DrainOne's assertion fails at runtime", converted)
	}
	want := notify.QueueRow{ID: "row-1", UserID: "user-1", Kind: "question", Attempts: 2, SendAttempts: 3, InfraAttempts: 4}
	if queueRow != want {
		t.Errorf("converted row = %+v, want %+v: the conversion must copy every field", queueRow, want)
	}
}

// TestQueueRowFromStorePassesThroughANonStoreRow pins rule 2: an element that
// is not a store.NotificationRow passes through unchanged, so the queue's own
// assertion reports it as a store error rather than the adapter hiding it.
func TestQueueRowFromStorePassesThroughANonStoreRow(t *testing.T) {
	for _, element := range []any{"not a store row", 42, notify.QueueRow{ID: "already-a-queue-row"}} {
		if got := queueRowFromStore(element); got != element {
			t.Errorf("queueRowFromStore(%T) = %v, want the element unchanged: a non-store element is a "+
				"store bug and must reach the queue's assertion, not be hidden by the adapter", element, got)
		}
	}
}
