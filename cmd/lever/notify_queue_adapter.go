package main

// The composition root's half of the notify seam: the adapter that lets
// *store.PG satisfy notify.QueueStore.
//
// WHY AN ADAPTER AND NOT A STRUCTURAL MATCH. internal/notify's QueueStore cannot
// return []store.NotificationRow without internal/notify importing
// internal/store, which ARCHITECTURE.md's rule — a consumer package's seams are
// declared WHERE THEY ARE CONSUMED — forbids, and Go matches a method signature
// by TYPE IDENTITY anyway: []store.NotificationRow and []notify.QueueRow are
// different types no matter how identical their fields are. So the row crosses
// the seam as `any`, and the conversion from the store's row to the queue's row
// happens HERE, in cmd/lever, the one package that may name both. The two shapes
// are pinned field-for-field by notifications_row_seam_test.go; this file is the
// conversion that test's existence makes possible.
//
// WHAT THE ADAPTER DOES AND DOES NOT DO. ClaimNotifications is the only method
// whose type differs: it converts each store.NotificationRow into a notify.QueueRow
// and hands the []any the queue asserts. Every outcome and purge method is a
// pure delegation — the attempt-count fence the new signatures carry is the
// store's SQL's business, and the adapter passes the count through unchanged.
// QueueAddress stays on *store.PG itself: NotifyAddress has the same signature
// on both sides of the seam, so there is nothing to convert and no second
// adapter. The compile-time assertion below is the pin that the adapter really
// does satisfy notify.QueueStore.
//
// NO DEPENDENCY IS INVERTED. internal/notify does not import internal/store and
// internal/store does not import internal/notify; this file, in package main,
// is where the two meet.

import (
	"context"
	"time"

	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/store"
)

// queueStoreAdapter wraps a *store.PG so it satisfies notify.QueueStore. The
// wrap is by value, not by pointer: the adapter holds the same *store.PG the
// QueueAddress seam uses, and there is no state of its own.
type queueStoreAdapter struct {
	pg *store.PG
}

// newQueueStoreAdapter returns the adapter over pg, or nil when pg is nil — the
// typed-nil guard notifyQueueFor already guarantees at the call site, and this
// constructor keeps the nil out of the interface rather than inside it.
func newQueueStoreAdapter(pg *store.PG) notify.QueueStore {
	if pg == nil {
		return nil
	}
	return &queueStoreAdapter{pg: pg}
}

// ClaimNotifications leases rows through the store and converts each
// store.NotificationRow into a notify.QueueRow. The conversion is field for
// field, in the order notifications_row_seam_test.go pins: ID, UserID, Kind,
// Attempts, SendAttempts, InfraAttempts. Kind stays a plain string on both sides — notify.Kind is
// `type Kind string`, which is not identical to string, and the queue converts
// with notify.Kind(row.Kind) at its own boundary.
func (a *queueStoreAdapter) ClaimNotifications(ctx context.Context, limit int, lease time.Duration) ([]any, error) {
	rows, err := a.pg.ClaimNotifications(ctx, limit, lease)
	if err != nil {
		return nil, err
	}
	claimed := make([]any, 0, len(rows))
	for _, element := range rows {
		claimed = append(claimed, queueRowFromStore(element))
	}
	return claimed, nil
}

// queueRowFromStore converts one element of the store's claim result into the
// queue's row type. A store.NotificationRow becomes a notify.QueueRow, field
// for field; any other element passes through unchanged, so the queue's own
// assertion reports it as a store error rather than the adapter hiding it.
//
// It is a function rather than an inline loop body so the conversion is
// testable without a database: notify_queue_adapter_test.go drives it over a
// fixture, and notifications_drain_e2e_test.go proves the same path end to end
// against a real PostgreSQL.
func queueRowFromStore(element any) any {
	row, ok := element.(store.NotificationRow)
	if !ok {
		return element
	}
	return notify.QueueRow{
		ID:            row.ID,
		UserID:        row.UserID,
		Kind:          row.Kind,
		Attempts:      row.Attempts,
		SendAttempts:  row.SendAttempts,
		InfraAttempts: row.InfraAttempts,
	}
}

// CompleteNotification delegates to the store with the attempt count the claim
// returned. The fence lives in the store's SQL (`AND attempts = $2`); the
// adapter's only job is to pass the count through.
func (a *queueStoreAdapter) CompleteNotification(ctx context.Context, id string, attempts int) error {
	return a.pg.CompleteNotification(ctx, id, attempts)
}

// RescheduleNotification delegates with the attempt count, the delay computed
// by the queue (evaluated against PostgreSQL's now() clock), and the class.
func (a *queueStoreAdapter) RescheduleNotification(ctx context.Context, id string, attempts int, delay time.Duration, errorClass string) error {
	return a.pg.RescheduleNotification(ctx, id, attempts, delay, errorClass)
}

// ParkNotification delegates with the attempt count and the class.
func (a *queueStoreAdapter) ParkNotification(ctx context.Context, id string, attempts int, errorClass string) error {
	return a.pg.ParkNotification(ctx, id, attempts, errorClass)
}

// RefreshNotificationLease delegates and passes the bool through unchanged:
// false means the claim was lost, and the queue skips the send.
func (a *queueStoreAdapter) RefreshNotificationLease(ctx context.Context, id string, attempts int, lease time.Duration) (bool, error) {
	return a.pg.RefreshNotificationLease(ctx, id, attempts, lease)
}

// MarkSendAttempted delegates the fenced provider-send authorization.
func (a *queueStoreAdapter) MarkSendAttempted(ctx context.Context, id string, attempts int) (bool, error) {
	return a.pg.MarkSendAttempted(ctx, id, attempts)
}

// RescheduleInfrastructure delegates the fenced infrastructure reschedule.
func (a *queueStoreAdapter) RescheduleInfrastructure(ctx context.Context, id string, attempts int, delay time.Duration, infraAttempts int, errorClass string) error {
	return a.pg.RescheduleInfrastructure(ctx, id, attempts, delay, infraAttempts, errorClass)
}

// PurgeNotifications delegates the retention sweep.
func (a *queueStoreAdapter) PurgeNotifications(ctx context.Context, before time.Time) (int, error) {
	return a.pg.PurgeNotifications(ctx, before)
}

// THE COMPILE-TIME ASSERTION. If any method's signature drifts — on this side
// or on notify.QueueStore's — the build fails here rather than at the first
// DrainOne in production. QueueAddress is deliberately NOT asserted here: it
// stays on *store.PG itself, and buildNotifyQueue passes pg for both seams.
var _ notify.QueueStore = (*queueStoreAdapter)(nil)
