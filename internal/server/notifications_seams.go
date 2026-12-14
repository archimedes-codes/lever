// The two notification ROUTE seams, and they live in a file of their own because
// the routes they belong to do.
//
// SPLIT OUT OF handlers_notifications.go ON THE CARD THAT WIRED THE QUEUE, and the
// reason is AGENTS.md's file-size rule rather than a preference: that file crossed
// 600 lines while this card was moving the prose out of it, and "a file you are about
// to grow past ~600 lines is split in the same commit that grows it" means the split is
// part of the change while the reason is still obvious. The prose move alone took it
// from 714 to 688 — which is the honest shape of this situation: the card REMOVED lines
// from it and still had to split, because the queue's wiring added more than the move
// took away.
//
// THE SEAM IS THE ONE THIS FILE'S TWO DECLARATIONS ALREADY MADE ABOUT THEMSELVES: both
// are declared WHERE THEY ARE CONSUMED rather than in server.go, on ARCHITECTURE.md's
// rule, and both are the HANDLER's testability seam rather than a service→store one —
// internal/server may import internal/store and does, so no service type is declared
// here and neither seam has an adapter in cmd/lever. Moving them to their own file does
// not change either argument; it changes only where a reader finds them, and the file
// is named for what is in it.
//
// WHAT MOVED AND WHAT DID NOT: no line of either declaration's doc was reworded on the
// way out. The two handlers that reach through them stay in handlers_notifications.go,
// which is still the file a reader opens for the routes, and server.go still holds the
// FIELDS.

package server

import "context"

// NotifierAddress is the collaborator the real notification route reaches to find
// out WHO to mail: the authenticated device's owner, resolved by the owner's own
// verified address.
//
// WHY THIS IS AN INTERFACE, on SettingsStore's and SyncStore's stated grounds. A
// concrete *store.PG cannot be driven through the arms this route's contract is
// made of: store.NewDisabled() answers store.ErrDisabled for every statement, so
// neither the miss nor a driver failure is reachable from a unit test, and both are
// statuses this file answers. The nil is still a REAL nil — cmd/lever builds the
// production implementation over a *store.PG and leaves the field nil when there is
// no database — so the typed-nil hazard SettingsStore's doc names cannot arise.
//
// THE SERVICE→STORE DIRECTION IS THE OPPOSITE ANSWER AND IS NOT A CONTRADICTION:
// there is no NotifyService here at all, and internal/server may import
// internal/store directly, so a service type over *store.PG "would cost a second
// type and buy nothing". This seam exists for the HANDLER's testability, which is
// the only reason the other two exist too.
//
// THERE IS EXACTLY ONE IMPLEMENTATION, *store.PG's NotifyAddress method, reached
// through cmd/lever with no adapter in between.
type NotifierAddress interface {
	// NotifyAddress returns the owner's delivery address and whether they have one.
	//
	// address is "" whenever found is false, and the three miss causes — no email
	// value, `email_verified` not true, no such user — are ONE answer by design. A
	// miss is NOT an error and maps to 204 with the notifier uncalled. An error maps
	// to 503 when it wraps store.ErrDisabled — the deployment has no database, which
	// is a deployment fact rather than an outage — and to 500 otherwise, which is a
	// driver failure or a cancelled context.
	//
	// THE CONTRACT IS `found == true` ENTAILS A NON-EMPTY ADDRESS, and the handler
	// does NOT rely on it: submitNotification refuses an empty `to` and answers 204
	// without a submit, so an implementation that ever answered ("", true, nil)
	// cannot turn a normal state into a 500. That is the point of the seam: the arm a
	// concrete poolless store cannot reach is the arm a future implementation is most
	// likely to get wrong.
	NotifyAddress(ctx context.Context, userID string) (address string, found bool, err error)
}

// NotificationQueue durably accepts a notification for background delivery. It is
// the collaborator POST /v1/notifications reaches INSTEAD of the notifier when there
// is a queue, and its one method is store.PG's EnqueueNotification.
//
// THREE ARGUMENTS AND NO notBefore AND NO maxAttempts, and both omissions are argued
// at store.EnqueueNotification rather than restated here: both columns carry the right
// default in 0009_notification_queue.sql, and the one production caller has no reason
// to delay anything. What the signature buys at THIS layer is that the route cannot
// pass a Go clock into a column every other statement reads with the database's now().
//
// WHY AN INTERFACE, on NotifierAddress's and Deps.NotificationQueue's stated grounds:
// a poolless *store.PG answers store.ErrDisabled for every statement, so neither the
// 202 nor the enqueue-failure 502 is reachable from a unit test over
// store.NewDisabled() — and both are statuses this route answers.
//
// THERE IS EXACTLY ONE IMPLEMENTATION, *store.PG's EnqueueNotification method,
// reached through cmd/lever with no adapter in between: internal/server may import
// internal/store, so the interface is satisfied structurally and an adapter would be
// the third wiring shape with no precedent and no test that needs it.
//
// THE NIL IS THE PRE-QUEUE BEHAVIOUR AND IT IS A REAL ANSWER. When Deps.NotificationQueue
// is nil the route sends synchronously and answers 204, which is what it did before the
// queue landed and what keeps that path testable rather than deleted. The nil check sits
// AFTER the address resolution, so a no-database deployment still answers 503 first.
//
// WHERE THE TYPE IS DECLARED, AND WHY IT IS NOT IN server.go. Deps.NotificationQueue's
// FIELD is in server.go and its TYPE is here, beside the only handler that reads it — the
// same split NotifierAddress already has, whose own doc records why: the seam is declared
// where it is CONSUMED (ARCHITECTURE.md), and a reader holding this file sees the interface
// and the two handlers that reach through it in one pass.
type NotificationQueue interface {
	// EnqueueNotification inserts one queued notification and returns its id.
	//
	// THE RETURNED ID NEVER REACHES A CLIENT. The 202's body is the four bytes
	// `null` precisely because there is no representation worth returning for a row
	// that is internal, so an implementation may treat the id as its own business.
	//
	// An error means the row was NOT written and the route answers 502: nothing was
	// queued, nothing was sent, and a retry is safe. It is NOT store.ErrDisabled —
	// that arm is answered 503 before this collaborator is reached, because
	// NotifierAddress is nil on the path where there is no database.
	EnqueueNotification(ctx context.Context, userID string, kind string) (string, error)
}
