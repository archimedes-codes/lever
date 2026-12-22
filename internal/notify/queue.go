package notify

import (
	"context"
	"errors"
	"time"
)

// maxChannelResponseBytes bounds one channel's response read. It is 64 KiB
// against internal/oidc's 1 MiB for a discovery document because these endpoints
// answer with a short verdict — Slack's is the two bytes "ok" — and because the
// body is the one part of a channel response a logger must never touch: Pushover's
// error object echoes the offending parameter NAME, so a body that names a secret
// is a body that stays unread (httpclassify.go's and pushover.go's docs).
const maxChannelResponseBytes = 64 * 1024

// ErrQueueTableMissing means the notification_queue relation is not in this
// database. It is the queue's answer to a deployment that boots against a schema
// this card's migration has not run, and the reason it is a sentinel is that
// cmd/lever's half of the response is a different one: a worker should log it and
// stay quiet rather than crash-loop a process whose database is simply behind.
//
// The detection lives in DrainOne's first ClaimNotifications call, which is the
// only statement that can produce it on the boot path. The store is free to wrap
// the driver error however it likes: errors.Is traverses the wrap chain, and the
// code is read off the SQLSTATE inside it (missingTable).
var ErrQueueTableMissing = errors.New("notify: notification_queue table is missing")

// QueueStore is the persistence seam DrainOne works through. *store.PG satisfies
// it structurally, and internal/notify imports NOTHING of ours to say so — which
// is a property worth keeping rather than an accident, because the design
// declares a consumer package's seams WHERE THEY ARE CONSUMED: internal/auth does
// it for store, and cmd/lever carries userStoreAdapter where the types differ. An
// import of store here would put notify on the wrong side of that rule, and it
// would also drag the database driver into the one package that today imports
// exactly one lever package (email.go, internal/config).
//
// THE ONE COMPROMISE, AND IT IS A TYPE ASSERTION RATHER THAN A SIGNATURE: Go
// matches a method's return type by TYPE IDENTITY, not by structure, so a
// signature returning []store.NotificationRow cannot be satisfied by a method
// returning []notify.QueueRow even when the two structs are field for field
// identical. A signature returning []store.X would also force the import above.
// So the row crosses the seam as `any` and ClaimNotifications' concrete return
// type is checked ONCE, at the wiring site, where both packages are nameable. The
// cost is one assertion in one file; the alternative is a dependency edge the
// design does not draw.
//
// THE OUTCOME METHODS ARE FENCED BY THE ATTEMPT COUNT THE CLAIM RETURNED, and
// that is why they take `attempts` rather than only the id. A row's lease can
// expire while a worker is still working it, a second worker can reclaim it and
// increment `attempts`, and the first worker's late completion must then be a
// NO-OP rather than a clobber of the row the second worker now owns. The
// statement carries `AND attempts = $n`, so a stale worker's write matches zero
// rows and changes nothing — the fencing lives in the SQL, not in a check the
// caller could forget. RefreshNotificationLease is the same fence read from the
// other side: it extends `locked_until` only while the row is still `sending`
// at the attempts this worker claimed, and reports false when the claim was
// lost, which is the worker's cue to skip the send.
//
// THE TWO RECOVERY METHODS SHARE THAT FENCE. MarkSendAttempted authorizes one
// provider send while the row is still this claim: it increments send_attempts
// only under `status='sending' AND attempts=$n`, and reports (false, nil) when
// the claim was lost — no send occurs and no infrastructure failure is
// recorded. RescheduleInfrastructure returns a row to pending after a
// confirmed pre-send infrastructure failure, incrementing infra_attempts and
// setting a full-jitter not_before; it never parks, and a zero-row write is a
// stale-outcome no-op, not an error. Neither method touches attempts or
// send_attempts beyond their own counter: the claim fence and the provider
// budget stay separate.
type QueueStore interface {
	ClaimNotifications(ctx context.Context, limit int, lease time.Duration) ([]any, error)
	CompleteNotification(ctx context.Context, id string, attempts int) error
	RescheduleNotification(ctx context.Context, id string, attempts int, notBefore time.Time, errorClass string) error
	ParkNotification(ctx context.Context, id string, attempts int, errorClass string) error
	// RefreshNotificationLease extends one claimed row's lease. It reports
	// (false, nil) when the row is no longer this worker's claim — reclaimed by
	// another worker at a higher attempt count, or no longer `sending` — and
	// (true, nil) when the lease was extended. An error means the store could
	// not answer at all, and the row is left for lease recovery.
	RefreshNotificationLease(ctx context.Context, id string, attempts int, lease time.Duration) (bool, error)
	// MarkSendAttempted authorizes one provider send for the claim that owns
	// the row. It increments send_attempts only while the row is still
	// `sending` at the claim's attempts value, and reports whether one row
	// changed. (false, nil) means the claim was lost: the worker skips the send
	// without recording any infrastructure failure. An error means the store
	// could not answer, and the worker routes it through infrastructure
	// recovery. A process crash between a successful mark and the send
	// conservatively consumes one send attempt — the at-least-once window.
	MarkSendAttempted(ctx context.Context, id string, attempts int) (bool, error)
	// RescheduleInfrastructure records a confirmed pre-send infrastructure
	// failure and returns the row to pending with full-jitter backoff. It sets
	// status='pending', not_before, infra_attempts and last_error_class, clears
	// the lease, and is fenced by the claim's attempts. There is no
	// infrastructure cap and no infrastructure dead-letter class: zero rows
	// affected is a stale-outcome no-op, not an error.
	RescheduleInfrastructure(ctx context.Context, id string, attempts int, notBefore time.Time, infraAttempts int, errorClass string) error
	PurgeNotifications(ctx context.Context, before time.Time) (int, error)
}

// QueueAddress resolves one row's recipient: the verified email of the owning
// human, or false when there is none. *store.PG.NotifyAddress satisfies it, and
// returning (string, bool, error) rather than (string, error) is the reason — the
// three miss causes (no email value, email_verified is not true, no such user)
// are ONE answer on purpose, so a queue that could tell them apart could tell an
// operator which humans have unverified addresses.
type QueueAddress interface {
	NotifyAddress(ctx context.Context, userID string) (address string, found bool, err error)
}

// QueueProse is the fixed subject/body pair for one kind. It exists because the
// pair lives in THIS package — internal/notify/prose.go, beside the channel
// credentials it is delivered over — and the reason it is an INTERFACE at all is the
// composition rather than the location: Queue takes a prose SEAM so a test can hand
// it a fixture pair and assert on the Message it built, and the production
// implementor is notify.Prose. cmd/lever cannot reach an unexported function in
// internal/server, and duplicating two literals into a second package is exactly
// what that file's own "THE COMPOSITION HAPPENS HERE AND IN ONE PLACE" comment
// forbids, so the pairs moved here and internal/server reads them from here. There
// is ONE copy, and grep for either subject line proves it.
type QueueProse interface {
	Prose(kind Kind) (subject, body string)
}

// QueueSleep sleeps, and is the seam the tests replace — retry.go's
// sleep/sleepForTests pair is the in-tree precedent for it. A test that really
// slept would spend a minute per case proving a counting fact.
type QueueSleep func(ctx context.Context, d time.Duration) error
