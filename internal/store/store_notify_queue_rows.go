// Package store — the notification queue's persistence: one row per
// notification lever owes a human, the methods that own it, and the one statement that
// hands a row to a worker.
//
// A NEW FILE AND NOT AN APPEND TO store_users.go, and the reason is that file's
// own header, which predicted this: "NotifyAddress did NOT earn a store_notify.go
// of its own … a second file would earn its place when an outbox or a cooldown
// made the subject real rather than now." The outbox landed, the subject is real,
// and NotifyAddress STAYS in store_users.go because it is still a `users` column
// read — the queue resolves an address through it and never reads one itself.
//
// EVERY METHOD IS ON *PG AND NOT ON THE FOUR-METHOD store.Store interface, for
// the rule every method since 0002 follows and store_users.go's header states:
// Disabled gains no stub, so "the server boots with no Postgres" holds by
// construction rather than by the ErrDisabled returns someone could forget to
// write. Every method still guards `p.pool == nil` and returns an ErrDisabled
// wrap, exactly as NotifyAddress does, because internal/server reaches these
// through server.NotificationQueue rather than through Store and a poolless
// *store.PG is reachable from a composition that wired one by mistake.
//
// THE ROW CARRIES NO ADDRESS, AND THAT IS 0009's SECTION 2 rather than a
// preference here. A row is `user_id` and `kind`; the address is resolved at
// DELIVERY through NotifyAddress, so a dump of this table yields no address and a
// human who changed address between enqueue and send is notified at the new one.
// NotificationRow therefore has the columns migration 0014 added and none of them is a recipient.
//
// THE SEAM ACROSS internal/notify IS `any`, DELIBERATELY, and the whole argument is
// on NotificationRow. It is the one thing in this file a reader is most likely to
// try to "improve", so it is argued rather than described: Go matches a method
// signature by TYPE IDENTITY, []store.NotificationRow and []notify.QueueRow are
// different types no matter how identical their fields are, and a typed slice would
// need internal/notify to import internal/store — which ARCHITECTURE.md's rule
// about declaring a consumer package's seams WHERE THEY ARE CONSUMED forbids. The
// two shapes are pinned EQUAL BY A TEST IN cmd/lever, the one package that may name
// both. Do not type the seam.
//
// WHAT IS NOT HERE: no worker, no sweeper, no LEVER_ variable and no retry policy.
// The background goroutine that calls ClaimNotifications is cmd/lever's (a FIFTH
// sweeper, joined by runBackgroundSweepers, per cmd/lever/sweepers.go's rule that
// internal/server must never start one), and this file's half is the statements
// it reaches through. 0009's section 8 is the map.
//
// THE STATEMENTS ARE SPREAD OVER TWO FILES, and the split is AGENTS.md's 600-line
// tripwire rather than a preference: this file crossed it in the same commit that gave
// the claim its expired-lease arm and the reschedule its `status = 'pending'`. The seam
// is the subject — store_notify_queue.go holds the CLAIM and the REQUEUE (the two
// statements that move a row) plus the attempt cap the schema defaults to, and THIS
// file holds the row's shape, the ENQUEUE and the statements that take a row OUT
// of the queue (complete, park, purge). Both are package-private, so the methods'
// signatures and their caller's view of them are unchanged.
package store

import (
	"context"
	"fmt"
	"time"
)

// NotificationRow is one queued notification, as this package sees it. It carries
// NO address: the worker resolves one through NotifyAddress at delivery, for the
// reason 0009's section 2 gives — a `to` column would void the at-rest property for
// one column, and ADR 0008's section 5 makes `users.email` mutable, so an address
// resolved at submission would be stale by delivery.
//
// THE WIRE ACROSS THE notify SEAM IS `any`, AND THIS IS WHY. internal/notify's
// QueueStore cannot return []store.NotificationRow without importing internal/store,
// and ARCHITECTURE.md declares a consumer package's seams WHERE THEY ARE CONSUMED —
// internal/auth does exactly that for store, and cmd/lever carries userStoreAdapter
// where the types differ. And a typed slice would not work anyway: Go matches a
// method signature by TYPE IDENTITY, so []store.NotificationRow and
// []notify.QueueRow are different types no matter how identical their fields are.
// So ClaimNotifications returns []any, notify's DrainOne asserts each element to its
// own QueueRow, and the two shapes are pinned EQUAL BY A TEST IN cmd/lever — the one
// package that may name both — rather than by the compiler. Do not "help" by typing
// the seam.
//
// THE FIELD ORDER IS PART OF THE CONTRACT and cmd/lever's row-seam test pins names,
// order and types one field at a time. THE TYPES ARE `string` AND `string`, NOT
// notify.Kind: Kind is `type Kind string`, which is NOT identical to string, so a
// Kind on one side of the seam and a string on the other is a second reason the
// assertion would fail. The worker converts with notify.Kind(row.Kind) and parks an
// invalid one under the error class "validate".
type NotificationRow struct {
	// ID is notification_queue.id, and it is what CompleteNotification,
	// RescheduleNotification and ParkNotification are keyed on.
	ID string
	// UserID is the owning human, NOT an address. The worker resolves it with
	// NotifyAddress at delivery and treats a miss as a park, because a miss is the
	// same fact at delivery that it is at submission.
	UserID string
	// Kind is notify.Kind's vocabulary as a plain string, for the reason on the
	// type: it is the wire type across the seam, not the domain type.
	Kind string
	// Attempts is the monotonically increasing claim/fence counter, read after
	// this claim incremented it. It is not the provider retry budget.
	Attempts int
	// SendAttempts is the durable provider-send budget, incremented only by a
	// fenced send authorization immediately before a provider send.
	SendAttempts int
	// InfraAttempts is the durable pre-send infrastructure backoff counter.
	// Infrastructure retries have no cap and no terminal state.
	InfraAttempts int
}

// enqueueNotificationSQL inserts one row and returns its id.
//
// THE COLUMN LIST IS TWO COLUMNS AND NOTHING ELSE, and every omitted column is
// omitted on purpose: `status`, `not_before`, `attempts` and `max_attempts` all
// carry the right DEFAULT in 0009, `locked_until` and `finalized_at` are NULL for a
// row nobody has leased, and `created_at` is `DEFAULT now()`. Naming a column here
// would be a second place the default has to be right.
//
// THE ID IS `id` AND NOT `id::text`, so the RETURNING comes back as a pgtype.UUID
// and is scanned into a string through pgx's text encoding of uuid rather than
// through a Go uuid dependency. 0009's section 1 gives the reason the queue's id is
// not the house `gen_random_uuid()::text` spelling: the ::text cast exists to
// sidestep a scan target, and nothing here has one.
//
// THE BIND ORDER IS ($1, $2) = (user_id, kind), and it is the order the column list
// is in — the rule upsertUserSQL states for the same reason.
const enqueueNotificationSQL = `INSERT INTO notification_queue (user_id, kind)
     VALUES ($1, $2)
   RETURNING id`

// completeNotificationSQL marks one row sent.
//
// ZERO ROWS AFFECTED IS THE SIGNAL AND IT IS NOT AN ERROR, which is
// claimSQL's mechanism read from the other side: the WHERE clause carries
// `status = 'sending'`, so a row another worker already finalised — a lease that
// expired and was re-claimed, a row an operator parked by hand — updates nothing
// and the second completion is a no-op rather than a clobber. PostgreSQL
// re-evaluates the WHERE against the newest committed tuple version, so two
// concurrent completions of one row cannot both stamp it.
//
// NO FOR UPDATE AND NO SKIP LOCKED, and 0009's section 6 is the citation for both
// halves: the lease already excludes other workers, so a lock here would be a lock
// across a network send (store_settings.go's reason for the ban), and a row named by
// id is KEY-ADDRESSED, which is the half of River's asymmetry that takes plain
// `FOR UPDATE` at most and this statement takes nothing.
//
// `finalized_at = now()` IS NOT OPTIONAL. 0009's second CHECK ties the terminal
// statuses to the terminal stamp, so a completion that stamped `status` alone would
// be REJECTED by the database rather than silently accepted — the constraint is what
// makes the tie a guarantee rather than a convention. The same `now()` rather than a
// Go clock, for the reason ClaimNotifications' doc gives about the two clocks: the app
// clock and the DB clock must not disagree about when a row finished, and every
// timestamp in this table is written by the database that stores it.
//
// `AND attempts = $2` IS THE CLAIM FENCE, and it is the reason this statement
// takes the attempt count the claim returned. A row's lease can expire while a
// worker is still sending; a second worker then reclaims the row and the claim
// increments `attempts`. The first worker's late completion must then be a NO-OP
// rather than a clobber of the row the second worker now owns, and the fence is
// what makes that true in the database rather than in a check the caller could
// forget. Zero rows affected is the stale-outcome signal, not an error.
const completeNotificationSQL = `UPDATE notification_queue
     SET status = 'sent',
         finalized_at = now(),
         locked_until = NULL
   WHERE id = $1
     AND status = 'sending'
     AND attempts = $2`

// parkNotificationSQL marks one row dead, and it is the terminal state a row that
// has exhausted its provider-send budget — or that failed on a first attempt for a
// reason no retry can fix — lands in.
//
// FOUR CAUSES REACH IT AND ONLY ONE OF THEM IS "BUDGET EXHAUSTED": the provider-send
// cap, a permanent provider verdict, a configuration fault (retry.go already refuses to
// retry ErrNotConfigured, because re-attempting it "just delays the same answer"),
// and a malformed message. Those last three park without another provider send —
// a Slack webhook that says "revoked" will never succeed — and that classification
// is the WORKER's decision, not this statement's. This statement is told which one it
// is and records it.
//
// `finalized_at = now()` AND `locked_until = NULL` together, for 0009's second CHECK
// and for the same reason completeNotificationSQL carries them.
//
// THE ROW IS RETAINED AND NOT DELETED, and the citation is River's 7-day
// DiscardedJobRetentionPeriod plus Azure's "messages can then be removed from the DLQ
// and inspected". A parked row is durable PII in a tree that already flags recipient
// addresses in logs as a problem, which is exactly why PurgeNotifications exists and
// why the ADR names a 14-day retention with an owner rather than an unbounded table.
//
// `AND attempts = $3` IS THE CLAIM FENCE, for the same reason completeNotificationSQL
// carries it: a late park from a worker whose lease expired and whose row was
// reclaimed at a higher attempt count is a NO-OP, not a dead-letter of a row another
// worker now owns. Zero rows affected is the stale-outcome signal, not an error.
const parkNotificationSQL = `UPDATE notification_queue
     SET status = 'dead',
         finalized_at = now(),
         locked_until = NULL,
         last_error_class = $2
   WHERE id = $1
     AND status = 'sending'
     AND attempts = $3`

// purgeNotificationsSQL deletes terminal rows finalised before the cutoff.
//
// THE PREDICATE NAMES BOTH TERMINAL STATUSES AND THE STAMP, and 0009's second CHECK
// is what makes that redundant-looking pair safe rather than merely consistent:
// `status IN ('sent','dead')` and `finalized_at IS NOT NULL` are the SAME predicate by
// constraint, so the stamp alone would do — but naming both means a future schema
// change that broke the tie cannot quietly turn the purge into a DELETE over rows
// somebody is still owed.
//
// NO LIMIT, for the reason deleteExpiredPairingCodesSQL gives: the count is a report
// about everything that lapsed, and a bounded sweep would report a number that stops
// changing however far behind the table falls.
//
// `$1` IS THE CUTOFF AND IT IS A BOUND PARAMETER RATHER THAN `now() - interval`, so
// the retention is a number the caller reads from config or a constant rather than a
// literal buried in a statement nobody can tune.
const purgeNotificationsSQL = `DELETE FROM notification_queue
 WHERE finalized_at < $1
   AND status IN ('sent', 'dead')`

// EnqueueNotification inserts one queued notification and returns its id.
//
// THREE ARGUMENTS AND NO `notBefore`, NO `maxAttempts`. Both columns already carry
// the right default (`not_before … DEFAULT now()`, `max_attempts … DEFAULT
// queueMaxAttempts`'s 8), and the one production caller has no reason to delay
// anything: the answer to "when" is "as soon as there is a database".
//
// THE REJECTED ALTERNATIVE IS A `notBefore time.Time` PARAMETER, and adding it would
// make submitNotification pass `time.Now()` — a GO clock into a column every other
// statement in this tree reads with the DATABASE's `now()`. claimPairingCode refuses
// exactly that on exactly those grounds ("now() rather than a Go time.Time, so the app
// clock and the DB clock cannot disagree"), and a parameter that is only ever passed
// the same value the default already computes is a parameter that exists to be wrong.
// A maxAttempts parameter would make a caller hard-code a second copy of the number.
// IF A LATER CARD NEEDS A DELAYED ENQUEUE, IT ADDS AN OVERLOAD THEN,
// WITH A REASON — RescheduleNotification is the in-tree precedent for a delay the
// caller has genuinely decided.
//
// THE ROW CARRIES NO RECIPIENT AND NO PROSE, which is 0009's section 2. `kind` is a
// plain string here and notify.Kind across the seam; see NotificationRow for why.
//
// THE FOREIGN KEY IS THE ONE FAILURE MODE A CALLER MUST HANDLE: a `user_id` with no
// `users` row is a 23505, reported as a wrapped error rather than as a status. That
// cannot arise through POST /v1/notifications, which resolves the owner from an
// authenticated device one statement earlier — but it CAN arise for a user deleted
// between the two, and answering it with the miss's 204 would be a lie about a row
// that was never written.
//
// THE ID IS RETURNED BECAUSE THE WORKER'S NEXT STATEMENT NEEDS IT, and no route
// exposes it: 202's body is `null` precisely because there is no representation worth
// returning for a row that is internal.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) EnqueueNotification(ctx context.Context, userID string, kind string) (id string, err error) {
	if p.pool == nil {
		return "", fmt.Errorf("store: enqueue notification: %w", ErrDisabled)
	}

	// The scan target is a string because the RETURNING is scanned through pgx's
	// text encoding of uuid, so a Go uuid type is never named here — the reason
	// 0009's section 1 gives for the column not being `gen_random_uuid()::text`.
	//
	// Neither value is logged or named in an error: userID is a uuid and not a
	// secret, but `kind` is one half of the only fact a caller might want to leak
	// about a human, and there is no reason for either to be in a journal line.
	err = p.pool.QueryRow(ctx, enqueueNotificationSQL, userID, kind).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("store: enqueue notification: %w", err)
	}
	return id, nil
}

// CompleteNotification marks one row sent and stamps it finalised.
//
// attempts is the count the CLAIM returned, and it is the fence: the statement's
// `AND attempts = $2` matches only while the row is still this worker's claim at
// this attempt count. A worker whose lease expired and whose row was reclaimed at
// a higher count writes zero rows, which is a stale-outcome no-op rather than an
// error — the row now belongs to the worker that reclaimed it.
//
// Zero rows affected means the row was not `sending` at this attempt count — a
// lease that expired and was re-claimed, a row already finalised, or an id that
// never existed — and it is NOT an error. That is claimSQL's zero-rows-is-the-signal
// mechanism and it is what makes a duplicate completion after a lease expiry a
// no-op rather than a clobber of a row another worker owns.
//
// The caller branches on nothing here: the row is terminal either way, and a caller
// that wants to know whether IT won the row should read the claim's own result rather
// than re-derive it from this statement's row count.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) CompleteNotification(ctx context.Context, id string, attempts int) error {
	if p.pool == nil {
		return fmt.Errorf("store: complete notification: %w", ErrDisabled)
	}

	// The row count is deliberately not read, for the reason RevokeOwnedDevice's own
	// body states: reading it would invite someone to turn "no rows" back into an
	// error, which would make a lease expiry look like a failure to a worker that did
	// the work.
	if _, err := p.pool.Exec(ctx, completeNotificationSQL, id, attempts); err != nil {
		return fmt.Errorf("store: complete notification %s: %w", id, err)
	}
	return nil
}

// ParkNotification marks one row dead and records why, as an error CLASS.
//
// Four causes reach this method and only one of them is "the provider-send budget ran
// out": a permanent provider verdict, a configuration fault, and a malformed message are
// the other three, and each of the last three parks without another provider send
// rather than at the cap — retry.go already refuses to retry ErrNotConfigured because
// "just delays the same answer", and a Slack webhook that says "revoked" will never
// succeed. WHICH CAUSE IT IS IS THE WORKER'S DECISION; this method is told and records
// it.
//
// THE ROW IS RETAINED, NOT DELETED, and the citation is River's 7-day
// DiscardedJobRetentionPeriod and Azure's "messages can then be removed from the DLQ
// and inspected". It is also durable PII in a tree that treats a recipient address as a
// secret, which is why PurgeNotifications exists and why the ADR names a retention with
// an owner rather than an unbounded table.
//
// Zero rows affected means the row was not `sending` at this attempt count, and it
// is not an error, for the reason CompleteNotification's doc gives. attempts is the
// claim fence: a late park from a worker whose row was reclaimed at a higher count
// matches zero rows and changes nothing.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) ParkNotification(ctx context.Context, id string, attempts int, errorClass string) error {
	if p.pool == nil {
		return fmt.Errorf("store: park notification: %w", ErrDisabled)
	}

	if _, err := p.pool.Exec(ctx, parkNotificationSQL, id, errorClass, attempts); err != nil {
		return fmt.Errorf("store: park notification %s: %w", id, err)
	}
	return nil
}

// PurgeNotifications deletes terminal rows finalised before `before` and returns how
// many it removed.
//
// THE RETENTION IS 14 DAYS, and the citation is AWS's guidance for a dead-letter
// queue — a tail LONGER than the source queue's, its worked example being 4 days of
// source against 14 of DLQ — against River's 7. Azure is explicit that unbounded
// accumulation is the failure mode and that "cleanup needs an owner and a retention
// policy"; the owner here is the existing background sweeper set, not an operator
// running a DELETE by hand.
//
// IT IS ALSO THE ONLY BOUND ON PARKED ROWS, and the reason is 0009's section 1:
// `user_id`'s ON DELETE CASCADE already removes a deleted user's queued rows, so what
// accumulates is the terminal rows of humans who still exist. Without this sweep that
// table grows forever, and every row in it is a record that a specific human was sent
// a specific kind of message.
//
// THE `before time.Time` PARAMETER IS THE CUTOFF AND IT IS USED, unlike
// DeleteExpiredPairingCodes' discarded `now` — the difference is what each is a
// parameter FOR. That one is a sweep timestamp the SQL has no reason to use (it
// compares against the database's own clock), while this one is the retention boundary
// and the retention is a policy the CALLER owns: binding it keeps the number in one
// place rather than in a literal inside a statement. The comparison itself is still
// against the STORED `finalized_at`, which the database wrote with its own clock.
//
// Unbounded rather than LIMITed, for the reason deleteExpiredPairingCodesSQL gives: a
// bounded sweep reports a number that stops changing however far behind the table
// falls.
//
// The count is a report, not a signal: a purge that removed nothing is a success.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) PurgeNotifications(ctx context.Context, before time.Time) (int, error) {
	if p.pool == nil {
		return 0, fmt.Errorf("store: purge notifications: %w", ErrDisabled)
	}

	tag, err := p.pool.Exec(ctx, purgeNotificationsSQL, before)
	if err != nil {
		return 0, fmt.Errorf("store: purge notifications: %w", err)
	}
	return int(tag.RowsAffected()), nil
}
