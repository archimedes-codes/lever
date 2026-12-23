package notify

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

// The queue's PASS: Queue, NewQueue and DrainOne.
//
// IT IS A FILE OF ITS OWN AND NOT AN APPEND TO THE QUEUE FILES, and the reason
// is the one AGENTS.md gives for splitting: queue_policy.go holds the POLICY —
// the constants, the row and outcome vocabulary, the Cause and QueueDecision
// sets, QueueNext, fullJitter and classOf — while queue_classify.go holds the
// CLASSIFICATION helpers and queue.go keeps the seams and the sentinel. The loop
// is a different subject with its own six rules. Growing queue_policy.go past
// 800 lines to hold the loop as well would have put a second file's worth of
// reading into the policy file, and the split is part of the change rather than
// a follow-up card.
//
// THE DIVISION OF LABOUR, restated because it is the one thing a reader of this file
// needs: internal/notify owns the POLICY (queue_policy.go), the CLASSIFICATION
// (queue_classify.go), and the PASS (this file), and cmd/lever owns the GOROUTINE —
// the ticker, the interval from
// LEVER_NOTIFY_QUEUE_INTERVAL, the join and the bounded final drain. ARCHITECTURE.md
// says this package does not own "when", and DrainOne owns only how long ONE pass
// works, never when the next one starts.
//
// THERE IS NO Run AND THAT IS THE FIX FOR A SECOND LOOP THAT SHIPPED NOWHERE. An
// earlier version of this file carried `func (q *Queue) Run(ctx) error`, a loop that
// called DrainOne and slept QueueLease/6 between empty passes, and NOTHING IN THE TREE
// CALLED IT: cmd/lever's runNotifyQueue ticks and calls DrainOne directly. Two loops
// for one queue, one of which was dead code with three tests, and the tests were
// pinning a contract no production path had. Run is deleted rather than wired, and the
// properties its tests proved are re-expressed against the loop that actually ships:
//
//   - "the loop stops on a missing table" -> cmd/lever's
//     TestRunNotifyQueueTreatsAMissingTableAsDisabled and
//     TestRunBackgroundSweepersTreatsAMissingTableAsDisabled;
//   - "a pass that failed is logged and the loop keeps going" -> the same file's
//     TestRunNotifyQueueReturnsCtxErrOnCancellation plus
//     TestDrainOneStoreErrorEndsThePassWithoutParking;
//   - "it returns ctx.Err() when the context is done" -> DrainOne's per-row ctx check
//     and runNotifyQueue's own return.

// Queue delivers queued notifications: it claims a batch, resolves each row's
// address, sends it through inner, and records the outcome on the row.
//
// THE SEAM IS DRAWN HERE AND IN cmd/lever, and the line is deliberate: internal/notify
// owns the POLICY and the PASS, and cmd/lever owns the GOROUTINE that runs it — the
// ticker, the join, and the bounded final drain — plus the wiring that makes it exist.
// ARCHITECTURE.md says this package does not own "when", and a Queue that exposes
// DrainOne owns how long one pass works rather than when the next one starts. The
// batch limit is a field rather than a parameter for the same reason the other knobs
// are: nothing reads it as a decision input.
//
// THE OWNER FLIPPED THE DUPLICATE DECISION, and this type is where that shows. A
// failure after the first byte leaves the process is RETRIED rather than dropped, so
// the honest claim is at-least-once to the channel with a duplicate window on a worker
// crash — and the mitigation is QueueLease rather than a rule. None of the three
// channels offers an idempotency key: Discord's nonce is a Create-Message field rather
// than a webhook field, Pushover's timestamp is display-only, and Slack has neither.
type Queue struct {
	store   QueueStore
	address QueueAddress
	prose   QueueProse
	inner   Notifier
	logger  *slog.Logger
	// channels are the DEPLOYMENT channels the queue fans out over, in the
	// fixed order ChannelConfig.Channels returned them. They are stored rather
	// than only wrapped in inner's Fanout so deliver can append the per-user
	// channels the resolver returns for the row's owner.
	channels []Notifier
	// resolver is the optional per-user channel resolver. nil means the
	// deployment has no per-user channel wiring (no database, no master key,
	// or a hand-built queue in a test); deliver then sends over the deployment
	// channels alone.
	resolver QueueChannelResolver
	// sleep is the pause the queue takes before a retry, and it is a field so a
	// test can make the waits free and assert on how many happened instead of
	// waiting for them — retry.go's sleep/sleepForTests pair is the precedent.
	sleep QueueSleep
	// batch is how many rows one claim takes; zero means QueueBatchLimit.
	batch int
	// max is the PROVIDER-SEND budget; zero means QueueMaxAttempts. It caps
	// send_attempts, never the claim counter attempts — a row claimed many
	// times with send_attempts still zero has spent no provider budget.
	max int
}

// NewQueue returns a queue that works through the four seams it is given.
//
// inner is the notifier the rows are delivered through, and it is an INTERFACE rather
// than a concrete channel: the queue compiles with no Fanout present, and the
// composition root decides what it is handed. A nil inner, store, address or prose is
// a programming error and fails on the first pass rather than at construction, because
// this package does not panic.
//
// NewQueue builds a queue with NO per-user resolver: delivery goes over the
// notifier inner alone. cmd/lever's buildNotifyQueue uses NewQueueWithResolver
// instead, which also carries the deployment channel set and the resolver.
//
// The four knobs are NOT parameters. retry.go's stated ground applies exactly — nothing
// reads them as a decision input, so a LEVER_ variable would cost a dozen edits to buy
// a knob no operator turns — and the batch and the budget are the two constants beside
// this type's doc.
func NewQueue(store QueueStore, address QueueAddress, prose QueueProse, inner Notifier, logger *slog.Logger) *Queue {
	return newQueue(store, address, prose, nil, nil, logger, inner)
}

// NewQueueWithResolver returns a queue that resolves per-user channels at
// delivery time, on top of the deployment channels.
//
// channels is the DEPLOYMENT channel set — the same slice buildNotifyChannels
// returns and buildNotifier's fan-out was built over. deliver appends the
// resolver's per-user channels AFTER these, so the fan-out order is
// deployment-first, per-user-second, and any one acceptance still completes
// the row (fanout.go's rule 3).
//
// resolver may be a real nil: a queue built with a nil resolver delivers over
// the deployment channels alone, which is the no-database and the keyless
// deployment's answer. A typed-nil resolver is a programming error the
// composition root avoids by passing a real nil.
//
// The body is shared with NewQueue through newQueue; the two constructors
// differ only in which fields they fill.
func NewQueueWithResolver(store QueueStore, address QueueAddress, prose QueueProse, channels []Notifier, resolver QueueChannelResolver, logger *slog.Logger) *Queue {
	inner := NewFanout(logger, channels...)
	return newQueue(store, address, prose, channels, resolver, logger, inner)
}

// newQueue is the ONE constructor both NewQueue and NewQueueWithResolver call.
// It defaults the logger, the sleep, the batch and the budget, and stores
// whatever channel set and resolver the caller passed.
func newQueue(store QueueStore, address QueueAddress, prose QueueProse, channels []Notifier, resolver QueueChannelResolver, logger *slog.Logger, inner Notifier) *Queue {
	if logger == nil {
		logger = slog.Default()
	}
	return &Queue{
		store:    store,
		address:  address,
		prose:    prose,
		inner:    inner,
		channels: channels,
		resolver: resolver,
		logger:   logger,
		sleep:    sleepCtx,
		batch:    QueueBatchLimit,
		max:      QueueMaxAttempts,
	}
}

// DrainOne performs ONE claim-and-deliver pass and reports how many rows it worked
// on. cmd/lever's runNotifyQueue calls it once per tick — it is the whole of the
// queue's looping, there being no Run to call — and a test calls it directly, which
// is why it is exported rather than a closure.
//
// EVERY RULE IN IT IS LOAD-BEARING, and the six are numbered here so a test can name
// the one it is proving:
//
//  1. The claim returns []any, and each element is asserted to a QueueRow. A
//     failure of that assertion is a STORE error rather than a row error, because the
//     element is not this queue's shape and parking a row for it would be parking a
//     bug. Zero rows is a NORMAL answer, not an error — it is the common case on an
//     idle deployment.
//  2. Each row is worked in the order claimed: an invalid Kind parks with class
//     "validate", an address miss parks with class "config", and only a row that has
//     both is sent.
//  3. Success completes the row.
//  4. Failure builds a QueueOutcome and asks QueueNext, which either reschedules the
//     row AND SLEEPS through the wait — the sleep is what makes Retry-After mean "not
//     before" rather than "log a number nobody acts on" — or parks it and logs one
//     ERROR line carrying the kind, the user id, the attempt count and the class, and
//     NO address and NO error text.
//  5. After the batch the dead rows older than QueueDeadLetterRetention are purged.
//     This is the call site for the retention, and the reason it lives here rather than
//     in a sixth sweeper: the worker already holds the store, and a separate sweeper
//     would be a fifth AND a sixth goroutine to join.
//  6. A store error is not a row error. A failure from the claim or the purge ends the
//     pass and is RETURNED; a failure from the completion, the reschedule or the park
//     is logged and the row is left for the lease to expire rather than parked because
//     the database blinked.
//
// THE DISTINCTION INSIDE RULE 6 IS DELIBERATE, and it is worth stating because the
// two halves look alike. The claim and the purge failed BEFORE or AFTER any row was
// touched, so their error says nothing about any row and returning it is the honest
// answer: the caller logs it and keeps going. The completion, the reschedule and the park
// failed WHILE a row was being worked, and returning their error would end the pass
// mid-batch — abandoning the rows behind it — for a fact that belongs to one row
// whose lease is about to expire anyway. So those three are logged and the batch
// continues, and no row is ever parked because the database blinked.
func (q *Queue) DrainOne(ctx context.Context) (int, error) {
	claimed, err := q.store.ClaimNotifications(ctx, q.batch, QueueLease)
	if err != nil {
		if missingTable(err) {
			return 0, fmt.Errorf("notify: queue: claim: %w", ErrQueueTableMissing)
		}
		return 0, fmt.Errorf("notify: queue: claim: %w", err)
	}

	worked := 0
	for _, element := range claimed {
		if err := ctx.Err(); err != nil {
			// The worker is shutting down with rows still claimed. Their leases expire
			// and the next pass re-claims them, which is the at-least-once behaviour
			// rather than a loss: nothing is parked and nothing is completed.
			return worked, err
		}
		row, ok := element.(QueueRow)
		if !ok {
			// Rule 1's second half: the element is not this queue's shape. Parking it
			// would be parking a bug, so the pass ends and the store error is reported.
			return worked, fmt.Errorf("notify: queue: a claimed row is not a QueueRow (got %T)", element)
		}
		worked++
		// THE CAP CHECK IS HERE, IMMEDIATELY AFTER THE CLAIM, and before address
		// resolution or any send. It reads the durable PROVIDER budget —
		// send_attempts — never the claim counter. A row whose provider budget is
		// already spent parks with class "attempts_exhausted" without resolving an
		// address or touching a channel. A row claimed many times with
		// send_attempts still zero has spent no provider budget at all and is
		// delivered: repeated claims are the fence's business, not the budget's.
		// THE BOUNDARY IS `>=`, NOT THE ORIGINAL `attempts > max`: the old counter
		// counted CLAIMS, so a row at attempts == max had often been sent fewer
		// times than that and deserved one final send. send_attempts counts
		// authorized provider sends, so a row claimed at send_attempts == max has
		// spent its whole budget — QueueMaxAttempts sends, first send included —
		// and parks here without another send. The final send is the max-th one,
		// claimed at send_attempts == max-1 (below the cap): its outcome decides,
		// because deliver passes the post-send count to QueueNext, whose rule 8
		// parks a failure at that count with the provider's cause and lets a
		// success complete. A row reclaimed at send_attempts == max — the eighth
		// send's outcome write never landed, or a crash after the authorization —
		// is parked rather than sent a ninth time: the budget is spent, and when
		// the eighth send was accepted but its completion write failed, another
		// send would duplicate a notification the user already received. The
		// claim SQL does NOT exclude capped rows; this single check covers every
		// way a row arrives with a spent budget.
		if row.SendAttempts >= q.max {
			q.park(ctx, row, "attempts_exhausted")
			continue
		}
		q.deliver(ctx, row)
	}

	purged, err := q.store.PurgeNotifications(ctx, time.Now().Add(-QueueDeadLetterRetention))
	if err != nil {
		return worked, fmt.Errorf("notify: queue: purge: %w", err)
	}
	if purged > 0 {
		q.logger.Debug("notify: queue purged dead rows past their retention",
			"purged", purged, "retention", QueueDeadLetterRetention.String())
	}
	return worked, nil
}

// deliver works one row and records the outcome. It returns nothing because every
// answer it has is a store call, and per rule 5 a failure of the completion, the
// reschedule or the park is logged rather than returned: the row's lease expires and
// the next pass re-claims it, so ending the batch would abandon the rows behind it
// for a fact that belongs to one row.
//
// BEFORE THE SEND, deliver refreshes the row's lease through
// RefreshNotificationLease — AFTER address and per-user channel resolution, and
// immediately before prose construction and the send. The claim leases a whole
// BATCH for one QueueLease, but the rows are worked SEQUENTIALLY and a retry pause
// can outlast the lease — so a row late in the batch could be reclaimed by another
// worker while this one is still working it. Worse, the per-user channel resolver
// does credential reads and decryption, which can itself outlast the lease: a
// refresh that ran BEFORE the resolver would have seen a fresh claim, and this
// worker would then send into a row another worker reclaimed in the meantime. The
// refresh therefore runs LAST, with no resolver work between it and the send:
// false means the claim was lost and the row is skipped WITHOUT sending, and an
// error means the store could not answer, which is logged by type and leaves the
// row for lease recovery. No transaction is held across the network send — the
// refresh is its own committed statement, exactly like the claim.
func (q *Queue) deliver(ctx context.Context, row QueueRow) {
	kind := Kind(row.Kind)
	if !kind.Valid() {
		// The row is unsendable and will never become sendable: the kind is written
		// at enqueue time and nothing revises it. park takes the CLASS STRING, so the
		// Cause is converted here rather than cast — string(CauseValidate) would be
		// "2", not the "validate" the class column carries.
		q.park(ctx, row, classOf(CauseValidate))
		return
	}

	address, found, err := q.address.NotifyAddress(ctx, row.UserID)
	if err != nil {
		// A confirmed pre-send infrastructure failure: the address lookup could
		// not answer. The original error keeps its existing ERROR-level line —
		// the error's TYPE and fixed row metadata, never its text — and the row
		// is rescheduled through infrastructure recovery rather than left for
		// unbounded lease recovery. There is no infrastructure cap and no
		// infrastructure terminal state: repeated resolver/store outages never
		// park a row and never consume the provider budget.
		q.logger.Error("notify: queue could not resolve a recipient",
			"kind", string(kind), "user_id", row.UserID, "attempts", row.Attempts, "error", fmt.Sprintf("%T", err))
		q.recoverInfrastructure(ctx, row)
		return
	}
	if !found {
		// No address is the same permanent fact as no credential, and NotifyAddress's
		// three miss causes are deliberately one answer — so there is nothing else to
		// record and the class is "config". Converted from the Cause for the same
		// reason the invalid-kind arm above is.
		q.park(ctx, row, classOf(CauseConfig))
		return
	}

	// THE CHANNEL RESOLUTION, before the lease refresh and before the send.
	// The deployment channels come first, the user's own channels after — the
	// fixed order fan-out.go's rule 1 promises. A resolver error is a STORE
	// failure, not a row failure: it is logged by type and the row is left for
	// lease recovery, exactly like a refresh error. Broken credentials never
	// reach the queue — the adapter skips them and returns only the channels
	// it could build.
	inner := q.inner
	if q.resolver != nil {
		userChannels, resolveErr := q.resolver.ChannelsForUser(ctx, row.UserID)
		if resolveErr != nil {
			// A per-user resolver error is a confirmed pre-send infrastructure
			// failure: credential reads and decryption could not answer. The
			// original line keeps its type-only form, and the row goes through
			// infrastructure recovery. No deployment-only fallback is added —
			// the combined fan-out does not run when the resolver fails.
			q.logger.Error("notify: queue could not resolve per-user channels",
				"kind", string(kind), "user_id", row.UserID, "attempts", row.Attempts, "error", fmt.Sprintf("%T", resolveErr))
			q.recoverInfrastructure(ctx, row)
			return
		}
		// One Fanout over the deployment channels followed by the user's
		// channels. Any one acceptance still completes the row (fanout.go's
		// rule 3), and an empty combined set still parks through the
		// all-disabled arm.
		channels := make([]Notifier, 0, len(q.channels)+len(userChannels))
		channels = append(channels, q.channels...)
		channels = append(channels, userChannels...)
		inner = NewFanout(q.logger, channels...)
	}

	// THE LEASE REFRESH, immediately before the send — and AFTER the channel
	// resolution above, because the resolver does credential reads and decryption
	// that can outlast the lease. false means the claim was lost — the row was
	// reclaimed at a higher attempt count or is no longer `sending` — and the row
	// is skipped without sending and WITHOUT any infrastructure accounting: a
	// lost claim is a fact about the row, not a store failure. An error is a
	// confirmed pre-send infrastructure failure and goes through infrastructure
	// recovery. No resolver work runs between this refresh and the send below.
	fresh, refreshErr := q.store.RefreshNotificationLease(ctx, row.ID, row.Attempts, QueueLease)
	if refreshErr != nil {
		q.logger.Error("notify: queue could not refresh a row's lease",
			"kind", string(kind), "user_id", row.UserID, "attempts", row.Attempts, "error", fmt.Sprintf("%T", refreshErr))
		q.recoverInfrastructure(ctx, row)
		return
	}
	if !fresh {
		// The claim was lost: another worker reclaimed the row, or it reached a
		// terminal state. Skipping is the at-least-once answer — the row is the
		// other worker's now, and sending would duplicate into it.
		q.logger.Debug("notify: queue skipped a row whose claim was lost",
			"kind", string(kind), "user_id", row.UserID, "attempts", row.Attempts)
		return
	}

	// An EMPTY combined fan-out is a deterministic channel_off outcome, not a
	// provider attempt. Park it after the lease refresh has confirmed this worker
	// still owns the claim, but BEFORE MarkSendAttempted: an empty fan-out calls no
	// provider, so authorizing a send would incorrectly consume send_attempts.
	if fanout, ok := inner.(*Fanout); ok && fanout.empty() {
		q.park(ctx, row, classOf(CauseChannelDisabled))
		return
	}

	// THE SEND AUTHORIZATION, fenced by the claim and immediately before the
	// send. MarkSendAttempted increments send_attempts only while the row is
	// still `sending` at this claim's attempts value; it is the provider
	// budget's one and only writer. (false, nil) means the claim was lost between
	// the refresh and the authorization — the row is skipped without sending and
	// without infrastructure accounting, exactly like a lost refresh. An error is
	// a confirmed pre-send infrastructure failure and goes through the same
	// recovery helper. Only after (true, nil) is the local row.SendAttempts copy
	// incremented: deliver receives its row by value, and provider policy must
	// see the same post-send count the database now holds. A process crash
	// between a successful mark and the send conservatively consumes one send
	// attempt — the unavoidable at-least-once window.
	authorized, markErr := q.store.MarkSendAttempted(ctx, row.ID, row.Attempts)
	if markErr != nil {
		q.logger.Error("notify: queue could not authorize a send",
			"kind", string(kind), "user_id", row.UserID, "attempts", row.Attempts, "error", fmt.Sprintf("%T", markErr))
		q.recoverInfrastructure(ctx, row)
		return
	}
	if !authorized {
		// The claim was lost between the refresh and the authorization. Skipping
		// is the at-least-once answer, and no infrastructure failure is recorded:
		// the reclaiming worker owns the row and its budget.
		q.logger.Debug("notify: queue skipped a row whose send authorization was lost",
			"kind", string(kind), "user_id", row.UserID, "attempts", row.Attempts)
		return
	}
	row.SendAttempts++

	subject, body := q.prose.Prose(kind)
	err = inner.Send(ctx, Message{To: address, Subject: subject, Body: body, Kind: kind})
	if err == nil {
		if completeErr := q.store.CompleteNotification(ctx, row.ID, row.Attempts); completeErr != nil {
			q.logger.Error("notify: queue could not complete a row",
				"kind", string(kind), "user_id", row.UserID, "attempts", row.Attempts, "error", fmt.Sprintf("%T", completeErr))
		}
		return
	}

	// The cause comes from the ERROR, never from its text: a channel that returned
	// ErrChannelDisabled set CauseChannelDisabled on the way out, and an error that
	// carries no cause at all is CauseTransport, which retries.
	outcome := outcomeFromError(err)
	// QueueNext's attempt argument is the durable PROVIDER count: the local
	// row.SendAttempts copy was incremented by the successful send authorization
	// above, so it is the same post-send count the database holds. Rule 8 parks
	// when that count reaches max — the eighth provider failure parks with its
	// provider cause, and a ninth claim never reaches Send.
	decision, notBefore, class := QueueNext(row.SendAttempts, q.max, outcome)
	if decision == QueuePark {
		q.park(ctx, row, class)
		return
	}
	if rescheduleErr := q.store.RescheduleNotification(ctx, row.ID, row.Attempts, time.Now().Add(notBefore), class); rescheduleErr != nil {
		q.logger.Error("notify: queue could not reschedule a row",
			"kind", string(kind), "user_id", row.UserID, "attempts", row.Attempts, "error", fmt.Sprintf("%T", rescheduleErr))
		return
	}
	// The sleep is the second half of Retry-After's meaning. A 65 s wait occupies this
	// worker for 65 s, which is why the batch is one worker and one in-flight send per
	// channel: the rate limit and the queue become the same mechanism.
	if sleepErr := q.pause(ctx, notBefore); sleepErr != nil {
		q.logger.Error("notify: queue stopped pausing between attempts",
			"kind", string(kind), "user_id", row.UserID, "attempts", row.Attempts, "error", fmt.Sprintf("%T", sleepErr))
	}
}

// recoverInfrastructure routes a CONFIRMED PRE-SEND INFRASTRUCTURE FAILURE
// through the nonterminal recovery path. It is called for exactly four errors:
// the address lookup, the per-user resolver, the lease refresh, and the send
// authorization. Each is a store or credential read that could not answer
// before any provider send happened, and none of them may park a row or consume
// the provider budget. The caller has already logged the original error's
// existing ERROR-level line (type-only, fixed row metadata); this helper adds
// a second type-only line only when the reschedule write itself fails.
//
// THE FIVE RULES, each load-bearing:
//
//  1. nextInfra is row.InfraAttempts + 1 — the durable infrastructure count
//     this failure adds to. There is no cap: a row does not park because
//     infrastructure retries accumulated.
//  2. notBefore is a full-jitter backoff over nextInfra, reusing the existing
//     QueueBackoffBase and QueueBackoffCap — no new knob. The backoff is carried
//     by not_before on the row; the worker does NOT sleep inside deliver
//     (Spec Decision 4), it continues with other rows.
//  3. RescheduleInfrastructure is fenced by the claim's attempts, so a stale
//     worker's late write is a no-op rather than a clobber of the reclaiming
//     worker's row. The fixed class is "infrastructure" — the single operator
//     vocabulary for pending infrastructure retries.
//  4. If the reschedule write fails, a SECOND type-only ERROR line is emitted,
//     mirroring the provider-reschedule failure. The original line is never
//     replaced, and neither line ever carries raw error text.
//  5. This helper never calls park, never increments send_attempts, never
//     returns a terminal outcome, and never pauses.
func (q *Queue) recoverInfrastructure(ctx context.Context, row QueueRow) {
	nextInfra := row.InfraAttempts + 1
	notBefore := time.Now().Add(maxDuration(fullJitter(QueueBackoffBase, nextInfra), 0))
	if err := q.store.RescheduleInfrastructure(ctx, row.ID, row.Attempts, notBefore, nextInfra, "infrastructure"); err != nil {
		// The write failed: the row is left for lease recovery, exactly like a
		// failed provider reschedule. The line carries the error's TYPE and fixed
		// row metadata — never its text — and the original failure's line above
		// it is not replaced or suppressed.
		q.logger.Error("notify: queue could not reschedule infrastructure",
			"kind", row.Kind, "user_id", row.UserID, "attempts", row.Attempts,
			"infra_attempts", nextInfra, "error", fmt.Sprintf("%T", err))
	}
}

// park dead-letters one row and logs the ONE line that describes it.
//
// THE LINE CARRIES THE KIND, THE USER ID, THE THREE COUNTERS (attempts,
// send_attempts, infra_attempts) AND THE CLASS, AND NO ADDRESS AND NO ERROR
// TEXT. Both omissions are the same decision seen from two sides: a retained
// dead row is durable PII in a tree that already flags recipient addresses in
// logs as a problem, and url.Error.Error() embeds the full request URL — which
// for Discord and Slack IS the token. The counters are the operator's
// vocabulary per ADR 0018 decision 5: attempts is the claim fence, send_attempts
// is the provider budget, infra_attempts is the pre-send infrastructure count.
func (q *Queue) park(ctx context.Context, row QueueRow, class string) {
	if err := q.store.ParkNotification(ctx, row.ID, row.Attempts, class); err != nil {
		q.logger.Error("notify: queue could not park a row",
			"kind", row.Kind, "user_id", row.UserID, "attempts", row.Attempts, "error", fmt.Sprintf("%T", err))
		return
	}
	q.logger.Error("notify: queue parked a row",
		"kind", row.Kind, "user_id", row.UserID, "attempts", row.Attempts,
		"send_attempts", row.SendAttempts, "infra_attempts", row.InfraAttempts, "class", class)
}

// pause is the queue's wait, and it is a method rather than a free function so a
// test can replace it per Queue. The nil guard is for a Queue built as a zero value
// rather than through NewQueue: production never sees it, and this package does not
// panic.
func (q *Queue) pause(ctx context.Context, d time.Duration) error {
	if q.sleep == nil {
		return sleepCtx(ctx, d)
	}
	return q.sleep(ctx, d)
}
