package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// Fanout delivers ONE message to every configured channel and succeeds if ANY of
// them did.
//
// FAN-OUT TO EVERY ENABLED CHANNEL IS THE DEFAULT EVERY SURVEYED PRODUCT SHIPS
// (GitHub, Alertmanager, PagerDuty, Home Assistant, n8n, ntfy), and per-kind routing
// exists only where there are MANY kinds — none of the six has two, and at two kinds
// a routing matrix is a boolean per channel. A routing tree with matchers,
// inheritance and `continue` would be schema for a query lever cannot express with
// one two-valued label, and every product that has one has users who author the
// routing logic; lever's users do not author YAML for a control plane.
//
// THE ONE CONFIGURATION THIS SHAPE HAS IS ABSENCE. There is no per-(human, channel)
// column and no kind matrix: a channel is on when its credential is set and off when
// it is not, and channelconfig.go's Channels() OMITS an off channel rather than
// building a notifier that would refuse it. ErrChannelDisabled still reaches Send
// — a test constructs a channel directly, and a future channel may be off for a
// reason the credential check does not cover — so the arm below is load-bearing
// rather than defensive.
type Fanout struct {
	// channels is the fixed order Channels() returned. It is never mutated after
	// construction, which is what makes Send safe for concurrent use without a lock:
	// notifier.go:84-86 requires it of every implementation, and one worker plus one
	// request goroutine can call Send at the same time.
	channels []Notifier
	// logger records the per-channel failures. It is never nil: NewFanout defaults it.
	logger *slog.Logger
}

// NewFanout returns a fan-out over the given channels, in the order given.
//
// An EMPTY set is not a construction failure and not a panic: it is the deployment
// with no channel configured, and Send answers the all-disabled arm for it rather
// than pretending a message was delivered. A nil logger falls back to
// slog.Default(), the same default queue_loop.go's NewQueue takes.
func NewFanout(logger *slog.Logger, channels ...Notifier) *Fanout {
	if logger == nil {
		logger = slog.Default()
	}
	return &Fanout{channels: channels, logger: logger}
}

// empty reports whether the fan-out has no channels to call. The queue uses this
// to park an empty combined fan-out without authorizing a provider send.
func (f *Fanout) empty() bool {
	return len(f.channels) == 0
}

// fanoutErr carries the cause the queue reads, and it exists because fmt.Errorf's
// %w wraps an error but does NOT implement QueueOutcome() QueueOutcome — so an error
// built with a bare %w would fail the assertion in outcomeFromError and degrade to
// CauseTransport, which RETRIES. That is exactly the bug QueueNext's rule 3 exists to
// prevent: a row whose every channel is switched off has nothing to wait for, and
// re-attempting it eight times would spend the whole budget on a permanent fact.
//
// THE WRAPPED ERROR IS AN EXPLICIT NAMED FIELD AND NOT AN EMBEDDMENT, and the reason
// is a Go detail that cost a test round to find: a struct that embeds an INTERFACE
// gets the interface's METHOD SET, so `fanoutErr` promoted error.Error and DID satisfy
// error — and `errors.As(err, &carrier)` on an error whose dynamic type is an error
// VALUE reports true for any interface target, because the dynamic type IS an error.
// So a bare embedding compiles, looks right, and silently makes outcomeFromError read
// CauseTransport off an error that meant to carry CauseChannelDisabled. With the field
// named there is no promotion, the error interface is satisfied by the method below,
// and Unwrap is what makes errors.Is work — the same two-method shape
// httpclassify.go's channelError uses, for the same reason.
type fanoutErr struct {
	// err is the wrapped error. errors.Is and errors.As both traverse it.
	err error
}

// QueueOutcome implements outcomeCarrier, which is the whole reason this type is not
// a fmt.Errorf. CauseChannelDisabled is QueueNext rule 3: park on attempt 1.
func (e fanoutErr) QueueOutcome() QueueOutcome {
	return QueueOutcome{Err: e.err, Cause: CauseChannelDisabled}
}

// Error implements the error interface, delegating to the wrapped error so the text a
// caller sees is the wrapped one and nothing is added to it.
func (e fanoutErr) Error() string { return e.err.Error() }

// Unwrap exposes the wrapped error, which is what makes errors.Is(…, ErrChannelDisabled)
// work through the carrier rather than only through QueueOutcome().
func (e fanoutErr) Unwrap() error { return e.err }

// Send returns nil when at least one channel ACCEPTED the message.
//
// THE FOUR RULES, each one a named test in fanout_test.go:
//
//  1. EVERY channel is called, SEQUENTIALLY, in a fixed order. One worker with one
//     in-flight send per channel is both simpler and safer than a worker pool, and
//     honouring Retry-After by sleeping inside the batch makes the vendor's rate
//     limit and the queue the SAME mechanism. A pool would need a per-channel limiter
//     to buy what the queue's lease already buys.
//  2. ErrChannelDisabled from a channel SKIPS it and does not fail the send.
//  3. AT LEAST ONE ACCEPTANCE IS SUCCESS. A Discord 429 next to a delivered Slack
//     message is a delivered notification: the row is `sent`, and the research's own
//     conclusion is that the rate limit and the queue become one mechanism rather
//     than two systems that have to agree.
//  4. Two error arms, and they differ on %w — see fanoutErr above and the arm's own
//     comment for the second one.
//
// NO TRANSACTION IS HELD ACROSS A SEND. The claim committed before DrainOne handed
// this method the row, so a slow channel pins nothing: store.go's MaxConns of 10
// against a 10 s send would otherwise make a held claim a pinned connection per
// notification.
//
// IT IS SAFE FOR CONCURRENT USE, on notifier.go's stated ground, and the reason is
// structural rather than a mutex: channels is read and never written after
// construction, and no field on this type is mutable.
func (f *Fanout) Send(ctx context.Context, msg Message) error {
	// Validate ONCE, HERE, rather than letting every channel refuse it. Every channel
	// already runs msg.Validate() first, so the check is not new — but a fan-out
	// returning "every channel failed" for a malformed message would hide the one
	// failure that is the CALLER's, and CauseValidate parks on attempt 1 rather than
	// spending the budget on eight re-attempts of a message that cannot be sent.
	if err := msg.Validate(); err != nil {
		// The validation failure carries its Cause on the error, never inferred
		// from its text: a bare error would degrade to CauseTransport in
		// outcomeFromError and the queue would RETRY a deterministic failure.
		return &validateOutcomeErr{err: err}
	}
	if f.logger == nil {
		f.logger = slog.Default()
	}

	enabled := 0
	delivered := 0
	// worst is the most severe per-channel cause seen so far, and it is CauseUnknown
	// (the least severe) until a channel fails. It is the PERMANENT-ONLY fallback:
	// when every enabled channel failed permanently, the all-failed arm carries it,
	// for the reason that arm's comment gives. worstWait is the maximum RetryAfter
	// among the failed channels IN THE SELECTED CAUSE'S SEVERITY GROUP.
	//
	// The retryable accumulators are SEPARATE from worst/worstWait because the
	// approved mixed rule is not "most severe wins": when every enabled channel
	// fails and AT LEAST ONE failed retryably under QueueNext (causeDecision), the
	// aggregate carries the most severe RETRYABLE cause and the maximum RetryAfter
	// within that severity — a transient 503 beside a permanent 401 must RETRY, not
	// park. transient/transientWait/hasTransient track exactly that group;
	// hasTransient is set unconditionally on the first retryable failure, including
	// an unrecognised severity-zero cause, because an unclassifiable failure is what
	// QueueNext rule 7 retries.
	worst := CauseUnknown
	var worstWait time.Duration
	transient := CauseUnknown
	var transientWait time.Duration
	hasTransient := false
	for _, channel := range f.channels {
		err := channel.Send(ctx, msg)
		if err == nil {
			delivered++
			continue
		}
		// THE SENTINEL IS BRANCHED ON AND NEVER COMPARED BY TEXT, per AGENTS.md, and
		// the classification is read off the error rather than out of it: the queue's
		// own rule, and the reason a channel's error text may contain neither a URL nor
		// a host.
		if errors.Is(err, ErrChannelDisabled) {
			// Rule 2, and the skip is not counted as a failure: a channel that is off is
			// not a channel that failed, and counting it would put a deployment's own
			// configuration into an aggregate error that says "2 of 2 channels failed"
			// when nothing was ever attempted.
			f.logger.Debug("notify: fanout skipped a disabled channel", "error", err)
			continue
		}
		enabled++
		// The line carries the error's TYPE and none of its text, on
		// handlers_notifications.go's errLogNotifyFailed ground: for Discord and Slack
		// a failure's TEXT can carry the webhook URL, and that URL IS the credential.
		// The class is what an operator acts on, and it is already on the row.
		failed := outcomeFromError(err)
		failedSeverity := causeSeverity(failed.Cause)
		worstSeverity := causeSeverity(worst)
		if failedSeverity > worstSeverity {
			// A more severe cause replaces the aggregate's answer AND its wait:
			// the wait belongs to the cause the aggregate reports, so a 429's
			// wait is not carried alongside a 401's permanent verdict.
			worst = failed.Cause
			worstWait = failed.RetryAfter
		} else if failedSeverity == worstSeverity && failed.RetryAfter > worstWait {
			// Equal severity, including a different cause with the same severity:
			// the maximum wait in the selected cause's severity group is the floor
			// the queue must honour. The selected cause itself does not change.
			worstWait = failed.RetryAfter
		}
		// THE RETRYABLE GROUP, tracked separately from worst/worstWait. The first
		// retryable failure is assigned UNCONDITIONALLY — even an unrecognised
		// severity-zero cause, which causeSeverity would never let win — because
		// causeDecision is the shared retryability classification and it says this
		// failure retries. Subsequent retryable failures use causeSeverity's ordering
		// within the group, and the maximum RetryAfter within the selected severity;
		// the first cause keeps an equal-severity tie.
		if causeDecision(failed.Cause) == QueueRetry {
			if !hasTransient {
				transient = failed.Cause
				transientWait = failed.RetryAfter
				hasTransient = true
			} else {
				retryableSeverity := causeSeverity(transient)
				if failedSeverity > retryableSeverity {
					transient = failed.Cause
					transientWait = failed.RetryAfter
				} else if failedSeverity == retryableSeverity && failed.RetryAfter > transientWait {
					transientWait = failed.RetryAfter
				}
			}
		}
		f.logger.Error("notify: fanout: a channel failed",
			"error", fmt.Errorf("notify: %T", err), "cause", classOf(failed.Cause))
	}

	if delivered > 0 {
		// Rule 3. The failures above are REAL and are logged one per channel, but the
		// send as a whole succeeded: the human was reached, and a queue that rescheduled
		// this row would deliver it a second time to every channel that did answer.
		return nil
	}

	if enabled == 0 {
		// EVERY channel was DISABLED, which includes the case of no channels at all:
		// nothing was attempted, so there is nothing to wait for. Park rather than
		// retry — a credential nobody is going to set does not appear on the eighth
		// attempt.
		return fanoutErr{err: fmt.Errorf("notify: fanout: every channel is disabled: %w", ErrChannelDisabled)}
	}

	// SOME ENABLED, ALL FAILED.
	//
	// THE ARM CARRIES A CAUSE, AND THE ONE IT CARRIES DEPENDS ON WHETHER ANY
	// ENABLED CHANNEL FAILED RETRYABLY. When at least one did, the aggregate
	// carries the most severe RETRYABLE cause (transient/transientWait) and the
	// maximum RetryAfter within that severity: a transient 503 beside a permanent
	// 401 must RETRY, because the transient channel's failure is a fact a
	// re-attempt can change, and parking the row would discard it. Only when
	// EVERY failure is permanent does the existing most-severe aggregation
	// (worst/worstWait) apply, so an all-401 fan-out still parks on attempt 1.
	// This used to return a bare fmt.Errorf with no cause carrier, so
	// outcomeFromError's errors.As found no outcomeCarrier and fell through to
	// CauseTransport — and QueueNext rule 7 RETRIES an unclassifiable error. The
	// consequence was a permanent failure burning the whole retry budget: a row whose
	// every channel answered 401 (a revoked webhook, an expired token) was rescheduled
	// eight times, each time getting the same 401, before finally parking. The arm
	// DIRECTLY ABOVE this one carries CauseChannelDisabled through fanoutErr for
	// exactly this reason, and this file's own doc for fanoutErr names the trap.
	//
	// NO %W ANYWHERE IN IT, AND THE REASON IS Spec Decision 8 rather than a style
	// choice: a wrapped channel error's text may contain a URL path token, which for
	// Discord and Slack IS the credential, and this error travels up into a log line
	// and a parked row's class rather than into a response body. So the cause is
	// carried on the STRUCT and the error's text is never attached to it — the
	// channelError's own text is already stripped of the URL by classifyTransport,
	// but a fan-out cannot rely on that for a channel it does not know, and the rule
	// is that an aggregate error carries no channel error's text at all.
	//
	// THE RETRYABLE CAUSE IS THE RIGHT ONE TO CARRY WHEN ONE EXISTS, and "severe"
	// within that group is causeSeverity's ordering: a 429 outranks a 5xx, which
	// outranks an unclassifiable transport failure, and the first cause keeps an
	// equal-severity tie. A permanent verdict never outranks a retryable one in
	// this arm — that was the old bug, a permanent 401 parking a row whose sibling
	// channel had a transient failure the queue should have retried. The per-channel
	// causes were logged one per channel above, so "which channel and why" is still
	// greppable without putting a credential in an aggregate.
	//
	// WHOLE-FAN-OUT RETRIES MAY RETRY A PERMANENTLY FAILING CHANNEL. The aggregate
	// is one outcome for the row, not a per-channel retry decision: when the queue
	// reschedules, every enabled channel is called again, including one that failed
	// permanently last time. That is the accepted tradeoff of a combined fan-out
	// with no durable per-channel state — there is no per-channel retry bookkeeping
	// to consult, and adding any would be a schema change this arm does not make.
	//
	// NO //nolint IS NEEDED OR WARRANTED: errorlint flags %v/%s applied to an
	// error-typed value, and this format applies %d to two ints and a string built
	// from a Cause, so there is nothing for it to flag.
	cause, retryAfter := worst, worstWait
	if hasTransient {
		cause, retryAfter = transient, transientWait
	}
	return &fanoutAllFailedErr{
		enabled:    enabled,
		cause:      cause,
		retryAfter: retryAfter,
	}
}

// fanoutAllFailedErr is the aggregate the fan-out returns when every ENABLED channel
// failed, and it exists for one reason: a bare fmt.Errorf carries no Cause, so
// outcomeFromError degrades it to CauseTransport and QueueNext rule 7 RETRIES it. A
// row whose every channel answered 401 would then be rescheduled eight times, each
// time getting the same 401, before finally parking — the whole attempt budget spent
// on a permanent fact, which is the trap fanoutErr's own doc names and the reason the
// disabled arm above carries a cause at all.
//
// THE CAUSE IS A FIELD AND NOT A WRAPPED ERROR, and the distinction is Spec Decision 8
// rather than a style preference: a wrapped channel error's TEXT may contain a URL
// path token, which for Discord and Slack IS the credential, and this error travels
// into a log line and eventually into a parked row's class. So the aggregate carries
// the CLASS and the counts, and never a channel error's text — not even a stripped
// one, because a fan-out cannot promise every channel it is given strips its own.
type fanoutAllFailedErr struct {
	// enabled is how many channels were attempted, which is the number in the text.
	enabled int
	// cause is the cause the queue dispatches on. When at least one enabled channel
	// failed retryably under causeDecision, it is the most severe RETRYABLE cause
	// seen (a transient failure beside a permanent one must retry); only an
	// all-permanent fan-out carries the most severe permanent cause.
	cause Cause
	// retryAfter is the MAXIMUM RetryAfter among the failed channels IN THIS
	// CAUSE'S SEVERITY GROUP. A fan-out used to drop every channel's wait, so a
	// 429's 65 s became a jitter-only retry inside the rate limit. The wait is
	// carried on the outcome, never in the error text, and QueueNext honours it
	// as a floor.
	retryAfter time.Duration
}

// Error implements the error interface. The text is built from two counts and a class
// string, so it cannot carry a URL, a host or a channel error's wording.
func (e *fanoutAllFailedErr) Error() string {
	return fmt.Sprintf("notify: fanout: %d of %d enabled channels failed (%s)",
		e.enabled, e.enabled, classOf(e.cause))
}

// QueueOutcome implements outcomeCarrier, which is the whole reason this type is not a
// fmt.Errorf. The Cause is the one the queue dispatches on: when every enabled channel
// failed permanently it is a permanent verdict and parks on attempt 1 under QueueNext
// rule 6; when at least one failed retryably it is the most severe retryable cause and
// retries under rules 4, 5 or 7. The RetryAfter is the maximum wait among the failed
// channels in this cause's severity group, preserved so the queue's floor honours the
// vendor's own wait rather than the jitter alone.
func (e *fanoutAllFailedErr) QueueOutcome() QueueOutcome {
	return QueueOutcome{Cause: e.cause, RetryAfter: e.retryAfter}
}

// validateOutcomeErr carries a Message.Validate() failure with its Cause, so the
// queue PARKS on attempt 1 under QueueNext rule 2 rather than degrading to
// CauseTransport and retrying a deterministic failure eight times. The cause is
// carried on the error, never inferred from its text.
//
// The shape mirrors fanoutErr: a NAMED field rather than an embedded interface,
// because an embedded error interface promotes Error and makes errors.As match
// any interface target — the trap fanoutErr's own doc names. Unwrap keeps the
// original validation error reachable through errors.Is/errors.As.
type validateOutcomeErr struct {
	err error
}

// QueueOutcome implements outcomeCarrier with CauseValidate.
func (e *validateOutcomeErr) QueueOutcome() QueueOutcome {
	return QueueOutcome{Err: e.err, Cause: CauseValidate}
}

// Error implements the error interface, delegating to the wrapped validation
// error so the text a caller sees is the validator's own and nothing is added.
func (e *validateOutcomeErr) Error() string { return e.err.Error() }

// Unwrap exposes the wrapped validation error.
func (e *validateOutcomeErr) Unwrap() error { return e.err }

// causeSeverity orders the causes by how permanent they are, LARGEST FIRST, and it is
// the ordering the fan-out's all-failed arm aggregates on WITHIN ONE RETRYABILITY
// GROUP: the permanent-only fallback group (worst/worstWait) and the retryable group
// (transient/transientWait) each pick their most severe cause by this ordering. It is
// NOT the mixed selection rule itself — the mixed rule first asks causeDecision
// whether a failure retries at all, and only then orders within the retryable group,
// so a permanent verdict never outranks a retryable one across the two groups.
//
// THE ORDERING IS THE ONE QueueNext ALREADY USES, read as a number rather than
// restated: rules 1-3 and 6 park (permanent), rules 4, 5 and 7 retry (transient), and
// the catch-all is the least informative of the transient set because it is the one
// that says nothing was learned. A cause this build does not know is severity 0, so
// an unrecognised one never outranks a recognised one — but causeDecision still
// assigns it to the retryable group unconditionally, because an unrecognised failure
// retries under rule 7.
//
// IT IS A SEVERITY RATHER THAN A BOOLEAN because the fan-out has to pick ONE answer
// out of several, and "is it permanent" would make a 429 and a 503 indistinguishable
// — both retry, but a 429 that named a wait is a more specific fact than a 5xx and
// the aggregate should carry the specific one.
func causeSeverity(cause Cause) int {
	switch cause {
	case CauseConfig, CauseValidate, CauseChannelDisabled, CauseHTTP4xx, CauseRedirect:
		// QueueNext rules 1-3 and 6: these park on attempt 1, so nothing about the
		// failure can change on a re-attempt.
		return 5
	case CauseHTTP429:
		// Rule 4: transient, and it carries the vendor's own wait, which is the most
		// specific transient fact there is.
		return 4
	case CauseHTTP5xx, CauseTimeout, CauseDNS, CauseRefused, CauseTLS:
		// Rule 5: the transport failed and nothing about the message is wrong.
		return 3
	case CauseTransport:
		// Rule 7: retried, but no verdict was read, so it is the least informative
		// answer of the three and it must not outrank one that was.
		return 2
	case CauseUnknown:
		return 1
	default:
		// A Cause this build does not know. QueueNext's default arm retries it, so it
		// is grouped with the catch-all and never outranks a recognised cause.
		return 0
	}
}
