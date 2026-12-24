package notify

import (
	"context"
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
	paced := make([]PacedChannel, len(f.channels))
	for i, ch := range f.channels {
		paced[i] = PacedChannel{Notifier: ch}
	}
	_, err := sendPaced(ctx, f.logger, paced, msg)
	return err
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
