package notify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/textproto"
	"syscall"
	"time"
)

// Retry re-attempts a send the transport reports as transient, and gives up on
// everything else on the first failure.
//
// It exists as a DECORATOR over Notifier rather than as logic inside Email.Send
// for four reasons, three of them the repo's own words: notifier.go says "a
// later card that adds retries or a queue will WRAP THIS INTERFACE rather than
// change it"; ARCHITECTURE.md puts "who decides to notify, or when" outside the
// package; retry is not channel-shaped (a Discord notifier and an SMTP notifier
// fail differently, and only the transport knows which); and a decorator holds
// no state and no timing, so it is concurrency-safe for free. Email.Send owns
// the deadline and the protocol; this owns the policy.
//
// WHAT COUNTS AS TRANSIENT, and why each row says no:
//
//   - A 4xx SMTP reply IS retried, at any stage of the dialogue: RFC 3463 §3
//     names 4.X.X "Persistent Transient Failure … sending in the future may be
//     successful", and RFC 5321 §4.2 says to interpret the FIRST DIGIT only.
//   - A 5xx reply is NOT: RFC 3463 §3 names it a permanent failure, "not likely
//     to be resolved by resending the message in the current form".
//   - A dial failure IS retried — refused, no route to host, dial timeout.
//   - A mid-dialogue connection error IS retried: io.EOF, ECONNRESET, broken
//     pipe. RFC 5321 §3.8 says to treat a connection failure "as if a 451
//     response had been received".
//   - A timeout IS retried: net.Error.Timeout(), a socket deadline expiring,
//     or the caller's context deadline passing.
//   - ErrNotConfigured is NOT: it is a configuration fault, pinned by
//     TestEmailNotConfigured as meaning "this channel is off", and re-attempting
//     it three times just delays the same answer.
//   - A Message.Validate() failure is NOT: it is deterministic. Send already
//     checks the message first, so a caller bug cannot be mistaken for a bad
//     relay — but Retry checks it too, because a decorator must not pass a
//     malformed message to a transport on the strength of the inner one having
//     checked it.
//   - An AUTH failure is NOT: a wrong password fails every attempt, and a
//     535 arrives as a 5xx, which the rule above already refuses.
//   - AND TERMINAL, EXPLICITLY: ANY failure at or after DATA was accepted. The
//     relay may already hold the message, and the stdlib cannot tell a lost
//     verdict from a queued one — dataCloser.Close discards the DotWriter's
//     Close, which is the flush that would have reported a failed body write,
//     so a body that never reached the relay can be reported as accepted. The
//     owner's decision is zero duplicates over slightly more reliability.
//
// THE io.EOF QUESTION, DECIDED RATHER THAN LEFT TO HAPPEN. net/smtp's hello()
// falls back from EHLO to HELO on ANY error, not only on the 502 that means
// "EHLO is not implemented", so a relay that rejects lever's EHLO on policy
// surfaces as a bare io.EOF with no code and no message — and the rule above
// would retry it, which retries a permanent policy block. The underlying Go
// behaviour is golang/go#56125 (open). The decision is TO RETRY BARE io.EOF:
// RFC 5321 §3.8 is the better-cited rule, a 3-attempt budget bounds the cost of
// being wrong, and the alternative — not retrying a connection that died
// mid-dialogue — would drop mail on the far more common case of a relay that
// simply hung up. The cost is recorded rather than hidden: a policy rejection at
// EHLO costs three sends and two re-attempts behind up to 2.25 s of pausing
// before the failure is reported.
//
// ## Addendum — a second policy exists, and this file's is unchanged
//
// The owner reversed the zero-duplicates decision for QUEUED delivery: a failure
// after the first byte leaves the process is now retried, and the mitigation for the
// duplicate is the claim's lease rather than a rule. That reversal lives in queue_policy.go,
// and it is a DIFFERENT POLICY rather than an edit to this one, for the reasons this
// doc already gives: a handler budget of 2.25 s of pausing against a queue that has
// no handler and has to cover the vendors' own documented waits — Slack's 30 s and
// Discord's 65 s, each longer than this file's entire budget.
//
// So the shapes differ on purpose. THIS file is a LINEAR ramp (backoffFor: the base
// grown by the re-attempt number, plus up to half as much jitter), three attempts,
// and terminal at DATA; it is pinned numerically by retry_timing_test.go. The queue
// is FULL jitter — random(0, min(cap, base*2^(attempt-1))) — with eight attempts and
// no terminal stage, because a queue has no DATA stage to be terminal at. Two files,
// two policies; neither is a "fix" for the other, and backoffFor must not be reused
// by the queue or "corrected" to match it.
//
// THE OTHER DIRECTION IS ALSO TRUE AND WORTH STATING: retryable() below is
// SMTP-shaped, and it is right that it is. It branches on *textproto.Error, io.EOF,
// net.ErrClosed and three syscall errnos, so an HTTP status error falls through
// every arm and reaches `errors.Is(err, net.ErrClosed)` — an HTTP channel's failure
// is therefore NOT retried here, and the queue classifies those instead
// (httpclassify.go). That is not a defect in this file; it is the boundary the two
// policies draw. The sentence in this doc's opening — "retry is not channel-shaped
// (a Discord notifier and an SMTP notifier fail differently)" — is the principle
// that survives while the implementation stays SMTP-shaped on purpose.
type Retry struct {
	inner Notifier
	// attempts is the total number of sends, the first one included: 3 means
	// the original plus two re-attempts.
	attempts int
	// backoff is the base of the pause before the FIRST re-attempt, grown linearly
	// in the re-attempt number (re-attempt k pauses k*backoff) and jittered by up
	// to half of it.
	backoff time.Duration
	// sleep is the pause function, so a test can make the waits free and
	// assert on how many of them happened instead of waiting for them.
	sleep func(ctx context.Context, d time.Duration) error
	// sleepForTests replaces sleep. It exists because a retry test that really
	// slept would spend a second per case proving a counting fact, and because a
	// test that cannot control the pause cannot assert the pause happened.
	// Production never touches it: NewRetry installs sleepCtx.
	sleepForTests func(ctx context.Context, d time.Duration) error
}

// The retry policy constants. They are EXPORTED, and the reason is that the
// composition root has to name the policy it installs: cmd/lever's buildNotifier
// is the only place a Notifier is built for production, and a caller that wraps a
// transport should be able to say what budget it gave it — including in the boot
// log, where an operator can see how much retrying lever will do before reporting
// a failure.
//
// They live beside their use rather than in configuration for the reason
// handlers_settings.go gives for maxSettingsBytes: nothing reads them as a
// decision input, so a LEVER_ variable would cost a dozen edits to buy a knob no
// operator turns.
const (
	// RetryAttempts is the total send budget, first attempt included: 3 means
	// the original send plus two re-attempts.
	//
	// There is no RFC guidance for a synchronous notifier's budget — RFC 5321
	// §4.5.4.1's numbers are MTA-scale and §2.1 does not consider lever's shape
	// "fully-capable" — so this is a judgement: enough to survive a relay that
	// blinks, few enough that a handler is not held for a minute.
	RetryAttempts = 3
	// RetryBackoff is the base of the pause before the FIRST re-attempt, grown
	// linearly in the re-attempt number with up to half of it as jitter: with the
	// default budget the two pauses are 500–750 ms and 1000–1500 ms.
	//
	// It is far below the greylisting windows RFC 6647 §3 describes (a minute to
	// 24 hours), so a 3-attempt policy loses to a greylisting receiver BY DESIGN:
	// that is a stated limit of a synchronous notifier, not a defect to fix by
	// lengthening the budget.
	RetryBackoff = 500 * time.Millisecond
)

// NewRetry returns a notifier that re-attempts a transient failure up to
// attempts times in total, pausing RetryBackoff plus jitter before the FIRST
// re-attempt and doubling the base before each one after that.
//
// With the default budget of three attempts the pauses are therefore
// base+jitter and 2*base+jitter — 500 ms to 750 ms, then a second to 1.5 s — and
// the worst case is 2.25 s of pausing on top of three sends, which is inside any
// handler budget.
//
// The first re-attempt used to be immediate, which contradicted this doc and
// contradicted the decorator's own purpose: Send never calls backoffFor before
// the FIRST attempt, so a pause of zero for "attempt 1" spent one of the three
// attempts with no delay behind it, and a relay that blinks for less than one
// round trip is exactly the case the decorator exists for. The growth is now
// indexed off the RE-ATTEMPT number, so attempt 1's failure is followed by a real
// pause.
//
// attempts below 1 means one attempt and no retry, which is how a caller turns
// the decorator off without removing it. inner is used as given; a nil inner is
// a programming error and fails on the first send rather than at construction,
// because this package does not panic.
func NewRetry(inner Notifier, attempts int, backoff time.Duration) *Retry {
	if attempts < 1 {
		attempts = 1
	}
	return &Retry{
		inner:    inner,
		attempts: attempts,
		backoff:  backoff,
		sleep:    sleepCtx,
	}
}

// Inner returns the notifier this decorator wraps.
//
// It exists so a composition root can assert what it built without reaching into
// unexported fields, and so a future caller can reach past the policy when it
// genuinely needs the transport — a health probe that wants to know whether the
// relay is configured, for instance. It is NOT a licence to bypass the retry:
// Send is the only entry point that classifies, and calling Inner().Send
// directly gives up every rule on this type's doc.
func (r *Retry) Inner() Notifier {
	if r == nil {
		return nil
	}
	return r.inner
}

// Send delivers msg through the wrapped notifier, re-attempting a send the
// transport reports as transient and returning the last error when the budget
// is spent or the failure is not worth repeating.
//
// The returned error is the transport's, wrapped once with the attempt count so
// an operator can tell a first-attempt failure from one that was tried three
// times. It never carries an auth secret: the wrapped error is the transport's,
// and Email.Send keeps credentials out of its own errors.
func (r *Retry) Send(ctx context.Context, msg Message) error {
	if err := msg.Validate(); err != nil {
		// The validation failure carries its Cause on the error, never inferred
		// from its text: a bare error would degrade to CauseTransport in
		// outcomeFromError and a queued caller would RETRY a deterministic
		// failure instead of parking it on attempt 1.
		return &validateOutcomeErr{err: err}
	}

	var lastErr error
	for attempt := 1; attempt <= r.attempts; attempt++ {
		err := r.inner.Send(ctx, msg)
		if err == nil {
			return nil
		}
		lastErr = err

		if !retryable(err) {
			return fmt.Errorf("notify: retry: send failed and is not retryable: %w", err)
		}
		if attempt == r.attempts {
			break
		}
		// A cancelled context stops the budget as well as the send: there is no
		// point pausing to try again when the caller has gone away.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("notify: retry: give up after %d attempt(s): %w", attempt, ctxErr)
		}
		if err := r.pause(ctx, backoffFor(r.backoff, attempt)); err != nil {
			return fmt.Errorf("notify: retry: give up after %d attempt(s): %w", attempt, err)
		}
	}

	return fmt.Errorf("notify: retry: send failed after %d attempt(s): %w", r.attempts, lastErr)
}

// pause waits between attempts, honouring the test seam when one is installed.
func (r *Retry) pause(ctx context.Context, d time.Duration) error {
	if r.sleepForTests != nil {
		return r.sleepForTests(ctx, d)
	}
	return r.sleep(ctx, d)
}

// retryable reports whether err is one of the failures re-attempting could fix.
//
// The order matters: the terminal cases are checked before the transient ones,
// because a 4xx at the DATA stage is transient by code and terminal by what the
// relay already holds, and only the first answer is the safe one.
//
// THE FIRST RULE IS THE STAGE, NOT THE ERROR'S SHAPE, and it is first for a
// reason this function took a review to find. A post-DATA failure arrives in
// three different shapes, because email.go wraps three different failures with
// the same errDataAccepted sentinel: client.Data() failing, which does carry a
// *textproto.Error; and w.Write and w.Close failing, which do NOT — they carry a
// *net.OpError over ECONNRESET or EPIPE, a bare io.EOF, an io.ErrUnexpectedEOF,
// a deadline expiry or net.ErrClosed. Checking the stage inside the
// errors.As(err, &protoErr) block therefore classified the terminal case only
// for the one shape that happens to carry a protocol error, and every other
// shape fell through to the bare-error rules below and was RETRIED: measured, a
// post-DATA io.EOF, timeout and net.ErrClosed each spent the whole three-
// attempt budget, which is exactly the duplicate delivery the owner refused.
// The stage check is now the first thing after ErrNotConfigured, so it holds
// for every shape and the errors.As block below is left with the pre-DATA case
// it can actually classify.
//
// AND THIS IS NOT A REWRITE OF THE io.EOF ROW IN THE TYPE'S DOC, WHICH IS NOT
// A DEAD RULE: retrying a bare io.EOF is still right BEFORE the DATA body was
// accepted, where RFC 5321 §3.8 wants a connection failure treated as a 451,
// and the two rules coexist rather than competing — the stage check only wins
// once the body has been handed over. A reader tempted to "simplify" either one
// away should read the type's doc first: one row decides what a dead connection
// costs before DATA, this one decides what it costs after.
func retryable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrNotConfigured) {
		// A configuration fault: the same answer three times is a slower way of
		// saying the same thing.
		return false
	}

	if dataAccepted(err) {
		// Terminal, and checked BEFORE the first-digit rule: ANY 4xx at or
		// after DATA is terminal, not only the 45x range. RFC 3463 §3 calls
		// a 421 a service-move and a 450 a mailbox-busy, and both are
		// retryable in principle — but the relay may hold the message by
		// then, and the stdlib cannot tell a lost verdict from a queued one,
		// so the owner's decision is zero duplicates. Gating this on the code
		// range instead of the stage would have let 421 and 450 through,
		// which is the bug this line replaces; and gating it on the ERROR TYPE
		// would have let every non-protocol shape through as well, which was
		// the second half of the same bug.
		return false
	}

	// From here the failure is pre-DATA, so a protocol error's first digit is
	// the whole answer and none of the shape-matching below can mean "the relay
	// may already hold it".
	var protoErr *textproto.Error
	if errors.As(err, &protoErr) {
		// RFC 3463 §3 and RFC 5321 §4.2: the first digit is the whole
		// classification. 4xx is transient, everything else — including 3xx,
		// which no SMTP reply to these commands should carry — is not.
		return protoErr.Code/100 == 4
	}

	// A cancelled caller context is not a transport failure and re-attempting it
	// would burn the budget on a caller that has gone away. context.Canceled is
	// deliberately not retried; context.DeadlineExceeded is, because that is a
	// timeout and a timeout is exactly what a re-attempt can fix. It arrives here
	// bare from the caller's own context and wrapped by Send when it expires
	// mid-dialogue, and errors.Is traverses the wrap chain either way, so ONE
	// check covers both — the second one this function used to carry was dead.
	if errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}

	// A connection that died mid-dialogue, and a timeout. io.EOF is what
	// net/smtp reports when a relay hangs up without a reply, and it carries no
	// code to classify — see the type's doc for the decision and its cost, and
	// retryable's own doc for why none of this applies once DATA was accepted.
	// net.ErrClosed is the same fact seen from the writing side once the socket
	// is already gone.
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	// A connection that was REFUSED is transient in the same sense a timeout is:
	// nothing about the message is wrong, and the relay may well be up on the
	// next attempt. net.OpError.Temporary() is deprecated and always reports
	// false on modern Go, so the errno is matched directly — measured: a refused
	// dial satisfies errors.Is(err, syscall.ECONNREFUSED) both bare and once
	// Send has wrapped it, and is NOT a net.Error with Timeout() true, so the
	// rule above does not already cover it.
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) {
		return true
	}

	return errors.Is(err, net.ErrClosed)
}

// dataAccepted reports whether the failure happened at or after the DATA stage,
// which is the line past which a re-attempt risks a duplicate.
//
// It is exact rather than a guess about a message prefix, because the prefix it
// would guess at is a string this package owns and could change while a
// transport's wording did not: Send wraps every stage in its own text, and
// retry.go is the only reader, so the two can drift apart silently. A sentinel
// on the wrapped error cannot drift, which is the whole reason it exists.
//
// Being exact also means being SHAPE-blind, which is the property retryable
// relies on: the sentinel is attached at all three post-DATA sites in
// email.go, and only one of those sites' failures happens to carry a
// *textproto.Error. A classifier that read the stage out of the error's TYPE
// would answer "retryable" for the other two.
func dataAccepted(err error) bool {
	return errors.Is(err, errDataAccepted)
}

// backoffFor returns the pause before the re-attempt that follows a failed
// attempt: the base grown by the RE-ATTEMPT's own number, plus jitter of up to
// half of it. Re-attempt 1 — the one after the first failure — therefore pauses
// base+jitter, and re-attempt 2 pauses 2*base+jitter.
//
// THE CALL SITE IS THE WHOLE REASON, and it is worth spelling out because the
// doc this replaced had it backwards. backoffFor is never called before the FIRST
// attempt: Send runs the attempt and only reaches the pause once there is a
// failure to pause over, guarded by `if attempt == r.attempts { break }`. So an
// argument of 1 means "the first RE-attempt", not "the first attempt", and the
// guard that used to return 0 for it spent one of three attempts with no delay
// behind it — a relay that blinks for less than one round trip survived by luck
// rather than by the budget, which is the opposite of what the decorator is for.
//
// A base of zero or an attempt below 1 still returns 0. Neither is reachable from
// Send with the defaults, and both are reachable from a caller that passes a
// zero backoff or a budget of one; sleepCtx keeps its own d <= 0 guard for that
// second case, so a zero here costs a wake-up rather than a wait.
//
// The jitter is what stops a fleet of lever instances whose sends failed
// together from re-attempting together. math/rand/v2 is the standard library's
// own; a backoff library would be lever's fifth direct dependency, and a fifth
// direct dependency is a board decision rather than an implementation one.
func backoffFor(base time.Duration, attempt int) time.Duration {
	if base <= 0 || attempt < 1 {
		return 0
	}
	grown := base * time.Duration(attempt)
	if grown <= 0 {
		return base
	}
	jitter := time.Duration(rand.Int64N(int64(grown) / 2))
	return grown + jitter
}

// sleepCtx waits for d, or returns as soon as ctx is done.
//
// The d <= 0 guard is NOT reachable from Send any more: with backoffFor growing
// off the re-attempt number, every pause it produces is at least base+jitter, and
// a caller-supplied base of zero is the only way to get a zero-length pause
// through. It stays as a guard for exactly that caller — a zero-duration
// time.NewTimer would still fire on the next scheduling tick, so returning early
// is both cheaper and the more honest answer — and it reports ctx.Err() rather
// than nil, which is what a caller that passed a done context wants to hear.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
