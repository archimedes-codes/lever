package notify

import (
	"math/rand/v2"
	"time"
)

// The queue's POLICY: the constants, the row and outcome vocabulary, the
// Cause and QueueDecision sets, QueueNext's eight rules, fullJitter, classOf
// and maxDuration. queue_policy.go holds the POLICY; queue.go keeps the seams
// and the sentinel, and queue_classify.go keeps the classification helpers —
// one subject per file.

// The queue's policy constants, and the reason they are constants rather than
// LEVER_ variables is retry.go's own: nothing reads any of them as a decision
// input, so a knob would cost a dozen edits to buy a setting no operator turns.
//
// THE ATTEMPT CAP IS THE BUDGET, and that is a decision rather than an absence.
// Google SRE ch. 21 and the AWS SDK both bound retry volume as a fraction of
// request volume with a token bucket; at single-digit notifications per hour that
// buys state, a sweeper and a test surface to bound a load that cannot occur. The
// per-row cap is the same thing SQS's maxReceiveCount is.
const (
	// QueueMaxAttempts is the total provider-send budget per row, first send
	// included. It matches the notification_queue.max_attempts column default,
	// and the column is the one the SQL reads. It is compared against the
	// durable send_attempts counter, never against the claim counter: attempts
	// increments on every claim and is the stale-worker fence alone.
	QueueMaxAttempts = 8
	// QueueBackoffBase is the base of the FULL-JITTER ramp, not of a linear one.
	// It is 30 s rather than retry.go's 500 ms because the waits it has to cover
	// are the vendors' own: Slack's documented 429 example is 30 s and Discord's
	// is 65 s, each longer than the synchronous path's whole 2.25 s budget.
	QueueBackoffBase = 30 * time.Second
	// QueueBackoffCap is the ceiling of the ramp: min(QueueBackoffCap,
	// QueueBackoffBase*2^(attempt-1)). The exponent is attempt-1, the same one
	// fullJitter uses in queue_policy.go, so a row's first failure waits at most
	// the base.
	QueueBackoffCap = 15 * time.Minute
	// QueueLease is how long a claimed row is excluded from other claims, and the
	// number is 180 s rather than 120 s because the arithmetic below is the one that
	// actually holds.
	//
	// THE ARITHMETIC, worked rather than asserted. One row's delivery is ONE FAN-OUT
	// SEND, and the fan-out is SEQUENTIAL over every configured channel (fanout.go's
	// rule 1), so the worst case is the SUM of the channels, not the max of them:
	//
	//   email, wrapped in NewRetry(NewEmail(…), RetryAttempts, RetryBackoff):
	//     one Email.Send is defaultDialTimeout (10 s) for the TCP connect PLUS
	//     sendTimeout (10 s) for the SMTP conversation — and the conversation
	//     deadline is computed AFTER the dial, so the two do not overlap and one
	//     Send is 20 s, not 10 s;
	//     RetryAttempts is 3, so three sends, plus the decorator's two pauses at
	//     their documented worst case (750 ms and 1.5 s) = 2.25 s;
	//     3×20 s + 2.25 s = 62.25 s for the email channel ALONE.
	//   Discord, Slack, Pushover: QueueHTTPTimeout (10 s) each, bounding the whole
	//     exchange — dial, TLS, request, response headers and body read — so six
	//     sequential webhook sends are 6×10 s = 60 s (the deployment channel plus
	//     the per-user channels Task 4 adds, at the final maximum fan-out).
	//   TOTAL: 62.25 s + 60 s = 122.25 s.
	//
	// 180 s CLEARS 122.25 s by 57.75 s — more than a fifth of the worst case, left
	//   for scheduler delay, a DNS resolution outside the dial bound and the store
	//   round trips on either side of the send. It is not a round number chosen for
	//   comfort: it is the smallest multiple of 30 s that clears the sum with that
	//   margin, and TestQueueLeaseClearsTheTrueWorstCase recomputes the sum from the
	//   constants it is made of rather than restating either number.
	//
	// WHAT THE LEASE COSTS WHEN IT IS WRONG IN THE OTHER DIRECTION, and why 180 s
	// rather than 10 minutes: a row whose worker DIES waits for the lease before the
	// claim's expired-lease arm reclaims it (claimNotificationsSQL's second predicate
	// arm), so a long lease is a long window in which a crashed row is unavailable.
	// 180 s is three minutes of unavailability against a duplicate send, and the owner
	// took duplicates on deliberately (Spec Decision 2) while a lost notification is
	// not recoverable at all.
	//
	// AND THE ARITHMETIC IS PINNED, by TestQueueLeaseClearsTheTrueWorstCase, which
	// recomputes the sum from the constants it is made of rather than restating 180 s
	// — so a change to RetryAttempts, sendTimeout or QueueHTTPTimeout fails the test
	// that justifies the lease rather than silently invalidating it.
	QueueLease = 180 * time.Second
	// QueueHTTPTimeout bounds one channel POST's whole lifetime. It is declared
	// here rather than in http.go because it is part of the queue's delivery
	// budget rather than of any one channel's, and because it matches email.go's
	// sendTimeout: both are the bound one outbound send is allowed to take.
	QueueHTTPTimeout = 10 * time.Second
	// QueueDeadLetterRetention is how long a parked row is kept before the sweep
	// purges it. Two weeks is AWS's SQS guidance — a DLQ's retention longer than
	// its source queue's, four days there against fourteen here — and River's
	// JobCleaner is the in-industry precedent at seven days.
	QueueDeadLetterRetention = 14 * 24 * time.Hour
	// QueueBatchLimit is how many rows one claim takes. It is the batch, not a
	// worker count: one worker and one in-flight send per channel is the shape
	// the three vendors' rate limits ask for, and honouring Retry-After by
	// sleeping inside the batch makes the rate limit and the queue the same
	// mechanism.
	QueueBatchLimit = 20
)

// QueueRow is one claimed row as DrainOne sees it. It carries NO address: the
// address is resolved at delivery through QueueAddress, because a plaintext `to`
// column would void the at-rest property for one column — a pg_dump, a snapshot,
// a WAL archive or a replica would yield every human's email address — and
// because an address that changes between enqueue and delivery should be
// re-resolved rather than frozen.
//
// IT IS A VIEW, NOT A WIRE TYPE. QueueStore.ClaimNotifications returns []any (see
// that interface's own doc for why it cannot return a typed slice without
// importing internal/store), so DrainOne converts each element with a single type
// assertion to THIS type and treats a failure as a store error rather than a row
// error. store.NotificationRow's six fields are identical to these six, in this
// order, and that is checked once at the wiring site rather than by the compiler.
// The two durable counters sit between the claim fence and the row's identity
// fields' successors: Attempts is the claim/stale-worker fence, SendAttempts is
// the provider budget, and InfraAttempts is the pre-send infrastructure count —
// three counters with three separate jobs, none of which may stand in for another.
type QueueRow struct {
	ID     string
	UserID string
	Kind   string
	// Attempts is POST-increment: the claim's RETURNING reads the updated row, so
	// the first claim reports 1, not 0. It remains the stale-worker fence and is
	// not the provider retry budget.
	Attempts int
	// SendAttempts is the durable provider-send count used by provider policy.
	SendAttempts int
	// InfraAttempts is the durable pre-send infrastructure retry count.
	InfraAttempts int
}

// QueueOutcome is one attempt's failure, ALREADY CLASSIFIED. QueueNext does not
// infer it from a boolean: the transport writes it (httpclassify.go's
// classifyTransport) or the channel writes it before the transport is reached
// (classifySentinel). The earlier draft ordered seven rules over two booleans and
// the ordering was the bug — ErrNotConfigured and a Validate() failure both
// arrive with Transient=false, Permanent=false, which fell through to a catch-all
// and retried the two failures the rules existed to park.
type QueueOutcome struct {
	// Err may be nil on the pre-transport arms. Its TEXT is never read by
	// QueueNext, by class, or by a log line: for Discord and Slack the request
	// URL is the credential, so a failure's text is a credential, and Spec
	// Decision 8 strips it.
	Err error
	// Cause is which class the failure belongs to. Never inferred from a boolean
	// pair, and never from the error's text.
	Cause Cause
	// RetryAfter is the wait the response named, and 0 when it named none. It is
	// a FLOOR over the jitter rather than a replacement for it.
	RetryAfter time.Duration
}

// Cause is the dead-letter / retry vocabulary: a fixed set, and classOf() maps it
// to the string recorded on the row. CauseTransport is deliberately LAST, because
// it is the catch-all.
type Cause int

// The THIRTEEN causes. The order is load-bearing in one place only —
// CauseTransport is the catch-all and QueueNext's default arm — and the first
// three are the ones that park on attempt 1.
const (
	CauseUnknown Cause = iota
	// CauseConfig is ErrNotConfigured: this notifier cannot deliver anything.
	CauseConfig
	// CauseValidate is a Message.Validate() rejection, which is deterministic.
	CauseValidate
	// CauseChannelDisabled is ErrChannelDisabled: this ONE channel is off.
	CauseChannelDisabled
	CauseHTTP4xx
	CauseHTTP429
	CauseHTTP5xx
	CauseTimeout
	CauseDNS
	CauseRefused
	CauseTLS
	CauseRedirect
	// CauseTransport is the catch-all, and it MUST be the last arm: an error the
	// transport could not classify is RETRIED, because the owner chose
	// at-least-once over zero-duplicates and this is where the ambiguous window
	// lives.
	CauseTransport
)

// QueueDecision is what the queue does with one failed attempt.
type QueueDecision int

const (
	// QueueRetry means reschedule the row and pause until its next attempt.
	QueueRetry QueueDecision = iota
	// QueuePark means dead-letter it: no further attempt, and the retention sweep
	// eventually purges it.
	QueuePark
)

// QueueNext decides the fate of one failed attempt. Pure: it sleeps nothing,
// touches nothing but its arguments, and its answer is a function of (attempt,
// outcome) alone.
//
// THE ATTEMPT ARGUMENT IS THE DURABLE PROVIDER-SEND COUNT, not the claim
// counter. deliver passes the row's post-send send_attempts — the value the
// successful MarkSendAttempted authorization just wrote to the database — so
// rule 8's budget check and every backoff ramp read the provider budget, and
// the monotonically increasing attempts column remains exclusively the
// stale-worker fence.
//
// IT IS A TOTAL FUNCTION OVER Cause AND THE ORDERING IS THE DESIGN. The earlier
// draft ordered seven rules over two booleans, and the ordering was the bug: two
// failures that meant "park" fell through to a catch-all that retried them, and
// two rules computed the same thing so one was dead. This one checks the budget
// ONCE, before the dispatch, and then dispatches on the cause exactly once with
// no fall-through:
//
//	#  cause                                        decision   notBefore
//	1  CauseConfig                                  park, now  0
//	2  CauseValidate                                park, now  0
//	3  CauseChannelDisabled                         park, now  0
//	4  CauseHTTP429, wait named or not              retry      max(jitter, RetryAfter)
//	5  CauseHTTP5xx, Timeout, DNS, Refused, TLS     retry      max(jitter, RetryAfter)
//	6  CauseHTTP4xx (not 429), CauseRedirect        park, now  0
//	7  CauseTransport, CauseUnknown                 retry      max(jitter, RetryAfter)
//	8  ANY cause when attempt >= max                park       0
//
// Rule 8 is the override and it is a single check BEFORE the dispatch, so a
// permanent failure on the last attempt parks for the same reason a transient one
// does and there is no second arm left to disagree with the first.
//
// THE PARK/RETRY DISPATCH BELOW RULE 8 IS causeDecision's, SHARED WITH THE
// FAN-OUT. causeDecision classifies each Cause as permanent (park) or retryable
// (retry) with no attempt and no backoff; QueueNext consults it after the cap
// check, and fanout.go's all-failed aggregation consults it to decide whether a
// mixed fan-out retries at all. The two therefore cannot disagree about whether
// a cause is permanent or transient. The backoff arms below keep their own waits
// and class strings; only the decision is shared.
//
// Rules 1-3 and 6 park on ATTEMPT 1 rather than at max, which is retry.go's own
// rule ("re-attempting it three times just delays the same answer") applied to a
// queue: a Slack webhook that says "revoked" will never succeed. Rule 7 is the
// flip — an unclassifiable error is RETRIED — and it is where the ambiguous window
// the queue relocates rather than closes lives.
//
// THE TABLE WAS NINE ROWS AND IS EIGHT, because the row that went was unreachable.
// CauseRetryAfter existed for "a verdict that named a wait without naming a status
// the table already covers", and NO code ever produced it: a 503 carrying
// Retry-After is CauseHTTP5xx with the wait carried along on the outcome, and a
// provider-level rate-limit body arrives as a 429, which is CauseHTTP429. The wait
// is honoured through rule 4's floor either way — that is what RetryAfter on the
// OUTCOME is for — so removing the cause removes a dead arm and no behaviour.
// The numbering above is the new one and the rule numbers quoted elsewhere in this
// package have been renumbered to match, so a comment citing "rule 6" means the row
// this file's rule 6 and not the one that used to sit there.
func QueueNext(attempt int, max int, out QueueOutcome) (decision QueueDecision, notBefore time.Duration, class string) {
	if attempt >= max {
		// Rule 8, ahead of everything: the budget is spent, so the row parks — and
		// its class still says why the DELIVERY failed rather than that the budget
		// ran out, because that is the fact an operator can act on.
		return QueuePark, 0, classOf(out.Cause)
	}

	// THE DISPATCH IS causeDecision's, not this switch's: the retryability of a
	// cause is ONE classification shared with the fan-out's all-failed
	// aggregation, so a cause the fan-out calls retryable is one QueueNext
	// retries. The backoff arms below keep their own waits and class strings;
	// only the park/retry decision is shared.
	if causeDecision(out.Cause) == QueuePark {
		// Rules 1-3 and 6: a permanent configuration fact or a verdict about
		// THIS request. There is nothing to wait for, so the delay is zero
		// rather than the jitter.
		return QueuePark, 0, classOf(out.Cause)
	}

	switch out.Cause {
	case CauseHTTP429:
		// Rule 4. A 429 that named no wait still retries, on the jitter alone —
		// the rate limit is transient whether or not the vendor was polite about
		// how long it lasts — and the wait, when one arrived, is a FLOOR over the
		// jitter rather than a replacement for it.
		return QueueRetry, maxDuration(fullJitter(QueueBackoffBase, attempt), out.RetryAfter), classOf(out.Cause)
	case CauseHTTP5xx, CauseTimeout, CauseDNS, CauseRefused, CauseTLS:
		// Rule 5: the transport failed and nothing about the message is wrong.
		// A 5xx that carried a Retry-After has it recorded on the outcome, and a
		// channel's own minimum (Pushover's five seconds after a 5xx or no-reply)
		// rides there too. The wait is a FLOOR over the jitter for EVERY
		// retryable arm, not only rule 4's 429: dropping it would retry inside
		// the vendor's own named wait.
		return QueueRetry, maxDuration(fullJitter(QueueBackoffBase, attempt), out.RetryAfter), classOf(out.Cause)
	case CauseTransport, CauseUnknown:
		// Rule 7, the at-least-once flip: an error the transport could not
		// classify is retried, and the mitigation for the duplicate is the lease
		// rather than a rule. A wait that DID arrive on the outcome is still a
		// floor over the jitter, for the same reason rule 5 honours it.
		return QueueRetry, maxDuration(fullJitter(QueueBackoffBase, attempt), out.RetryAfter), classOf(out.Cause)
	default:
		// Unreachable for the thirteen causes above, and it is here so an added
		// Cause cannot silently fall out of the switch. It RETRIES rather than
		// parks: an unrecognised cause is an unrecognised failure, and an
		// unrecognised failure is what rule 7 exists for. A wait on the outcome
		// is honoured as a floor here too.
		return QueueRetry, maxDuration(fullJitter(QueueBackoffBase, attempt), out.RetryAfter), classOf(out.Cause)
	}
}

// causeDecision is the shared retryability classification of one Cause: which
// causes QueueNext parks and which it retries, independent of the attempt-cap
// override (rule 8) and of the backoff arithmetic. QueueNext and the fan-out's
// all-failed aggregation both read this one function, so the two can never
// disagree about whether a cause is permanent or transient.
//
// THE LIST IS THE SAME ONE QueueNext's switch already dispatches on, and it is
// deliberately a total function over Cause: an unrecognised value RETRIES,
// because an unrecognised failure is what rule 7 exists for and a newly added
// Cause must not silently become a park. The default arm below is what makes
// that true rather than a comment about it.
func causeDecision(cause Cause) QueueDecision {
	switch cause {
	case CauseConfig, CauseValidate, CauseChannelDisabled, CauseHTTP4xx, CauseRedirect:
		// Rules 1-3 and 6: a permanent configuration fact or a verdict about
		// THIS request. Nothing about it changes on a re-attempt, so the row
		// parks on attempt 1 rather than spending the budget on the same
		// answer eight times.
		return QueuePark
	default:
		// Rules 4, 5 and 7, plus any Cause this build does not know: the
		// failure is transient or unclassifiable, and an unclassifiable failure
		// is retried under the at-least-once contract.
		return QueueRetry
	}
}

// fullJitter returns a random pause in [0, min(cap, base*2^(attempt-1))] — FULL
// jitter, not equal jitter, and the choice is AWS's rather than lever's:
// Exponential Backoff And Jitter concludes that Full Jitter beats Equal Jitter,
// which "does slightly more work than 'Full Jitter', and takes much longer".
//
// THE EXPONENT IS attempt-1, so a row's FIRST failure waits at most
// QueueBackoffBase and not twice it. QueueBackoffCap's own doc names the same
// exponent, and the two would drift apart silently if only one of them said so.
//
// IT IS NOT retry.go's backoffFor, AND IT MUST NOT BE REUSED OR "FIXED". That
// function is a LINEAR ramp (base * attempt) with up to half as much jitter, it
// is correct for a synchronous notifier whose whole budget is 2.25 s of pausing,
// and it is pinned numerically by retry_timing_test.go. A queue has no handler,
// so the linear ramp is the wrong shape. Two files, two policies.
//
// rand.Int64N is math/rand/v2's, the same call retry.go already makes: a backoff
// library would be lever's fifth direct dependency, and a fifth direct dependency
// is a board decision rather than an implementation one.
//
// WHY base IS A PARAMETER WHEN EVERY CALLER PASSES QueueBackoffBase TODAY. The
// plan fixes the signature as fullJitter(base, attempt) and the doc above states
// the formula in terms of base, so the parameter is the formula's own spelling
// rather than a knob: dropping it would make min(cap, base*2^(attempt-1))
// unspellable and would hard-code the queue's ONE policy into the function that
// computes every policy's wait. unparam is right that no second caller exists
// yet, and the answer is not to inline it — it is that the ramp is a POLICY
// (queue_policy.go's constants are the policy) and the function is its arithmetic, and
// the arithmetic stays spelled as the policy states it. The guard below is the
// same honesty the plan's formula carries: a base of zero or less is not a
// pause, it is a mistake, and it returns 0 rather than a negative duration.
func fullJitter(base time.Duration, attempt int) time.Duration {
	if base <= 0 {
		return 0
	}
	// A row whose attempts column is still its default reports attempt 0. Clamping
	// to 1 rather than shifting by a negative count is the whole point of the
	// guard: an unsigned shift by a huge count is a huge wait, and a queue that
	// asked for one would hold the worker for a year over one bad row.
	if attempt < 1 {
		attempt = 1
	}
	grown := QueueBackoffCap
	if shift := uint(attempt - 1); shift < 32 {
		if scaled := base * time.Duration(int64(1)<<shift); scaled > 0 && scaled < grown {
			grown = scaled
		}
	}
	if grown <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(grown)))
}

// classOf maps a Cause to the string recorded on the row's error class.
//
// IT NEVER CONSULTS out.Err's TEXT (Spec Decision 8), which is a structural
// property of this signature as much as a rule: the error it would be tempted to
// read has been deliberately stripped, because url.Error.Error() embeds the full
// request URL and for Discord and Slack that URL path IS the token.
//
// The catch-all is LAST and covers both CauseTransport and any Cause value this
// build does not know, so a parked row never carries an empty class.
//
// It is named classOf rather than class because QueueNext's third return value is
// itself called class, and a function and a named return of the same spelling make
// every call in that body a call of a string.
func classOf(cause Cause) string {
	switch cause {
	case CauseConfig:
		return "config"
	case CauseValidate:
		return "validate"
	case CauseChannelDisabled:
		return "channel_off"
	case CauseHTTP4xx:
		return "http_4xx"
	case CauseHTTP429:
		return "http_429"
	case CauseHTTP5xx:
		return "http_5xx"
	case CauseTimeout:
		return "timeout"
	case CauseDNS:
		return "dns"
	case CauseRefused:
		return "refused"
	case CauseTLS:
		return "tls"
	case CauseRedirect:
		return "redirect"
	case CauseTransport, CauseUnknown:
		return "transport"
	default:
		return "transport"
	}
}

// maxDuration returns the larger of a and b. There is no exported helper for it,
// and the comparison is the whole of a Retry-After floor: the vendors' waits are
// longer than the jitter they arrive with, so max(jitter, RetryAfter) is what
// makes a 65 s wait mean 65 s.
func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}
