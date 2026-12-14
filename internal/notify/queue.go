package notify

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"time"
)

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
	// QueueMaxAttempts is the total attempt budget per row, first attempt
	// included. It matches the notification_queue.max_attempts column default,
	// and the column is the one the SQL reads.
	QueueMaxAttempts = 8
	// QueueBackoffBase is the base of the FULL-JITTER ramp, not of a linear one.
	// It is 30 s rather than retry.go's 500 ms because the waits it has to cover
	// are the vendors' own: Slack's documented 429 example is 30 s and Discord's
	// is 65 s, each longer than the synchronous path's whole 2.25 s budget.
	QueueBackoffBase = 30 * time.Second
	// QueueBackoffCap is the ceiling of the ramp: min(QueueBackoffCap,
	// QueueBackoffBase*2^(attempt-1)). The exponent is attempt-1, the same one
	// fullJitter uses, so a row's first failure waits at most the base.
	QueueBackoffCap = 15 * time.Minute
	// QueueLease is how long a claimed row is excluded from other claims, and the
	// number is 120 s rather than 60 s because the arithmetic below is the one that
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
	//     exchange — dial, TLS, request, response headers and body read — so
	//     3×10 s = 30 s.
	//   TOTAL: 92.25 s, against a lease of 60 s. The old doc's "a 10 s send deadline
	//   plus a 10 s dial cannot fire on a live sender" counted ONE email send and no
	//   retry decorator and no other channel, which is why the lease could expire
	//   under a sender that was still working — and a lease that expires under a live
	//   sender is a DUPLICATE generator, the exact cost River's warning names.
	//
	// 120 s CLEARS 92.25 s by 27.75 s — a fifth of the worst case, left for
	//   scheduler delay, a DNS resolution outside the dial bound and the store round
	//   trips on either side of the send. It is not a round number chosen for
	//   comfort: it is the smallest multiple of 30 s that clears the sum with that
	//   margin, and TestQueueLeaseClearsTheTrueWorstCase recomputes the sum from the
	//   constants it is made of rather than restating either number.
	//
	// WHAT THE LEASE COSTS WHEN IT IS WRONG IN THE OTHER DIRECTION, and why 120 s
	// rather than 10 minutes: a row whose worker DIES waits for the lease before the
	// claim's expired-lease arm reclaims it (claimNotificationsSQL's second predicate
	// arm), so a long lease is a long window in which a crashed row is unavailable.
	// 120 s is two minutes of unavailability against a duplicate send, and the owner
	// took duplicates on deliberately (Spec Decision 2) while a lost notification is
	// not recoverable at all.
	//
	// AND THE ARITHMETIC IS PINNED, by TestQueueLeaseClearsTheTrueWorstCase, which
	// recomputes the sum from the constants it is made of rather than restating 120 s
	// — so a change to RetryAttempts, sendTimeout or QueueHTTPTimeout fails the test
	// that justifies the lease rather than silently invalidating it.
	QueueLease = 120 * time.Second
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

// maxChannelResponseBytes bounds one channel's response read. It is 64 KiB
// against internal/oidc's 1 MiB for a discovery document because these endpoints
// answer with a short verdict — Slack's is the two bytes "ok" — and because the
// body is the one part of a channel response a logger must never touch: Pushover's
// error object echoes the offending parameter NAME, so a body that names a secret
// is a body that stays unread (httpclassify.go's and pushover.go's docs).
const maxChannelResponseBytes = 64 * 1024

// SQLSTATEUndefinedTable is the Postgres code for "relation does not exist", and for "relation does not exist", and
// it is the only thing the missing-table arm branches on.
//
// It is spelled here rather than taken from the driver's own error-code table so
// that internal/notify stays a package that imports nothing of ours AND nothing
// from the database driver: the five-character string is the wire's, it is
// stable, and a literal keeps the seam in QueueStore a type assertion rather than
// an import.
const SQLSTATEUndefinedTable = "42P01"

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
type QueueStore interface {
	ClaimNotifications(ctx context.Context, limit int, lease time.Duration) ([]any, error)
	CompleteNotification(ctx context.Context, id string) error
	RescheduleNotification(ctx context.Context, id string, notBefore time.Time, errorClass string) error
	ParkNotification(ctx context.Context, id string, errorClass string) error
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
// error. store.NotificationRow's four fields are identical to these four, in this
// order, and that is checked once at the wiring site rather than by the compiler.
type QueueRow struct {
	ID     string
	UserID string
	Kind   string
	// Attempts is POST-increment: the claim's RETURNING reads the updated row, so
	// the first claim reports 1, not 0. Every attempt-number rule in QueueNext
	// assumes this, which is why rules 1-3's "park on attempt 1" need no special
	// case.
	Attempts int
}

// QueueSleep sleeps, and is the seam the tests replace — retry.go's
// sleep/sleepForTests pair is the in-tree precedent for it. A test that really
// slept would spend a minute per case proving a counting fact.
type QueueSleep func(ctx context.Context, d time.Duration) error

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
//	5  CauseHTTP5xx, Timeout, DNS, Refused, TLS     retry      jitter
//	6  CauseHTTP4xx (not 429), CauseRedirect        park, now  0
//	7  CauseTransport, CauseUnknown                 retry      jitter
//	8  ANY cause when attempt >= max                park       0
//
// Rule 8 is the override and it is a single check BEFORE the dispatch, so a
// permanent failure on the last attempt parks for the same reason a transient one
// does and there is no second arm left to disagree with the first.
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

	switch out.Cause {
	case CauseConfig, CauseValidate, CauseChannelDisabled:
		// Rules 1-3: a permanent configuration fact. There is nothing to wait
		// for, so the delay is zero rather than the jitter.
		return QueuePark, 0, classOf(out.Cause)
	case CauseHTTP429:
		// Rule 4. A 429 that named no wait still retries, on the jitter alone —
		// the rate limit is transient whether or not the vendor was polite about
		// how long it lasts — and the wait, when one arrived, is a FLOOR over the
		// jitter rather than a replacement for it.
		return QueueRetry, maxDuration(fullJitter(QueueBackoffBase, attempt), out.RetryAfter), classOf(out.Cause)
	case CauseHTTP5xx, CauseTimeout, CauseDNS, CauseRefused, CauseTLS:
		// Rule 5: the transport failed and nothing about the message is wrong. A
		// 5xx that carried a Retry-After has it recorded on the outcome and is
		// honoured through the jitter, which is the direction that cannot under-wait.
		return QueueRetry, fullJitter(QueueBackoffBase, attempt), classOf(out.Cause)
	case CauseHTTP4xx, CauseRedirect:
		// Rule 6. A 4xx other than 429 is a verdict about THIS request — a bad
		// token, a bad payload, a webhook that no longer exists — and a redirect
		// is parked because CheckRedirect refuses to follow it, so a re-attempt
		// asks the same question and gets the same answer.
		return QueuePark, 0, classOf(out.Cause)
	case CauseTransport, CauseUnknown:
		// Rule 7, the at-least-once flip: an error the transport could not
		// classify is retried, and the mitigation for the duplicate is the lease
		// rather than a rule.
		return QueueRetry, fullJitter(QueueBackoffBase, attempt), classOf(out.Cause)
	default:
		// Unreachable for the thirteen causes above, and it is here so an added
		// Cause cannot silently fall out of the switch. It RETRIES rather than
		// parks: an unrecognised cause is an unrecognised failure, and an
		// unrecognised failure is what rule 7 exists for.
		return QueueRetry, fullJitter(QueueBackoffBase, attempt), classOf(out.Cause)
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
// (queue.go's constants are the policy) and the function is its arithmetic, and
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

// outcomeCarrier is what a channel's error may implement to tell the queue WHY it
// failed without the queue reading the error's text. It is unexported: it is an
// internal contract between a channel in this package and the queue in this
// package, and no caller outside the package may satisfy it.
//
// The assertion is OPTIONAL rather than mandatory, and its default is right: an
// error that does not implement it is CauseTransport, which QueueNext rule 7
// retries. errors.Is still works on the wrapped error for every existing caller,
// so this is additive and retry.go's classification of the synchronous path is
// untouched.
type outcomeCarrier interface {
	QueueOutcome() QueueOutcome
}

// outcomeFromError is how the queue reads a Cause off whatever a Notifier
// returned: the error's own classification when it carries one, and
// CauseTransport — which retries — when it does not.
func outcomeFromError(err error) QueueOutcome {
	var carrier outcomeCarrier
	if errors.As(err, &carrier) {
		return carrier.QueueOutcome()
	}
	return QueueOutcome{Err: err, Cause: CauseTransport}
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

// missingTable reports whether err is Postgres saying the relation is not there.
//
// It reads the SQLSTATE off an error that can report one, and falls back to a
// scan for the five characters "42P01" otherwise. The fallback is NOT a match
// against the driver's wording — it is a match on the code itself, which appears
// in a *pgconn.PgError's own rendering ("(SQLSTATE 42P01)") and in every wrap of
// it. The fallback exists because internal/notify does not import the driver, so
// the type assertion cannot name *pgconn.PgError; a store that wrapped the error
// in something the assertion cannot see still gets the right answer.
//
// A nil error is not a missing table, and the direction is refused rather than
// guessed: only the exact SQLSTATE matches.
func missingTable(err error) bool {
	if err == nil {
		return false
	}
	var withState interface{ SQLState() string }
	if errors.As(err, &withState) {
		return withState.SQLState() == SQLSTATEUndefinedTable
	}
	return strings.Contains(err.Error(), SQLSTATEUndefinedTable)
}

// errIsTimeout reports whether err is a deadline of any kind. net.Error.Timeout()
// is the general test and covers a socket deadline and a context deadline
// expressed as a net error; context.DeadlineExceeded is checked separately because
// a request whose context expired before the socket was used is not a net.Error at
// all.
//
// THE HTTP CLIENT'S OWN TIMEOUT IS ITS OWN TYPE, and that is the arm this function
// exists to add: http.Client.Timeout produces *url.Error wrapping
// context.DeadlineExceeded, and the stdlib's own doc says "if DefaultTransport's
// DialContext, TLS handshake, or ResponseHeaderTimeout is 0, and the timeout is
// 0, no deadline is applied" — i.e. the CLIENT's timeout is implemented as a
// context deadline, so it arrives as context.DeadlineExceeded and NOT as a
// net.Error with Timeout() true. Measured: a client whose Timeout fires produces
// *url.Error whose errors.As finds context.DeadlineExceeded and whose net.Error
// answer is Timeout() false. Without the errors.Is arm below, every hung vendor
// — Pushover's documented "no reply" case — would classify as the catch-all
// CauseTransport instead of CauseTimeout, and rule 5 would still retry it but with
// the wrong class on the row.
//
// context.Canceled is deliberately NOT a timeout: it is the caller going away,
// which retry.go already refuses to re-attempt and which the queue handles by
// ending the pass rather than by parking the row.
func errIsTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return false
}

// parseRetryAfterSeconds reads a wait out of a Retry-After header, which is EITHER
// a number of seconds or an HTTP-date (RFC 9110 §10.2.3). Both forms are real:
// Discord and Slack send seconds, and a CDN or a load balancer in front of a
// channel may send a date.
//
// A malformed or already-elapsed value is ZERO, never negative and never an error:
// a wait that has passed is "as soon as possible", and QueueNext's floor semantics
// mean zero falls back to the jitter rather than to an immediate retry.
func parseRetryAfterSeconds(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	// The integer form first, because it is what both webhook APIs send and
	// because time.Parse's layouts would otherwise eat a date-looking number.
	// A leading '-' makes strconv fail, which is the sign check.
	seconds, convErr := strconv.ParseInt(value, 10, 64)
	if convErr == nil {
		if seconds < 0 {
			return 0
		}
		return time.Duration(seconds) * time.Second
	}
	for _, layout := range []string{time.RFC1123, time.RFC1123Z, time.RFC850, time.ANSIC} {
		when, parseErr := time.Parse(layout, value)
		if parseErr != nil {
			continue
		}
		if delta := when.Sub(now); delta > 0 {
			return delta
		}
		return 0
	}
	return 0
}

// channelVerdict is the small set of response-body fields the three verdicts
// read, in one struct so the decoder's tags live in one place.
//
// NONE of its fields is a string, and that is the point: a body is where Pushover
// echoes the offending parameter NAME, so a string field here would be a field a
// future logger could print. Status is Pushover's verdict, RetryAfter is
// Discord's rate-limit hint in FLOATING-POINT seconds (its docs are explicit that
// a value may be fractional, so it is not an int), and Code is Discord's error
// code — 50027, an invalid webhook token, and 50035, an invalid form body, both
// permanent.
//
// Slack is not in it at all, because Slack's success body is the two bytes "ok"
// and json.Decoder on it returns "invalid character 'o'": a failure that LOOKS
// like a transport error. Slack's success path parses nothing.
type channelVerdict struct {
	Status     *int     `json:"status"`
	RetryAfter *float64 `json:"retry_after"`
	Code       *int     `json:"code"`
}

// decodeVerdict is the only place a channel's response body is parsed, and it
// decodes the bounded fields and nothing else. An empty or absent body is not an
// error: Discord's 204 carries none at all, and a body-parse failure on a 204 is
// trap 3 in httpclassify.go's doc.
func decodeVerdict(body []byte) (channelVerdict, error) {
	var verdict channelVerdict
	if len(strings.TrimSpace(string(body))) == 0 {
		return verdict, nil
	}
	if err := json.Unmarshal(body, &verdict); err != nil {
		return verdict, err
	}
	return verdict, nil
}
