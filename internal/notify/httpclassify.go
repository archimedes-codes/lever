package notify

import (
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"syscall"
	"time"
)

// The classification half of the HTTP transport: what a response means, and what
// a channel's own sentinel means.
//
// THE SIGNATURE IS ONE, AND IT IS FIVE ARGUMENTS. An earlier draft of this plan
// gave two incompatible signatures five paragraphs apart, so this is the one that
// ships and httpclassify_test.go pins it.
//
// THE TWO HALVES, AND WHY BOTH LIVE HERE. classifyTransport turns an HTTP response
// — or the absence of one — into the QueueOutcome queue_policy.go's QueueNext dispatches
// on. classifySentinel turns the two package sentinels into the same shape, and
// it is the bridge the queue's contract needs: a channel writes the cause BEFORE
// the error is stripped, because a stripped error cannot be classified by identity
// either. A channel's Send calls classifySentinel first, so a pre-transport
// failure never reaches the HTTP layer, and classifyTransport never sees a
// sentinel.
//
// WHY THE ERROR IS REBUILT RATHER THAN WRAPPED. http.Client.Do wraps a failure as
// &url.Error{Op, URL, Err} whose URL is the full request URL, and for Discord and
// Slack that URL path IS the token. So every error this file returns is
// reconstructed from the error's TYPE and the response's STATUS —
// fmt.Errorf("notify: %s: http %d", channel, status) and nothing taken from the
// error's text — which is Spec Decision 8's requirement stated as a construction
// rule rather than as an aspiration.

// The verdict tables, from the vendors' own docs. They are quoted here as data so
// the three channels do not each re-derive them, and so a test can assert the
// table rather than an implementation's mood.
const (
	// discordJSONInvalidWebhookToken is Discord's error code for a webhook that no
	// longer exists, and it arrives on a 401 or a 403 rather than only as one.
	discordJSONInvalidWebhookToken = 50027
	// discordJSONInvalidFormBody is Discord's error code for a malformed body.
	discordJSONInvalidFormBody = 50035
	// slackOK is Slack's ENTIRE success response: two bytes, plain text, and not
	// JSON.
	slackOK = "ok"
	// pushoverStatusDelivered is the only Pushover status that means delivered.
	// Everything else — including 0 on a 400 — is permanent, because Pushover's
	// own words are that "repeating your same request will not work, no matter how
	// many times you retry it".
	pushoverStatusDelivered = 1
	// pushoverStatusPending is Pushover's "queued, not delivered yet", and it is
	// NOT success: a notification that is queued has not been delivered, so the
	// queue reschedules rather than completing the row.
	pushoverStatusPending = 0
)

// channelError is the error every channel returns, and its whole reason for
// existing is that it carries a Cause without carrying a URL.
//
// http.Client.Do wraps a failure as &url.Error{Op, URL, Err} where URL is the full
// request URL, and for Discord and Slack the URL path IS the token. So no path in
// this package returns one of those by value: classifyTransport rebuilds the
// failure from the error's TYPE and the response's STATUS, and wraps it in one of
// these, which keeps the classification, drops the text and satisfies
// outcomeCarrier so the queue can read a Cause off an error whose text has been
// stripped.
//
// THE SENTINEL TRAVELS IN out.Err AND SURFACES THROUGH Unwrap: a disabled channel
// and an unpinned destination are answers a caller branches on with errors.Is, so
// the sentinel rides on the error while the TEXT stays stripped. A transport
// failure carries no sentinel and unwraps to nil.
type channelError struct {
	// channel is the channel's name — "discord", "slack", "pushover" — and it is
	// the only free-form part of the text.
	channel string
	// out is the classification the queue dispatches on. Its Err, when non-nil,
	// is the package sentinel the error stands in for, and Unwrap exposes it.
	out QueueOutcome
	// text is the operator-facing line, built at construction from the channel
	// name, an HTTP status and a Cause. It is never built from a *url.Error's or
	// a driver's wording, and it never carries a URL, a host or a sentinel's
	// own text — the sentinel is reachable through Unwrap, not through the text.
	text string
}

// Error implements the error interface. The receiver's text is fixed at
// construction from a channel name, a status number and a class string, so it
// cannot carry a token, a user key or a host.
func (e *channelError) Error() string { return e.text }

// QueueOutcome returns the classification, which is what lets the queue read a
// Cause off an error whose text has been stripped. This is the
// outcomeCarrier implementation every channel's error carries.
func (e *channelError) QueueOutcome() QueueOutcome { return e.out }

// Unwrap exposes the sentinel an error was built around, if it carries one, so a
// caller can branch on ErrChannelDisabled or ErrNotConfigured with errors.Is. The
// classification stays on the outcome — the queue reads the Cause, never the
// sentinel — and the text stays stripped, so unwrapping reveals the sentinel and
// nothing secret. An error with no sentinel unwraps to nil, which errors.Is
// treats as "no match".
func (e *channelError) Unwrap() error { return e.out.Err }

// classifyTransport turns one HTTP response (or the absence of one) into the
// QueueOutcome Task 2's QueueNext dispatches on. It fills Cause and RetryAfter and
// returns an error carrying NO URL and no response body, because for Discord and
// Slack the URL path IS the credential.
//
// resp is nil when http.Client.Do failed before a response existed (a dial
// failure, a timeout, a TLS handshake failure); doErr is then the error, and it is
// classified by TYPE, never by its text.
//
// THE ORDER OF THE ARMS IS THE ORDER OF THE EVIDENCE, and the one case worth
// naming is a 429 that ALSO carries a wait: it is CauseHTTP429 with RetryAfter
// filled, because the status is the more specific fact and QueueNext rule 4's
// floor needs both. A 5xx carrying Retry-After is CauseHTTP5xx with the wait
// carried along, which rule 5 honours only through the jitter — the wait is
// recorded, not dropped, so a later reader can see it was there.
//
// THE 2xx ARM ASKS THE BODY'S QUESTION, and cause is where the caller's verdict
// lands: a 200 whose body disagrees with its status is classified with the
// channel's own cause, because "a 200 that says status: 0" is Pushover's permanent
// rejection and not a transport failure. Pushover passes CauseHTTP4xx for that
// reason, and Discord's 204 (no body at all) is trap 3 below.
//
// THE THREE TRAPS THIS FILE HANDLES, each with a named test:
//
//  1. SLACK'S SUCCESS BODY IS NOT JSON. json.NewDecoder(body).Decode(&v) on "ok"
//     returns "invalid character 'o' in literal null" — a failure that LOOKS like
//     a transport error, and one that retry.go's io.ErrUnexpectedEOF-adjacent arms
//     would classify as retryable. Slack's success path therefore compares the
//     trimmed body to "ok" and parses NOTHING.
//  2. PUSHOVER'S ERROR OBJECT IS {status, errors[], request}, NOT
//     {success:false, request, message}: there is no `success` field, and a live
//     probe confirmed it (HTTP 400 with {"token":"invalid","errors":[…],
//     "status":0,"request":"…"}). The response ECHOES THE OFFENDING PARAMETER
//     NAME, so a logger that dumps the body dumps a field named after a secret.
//     Only `status` is parsed; the body is never logged, by this file or by any
//     test.
//  3. DISCORD'S 204 IS A SUCCESS. A wait=false webhook returns no body at all, so
//     a body-parse failure on a 204 is not an error.
func classifyTransport(channel string, resp *http.Response, doErr error, body []byte, hdr http.Header, cause Cause) (QueueOutcome, error) {
	if resp == nil {
		// No response: classify the transport error by its TYPE. The order is
		// timeout first, because a dial that timed out is a timeout rather than a
		// name that will never resolve; then DNS and refused; then TLS, which is
		// its own class because a certificate problem is an operator's problem and
		// not a transient one; then the catch-all, which RETRIES (rule 7).
		switch {
		case errIsTimeout(doErr):
			return transportOutcome(CauseTimeout), transportError(channel, CauseTimeout, 0)
		case errIsDNSFailure(doErr):
			return transportOutcome(CauseDNS), transportError(channel, CauseDNS, 0)
		case errIsRefused(doErr):
			return transportOutcome(CauseRefused), transportError(channel, CauseRefused, 0)
		case errIsTLSFailure(doErr):
			return transportOutcome(CauseTLS), transportError(channel, CauseTLS, 0)
		default:
			return transportOutcome(CauseTransport), transportError(channel, CauseTransport, 0)
		}
	}

	wait := retryAfterOf(hdr)

	switch status := resp.StatusCode; {
	case status == http.StatusTooManyRequests:
		// A rate limit, and the wait is a FLOOR over the jitter rather than a
		// replacement for it: Discord sends the float in the body for webhooks and
		// Slack sends the integer in the header, so honouring whichever arrived is
		// the whole point of a queue.
		return QueueOutcome{Cause: CauseHTTP429, RetryAfter: verdict429(body, wait)},
			transportError(channel, CauseHTTP429, status, verdict429(body, wait))
	case isRedirectStatus(status):
		// A redirect. CheckRedirect refused to follow it, so this is the response
		// the channel actually got; the row parks rather than asking again, because
		// the URL that redirected is not the URL lever is willing to post a
		// credential to.
		return QueueOutcome{Cause: CauseRedirect, RetryAfter: wait},
			transportError(channel, CauseRedirect, status, wait)
	case status >= 500 && status <= 599:
		// Includes Pushover's 500, which is its documented "no reply" case: its own
		// guidance is that the same request may be repeated but "no sooner than 5
		// seconds". That five seconds is NOT a Retry-After — Pushover publishes no
		// such header — so it is not encoded as a constant anywhere in this package;
		// it is a floor a caller may choose, and the queue's 30 s base already
		// clears it. A wait that DID arrive in a header is carried along, and rule 5
		// of QueueNext honours it through the jitter.
		return QueueOutcome{Cause: CauseHTTP5xx, RetryAfter: wait},
			transportError(channel, CauseHTTP5xx, status, wait)
	case status >= 400 && status <= 499:
		// Every 4xx except 429, which was handled above. Discord's own words on a
		// 404 are that "you should not attempt to use it again"; Slack's 400, 403,
		// 404 and 410 are named permanent failures; Pushover's every 4xx is
		// permanent. One arm covers all three because they agree.
		return QueueOutcome{Cause: CauseHTTP4xx, RetryAfter: wait},
			transportError(channel, CauseHTTP4xx, status, wait)
	case status >= 200 && status <= 299:
		// Success AT THE STATUS LEVEL, and the body is asked the channel's
		// question here rather than left to the caller: Pushover's 200 can still
		// carry status: 0, and a 200 whose body is not the JSON this vendor claims
		// to send is not a success either. Discord's 204 carries NOTHING at all
		// (trap 3), which verdict200 reads as success without parsing. A nil error
		// from this arm means "the status and the body agree"; a non-nil one is
		// the channel's verdict and carries the caller's own cause.
		if verdict, verdictErr := verdict200(channel, status, body, cause); verdictErr != nil {
			return verdict, verdictErr
		}
		return QueueOutcome{}, nil
	default:
		// A 1xx, or a 3xx that is not one of the redirect statuses above. Nothing
		// lever has ever seen from these three vendors, and the catch-all RETRIES:
		// an unrecognised answer from a vendor is an unrecognised failure, which is
		// QueueNext rule 7 and the owner's at-least-once decision.
		return transportOutcome(CauseTransport, wait),
			transportError(channel, CauseTransport, status, wait)
	}
}

// classifySentinel maps the sentinels errors.go and notifier.go declare onto the
// Cause the queue dispatches on, and reports whether it matched.
//
// It is the bridge the queue's contract needs: the queue reads a Cause, and a
// stripped error cannot be classified by identity, so the channel writes the cause
// before the error is stripped. EXACTLY TWO ARMS, and the second is notifier.go's
// rather than errors.go's — ErrNotConfigured stays where ARCHITECTURE.md's
// four-step procedure tells a channel author to find it.
//
// THE THIRD ARM THAT USED TO BE HERE IS GONE WITH ErrPermanent, and the reason is
// that no code emitted the sentinel: it was unreachable, so the arm was dead and the
// exported sentinel's doc described behaviour the tree does not have. A permanent
// verdict is produced by the STATUS path instead — classifyTransport's 4xx arm, and
// verdict200 for the body verdicts — and both carry CauseHTTP4xx, which QueueNext
// rule 6 parks.
//
// The order is the order of specificity: a channel-disabled verdict is more
// specific than "this notifier cannot deliver anything", so it is checked first.
// Both map to different Causes, so in practice the order cannot change an answer;
// it is written so that a reader does not have to check.
func classifySentinel(err error) (QueueOutcome, bool) {
	switch {
	case errors.Is(err, ErrChannelDisabled):
		return QueueOutcome{Err: err, Cause: CauseChannelDisabled}, true
	case errors.Is(err, ErrNotConfigured):
		return QueueOutcome{Err: err, Cause: CauseConfig}, true
	default:
		return QueueOutcome{}, false
	}
}

// transportOutcome builds the outcome for a transport failure.
//
// THE WAIT IS A VARIADIC RATHER THAN A THIRD PARAMETER, and the reason is that five
// of the seven call sites have none: a dial failure, a DNS failure, a refusal and a
// TLS failure all arrive with no response and therefore no Retry-After, and an arm
// that passes a zero it does not mean is an arm a reader has to check. An arm that
// DOES carry a wait passes it, and the default arm of the status switch does, because
// a 1xx or an unlisted 3xx may still have arrived with a header.
//
// There is no channel parameter and that is deliberate: QueueOutcome has no field
// for one, and a parameter no body reads is the kind of signature a linter is right
// to complain about. The channel's name reaches the operator through transportError,
// which builds the text.
func transportOutcome(cause Cause, wait ...time.Duration) QueueOutcome {
	outcome := QueueOutcome{Cause: cause}
	if len(wait) > 0 {
		outcome.RetryAfter = wait[0]
	}
	return outcome
}

// transportError builds the error a transport failure returns. The text carries
// the channel's NAME, the Cause and — when a response existed — the status, and
// nothing else: no URL, no host, no body, no error text. That is the
// credential-leak rule enforced at the one place every HTTP failure passes
// through.
//
// WAIT rides on the error's outcome, and the reason is that outcomeFromError reads
// the Cause AND the wait off the error — a channel's Send returns the error, not
// the outcome — so a wait that lived only in classifyTransport's first return value
// would be dropped by every caller that reads the error alone. The wait is a floor
// over the jitter, not a number to log, and carrying it on the error is what makes
// a 429's 65 s mean 65 s to the queue.
func transportError(channel string, cause Cause, status int, wait ...time.Duration) error {
	outcome := QueueOutcome{Cause: cause}
	if len(wait) > 0 {
		outcome.RetryAfter = wait[0]
	}
	if status > 0 {
		return &channelError{
			channel: channel,
			out:     outcome,
			text:    fmt.Sprintf("notify: %s: http %d (%s)", channel, status, classOf(cause)),
		}
	}
	return &channelError{
		channel: channel,
		out:     outcome,
		text:    fmt.Sprintf("notify: %s: %s failure before a response", channel, classOf(cause)),
	}
}

// isRedirectStatus reports whether status is one of the 3xx redirects a webhook
// API could answer with. 304 and 305 are not in the set because neither is a
// redirect a POST to an API endpoint produces, and treating them as one would
// park a row for an answer nobody sends.
func isRedirectStatus(status int) bool {
	switch status {
	case http.StatusMultipleChoices, http.StatusMovedPermanently, http.StatusFound,
		http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

// verdict429 reads the wait out of a 429's body when the header named none.
//
// It exists because the three vendors disagree about where the number lives:
// Slack and Pushover send Retry-After as a header, Discord's webhook rate limit
// sends `retry_after` in the JSON body as a FLOATING-POINT number of seconds — its
// docs are explicit that a value may be fractional, and its own example is 65 s.
// A float is therefore not parsed as an int, and a body that is not JSON at all
// (Slack's "ok", or a 429 from a proxy with an HTML page) is not an error: it just
// means the header decides.
//
// THE BODY IS NEVER LOGGED, on Pushover's account in particular: its error object
// echoes the offending parameter NAME, so a body is a thing that can name a secret.
func verdict429(body []byte, headerWait time.Duration) time.Duration {
	if headerWait > 0 {
		return headerWait
	}
	verdict, err := decodeVerdict(body)
	if err != nil || verdict.RetryAfter == nil || *verdict.RetryAfter <= 0 {
		return 0
	}
	// Discord's retry_after is a FLOATING-POINT number of seconds, and a positive
	// value must never be truncated to zero: the old code converted with
	// time.Duration(f * float64(time.Second)), which truncates toward zero — a
	// sub-nanosecond positive wait became 0 and the queue retried INSIDE the rate
	// limit, and a value like 65.4 lost its fractional nanosecond. math.Ceil
	// rounds a positive wait UP to the next nanosecond, which is the direction
	// that cannot under-wait: a retry that comes too early is inside the limit,
	// a retry that comes a nanosecond late is not.
	return time.Duration(math.Ceil(*verdict.RetryAfter * float64(time.Second)))
}

// verdict200 reports whether a 2xx response's BODY agrees with its status, and
// returns the verdict when it does not.
//
// It is the one place a status is not the whole answer, and there are four
// reasons — one per channel, plus the two JSON error codes:
//
//   - PUSHOVER answers 200 with {status: 1} when delivered and with status: 0 when
//     the request was rejected for a reason of its own — "repeating your same
//     request will not work, no matter how many times you retry it". Its error
//     object is {status, errors[], request} and has NO `success` field, so a
//     decoder that looked for one would read a missing field as a success. Only
//     `status` is parsed, and only its number: the `errors` array is not decoded at
//     all, because it names parameters. The rejection's own spelling is the 0,
//     pushoverStatusPending, and it is named here as a constant so the comparison
//     reads as the vendor's vocabulary rather than as a magic zero.
//   - DISCORD answers 200 with a message object and 204 with NOTHING (wait=false,
//     which is the default). An empty body on a 2xx is therefore a success and not
//     a parse failure — trap 3.
//   - DISCORD ALSO answers 200 with an ERROR OBJECT when the webhook no longer
//     exists (code 50027) or the body could not be parsed (code 50035). Those
//     codes are in the vendors' verdict tables as permanent failures, so a 200
//     carrying one is classified with the caller's cause rather than waved through
//     as a success. The code is an int and carries no text, so reading it leaks
//     nothing.
//   - SLACK answers 200 with the two bytes "ok", which is not JSON at all. That
//     case never reaches this function: slack.go compares the trimmed body to
//     "ok" and parses nothing, because json.Decoder on it returns "invalid
//     character 'o'" — a failure that looks like a transport error.
//
// cause is the caller's own: a channel passes the Cause a disagreeing body should
// carry — pushover.go and discord.go pass CauseHTTP4xx for a rejected request,
// because the vendor's verdict is permanent and QueueNext rule 6 parks it — and
// the error is built with transportError, so its text carries the status and the
// class and nothing from the body.
func verdict200(channel string, status int, body []byte, cause Cause) (QueueOutcome, error) {
	if status == http.StatusNoContent {
		// Trap 3: no body is the expected answer, so there is nothing to parse and
		// nothing that could disagree.
		return QueueOutcome{}, nil
	}
	verdict, err := decodeVerdict(body)
	if err != nil {
		// A 2xx whose body is not the JSON this vendor claims to send is a verdict
		// this build cannot read. It is NOT treated as a success, and it is NOT
		// treated as a transport failure either: the catch-all retries, which is
		// the safe direction for a delivery that may or may not have happened.
		return transportOutcome(CauseTransport),
			transportError(channel, CauseTransport, status)
	}
	// Discord's JSON error codes: 50027 is a webhook that no longer exists and
	// 50035 a body Discord could not parse. Both arrive on a 200 when the webhook
	// layer answers before the message layer, and both are permanent.
	if verdict.Code != nil && (*verdict.Code == discordJSONInvalidWebhookToken || *verdict.Code == discordJSONInvalidFormBody) {
		return QueueOutcome{Cause: cause}, transportError(channel, cause, status)
	}
	// Pushover's verdict: only status 1 is delivered, and the comparison IS the
	// rejection. The rejection's own spelling is the 0, pushoverStatusPending, so
	// the arm below is written against the constant rather than against a magic
	// zero — a reader sees the vendor's vocabulary, not an unexplained literal.
	// Every number other than 1 is a rejection, including 0, because the vendor's
	// own words are that repeating a request that did not deliver will not work.
	if verdict.Status != nil {
		switch *verdict.Status {
		case pushoverStatusDelivered:
			// Delivered: nothing to say.
		case pushoverStatusPending:
			// The documented rejection, named by the constant.
			return QueueOutcome{Cause: cause}, transportError(channel, cause, status)
		default:
			// Any other number is a rejection too — the vendor publishes no
			// third status, and an unrecognised one is not a delivery.
			return QueueOutcome{Cause: cause}, transportError(channel, cause, status)
		}
	}
	// A 2xx with a body that carries NEITHER verdict field is a success for a
	// channel whose success body is not JSON-shaped at all — Slack's "ok", the
	// case trap 1 names — and the channel's own comparison is what decides. The
	// JSON-unparseable case never arrives here: decodeVerdict failed above and the
	// catch-all answered it. An empty body likewise carries no verdict and is a
	// success, which is trap 3 read through the decoder rather than through the
	// status.
	return QueueOutcome{}, nil
}

// errIsDNSFailure reports whether a transport error is a name-resolution failure.
// It is a TYPE test (*net.DNSError) rather than a text test, and the timeout check
// is the caller's: classifyTransport tests for a timeout first, so a dial that
// timed out never reaches this arm.
func errIsDNSFailure(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr)
}

// errIsRefused reports whether the far end refused the connection: ECONNREFUSED,
// or a network or host that cannot be reached. The three errnos are the same set
// retry.go's SMTP path matches, for the same reason — nothing about the message is
// wrong, and the far end may well be up on the next attempt.
func errIsRefused(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH)
}

// errIsTLSFailure reports whether a transport error is a certificate or handshake
// problem. The x509 types are matched by TYPE through errors.As — a hostname
// mismatch, an authority nobody signed for, an expired or malformed certificate —
// and anything else is left to the catch-all rather than guessed at, because a
// handshake that failed for a reason this build does not recognise is exactly the
// case rule 7 retries. A handshake failure that surfaces wrapped (by a transport,
// or by a caller) still matches, because errors.As unwraps.
func errIsTLSFailure(err error) bool {
	if err == nil {
		return false
	}
	// The target is a POINTER to each type, not a value of it: these types have
	// value receivers, so a bare value target never matches and the handshake
	// failures production sees would fall through to the catch-all. The bare type
	// is matched TOO, because a value-typed x509 error wrapped with %w is a
	// different dynamic type than a pointer-typed one and errors.As matches by
	// identity — a classifier that only knew one of the two spellings would miss
	// the other, and the value spelling is what fmt.Errorf("%w", v) produces.
	var certErr *x509.HostnameError
	var unknown *x509.UnknownAuthorityError
	var expired *x509.CertificateInvalidError
	if errors.As(err, &certErr) || errors.As(err, &unknown) || errors.As(err, &expired) {
		return true
	}
	var certErrValue x509.HostnameError
	var unknownValue x509.UnknownAuthorityError
	var expiredValue x509.CertificateInvalidError
	if errors.As(err, &certErrValue) || errors.As(err, &unknownValue) || errors.As(err, &expiredValue) {
		return true
	}
	return errors.Is(err, x509.ErrUnsupportedAlgorithm)
}
