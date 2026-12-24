package notify

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
)

// The queue's CLASSIFICATION half: how an error or a response body becomes a
// Cause and a RetryAfter the policy in queue_policy.go consumes. queue.go keeps
// the seams and the sentinel; this file keeps the helpers that turn raw
// failures into the vocabulary the policy dispatches on.

// SQLSTATEUndefinedTable is the Postgres code for "relation does not exist", and for "relation does not exist", and
// it is the only thing the missing-table arm branches on.
//
// It is spelled here rather than taken from the driver's own error-code table so
// that internal/notify stays a package that imports nothing of ours AND nothing
// from the database driver: the five-character string is the wire's, it is
// stable, and a literal keeps the seam in QueueStore a type assertion rather than
// an import.
const SQLSTATEUndefinedTable = "42P01"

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

// maxRetryAfterDuration bounds a parsed Retry-After header or JSON retry_after
// value against int64/float64 overflow and absurd multi-year headers while
// preserving Retry-After as a strict floor for all realistic provider waits.
const (
	maxRetryAfterDuration = 365 * 24 * time.Hour
	maxRetryAfterSeconds  = int64(maxRetryAfterDuration / time.Second)
)

// parseRetryAfterSeconds reads a wait out of a Retry-After header, which is EITHER
// a number of seconds or an HTTP-date (RFC 9110 §10.2.3). Both forms are real:
// Discord and Slack send seconds, and a CDN or a load balancer in front of a
// channel may send a date.
//
// A malformed, negative, or already-elapsed value is ZERO, never negative and
// never an error. Values exceeding maxRetryAfterDuration (including int64
// overflow) clamp to maxRetryAfterDuration rather than wrapping negative.
func parseRetryAfterSeconds(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	// The integer form first, because it is what both webhook APIs send and
	// because time.Parse's layouts would otherwise eat a date-looking number.
	seconds, convErr := strconv.ParseInt(value, 10, 64)
	if convErr == nil {
		if seconds <= 0 {
			return 0
		}
		if seconds >= maxRetryAfterSeconds {
			return maxRetryAfterDuration
		}
		return time.Duration(seconds) * time.Second
	}
	if errors.Is(convErr, strconv.ErrRange) && isAllASCIIUnsignedDigits(value) {
		return maxRetryAfterDuration
	}
	for _, layout := range []string{time.RFC1123, time.RFC1123Z, time.RFC850, time.ANSIC} {
		when, parseErr := time.Parse(layout, value)
		if parseErr != nil {
			continue
		}
		if !when.After(now) {
			return 0
		}
		if when.After(now.Add(maxRetryAfterDuration)) {
			return maxRetryAfterDuration
		}
		return when.Sub(now)
	}
	return 0
}

func isAllASCIIUnsignedDigits(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '+' {
		s = s[1:]
		if s == "" {
			return false
		}
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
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
