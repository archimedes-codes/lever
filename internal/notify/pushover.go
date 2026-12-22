package notify

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Pushover is the one channel of the three that can address a HUMAN rather than a
// channel, and the reason is its API: a message is posted to a user key, optionally
// narrowed to one of that user's devices. Discord's and Slack's webhooks address a
// channel fixed at creation, so per-user delivery is impossible there and possible
// here.
//
// MESSAGE.TO IS A USER KEY. It is a 30-character identifier from Pushover's own
// user list, not an email address, and it travels in the POST body rather than in
// the URL. That is why this channel is IMMUNE to the credential leak the other two
// are not: http.Client.Do wraps a failure as &url.Error{Op, URL, Err} whose URL is
// the full request URL, and a URL that carries no secret cannot leak one. The
// immunity is a property of Pushover's API and not of this code, which is why it is
// written here rather than left for a reader to infer — and why the leak sweep in
// pushover_test.go still asserts the user key's absence, because a future endpoint
// that moved the credential into the path would remove the immunity silently.
//
// THE RESPONSE BODY IS NEVER LOGGED, and the reason is a live probe rather than a
// guess: Pushover's error object is {status, errors[], request} — there is NO
// `success` field — and it ECHOES THE OFFENDING PARAMETER NAME. A body logged
// verbatim therefore logs a field named after a secret. Only `status` is parsed, by
// queue_classify.go's decodeVerdict, and the `errors` array is never decoded at all.
//
// NO PER-MINUTE RATE IS ENCODED, and the refusal is deliberate. Pushover publishes
// no per-second or per-minute request figure at all: the only concurrency number is
// ≤ 2 simultaneous TCP connections, the only per-time numerics are the 5-second
// floor after a 5xx and the monthly quota (10,000 free / 25,000 Team, reset at
// 00:00 Central on the 1st, answering 429 until then). Community "600 requests per
// minute" figures belong to other products. The rule everywhere in this package is
// PARSE THE RESPONSE, NEVER ENCODE A CONSTANT, and the 5-second floor is a minimum
// gap a caller may choose rather than a Retry-After — Pushover publishes no such
// header — so it is not a constant here either. The queue's 30 s base already
// clears it.
type Pushover struct {
	// token is the application key, and user is the user key. Both are secrets in
	// the sense that matters here — the token authenticates lever, the user key
	// names a human — so neither is logged and neither appears in an error.
	token string
	user  string
	// destination overrides the endpoint, and it is nil in production: Pushover's
	// URL carries NO credential, so unlike the other two channels there is nothing
	// secret to re-point and a test can drive the real Send against a loopback
	// server by setting only this. See pushover_test.go.
	//
	// It is a POINTER TO A POINTER for the same reason discord.go's is — "not set"
	// has to be distinguishable from "set to empty" — which makes the field awkward
	// to read and is the price of a seam that cannot be used by accident.
	destination **string
	// client is the HTTP client Send posts with; nil means newChannelClient's. See
	// discord.go's note on the same field.
	client *http.Client
}

// pushoverPath is the one endpoint lever posts to. It is a constant because a
// destination a caller can name is an SSRF hole, and because the host check in
// httpPostWith compares against pushoverHost rather than against anything derived from
// configuration.
const pushoverPath = "/1/messages.json"

// pushoverPriority is the priority lever posts at, and it is 1 rather than 2 for a
// reason worth writing down: emergency priority REQUIRES retry (≥ 30 s) and expire
// (≤ 10800 s), capped at 50 retries, and Pushover then re-sends the SAME message
// server-side until it is acknowledged. A client-side retry would create a SECOND
// message, and acknowledgement semantics need a receipt column lever does not have.
// Priority 1 is high priority with no override and no server-side resend, which is
// the right shape for a queue that already has an attempt budget. Both kinds use it:
// a question that blocks a session and a session that finished are both worth a
// push, and neither is worth a duplicate.
const pushoverPriority = 1

// pushoverRetryFloor is the minimum wait after a transient Pushover failure — a
// 5xx or a no-reply. Pushover's own guidance is that the same request may be
// repeated "no sooner than 5 seconds" after a 5xx, and it publishes no Retry-After
// header, so the minimum is recorded on the outcome by the channel rather than
// parsed from a response. It is a FLOOR over the queue's jitter, not a replacement
// for it, and it is named here because it is the one numeric this channel's docs
// actually state.
const pushoverRetryFloor = 5 * time.Second

// NewPushover returns a Pushover notifier for the given application token and user
// key.
//
// Either one empty produces a notifier whose Send answers ErrChannelDisabled rather
// than ErrNotConfigured, for the fan-out's reason: "this one channel is off" is
// skipped so the other channels answer, while "this notifier cannot deliver
// anything" parks a queued row on attempt 1.
//
// A destination whose host is not api.pushover.net is refused at send time with
// CauseConfig, inside httpPostWith, so a channel that grows a second endpoint cannot
// forget the check.
func NewPushover(token, user string) *Pushover {
	return &Pushover{token: token, user: user}
}

// Send posts one message to the configured user.
//
// The order is ARCHITECTURE.md's four-step procedure: Validate first, so a
// malformed message is never reported as "Pushover is off"; then the credential
// check, which answers ErrChannelDisabled and never reaches the HTTP layer; then
// the post.
//
// The body is FORM-ENCODED, not JSON: Pushover's API takes application/x-www-form-
// urlencoded and net/url's Values.Encode is what produces it, which also means the
// secrets are percent-encoded in the body rather than visible in a URL.
//
// A 2xx is not the whole answer here. Pushover answers 200 with {status: 1} when
// delivered and with {status: 0} when the request was rejected for a reason of its
// own, and its own words are that "repeating your same request will not work, no
// matter how many times you retry it" — so a status other than 1 is a permanent
// verdict and the row parks.
//
// THE VERDICT IS STRICT AND LIVES HERE, NOT IN THE SHARED CLASSIFIER: delivery
// requires HTTP 200 with an explicit JSON {"status": 1}. An empty body, "{}", a
// missing status key, a non-1 status, and a 204 cannot mark delivery. The shared
// verdict200 keeps its 204-is-success and "no verdict fields means success"
// behaviour because Discord's legitimate wait=false 204 and its message-object
// 200 rely on it; Pushover enforces its own 200 + status:1 rule in this method.
//
// THE FIVE-SECOND FLOOR: after a 5xx or a no-reply, Pushover's own guidance is
// that the same request may be repeated "no sooner than 5 seconds". Pushover
// publishes no Retry-After header, so this minimum is recorded on the outcome by
// the channel rather than parsed from a response — it is a floor the queue
// honours, not a constant a caller must guess.
func (p *Pushover) Send(ctx context.Context, msg Message) error {
	if err := msg.Validate(); err != nil {
		return err
	}
	if p.token == "" || p.user == "" {
		// The sentinel rides on the error so errors.Is works, for the reason
		// discord.go's note on the same arm gives.
		out, _ := classifySentinel(ErrChannelDisabled)
		out.Err = ErrChannelDisabled
		return &channelError{channel: "pushover", out: out, text: "notify: pushover: the channel is disabled"}
	}
	if !hostAllowed(p.endpoint(), pushoverHost) {
		// The refusal carries the ErrNotConfigured sentinel itself and the text
		// carries the channel's name and nothing secret — see discord.go's note
		// on the same arm, including why the pinned host is not in the text.
		return &channelError{
			channel: "pushover",
			out:     QueueOutcome{Err: ErrNotConfigured, Cause: CauseConfig},
			text:    "notify: pushover: refusing a destination that is not the configured one",
		}
	}

	form := url.Values{}
	form.Set("token", p.token)
	form.Set("user", p.user)
	form.Set("title", msg.Subject)
	form.Set("message", msg.Body)
	form.Set("priority", fmt.Sprintf("%d", pushoverPriority))

	resp, body, err := httpPostWith(ctx, "pushover", pushoverHost, p.endpoint(),
		"application/x-www-form-urlencoded", strings.NewReader(form.Encode()), p.httpClient())
	if err != nil {
		// A transport failure (including the no-reply timeout) is transient, and
		// the five-second minimum applies to it as well as to a 5xx.
		return withPushoverRetryFloor(err)
	}
	// The response body is closed on EVERY path out of this function; see
	// discord.go's note on the same defer.
	defer func() { _ = resp.Body.Close() }()
	// THE STRICT VERDICT, BEFORE any shared classification: Pushover accepts ONLY
	// an HTTP 200 with an explicit JSON {"status": 1}. An empty body, "{}", a
	// missing status key, a non-1 status, and a 204 cannot mark delivery. The
	// shared verdict200 keeps its 204-is-success and "no verdict fields means
	// success" behaviour because Discord's legitimate wait=false 204 and its
	// message-object 200 rely on it; Pushover enforces its own 200 + status:1
	// rule here, and an invalid verdict is the channel's own permanent cause
	// (CauseHTTP4xx), which QueueNext parks on attempt 1.
	if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
		verdict, verdictErr := decodeVerdict(body)
		if resp.StatusCode == http.StatusOK && verdictErr == nil &&
			verdict.Status != nil && *verdict.Status == pushoverStatusDelivered {
			return nil
		}
		// A 204 or any other non-200 2xx is not the documented success, and a
		// 200 whose body is unreadable or carries no explicit status 1 is not
		// a delivery either. An unreadable body is NOT a transport failure:
		// Pushover DID answer, so the row is parked on the channel's own
		// permanent cause exactly as a readable body without status 1 is.
		// The body is never quoted — Pushover's error object echoes the
		// offending parameter NAME, and logging it would log a secret's name.
		return &channelError{
			channel: "pushover",
			out:     QueueOutcome{Cause: CauseHTTP4xx},
			text:    fmt.Sprintf("notify: pushover: http %d did not carry status %d", resp.StatusCode, pushoverStatusDelivered),
		}
	}
	if _, err := classifyTransport("pushover", resp, nil, body, resp.Header, CauseHTTP4xx); err != nil {
		return withPushoverRetryFloor(err)
	}
	return nil
}

// withPushoverRetryFloor records the five-second minimum on a transient
// Pushover failure's outcome, preserving the error's dynamic type so
// errors.As still finds the outcomeCarrier and the existing channel error
// survives through %w. A permanent verdict (4xx, an invalid body verdict) is
// left alone: there is nothing to wait for, and QueueNext parks it on attempt 1.
//
// The mutation is in place on the *channelError rather than a wrapper, because
// a redundant wrapper would either hide the carrier from errors.As or add a
// second error text to the log line — both things this package's privacy rules
// forbid. A channelError carries its outcome by value, so the RetryAfter is
// written onto the copy the error already holds.
func withPushoverRetryFloor(err error) error {
	var ce *channelError
	if !errors.As(err, &ce) {
		return err
	}
	out := ce.QueueOutcome()
	switch out.Cause {
	case CauseHTTP5xx, CauseTimeout, CauseDNS, CauseRefused, CauseTLS, CauseTransport:
		// Transient: the vendor's five-second minimum is a floor over the
		// jitter. A Retry-After header that arrived is larger and wins; the
		// floor only fills the gap when no wait was named.
		if out.RetryAfter < pushoverRetryFloor {
			out.RetryAfter = pushoverRetryFloor
			ce.out = out
		}
	}
	return err
}

// httpClient is the client Send posts with: the one a test installed, or
// newChannelClient's.
func (p *Pushover) httpClient() *http.Client {
	if p.client != nil {
		return p.client
	}
	return newChannelClient()
}

// endpoint is where Send posts: the pinned host and the fixed path, with no
// credential in it. The token and the user key travel in the body, which is the
// property that makes this channel immune to the url.Error leak.
//
// destination is the test seam, and it is a POINTER so that "not set" is
// distinguishable from "set to the empty string" — an empty destination would be a
// URL that cannot be posted to, and falling back silently would hide a bug.
func (p *Pushover) endpoint() string {
	if p.destination != nil && *p.destination != nil {
		return **p.destination
	}
	return "https://" + pushoverHost + pushoverPath
}
