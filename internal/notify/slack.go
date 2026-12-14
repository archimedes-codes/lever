package notify

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

// Slack is the incoming-webhook channel: one POST of plain text to a URL whose
// path IS the credential.
//
// MESSAGE.TO IS A CHANNEL, NOT A PERSON. Slack's own words are that an incoming
// webhook URL "is specific to a single user and a single channel", so per-user
// delivery is impossible on this transport for the same reason it is impossible on
// Discord: the address is baked into the URL at creation. Message.To is still
// validated — it is the channel id the webhook addresses — and an empty one is a
// validation failure rather than a default. Per-user delivery is its own card.
//
// THE CREDENTIAL LEAK, AND THE ONE THING THIS FILE DOES DIFFERENTLY. The webhook
// URL is https://hooks.slack.com/services/<T>/<B>/<token>, so a wrapped url.Error
// would print a working credential. Every failure goes through classifyTransport
// for that reason. The second difference is the BODY: Slack's success response is
// the two bytes "ok", which is not JSON, so this file compares the trimmed body to
// "ok" and PARSES NOTHING. A json.Decoder on it returns "invalid character 'o'",
// which looks exactly like a transport error and would be classified retryable by
// retry.go's io.ErrUnexpectedEOF-adjacent arms — trap 1 in httpclassify.go's doc.
//
// NO RATE CONSTANT IS ENCODED. Slack publishes one message per second per channel
// and answers a burst with 429 plus a Retry-After header whose documented example
// is 30 seconds. That wait is LONGER than the synchronous retry path's whole 2.25
// s budget, which is the argument for the queue; the number itself is read from the
// response and never hardcoded, because a hardcoded 1 s would be wrong for every
// deployment that shares a channel with anything else.
type Slack struct {
	// webhookURL is the whole URL, and the last path segment IS the credential. It
	// is stored as given, so there is no second copy of the secret in memory and no
	// path that can log its parts.
	webhookURL string
	// destination is what Send posts to. It is webhookURL in production and a
	// test's loopback URL in a test — a POINTER so "not set" stays distinguishable
	// from "set to empty". See discord.go's note on the same field, including why
	// the seam is unexported.
	destination **string
	// client is the HTTP client Send posts with; nil means newChannelClient's. See
	// discord.go's note on the same field.
	client *http.Client
}

// slackOKBody is Slack's entire success response. It is compared, never parsed.
const slackOKBody = slackOK

// NewSlack returns a Slack notifier for the given incoming-webhook URL.
//
// An empty URL produces a notifier whose Send answers ErrChannelDisabled rather
// than ErrNotConfigured, for the fan-out's reason: "this one channel is off" is
// skipped so the other channels answer, while "this notifier cannot deliver
// anything" parks a queued row on attempt 1.
//
// A URL whose host is not hooks.slack.com is refused at send time with
// CauseConfig, inside httpPostWith, so a channel that grows a second endpoint cannot
// forget the check. The constructor does not reject it eagerly: a deployment's
// configuration is loaded before this package is wired, and a notifier that could
// not be built would take the whole process down rather than one channel.
func NewSlack(webhookURL string) *Slack {
	return &Slack{webhookURL: webhookURL}
}

// Send posts one message to the configured webhook.
//
// The order is ARCHITECTURE.md's four-step procedure: Validate first, so a
// malformed message is never reported as "Slack is off"; then the credential check,
// which answers ErrChannelDisabled and never reaches the HTTP layer; then the post.
// The response is classified by classifyTransport and then compared to "ok" — in
// that order, because a 429's body is JSON and a 200's is not.
//
// Slack's incoming webhooks accept a plain-text body rather than JSON, so lever
// posts the rendered content and nothing else: there is no channel field to set, no
// thread to reply in and no icon to choose. That is the whole of what this channel
// offers, and it is why the subject and the body are joined rather than composed.
func (s *Slack) Send(ctx context.Context, msg Message) error {
	if err := msg.Validate(); err != nil {
		return err
	}
	if s.webhookURL == "" {
		// The sentinel rides on the error so errors.Is works, for the reason
		// discord.go's note on the same arm gives.
		out, _ := classifySentinel(ErrChannelDisabled)
		out.Err = ErrChannelDisabled
		return &channelError{channel: "slack", out: out, text: "notify: slack: the channel is disabled"}
	}
	destination := s.endpoint()
	if !hostAllowed(destination, slackHost) {
		// The refusal carries the ErrNotConfigured sentinel itself and the text
		// carries the channel's name and nothing secret — see discord.go's note
		// on the same arm, including why the pinned host is not in the text.
		return &channelError{
			channel: "slack",
			out:     QueueOutcome{Err: ErrNotConfigured, Cause: CauseConfig},
			text:    "notify: slack: refusing a destination that is not the configured one",
		}
	}

	resp, body, err := httpPostWith(ctx, "slack", slackHost, destination, "text/plain; charset=utf-8",
		strings.NewReader(renderSlackContent(msg)), s.httpClient())
	if err != nil {
		return err
	}
	// The response body is closed on EVERY path out of this function; see
	// discord.go's note on the same defer.
	defer func() { _ = resp.Body.Close() }()
	// Trap 1, in its true order: Slack's success body is the two bytes "ok" and is
	// NOT JSON, so the comparison runs BEFORE any body-decoding verdict and a real
	// "ok" is a success no matter what a decoder would have made of it. The
	// classifier's 2xx arm is asked only once the body is NOT "ok": at that point
	// the body is either a non-2xx (the classifier owns the verdict) or a 2xx whose
	// body is neither "ok" nor readable JSON, and the catch-all retries rather than
	// reporting a delivery that may not have happened.
	if strings.TrimSpace(string(body)) == slackOKBody && resp.StatusCode >= 200 && resp.StatusCode <= 299 {
		return nil
	}
	if _, err := classifyTransport("slack", resp, nil, body, resp.Header, CauseTransport); err != nil {
		return err
	}
	return &channelError{
		channel: "slack",
		out:     QueueOutcome{Cause: CauseTransport},
		text:    fmt.Sprintf("notify: slack: http %d did not answer %q", resp.StatusCode, slackOKBody),
	}
}

// renderSlackContent builds the text of the message.
//
// The subject and the body are joined, because Slack's incoming webhook has no
// subject line and dropping the subject would drop the only part that says WHICH
// event happened.
//
// The only escaping this channel requires is Slack's own — "&", "<" and ">" become
// HTML entities — and it is applied because Slack renders the text as markup and a
// body containing "<" would otherwise be read as the start of a link. It is the
// whole of the escaping any of the three channels needs, and it only matters if the
// prose ever varies: today's pairs are two fixed literals.
func renderSlackContent(msg Message) string {
	content := msg.Subject + "\n\n" + msg.Body
	return slackEscape.Replace(content)
}

// httpClient is the client Send posts with: the one a test installed, or
// newChannelClient's.
func (s *Slack) httpClient() *http.Client {
	if s.client != nil {
		return s.client
	}
	return newChannelClient()
}

// endpoint is where Send posts: the configured webhook URL, or the destination a
// test installed. The pointer is the seam and it is unexported, so no caller
// outside the package can reach past the pin.
func (s *Slack) endpoint() string {
	if s.destination != nil && *s.destination != nil {
		return **s.destination
	}
	return s.webhookURL
}

// slackEscape replaces the three characters Slack treats as markup with their
// entities. It is a strings.Replacer rather than a loop so the three replacements
// happen in ONE pass — a sequential strings.Replace chain would double-escape the
// "&" in "&lt;".
var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
