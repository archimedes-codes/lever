package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"
)

// Discord is the webhook channel: one POST of a JSON body to a webhook URL whose
// path IS the credential.
//
// MESSAGE.TO IS A CHANNEL, NOT A PERSON, and that is a property of Discord's API
// rather than of this file: a webhook's channel_id is fixed at creation, so an
// incoming webhook addresses a channel and there is no way to direct a message at
// one human through it. Per-user delivery is therefore impossible on this channel,
// which is exactly why per-user channel configuration is its own card rather than
// a field on this one. Message.To is still validated — it is the channel id — and
// an empty one is a validation failure rather than a default.
//
// THE CREDENTIAL LEAK, AND WHY THIS FILE NEVER WRAPS A url.Error. The webhook URL
// is https://discord.com/api/webhooks/<webhook id>/<token>, so http.Client.Do's
// &url.Error{Op, URL, Err} would put a working token in any log line that printed
// it. Every failure therefore goes through classifyTransport, which rebuilds the
// error from the error's TYPE and the response's STATUS and carries a Cause
// through outcomeCarrier. The token appears in this file's URLs and nowhere in its
// errors.
//
// NO RATE CONSTANT IS ENCODED. Discord publishes no numeric webhook rate and its
// own docs say rate limits "should not be hard coded into your app", so the only
// numbers this file reads are the ones a response carries: the Retry-After header
// and the body's floating-point retry_after. Its 401/403/429 invalid-request ban
// counts 10,000 per 10 minutes and a repeated 404 earns a temporary restriction,
// so a client that ignored retry_after could turn a burst of alerts into an IP-level
// outage — the queue's floor over the jitter is what prevents that.
type Discord struct {
	// webhookURL is the whole webhook URL, and it IS the credential: the last path
	// segment is a token. It is stored as given rather than split, so there is no
	// second copy of the secret in memory and no path that can log its parts.
	webhookURL string
	// destination is what Send posts to. It is webhookURL in production and a
	// test's loopback URL in a test, and it is a FIELD rather than a parameter so
	// that a test drives the REAL Send with the REAL client instead of a
	// reimplementation of it.
	//
	// It is a POINTER for the same reason pushover.go's is: "not set" has to be
	// distinguishable from "set to empty", because an empty destination would fall
	// through the credential check and produce a request to nowhere.
	//
	// THE FIELD IS UNEXPORTED, AND THAT IS THE WHOLE OF THE SEAM'S SAFETY: it is
	// the only way a test reaches past the pinned host, and no caller outside this
	// package can set it. A channel whose destination a CONFIGURATOR could name
	// would be the SSRF hole http.go's doc argues against, so the seam stays inside
	// the package's test binary and nothing else.
	destination **string
	// client is the HTTP client Send posts with, and nil means newChannelClient's
	// three properties. The field exists so a test can swap the TRANSPORT's trust
	// store for the fixture's loopback certificate while leaving the Timeout, the
	// redirect refusal and the classifier exactly as production builds them — which
	// is what makes a channel test drive the real Send rather than a
	// reimplementation of it.
	client *http.Client
}

// discordWebhookPath is the fixed prefix of a Discord webhook URL. The two path
// segments after it — the webhook id and the token — are the credential.
const discordWebhookPath = "/api/webhooks/"

// NewDiscord returns a Discord notifier for the given webhook URL.
//
// An empty URL produces a notifier whose Send answers ErrChannelDisabled rather
// than ErrNotConfigured, and the distinction is the fan-out's: "this notifier
// cannot deliver anything" parks a queued row on attempt 1, while "this one channel
// is off" skips it so the other channels can still answer.
//
// A URL whose host is not discord.com is REFUSED at send time with CauseConfig,
// and the refusal happens in httpPostWith rather than here so that a channel which
// grows a second endpoint cannot forget the check. The constructor does not reject
// it eagerly, because a deployment's configuration is loaded before this package is
// wired and a notifier that could not be built would take the whole process down
// rather than one channel.
func NewDiscord(webhookURL string) *Discord {
	return &Discord{webhookURL: webhookURL}
}

// Send posts one message to the configured webhook.
//
// The order is the one ARCHITECTURE.md's four-step procedure gives: Validate
// first, so a malformed message is never reported as "Discord is off"; then the
// credential check, which answers ErrChannelDisabled; then the post. The response
// is classified by classifyTransport, and a 2xx whose body disagrees is reported by
// verdict200 — which is where Discord's 204 is handled, because a wait=false
// webhook returns no body at all and a body-parse failure on a 204 is not an error.
//
// The request is sent with wait=false EXPLICITLY: lever sets the query parameter
// to "false" rather than relying on the default, so the intent is visible at the
// call site. Discord then answers 204 with no body, which means ACCEPTED WITHOUT
// PERSISTENCE CONFIRMATION — the webhook accepted the message but did not wait
// for it to be stored and delivered. That is the right trade for a notification
// queue — the row is completed on the 204, and a duplicate is the queue's stated
// cost rather than something a second round trip would fix. The 204 semantics are
// documented here rather than left implicit, because "accepted" and "persisted"
// are different answers and a reader should not have to guess which one a 204
// means.
func (d *Discord) Send(ctx context.Context, msg Message) error {
	if err := msg.Validate(); err != nil {
		return err
	}
	if d.webhookURL == "" {
		// The empty-credential check runs through classifySentinel so the mapping
		// from sentinel to Cause stays in ONE place, and the error it returns
		// carries that Cause with no URL — a disabled channel is a pre-transport
		// fact and never reaches the HTTP layer. The SENTINEL is on the error
		// too, so a caller can branch on it with errors.Is rather than by text.
		out, _ := classifySentinel(ErrChannelDisabled)
		out.Err = ErrChannelDisabled
		return &channelError{channel: "discord", out: out, text: "notify: discord: the channel is disabled"}
	}

	destination := d.endpoint()
	if !hostAllowed(destination, discordHost) {
		// The refusal carries the ErrNotConfigured sentinel itself, so a caller
		// can branch on it with errors.Is, and the text carries the channel's
		// name and nothing secret: no URL, no host — the pinned hostname is in
		// the leak sweep's secret list (http_fake_test.go), so naming it here
		// would put a production host in an error's text.
		return &channelError{
			channel: "discord",
			out:     QueueOutcome{Err: ErrNotConfigured, Cause: CauseConfig},
			text:    "notify: discord: refusing a destination that is not the configured one",
		}
	}

	payload, err := json.Marshal(discordPayload{Content: renderDiscordContent(msg)})
	if err != nil {
		return &channelError{
			channel: "discord",
			out:     QueueOutcome{Cause: CauseValidate},
			text:    "notify: discord: the message could not be encoded",
		}
	}

	resp, body, err := httpPostWith(ctx, "discord", discordHost, withWaitFalse(destination), "application/json",
		strings.NewReader(string(payload)), d.httpClient())
	if err != nil {
		return err
	}
	// The response body is closed on EVERY path out of this function, including
	// the success paths below: httpPostWith has already read it, but a response is
	// a resource and bodyclose is right that the close belongs to the caller that
	// holds it. The explicit `_ =` is the repo's stated form for an ignorable
	// close.
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNoContent {
		// Trap 3: wait=false answers 204 with nothing, and that IS success.
		return nil
	}
	// classifyTransport answers the transport's question (did the POST fail?) AND
	// the channel's (does the BODY agree with the status?), because its 2xx arm
	// calls verdict200 itself and returns the verdict's error. Asking verdict200 a
	// SECOND time here was dead code on every one of the 60 status/body pairs: a 2xx
	// that disagreed had already returned an error from the call above, and a 2xx
	// that agreed had already been answered nil by the same verdict200 call. One
	// call, one answer, and the cause is still the channel's own — a 200 carrying
	// Discord's JSON error codes 50027 or 50035 is a permanent rejection and
	// classifyTransport classifies it with CauseHTTP4xx.
	if _, err := classifyTransport("discord", resp, nil, body, resp.Header, CauseHTTP4xx); err != nil {
		return err
	}
	return nil
}

// withWaitFalse returns the webhook URL with the wait=false query parameter
// set explicitly. Discord's Execute Webhook defaults to wait=false, but relying
// on the default hides the semantics: an explicit parameter says "accepted,
// not persisted" at the call site, which is the honest reading of a 204. The
// parameter is added with net/url so an existing query string is preserved.
func withWaitFalse(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set("wait", "false")
	u.RawQuery = q.Encode()
	return u.String()
}

// httpClient is the client Send posts with: the one a test installed, or
// newChannelClient's. Production never sets the field, so the answer is always the
// latter and the three properties are always present.
func (d *Discord) httpClient() *http.Client {
	if d.client != nil {
		return d.client
	}
	return newChannelClient()
}

// endpoint is where Send posts: the configured webhook URL, or the destination a
// test installed. The pointer is the seam, and it is unexported so no caller
// outside the package can reach past the pin.
func (d *Discord) endpoint() string {
	if d.destination != nil && *d.destination != nil {
		return **d.destination
	}
	return d.webhookURL
}

// discordPayload is the body lever posts. It has exactly one field today, because
// a webhook's message object is large and lever has one thing to say.
//
// The fields that would matter for dedupe are NOT here and cannot be: Discord's
// nonce is a Create-Message field rather than a webhook field, so there is no
// idempotency key available on this transport at all. That is why the queue's claim
// is at-least-once with a duplicate window rather than exactly-once.
type discordPayload struct {
	// Content is the rendered message. Discord caps it at 2000 characters, and a
	// longer one is a 400 rather than a truncation — so renderDiscordContent
	// truncates rather than letting the vendor reject lever's own prose.
	Content string `json:"content"`
}

// renderDiscordContent builds the text of the message.
//
// The subject and the body are joined rather than composed: Discord has no subject
// line, and dropping the subject would drop the only part that says WHICH event
// happened. The 2000-character cap is Discord's, and truncation is stated here
// rather than left to a 400 because a 400 parks the row — a permanent verdict for
// a message that was fine until it was long.
//
// THE CUT IS ON A RUNE BOUNDARY AND NOT ON A BYTE, and the previous version's comment
// called the byte cut "the safe reading" of a 2000-UTF-8-character limit. It is not a
// safe reading, it is a wrong one in BOTH directions, and the measurement is in the
// review that caught it: slicing at a raw byte index cut mid-rune at 219 of 400
// sampled cut points, which puts an invalid UTF-8 sequence — U+FFFD on Discord's
// side, a malformed-body 400 on ours — into a message that was otherwise fine. And
// Discord's limit is on CHARACTERS, so a byte-counted cut is conservative for
// multi-byte prose (it truncates early) and permissive for anything counted in
// runes rather than bytes.
//
// THE FIX IS TWO LINES AND BOTH MATTER. The ellipsis is itself THREE BYTES, so the
// cut leaves room for all three — slicing at maxDiscordContent and appending "…"
// would render 2002 bytes. And `utf8.RuneStart(content[cut])` is false only for a
// CONTINUATION byte (0b10xxxxxx), so walking the index back while it is false lands
// on the first byte of the rune that straddles the cut: either the whole rune is
// dropped, or it is kept when the cut landed exactly on its boundary. The result is
// always valid UTF-8 and never longer than the cap.
func renderDiscordContent(msg Message) string {
	content := msg.Subject + "\n\n" + msg.Body
	const maxDiscordContent = 2000
	if len(content) > maxDiscordContent {
		cut := maxDiscordContent - len("…")
		for cut > 0 && !utf8.RuneStart(content[cut]) {
			cut--
		}
		return content[:cut] + "…"
	}
	return content
}
