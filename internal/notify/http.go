package notify

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The one outbound HTTP client in internal/notify, and the security argument it
// carries rather than the code it hides.
//
// THIS PACKAGE MADE NO OUTBOUND HTTP BEFORE THIS FILE. Its only egress was SMTP to
// an operator-configured relay, so a Discord/Slack/Pushover channel breaks two
// invariants at once: lever becomes an HTTP POSTer, and if the credential is ever
// per-user the destination could in principle be named by user input. Everything
// below is the answer to one of those two facts.
//
// THE HOSTS ARE COMPILE-TIME CONSTANTS, and the comparison is EXACT EQUALITY on
// the lowercased ASCII host — never HasSuffix, where discord.com.evil.tld passes
// HasSuffix(host, "discord.com"). OWASP's SSRF sheet splits the defence into two
// cases and says they "are very different": Case 1 is "the application can only
// reach identified and trusted applications — the allowlist approach is available",
// and Case 2 is arbitrary destinations. This is Case 1 by construction: the
// legitimate destinations are three fixed hostnames, so a constructor that takes a
// URL REJECTS any host that is not the constant, and the credential is the only
// part a caller configures.
//
// That conversion is the whole argument, in one line: it turns "compromised
// account ⇒ lever attacks your internal network" into "compromised account ⇒ lever
// sends Discord a lot of messages", and the second is bounded by the vendor's own
// 429. It matters more here than in a tree with gosec enabled, because gosec is
// NOT enabled in .golangci.yml and nothing in the build checks it — the check is
// this file, the pinned constants, and the tests.
//
// REDIRECTS ARE REFUSED, NOT FOLLOWED. Every client here sets CheckRedirect to
// return http.ErrUseLastResponse, and the stdlib fact that justifies it is worth
// recording verbatim: "Client.CheckRedirect doc: 'If CheckRedirect is nil, the
// Client uses its default policy, which is to stop after 10 consecutive
// requests'" — and defaultCheckRedirect is literally a counter,
// `if len(via) >= 10 { return errors.New("stopped after 10 redirects") }; return
// nil`. The ONE mitigation the stdlib offers is worth nothing to these three
// channels: sensitive *headers* are dropped on a cross-domain redirect, but
// "Discord/Slack webhooks authenticate via a URL path token, not a header", so
// header-stripping protects nothing that a redirect would leak. A redirect is
// classified CauseRedirect, which QueueNext rule 6 parks — a re-attempt would ask
// the same question and get the same answer.
//
// THE TIMEOUT IS QUEUEHTTPTIMEOUT AND IT IS IMPORTED, NOT REDECLARED. It is
// declared in queue_policy.go beside the other queue constants because it is part of the
// delivery budget rather than of any one channel's, and because it matches
// email.go's sendTimeout: both bound one outbound send. This is the tree's FIRST
// outbound HTTP client with a deadline — internal/oidc uses http.DefaultClient,
// which has no Timeout — so "the client is bounded" is a new property of this
// package and the constant's home is where a reader will look for it.
//
// THE RESPONSE BODY IS BOUNDED AND CLOSED ON EVERY PATH. io.ReadAll over
// io.LimitReader at maxChannelResponseBytes, with the defer-discard-close shape
// internal/oidc's discovery already establishes: the body is a remote party's, an
// unbounded read is a memory exhaust, and .golangci.yml enables bodyclose with no
// exclusion, so every path — including the error paths — closes it. noctx is
// enabled in production, so every request here carries a context and none is
// built with http.NewRequest.
//
// NO InsecureSkipVerify, ANYWHERE, and no environment variable that turns one on.
// Certificate verification is the stdlib's default and stays the stdlib's default.
//
// THE CREDENTIAL LEAK, ARGUED IN FULL. http.Client.Do wraps a failure as
// &url.Error{Op, URL, Err} where URL is the FULL request URL, and for Discord and
// Slack the URL path IS the token. So `fmt.Errorf("notify: slack: %w", err)` on
// that error prints a working credential, and this file therefore never lets one
// of those errors' TEXT escape: every failure is rebuilt from the error's TYPE
// and the response's STATUS, and the wrapping is the channels' (channelError in
// httpclassify.go), never a %w of a *url.Error. The classification survives; the
// text does not. Pushover is IMMUNE and the immunity is a property of its API
// rather than of this code: Pushover's credentials travel in the POST body, so a
// URL that leaks carries no secret — which is exactly why its own doc says so
// instead of leaving a reader to assume the code was careful.
//
// WHAT THIS FILE DOES NOT DO, settled rather than omitted, in the shape
// internal/server's notifications handler uses for the same purpose:
//
//   - NO DNS-REBINDING DEFENCE. OWASP is explicit that "Domain allowlisting alone
//     does not prevent DNS rebinding", and the remedy is a DialContext or a
//     ControlContext that validates the resolved IPs while preserving the hostname
//     for SNI and certificate verification. It is NOT built, and the reason is
//     that the three hostnames are fixed, public and not attacker-controllable:
//     there is no path by which lever's own configuration or a notification's
//     payload chooses a host to resolve. "We pinned the hostname, therefore the
//     resolved IP is trusted" is a claim this file makes and this paragraph is
//     where it is written down, because a future reader would otherwise assume it
//     was ENFORCED. If a channel ever takes a caller-supplied URL — a Slack
//     "connect your workspace" flow, a Discord proxy — this becomes mandatory
//     rather than optional, and the fix is a DialContext that rejects
//     loopback/private/link-local/cloud-metadata addresses after resolution.
//   - NO RETRY INSIDE THE CLIENT. http.Client does not re-attempt, and neither
//     does this file: the retry policy is queue_policy.go's, and a transport that retried
//     on its own would double every budget the queue already spent.
//   - NO PROXY, NO CUSTOM TRANSPORT, NO CONNECTION POOLING KNOBS. The stdlib's
//     default transport is used, which pools per host — three hosts, one worker,
//     one in-flight send per channel.
//   - NO REQUEST LOGGING, and no response-body logging: see the credential-leak
//     paragraph and Pushover's error object, which echoes the offending parameter
//     NAME.
func newChannelClient() *http.Client {
	return &http.Client{
		// QueueHTTPTimeout bounds the WHOLE exchange: dial, TLS, request,
		// response headers and the body read. It is the queue's budget, imported
		// from queue_policy.go rather than restated here.
		Timeout: QueueHTTPTimeout,
		// Refuse every redirect. The response is returned as-is and classified
		// CauseRedirect, which parks the row: the URL that redirected is not the
		// URL lever is willing to post a credential to, and following it would
		// hand the token to whoever set the Location.
		CheckRedirect: noRedirect,
	}
}

// noRedirect is the CheckRedirect every channel client carries. It returns
// http.ErrUseLastResponse, which makes the client hand back the 3xx rather than
// follow it.
//
// It is a named function rather than an inline literal for one reason: the test
// that proves a 302 produces no second request has to install the SAME function on
// a client whose transport it has swapped for the fixture's, and an inline literal
// cannot be reached from a test. The behaviour is identical either way; the naming
// is what makes the property testable rather than asserted by inspection.
func noRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

// pinnedHost is one channel's only legal destination, and it is a constant
// because a destination a caller can name is an SSRF hole.
const (
	discordHost  = "discord.com"
	slackHost    = "hooks.slack.com"
	pushoverHost = "api.pushover.net"
)

// hostAllowed reports whether rawURL's host is EXACTLY wantHost, after lowercasing
// and stripping any port.
//
// It is exact equality on purpose, and the near-miss it exists to catch is
// HasSuffix: "discord.com.evil.tld" passes HasSuffix(host, "discord.com") and
// would hand lever's webhook token to an attacker's server. The port is stripped
// rather than rejected because a URL with an explicit :443 is the same host and
// refusing it would only produce a confusing rejection of a correct URL.
//
// THE SCHEME IS HTTPS AND NOTHING ELSE, and this used to accept `http` as well,
// which was a credential leak waiting for a typo: all three vendors serve HTTPS,
// no config validation exists, and `LEVER_DISCORD_WEBHOOK=http://discord.com/…`
// would have posted a LIVE WEBHOOK TOKEN IN CLEARTTEXT — a bearer credential on
// the wire, readable by anything between lever and discord.com, and the one
// secret this package's whole design exists to keep out of the open. url.Parse's
// own error rejects a non-HTTP(S) URL but accepts both HTTP schemes, so the
// scheme is refused HERE rather than left to the parser.
//
// THE HOST IS u.Hostname() AND NOT u.Host, and the reason is worth one sentence
// for a reader auditing this pin: Hostname() drops the port AND the USERINFO, so
// "https://evil.tld@discord.com/api/webhooks/…" passes the pin and posts to
// discord.com — the userinfo is ignored by the dialer rather than treated as a
// host, because Go's URL parser puts everything before the LAST "@" in User and
// everything after it in Host. It is safe, and it is safe because of what
// Hostname() does rather than because of anything this function checks.
//
// An empty host is refused: url.Parse("https:///x") is not an error, and an
// empty host is not a pinned one.
func hostAllowed(rawURL string, wantHost string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if u.Scheme != "https" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	return host == wantHost
}

// httpPostWith posts body to rawURL through client and returns the response, the
// bounded body and the error that produced them. It is the ONE entry point, and it
// is the only form because the other one was dead code: an earlier version carried
// `httpPost`, a wrapper that built the client itself and called this, whose doc
// called IT "the production entry point" while nothing in the tree called it. Every
// channel calls this one directly with newChannelClient()'s answer, so the three
// properties are still guaranteed — the guarantee is that the argument is always
// built by newChannelClient, and a test substitutes the trust store by passing a
// client whose TRANSPORT trusts the loopback certificate and nothing else.
//
// THE CONTRACT IS IN THREE PARTS, and each one is a rule above rather than a
// convention:
//
//   - rawURL's host MUST be the pinned constant for channel, and its scheme MUST be
//     https. The check is here rather than in each constructor alone so that a
//     channel which grows a second endpoint cannot forget it, and a refusal returns
//     an error that names the channel and the fact — never the URL.
//   - the response is returned AS RECEIVED, redirects included, with its body
//     already read and closed. The caller classifies it; nothing here decides
//     whether a status is good.
//   - on any failure the returned error is a *channelError carrying a Cause and
//     no URL, and the returned body is empty. There is no path that hands back a
//     *url.Error, because that error's text is a credential for two of the three
//     channels.
//
// channel is the name that appears in the error text and nothing else: it is a
// literal in the channel's own file, not a caller's input.
func httpPostWith(ctx context.Context, channel string, wantHost string, rawURL string, contentType string, body io.Reader, client *http.Client) (*http.Response, []byte, error) {
	if !hostAllowed(rawURL, wantHost) {
		// The refusal is stated WITHOUT the URL and WITHOUT the pinned hostname:
		// the URL is the only thing in it an attacker could have influenced, and
		// the sweep in http_fake_test.go asserts a channel's pinned host never
		// appears in an error's text — a log line carrying the host told an
		// attacker where lever posts. The channel name is a literal in the
		// channel's own file, so it is safe to say.
		return nil, nil, &channelError{
			channel: channel,
			out:     QueueOutcome{Cause: CauseConfig},
			text:    fmt.Sprintf("notify: %s: refusing a destination that is not the configured one", channel),
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, body)
	if err != nil {
		// NewRequestWithContext's error is a parse or an invalid-method error and
		// its text can quote the URL, so it is not wrapped — only reported as a
		// configuration fact.
		return nil, nil, &channelError{
			channel: channel,
			out:     QueueOutcome{Cause: CauseConfig},
			text:    fmt.Sprintf("notify: %s: the request could not be built", channel),
		}
	}
	req.Header.Set("Content-Type", contentType)

	// The client is built per call rather than shared. Three fixed hostnames, one
	// worker and one in-flight send per channel make connection pooling worth
	// nothing here, and a per-call client means no shared state for a future
	// channel to mutate by accident.
	resp, doErr := client.Do(req)
	if doErr != nil {
		// No response exists, so there is no body to close and no status to read.
		// classifyTransport turns doErr into a Cause and an error carrying no URL.
		// CauseTransport is the caller's default verdict; the transport-ERROR arm
		// classifies by TYPE and never consults it.
		_, classified := classifyTransport(channel, nil, doErr, nil, nil, CauseTransport)
		return nil, nil, classified
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxChannelResponseBytes))
		_ = resp.Body.Close()
	}()

	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxChannelResponseBytes))
	if readErr != nil {
		// A body read that failed AFTER the status arrived is a transport failure
		// rather than a verdict: the status may have been a 200 whose body never
		// finished, and reporting the status would report a success that was not
		// delivered. The response is still returned, already closed, so a caller
		// that wants the status can have it — the error says why it is not safe to
		// act on.
		_, classified := classifyTransport(channel, nil, readErr, nil, resp.Header, CauseTransport)
		return resp, nil, classified
	}
	return resp, bodyBytes, nil
}

// retryAfterOf reads the Retry-After header, in whichever of its two forms the
// server sent (queue_classify.go's parseRetryAfterSeconds takes both). A header the vendor
// did not send is zero, and zero means "the jitter decides" rather than "retry at
// once".
func retryAfterOf(hdr http.Header) time.Duration {
	if hdr == nil {
		return 0
	}
	return parseRetryAfterSeconds(hdr.Get("Retry-After"), time.Now())
}
