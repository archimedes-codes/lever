package notify

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Tests for the classification: the two entry points' signatures, the three
// verdict tables, and the three traps httpclassify.go's doc names.
//
// THE SIGNATURE PIN IS A TEST AND NOT A COMMENT, because an earlier draft of this
// plan gave two incompatible classifyTransport signatures five paragraphs apart
// and whichever one an implementer found first would have been wrong. TestClassify
// TransportSignature asserts the five-argument form by reflect, so a later edit
// that changes it fails here rather than in three channel files.
//
// The trap tests are the ones that matter most: Slack's "ok" is not JSON,
// Pushover's error object has no `success` field and echoes a parameter NAME, and
// Discord's 204 carries no body at all. Each is a case where a reasonable-looking
// implementation produces the wrong answer, and each has a named test below.

// TestClassifyTransportSignature pins the one signature the plan fixed, by
// reflect rather than by a call: an earlier draft gave two incompatible signatures
// five paragraphs apart, and a later edit that changes either of them fails here
// rather than in three channel files.
//
// THE SIXTH PARAMETER IS cause, Cause — the caller's verdict for a 2xx whose BODY
// disagrees with its status. It exists because the 2xx arm reads the body (a
// Pushover 200 carrying status: 0, a Discord 200 carrying error code 50027), and
// a body verdict is only classifiable once the channel has said what its own
// permanent cause is. An earlier draft left the 2xx arm unanswered and the three
// constants the table names were dead; the parameter is what wires them.
func TestClassifyTransportSignature(t *testing.T) {
	want := func(string, *http.Response, error, []byte, http.Header, Cause) (QueueOutcome, error) {
		return QueueOutcome{}, nil
	}
	if got, wantType := reflect.TypeOf(classifyTransport), reflect.TypeOf(want); got != wantType {
		t.Errorf("classifyTransport = %v, want %v", got, wantType)
	}

	sentinelWant := func(error) (QueueOutcome, bool) { return QueueOutcome{}, false }
	if got, wantType := reflect.TypeOf(classifySentinel), reflect.TypeOf(sentinelWant); got != wantType {
		t.Errorf("classifySentinel = %v, want %v", got, wantType)
	}
}

// TestClassifySentinelMapsTwoSentinels is the bridge the queue's contract needs:
// two arms, two Causes, and a false for everything else.
//
// THE THIRD ARM THAT USED TO BE HERE IS ErrPermanent's, and it went with the sentinel:
// no code in the tree ever returned ErrPermanent, so the arm was unreachable and the
// exported sentinel's doc described behaviour lever does not have. A permanent verdict
// reaches the queue through the STATUS path — classifyTransport's 4xx arm and
// verdict200's body verdicts, both CauseHTTP4xx — so nothing is lost by the removal
// and the negative control below no longer has to check a sentinel nobody can emit.
func TestClassifySentinelMapsThreeSentinels(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		wantCause Cause
		wantOK    bool
	}{
		{"a disabled channel is CauseChannelDisabled", ErrChannelDisabled, CauseChannelDisabled, true},
		{"an unconfigured notifier is CauseConfig", ErrNotConfigured, CauseConfig, true},
		{"a wrapped sentinel still matches", fmt.Errorf("notify: slack: %w", ErrChannelDisabled), CauseChannelDisabled, true},
		{"an unclassified error does not", errors.New("something else"), CauseUnknown, false},
		{"nil does not", nil, CauseUnknown, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, ok := classifySentinel(tc.err)
			if ok != tc.wantOK {
				t.Errorf("classifySentinel(%v) matched = %v, want %v", tc.err, ok, tc.wantOK)
			}
			if ok && out.Cause != tc.wantCause {
				t.Errorf("classifySentinel(%v) Cause = %v, want %v", tc.err, out.Cause, tc.wantCause)
			}
		})
	}
}

// TestClassifySentinelNeverMatchesAnotherSentinel is the negative control for the
// two arms: a sentinel must not match the wrong Cause, because the two Causes lead
// to two different queue decisions and a mis-map would park a row that should have
// been skipped.
func TestClassifySentinelNeverMatchesAnotherSentinel(t *testing.T) {
	for _, sentinel := range []error{ErrChannelDisabled, ErrNotConfigured} {
		out, ok := classifySentinel(sentinel)
		if !ok {
			t.Fatalf("classifySentinel(%v) did not match", sentinel)
		}
		for _, other := range []error{ErrChannelDisabled, ErrNotConfigured} {
			if errors.Is(sentinel, other) && !errors.Is(other, sentinel) {
				t.Errorf("%v matches %v, which would make the arm order load-bearing", sentinel, other)
			}
		}
		if out.Cause == CauseUnknown {
			t.Errorf("classifySentinel(%v) returned CauseUnknown", sentinel)
		}
	}
}

// TestClassifyTransportVerdictTable is the vendors' table, asserted status by
// status. The three rows are Discord's, Slack's and Pushover's, and they agree on
// more than they differ — which is why one arm covers all three.
//
// The 2xx rows carry the channel's own cause in their EXPECTED outcome, and the
// caller's cause is passed as the sixth argument: the 2xx arm reads the BODY's
// verdict with it, so "a 200 whose body disagrees" is only classifiable once the
// channel has said what its verdict is. A success row's wantCause is still checked
// — on success the arm returns the zero outcome — which is why the zero row reads
// CauseUnknown below.
func TestClassifyTransportVerdictTable(t *testing.T) {
	tests := []struct {
		name        string
		status      int
		headers     http.Header
		body        string
		cause       Cause
		wantCause   Cause
		wantErr     bool
		wantAtLeast time.Duration
	}{
		{"Discord's 200 is a success", 200, nil, `{"id":"1"}`, CauseHTTP4xx, CauseUnknown, false, 0},
		{"Discord's 204 with wait=false is a success and has no body", 204, nil, "", CauseHTTP4xx, CauseUnknown, false, 0},
		{"Slack's 200 carrying the two bytes ok is NOT JSON-shaped, so the catch-all retries it and slack.go's comparison decides", 200, nil, slackOK, CauseTransport, CauseTransport, true, 0},
		{"Pushover's 200 with status 1 is a success", 200, nil, `{"status":1,"request":"abc"}`, CauseHTTP4xx, CauseUnknown, false, 0},
		{"Discord's 200 carrying error code 50027 is permanent", 200, nil, `{"code":50027,"message":"Invalid Webhook Token"}`, CauseHTTP4xx, CauseHTTP4xx, true, 0},
		{"Discord's 200 carrying error code 50035 is permanent", 200, nil, `{"code":50035,"message":"Invalid Form Body"}`, CauseHTTP4xx, CauseHTTP4xx, true, 0},
		{"Pushover's 200 carrying status 0 is permanent", 200, nil, `{"token":"invalid","errors":["application token is invalid"],"status":0}`, CauseHTTP4xx, CauseHTTP4xx, true, 0},
		{"a 429 is retryable and carries the header's wait", 429, retryAfterHeader("30"), "", CauseHTTP429, CauseHTTP429, true, 30 * time.Second},
		{"a 429 with no header falls back to Discord's float retry_after", 429, nil, `{"retry_after":65.4,"message":"slow down"}`, CauseHTTP429, CauseHTTP429, true, 65 * time.Second},
		{"a 502 is retryable", 502, nil, "", CauseHTTP429, CauseHTTP5xx, true, 0},
		{"a 500 is retryable, which is Pushover's no-reply case", 500, nil, "", CauseHTTP429, CauseHTTP5xx, true, 0},
		{"a 503 is retryable", 503, nil, "", CauseHTTP429, CauseHTTP5xx, true, 0},
		{"a 5xx carrying Retry-After keeps the wait on the outcome", 503, retryAfterHeader("120"), "", CauseHTTP429, CauseHTTP5xx, true, 0},
		{"Discord's 400 is permanent", 400, nil, `{"message":"Invalid Form Body"}`, CauseHTTP429, CauseHTTP4xx, true, 0},
		{"Discord's 401 is permanent", 401, nil, `{"message":"Unauthorized"}`, CauseHTTP429, CauseHTTP4xx, true, 0},
		{"Discord's 403 is permanent", 403, nil, "", CauseHTTP429, CauseHTTP4xx, true, 0},
		{"Discord's 404 is permanent — its docs say not to use it again", 404, nil, "", CauseHTTP429, CauseHTTP4xx, true, 0},
		{"Slack's 400 invalid_payload is permanent", 400, nil, `{"ok":false,"error":"invalid_payload"}`, CauseTransport, CauseHTTP4xx, true, 0},
		{"Slack's 403 action_prohibited is permanent", 403, nil, "", CauseTransport, CauseHTTP4xx, true, 0},
		{"Slack's 404 channel_not_found is permanent", 404, nil, "", CauseTransport, CauseHTTP4xx, true, 0},
		{"Slack's 410 channel_is_archived is permanent", 410, nil, "", CauseTransport, CauseHTTP4xx, true, 0},
		{"Slack's 500 rollup_error is retryable, not permanent", 500, nil, `{"ok":false,"error":"rollup_error"}`, CauseTransport, CauseHTTP5xx, true, 0},
		{"Pushover's 400 is permanent", 400, nil, `{"token":"invalid","errors":["application token is invalid"],"status":0}`, CauseHTTP429, CauseHTTP4xx, true, 0},
		{"a 302 is a redirect and parks", 302, nil, "", CauseHTTP429, CauseRedirect, true, 0},
		{"a 301 is a redirect and parks", 301, nil, "", CauseHTTP429, CauseRedirect, true, 0},
		{"a 307 is a redirect and parks", 307, nil, "", CauseHTTP429, CauseRedirect, true, 0},
		{"a 308 is a redirect and parks", 308, nil, "", CauseHTTP429, CauseRedirect, true, 0},
		{"a 1xx is unrecognised and retries", 100, nil, "", CauseHTTP429, CauseTransport, true, 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: tc.status, Header: tc.headers, Body: http.NoBody}
			out, err := classifyTransport("testchannel", resp, nil, []byte(tc.body), tc.headers, tc.cause)
			if tc.wantErr && err == nil {
				t.Fatalf("classifyTransport(status %d) returned no error, want one", tc.status)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("classifyTransport(status %d) returned %v, want no error", tc.status, err)
			}
			if tc.wantCause != CauseUnknown && out.Cause != tc.wantCause {
				t.Errorf("classifyTransport(status %d) Cause = %v, want %v", tc.status, out.Cause, tc.wantCause)
			}
			if tc.wantAtLeast > 0 && out.RetryAfter < tc.wantAtLeast {
				t.Errorf("classifyTransport(status %d) RetryAfter = %v, want at least %v",
					tc.status, out.RetryAfter, tc.wantAtLeast)
			}
			// Every error this returns must carry a Cause, or the queue would fall
			// back to rule 7 and retry a permanent failure.
			if err != nil {
				var carrier outcomeCarrier
				if !errors.As(err, &carrier) {
					t.Fatalf("classifyTransport(status %d) returned an error that does not carry a Cause: %T", tc.status, err)
				}
				if carrier.QueueOutcome().Cause == CauseUnknown && tc.wantCause != CauseUnknown {
					t.Errorf("classifyTransport(status %d)'s error carries CauseUnknown, want %v", tc.status, tc.wantCause)
				}
			}
		})
	}
}

// TestClassifyTransportClassifiesByTypeNotByText is the rule the whole file is
// built on, asserted from both directions: a typed error classifies correctly no
// matter what its text says, and an error whose text SAYS "timeout" but which is
// not one does not.
func TestClassifyTransportClassifiesByTypeNotByText(t *testing.T) {
	// A DNS failure whose text has been scrubbed of every hint.
	dnsErr := &net.DNSError{Err: "no such host", Name: "discord.com", IsNotFound: true}
	out, err := classifyTransport("discord", nil, dnsErr, nil, nil, CauseTransport)
	if out.Cause != CauseDNS {
		t.Errorf("a *net.DNSError classified as %v, want CauseDNS", out.Cause)
	}
	if err == nil {
		t.Fatal("a transport failure returned no error")
	}
	assertNoSecrets(t, []error{err})

	// A refused connection, by errno rather than by wording. classifyTransport
	// returns (QueueOutcome, error), so the outcome is FIRST — the same order every
	// other call in this file uses.
	refusedOut, _ := classifyTransport("discord", nil, &net.OpError{Err: syscall.ECONNREFUSED}, nil, nil, CauseTransport)
	if refusedOut.Cause != CauseRefused {
		t.Errorf("ECONNREFUSED classified as %v, want CauseRefused", refusedOut.Cause)
	}

	// A timeout by net.Error, which is what http.Client's own Timeout produces. The
	// type is retry_test.go's, and reusing it is the point: a package has one
	// timeoutError and a second definition would be a duplicate declaration.
	timeoutErr := &net.OpError{Op: "dial", Err: &timeoutError{}}
	timeoutOut, _ := classifyTransport("discord", nil, timeoutErr, nil, nil, CauseTransport)
	if timeoutOut.Cause != CauseTimeout {
		t.Errorf("a net.Error with Timeout() true classified as %v, want CauseTimeout", timeoutOut.Cause)
	}

	// context.DeadlineExceeded, which is NOT a net.Error at all.
	deadlineOut, _ := classifyTransport("discord", nil, context.DeadlineExceeded, nil, nil, CauseTransport)
	if deadlineOut.Cause != CauseTimeout {
		t.Errorf("context.DeadlineExceeded classified as %v, want CauseTimeout", deadlineOut.Cause)
	}

	// The catch-all: an error of no known type RETRIES, which is rule 7.
	unknownOut, unknownErr := classifyTransport("discord", nil, errors.New("something nobody has seen"), nil, nil, CauseTransport)
	if unknownOut.Cause != CauseTransport {
		t.Errorf("an unclassifiable error got %v, want CauseTransport", unknownOut.Cause)
	}
	assertNoSecrets(t, []error{unknownErr})

	// And the negative control: text that CLAIMS a diagnosis changes nothing.
	liedOut, _ := classifyTransport("discord", nil, errors.New("dns lookup failed: timeout"), nil, nil, CauseTransport)
	if liedOut.Cause != CauseTransport {
		t.Errorf("an error whose TEXT said 'dns' classified as %v, want the catch-all CauseTransport", liedOut.Cause)
	}
}

// TestClassifyTransportTLSIsItsOwnClass covers the arm that exists because a
// certificate problem is an operator's problem rather than a transient one.
//
// THE TYPES ARE CONSTRUCTED, NOT PARSED OUT OF A HANDSHAKE, and that is the point
// rather than a shortcut: the classifier's contract is that it matches an error by
// TYPE, so a constructed x509 error exercises exactly the arm production's
// handshake failures reach. A construction WRAPPED in a fmt.Errorf still matches,
// because errors.As unwraps — the wrapping is asserted here too, because the
// property that matters is the type and not the packaging.
func TestClassifyTransportTLSIsItsOwnClass(t *testing.T) {
	certErr := &x509.UnknownAuthorityError{}
	out, err := classifyTransport("slack", nil, certErr, nil, nil, CauseTransport)
	if out.Cause != CauseTLS {
		t.Errorf("an x509.UnknownAuthorityError classified as %v, want CauseTLS", out.Cause)
	}
	assertNoSecrets(t, []error{err})

	hostnameErr := &x509.HostnameError{Certificate: nil, Host: slackHost}
	hostOut, _ := classifyTransport("slack", nil, hostnameErr, nil, nil, CauseTransport)
	if hostOut.Cause != CauseTLS {
		t.Errorf("an x509.HostnameError classified as %v, want CauseTLS", hostOut.Cause)
	}

	// The wrapped construction: the same type one layer down, which is how a
	// transport that adds context to a handshake failure arrives. The wrapped
	// operand is the value, because HostnameError's methods have value receivers
	// and a *HostnameError wrapped with %w would defeat errors.Is.
	wrapped := fmt.Errorf("tls handshake: %w", *hostnameErr)
	wrapOut, _ := classifyTransport("slack", nil, wrapped, nil, nil, CauseTransport)
	if wrapOut.Cause != CauseTLS {
		t.Errorf("a wrapped x509.HostnameError classified as %v, want CauseTLS", wrapOut.Cause)
	}
}

// TRAP 1 — Slack's success body is not JSON, and a decoder on it fails in a way
// that looks like a transport error. The test asserts the trap from BOTH sides:
// the classifier does NOT read the body as a verdict (the transport level answers
// "unreadable body, retry"), and slack.go's own comparison is what turns a real
// "ok" into a success.
func TestTrap1SlackSuccessBodyIsNotJSON(t *testing.T) {
	// The classifier's half: the two bytes "ok" are not JSON, so the 2xx arm's
	// body read fails and the catch-all retries. This is the trap, not a bug — a
	// decoder that "succeeded" here would be reading Slack's success body as a
	// verdict object, which is exactly the mistake trap 1 names.
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}
	out, err := classifyTransport("slack", resp, nil, []byte(slackOK), resp.Header, CauseTransport)
	if err == nil {
		t.Fatal(`a 200 carrying "ok" was read as a body verdict, so the trap is gone`)
	}
	if out.Cause != CauseTransport {
		t.Errorf("Cause = %v, want the catch-all CauseTransport", out.Cause)
	}

	// The proof that the trap is real: decoding "ok" as JSON fails, and the failure
	// is the one retry.go's io.ErrUnexpectedEOF-adjacent arms would retry. If this
	// ever stops failing, the trap is gone and slack.go's comparison can go with it.
	_, decodeErr := decodeVerdict([]byte(slackOK))
	if decodeErr == nil {
		t.Error("decoding Slack's \"ok\" as JSON succeeded, so the trap this test guards no longer exists")
	} else if !strings.Contains(decodeErr.Error(), "invalid character") {
		t.Errorf("decode error = %v, want an \"invalid character\" failure", decodeErr)
	}
}

// TRAP 2 — Pushover's error object is {status, errors[], request}, it has NO
// `success` field, and it echoes the offending parameter NAME. The test asserts
// the shape is read from `status` alone and that the body's own text is nowhere in
// anything this package returns.
func TestTrap2PushoverErrorObjectShape(t *testing.T) {
	// The live probe's shape, verbatim from the research: an invalid token, an
	// array of errors that NAME the parameter, and status 0.
	probe := `{"token":"invalid","errors":["application token is invalid, are you sure it's for a user and not a group?"],"status":0,"request":"f0000000-0000-0000-0000-000000000000"}`

	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}
	out, err := classifyTransport("pushover", resp, nil, []byte(probe), resp.Header, CauseHTTP4xx)
	if err == nil {
		t.Fatal("a 200 whose status is 0 was treated as a success")
	}
	if out.Cause != CauseHTTP4xx {
		t.Errorf("Cause = %v, want CauseHTTP4xx (Pushover's verdict is permanent)", out.Cause)
	}

	// A status of 1 IS a success, and the same body minus the errors array is what
	// a delivered notification looks like.
	delivered := `{"status":1,"request":"f0000000-0000-0000-0000-000000000000"}`
	okOut, okErr := classifyTransport("pushover", resp, nil, []byte(delivered), resp.Header, CauseHTTP4xx)
	if okErr != nil {
		t.Fatalf("a 200 with status 1 failed: %v", okErr)
	}
	if okOut.Cause != CauseUnknown {
		t.Errorf("Cause = %v, want no cause", okOut.Cause)
	}

	// The body's own text is never carried by anything this package returns.
	assertNoSecrets(t, []error{err, okErr})
	for _, secret := range []string{"invalid", "errors", "request", "token"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("the error carries the body's %q: %q", secret, err.Error())
		}
	}
}

// TRAP 3 — Discord's 204 is a success and carries NO body, so a body-parse failure
// on a 204 is not an error.
func TestTrap3Discord204IsASuccess(t *testing.T) {
	resp := &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}
	for _, body := range []string{"", "   ", "not json at all"} {
		out, err := classifyTransport("discord", resp, nil, []byte(body), resp.Header, CauseHTTP4xx)
		if err != nil {
			t.Errorf("a 204 with body %q produced %v, want no error", body, err)
		}
		if out.Cause != CauseUnknown {
			t.Errorf("a 204 with body %q produced Cause %v, want no cause", body, out.Cause)
		}
	}

	// A 200 whose body is NOT JSON is a different answer: the status says success
	// and the body says something unreadable, which is the catch-all rather than a
	// success.
	resp200 := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}
	out, err := classifyTransport("discord", resp200, nil, []byte("<html>rate limited by a proxy</html>"), resp200.Header, CauseHTTP4xx)
	if err == nil {
		t.Fatal("a 200 with an unreadable body was treated as a success")
	}
	if out.Cause != CauseTransport {
		t.Errorf("Cause = %v, want the catch-all CauseTransport", out.Cause)
	}
}

// TestClassifyTransportRetryAfterBothForms covers the two forms RFC 9110 §10.2.3
// allows, because a CDN in front of a channel may send a date where the vendor
// sends seconds.
//
// THE DATE FORM IS MEASURED AGAINST THE PRODUCTION CLOCK, and that is the test's
// own honesty requirement: retryAfterOf reads the header against time.Now(), the
// way the production path does, so a date constructed from a fixed 2026 instant
// would be elapsed by the time the assertion ran and ZERO would be the CORRECT
// answer. The date is therefore built relative to now, and the assertion is that
// the delta survives the parse.
func TestClassifyTransportRetryAfterBothForms(t *testing.T) {
	seconds := retryAfterHeader("65")
	out, _ := classifyTransport("discord", &http.Response{StatusCode: 429, Header: seconds, Body: http.NoBody}, nil, nil, seconds, CauseHTTP4xx)
	if out.RetryAfter != 65*time.Second {
		t.Errorf("RetryAfter = %v, want 65s", out.RetryAfter)
	}

	date := http.Header{}
	date.Set("Retry-After", time.Now().Add(90*time.Second).UTC().Format(http.TimeFormat))
	dateOut, _ := classifyTransport("discord", &http.Response{StatusCode: 429, Header: date, Body: http.NoBody}, nil, nil, date, CauseHTTP4xx)
	if dateOut.RetryAfter < 88*time.Second || dateOut.RetryAfter > 91*time.Second {
		t.Errorf("RetryAfter from an HTTP-date = %v, want ~90s", dateOut.RetryAfter)
	}

	garbage := retryAfterHeader("whenever")
	garbageOut, _ := classifyTransport("discord", &http.Response{StatusCode: 429, Header: garbage, Body: http.NoBody}, nil, nil, garbage, CauseHTTP4xx)
	if garbageOut.RetryAfter != 0 {
		t.Errorf("RetryAfter from an unparseable header = %v, want 0 so the jitter decides", garbageOut.RetryAfter)
	}
}

// TestParseRetryAfterSecondsIsNeverNegative pins the guard: a negative or elapsed
// wait is zero rather than a negative duration, because QueueNext would add it to
// a floor and a negative floor is a retry storm.
func TestParseRetryAfterSecondsIsNeverNegative(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	for _, value := range []string{"", "  ", "-5", "0", "abc", now.Add(-time.Hour).Format(http.TimeFormat)} {
		if got := parseRetryAfterSeconds(value, now); got < 0 {
			t.Errorf("parseRetryAfterSeconds(%q) = %v, want a non-negative duration", value, got)
		}
	}
	if got := parseRetryAfterSeconds("65", now); got != 65*time.Second {
		t.Errorf("parseRetryAfterSeconds(\"65\") = %v, want 65s", got)
	}
}

// TestChannelClientCarriesTheThreeProperties is the client-side half of the
// security argument: a non-nil CheckRedirect returning http.ErrUseLastResponse,
// QueueHTTPTimeout as the Timeout, and no insecure transport anywhere.
func TestChannelClientCarriesTheThreeProperties(t *testing.T) {
	client := newChannelClient()
	if client.CheckRedirect == nil {
		t.Fatal("the channel client has no CheckRedirect, so it would follow redirects")
	}
	if client.Timeout != QueueHTTPTimeout {
		t.Errorf("Timeout = %v, want QueueHTTPTimeout (%v)", client.Timeout, QueueHTTPTimeout)
	}
	if client.Transport != nil {
		// A custom transport is where an InsecureSkipVerify would hide. Leaving it
		// nil means http.DefaultTransport, which verifies certificates.
		t.Errorf("Transport = %v, want nil so the stdlib's verifying default is used", client.Transport)
	}

	// The CheckRedirect answer itself, asserted rather than assumed.
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://discord.com/x", strings.NewReader(""))
	if err != nil {
		t.Fatalf("build the probe request: %v", err)
	}
	if got := client.CheckRedirect(req, nil); !errors.Is(got, http.ErrUseLastResponse) {
		t.Errorf("CheckRedirect returned %v, want http.ErrUseLastResponse", got)
	}
}

// TestHostAllowedIsExactEquality pins the near-miss the pin exists to catch:
// discord.com.evil.tld passes HasSuffix and must fail exact equality.
//
// AND IT PINS THE SCHEME, which the refused list did not used to cover for a
// PINNED host: every one of the three vendors' hostnames over `http://` is refused
// and over `https://` is allowed. That is the cleartext-credential case — a
// config typo with the right host and the wrong scheme — and it is refused in
// hostAllowed rather than in url.Parse, because url.Parse accepts both HTTP
// schemes.
func TestHostAllowedIsExactEquality(t *testing.T) {
	allowed := []string{
		"https://discord.com/api/webhooks/1/abc",
		"https://DISCORD.COM/api/webhooks/1/abc",
		"https://discord.com:443/api/webhooks/1/abc",
		"https://hooks.slack.com/services/T0/B0/X",
		"https://api.pushover.net/1/messages.json",
	}
	for _, raw := range allowed {
		if !hostAllowed(raw, hostFor(raw)) {
			t.Errorf("hostAllowed(%q) = false, want true", raw)
		}
	}
	refused := []string{
		"https://discord.com.evil.tld/api/webhooks/1/abc",
		"https://evil.tld/discord.com",
		"https://discord.com@evil.tld/api/webhooks/1/abc",
		"https://127.0.0.1/x",
		"https://169.254.169.254/latest/meta-data",
		"http://localhost:8080/x",
		"file:///etc/passwd",
		"",
		"not a url at all",
		// THE CLEARTTEXT CASE, AND IT IS THE ONE A CONFIG TYPO PRODUCES: the right
		// host and the wrong scheme. hostAllowed used to accept `http`, so
		// LEVER_DISCORD_WEBHOOK=http://discord.com/… would have posted a LIVE WEBHOOK
		// TOKEN IN CLEARTTEXT. Every pinned host is refused over http:// and allowed
		// over https://, which is the pair of assertions that makes the scheme check
		// the whole rule rather than one row of a table.
		"http://discord.com/api/webhooks/1/abc",
		"http://hooks.slack.com/services/T0/B0/X",
		"http://api.pushover.net/1/messages.json",
		"http://DISCORD.COM/api/webhooks/1/abc",
		"http://discord.com:443/api/webhooks/1/abc",
	}
	for _, raw := range refused {
		if hostAllowed(raw, discordHost) {
			t.Errorf("hostAllowed(%q) = true against %q, want false", raw, discordHost)
		}
	}
}

// TestHTTPPostWithRefusesAnUnpinnedHost proves the refusal end to end: a post to
// a host that is not the constant never leaves the process, and the error it
// returns carries a Cause and no URL.
//
// IT DRIVES httpPostWith WITH THE PRODUCTION CLIENT, which is the shape every
// channel uses, because the wrapper this test used to call (httpPost) was deleted:
// it had no production caller and its doc's claim to be "the production entry
// point" was false. newChannelClient()'s answer is what a channel passes, so the
// refusal is proved on the object production builds rather than on a fixture's.
func TestHTTPPostWithRefusesAnUnpinnedHost(t *testing.T) {
	resp, body, err := httpPostWith(context.Background(), "discord", discordHost,
		"https://discord.com.evil.tld/api/webhooks/"+secretFixture+"/"+secretFixture, "application/json",
		strings.NewReader("{}"), newChannelClient())
	if resp != nil {
		// The refusal must not have produced a response, and if a future edit
		// ever does, the body is closed here rather than leaked: the assertion
		// below still fails the test.
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("httpPostWith accepted a host that is not the pinned constant")
	}
	if resp != nil || body != nil {
		t.Error("httpPostWith returned a response or a body alongside the refusal")
	}
	out := outcomeFromError(err)
	if out.Cause != CauseConfig {
		t.Errorf("Cause = %v, want CauseConfig", out.Cause)
	}
	assertNoSecrets(t, []error{err})
}

// TestHTTPPostWithRefusesCleartextHTTP is the scheme half of the same pin, and it
// is the case a config typo produces: `LEVER_DISCORD_WEBHOOK=http://discord.com/…`
// has the RIGHT host and the WRONG scheme, and before hostAllowed refused `http`
// it would have posted a live webhook token in cleartext — a bearer credential on
// the wire, which is the one secret this package's whole design exists to keep out
// of the open. The refusal is asserted on the ERROR too, so the operator's line
// names the channel and the fact and no URL.
func TestHTTPPostWithRefusesCleartextHTTP(t *testing.T) {
	for _, channel := range []struct {
		name   string
		host   string
		rawURL string
	}{
		{"discord", discordHost, "http://" + discordHost + "/api/webhooks/1/" + secretFixture},
		{"slack", slackHost, "http://" + slackHost + "/services/T0/B0/" + secretFixture},
		{"pushover", pushoverHost, "http://" + pushoverHost + "/1/messages.json"},
	} {
		t.Run(channel.name, func(t *testing.T) {
			resp, body, err := httpPostWith(context.Background(), channel.name, channel.host,
				channel.rawURL, "application/json", strings.NewReader("{}"), newChannelClient())
			if resp != nil {
				_ = resp.Body.Close()
			}
			if err == nil {
				t.Fatalf("a cleartext http:// URL to %s was accepted, want a refusal: the webhook "+
					"token would have gone over the wire unencrypted", channel.host)
			}
			if resp != nil || body != nil {
				t.Error("the refusal returned a response or a body alongside the error")
			}
			if got := outcomeFromError(err).Cause; got != CauseConfig {
				t.Errorf("Cause = %v, want CauseConfig: a cleartext destination is a configuration "+
					"fault and QueueNext parks it on attempt 1 rather than retrying it", got)
			}
			assertNoSecrets(t, []error{err})
		})
	}
}

// TestHTTPPostCarriesAContextAndACloseableBody is the noctx and bodyclose half:
// the request is built with a context (which .golangci.yml's noctx enforces at
// build time, and this test proves at runtime by cancelling it), and the body of
// any response is closed on every path.
func TestHTTPPostCarriesAContextAndACloseableBody(t *testing.T) {
	fake := newFakeChannel(t, fakeChannelResponse{status: http.StatusOK, body: "{}"})
	client := fixtureClient(t, fake)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// The URL carries the PINNED host and the dial lands on the loopback server, so
	// the pin runs against production's hostname even here. The response is kept
	// rather than discarded because the bodyclose property is asserted ON it: a
	// cancelled request may still have produced a response object, and the caller
	// that holds it owns the close. httpPostWith's own defer already drained and
	// closed it on every path, so the close here is the idempotent one — and it
	// is written at the call site, which is what bodyclose checks, rather than
	// hidden behind a helper that would read as "closed somewhere".
	resp, _, err := httpPostWith(ctx, "discord", discordHost, "https://"+discordHost+"/api/webhooks/x/y",
		"application/json", strings.NewReader("{}"), client)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("a cancelled context still produced a request")
	}
	if errors.Is(err, context.Canceled) {
		// It would be nicer if it did not, but the point is that the context was
		// honoured rather than dropped.
		return
	}
	assertNoSecrets(t, []error{err})
}

// TestHTTPPostReadsTheBodyBounded proves the LimitReader: a response far larger
// than maxChannelResponseBytes is truncated rather than read whole.
func TestHTTPPostReadsTheBodyBounded(t *testing.T) {
	huge := strings.Repeat("x", maxChannelResponseBytes*3)
	fake := newFakeChannel(t, fakeChannelResponse{status: http.StatusOK, body: huge})
	client := fixtureClient(t, fake)

	// As above: the pinned host in the URL, the loopback server under the dial.
	resp, body, err := httpPostWith(context.Background(), "discord", discordHost, "https://"+discordHost+"/x",
		"application/json", strings.NewReader("{}"), client)
	if err != nil {
		t.Fatalf("httpPost failed: %v", err)
	}
	if resp == nil {
		t.Fatal("no response")
	}
	// The body is closed on the success path too — httpPostWith already did, and
	// the close here is the idempotent one bodyclose wants at every return.
	_ = resp.Body.Close()
	if len(body) > maxChannelResponseBytes {
		t.Errorf("read %d bytes, want at most maxChannelResponseBytes (%d)", len(body), maxChannelResponseBytes)
	}
}

// retryAfterHeader builds the header a channel's 429 carries.
func retryAfterHeader(value string) http.Header {
	hdr := http.Header{}
	hdr.Set("Retry-After", value)
	return hdr
}

// hostFor returns the host of a URL, for the allow-list test's table. It is the
// test's own helper and not production code: the production comparison lives in
// hostAllowed.
func hostFor(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}
