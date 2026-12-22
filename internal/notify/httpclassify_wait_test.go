package notify

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// Tests for the HTTP classification's SECOND half: the wait arithmetic a hostile
// or malformed response can drive through it (the body's float retry_after, the
// header's two RFC 9110 forms, the non-negative guards), and the three body-shape
// traps httpclassify.go's doc names — Slack's "ok" is not JSON, Pushover's error
// object has no `success` field and echoes a parameter NAME, and Discord's 204
// carries no body at all. Each trap is a case where a reasonable-looking
// implementation produces the wrong answer.
//
// They sit apart from httpclassify_test.go for the reason AGENTS.md gives for
// splitting a test file: that file's subject is the verdict TABLES and the
// client/host pins, and this file's subject is the wait arithmetic and the traps.
// Both are about classifyTransport, and neither is about a channel — the
// channels' own tests are discord_test.go, slack_test.go and pushover_test.go.
//
// This file also holds retryAfterHeader, the shared helper that builds the
// Retry-After header a channel's 429 carries; it is used here and by the
// channels' own tests.

// TestVerdict429IsNeverNegative pins the guard on the body's float: a negative
// retry_after — which no vendor sends, and which a hostile proxy could — is zero
// rather than a negative floor, because QueueNext would add it to a jitter and a
// negative floor is a retry storm.
func TestVerdict429IsNeverNegative(t *testing.T) {
	for _, body := range []string{`{"retry_after":-5}`, `{"retry_after":0}`, `{"retry_after":null}`, ``} {
		if got := verdict429([]byte(body), 0); got < 0 {
			t.Errorf("verdict429(%q) = %v, want a non-negative duration", body, got)
		}
	}
	if got := verdict429([]byte(`{"retry_after":65.4}`), 0); got < 65*time.Second {
		t.Errorf("verdict429 of a 65.4 s body = %v, want at least 65 s", got)
	}
}

// TestClassifyTransportReadsDiscordBodyRetryAfter is the half of the 429 rule that
// the header alone does not cover: Discord's webhook rate limit sends `retry_after`
// in the JSON body as a FLOATING-POINT number of seconds, and its own docs are
// explicit that a value may be fractional. A classifier that read only the header
// would drop the one number the vendor bothered to send, and a retry loop that
// ignored it can turn a burst of alerts into an IP-level outage — Discord's
// invalid-request ban counts 401/403/429 at 10,000 per 10 minutes.
func TestClassifyTransportReadsDiscordBodyRetryAfter(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		headers     http.Header
		wantAtLeast time.Duration
	}{
		{
			name:        "a fractional wait in the body",
			body:        `{"message":"You are being rate limited.","retry_after":65.4}`,
			wantAtLeast: 65 * time.Second,
		},
		{
			name:        "a sub-second wait is rounded UP, never truncated to zero",
			body:        `{"retry_after":0.4}`,
			wantAtLeast: 400 * time.Millisecond,
		},
		{
			name:        "a sub-nanosecond positive wait rounds up to one nanosecond",
			body:        `{"retry_after":0.0000000001}`,
			wantAtLeast: time.Nanosecond,
		},
		{
			name:        "the header wins when both are present",
			body:        `{"retry_after":5}`,
			headers:     retryAfterHeader("90"),
			wantAtLeast: 90 * time.Second,
		},
		{
			name:        "a body that is not JSON leaves the header's answer alone",
			body:        "rate limited by a proxy",
			headers:     retryAfterHeader("12"),
			wantAtLeast: 12 * time.Second,
		},
		{
			name:        "neither present means the jitter decides",
			body:        `{"message":"slow down"}`,
			wantAtLeast: 0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: http.StatusTooManyRequests, Header: tc.headers, Body: http.NoBody}
			out, err := classifyTransport("discord", resp, nil, []byte(tc.body), tc.headers, CauseHTTP4xx)
			if err == nil {
				t.Fatal("a 429 returned no error")
			}
			if out.Cause != CauseHTTP429 {
				t.Errorf("Cause = %v, want CauseHTTP429", out.Cause)
			}
			if out.RetryAfter < tc.wantAtLeast {
				t.Errorf("RetryAfter = %v, want at least %v", out.RetryAfter, tc.wantAtLeast)
			}
			// The wait must survive into the queue's decision, which is the whole
			// point of reading it: a floor over the jitter, not a number logged.
			decision, notBefore, _ := QueueNext(1, QueueMaxAttempts, out)
			if decision != QueueRetry {
				t.Errorf("QueueNext decided %v, want a retry", decision)
			}
			if notBefore < tc.wantAtLeast {
				t.Errorf("notBefore = %v, below the wait the response named", notBefore)
			}
		})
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

// retryAfterHeader builds the header a channel's 429 carries.
func retryAfterHeader(value string) http.Header {
	hdr := http.Header{}
	hdr.Set("Retry-After", value)
	return hdr
}
