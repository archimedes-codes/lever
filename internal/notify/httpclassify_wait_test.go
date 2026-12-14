package notify

import (
	"net/http"
	"testing"
	"time"
)

// Tests for the HTTP classification's SECOND half: the two guards that keep a wait
// from becoming a negative floor, and the body's float retry_after that the header
// alone does not cover.
//
// They sit apart from httpclassify_test.go for the reason AGENTS.md gives for
// splitting a test file: that file's subject is the verdict TABLES and the three
// traps, and this file's subject is the arithmetic a hostile or malformed response
// can drive through it. Both are about classifyTransport, and neither is about a
// channel — the channels' own tests are discord_test.go, slack_test.go and
// pushover_test.go.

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
			name:        "a sub-second wait is truncated toward zero rather than rounded up",
			body:        `{"retry_after":0.4}`,
			wantAtLeast: 0,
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
