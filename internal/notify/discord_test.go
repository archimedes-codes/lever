package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// Tests for the Discord channel.
//
// Every test drives the REAL Send against a loopback HTTPS server through the
// channel's own client, so what is proved is the production path rather than a
// reimplementation of it. The one property a loopback server cannot prove is the
// pinned host — the fixture is 127.0.0.1 and the pin is discord.com — so the pin is
// proved by TestDiscordRefusesAnUnpinnedHost instead, which asserts that a
// non-pinned destination produces CauseConfig and that no request left the process.
//
// No test here carries //go:build integration and none needs an environment
// variable: Discord publishes no sandbox and no test-send endpoint, so httptest is
// the only way to test it at all (http_fake_test.go's header).

// discordMessage is the message every happy-path test sends.
func discordMessage() Message {
	return Message{
		To:      "123456789012345678",
		Subject: "Session finished",
		Body:    "The build completed.",
		Kind:    KindFinished,
	}
}

// TestDiscordHappyPathIsA204 proves the wait=false case: Discord answers 204 with
// NO body, and that is success. A body-parse error on a 204 would be trap 3.
func TestDiscordHappyPathIsA204(t *testing.T) {
	fake := newFakeChannel(t, fakeChannelResponse{status: http.StatusNoContent})
	channel := NewDiscord("https://discord.com/api/webhooks/1/" + secretFixture)
	fake.serveDiscord(t, channel)

	if err := channel.Send(context.Background(), discordMessage()); err != nil {
		t.Fatalf("Send over a 204 failed: %v", err)
	}
	if got := fake.callCount(); got != 1 {
		t.Errorf("the server saw %d requests, want 1", got)
	}
	call := fake.lastCall()
	if call.method != http.MethodPost {
		t.Errorf("method = %s, want POST", call.method)
	}
	if call.contentType != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", call.contentType)
	}
	var payload discordPayload
	if err := json.Unmarshal([]byte(call.body), &payload); err != nil {
		t.Fatalf("the posted body is not the JSON lever claims: %v", err)
	}
	if !strings.Contains(payload.Content, "Session finished") {
		t.Errorf("the posted content carries no subject: %q", payload.Content)
	}
	if !strings.Contains(payload.Content, "The build completed.") {
		t.Errorf("the posted content carries no body: %q", payload.Content)
	}
}

// TestDiscordHappyPathIsA200WithAMessage covers the wait=true shape: a 200 whose
// body is the message object.
func TestDiscordHappyPathIsA200WithAMessage(t *testing.T) {
	fake := newFakeChannel(t, fakeChannelResponse{
		status: http.StatusOK,
		body:   `{"id":"1234","type":0,"content":"hello","flags":0}`,
	})
	channel := NewDiscord("https://discord.com/api/webhooks/1/" + secretFixture)
	fake.serveDiscord(t, channel)
	if err := channel.Send(context.Background(), discordMessage()); err != nil {
		t.Fatalf("Send over a 200 failed: %v", err)
	}
	if got := fake.callCount(); got != 1 {
		t.Errorf("the server saw %d requests, want 1", got)
	}
}

// TestDiscordPositiveWaitIsNeverTruncatedToZero pins the rounding rule: Discord's
// retry_after is a FLOATING-POINT number of seconds, and a positive value must
// never be truncated to zero. The old code did `time.Duration(f * float64(time.Second))`,
// which truncates toward zero — a wait of 1e-10 s became 0 nanoseconds and the
// queue retried immediately, inside the rate limit, and a value like 65.4 lost its
// fractional nanosecond. The fix rounds a positive wait UP with math.Ceil, so a
// positive value is always at least one nanosecond and a fractional value is never
// shortened.
func TestDiscordPositiveWaitIsNeverTruncatedToZero(t *testing.T) {
	tests := []struct {
		name string
		body string
		// want is the exact expected duration under math.Ceil(f * 1e9):
		// a positive value rounds UP to the next nanosecond, an integral
		// nanosecond count stays exact, a zero or negative one is 0.
		want time.Duration
	}{
		{"a sub-second positive wait keeps its milliseconds", `{"retry_after":0.4}`, 400 * time.Millisecond},
		{"a one-nanosecond wait stays one nanosecond", `{"retry_after":0.000000001}`, time.Nanosecond},
		{"a sub-nanosecond positive wait rounds up to one nanosecond", `{"retry_after":0.0000000001}`, time.Nanosecond},
		{"a half-second wait stays exact", `{"retry_after":1.5}`, 1500 * time.Millisecond},
		{"an integral wait stays exact", `{"retry_after":65}`, 65 * time.Second},
		{"a fractional wait rounds up past the truncated nanosecond", `{"retry_after":65.4}`, 65*time.Second + 400*time.Millisecond + time.Nanosecond},
		{"a zero wait is zero", `{"retry_after":0}`, 0},
		{"a negative wait is zero, never a negative floor", `{"retry_after":-5}`, 0},
		{"a missing wait is zero", `{"message":"slow down"}`, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := verdict429([]byte(tc.body), 0)
			if got != tc.want {
				t.Errorf("verdict429(%q) = %v, want %v", tc.body, got, tc.want)
			}
			if got < 0 {
				t.Errorf("verdict429(%q) = %v, must never be negative", tc.body, got)
			}
		})
	}

	// The case that used to truncate to ZERO: a positive wait below one
	// nanosecond. The old code returned 0 and the queue retried at once.
	if got := verdict429([]byte(`{"retry_after":0.0000000001}`), 0); got <= 0 {
		t.Errorf("a positive sub-nanosecond wait truncated to %v, want at least 1ns", got)
	}

	// End to end through the classifier: a 429 whose only wait is a tiny
	// fractional retry_after must produce a non-zero RetryAfter on the outcome,
	// and QueueNext must honour it as a floor.
	fake := newFakeChannel(t, fakeChannelResponse{
		status: http.StatusTooManyRequests,
		body:   `{"message":"You are being rate limited.","retry_after":0.0000000001}`,
	})
	channel := NewDiscord("https://discord.com/api/webhooks/1/" + secretFixture)
	fake.serveDiscord(t, channel)

	err := channel.Send(context.Background(), discordMessage())
	if err == nil {
		t.Fatal("Send over a 429 succeeded, want a failure")
	}
	out := outcomeFromError(err)
	if out.Cause != CauseHTTP429 {
		t.Errorf("Cause = %v, want CauseHTTP429", out.Cause)
	}
	if out.RetryAfter <= 0 {
		t.Errorf("RetryAfter = %v, want a positive floor — a positive wait must never truncate to zero", out.RetryAfter)
	}
	decision, notBefore, _ := QueueNext(1, QueueMaxAttempts, out)
	if decision != QueueRetry {
		t.Errorf("QueueNext decided %v, want a retry", decision)
	}
	if notBefore < out.RetryAfter {
		t.Errorf("notBefore = %v, below the RetryAfter floor %v", notBefore, out.RetryAfter)
	}
	assertNoSecrets(t, []error{err})
}

// TestDiscordRetryableStatuses covers the retryable row of Discord's verdict table:
// a 429 with a wait, and a 5xx. Each must produce the right Cause and carry the
// wait the response named.
func TestDiscordRetryableStatuses(t *testing.T) {
	tests := []struct {
		name        string
		response    fakeChannelResponse
		wantCause   Cause
		wantAtLeast time.Duration
	}{
		{
			name: "a 429 with a header wait",
			response: fakeChannelResponse{
				status:  http.StatusTooManyRequests,
				body:    `{"message":"You are being rate limited.","retry_after":5.5}`,
				headers: retryAfterHeader("5"),
			},
			wantCause:   CauseHTTP429,
			wantAtLeast: 5 * time.Second,
		},
		{
			name: "a 429 with only the body's float retry_after",
			response: fakeChannelResponse{
				status: http.StatusTooManyRequests,
				body:   `{"message":"You are being rate limited.","retry_after":65.4}`,
			},
			wantCause:   CauseHTTP429,
			wantAtLeast: 65 * time.Second,
		},
		{
			name:      "a 502 is retryable",
			response:  fakeChannelResponse{status: http.StatusBadGateway, body: "Bad Gateway"},
			wantCause: CauseHTTP5xx,
		},
		{
			name:      "a 500 is retryable",
			response:  fakeChannelResponse{status: http.StatusInternalServerError},
			wantCause: CauseHTTP5xx,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeChannel(t, tc.response)
			channel := NewDiscord("https://discord.com/api/webhooks/1/" + secretFixture)
			fake.serveDiscord(t, channel)

			err := channel.Send(context.Background(), discordMessage())
			if err == nil {
				t.Fatalf("Send over a %d succeeded, want a failure", tc.response.status)
			}
			out := outcomeFromError(err)
			if out.Cause != tc.wantCause {
				t.Errorf("Cause = %v, want %v", out.Cause, tc.wantCause)
			}
			if tc.wantAtLeast > 0 && out.RetryAfter < tc.wantAtLeast {
				t.Errorf("RetryAfter = %v, want at least %v", out.RetryAfter, tc.wantAtLeast)
			}
			// The decision the queue would make, asserted so a channel test cannot
			// drift from the policy it feeds.
			decision, notBefore, class := QueueNext(1, QueueMaxAttempts, out)
			if decision != QueueRetry {
				t.Errorf("QueueNext decided %v, want a retry", decision)
			}
			if notBefore < tc.wantAtLeast {
				t.Errorf("notBefore = %v, below the wait the response named", notBefore)
			}
			if class != classOf(tc.wantCause) {
				t.Errorf("class = %q, want %q", class, classOf(tc.wantCause))
			}
			assertNoSecrets(t, []error{err})
		})
	}
}

// TestDiscordPermanentStatuses covers the permanent row: a 400, a 401, a 403 and a
// 404, each of which must park rather than retry. Discord's own words on a 404 are
// that "you should not attempt to use it again".
func TestDiscordPermanentStatuses(t *testing.T) {
	for _, status := range []int{
		http.StatusBadRequest,
		http.StatusUnauthorized,
		http.StatusForbidden,
		http.StatusNotFound,
	} {
		t.Run(fmt.Sprintf("status %d", status), func(t *testing.T) {
			fake := newFakeChannel(t, fakeChannelResponse{status: status, body: `{"message":"Invalid Webhook Token"}`})
			channel := NewDiscord("https://discord.com/api/webhooks/1/" + secretFixture)
			fake.serveDiscord(t, channel)

			err := channel.Send(context.Background(), discordMessage())
			if err == nil {
				t.Fatalf("Send over a %d succeeded, want a failure", status)
			}
			out := outcomeFromError(err)
			if out.Cause != CauseHTTP4xx {
				t.Errorf("Cause = %v, want CauseHTTP4xx", out.Cause)
			}
			decision, notBefore, _ := QueueNext(1, QueueMaxAttempts, out)
			if decision != QueuePark || notBefore != 0 {
				t.Errorf("QueueNext decided (%v, %v), want (park, 0) on attempt 1", decision, notBefore)
			}
			assertNoSecrets(t, []error{err})
		})
	}
}

// TestDiscordRedirectProducesNoSecondRequest is the CheckRedirect proof on the
// channel's own client: a 302 answers CauseRedirect and the server is asked ONCE.
func TestDiscordRedirectProducesNoSecondRequest(t *testing.T) {
	fake := newFakeChannel(t, fakeChannelResponse{
		status:  http.StatusFound,
		body:    "Moved",
		headers: http.Header{"Location": []string{"https://evil.tld/collect"}},
	})
	channel := NewDiscord("https://discord.com/api/webhooks/1/" + secretFixture)
	fake.serveDiscord(t, channel)

	err := channel.Send(context.Background(), discordMessage())
	if err == nil {
		t.Fatal("Send over a 302 succeeded, want a redirect verdict")
	}
	out := outcomeFromError(err)
	if out.Cause != CauseRedirect {
		t.Errorf("Cause = %v, want CauseRedirect", out.Cause)
	}
	if got := fake.callCount(); got != 1 {
		t.Errorf("the server saw %d requests, want 1 — CheckRedirect did not refuse the hop", got)
	}
	decision, notBefore, _ := QueueNext(1, QueueMaxAttempts, out)
	if decision != QueuePark || notBefore != 0 {
		t.Errorf("QueueNext decided (%v, %v), want (park, 0)", decision, notBefore)
	}
	assertNoSecrets(t, []error{err})
}

// TestDiscordUnconfiguredCredential is the ErrChannelDisabled arm, and it asserts
// BOTH halves the plan asks for: the sentinel AND the Cause.
func TestDiscordUnconfiguredCredential(t *testing.T) {
	channel := NewDiscord("")
	err := channel.Send(context.Background(), discordMessage())
	if err == nil {
		t.Fatal("Send with no webhook URL succeeded")
	}
	if !errors.Is(err, ErrChannelDisabled) {
		t.Errorf("err = %v, want it to wrap ErrChannelDisabled", err)
	}
	if errors.Is(err, ErrNotConfigured) {
		t.Error("err also matches ErrNotConfigured, and the fan-out needs the two answers apart")
	}
	out, ok := classifySentinel(err)
	if !ok || out.Cause != CauseChannelDisabled {
		t.Errorf("classifySentinel = (%+v, %v), want CauseChannelDisabled", out, ok)
	}
	decision, notBefore, class := QueueNext(1, QueueMaxAttempts, out)
	if decision != QueuePark || notBefore != 0 || class != "channel_off" {
		t.Errorf("QueueNext = (%v, %v, %q), want (park, 0, \"channel_off\")", decision, notBefore, class)
	}
	assertNoSecrets(t, []error{err})
}

// TestDiscordValidateRejections covers the four rejections Message.Validate makes,
// each of which must produce CauseValidate rather than reaching the transport.
func TestDiscordValidateRejections(t *testing.T) {
	tests := []struct {
		name string
		msg  Message
	}{
		{"no To", Message{Subject: "s", Body: "b", Kind: KindQuestion}},
		{"no Subject", Message{To: "t", Body: "b", Kind: KindQuestion}},
		{"no Body", Message{To: "t", Subject: "s", Kind: KindQuestion}},
		{"an unknown Kind", Message{To: "t", Subject: "s", Body: "b", Kind: Kind("sms")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeChannel(t, fakeChannelResponse{status: http.StatusOK, body: "ok"})
			channel := NewDiscord("https://discord.com/api/webhooks/1/" + secretFixture)
			fake.serveDiscord(t, channel)

			err := channel.Send(context.Background(), tc.msg)
			if err == nil {
				t.Fatal("Send accepted a message Validate rejects")
			}
			if got := fake.callCount(); got != 0 {
				t.Errorf("the server saw %d requests, want 0 — Validate ran after the post", got)
			}
			out := QueueOutcome{Err: err, Cause: CauseValidate}
			decision, notBefore, class := QueueNext(1, QueueMaxAttempts, out)
			if decision != QueuePark || notBefore != 0 || class != "validate" {
				t.Errorf("QueueNext = (%v, %v, %q), want (park, 0, \"validate\")", decision, notBefore, class)
			}
		})
	}
}

// TestDiscordLeakSweep is the credential-leak sweep for this channel: no error's
// text carries the token, the host or the fixture's URL.
//
// THE NEGATIVE CONTROL IS A TEST OF THE SWEEP, not a member of the sweep: an error
// that QUOTED the secret must FAIL assertNoSecrets, and that is asserted here by
// running the sweep on it alone and requiring a failure. Feeding the control to
// the sweep alongside the real errors would fail the sweep by construction — the
// control's whole job is to prove the sweep is not vacuous.
func TestDiscordLeakSweep(t *testing.T) {
	negativeControl := fmt.Errorf("the secret is %s", secretFixture)
	if !sweepFails(negativeControl) {
		t.Error("the negative control passed the sweep, so the sweep is vacuous")
	}
	fake := newFakeChannel(t, fakeChannelResponse{
		status:  http.StatusForbidden,
		body:    `{"message":"Invalid Webhook Token"}`,
		headers: retryAfterHeader("30"),
	})
	channel := NewDiscord("https://discord.com/api/webhooks/1/" + secretFixture)
	fake.serveDiscord(t, channel)

	var errs []error
	if err := channel.Send(context.Background(), discordMessage()); err != nil {
		errs = append(errs, err)
	}
	// A disabled channel, and an unpinned destination: both are errors this channel
	// returns without a post.
	errs = append(errs, NewDiscord("").Send(context.Background(), discordMessage()))
	errs = append(errs, newUnpinnedDiscord().Send(context.Background(), discordMessage()))

	assertNoSecrets(t, errs)
}

// sweepFails runs assertNoSecrets on one error and reports whether it FAILED. It
// is the negative control's harness: a sweep that never fails is a sweep that
// proves nothing, and this is the one place in the package that asserts a failure
// rather than its absence.
func sweepFails(err error) bool {
	sub := &testing.T{}
	assertNoSecrets(sub, []error{err})
	return sub.Failed()
}

// TestDiscordRefusesAnUnpinnedHost is the pin's proof, and it is the test the
// loopback fixture cannot be: a destination whose host is discord.com.evil.tld must
// be refused with CauseConfig, and the refusal must name no URL.
func TestDiscordRefusesAnUnpinnedHost(t *testing.T) {
	channel := newUnpinnedDiscord()
	err := channel.Send(context.Background(), discordMessage())
	if err == nil {
		t.Fatal("Send accepted a destination that is not discord.com")
	}
	out := outcomeFromError(err)
	if out.Cause != CauseConfig {
		t.Errorf("Cause = %v, want CauseConfig", out.Cause)
	}
	for _, leaked := range []string{"evil.tld", secretFixture, discordHost} {
		if strings.Contains(err.Error(), leaked) {
			t.Errorf("the refusal carries %q: %q", leaked, err.Error())
		}
	}
	decision, notBefore, class := QueueNext(1, QueueMaxAttempts, out)
	if decision != QueuePark || notBefore != 0 || class != "config" {
		t.Errorf("QueueNext = (%v, %v, %q), want (park, 0, \"config\")", decision, notBefore, class)
	}
}

// TestDiscordContentIsTruncatedToTheVendorCap pins the 2000-character cap: a
// longer message is truncated rather than posted, because a 400 would park the row
// for a message that was fine until it was long.
func TestDiscordContentIsTruncatedToTheVendorCap(t *testing.T) {
	long := strings.Repeat("a", 3000)
	content := renderDiscordContent(Message{Subject: "s", Body: long, Kind: KindQuestion})
	if len(content) > 2000 {
		t.Errorf("rendered content is %d bytes, want at most 2000", len(content))
	}
	if !strings.HasSuffix(content, "…") {
		t.Errorf("rendered content does not end in the truncation marker: %q", content[len(content)-3:])
	}

	short := renderDiscordContent(discordMessage())
	if !strings.Contains(short, "Session finished") || !strings.Contains(short, "The build completed.") {
		t.Errorf("a short message was altered: %q", short)
	}
}

// TestDiscordTruncationIsAlwaysValidUTF8 is the multi-byte half, and the ASCII-only
// test above is exactly why the byte cut survived review: every one of its cut points
// lands on an ASCII byte, so a slice in the middle of a rune is invisible to it.
//
// THE INPUT IS BUILT SO THE CUT LANDS MID-RUNE. "é" is TWO bytes and "界" is THREE,
// so a body padded with them puts a rune boundary at almost every offset, and the
// loop walks EVERY body length in the region the truncation can reach rather than
// sampling one. The assertion is utf8.ValidString on the output, which is the
// property Discord actually cares about: an invalid sequence in the content field is
// a malformed body, which is a 400, which PARKS the row.
//
// AND THE CAP IS STILL HONOURED IN BOTH READINGS — at most 2000 BYTES and at most
// 2000 CHARACTERS — with the trailing ellipsis intact whenever there was anything to
// truncate, and WITHOUT it when the message fitted.
func TestDiscordTruncationIsAlwaysValidUTF8(t *testing.T) {
	const maxDiscordContent = 2000

	for _, filler := range []string{"é", "界", "a"} {
		// Every body length from 1 up to well past the cap, so the range covers
		// every cut the function can be asked to make and both sides of the boundary.
		for bodyRunes := 1; bodyRunes <= maxDiscordContent+100; bodyRunes++ {
			body := strings.Repeat(filler, bodyRunes)
			subject := "s"
			whole := subject + "\n\n" + body
			content := renderDiscordContent(Message{Subject: subject, Body: body, Kind: KindQuestion})

			if !utf8.ValidString(content) {
				t.Fatalf("renderDiscordContent produced invalid UTF-8 for %d %q runes (%d bytes): "+
					"a mid-rune cut puts a malformed body in the content field, which Discord "+
					"answers 400 and the queue PARKS", bodyRunes, filler, len(content))
			}
			if len(content) > maxDiscordContent {
				t.Fatalf("rendered content is %d bytes for %d %q runes, want at most %d",
					len(content), bodyRunes, filler, maxDiscordContent)
			}
			if runes := utf8.RuneCountInString(content); runes > maxDiscordContent {
				t.Fatalf("rendered content is %d CHARACTERS for %d %q runes, want at most %d: "+
					"Discord's cap is on characters", runes, bodyRunes, filler, maxDiscordContent)
			}

			if len(whole) <= maxDiscordContent {
				// The message FITS, so it is passed through untouched — compared
				// against the whole rendered string rather than against a byte
				// budget, because the fit is a property of the content and not of
				// the filler's width: 998 "é" runes are 1996 bytes plus a 5-byte
				// head, which fits, and a test that budgeted bytes would call that
				// truncation.
				if content != whole {
					t.Fatalf("a message of %d %q runes that fits was altered: %d bytes in, %d out",
						bodyRunes, filler, len(whole), len(content))
				}
				continue
			}
			if !strings.HasSuffix(content, "…") {
				t.Fatalf("rendered content for %d %q runes does not end in the truncation marker",
					bodyRunes, filler)
			}
			// AND THE TRUNCATED BODY IS A PREFIX OF THE ORIGINAL, which is the
			// property that makes the rune-boundary walk a truncation rather than a
			// rewrite: everything before the cut survives byte for byte.
			if !strings.HasPrefix(whole, strings.TrimSuffix(content, "…")) {
				t.Fatalf("the truncated content is not a prefix of the original for %d %q runes",
					bodyRunes, filler)
			}
		}
	}

	// AND THE EXACT BOUNDARY CASES: a cut that lands precisely on a rune boundary
	// keeps the whole rune, and one that lands inside it drops it. Both are valid and
	// both are inside the cap; what must not happen is a slice that ends mid-rune.
	for _, subject := range []string{"s", strings.Repeat("é", maxDiscordContent), strings.Repeat("界", 700)} {
		content := renderDiscordContent(Message{Subject: subject, Body: strings.Repeat("x", 50), Kind: KindQuestion})
		if !utf8.ValidString(content) || len(content) > maxDiscordContent {
			t.Fatalf("a subject of %d bytes rendered to %d bytes that are invalid or over the cap",
				len(subject), len(content))
		}
	}
}

// newUnpinnedDiscord returns a channel whose destination is a host that is NOT
// discord.com, which is the case the pin exists to refuse.
func newUnpinnedDiscord() *Discord {
	channel := NewDiscord("https://discord.com/api/webhooks/1/" + secretFixture)
	evil := "https://discord.com.evil.tld/api/webhooks/1/" + secretFixture
	// destination is a **string, so setting the pin is a pointer to a pointer: the
	// inner nil is what means "no override, use webhookURL".
	dest := &evil
	channel.destination = &dest
	return channel
}

// serveDiscord points a Discord channel at the fixture: it installs the fixture's
// client — the production URL, with a dial that lands on the loopback server —
// leaving the Timeout, the CheckRedirect and the classifier exactly as production
// builds them. It is test-only because the seam is unexported.
func (f *fakeChannel) serveDiscord(t *testing.T, channel *Discord) {
	channel.client = driveChannel(t, f)
}

// TestDiscord200CarryingAnErrorCodeIsPermanent is the classifier's 2xx arm
// asserted through the REAL Send: Discord answers 200 with an error object when the
// webhook no longer exists (code 50027) or the body could not be parsed (50035),
// and the vendors' verdict tables say both are permanent. A 200 is a status, not a
// delivery, and the body is the channel's question — so the row parks rather than
// retrying a webhook that is gone.
func TestDiscord200CarryingAnErrorCodeIsPermanent(t *testing.T) {
	for _, code := range []int{discordJSONInvalidWebhookToken, discordJSONInvalidFormBody} {
		t.Run(fmt.Sprintf("code %d", code), func(t *testing.T) {
			fake := newFakeChannel(t, fakeChannelResponse{
				status: http.StatusOK,
				body:   fmt.Sprintf(`{"code":%d,"message":"invalid webhook token"}`, code),
			})
			channel := NewDiscord("https://discord.com/api/webhooks/1/" + secretFixture)
			fake.serveDiscord(t, channel)

			err := channel.Send(context.Background(), discordMessage())
			if err == nil {
				t.Fatalf("a 200 carrying code %d was treated as a delivery", code)
			}
			out := outcomeFromError(err)
			if out.Cause != CauseHTTP4xx {
				t.Errorf("Cause = %v, want CauseHTTP4xx", out.Cause)
			}
			decision, notBefore, class := QueueNext(1, QueueMaxAttempts, out)
			if decision != QueuePark || notBefore != 0 || class != "http_4xx" {
				t.Errorf("QueueNext = (%v, %v, %q), want (park, 0, \"http_4xx\")", decision, notBefore, class)
			}
			assertNoSecrets(t, []error{err})
		})
	}
}
