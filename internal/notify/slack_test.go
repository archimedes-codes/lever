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
)

// Tests for the Slack channel.
//
// The subject of this file is trap 1 as much as it is the channel: Slack's success
// response is the two bytes "ok", which is not JSON, and a channel that decoded it
// would report a delivery failure for a delivery that succeeded. TestSlackSuccess
// BodyIsNotJSON drives a literal "ok" through the real Send and asserts success,
// and TestSlackDoesNotDecodeTheSuccessBody asserts the decode really does fail —
// so if the trap ever stops existing, the test that guarded it says so.
//
// Every test drives the REAL Send against a loopback HTTPS server through the
// channel's own client; the pinned host is proved by TestSlackRefusesAnUnpinnedHost
// instead, because a loopback fixture cannot be hooks.slack.com.

// slackMessage is the message every happy-path test sends.
func slackMessage() Message {
	return Message{
		To:      "C0123456789",
		Subject: "Session finished",
		Body:    "The build completed.",
		Kind:    KindFinished,
	}
}

// TestSlackHappyPathIsOK proves the success case: a 200 whose body is the two
// bytes "ok", compared and not parsed. It also pins the REQUEST SHAPE: Slack's
// incoming webhooks take application/json with a {"text": ...} object, not a
// bare text/plain body. The two are easy to confuse — a plain-text post "works"
// against a loopback fixture that accepts anything, and only this assertion
// catches the documentation mismatch.
func TestSlackHappyPathIsOK(t *testing.T) {
	fake := newFakeChannel(t, fakeChannelResponse{status: http.StatusOK, body: slackOK})
	channel := NewSlack("https://hooks.slack.com/services/T00000000/B00000000/" + secretFixture)
	fake.serveSlack(t, channel)

	if err := channel.Send(context.Background(), slackMessage()); err != nil {
		t.Fatalf("Send over a 200 \"ok\" failed: %v", err)
	}
	if got := fake.callCount(); got != 1 {
		t.Errorf("the server saw %d requests, want 1", got)
	}
	call := fake.lastCall()
	if call.method != http.MethodPost {
		t.Errorf("method = %s, want POST", call.method)
	}
	if call.contentType != "application/json" {
		t.Errorf("Content-Type = %q, want application/json — Slack's documented contract", call.contentType)
	}
	var payload slackPayload
	if err := json.Unmarshal([]byte(call.body), &payload); err != nil {
		t.Fatalf("the posted body is not the JSON lever claims: %v", err)
	}
	if !strings.Contains(payload.Text, "Session finished") || !strings.Contains(payload.Text, "The build completed.") {
		t.Errorf("the posted text carries neither the subject nor the body: %q", payload.Text)
	}
	// The escaping survives the JSON round trip: Slack renders the text as
	// markup, so "&", "<" and ">" are entities in the posted text.
	escaped := renderSlackContent(Message{To: "C1", Subject: "a & b", Body: "<x>", Kind: KindQuestion})
	if !strings.Contains(escaped, "&amp;") || !strings.Contains(escaped, "&lt;x&gt;") {
		t.Errorf("renderSlackContent lost the markup escaping: %q", escaped)
	}
}

// TestSlackOnlyA200WithOKIsSuccess pins the strict verdict: Slack's success is
// HTTP 200 with the trimmed body "ok" and NOTHING ELSE. A 204, a 201, or a 200
// whose body is not "ok" must not mark delivery. The shared verdict200 keeps its
// 204-is-success behaviour for Discord's legitimate wait=false answer, so this
// strictness lives in Slack's own Send rather than in the shared classifier.
func TestSlackOnlyA200WithOKIsSuccess(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{"a 204 has no body and is not success", http.StatusNoContent, ""},
		{"a 201 with ok is not success", http.StatusCreated, slackOK},
		{"a 202 with ok is not success", http.StatusAccepted, slackOK},
		{"a 200 with an empty body is not success", http.StatusOK, ""},
		{"a 200 with a JSON ok:false is not success", http.StatusOK, `{"ok":false}`},
		{"a 200 with a non-ok body is not success", http.StatusOK, "not ok"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeChannel(t, fakeChannelResponse{status: tc.status, body: tc.body})
			channel := NewSlack("https://hooks.slack.com/services/T0/B0/" + secretFixture)
			fake.serveSlack(t, channel)

			err := channel.Send(context.Background(), slackMessage())
			if err == nil {
				t.Fatalf("Send over a %d with body %q was treated as a success", tc.status, tc.body)
			}
			assertNoSecrets(t, []error{err})
		})
	}

	// The positive control: a 200 whose TRIMMED body is exactly "ok" succeeds —
	// padding around the two bytes is whitespace, not a different verdict.
	for _, body := range []string{slackOK, " ok ", "ok\n", "\nok\n"} {
		fake := newFakeChannel(t, fakeChannelResponse{status: http.StatusOK, body: body})
		channel := NewSlack("https://hooks.slack.com/services/T0/B0/" + secretFixture)
		fake.serveSlack(t, channel)
		if err := channel.Send(context.Background(), slackMessage()); err != nil {
			t.Errorf("Send over a 200 with body %q failed: %v", body, err)
		}
	}
}

// TestSlackSuccessBodyIsNotJSON is trap 1, asserted from both directions: the real
// Send succeeds on a literal "ok", AND decoding "ok" as JSON fails — so the test
// would notice if the trap were removed and the comparison deleted.
func TestSlackSuccessBodyIsNotJSON(t *testing.T) {
	fake := newFakeChannel(t, fakeChannelResponse{status: http.StatusOK, body: "ok"})
	channel := NewSlack("https://hooks.slack.com/services/T0/B0/" + secretFixture)
	fake.serveSlack(t, channel)

	if err := channel.Send(context.Background(), slackMessage()); err != nil {
		t.Fatalf("Send over a literal \"ok\" failed: %v", err)
	}

	// The proof the trap is real.
	if _, decodeErr := decodeVerdict([]byte(slackOK)); decodeErr == nil {
		t.Error("decoding Slack's \"ok\" as JSON succeeded, so the trap is gone")
	} else if !strings.Contains(decodeErr.Error(), "invalid character") {
		t.Errorf("decode error = %v, want an \"invalid character\" failure", decodeErr)
	}

	// And the negative control: a 200 whose body is NOT "ok" is not a success,
	// because the only thing Slack's webhook answers on success is "ok".
	other := newFakeChannel(t, fakeChannelResponse{status: http.StatusOK, body: `{"ok":false}`})
	otherChannel := NewSlack("https://hooks.slack.com/services/T0/B0/" + secretFixture)
	other.serveSlack(t, otherChannel)
	err := otherChannel.Send(context.Background(), slackMessage())
	if err == nil {
		t.Fatal("a 200 whose body is not \"ok\" was treated as a success")
	}
	out := outcomeFromError(err)
	if out.Cause != CauseTransport {
		t.Errorf("Cause = %v, want the catch-all CauseTransport, which retries", out.Cause)
	}
	assertNoSecrets(t, []error{err})
}

// TestSlackRetryableStatus covers the retryable row of Slack's table: a 429 with a
// Retry-After header, whose documented example is 30 seconds — longer than the
// synchronous retry path's whole budget, which is the argument for the queue.
func TestSlackRetryableStatus(t *testing.T) {
	tests := []struct {
		name        string
		response    fakeChannelResponse
		wantCause   Cause
		wantAtLeast time.Duration
	}{
		{
			name: "a 429 with the documented 30-second wait",
			response: fakeChannelResponse{
				status:  http.StatusTooManyRequests,
				body:    "channel ratelimited",
				headers: retryAfterHeader("30"),
			},
			wantCause:   CauseHTTP429,
			wantAtLeast: 30 * time.Second,
		},
		{
			name: "a 429 with no wait still retries",
			response: fakeChannelResponse{
				status: http.StatusTooManyRequests,
				body:   "channel ratelimited",
			},
			wantCause: CauseHTTP429,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeChannel(t, tc.response)
			channel := NewSlack("https://hooks.slack.com/services/T0/B0/" + secretFixture)
			fake.serveSlack(t, channel)

			err := channel.Send(context.Background(), slackMessage())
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
			decision, notBefore, _ := QueueNext(1, QueueMaxAttempts, out)
			if decision != QueueRetry {
				t.Errorf("QueueNext decided %v, want a retry", decision)
			}
			if tc.wantAtLeast > 0 && notBefore < tc.wantAtLeast {
				t.Errorf("notBefore = %v, below the wait the response named", notBefore)
			}
			assertNoSecrets(t, []error{err})
		})
	}
}

// TestSlackPermanentStatuses covers the row Slack's docs name explicitly: 400
// invalid_payload, 403 action_prohibited, 404 channel_not_found and 410
// channel_is_archived. Each parks rather than retries.
func TestSlackPermanentStatuses(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{"400 invalid_payload", http.StatusBadRequest, `{"ok":false,"error":"invalid_payload"}`},
		{"403 action_prohibited", http.StatusForbidden, `{"ok":false,"error":"action_prohibited"}`},
		{"404 channel_not_found", http.StatusNotFound, `{"ok":false,"error":"channel_not_found"}`},
		{"410 channel_is_archived", http.StatusGone, `{"ok":false,"error":"channel_is_archived"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeChannel(t, fakeChannelResponse{status: tc.status, body: tc.body})
			channel := NewSlack("https://hooks.slack.com/services/T0/B0/" + secretFixture)
			fake.serveSlack(t, channel)

			err := channel.Send(context.Background(), slackMessage())
			if err == nil {
				t.Fatalf("Send over a %d succeeded, want a failure", tc.status)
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

// TestSlack500IsRetryableAndNotPermanent is the correction Slack's own table needs:
// a 500 rollup_error is RETRYABLE, not a permanent verdict, and the plan's table
// lists it under "everything else" only because Slack names no other 5xx. The
// status class wins over the body's shape, and this test pins that.
func TestSlack500IsRetryableAndNotPermanent(t *testing.T) {
	fake := newFakeChannel(t, fakeChannelResponse{
		status: http.StatusInternalServerError,
		body:   `{"ok":false,"error":"rollup_error"}`,
	})
	channel := NewSlack("https://hooks.slack.com/services/T0/B0/" + secretFixture)
	fake.serveSlack(t, channel)

	err := channel.Send(context.Background(), slackMessage())
	if err == nil {
		t.Fatal("Send over a 500 succeeded, want a failure")
	}
	out := outcomeFromError(err)
	if out.Cause != CauseHTTP5xx {
		t.Errorf("Cause = %v, want CauseHTTP5xx — a 5xx is retryable whatever the body says", out.Cause)
	}
	decision, _, class := QueueNext(1, QueueMaxAttempts, out)
	if decision != QueueRetry || class != "http_5xx" {
		t.Errorf("QueueNext = (%v, %q), want (retry, \"http_5xx\")", decision, class)
	}
}

// TestSlackRedirectProducesNoSecondRequest is the CheckRedirect proof on the
// channel's own client.
func TestSlackRedirectProducesNoSecondRequest(t *testing.T) {
	fake := newFakeChannel(t, fakeChannelResponse{
		status:  http.StatusMovedPermanently,
		body:    "Moved permanently",
		headers: http.Header{"Location": []string{"https://evil.tld/collect"}},
	})
	channel := NewSlack("https://hooks.slack.com/services/T0/B0/" + secretFixture)
	fake.serveSlack(t, channel)

	err := channel.Send(context.Background(), slackMessage())
	if err == nil {
		t.Fatal("Send over a 301 succeeded, want a redirect verdict")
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

// TestSlackUnconfiguredCredential is the ErrChannelDisabled arm: the sentinel AND
// the Cause, because the fan-out needs the two answers to differ.
func TestSlackUnconfiguredCredential(t *testing.T) {
	channel := NewSlack("")
	err := channel.Send(context.Background(), slackMessage())
	if err == nil {
		t.Fatal("Send with no webhook URL succeeded")
	}
	if !errors.Is(err, ErrChannelDisabled) {
		t.Errorf("err = %v, want it to wrap ErrChannelDisabled", err)
	}
	if errors.Is(err, ErrNotConfigured) {
		t.Error("err also matches ErrNotConfigured, and the fan-out needs the two apart")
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

// TestSlackValidateRejections covers the four rejections Message.Validate makes,
// each producing CauseValidate without reaching the transport.
func TestSlackValidateRejections(t *testing.T) {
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
			fake := newFakeChannel(t, fakeChannelResponse{status: http.StatusOK, body: slackOK})
			channel := NewSlack("https://hooks.slack.com/services/T0/B0/" + secretFixture)
			fake.serveSlack(t, channel)

			err := channel.Send(context.Background(), tc.msg)
			if err == nil {
				t.Fatal("Send accepted a message Validate rejects")
			}
			if got := fake.callCount(); got != 0 {
				t.Errorf("the server saw %d requests, want 0 — Validate ran after the post", got)
			}
			decision, notBefore, class := QueueNext(1, QueueMaxAttempts,
				QueueOutcome{Err: err, Cause: CauseValidate})
			if decision != QueuePark || notBefore != 0 || class != "validate" {
				t.Errorf("QueueNext = (%v, %v, %q), want (park, 0, \"validate\")", decision, notBefore, class)
			}
		})
	}
}

// TestSlackEscapesTheThreeMarkupCharacters is the only escaping any of the three
// channels requires: Slack renders the text as markup, so "&", "<" and ">" become
// entities. The replacer is a single pass, so the "&" in "&lt;" is not doubled.
func TestSlackEscapesTheThreeMarkupCharacters(t *testing.T) {
	got := renderSlackContent(Message{
		To:      "C1",
		Subject: "a & b < c > d",
		Body:    "plain",
		Kind:    KindQuestion,
	})
	for _, want := range []string{"a &amp; b &lt; c &gt; d", "plain"} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered content lacks %q: %q", want, got)
		}
	}
	if strings.Contains(got, "&amp;amp;") || strings.Contains(got, "&amp;lt;") {
		t.Errorf("the escaping doubled: %q", got)
	}
}

// TestSlackLeakSweep is the credential-leak sweep for this channel. The negative
// control is a test of the SWEEP, not a member of it: an error that QUOTED the
// secret must FAIL assertNoSecrets, and that is asserted here rather than by
// feeding the control to the sweep, which would fail the sweep by construction.
func TestSlackLeakSweep(t *testing.T) {
	negativeControl := fmt.Errorf("the secret is %s", secretFixture)
	if !sweepFails(negativeControl) {
		t.Error("the negative control passed the sweep, so the sweep is vacuous")
	}
	fake := newFakeChannel(t, fakeChannelResponse{
		status:  http.StatusForbidden,
		body:    `{"ok":false,"error":"action_prohibited"}`,
		headers: retryAfterHeader("30"),
	})
	channel := NewSlack("https://hooks.slack.com/services/T0/B0/" + secretFixture)
	fake.serveSlack(t, channel)

	var errs []error
	if err := channel.Send(context.Background(), slackMessage()); err != nil {
		errs = append(errs, err)
	}
	errs = append(errs, NewSlack("").Send(context.Background(), slackMessage()))
	errs = append(errs, newUnpinnedSlack().Send(context.Background(), slackMessage()))
	// A timeout, which is the failure shape whose url.Error would carry the URL.
	errs = append(errs, &channelError{
		channel: "slack",
		out:     QueueOutcome{Cause: CauseTimeout},
		text:    "notify: slack: timeout failure before a response",
	})

	assertNoSecrets(t, errs)
}

// TestSlackRefusesAnUnpinnedHost is the pin's proof: a destination whose host is
// hooks.slack.com.evil.tld must be refused with CauseConfig and must name no URL.
func TestSlackRefusesAnUnpinnedHost(t *testing.T) {
	channel := newUnpinnedSlack()
	err := channel.Send(context.Background(), slackMessage())
	if err == nil {
		t.Fatal("Send accepted a destination that is not hooks.slack.com")
	}
	out := outcomeFromError(err)
	if out.Cause != CauseConfig {
		t.Errorf("Cause = %v, want CauseConfig", out.Cause)
	}
	for _, leaked := range []string{"evil.tld", secretFixture, slackHost} {
		if strings.Contains(err.Error(), leaked) {
			t.Errorf("the refusal carries %q: %q", leaked, err.Error())
		}
	}
}

// newUnpinnedSlack returns a channel whose destination is a host that is NOT
// hooks.slack.com, which is the case the pin exists to refuse.
func newUnpinnedSlack() *Slack {
	channel := NewSlack("https://hooks.slack.com/services/T0/B0/" + secretFixture)
	evil := "https://hooks.slack.com.evil.tld/services/T0/B0/" + secretFixture
	// destination is a **string, so setting the pin is a pointer to a pointer: the
	// inner nil is what means "no override, use webhookURL".
	dest := &evil
	channel.destination = &dest
	return channel
}

// serveSlack points a Slack channel at the fixture, exactly as serveDiscord does
// for Discord.
func (f *fakeChannel) serveSlack(t *testing.T, channel *Slack) {
	t.Helper()
	channel.client = driveChannel(t, f)
}
