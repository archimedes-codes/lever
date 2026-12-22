package notify

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Tests for the Pushover channel.
//
// The subject of this file is trap 2: Pushover's error object is
// {status, errors[], request} — there is NO `success` field — and the response
// ECHOES THE OFFENDING PARAMETER NAME, so a logger that dumped the body would dump
// a field named after a secret. TestPushoverErrorObjectIsStatusNotSuccess drives
// the live probe's shape verbatim and asserts both halves: the verdict is read from
// `status`, and the body's own text appears nowhere in anything this package
// returns.
//
// Pushover is also the one channel whose URL carries no credential — the token and
// the user key travel in the form body — so it is immune to the url.Error leak the
// other two are not. TestPushoverLeakSweep still asserts the user key's absence,
// because immunity is a property of that API and not of this code, and a future
// endpoint that moved the credential into the path would remove it silently.
//
// Every test drives the REAL Send against a loopback HTTPS server through the
// channel's own client.

// pushoverMessage is the message every happy-path test sends.
func pushoverMessage() Message {
	return Message{
		To:      userKeyFixture,
		Subject: "Session finished",
		Body:    "The build completed.",
		Kind:    KindFinished,
	}
}

// newPushoverForTest returns a Pushover channel with both credentials set.
func newPushoverForTest() *Pushover {
	return NewPushover("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", userKeyFixture)
}

// TestPushoverOnlyStatusOneIsDelivered pins the strict verdict: Pushover accepts
// ONLY an HTTP 200 with an explicit JSON {"status": 1}. An empty body, "{}", a
// missing status key, a non-1 status, and a 204 must NOT mark delivery. The
// shared verdict200 keeps its 204-is-success behaviour for Discord, so this
// strictness lives in Pushover's own Send.
func TestPushoverOnlyStatusOneIsDelivered(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{"a 204 cannot mark delivery", http.StatusNoContent, ""},
		{"an empty 200 body cannot mark delivery", http.StatusOK, ""},
		{"a whitespace-only 200 body cannot mark delivery", http.StatusOK, "   \n"},
		{"an empty object cannot mark delivery", http.StatusOK, `{}`},
		{"a missing status key cannot mark delivery", http.StatusOK, `{"request":"abc"}`},
		{"a null status cannot mark delivery", http.StatusOK, `{"status":null}`},
		{"a status of 0 is the documented rejection", http.StatusOK, `{"status":0}`},
		{"any other status number is a rejection", http.StatusOK, `{"status":2}`},
		{"a 201 with status 1 is not the documented success", http.StatusCreated, `{"status":1}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeChannel(t, fakeChannelResponse{status: tc.status, body: tc.body})
			channel := newPushoverForTest()
			fake.servePushover(t, channel)

			err := channel.Send(context.Background(), pushoverMessage())
			if err == nil {
				t.Fatalf("Send over a %d with body %q was treated as a delivery", tc.status, tc.body)
			}
			out := outcomeFromError(err)
			// An invalid verdict is the channel's own permanent cause, which
			// QueueNext parks on attempt 1 rather than retrying.
			if out.Cause != CauseHTTP4xx {
				t.Errorf("Cause = %v, want CauseHTTP4xx (the permanent verdict)", out.Cause)
			}
			decision, _, class := QueueNext(1, QueueMaxAttempts, out)
			if decision != QueuePark || class != "http_4xx" {
				t.Errorf("QueueNext = (%v, %q), want (park, \"http_4xx\")", decision, class)
			}
			assertNoSecrets(t, []error{err})
		})
	}

	// The positive control: a 200 with an explicit status 1 succeeds.
	fake := newFakeChannel(t, fakeChannelResponse{status: http.StatusOK, body: `{"status":1}`})
	channel := newPushoverForTest()
	fake.servePushover(t, channel)
	if err := channel.Send(context.Background(), pushoverMessage()); err != nil {
		t.Errorf("Send over a 200 with status 1 failed: %v", err)
	}
}

// TestPushoverMalformedJSONBodyIsAPermanentVerdict is the regression for the
// verdict the shared classifier cannot give Pushover: a 200 whose body is not
// JSON at all. decodeVerdict fails to parse it, and an unreadable body can
// never mark delivery — but nor is it a transport failure, because Pushover
// DID answer. The approved plan is explicit that only HTTP 200 with an
// explicit JSON status 1 delivers, and that an invalid verdict takes the
// channel's own permanent cause, so the row parks on attempt 1 exactly like a
// readable body without status 1. The body itself is never quoted in the
// error: Pushover's error object echoes the offending parameter NAME.
func TestPushoverMalformedJSONBodyIsAPermanentVerdict(t *testing.T) {
	fake := newFakeChannel(t, fakeChannelResponse{status: http.StatusOK, body: "not json"})
	channel := newPushoverForTest()
	fake.servePushover(t, channel)

	err := channel.Send(context.Background(), pushoverMessage())
	if err == nil {
		t.Fatal("Send over a 200 with a malformed JSON body was treated as a delivery")
	}
	out := outcomeFromError(err)
	if out.Cause != CauseHTTP4xx {
		t.Errorf("Cause = %v, want CauseHTTP4xx (the permanent invalid verdict)", out.Cause)
	}
	decision, notBefore, class := QueueNext(1, QueueMaxAttempts, out)
	if decision != QueuePark || notBefore != 0 || class != "http_4xx" {
		t.Errorf("QueueNext = (%v, %v, %q), want (park, 0, \"http_4xx\")", decision, notBefore, class)
	}
	assertNoSecrets(t, []error{err})
	if strings.Contains(err.Error(), "not json") {
		t.Errorf("the error quotes the response body: %q", err.Error())
	}
}

// TestPushoverHappyPathIsStatusOne proves the success case: a 200 whose body carries
// status 1.
func TestPushoverHappyPathIsStatusOne(t *testing.T) {
	fake := newFakeChannel(t, fakeChannelResponse{
		status: http.StatusOK,
		body:   `{"status":1,"request":"f0000000-0000-0000-0000-000000000000"}`,
	})
	channel := newPushoverForTest()
	fake.servePushover(t, channel)

	if err := channel.Send(context.Background(), pushoverMessage()); err != nil {
		t.Fatalf("Send over status 1 failed: %v", err)
	}
	if got := fake.callCount(); got != 1 {
		t.Errorf("the server saw %d requests, want 1", got)
	}

	call := fake.lastCall()
	if call.method != http.MethodPost {
		t.Errorf("method = %s, want POST", call.method)
	}
	if call.contentType != "application/x-www-form-urlencoded" {
		t.Errorf("Content-Type = %q, want a form encoding", call.contentType)
	}
	form, err := url.ParseQuery(call.body)
	if err != nil {
		t.Fatalf("the posted body is not form-encoded: %v", err)
	}
	if form.Get("title") != "Session finished" {
		t.Errorf("title = %q, want the subject", form.Get("title"))
	}
	if form.Get("message") != "The build completed." {
		t.Errorf("message = %q, want the body", form.Get("message"))
	}
	if form.Get("user") != userKeyFixture {
		t.Errorf("user = %q, want the user key", form.Get("user"))
	}
	if form.Get("token") == "" {
		t.Error("the token is missing from the form")
	}
	// The credential travels in the BODY, which is the property that makes this
	// channel immune to a leaking URL.
	if strings.Contains(call.path, form.Get("token")) || strings.Contains(call.path, userKeyFixture) {
		t.Errorf("the request path carries a credential: %q", call.path)
	}
}

// TestPushoverPriorityIsNotEmergency pins the priority constant: 1, never 2.
// Emergency priority requires retry and expire and makes Pushover re-send the SAME
// message server-side until acknowledged, which would create a second message
// alongside the queue's own retry — and acknowledgement needs a receipt column
// lever does not have.
func TestPushoverPriorityIsNotEmergency(t *testing.T) {
	if pushoverPriority != 1 {
		t.Errorf("pushoverPriority = %d, want 1", pushoverPriority)
	}
	fake := newFakeChannel(t, fakeChannelResponse{
		status: http.StatusOK,
		body:   `{"status":1}`,
	})
	channel := newPushoverForTest()
	fake.servePushover(t, channel)
	if err := channel.Send(context.Background(), pushoverMessage()); err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	form, err := url.ParseQuery(fake.lastCall().body)
	if err != nil {
		t.Fatalf("parse the form: %v", err)
	}
	if got := form.Get("priority"); got != "1" {
		t.Errorf("priority = %q, want \"1\"", got)
	}
}

// TRAP 2 — Pushover's error object is {status, errors[], request}, has no `success`
// field, and echoes the offending parameter NAME. The test drives the live probe's
// shape and asserts that `status` alone decides, and that the body's text is nowhere
// in what this package returns.
func TestPushoverErrorObjectIsStatusNotSuccess(t *testing.T) {
	// The live probe's shape, verbatim: HTTP 400 with an errors array that NAMES
	// the parameter.
	probe := `{"token":"invalid","errors":["application token is invalid, are you sure it's for a user and not a group?"],"status":0,"request":"f0000000-0000-0000-0000-000000000000"}`

	t.Run("a 400 with status 0 is permanent", func(t *testing.T) {
		fake := newFakeChannel(t, fakeChannelResponse{status: http.StatusBadRequest, body: probe})
		channel := newPushoverForTest()
		fake.servePushover(t, channel)

		err := channel.Send(context.Background(), pushoverMessage())
		if err == nil {
			t.Fatal("Send over a 400 succeeded, want a failure")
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
		for _, echoed := range []string{"invalid", "errors", "token", "request"} {
			if strings.Contains(err.Error(), echoed) {
				t.Errorf("the error carries the body's %q: %q", echoed, err.Error())
			}
		}
	})

	t.Run("a 200 with status 0 is still permanent", func(t *testing.T) {
		// The case a `success` field would have hidden: Pushover sends no `success`
		// key at all, so a decoder looking for one reads a missing field as a
		// success. The status is the only verdict.
		fake := newFakeChannel(t, fakeChannelResponse{status: http.StatusOK, body: probe})
		channel := newPushoverForTest()
		fake.servePushover(t, channel)

		err := channel.Send(context.Background(), pushoverMessage())
		if err == nil {
			t.Fatal("a 200 whose status is 0 was treated as a delivery")
		}
		out := outcomeFromError(err)
		if out.Cause != CauseHTTP4xx {
			t.Errorf("Cause = %v, want CauseHTTP4xx", out.Cause)
		}
		assertNoSecrets(t, []error{err})
	})
}

// TestPushoverRetryableStatus covers the retryable row: a 500 or no reply, both of
// which Pushover's docs say may be repeated — and the 5-second floor after a 5xx is
// NOT encoded as a constant anywhere, because Pushover publishes no Retry-After.
func TestPushoverRetryableStatus(t *testing.T) {
	tests := []struct {
		name      string
		response  fakeChannelResponse
		wantCause Cause
	}{
		{"a 500 is retryable", fakeChannelResponse{status: http.StatusInternalServerError}, CauseHTTP5xx},
		{"a 502 is retryable", fakeChannelResponse{status: http.StatusBadGateway}, CauseHTTP5xx},
		{"a 429 is the monthly quota and is retryable", fakeChannelResponse{status: http.StatusTooManyRequests}, CauseHTTP429},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeChannel(t, tc.response)
			channel := newPushoverForTest()
			fake.servePushover(t, channel)

			err := channel.Send(context.Background(), pushoverMessage())
			if err == nil {
				t.Fatalf("Send over a %d succeeded, want a failure", tc.response.status)
			}
			out := outcomeFromError(err)
			if out.Cause != tc.wantCause {
				t.Errorf("Cause = %v, want %v", out.Cause, tc.wantCause)
			}
			decision, _, _ := QueueNext(1, QueueMaxAttempts, out)
			if decision != QueueRetry {
				t.Errorf("QueueNext decided %v, want a retry", decision)
			}
			assertNoSecrets(t, []error{err})
		})
	}
}

// TestPushover5xxCarriesAFiveSecondFloor pins the minimum Pushover's own docs
// name: after a 5xx ("no reply"), the same request may be repeated "no sooner
// than 5 seconds". The outcome must carry that floor so QueueNext honours it
// rather than letting the jitter alone decide. Pushover publishes no Retry-After
// header, so this floor is recorded on the outcome by the channel, not parsed
// from a response.
func TestPushover5xxCarriesAFiveSecondFloor(t *testing.T) {
	for _, status := range []int{http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable} {
		t.Run(fmt.Sprintf("status %d", status), func(t *testing.T) {
			fake := newFakeChannel(t, fakeChannelResponse{status: status})
			channel := newPushoverForTest()
			fake.servePushover(t, channel)

			err := channel.Send(context.Background(), pushoverMessage())
			if err == nil {
				t.Fatalf("Send over a %d succeeded, want a failure", status)
			}
			out := outcomeFromError(err)
			if out.Cause != CauseHTTP5xx {
				t.Errorf("Cause = %v, want CauseHTTP5xx", out.Cause)
			}
			if out.RetryAfter < 5*time.Second {
				t.Errorf("RetryAfter = %v, want at least the 5-second floor Pushover's docs name", out.RetryAfter)
			}
			decision, notBefore, _ := QueueNext(1, QueueMaxAttempts, out)
			if decision != QueueRetry {
				t.Errorf("QueueNext decided %v, want a retry", decision)
			}
			if notBefore < 5*time.Second {
				t.Errorf("notBefore = %v, below the 5-second floor", notBefore)
			}
			assertNoSecrets(t, []error{err})
		})
	}
}

// TestPushoverNoReplyIsATimeout covers the "no reply" case Pushover documents: the
// connection is accepted and never answered. The client's QueueHTTPTimeout is what
// ends it, and the cause must be CauseTimeout rather than the catch-all.
//
// THE SHORT TIMEOUT IS SET ON THE CLIENT THE FIXTURE BUILDS, and it is set AFTER
// servePushover installs it: servePushover replaces the client field wholesale, so
// a timeout set before it would be thrown away with the old client. The test's
// 250 ms is a test's budget, not the production one — production's is
// QueueHTTPTimeout, and TestChannelClientCarriesTheThreeProperties pins that.
func TestPushoverNoReplyIsATimeout(t *testing.T) {
	fake := newFakeChannel(t)
	fake.hangUpOnce(t)
	channel := newPushoverForTest()
	fake.servePushover(t, channel)
	channel.client.Timeout = 250 * time.Millisecond

	start := time.Now()
	err := channel.Send(context.Background(), pushoverMessage())
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Send over a server that never replied succeeded")
	}
	out := outcomeFromError(err)
	if out.Cause != CauseTimeout {
		t.Errorf("Cause = %v, want CauseTimeout", out.Cause)
	}
	// The "no reply" case is a transient Pushover failure, and the same
	// five-second minimum the 5xx arm carries applies here: the vendor's own
	// guidance is that the request may be repeated no sooner than 5 seconds.
	if out.RetryAfter < 5*time.Second {
		t.Errorf("RetryAfter = %v, want at least the 5-second floor for a no-reply", out.RetryAfter)
	}
	if elapsed > 5*time.Second {
		t.Errorf("Send took %v, which is far longer than the client's own timeout", elapsed)
	}
	assertNoSecrets(t, []error{err})
}

// TestPushoverRedirectProducesNoSecondRequest is the CheckRedirect proof on the
// channel's own client.
func TestPushoverRedirectProducesNoSecondRequest(t *testing.T) {
	fake := newFakeChannel(t, fakeChannelResponse{
		status:  http.StatusFound,
		body:    "Moved",
		headers: http.Header{"Location": []string{"https://evil.tld/collect"}},
	})
	channel := newPushoverForTest()
	fake.servePushover(t, channel)

	err := channel.Send(context.Background(), pushoverMessage())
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
	assertNoSecrets(t, []error{err})
}

// TestPushoverUnconfiguredCredential is the ErrChannelDisabled arm, asserted for
// BOTH credentials: an application token or a user key missing is "this channel is
// off", not "this notifier cannot deliver anything".
func TestPushoverUnconfiguredCredential(t *testing.T) {
	tests := []struct {
		name        string
		token, user string
	}{
		{"no token", "", userKeyFixture},
		{"no user", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ""},
		{"neither", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			channel := NewPushover(tc.token, tc.user)
			err := channel.Send(context.Background(), pushoverMessage())
			if err == nil {
				t.Fatal("Send with a missing credential succeeded")
			}
			if !errors.Is(err, ErrChannelDisabled) {
				t.Errorf("err = %v, want it to wrap ErrChannelDisabled", err)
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
		})
	}
}

// TestPushoverValidateRejections covers the four rejections Message.Validate makes.
func TestPushoverValidateRejections(t *testing.T) {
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
			fake := newFakeChannel(t, fakeChannelResponse{status: http.StatusOK, body: `{"status":1}`})
			channel := newPushoverForTest()
			fake.servePushover(t, channel)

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

// TestPushoverLeakSweep is the credential-leak sweep for this channel. The user key
// is the secret here, and it travels in the body rather than the URL — which is why
// the sweep asserts its absence rather than assuming the API made it impossible.
// The negative control is a test of the SWEEP, not a member of it: an error that
// QUOTED the key must FAIL assertNoSecrets, and that is asserted here rather than
// by feeding the control to the sweep, which would fail the sweep by construction.
func TestPushoverLeakSweep(t *testing.T) {
	negativeControl := fmt.Errorf("the key is %s", userKeyFixture)
	if !sweepFails(negativeControl) {
		t.Error("the negative control passed the sweep, so the sweep is vacuous")
	}
	token := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	fake := newFakeChannel(t, fakeChannelResponse{
		status: http.StatusBadRequest,
		body:   `{"token":"invalid","errors":["application token is invalid"],"status":0}`,
	})
	channel := newPushoverForTest()
	fake.servePushover(t, channel)

	var errs []error
	if err := channel.Send(context.Background(), pushoverMessage()); err != nil {
		errs = append(errs, err)
	}
	errs = append(errs, NewPushover("", "").Send(context.Background(), pushoverMessage()))
	errs = append(errs, newUnpinnedPushover(token).Send(context.Background(), pushoverMessage()))

	assertNoSecrets(t, errs)
	for _, err := range errs {
		if err == nil {
			continue
		}
		if strings.Contains(err.Error(), token) {
			t.Errorf("an error carries the application token: %q", err.Error())
		}
	}
}

// TestPushoverRefusesAnUnpinnedHost is the pin's proof.
func TestPushoverRefusesAnUnpinnedHost(t *testing.T) {
	channel := newUnpinnedPushover("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	err := channel.Send(context.Background(), pushoverMessage())
	if err == nil {
		t.Fatal("Send accepted a destination that is not api.pushover.net")
	}
	out := outcomeFromError(err)
	if out.Cause != CauseConfig {
		t.Errorf("Cause = %v, want CauseConfig", out.Cause)
	}
	for _, leaked := range []string{"evil.tld", pushoverHost, userKeyFixture} {
		if strings.Contains(err.Error(), leaked) {
			t.Errorf("the refusal carries %q: %q", leaked, err.Error())
		}
	}
}

// TestPushoverEncodesNoRateConstant is the rule this package holds everywhere:
// parse the response, never encode a constant. Pushover publishes no per-minute
// figure at all — the only numerics are ≤ 2 simultaneous connections, the 5-second
// floor after a 5xx and the monthly quota — so a rate constant here would be
// invented rather than sourced.
//
// The assertion is on the PACKAGE'S PUBLIC SURFACE rather than on a file's text: a
// rate constant would have to be an exported identifier to be a knob, and none is.
// The unexported numerics in pushover.go are the priority (1) and the endpoint's
// path, and both are named in that file's doc with the reason.
func TestPushoverEncodesNoRateConstant(t *testing.T) {
	for _, name := range []string{
		"PushoverRateLimit", "PushoverRetryAfter", "PushoverPerMinute",
		"PushoverMinInterval", "PushoverQuota", "PushoverRequestsPerSecond",
	} {
		if findExportedInSource(name) {
			t.Errorf("the package exports %q, and no per-minute or per-second rate constant may be encoded for Pushover", name)
		}
	}
	// The one numeric this channel does encode, and the reason for it.
	if pushoverPriority != 1 {
		t.Errorf("pushoverPriority = %d, want 1: emergency priority makes Pushover re-send server-side", pushoverPriority)
	}
}

// findExportedInSource reports whether any non-test file in this package declares
// an identifier with this name. It is how a test asserts the ABSENCE of something
// without trusting that a grep would have found it: the parse is go/parser's, so a
// declaration in any form — const, var, type or func — is seen, in any file.
func findExportedInSource(name string) bool {
	for _, file := range packageFiles() {
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Name.Name == name {
					return true
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch sp := spec.(type) {
					case *ast.ValueSpec:
						for _, ident := range sp.Names {
							if ident.Name == name {
								return true
							}
						}
					case *ast.TypeSpec:
						if sp.Name.Name == name {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// newUnpinnedPushover returns a channel whose destination is a host that is NOT
// api.pushover.net, which is the case the pin exists to refuse.
func newUnpinnedPushover(token string) *Pushover {
	channel := NewPushover(token, userKeyFixture)
	evil := "https://api.pushover.net.evil.tld/1/messages.json"
	// destination is a **string, so setting the pin is a pointer to a pointer: the
	// inner nil is what means "no override, use the configured URL".
	dest := &evil
	channel.destination = &dest
	return channel
}

// servePushover points a Pushover channel at the fixture, exactly as serveDiscord
// does for Discord.
func (f *fakeChannel) servePushover(t *testing.T, channel *Pushover) {
	t.Helper()
	channel.client = driveChannel(t, f)
}
