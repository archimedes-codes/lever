package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// THE FAN-OUT'S RULES, one test per rule, and the rules are the four on
// Fanout.Send's doc.
//
// THEY USE recordingNotifier AND failingNotifier rather than a real channel, and
// that is the same split retry_test.go makes: this file is about what the FAN-OUT
// decides, not about what a transport reports. The transport halves are pinned by
// discord_test.go, slack_test.go and pushover_test.go against loopback fixtures, and
// a fan-out test that drove real HTTP would be re-proving them through a straw.
//
// THE ONE FIXTURE THIS FILE ADDS IS disabledChannel, because ErrChannelDisabled has
// to arrive in the shape a REAL disabled channel produces it — through
// classifySentinel and a channelError — rather than as a bare sentinel, or the test
// would pass for a reason production cannot produce.

// disabledChannel returns a notifier that answers exactly what a real channel answers
// when its credential is empty: the sentinel on the error, the Cause on the outcome,
// and the text stripped of any URL. It is built through the same two calls the three
// channel constructors make, so a change to classifySentinel breaks this fixture
// rather than silently making the assertion vacuous.
func disabledChannel(t *testing.T) Notifier {
	t.Helper()
	out, _ := classifySentinel(ErrChannelDisabled)
	out.Err = ErrChannelDisabled
	return &stubNotifier{err: &channelError{channel: "stub", out: out, text: "notify: stub: the channel is disabled"}}
}

// stubNotifier is a Notifier double with a scripted error and a recorded call count,
// and it exists because recordingNotifier is bound to retry_test.go's story (a
// scripted per-call error) while this file needs a channel that SUCCEEDS as well as
// one that fails.
type stubNotifier struct {
	err   error
	mu    sync.Mutex
	calls int
}

func (s *stubNotifier) Send(context.Context, Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	return s.err
}

func (s *stubNotifier) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// TestFanoutCallsEveryChannelInTheOrderGiven is rule 1: sequential, fixed order, and
// NO short-circuit on the first success.
//
// The order is the property a test can pin and an operator can rely on, and the
// no-short-circuit half is the one that matters: a fan-out that stopped at the first
// acceptance would be a fallback chain wearing a fan-out's name, and the human would
// get the message on one channel only.
func TestFanoutCallsEveryChannelInTheOrderGiven(t *testing.T) {
	var order []string
	channels := []Notifier{
		stubFunc(func(context.Context, Message) error { order = append(order, "first"); return nil }),
		stubFunc(func(context.Context, Message) error { order = append(order, "second"); return errors.New("nope") }),
		stubFunc(func(context.Context, Message) error { order = append(order, "third"); return nil }),
	}

	fanout := NewFanout(newTestLogger(&bytes.Buffer{}), channels...)
	if err := fanout.Send(t.Context(), testMessage()); err != nil {
		t.Fatalf("Send() = %v, want nil: at least one channel accepted", err)
	}

	if len(order) != 3 {
		t.Fatalf("channels called %d time(s) (%v), want 3: every channel is called even after one succeeds",
			len(order), order)
	}
	for i, want := range []string{"first", "second", "third"} {
		if order[i] != want {
			t.Errorf("channel %d was %q, want %q: the order is fixed and is also the priority",
				i, order[i], want)
		}
	}
}

// stubFunc adapts a function to Notifier, which is the smallest shape a three-channel
// ordering test needs.
type stubFunc func(context.Context, Message) error

func (f stubFunc) Send(ctx context.Context, msg Message) error { return f(ctx, msg) }

// TestFanoutSucceedsWhenOneChannelAccepts is rule 3, and it is the rule the whole
// design rests on: a Discord 429 next to a delivered Slack message is a DELIVERED
// notification, so the row is completed rather than rescheduled and delivered twice.
func TestFanoutSucceedsWhenOneChannelAccepts(t *testing.T) {
	failing := &stubNotifier{err: fmt.Errorf("notify: a channel said 429")}
	accepting := &stubNotifier{}

	fanout := NewFanout(newTestLogger(&bytes.Buffer{}), failing, accepting)
	if err := fanout.Send(t.Context(), testMessage()); err != nil {
		t.Fatalf("Send() = %v, want nil: one acceptance is a delivered notification", err)
	}
	if accepting.callCount() != 1 {
		t.Errorf("the accepting channel was called %d time(s), want 1", accepting.callCount())
	}
	if failing.callCount() != 1 {
		t.Errorf("the failing channel was called %d time(s), want 1: every channel is called once",
			failing.callCount())
	}
}

// TestFanoutAllDisabledIsErrChannelDisabledAndParksIs the all-disabled arm, and it has
// TWO halves that have to hold together:
//
//  1. errors.Is(err, ErrChannelDisabled) — the synchronous caller's answer;
//  2. outcomeFromError(err).Cause == CauseChannelDisabled — the QUEUE's answer, which
//     is QueueNext rule 3, park on attempt 1.
//
// The second half is the one a bare fmt.Errorf("%w") would fail, and it is why
// fanoutErr exists: without it the error degrades to CauseTransport, which RETRIES,
// and a row whose every channel is switched off would spend the whole eight-attempt
// budget waiting for a credential nobody is going to set.
func TestFanoutAllDisabledIsErrChannelDisabledAndParks(t *testing.T) {
	fanout := NewFanout(newTestLogger(&bytes.Buffer{}), disabledChannel(t), disabledChannel(t))

	err := fanout.Send(t.Context(), testMessage())
	if err == nil {
		t.Fatal("Send() returned nil with every channel disabled, want an error")
	}
	if !errors.Is(err, ErrChannelDisabled) {
		t.Errorf("errors.Is(Send(), ErrChannelDisabled) = false, want true: the sentinel has to " +
			"stay reachable by the synchronous caller")
	}

	outcome := outcomeFromError(err)
	if outcome.Cause != CauseChannelDisabled {
		t.Errorf("outcomeFromError(Send()).Cause = %v (%q), want CauseChannelDisabled: an error "+
			"that carries no cause degrades to CauseTransport, which RETRIES a permanent fact",
			outcome.Cause, classOf(outcome.Cause))
	}

	// And the decision the queue actually takes, which is the end of the chain this
	// arm exists to protect.
	decision, notBefore, class := QueueNext(1, QueueMaxAttempts, outcome)
	if decision != QueuePark {
		t.Errorf("QueueNext decided %v, want QueuePark: an unconfigured channel has nothing to "+
			"wait for", decision)
	}
	if notBefore != 0 {
		t.Errorf("QueueNext's notBefore = %v, want 0", notBefore)
	}
	if class != "channel_off" {
		t.Errorf("QueueNext's class = %q, want %q", class, "channel_off")
	}
}

// TestFanoutEveryChannelDisabledWithNoChannelsConfiguredIsTheSameArm covers the case
// the credential check produces rather than the one a test constructs: an EMPTY set is
// not an error at construction, and the first Send is where it surfaces.
func TestFanoutEveryChannelDisabledWithNoChannelsConfiguredIsTheSameArm(t *testing.T) {
	fanout := NewFanout(newTestLogger(&bytes.Buffer{}))

	err := fanout.Send(t.Context(), testMessage())
	if !errors.Is(err, ErrChannelDisabled) {
		t.Fatalf("Send() on a fan-out with no channels = %v, want it to wrap ErrChannelDisabled", err)
	}
	if outcomeFromError(err).Cause != CauseChannelDisabled {
		t.Error("an unconfigured deployment's error must carry CauseChannelDisabled, not the " +
			"retried catch-all")
	}
}

// fakeToken is the credential a leaky channel error would carry, and it is spelled
// once so both the fixture and the assertion read the same value.
const fakeToken = "SNIPPET-TOKEN-that-is-the-credential-9f3a"

// TestFanoutPartialFailureCarriesNoChannelErrorText is the second error arm, and its
// assertion is a NEGATIVE one: the aggregate must not contain the failing channel's
// error text, because for Discord and Slack that text can be a URL and the URL IS the
// credential (Spec Decision 8).
//
// THE ADVERSARIAL FIXTURE IS THE POINT. The failing channel's error is BUILT to carry
// the token, the way a wrapped *url.Error would, so a fan-out that returned the error
// verbatim would fail this test rather than passing by luck.
func TestFanoutPartialFailureCarriesNoChannelErrorText(t *testing.T) {
	leaky := &stubNotifier{err: fmt.Errorf(
		"Post \"https://hooks.slack.com/services/T0000/B000/%s\": dial tcp: i/o timeout", fakeToken)}
	// A SECOND enabled channel that also fails, so the arm reached is "some enabled,
	// all failed" rather than the disabled one.
	other := &failingNotifier{err: errors.New("notify: another channel said 500")}

	var buf bytes.Buffer
	fanout := NewFanout(newTestLogger(&buf), leaky, other)

	err := fanout.Send(t.Context(), testMessage())
	if err == nil {
		t.Fatal("Send() = nil with two enabled channels both failing, want an error")
	}
	if strings.Contains(err.Error(), fakeToken) {
		t.Errorf("the aggregate error carries the credential: %q", err.Error())
	}
	if strings.Contains(err.Error(), "hooks.slack.com") {
		t.Errorf("the aggregate error carries a host: %q", err.Error())
	}
	// The counts are the whole of what the aggregate says, and they are the two
	// numbers an operator can act on without reading a credential. They count ENABLED
	// channels, not every channel configured — a disabled one is not a failure.
	if !strings.Contains(err.Error(), "2 of 2 enabled channels failed") {
		t.Errorf("the aggregate error is %q, want it to name the counts (2 of 2 enabled)", err.Error())
	}

	// The log carries the error's TYPE, one line per failed channel, and it carries
	// neither the credential nor the failure's TEXT: "notify: *errors.errorString" is
	// what an errLogNotifyFailed-shaped line looks like, and it is deliberate — the
	// class below is what an operator acts on, and the text of a wrapped *url.Error
	// would be a credential.
	logged := buf.String()
	if strings.Contains(logged, fakeToken) {
		t.Errorf("the log carries the credential: %s", logged)
	}
	if strings.Contains(logged, "hooks.slack.com") {
		t.Errorf("the log carries the webhook host: %s", logged)
	}
	if strings.Count(logged, "notify: fanout: a channel failed") != 2 {
		t.Errorf("the log carries %d failure line(s), want one per failed channel: %s",
			strings.Count(logged, "notify: fanout: a channel failed"), logged)
	}
	if !strings.Contains(logged, `"cause":"transport"`) {
		t.Errorf("the log does not carry the failure class: %s", logged)
	}
}

// TestFanoutAllFailedCarriesTheMostSevereCauseIs the arm's fix, and the assertion is
// the one whose absence let a permanent failure burn the whole retry budget: a row
// whose every channel said 401 has to PARK ON ATTEMPT 1 rather than be rescheduled
// eight times.
//
// THE AGGREGATE USED TO BE A BARE fmt.Errorf, so outcomeFromError's errors.As found no
// outcomeCarrier, fell through to CauseTransport, and QueueNext rule 7 RETRIED it. The
// arm directly above carries CauseChannelDisabled through fanoutErr for exactly this
// reason, and this file's own fixture for that arm is what makes the contrast
// checkable: one permanent fact parked, the other one retried.
//
// THE MIXED CASE IS THE APPROVED CONTRACT: when every enabled channel fails and at
// least one failed retryably, the aggregate carries the most severe RETRYABLE cause,
// so a 401 beside a 503 retries with CauseHTTP5xx rather than parking with
// CauseHTTP4xx. The all-permanent case keeps the most-severe permanent aggregation.
func TestFanoutAllFailedCarriesTheMostSevereCause(t *testing.T) {
	tests := []struct {
		name      string
		channels  []Notifier
		wantCause Cause
		wantClass string
	}{
		{
			name: "every channel says 401, which is permanent and parks on attempt 1",
			channels: []Notifier{
				&stubNotifier{err: &channelError{channel: "discord",
					out: QueueOutcome{Cause: CauseHTTP4xx}, text: "notify: discord: http 401 (http_4xx)"}},
				&stubNotifier{err: &channelError{channel: "slack",
					out: QueueOutcome{Cause: CauseHTTP4xx}, text: "notify: slack: http 401 (http_4xx)"}},
			},
			wantCause: CauseHTTP4xx,
			wantClass: "http_4xx",
		},
		{
			name: "a 401 beside a 503 aggregates to the 503, because a retryable failure beside a permanent one retries",
			channels: []Notifier{
				&stubNotifier{err: &channelError{channel: "discord",
					out: QueueOutcome{Cause: CauseHTTP4xx}, text: "notify: discord: http 401 (http_4xx)"}},
				&stubNotifier{err: &channelError{channel: "slack",
					out: QueueOutcome{Cause: CauseHTTP5xx}, text: "notify: slack: http 503 (http_5xx)"}},
			},
			wantCause: CauseHTTP5xx,
			wantClass: "http_5xx",
		},
		{
			name: "a 503 beside an unclassifiable failure aggregates to the 503, not to the catch-all",
			channels: []Notifier{
				&stubNotifier{err: &channelError{channel: "discord",
					out: QueueOutcome{Cause: CauseHTTP5xx}, text: "notify: discord: http 503 (http_5xx)"}},
				&stubNotifier{err: errors.New("notify: something nobody has seen")},
			},
			wantCause: CauseHTTP5xx,
			wantClass: "http_5xx",
		},
		{
			name: "an all-transient fan-out still retries, on the most specific transient cause",
			channels: []Notifier{
				&stubNotifier{err: &channelError{channel: "discord",
					out:  QueueOutcome{Cause: CauseHTTP429, RetryAfter: 65 * time.Second},
					text: "notify: discord: http 429 (http_429)"}},
				&stubNotifier{err: &channelError{channel: "slack",
					out: QueueOutcome{Cause: CauseHTTP5xx}, text: "notify: slack: http 503 (http_5xx)"}},
			},
			wantCause: CauseHTTP429,
			wantClass: "http_429",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			fanout := NewFanout(newTestLogger(&buf), tc.channels...)

			err := fanout.Send(t.Context(), testMessage())
			if err == nil {
				t.Fatal("Send() = nil with every enabled channel failing, want an error")
			}

			// THE CAUSE IS ON THE ERROR, which is the half a bare fmt.Errorf failed.
			outcome := outcomeFromError(err)
			if outcome.Cause != tc.wantCause {
				t.Errorf("outcomeFromError(Send()).Cause = %v (%q), want %v (%q): an error that "+
					"carries no cause degrades to CauseTransport, and rule 7 then RETRIES a "+
					"permanent verdict until the budget is spent",
					outcome.Cause, classOf(outcome.Cause), tc.wantCause, classOf(tc.wantCause))
			}

			// AND THE DECISION THE QUEUE ACTUALLY TAKES, on attempt 1 — the end of
			// the chain this arm exists to protect. A permanent cause parks; a
			// transient one retries, which is the contrast that makes the assertion
			// mean something rather than merely asserting a cause.
			decision, notBefore, class := QueueNext(1, QueueMaxAttempts, outcome)
			wantDecision := QueueRetry
			if tc.wantCause == CauseHTTP4xx {
				wantDecision = QueuePark
			}
			if decision != wantDecision {
				t.Errorf("QueueNext(1, %d, %+v) decided %v, want %v", QueueMaxAttempts, outcome,
					decision, wantDecision)
			}
			if class != tc.wantClass {
				t.Errorf("QueueNext's class = %q, want %q", class, tc.wantClass)
			}
			if decision == QueuePark && notBefore != 0 {
				t.Errorf("QueueNext's notBefore = %v on a park, want 0", notBefore)
			}

			// AND THE TEXT STILL CARRIES THE COUNTS AND NO CREDENTIAL, which is Spec
			// Decision 8 read from the other side: the cause is on the STRUCT and the
			// text is built from counts and a class string.
			if !strings.Contains(err.Error(), "2 of 2 enabled channels failed") {
				t.Errorf("the aggregate error is %q, want it to name the counts", err.Error())
			}
			if strings.Contains(err.Error(), fakeToken) || strings.Contains(err.Error(), "hooks.slack.com") {
				t.Errorf("the aggregate error carries a credential or a host: %q", err.Error())
			}
		})
	}
}

// TestFanoutAllFailedCarriesNoChannelErrorTextIs the Spec Decision 8 half of the same
// arm, driven with an ADVERSARIAL fixture: every failing channel's error is built to
// carry the token the way a wrapped *url.Error would. A fan-out that attached a
// channel error to its aggregate — through %w, through Error(), through Unwrap — fails
// here rather than passing by luck.
func TestFanoutAllFailedCarriesNoChannelErrorText(t *testing.T) {
	leaky := &stubNotifier{err: fmt.Errorf(
		"Post \"https://hooks.slack.com/services/T0000/B000/%s\": dial tcp: i/o timeout", fakeToken)}
	other := &stubNotifier{err: fmt.Errorf(
		"Post \"https://discord.com/api/webhooks/1/%s\": 403 forbidden", fakeToken)}

	var buf bytes.Buffer
	fanout := NewFanout(newTestLogger(&buf), leaky, other)

	err := fanout.Send(t.Context(), testMessage())
	if err == nil {
		t.Fatal("Send() = nil with two enabled channels both failing, want an error")
	}
	for _, forbidden := range []string{fakeToken, "hooks.slack.com", discordHost, discordWebhookPath} {
		if strings.Contains(err.Error(), forbidden) {
			t.Errorf("the aggregate error carries %q: %q", forbidden, err.Error())
		}
	}
	// AND IT CARRIES NO CAUSE THROUGH A WRAPPED ERROR EITHER: errors.As on an
	// outcomeCarrier must find the fan-out's own, not a channel's, and Unwrap must
	// not hand back a channel error whose text is a credential.
	var carrier outcomeCarrier
	if !errors.As(err, &carrier) {
		t.Fatal("the aggregate error carries no outcomeCarrier, so the queue degrades it to the retried catch-all")
	}
	if unwrapped := errors.Unwrap(err); unwrapped != nil {
		t.Errorf("the aggregate error unwraps to %v, want nil: a wrapped channel error's text may "+
			"be a credential", unwrapped)
	}
	if strings.Contains(buf.String(), fakeToken) {
		t.Errorf("the per-channel log lines carry the credential:\n%s", buf.String())
	}
}

// TestFanoutAllFailedPreservesTheMaximumRetryAfter pins the wait half of the
// aggregate: when every enabled channel failed, the aggregate must carry the
// MAXIMUM RetryAfter among the failed channels IN THE SELECTED CAUSE'S SEVERITY
// GROUP, so a 429's 65 s wait is not dropped on the way out of the fan-out. The
// cause selection is the mixed rule — the most severe RETRYABLE cause when any
// enabled channel failed retryably, the most severe permanent cause only when
// every failure is permanent — and the wait is the maximum within that
// severity group.
func TestFanoutAllFailedPreservesTheMaximumRetryAfter(t *testing.T) {
	tests := []struct {
		name        string
		channels    []Notifier
		wantCause   Cause
		wantAtLeast time.Duration
	}{
		{
			name: "a 429 with 65s beside a 429 with 30s keeps the 65s",
			channels: []Notifier{
				&stubNotifier{err: &channelError{channel: "discord",
					out:  QueueOutcome{Cause: CauseHTTP429, RetryAfter: 30 * time.Second},
					text: "notify: discord: http 429 (http_429)"}},
				&stubNotifier{err: &channelError{channel: "slack",
					out:  QueueOutcome{Cause: CauseHTTP429, RetryAfter: 65 * time.Second},
					text: "notify: slack: http 429 (http_429)"}},
			},
			wantCause:   CauseHTTP429,
			wantAtLeast: 65 * time.Second,
		},
		{
			name: "a 503 carrying a wait beside a bare 503 keeps the wait",
			channels: []Notifier{
				&stubNotifier{err: &channelError{channel: "discord",
					out:  QueueOutcome{Cause: CauseHTTP5xx},
					text: "notify: discord: http 503 (http_5xx)"}},
				&stubNotifier{err: &channelError{channel: "slack",
					out:  QueueOutcome{Cause: CauseHTTP5xx, RetryAfter: 120 * time.Second},
					text: "notify: slack: http 503 (http_5xx)"}},
			},
			wantCause:   CauseHTTP5xx,
			wantAtLeast: 120 * time.Second,
		},
		{
			name: "equal-severity retryable causes keep the longest wait without changing the selected cause",
			channels: []Notifier{
				&stubNotifier{err: &channelError{channel: "discord",
					out:  QueueOutcome{Cause: CauseHTTP5xx, RetryAfter: 30 * time.Second},
					text: "notify: discord: http 503 (http_5xx)"}},
				&stubNotifier{err: &channelError{channel: "slack",
					out:  QueueOutcome{Cause: CauseTimeout, RetryAfter: 120 * time.Second},
					text: "notify: slack: timeout (timeout)"}},
			},
			// Both causes have severity 3. The first cause remains selected, but
			// the second channel's longer wait belongs to the same severity group.
			wantCause:   CauseHTTP5xx,
			wantAtLeast: 120 * time.Second,
		},
		{
			name: "a retryable 429 with 65s beside a permanent 401 selects the 429 and keeps its wait",
			channels: []Notifier{
				&stubNotifier{err: &channelError{channel: "discord",
					out:  QueueOutcome{Cause: CauseHTTP429, RetryAfter: 65 * time.Second},
					text: "notify: discord: http 429 (http_429)"}},
				&stubNotifier{err: &channelError{channel: "slack",
					out:  QueueOutcome{Cause: CauseHTTP4xx},
					text: "notify: slack: http 401 (http_4xx)"}},
			},
			// The 429 is retryable and the 401 is permanent, so the aggregate
			// carries the retryable cause and the 429's wait is the floor the
			// queue must honour — the old permanent-wins rule dropped both.
			wantCause:   CauseHTTP429,
			wantAtLeast: 65 * time.Second,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			fanout := NewFanout(newTestLogger(&buf), tc.channels...)

			err := fanout.Send(t.Context(), testMessage())
			if err == nil {
				t.Fatal("Send() = nil with every enabled channel failing, want an error")
			}
			outcome := outcomeFromError(err)
			if outcome.Cause != tc.wantCause {
				t.Errorf("Cause = %v, want %v", outcome.Cause, tc.wantCause)
			}
			if tc.wantAtLeast > 0 && outcome.RetryAfter < tc.wantAtLeast {
				t.Errorf("RetryAfter = %v, want at least %v: the fan-out dropped a channel's wait", outcome.RetryAfter, tc.wantAtLeast)
			}
			decision, notBefore, _ := QueueNext(1, QueueMaxAttempts, outcome)
			if tc.wantCause == CauseHTTP4xx {
				if decision != QueuePark {
					t.Errorf("QueueNext decided %v, want park", decision)
				}
			} else {
				if decision != QueueRetry {
					t.Errorf("QueueNext decided %v, want retry", decision)
				}
				if notBefore < tc.wantAtLeast {
					t.Errorf("notBefore = %v, below the preserved wait %v", notBefore, tc.wantAtLeast)
				}
			}
			// The aggregate still carries no channel error text.
			if strings.Contains(err.Error(), fakeToken) || strings.Contains(err.Error(), "hooks.slack.com") {
				t.Errorf("the aggregate error carries a credential or a host: %q", err.Error())
			}
		})
	}
}

// TestFanoutValidationFailureCarriesCauseValidate pins the validation arm: a
// malformed message must come back with a QueueOutcome carrier whose Cause is
// CauseValidate, so the queue PARKS on attempt 1 instead of degrading to
// CauseTransport and retrying eight times. The cause is carried on the error,
// never inferred from its text.
func TestFanoutValidationFailureCarriesCauseValidate(t *testing.T) {
	channel := &stubNotifier{}
	fanout := NewFanout(newTestLogger(&bytes.Buffer{}), channel)

	err := fanout.Send(t.Context(), Message{Kind: KindQuestion})
	if err == nil {
		t.Fatal("Send() = nil for a message with no To, Subject or Body")
	}
	if channel.callCount() != 0 {
		t.Errorf("a channel was called %d time(s) for an invalid message, want 0", channel.callCount())
	}
	outcome := outcomeFromError(err)
	if outcome.Cause != CauseValidate {
		t.Errorf("outcomeFromError(Send()).Cause = %v (%q), want CauseValidate: the queue would "+
			"degrade to CauseTransport and RETRY a deterministic failure", outcome.Cause, classOf(outcome.Cause))
	}
	decision, notBefore, class := QueueNext(1, QueueMaxAttempts, outcome)
	if decision != QueuePark || notBefore != 0 || class != "validate" {
		t.Errorf("QueueNext = (%v, %v, %q), want (park, 0, \"validate\")", decision, notBefore, class)
	}
}

// TestFanoutIsConcurrencySafe drives Send from eight goroutines at once, because
// notifier.go requires it of every implementation and the queued path calls Send from
// a worker goroutine while a request goroutine can call it at the same time.
//
// It mirrors email_smtp_e2e_test.go's TestRetryIsConcurrencySafe: the same worker
// count, the same collect-then-assert shape.
func TestFanoutIsConcurrencySafe(t *testing.T) {
	const workers = 8

	var mu sync.Mutex
	channels := []Notifier{
		stubFunc(func(context.Context, Message) error {
			mu.Lock()
			defer mu.Unlock()
			return nil
		}),
		&stubNotifier{err: errors.New("notify: a channel said 500")},
	}
	fanout := NewFanout(newTestLogger(&bytes.Buffer{}), channels...)

	errs := make(chan error, workers)
	for range workers {
		go func() {
			errs <- fanout.Send(context.Background(), testMessage())
		}()
	}
	for range workers {
		if err := <-errs; err != nil {
			t.Errorf("Send() = %v from a concurrent caller, want nil: one of two channels accepts", err)
		}
	}
}

// TestFanoutRefusesAnInvalidMessageBeforeReachingAChannel is the pre-check on Send,
// and the reason it is HERE rather than left to the channels is that a fan-out
// reporting "every channel failed" for a malformed message would hide the one failure
// that belongs to the caller.
func TestFanoutRefusesAnInvalidMessageBeforeReachingAChannel(t *testing.T) {
	channel := &stubNotifier{}
	fanout := NewFanout(newTestLogger(&bytes.Buffer{}), channel)

	err := fanout.Send(t.Context(), Message{Kind: KindQuestion})
	if err == nil {
		t.Fatal("Send() = nil for a message with no To, Subject or Body")
	}
	if channel.callCount() != 0 {
		t.Errorf("a channel was called %d time(s) for an invalid message, want 0", channel.callCount())
	}
}
