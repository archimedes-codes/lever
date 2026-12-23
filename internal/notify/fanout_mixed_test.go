package notify

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

// THE MIXED-FAN-OUT REGRESSION TESTS. Before this change the all-failed arm
// aggregated on causeSeverity alone, so a permanent 401 outranked another
// enabled channel's transient 503 and the row PARKED — the transient channel
// was never given its retry. The approved contract is: when every enabled
// channel fails and AT LEAST ONE failed retryably under QueueNext
// (causeDecision), the aggregate carries the most severe RETRYABLE cause and
// preserves the maximum RetryAfter within that severity; only when every
// failure is permanent does the existing most-severe permanent aggregation
// apply. These tests pin that contract in both channel orders, because the
// first-cause tie-break must not decide the answer.

// mixedChannel builds a stub channel whose failure carries the given outcome
// through a channelError, the shape a real channel produces.
func mixedChannel(name string, out QueueOutcome, text string) *stubNotifier {
	return &stubNotifier{err: &channelError{channel: name, out: out, text: text}}
}

// TestFanoutMixedRetriesWhenOneChannelIsTransient pins the core regression: a
// permanent 401 beside a transient 503 must RETRY with CauseHTTP5xx, in either
// channel order.
func TestFanoutMixedPermanentAndTransientRetries(t *testing.T) {
	permanent := func() *stubNotifier {
		return mixedChannel("discord", QueueOutcome{Cause: CauseHTTP4xx}, "notify: discord: http 401 (http_4xx)")
	}
	transient := func() *stubNotifier {
		return mixedChannel("slack", QueueOutcome{Cause: CauseHTTP5xx}, "notify: slack: http 503 (http_5xx)")
	}

	for _, tc := range []struct {
		name     string
		channels []Notifier
	}{
		{name: "permanent first, transient second", channels: []Notifier{permanent(), transient()}},
		{name: "transient first, permanent second", channels: []Notifier{transient(), permanent()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			fanout := NewFanout(newTestLogger(&buf), tc.channels...)

			err := fanout.Send(t.Context(), testMessage())
			if err == nil {
				t.Fatal("Send() = nil with every enabled channel failing, want an error")
			}
			outcome := outcomeFromError(err)
			if outcome.Cause != CauseHTTP5xx {
				t.Errorf("outcomeFromError(Send()).Cause = %v (%q), want CauseHTTP5xx: the transient "+
					"channel's failure must win over the permanent one so the row RETRIES",
					outcome.Cause, classOf(outcome.Cause))
			}
			decision, _, class := QueueNext(1, QueueMaxAttempts, outcome)
			if decision != QueueRetry {
				t.Errorf("QueueNext decided %v, want QueueRetry: a transient failure beside a "+
					"permanent one retries", decision)
			}
			if class != "http_5xx" {
				t.Errorf("QueueNext's class = %q, want %q", class, "http_5xx")
			}
		})
	}
}

// TestFanoutMixedPreservesTheRetryAfterFloor pins the wait half of the mixed
// arm: a permanent 401 beside a transient 429 that named a 65 s wait must
// select CauseHTTP429 and preserve at least 65 s, so the queue does not retry
// inside the vendor's own rate limit.
func TestFanoutMixedPreservesTheRetryAfterFloor(t *testing.T) {
	for _, tc := range []struct {
		name     string
		channels []Notifier
	}{
		{
			name: "permanent 401 first, 429 with 65s second",
			channels: []Notifier{
				mixedChannel("discord", QueueOutcome{Cause: CauseHTTP4xx}, "notify: discord: http 401 (http_4xx)"),
				mixedChannel("slack", QueueOutcome{Cause: CauseHTTP429, RetryAfter: 65 * time.Second}, "notify: slack: http 429 (http_429)"),
			},
		},
		{
			name: "429 with 65s first, permanent 401 second",
			channels: []Notifier{
				mixedChannel("slack", QueueOutcome{Cause: CauseHTTP429, RetryAfter: 65 * time.Second}, "notify: slack: http 429 (http_429)"),
				mixedChannel("discord", QueueOutcome{Cause: CauseHTTP4xx}, "notify: discord: http 401 (http_4xx)"),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			fanout := NewFanout(newTestLogger(&buf), tc.channels...)

			err := fanout.Send(t.Context(), testMessage())
			if err == nil {
				t.Fatal("Send() = nil with every enabled channel failing, want an error")
			}
			outcome := outcomeFromError(err)
			if outcome.Cause != CauseHTTP429 {
				t.Errorf("outcomeFromError(Send()).Cause = %v (%q), want CauseHTTP429: the retryable "+
					"429 is the selected cause", outcome.Cause, classOf(outcome.Cause))
			}
			if outcome.RetryAfter < 65*time.Second {
				t.Errorf("RetryAfter = %v, want at least 65s: the fan-out dropped the vendor's wait", outcome.RetryAfter)
			}
			decision, notBefore, _ := QueueNext(1, QueueMaxAttempts, outcome)
			if decision != QueueRetry {
				t.Errorf("QueueNext decided %v, want QueueRetry", decision)
			}
			if notBefore < 65*time.Second {
				t.Errorf("notBefore = %v, below the preserved 65s floor", notBefore)
			}
		})
	}
}

// TestFanoutMixedUnclassifiableRetriesBesidePermanent pins that CauseTransport
// and CauseUnknown — including an unrecognised, severity-zero Cause — each
// retry rather than park when they sit beside a permanent failure. An
// unclassifiable failure is what rule 7 exists for, and the mixed arm must not
// let a permanent sibling park it.
func TestFanoutMixedUnclassifiableRetriesBesidePermanent(t *testing.T) {
	permanent := func() *stubNotifier {
		return mixedChannel("discord", QueueOutcome{Cause: CauseHTTP4xx}, "notify: discord: http 401 (http_4xx)")
	}

	for _, tc := range []struct {
		name     string
		cause    Cause
		channels []Notifier
	}{
		{
			name:  "CauseTransport beside a permanent 401",
			cause: CauseTransport,
			channels: []Notifier{
				permanent(),
				&stubNotifier{err: errors.New("notify: a transport failure nobody classified")},
			},
		},
		{
			name:  "CauseUnknown beside a permanent 401",
			cause: CauseUnknown,
			channels: []Notifier{
				permanent(),
				mixedChannel("slack", QueueOutcome{Cause: CauseUnknown}, "notify: slack: an unknown failure"),
			},
		},
		{
			name:  "an unrecognised severity-zero Cause beside a permanent 401",
			cause: Cause(999),
			channels: []Notifier{
				mixedChannel("slack", QueueOutcome{Cause: Cause(999)}, "notify: slack: an unrecognised failure"),
				permanent(),
			},
		},
		{
			name:  "CauseUnknown with a RetryAfter beside a permanent 401",
			cause: CauseUnknown,
			channels: []Notifier{
				permanent(),
				mixedChannel("slack", QueueOutcome{Cause: CauseUnknown, RetryAfter: 65 * time.Second}, "notify: slack: an unknown failure with a wait"),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			fanout := NewFanout(newTestLogger(&buf), tc.channels...)

			err := fanout.Send(t.Context(), testMessage())
			if err == nil {
				t.Fatal("Send() = nil with every enabled channel failing, want an error")
			}
			outcome := outcomeFromError(err)
			if outcome.Cause != tc.cause {
				t.Errorf("outcomeFromError(Send()).Cause = %v (%q), want %v (%q): the retryable "+
					"channel's cause must survive beside a permanent one", outcome.Cause, classOf(outcome.Cause), tc.cause, classOf(tc.cause))
			}
			if got := causeDecision(outcome.Cause); got != QueueRetry {
				t.Errorf("the aggregate cause %v (%q) is classified %v, want QueueRetry: an "+
					"unclassifiable failure beside a permanent one must retry", outcome.Cause, classOf(outcome.Cause), got)
			}
			decision, notBefore, _ := QueueNext(1, QueueMaxAttempts, outcome)
			if decision != QueueRetry {
				t.Errorf("QueueNext decided %v, want QueueRetry", decision)
			}
			if outcome.RetryAfter == 65*time.Second && notBefore < 65*time.Second {
				t.Errorf("notBefore = %v, below the preserved 65s RetryAfter floor", notBefore)
			}
		})
	}
}

// TestFanoutMixedAnyAcceptanceStillCompletes pins rule 3 through a mixed
// fan-out: one accepting channel beside permanent and transient failures
// returns nil and STILL calls every channel — no short-circuit.
func TestFanoutMixedAnyAcceptanceStillCompletes(t *testing.T) {
	permanent := mixedChannel("discord", QueueOutcome{Cause: CauseHTTP4xx}, "notify: discord: http 401 (http_4xx)")
	transient := mixedChannel("slack", QueueOutcome{Cause: CauseHTTP429, RetryAfter: 65 * time.Second}, "notify: slack: http 429 (http_429)")
	accepting := &stubNotifier{}

	var buf bytes.Buffer
	fanout := NewFanout(newTestLogger(&buf), permanent, transient, accepting)

	if err := fanout.Send(t.Context(), testMessage()); err != nil {
		t.Fatalf("Send() = %v, want nil: one acceptance completes the row", err)
	}
	for name, channel := range map[string]*stubNotifier{"permanent": permanent, "transient": transient, "accepting": accepting} {
		if channel.callCount() != 1 {
			t.Errorf("the %s channel was called %d time(s), want 1: every channel is called once", name, channel.callCount())
		}
	}
}

// TestFanoutMixedAggregateAndLogsCarryNoCredential pins Spec Decision 8 through
// the mixed arm: neither the aggregate error nor the buffered per-channel logs
// may contain the fake token, the Discord/Slack hosts or paths, a recipient
// address, or any channel error's text — even when the failing channels are
// built to leak them.
func TestFanoutMixedAggregateAndLogsCarryNoCredential(t *testing.T) {
	leakyPermanent := &stubNotifier{err: &channelError{channel: "discord",
		out:  QueueOutcome{Cause: CauseHTTP4xx},
		text: "notify: discord: Post \"https://" + discordHost + discordWebhookPath + "1/" + fakeToken + "\": 401 unauthorized"}}
	leakyTransient := &stubNotifier{err: &channelError{channel: "slack",
		out:  QueueOutcome{Cause: CauseHTTP5xx},
		text: "notify: slack: Post \"https://hooks.slack.com/services/T0000/B000/" + fakeToken + "\": 503 unavailable for dev@example.com"}}

	var buf bytes.Buffer
	fanout := NewFanout(newTestLogger(&buf), leakyPermanent, leakyTransient)

	err := fanout.Send(t.Context(), testMessage())
	if err == nil {
		t.Fatal("Send() = nil with every enabled channel failing, want an error")
	}

	forbidden := []string{
		fakeToken, discordHost, discordWebhookPath, "hooks.slack.com", "dev@example.com",
		"401 unauthorized", "503 unavailable",
	}
	for _, want := range forbidden {
		if strings.Contains(err.Error(), want) {
			t.Errorf("the aggregate error carries %q: %q", want, err.Error())
		}
		if strings.Contains(buf.String(), want) {
			t.Errorf("the per-channel logs carry %q:\n%s", want, buf.String())
		}
	}

	// The counts are still the whole of what the aggregate says.
	if !strings.Contains(err.Error(), "2 of 2 enabled channels failed") {
		t.Errorf("the aggregate error is %q, want it to name the counts", err.Error())
	}
	// And the selected cause is the retryable one, carried on the struct.
	if outcome := outcomeFromError(err); outcome.Cause != CauseHTTP5xx {
		t.Errorf("outcomeFromError(Send()).Cause = %v, want CauseHTTP5xx", outcome.Cause)
	}
}
