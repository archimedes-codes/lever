package notify

import "testing"

// TestCauseDecision pins the SHARED retryability classification of a Cause:
// which causes QueueNext parks and which it retries, independent of the
// attempt-cap override (rule 8) and of the backoff arithmetic. The fan-out's
// all-failed aggregation reads this same function, so the two can never
// disagree about whether a cause is permanent or transient.
//
// The table covers every named cause on both sides of the line, plus an
// unrecognised Cause value, which must RETRY: an unrecognised failure is what
// rule 7 exists for, and a new Cause must not silently become a park.
func TestCauseDecision(t *testing.T) {
	tests := []struct {
		cause Cause
		want  QueueDecision
	}{
		// Permanent: these park on attempt 1, because nothing about the
		// failure can change on a re-attempt.
		{cause: CauseConfig, want: QueuePark},
		{cause: CauseValidate, want: QueuePark},
		{cause: CauseChannelDisabled, want: QueuePark},
		{cause: CauseHTTP4xx, want: QueuePark},
		{cause: CauseRedirect, want: QueuePark},
		// Transient, named: these retry, honouring RetryAfter as a floor.
		{cause: CauseHTTP429, want: QueueRetry},
		{cause: CauseHTTP5xx, want: QueueRetry},
		{cause: CauseTimeout, want: QueueRetry},
		{cause: CauseDNS, want: QueueRetry},
		{cause: CauseRefused, want: QueueRetry},
		{cause: CauseTLS, want: QueueRetry},
		{cause: CauseTransport, want: QueueRetry},
		// Unrecognised: CauseUnknown and any Cause value this build does not
		// know retry rather than park.
		{cause: CauseUnknown, want: QueueRetry},
		{cause: Cause(999), want: QueueRetry},
	}
	for _, tc := range tests {
		if got := causeDecision(tc.cause); got != tc.want {
			t.Errorf("causeDecision(%v) = %v, want %v", tc.cause, got, tc.want)
		}
	}
}
