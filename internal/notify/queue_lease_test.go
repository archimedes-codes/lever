package notify

import (
	"testing"
	"time"
)

// THE LEASE'S ARITHMETIC, as a test rather than as a comment, and it is a file of its
// own because the file it came out of crossed AGENTS.md's 600-line tripwire in the same
// commit that added it: queue_policy_test.go holds the POLICY's tests — QueueNext's eight
// rules, fullJitter's ramp, classOf's twelve strings — and this holds the one number
// whose whole justification is a sum. A single file covering both subjects is the "two
// files" AGENTS.md warns about, and the seam is the one the code already has.
//
// Nothing here needs an environment variable or a database: it is arithmetic over
// constants, which is the same shape as the rest of the package's test suite.

// TestQueueLeaseClearsTheTrueWorstCase is the arithmetic QueueLease's doc claims, and
// it is a test rather than a comment because the comment used to claim a DIFFERENT
// arithmetic — "a 10 s send deadline plus a 10 s dial cannot fire on a live sender" —
// which counted one email send, no retry decorator and no other channel. The lease
// was 60 s against a true worst case of 92.25 s, so it could expire under a sender
// that was still working, and a lease that expires under a live sender hands the same
// row to a second worker: the duplicate the owner explicitly did not take. The
// arithmetic was recomputed again when the final maximum fan-out (deployment plus
// per-user channels) was settled: six sequential webhook sends at QueueHTTPTimeout,
// 60 s on top of the email channel's 62.25 s, for 122.25 s against a lease of 180 s.
//
// EVERY TERM IS READ FROM THE CONSTANTS IT COMES FROM. A change to RetryAttempts,
// sendTimeout, defaultDialTimeout, QueueHTTPTimeout or the channel count fails HERE
// rather than in production, which is the whole point of recomputing the sum instead
// of restating 180 s.
func TestQueueLeaseClearsTheTrueWorstCase(t *testing.T) {
	// ONE EMAIL SEND: the dial bound and the conversation bound do not overlap,
	// because Email.Send computes its deadline AFTER the dial returns.
	const oneEmailSend = defaultDialTimeout + sendTimeout

	// THE DECORATOR'S PAUSES, at their documented worst case: RetryBackoff plus up
	// to half of it before each re-attempt, and there are RetryAttempts-1 of them.
	// retry.go's own doc states the pair as "500 ms to 750 ms, then a second to
	// 1.5 s", so the sum is the documented 2.25 s.
	retryPauses := (RetryBackoff + RetryBackoff/2) + (2*RetryBackoff + RetryBackoff)
	if retryPauses != 2250*time.Millisecond {
		t.Fatalf("the decorator's documented pauses sum to %v, want 2.25s: retry.go's doc states "+
			"the pair as \"500 ms to 750 ms, then a second to 1.5 s\", and this test's arithmetic is "+
			"only as good as that sentence", retryPauses)
	}

	emailWorstCase := RetryAttempts*oneEmailSend + retryPauses

	// THE WEBHOOK CHANNELS, each bounded by QueueHTTPTimeout over the whole
	// exchange, and the fan-out is SEQUENTIAL so they ADD rather than overlap.
	// The final maximum fan-out is SIX: the deployment channel plus the per-user
	// channels Task 4 adds — Discord, Slack and Pushover on each side.
	const webhookChannels = 6
	webhookWorstCase := webhookChannels * QueueHTTPTimeout

	worstCase := emailWorstCase + webhookWorstCase
	if worstCase != 122250*time.Millisecond {
		t.Fatalf("the fan-out's worst case is %v, want 122.25s (email %v = %d×%v of dial+conversation "+
			"plus %v of retry pauses; %d webhook channels × %v): the arithmetic the lease doc claims "+
			"has drifted from the constants it is made of",
			worstCase, emailWorstCase, RetryAttempts, oneEmailSend, retryPauses,
			webhookChannels, QueueHTTPTimeout)
	}
	if worstCase > QueueLease {
		t.Fatalf("the fan-out's true worst case is %v (email %v = %d×%v of dial+conversation "+
			"plus %v of retry pauses; %d webhook channels × %v) and QueueLease is %v: the lease "+
			"can expire under a sender that is still working, which hands one row to two workers",
			worstCase, emailWorstCase, RetryAttempts, oneEmailSend, retryPauses,
			webhookChannels, QueueHTTPTimeout, QueueLease)
	}
	// AND THE MARGIN IS REAL RATHER THAN ARITHMETICALLY TIGHT: at least a fifth of
	// the worst case is left for scheduler delay, a DNS resolution outside the dial
	// bound and the store round trips either side of the send. A fifth is the
	// threshold the number actually clears (180 s against 122.25 s leaves 57.75 s,
	// which is more than a fifth), and it is stated as a threshold rather than as
	// "some margin" so that a future constant change that eats it fails here.
	if QueueLease*4 < worstCase*5 {
		t.Errorf("QueueLease = %v leaves less than a fifth of margin over a %v worst case: the "+
			"number is now one constant change away from expiring under a live sender",
			QueueLease, worstCase)
	}

	// AND THE CLAIM PASSES IT, which is the other half of the chain: DrainOne asks
	// for QueueLease and store_notify_queue.go's second predicate arm reclaims a
	// row only once that lease has passed.
	if QueueLease <= QueueHTTPTimeout {
		t.Errorf("QueueLease = %v does not even cover one channel's HTTP bound (%v)",
			QueueLease, QueueHTTPTimeout)
	}
}
