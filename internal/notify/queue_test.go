package notify

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Tests for the queue: its retry policy (QueueNext, fullJitter, classOf), the two
// sentinels the store seam can surface, and the loop's contract — which lives in
// queue_loop_test.go now that the loop has a test file of its own.
//
// TWO SUBJECTS WERE ONCE ONE FILE, and the split this file's header used to explain
// away HAS HAPPENED: queue_loop_test.go holds the loop's tests (DrainOne's six rules
// and Run's contract, over the fakes in queue_fake_test.go), and this file holds the
// POLICY — QueueNext's eight rules with no fall-through, the dead causes parking on
// ATTEMPT 1, a RetryAfter acting as a FLOOR over the jitter, fullJitter's bound over
// every attempt number, classOf returning only the listed strings, and the constants
// the docs quote. The header used to argue the split was "not available because
// queue_test.go is the only test file this card owns"; that was true of the card that
// wrote the header and false of every card since queue_loop_test.go and
// queue_lease_test.go landed.
//
// Nothing here carries //go:build integration and nothing needs an environment
// variable: the policy tests are arithmetic, and the store and the sleep fake they
// would need belong to the loop file's fakes and are not touched here.

// ---------------------------------------------------------------------------
// THE POLICY: QueueNext, fullJitter, classOf
// ---------------------------------------------------------------------------

// TestQueueNextEightRules is the table over QueueNext's eight rules, one case per
// row of the doc's table plus the two rows a naive reading leaves undefined: a
// 429 that names NO wait, and a permanent cause that arrives after the budget is
// spent.
//
// THE TABLE WAS NINE ROWS AND IS EIGHT, because the row that went — CauseRetryAfter,
// "a verdict that named a wait without naming a status the table already covers" —
// named a Cause no code ever produced. The wait it was for is still honoured: a 503
// carrying Retry-After is CauseHTTP5xx with the wait on the outcome, and a
// rate-limit body arrives as a 429, which is rule 4's floor.
//
// The table pins three separate properties per case, because each is a bug the
// earlier draft had: the DECISION, the CLASS string, and whether notBefore is
// exactly zero. A rule that parked with a nonzero delay would reschedule nothing
// and be indistinguishable from a retry at the store; a rule that retried a
// config fault would spend the whole attempt budget on an answer it cannot change.
func TestQueueNextEightRules(t *testing.T) {
	tests := []struct {
		name string
		// attempt is the row's own attempt number, POST-increment: the first
		// claim reports 1, not 0.
		attempt int
		max     int
		out     QueueOutcome
		// wantDecision and wantClass are the two halves of the answer.
		wantDecision QueueDecision
		wantClass    string
		// wantZeroNotBefore asserts notBefore == 0 EXACTLY, which is the
		// property every park has and no retry has.
		wantZeroNotBefore bool
		// wantAtLeast, when nonzero, is a FLOOR the delay must clear — the
		// RetryAfter rows.
		wantAtLeast time.Duration
		// wantAtMost, when nonzero, is the ceiling the jitter respects.
		wantAtMost time.Duration
	}{
		{
			name:    "rule 1 — config parks on the first attempt",
			attempt: 1, max: 8,
			out:               QueueOutcome{Cause: CauseConfig},
			wantDecision:      QueuePark,
			wantClass:         "config",
			wantZeroNotBefore: true,
		},
		{
			name:    "rule 2 — a Validate rejection parks on the first attempt",
			attempt: 1, max: 8,
			out:               QueueOutcome{Cause: CauseValidate},
			wantDecision:      QueuePark,
			wantClass:         "validate",
			wantZeroNotBefore: true,
		},
		{
			name:    "rule 3 — this channel being off parks on the first attempt",
			attempt: 1, max: 8,
			out:               QueueOutcome{Cause: CauseChannelDisabled},
			wantDecision:      QueuePark,
			wantClass:         "channel_off",
			wantZeroNotBefore: true,
		},
		{
			name:    "rule 4 — a 429 with a wait retries, and the wait is a floor",
			attempt: 1, max: 8,
			out:          QueueOutcome{Cause: CauseHTTP429, RetryAfter: 65 * time.Second},
			wantDecision: QueueRetry,
			wantClass:    "http_429",
			// THE FLOOR IS max(jitter, RetryAfter), and the jitter at attempt 1 is
			// bounded by QueueBackoffBase (30 s) — so a 65 s wait SURVIVES the
			// floor and notBefore is 65 s, not 30 s. The wantAtMost that used to
			// sit here described the jitter alone and contradicted wantAtLeast;
			// rule 4's own doc is what the policy actually says.
			wantAtLeast: 65 * time.Second,
		},
		{
			name:    "rule 4 without a wait still retries, on the jitter alone",
			attempt: 1, max: 8,
			out:          QueueOutcome{Cause: CauseHTTP429},
			wantDecision: QueueRetry,
			wantClass:    "http_429",
			wantAtMost:   min(QueueBackoffCap, QueueBackoffBase),
		},
		{
			name:    "rule 5 — a 5xx retries",
			attempt: 2, max: 8,
			out:          QueueOutcome{Cause: CauseHTTP5xx},
			wantDecision: QueueRetry,
			wantClass:    "http_5xx",
			wantAtMost:   min(QueueBackoffCap, QueueBackoffBase*2),
		},
		{
			name:    "rule 5 — a timeout retries",
			attempt: 2, max: 8,
			out:          QueueOutcome{Cause: CauseTimeout},
			wantDecision: QueueRetry,
			wantClass:    "timeout",
			wantAtMost:   min(QueueBackoffCap, QueueBackoffBase*2),
		},
		{
			name:    "rule 5 — a DNS failure retries",
			attempt: 2, max: 8,
			out:          QueueOutcome{Cause: CauseDNS},
			wantDecision: QueueRetry,
			wantClass:    "dns",
			wantAtMost:   min(QueueBackoffCap, QueueBackoffBase*2),
		},
		{
			name:    "rule 5 — a refused connection retries",
			attempt: 2, max: 8,
			out:          QueueOutcome{Cause: CauseRefused},
			wantDecision: QueueRetry,
			wantClass:    "refused",
			wantAtMost:   min(QueueBackoffCap, QueueBackoffBase*2),
		},
		{
			name:    "rule 5 — a TLS failure retries",
			attempt: 2, max: 8,
			out:          QueueOutcome{Cause: CauseTLS},
			wantDecision: QueueRetry,
			wantClass:    "tls",
			wantAtMost:   min(QueueBackoffCap, QueueBackoffBase*2),
		},
		{
			name:    "rule 6 — a 4xx parks on the first attempt",
			attempt: 1, max: 8,
			out:               QueueOutcome{Cause: CauseHTTP4xx},
			wantDecision:      QueuePark,
			wantClass:         "http_4xx",
			wantZeroNotBefore: true,
		},
		{
			name:    "rule 6 — a redirect parks on the first attempt",
			attempt: 1, max: 8,
			out:               QueueOutcome{Cause: CauseRedirect},
			wantDecision:      QueuePark,
			wantClass:         "redirect",
			wantZeroNotBefore: true,
		},
		{
			name:    "rule 7 — an unclassifiable transport error RETRIES, which is the flip",
			attempt: 1, max: 8,
			out:          QueueOutcome{Cause: CauseTransport},
			wantDecision: QueueRetry,
			wantClass:    "transport",
			wantAtMost:   min(QueueBackoffCap, QueueBackoffBase),
		},
		{
			name:    "rule 7 — an unknown cause retries too, and reports the catch-all class",
			attempt: 1, max: 8,
			out:          QueueOutcome{Cause: CauseUnknown},
			wantDecision: QueueRetry,
			wantClass:    "transport",
			wantAtMost:   min(QueueBackoffCap, QueueBackoffBase),
		},
		{
			name:    "rule 8 — the budget overrode a retryable cause and parked it",
			attempt: 8, max: 8,
			out:               QueueOutcome{Cause: CauseHTTP5xx},
			wantDecision:      QueuePark,
			wantClass:         "http_5xx",
			wantZeroNotBefore: true,
		},
		{
			name:    "rule 8 — the budget overrode an unclassifiable cause as well",
			attempt: 9, max: 8,
			out:               QueueOutcome{Cause: CauseTransport},
			wantDecision:      QueuePark,
			wantClass:         "transport",
			wantZeroNotBefore: true,
		},
		{
			name:    "rule 8 — a 429's RetryAfter does not survive the budget override",
			attempt: 8, max: 8,
			out:               QueueOutcome{Cause: CauseHTTP429, RetryAfter: 65 * time.Second},
			wantDecision:      QueuePark,
			wantClass:         "http_429",
			wantZeroNotBefore: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			decision, notBefore, class := QueueNext(tc.attempt, tc.max, tc.out)
			if decision != tc.wantDecision {
				t.Errorf("QueueNext(%d, %d, %+v) decision = %v, want %v",
					tc.attempt, tc.max, tc.out, decision, tc.wantDecision)
			}
			if class != tc.wantClass {
				t.Errorf("QueueNext(%d, %d, %+v) class = %q, want %q",
					tc.attempt, tc.max, tc.out, class, tc.wantClass)
			}
			if tc.wantZeroNotBefore && notBefore != 0 {
				t.Errorf("QueueNext(%d, %d, %+v) notBefore = %v, want exactly 0",
					tc.attempt, tc.max, tc.out, notBefore)
			}
			if tc.wantAtLeast > 0 && notBefore < tc.wantAtLeast {
				t.Errorf("QueueNext(%d, %d, %+v) notBefore = %v, want at least %v",
					tc.attempt, tc.max, tc.out, notBefore, tc.wantAtLeast)
			}
			if tc.wantAtMost > 0 && notBefore > tc.wantAtMost {
				t.Errorf("QueueNext(%d, %d, %+v) notBefore = %v, want at most %v",
					tc.attempt, tc.max, tc.out, notBefore, tc.wantAtMost)
			}
		})
	}
}

// TestQueueNextDeadCausesParkOnAttemptOne is the acceptance criterion stated as
// its own test rather than left inside a table: rules 1-3 park on attempt 1, NOT
// at max. The table above pins the attempt number; this one pins the CONTRAST,
// which is that a transient cause on the very same attempt 1 retries. Without
// both halves a reader cannot tell "parked because it is dead" from "parked
// because the budget ran out".
func TestQueueNextDeadCausesParkOnAttemptOne(t *testing.T) {
	const max = QueueMaxAttempts
	for _, cause := range []Cause{CauseConfig, CauseValidate, CauseChannelDisabled} {
		decision, notBefore, class := QueueNext(1, max, QueueOutcome{Cause: cause})
		if decision != QueuePark {
			t.Errorf("QueueNext(1, %d, %+v) decision = %v, want QueuePark on the FIRST attempt",
				max, cause, decision)
		}
		if notBefore != 0 {
			t.Errorf("QueueNext(1, %d, %+v) notBefore = %v, want 0", max, cause, notBefore)
		}
		// THE CLASS IS AN LITERAL AND NOT classOf(cause). The comparison this
		// replaced read `class != classOf(cause)`, which takes the expected value
		// from the same function under test — a tautology that passes when
		// QueueNext's class answer is wrong in exactly the way classOf is, and
		// which is why the DECISION and notBefore halves of this test carried all
		// of its weight. The three strings are spelled out here, and
		// TestClassReturnsOnlyTheListedStrings pins classOf's own table
		// separately, so the two halves are checked against two different
		// authorities rather than against one.
		wantClass := map[Cause]string{
			CauseConfig:          "config",
			CauseValidate:        "validate",
			CauseChannelDisabled: "channel_off",
		}[cause]
		if class != wantClass {
			t.Errorf("QueueNext(1, %d, %+v) class = %q, want the literal %q", max, cause, class, wantClass)
		}
	}

	// The contrast: the same attempt number, a transient cause, retries.
	decision, _, _ := QueueNext(1, max, QueueOutcome{Cause: CauseHTTP5xx})
	if decision != QueueRetry {
		t.Errorf("QueueNext(1, %d, CauseHTTP5xx) decision = %v, want QueueRetry", max, decision)
	}
}

// TestQueueNextRetryAfterIsAFloor pins the property that made the queue
// necessary: Slack's documented Retry-After of 30 and Discord's of 65 are each
// LONGER than the whole synchronous retry budget, so a channel-agnostic
// "honour Retry-After" cannot live inside retry.go. With QueueBackoffBase at 30 s
// the first attempt's jitter is at most 30 s, so a 65 s wait must survive it.
func TestQueueNextRetryAfterIsAFloor(t *testing.T) {
	for attempt := 1; attempt <= QueueMaxAttempts; attempt++ {
		for _, retryAfter := range []time.Duration{65 * time.Second, 5 * time.Second, time.Millisecond} {
			_, notBefore, _ := QueueNext(attempt, QueueMaxAttempts+1,
				QueueOutcome{Cause: CauseHTTP429, RetryAfter: retryAfter})
			if notBefore < retryAfter {
				t.Errorf("QueueNext(%d, …, RetryAfter=%v) notBefore = %v, below the wait it must floor",
					attempt, retryAfter, notBefore)
			}
		}
	}
}

// TestFullJitterStaysInsideItsBound runs the bound over ten iterations of every
// attempt number 1-10. Full jitter is random, so the assertion is a bound and a
// non-negativity check rather than an exact value — and the bound is the one
// QueueBackoffCap's own doc names: min(cap, base*2^(attempt-1)).
//
// The exponent is attempt-1, NOT attempt: with the wrong one every pause is twice
// as long as documented and the cap is reached one attempt sooner, which no test
// in this file would notice if the loop started at 2.
func TestFullJitterStaysInsideItsBound(t *testing.T) {
	for attempt := 1; attempt <= 10; attempt++ {
		want := min(QueueBackoffCap, QueueBackoffBase*time.Duration(int64(1)<<uint(attempt-1)))
		for i := 0; i < 10; i++ {
			got := fullJitter(QueueBackoffBase, attempt)
			if got < 0 {
				t.Fatalf("fullJitter(%v, %d) = %v, which is negative", QueueBackoffBase, attempt, got)
			}
			if got > want {
				t.Fatalf("fullJitter(%v, %d) = %v, above min(cap, base*2^(attempt-1)) = %v",
					QueueBackoffBase, attempt, got, want)
			}
		}
	}
}

// TestFullJitterRespectsTheRampItDocumentsIs the two ends of the ramp, asserted by
// CALLING fullJitter rather than by recomputing its bound — which is the difference
// between a test and a tautology, and the reason this replaces
// TestFullJitterGrowsAndIsCapped.
//
// WHAT THAT TEST WAS: `first := min(cap, base*1)` followed by `if first != QueueBackoffBase`,
// and the same expression clamped at the cap. Both halves compared an expression
// against itself, because neither ever called fullJitter — the function under test was
// not in the room. It could not fail on any edit to fullJitter, so the ramp's two
// ends were unproven while a test appeared to prove them. TestFullJitterStaysInsideItsBound
// is the real bound test and it was always the real one; what was missing was the
// LOWER end, and that is what this adds.
//
// THE UPPER END IS A BOUND AND NOT A VALUE, because full jitter is random: the
// assertion is that 400 samples never exceed min(cap, base*2^(attempt-1)) and never go
// negative. The LOWER end is the one that needs samples to be worth anything — a
// full-jitter implementation that always returned the ceiling would pass every bound
// test in this file and be wrong, because AWS's "Full Jitter" is a uniform draw over
// [0, ceiling] and the whole point of it is that the waits SPREAD. So this test asserts
// the spread as well: over enough samples the minimum is well under half the ceiling
// and the maximum is well over a quarter of it, which a constant-returning
// implementation cannot do.
func TestFullJitterRespectsTheRampItDocuments(t *testing.T) {
	const samples = 400

	for attempt := 1; attempt <= 12; attempt++ {
		ceiling := min(QueueBackoffCap, QueueBackoffBase*time.Duration(int64(1)<<uint(attempt-1)))
		var low, high time.Duration = ceiling, 0
		for range samples {
			got := fullJitter(QueueBackoffBase, attempt)
			if got < 0 {
				t.Fatalf("fullJitter(%v, %d) = %v, which is negative", QueueBackoffBase, attempt, got)
			}
			if got > ceiling {
				t.Fatalf("fullJitter(%v, %d) = %v, above the documented ceiling min(cap, base*2^(attempt-1)) = %v",
					QueueBackoffBase, attempt, got, ceiling)
			}
			low = min(low, got)
			high = max(high, got)
		}
		// THE SPREAD, and only where the ceiling is wide enough for it to mean
		// something: a ceiling under a second would make the thresholds below
		// unreachable for reasons that have nothing to do with the ramp.
		if ceiling >= time.Second {
			if low > ceiling/2 {
				t.Errorf("fullJitter(base, %d) never drew below %v over %d samples, ceiling %v: a "+
					"uniform draw over [0, ceiling] spends half its time under the midpoint, so a "+
					"CONSTANT or near-constant return is what this rules out", attempt, low, samples, ceiling)
			}
			if high < ceiling/4 {
				t.Errorf("fullJitter(base, %d) never drew above %v over %d samples, ceiling %v: the "+
					"draws are bunched at the bottom, which is equal jitter wearing full jitter's name",
					attempt, high, samples, ceiling)
			}
		}
	}

	// AND THE TWO ENDS OF THE RAMP ITSELF, read off the constants the ramp is made
	// of: attempt 1's ceiling IS QueueBackoffBase (2^0 = 1), and the ramp is clamped
	// at QueueBackoffCap long before attempt 8 (2^7 = 128 bases, against a cap of 30
	// bases). Stated here because it is the fact the exponent-1 rule exists for, and
	// because a ramp whose first wait was twice the documented base would be a
	// different policy rather than a bug.
	if min(QueueBackoffCap, QueueBackoffBase) != QueueBackoffBase {
		t.Errorf("attempt 1's ceiling is %v, want QueueBackoffBase (%v)",
			min(QueueBackoffCap, QueueBackoffBase), QueueBackoffBase)
	}
	if min(QueueBackoffCap, QueueBackoffBase*time.Duration(int64(1)<<7)) != QueueBackoffCap {
		t.Errorf("attempt 8's ceiling is not clamped to QueueBackoffCap (%v): the exponent is "+
			"attempt-1 and 2^7 bases is far past a %v cap", QueueBackoffCap, QueueBackoffBase)
	}
	// And the clamp is real in the FUNCTION, not only in the arithmetic: attempt 12
	// is 2^11 bases, and a draw from it is still inside the cap.
	for range samples {
		if got := fullJitter(QueueBackoffBase, 12); got > QueueBackoffCap {
			t.Fatalf("fullJitter(base, 12) = %v, above QueueBackoffCap = %v: the clamp is not being applied",
				got, QueueBackoffCap)
		}
	}
}

// TestFullJitterSurvivesAZeroAttempt covers the arithmetic edge the plan's bound
// does not name: attempt 0 would shift by a negative count, which is a compile
// error on a signed count and a huge number on an unsigned one. fullJitter clamps
// instead, because a caller can hand it a row whose attempts column is 0 — the
// column's default — and a queue that panicked on that would take the worker down.
func TestFullJitterSurvivesAZeroAttempt(t *testing.T) {
	for i := 0; i < 5; i++ {
		got := fullJitter(QueueBackoffBase, 0)
		if got < 0 || got > QueueBackoffCap {
			t.Fatalf("fullJitter(base, 0) = %v, want a duration inside [0, QueueBackoffCap]", got)
		}
	}
}

// TestFullJitterIsTheRampThePlanStates is the parameter's own proof, and it
// exists because unparam is right that every production caller passes
// QueueBackoffBase: the plan fixes the signature as fullJitter(base, attempt) and
// states the bound as min(cap, base*2^(attempt-1)), so the ramp has to be
// computable for a base other than the queue's own or the formula is
// unspellable. A second base is therefore exercised HERE, in the test that owns
// the arithmetic, rather than by adding a production caller that does not exist.
func TestFullJitterIsTheRampThePlanStates(t *testing.T) {
	// A base half the queue's: the bound at attempt 3 is min(cap, base*4), which
	// for this base is 60 s — half of what QueueBackoffBase's own ramp would give
	// at the same attempt.
	const halfBase = QueueBackoffBase / 2
	for attempt := 1; attempt <= 6; attempt++ {
		want := min(QueueBackoffCap, halfBase*time.Duration(int64(1)<<uint(attempt-1)))
		for i := 0; i < 10; i++ {
			got := fullJitter(halfBase, attempt)
			if got < 0 || got > want {
				t.Fatalf("fullJitter(%v, %d) = %v, want a duration inside [0, %v]", halfBase, attempt, got, want)
			}
		}
	}
	// And the guard: a base that is not a duration is a mistake, not a pause.
	if got := fullJitter(0, 3); got != 0 {
		t.Errorf("fullJitter(0, 3) = %v, want 0", got)
	}
	if got := fullJitter(-time.Second, 3); got != 0 {
		t.Errorf("fullJitter(-1s, 3) = %v, want 0", got)
	}
}

// TestClassReturnsOnlyTheListedStrings is the classOf() contract: one string per
// Cause value, drawn from the listed set, with the catch-all LAST.
//
// The THIRTEEN CAUSES map onto TWELVE strings, and that is the shape of the
// table rather than an omission: CauseUnknown and CauseTransport share
// "transport", because rule 7 dispatches both and the class a parked row records
// should not claim a diagnosis the transport never made.
func TestClassReturnsOnlyTheListedStrings(t *testing.T) {
	want := map[Cause]string{
		CauseUnknown:         "transport",
		CauseConfig:          "config",
		CauseValidate:        "validate",
		CauseChannelDisabled: "channel_off",
		CauseHTTP4xx:         "http_4xx",
		CauseHTTP429:         "http_429",
		CauseHTTP5xx:         "http_5xx",
		CauseTimeout:         "timeout",
		CauseDNS:             "dns",
		CauseRefused:         "refused",
		CauseTLS:             "tls",
		CauseRedirect:        "redirect",
		CauseTransport:       "transport",
	}
	for cause, wantClass := range want {
		if got := classOf(cause); got != wantClass {
			t.Errorf("classOf(%v) = %q, want %q", cause, got, wantClass)
		}
	}
	if len(want) != int(CauseTransport)+1 {
		t.Errorf("the table covers %d of %d causes, want every one",
			len(want), int(CauseTransport)+1)
	}

	// An out-of-range value — a zero-value Cause cast from an int the wire sent,
	// or a future Cause appended after the catch-all — must not produce an empty
	// class, because an empty string in last_error is unreadable in a psql.
	if got := classOf(Cause(99)); got != "transport" {
		t.Errorf("classOf(Cause(99)) = %q, want the catch-all %q", got, "transport")
	}
}

// TestClassNeverReadsTheErrorText is Spec Decision 8's assertion. classOf() takes a
// Cause and nothing else, so the property is structural; the test proves it from
// the other direction by asserting that QueueNext's class answer for a leaky
// outcome carries no part of the error's text, and that the same Cause with a
// DIFFERENT leaky error yields the same class.
func TestClassNeverReadsTheErrorText(t *testing.T) {
	// The leaky error is shaped the way url.Error.Error() shapes a real one. Its
	// parts come from the package's own fixtures: secretFixture IS the token-shaped
	// value, and discordWebhookPath is the real fixed prefix a webhook URL carries.
	discordWebhookToken := secretFixture
	leaky := fmt.Errorf("Post \"https://%s%s1/%s\": dial tcp: i/o timeout",
		discordHost, discordWebhookPath, discordWebhookToken)
	_, _, fromLeak := QueueNext(1, QueueMaxAttempts, QueueOutcome{Cause: CauseTransport, Err: leaky})
	_, _, fromNothing := QueueNext(1, QueueMaxAttempts, QueueOutcome{Cause: CauseTransport})
	if fromLeak != fromNothing {
		t.Errorf("class differed by the error's text: %q vs %q", fromLeak, fromNothing)
	}
	for _, leaked := range []string{discordWebhookToken, discordWebhookPath, discordHost} {
		if strings.Contains(fromLeak, leaked) {
			t.Errorf("QueueNext's class %q carries %q, which is the credential", fromLeak, leaked)
		}
	}
}

// TestQueueConstantsAreTheDocumentedOnes pins the numbers the docs quote, so a
// change to any of them is a change made on purpose. The lease, the HTTP timeout
// and the retention each have an argument in their own doc, and an argument that
// no longer matches its number is worse than no argument.
func TestQueueConstantsAreTheDocumentedOnes(t *testing.T) {
	if QueueMaxAttempts != 8 {
		t.Errorf("QueueMaxAttempts = %d, want 8", QueueMaxAttempts)
	}
	if QueueBackoffBase != 30*time.Second {
		t.Errorf("QueueBackoffBase = %v, want 30s", QueueBackoffBase)
	}
	if QueueBackoffCap != 15*time.Minute {
		t.Errorf("QueueBackoffCap = %v, want 15m", QueueBackoffCap)
	}
	if QueueLease != 120*time.Second {
		t.Errorf("QueueLease = %v, want 120s", QueueLease)
	}
	if QueueHTTPTimeout != 10*time.Second {
		t.Errorf("QueueHTTPTimeout = %v, want 10s (email.go's sendTimeout)", QueueHTTPTimeout)
	}
	if QueueDeadLetterRetention != 14*24*time.Hour {
		t.Errorf("QueueDeadLetterRetention = %v, want 336h (14 days)", QueueDeadLetterRetention)
	}
	if QueueBatchLimit != 20 {
		t.Errorf("QueueBatchLimit = %d, want 20", QueueBatchLimit)
	}
}

// TestErrQueueTableMissingIsItsOwnValue pins that the sentinel is a sentinel and
// not a string: a caller branches on it with errors.Is and never by text.
func TestErrQueueTableMissingIsItsOwnValue(t *testing.T) {
	if ErrQueueTableMissing == nil {
		t.Fatal("ErrQueueTableMissing is nil")
	}
	wrapped := fmt.Errorf("notify: claim: %w", ErrQueueTableMissing)
	if !errors.Is(wrapped, ErrQueueTableMissing) {
		t.Error("errors.Is did not match the wrapped sentinel")
	}
	if errors.Is(wrapped, ErrChannelDisabled) || errors.Is(wrapped, ErrNotConfigured) {
		t.Error("ErrQueueTableMissing matched another sentinel in the package")
	}
}
