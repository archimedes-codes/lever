package main

import (
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/store"
)

// THE DEAD-LETTER COUNT'S PINS: logDeadLetters reads the parked-row count ONCE at boot,
// and deadLetterCountSQL's predicate is the one claim about it a compiler cannot check.
//
// SPLIT OUT OF notify_worker_test.go, which held five subjects in one 853-line file. Its
// siblings, each named for one subject: notify_worker_lifecycle_test.go (the goroutine's
// lifecycle and its shutdown drain), notify_worker_conversion_test.go (the typed-nil
// conversion), notify_worker_missing_table_test.go (the deployment arm) and
// notify_worker_error_leaks_test.go (the two %T pins).

// THE BOOT COUNT. logDeadLetters reads the parked-row count ONCE at boot, and the
// assertion here is the two facts that make it worth having: it reads ONCE (not per tick,
// not per request), and it prints the count beside the word an operator greps for.
//
// It runs against a nil *store.PG for the no-database case, which must log NOTHING rather
// than a zero it never measured — a boot line claiming "dead_letters 0" for a deployment
// with no queue is a lie an operator would act on.
func TestLogDeadLettersIsSilentWithoutADatabase(t *testing.T) {
	logger, buf := capturingLogger()
	logDeadLetters(t.Context(), logger, nil)

	if buf.Len() != 0 {
		t.Errorf("logDeadLetters with no database logged %q, want nothing: a zero it never measured "+
			"is a lie an operator would act on", buf.String())
	}
}

// TestLogDeadLettersReportsTheCountOnceItCanReadOne covers the reachable half: a *PG
// whose pool cannot answer produces an INFO line saying the count is unavailable rather
// than a boot failure and rather than a fabricated zero.
//
// THE ALTERNATIVE IT REFUSES IS THE INTERESTING ONE. A pool-less *PG is not a state
// production reaches (store.Open is the only constructor and pgxpool.NewWithConfig would
// already have failed), so the arm cannot be driven against a real table from here — and
// what it CAN be pinned from is the behaviour: no error escapes, no panic, and the boot
// continues.
func TestLogDeadLettersReportsWhatItCouldNotRead(t *testing.T) {
	logger, buf := capturingLogger()
	logDeadLetters(t.Context(), logger, &store.PG{})

	if strings.Contains(buf.String(), `"dead_letters":0`) {
		t.Errorf("logDeadLetters reported a zero it never measured: %s", buf.String())
	}
	if !strings.Contains(buf.String(), "dead-letter count is unavailable") {
		t.Errorf("logDeadLetters said nothing about a count it could not read: %s", buf.String())
	}
}

// TestLogDeadLettersQueryPinsTheDeadPredicate is the string pin over
// deadLetterCountSQL, and it exists because the query's predicate is the ONE claim in
// logDeadLetters' doc a compiler cannot check: 'dead' is 0009_notification_queue.sql's
// CHECK vocabulary, and a rename THERE — `status = 'sent'`, `status = 'parked'` — is a
// compile-clean change HERE that silently reports zero parked rows on a deployment that
// has some. The boot line would read `dead_letters: 0` forever and an operator would
// conclude nothing is waiting.
//
// THE TWO EXISTING logDeadLetters TESTS CANNOT CATCH IT. They drive the nil-*store.PG
// arm and the pool-less *PG arm, and neither reaches the query at all — the string lived
// inline in the method body, where no test could name it. Extracting it to a const is
// what makes the predicate nameable, which is the whole reason the const exists.
func TestLogDeadLettersQueryPinsTheDeadPredicate(t *testing.T) {
	if !strings.Contains(deadLetterCountSQL, "notification_queue") {
		t.Errorf("deadLetterCountSQL no longer reads notification_queue, so the dead-letter count "+
			"no longer measures the queue's parked rows: %s", deadLetterCountSQL)
	}
	if !strings.Contains(deadLetterCountSQL, `status = 'dead'`) {
		t.Errorf("deadLetterCountSQL no longer filters on `status = 'dead'`: %s. 'dead' is "+
			"0009's CHECK vocabulary, and a rename here is compile-clean in Go while silently "+
			"reporting zero parked rows — the boot line would read dead_letters: 0 forever",
			deadLetterCountSQL)
	}
}
