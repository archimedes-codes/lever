package store

import (
	"strings"
	"testing"
)

// The Postgres-clock reschedule pins, in one place: both reschedule statements
// compute `not_before` from the DATABASE clock as `now() + GREATEST($n::interval,
// interval '0')`, and the claim's expired-lease arm carries the `not_before <= now()`
// guard that keeps a rescheduled row's delay honest.
//
// These are string assertions over the statement constants, the same shape
// TestClaimNotificationsSQLIsACTEWithSkipLockedOverBothWorkableArms uses. A
// no-database test can pin the text; only the integration file can prove the
// server accepts it.

// TestRescheduleNotificationSQLUsesTheDatabaseClock pins the notification
// reschedule's `not_before` expression: the worker passes a DURATION, and the
// database writes `now() + GREATEST($2::interval, interval '0')`. The GREATEST
// clamp is what turns a negative delay into "due now" rather than a timestamp
// in the past.
func TestRescheduleNotificationSQLUsesTheDatabaseClock(t *testing.T) {
	for _, want := range []struct{ what, needle string }{
		{"the delay is added to the DATABASE's clock, not written as a Go timestamp",
			"not_before = now() + GREATEST($2::interval, interval '0')"},
		{"the interval cast makes the parameter's type inferable (SQLSTATE 42P18 otherwise)",
			"$2::interval"},
		{"a negative delay clamps to zero rather than writing a past timestamp",
			"GREATEST($2::interval, interval '0')"},
		{"the row id is $1, the delay $2, the class $3, the claim fence $4 — contiguous",
			"WHERE id = $1"},
		{"the claim fence is the last placeholder",
			"AND attempts = $4"},
		{"the row goes back to pending and the lease is cleared", ""},
	} {
		if want.needle == "" {
			continue
		}
		if !strings.Contains(rescheduleNotificationSQL, want.needle) {
			t.Errorf("rescheduleNotificationSQL is missing %s:\n%s", want.what, rescheduleNotificationSQL)
		}
	}
	if !strings.Contains(rescheduleNotificationSQL, "status = 'pending'") {
		t.Error("rescheduleNotificationSQL does not set status = 'pending'")
	}
	if !strings.Contains(rescheduleNotificationSQL, "locked_until = NULL") {
		t.Error("rescheduleNotificationSQL does not clear locked_until")
	}
	// The SET list must not contain a bare `not_before = $n` — that is the old
	// Go-clock form this card replaces.
	setList := strings.SplitN(rescheduleNotificationSQL, " WHERE ", 2)[0]
	if strings.Contains(setList, "not_before = $") && !strings.Contains(setList, "not_before = now()") {
		t.Errorf("rescheduleNotificationSQL writes not_before from a bare parameter instead of the "+
			"database clock:\n%s", rescheduleNotificationSQL)
	}
}

// TestRescheduleInfrastructureSQLUsesTheDatabaseClock pins the infrastructure
// reschedule's `not_before` expression. The parameter numbering is different
// from the provider reschedule: $1 is the id, $2 the claim fence, $3 the delay,
// $4 the infrastructure count, $5 the class.
func TestRescheduleInfrastructureSQLUsesTheDatabaseClock(t *testing.T) {
	for _, want := range []struct{ what, needle string }{
		{"the delay is added to the DATABASE's clock",
			"not_before = now() + GREATEST($3::interval, interval '0')"},
		{"the interval cast makes the parameter's type inferable",
			"$3::interval"},
		{"a negative delay clamps to zero",
			"GREATEST($3::interval, interval '0')"},
		{"the infrastructure count is $4 and the class $5, the fence $2 — contiguous",
			"infra_attempts = $4"},
		{"the row id is $1 and the claim fence is $2",
			"WHERE id = $1"},
	} {
		if !strings.Contains(rescheduleInfrastructureSQL, want.needle) {
			t.Errorf("rescheduleInfrastructureSQL is missing %s:\n%s", want.what, rescheduleInfrastructureSQL)
		}
	}
	if !strings.Contains(rescheduleInfrastructureSQL, "AND attempts = $2") {
		t.Error("rescheduleInfrastructureSQL lacks the claim fence `AND attempts = $2`")
	}
	if !strings.Contains(rescheduleInfrastructureSQL, "status = 'pending'") {
		t.Error("rescheduleInfrastructureSQL does not set status = 'pending'")
	}
	if !strings.Contains(rescheduleInfrastructureSQL, "locked_until = NULL") {
		t.Error("rescheduleInfrastructureSQL does not clear locked_until")
	}
}

// TestClaimExpiredLeaseArmCarriesTheNotBeforeGuard pins the second arm of the
// claim's predicate: a `sending` row whose lease has expired is reclaimed ONLY
// when its `not_before` has also arrived. Without the guard, a rescheduled row
// whose lease expired before its delay elapsed would be re-claimed immediately
// and the database clock's delay would be discarded.
func TestClaimExpiredLeaseArmCarriesTheNotBeforeGuard(t *testing.T) {
	// The second arm must carry BOTH `not_before <= now()` and `locked_until < now()`.
	needle := "OR (status = 'sending' AND not_before <= now() AND locked_until IS NOT NULL AND locked_until < now())"
	if !strings.Contains(claimNotificationsSQL, needle) {
		t.Errorf("claimNotificationsSQL's expired-lease arm lacks the not_before guard:\n%s", claimNotificationsSQL)
	}
	// And the pending arm must also carry `not_before <= now()`.
	if !strings.Contains(claimNotificationsSQL, "(status = 'pending' AND not_before <= now())") {
		t.Error("claimNotificationsSQL's pending arm lost its not_before guard")
	}
}
