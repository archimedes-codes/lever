package store

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// The claim's own outcomes: the four sentinels classifyClaimFailure returns, the
// pure classifier that picks one, and the SQL shape the claim's conditional
// UPDATE rests on.
//
// The tests in this file need no database, the same as store_pairing_test.go and
// store_device_lookup_test.go — its siblings from the split AGENTS.md's 600-line
// tripwire forced on the file that outgrew them. The database-bound ones live in
// store_pairing_integration_test.go behind the `integration` build tag.
//
// None of these files imports internal/auth, and none may: internal/store imports
// nothing of ours except internal/config (ARCHITECTURE.md's dependency rule), so a
// test file here that named auth.HashToken would create the very import edge the
// production code is forbidden to have.

// TestClaimSentinelsAreDistinct pins that the four claim labels are four
// different values. errors.Is matches by identity, so two sentinels declared
// with the same message would still be different values and still branch
// correctly — but a copy-paste that made two of them the SAME variable would
// silently collapse two HTTP statuses into one, and this is the only place
// that can see it without a database.
//
// They must also stay distinct from ErrDisabled, which is a deployment state
// (503) rather than a claim outcome (409/410).
func TestClaimSentinelsAreDistinct(t *testing.T) {
	sentinels := []struct {
		name string
		err  error
	}{
		{"ErrCodeExpired", ErrCodeExpired},
		{"ErrCodeConsumed", ErrCodeConsumed},
		{"ErrCodeUnknown", ErrCodeUnknown},
		{"ErrCodeNotFound", ErrCodeNotFound},
	}

	for i, a := range sentinels {
		if a.err == nil {
			t.Fatalf("%s is nil", a.name)
		}
		if errors.Is(a.err, ErrDisabled) {
			t.Errorf("%s matches ErrDisabled; a deployment state must not look like a claim outcome", a.name)
		}
		for _, b := range sentinels[i+1:] {
			if errors.Is(a.err, b.err) {
				t.Errorf("%s and %s are the same value", a.name, b.name)
			}
		}
	}
}

// TestNullableUserIDMapping pins "" <-> NULL in both directions. "" is how the
// Go layer spells "no owner" (the users table has nothing in it yet), and the
// database spells it NULL; this is the one function that knows both spellings.
func TestNullableUserIDMapping(t *testing.T) {
	if got := toNullableText(""); got != nil {
		t.Errorf("toNullableText(\"\") = %#v, want a SQL NULL (nil)", got)
	}
	if got := toNullableText("user-1"); got != "user-1" {
		t.Errorf("toNullableText(\"user-1\") = %#v, want the string unchanged", got)
	}
	// The two cases must not share a value: a NULL and an empty string are
	// different facts, and the FK only accepts NULL.
	if nilVal, strVal := toNullableText(""), toNullableText("x"); nilVal == strVal {
		t.Error("toNullableText maps \"\" and a real id to the same value")
	}
}

// TestClassifyClaimFailure is the pure seam: four return branches, five rows,
// no database. It exists so the classification can be proved without Postgres,
// because the branch order in it is a decision rather than an accident.
//
// Row 3 is the same branch as row 2 with the opposite clock, and it is there to
// pin the ORDER: the consumed_at check runs first, so a code that is both
// consumed and expired reports ErrCodeConsumed. Reporting "expired" for a code
// that was already used would send the client off to re-mint a code that exists
// and could have been claimed.
func TestClassifyClaimFailure(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	future := now.Add(time.Hour)
	past := now.Add(-time.Hour)

	tests := []struct {
		name       string
		found      bool
		consumedAt *time.Time
		expiresAt  time.Time
		now        time.Time
		want       error
		// notCatchAll marks a row that must NOT resolve to the catch-all label.
		// It is data rather than an `if tc.want != ErrCodeUnknown` inside the loop
		// for the same reason `found` is data rather than a sentinel value in
		// consumedAt: which rows carry the distinction is a fact about the row, and
		// stating it there keeps the distinctness check one line instead of a
		// nested conditional whose guard is easy to misread as a way of switching
		// the check off.
		notCatchAll bool
	}{
		{
			// The zero time.Time both timestamps default to is what the caller
			// passes when the classification SELECT found no row; both are
			// ignored on that path, which is why `found` is its own parameter.
			name:  "no row at all",
			found: false,
			want:  ErrCodeNotFound,
			// A missing row is ErrCodeNotFound, never the catch-all: collapsing it
			// would put it back inside ErrCodeUnknown, the ambiguity the fourth
			// label exists to remove.
			notCatchAll: true,
		},
		{
			name:        "consumed, expiry still ahead",
			found:       true,
			consumedAt:  &now,
			expiresAt:   future,
			now:         now,
			want:        ErrCodeConsumed,
			notCatchAll: true,
		},
		{
			name:        "consumed AND expired, the stamp wins",
			found:       true,
			consumedAt:  &now,
			expiresAt:   past,
			now:         now,
			want:        ErrCodeConsumed,
			notCatchAll: true,
		},
		{
			name:        "unconsumed and expired",
			found:       true,
			consumedAt:  nil,
			expiresAt:   past,
			now:         now,
			want:        ErrCodeExpired,
			notCatchAll: true,
		},
		{
			name:       "unconsumed, unexpired and unlabelled",
			found:      true,
			consumedAt: nil,
			expiresAt:  future,
			now:        now,
			want:       ErrCodeUnknown,
			// The catch-all row itself: for it, "must not be the catch-all" would
			// be a contradiction, so the flag stays false.
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyClaimFailure(tc.found, tc.consumedAt, tc.expiresAt, tc.now)
			if !errors.Is(got, tc.want) {
				t.Errorf("classifyClaimFailure() = %v, want %v", got, tc.want)
			}
			// The four labels are distinct values, so asserting one and not the
			// other is a real assertion, and it is checked against the sentinel
			// rather than hardcoded per row so the table above stays readable. It
			// runs on every row; tc.notCatchAll is what scopes it, because on the
			// catch-all row "must not be the catch-all" would be a contradiction.
			if tc.notCatchAll && errors.Is(got, ErrCodeUnknown) {
				t.Errorf("classifyClaimFailure() = %v, want a label other than the catch-all ErrCodeUnknown", got)
			}
		})
	}
}

// TestWrappedClaimSentinelsStillMatch proves the labels survive a wrap. The
// service one layer up wraps the store's error with %w and adds no label, and
// the HTTP layer matches with errors.Is. That chain only works because every
// error this package returns is wrapped with %w and never %v or %s — a %v wrap
// would flatten a sentinel to text and every claim failure would answer 500
// instead of 409 or 410.
func TestWrappedClaimSentinelsStillMatch(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name string
		err  error
	}{
		{"ErrCodeNotFound", classifyClaimFailure(false, nil, time.Time{}, now)},
		{"ErrCodeConsumed", classifyClaimFailure(true, &now, now.Add(time.Hour), now)},
		{"ErrCodeExpired", classifyClaimFailure(true, nil, now.Add(-time.Hour), now)},
		{"ErrCodeUnknown", classifyClaimFailure(true, nil, now.Add(time.Hour), now)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// The exact shape the layer above uses: one wrap, no label added.
			wrapped := fmt.Errorf("store: claim pairing code: %w", tc.err)
			if !errors.Is(wrapped, tc.err) {
				t.Errorf("a wrapped %s no longer matches with errors.Is: %v", tc.name, wrapped)
			}
		})
	}
}

// TestClaimSQLShape stops the retired FOR UPDATE instinct coming back, and pins
// the two properties the design's concurrency story rests on. The zero-row result
// is the loss signal, which only works if the UPDATE's WHERE clause is
// conditional; and read-committed is the isolation level, which is the zero value
// of pgx.TxOptions and must not be upgraded under the claim.
func TestClaimSQLShape(t *testing.T) {
	for _, want := range []string{"consumed_at IS NULL", "expires_at  > now()"} {
		if !strings.Contains(claimSQL, want) {
			t.Errorf("claimSQL is missing the conditional predicate %q, without which a second claim could win", want)
		}
	}

	// All three of these are explicitly rejected by the design. FOR SHARE is in
	// the list because the same instinct that reaches for FOR UPDATE reaches for
	// it too, and two shared locks both succeed.
	for _, unwanted := range []string{"FOR UPDATE", "FOR SHARE", "SKIP LOCKED", "SERIALIZABLE"} {
		if strings.Contains(claimSQL, unwanted) {
			t.Errorf("claimSQL contains %q, which the design rejects; the conditional UPDATE is the mechanism", unwanted)
		}
	}
	// No hand-written transaction control either: pgx manages the block, and a
	// BEGIN inside a managed transaction is how you get "there is already a
	// transaction in progress".
	for _, unwanted := range []string{"BEGIN", "COMMIT", "ROLLBACK"} {
		if strings.Contains(claimSQL, unwanted) {
			t.Errorf("claimSQL contains %q; pgx owns the transaction block", unwanted)
		}
	}

	// The device id is generated IN the transaction, so a rolled-back claim
	// leaves no orphan id and no Go-side uuid dependency.
	if !strings.Contains(deviceSQL, "gen_random_uuid()::text") {
		t.Errorf("deviceSQL must generate the id in the transaction, got:\n%s", deviceSQL)
	}
	// And the token column is filled from a parameter, never from a literal or a
	// concatenation of the plaintext.
	if !strings.Contains(deviceSQL, "token_hash") {
		t.Errorf("deviceSQL must write token_hash, got:\n%s", deviceSQL)
	}

	// The active-device lookup carries the revoked filter. Without it a revoked
	// device would still authenticate, which is the whole point of revoking it.
	if !strings.Contains(deviceSQLName, "revoked_at IS NULL") {
		t.Errorf("deviceSQLName must exclude revoked devices, got:\n%s", deviceSQLName)
	}
	// The revocation is conditional too, so a second revoke changes nothing.
	if !strings.Contains(revokeSQL, "revoked_at IS NULL") {
		t.Errorf("revokeSQL must be conditional on revoked_at IS NULL, got:\n%s", revokeSQL)
	}
}
