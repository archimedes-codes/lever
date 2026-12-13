package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The tests in this file need no database. The ones that do live in
// store_pairing_integration_test.go behind the `integration` build tag.
//
// Neither file imports internal/auth, and neither may: internal/store imports
// nothing of ours except internal/config (ARCHITECTURE.md's dependency rule),
// so a test file here that named auth.HashToken would create the very import
// edge the production code is forbidden to have.

// TestPairingMethodsRejectADisconnectedStore pins the property the zero value
// already has for Ping: a *PG with no pool answers ErrDisabled rather than
// nil-dereferencing inside a request goroutine. store_test.go's
// TestPGZeroValueIsSafe is the same claim for the lifecycle methods.
//
// It is the reason the four pairing methods live on *PG rather than on the
// Store interface: Disabled gains no stubs, so "the server boots with no
// Postgres" holds by construction rather than by four ErrDisabled returns that
// someone could forget to write.
func TestPairingMethodsRejectADisconnectedStore(t *testing.T) {
	var p PG // zero value: no pool
	ctx := context.Background()

	if err := p.InsertPairingCode(ctx, "", "hash", "device", time.Now()); !errors.Is(err, ErrDisabled) {
		t.Errorf("InsertPairingCode() err = %v, want ErrDisabled", err)
	}
	if _, _, err := p.ClaimPairingCode(ctx, "hash"); !errors.Is(err, ErrDisabled) {
		t.Errorf("ClaimPairingCode() err = %v, want ErrDisabled", err)
	}
	if _, _, err := p.DeviceByTokenHash(ctx, "hash"); !errors.Is(err, ErrDisabled) {
		t.Errorf("DeviceByTokenHash() err = %v, want ErrDisabled", err)
	}
	if err := p.RevokeDevice(ctx, "device"); !errors.Is(err, ErrDisabled) {
		t.Errorf("RevokeDevice() err = %v, want ErrDisabled", err)
	}

	// The sweep. The count is asserted alongside the error for the reason
	// store_sessions_test.go's DeleteExpiredSessions row gives: a zero count is
	// not a claim about the table, and the assertion that matters is that the
	// error is ErrDisabled rather than a count that reads as "nothing to sweep".
	deleted, err := p.DeleteExpiredPairingCodes(ctx, time.Now())
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("DeleteExpiredPairingCodes() err = %v, want ErrDisabled", err)
	}
	if deleted != 0 {
		t.Errorf("DeleteExpiredPairingCodes() = %d, want 0 alongside the error", deleted)
	}
}

// TestPairingStoreMethodShapesArePinned pins the SHAPE of the seam this package
// implements: via reflect, each method value's type must be exactly the one
// internal/auth's PairingStore declares, so a dropped or added parameter fails
// here rather than in a sibling package that has already been written against the
// old shape.
//
// It is named for what it asserts rather than for the method it started as. Five
// methods are pinned from auth's interface, not one: InsertPairingCode,
// DeviceByTokenHash, ClaimPairingCode, RevokeDevice and DeviceScopeByTokenHash.
// The last is the one four doc comments in this tree — including internal/auth/
// scope.go's — point at this assertion for, because it is the method the
// authenticated path actually runs, and until this card nothing pinned it.
//
// A SIXTH is pinned here as well and is NOT one of auth's: DeleteExpiredPairingCodes,
// the sweep, whose shape cmd/lever's pairingSweeper interface depends on. It is
// pinned beside the five rather than in store_pairing_sweep_test.go because the
// five's shape and the sixth's are one question — "what does *PG expose" — and
// splitting them would put the answer in two files.
//
// BE HONEST ABOUT WHAT IT CANNOT DO: reflect sees types, not parameter NAMES,
// so it cannot distinguish (userID, codeHash, deviceName) from
// (codeHash, userID, deviceName) — all three are strings, and a reordering of
// them compiles cleanly and silently mis-binds. It catches arity and type
// drift only. The ORDER proof is data-level and lives in the integration file
// as TestInsertPairingCodeBindsUserIDFirst, where a swapped pair violates the
// user_id foreign key and the claim fails loudly.
func TestPairingStoreMethodShapesArePinned(t *testing.T) {
	var p PG
	got := reflect.TypeOf(p.InsertPairingCode)
	want := reflect.TypeOf(func(context.Context, string, string, string, time.Time) error {
		return nil
	})
	if got != want {
		t.Fatalf("InsertPairingCode has type %v, want func(context.Context, string, string, string, time.Time) error", got)
	}

	// The other four, for the same reason: DeviceByTokenHash's two-string
	// return is what keeps internal/auth out of this package, so its shape is
	// part of the contract rather than a detail.
	if lookup := reflect.TypeOf(p.DeviceByTokenHash); lookup != wantStringStringError {
		t.Errorf("DeviceByTokenHash has type %v, want %v", lookup, wantStringStringError)
	}
	if claim := reflect.TypeOf(p.ClaimPairingCode); claim != wantStringStringError {
		t.Errorf("ClaimPairingCode has type %v, want %v", claim, wantStringStringError)
	}
	if revoke := reflect.TypeOf(p.RevokeDevice); revoke != wantStringError {
		t.Errorf("RevokeDevice has type %v, want %v", revoke, wantStringError)
	}

	// The scoped lookup, and it is the most load-bearing of the five: it is the
	// method every authenticated request reaches (auth.PairingService.
	// VerifyDeviceToken delegates to VerifyDeviceTokenWithScope, which calls it),
	// so a widened or reordered return here is a 503 on every protected route in
	// internal/server before any of this package's tests could say why.
	if scoped := reflect.TypeOf(p.DeviceScopeByTokenHash); scoped != wantStringStringStringError {
		t.Errorf("DeviceScopeByTokenHash has type %v, want %v", scoped, wantStringStringStringError)
	}

	// The sweep is pinned beside the five rather than left to compile, because
	// cmd/lever's pairingSweeper interface is exactly this signature: widening the
	// return or dropping the `now` here would break the sweeper in another package
	// with a message that says nothing about the pair.
	//
	// It is NOT part of internal/auth's PairingStore and must not be mistaken for
	// one — see store_pairing_sweep_test.go's header for why this file grows a
	// sibling instead.
	sweep := reflect.TypeOf(p.DeleteExpiredPairingCodes)
	if wantTimeToIntError != sweep {
		t.Errorf("DeleteExpiredPairingCodes has type %v, want %v", sweep, wantTimeToIntError)
	}
}

// The expected method types, spelled as ordinary function literals so a change
// to either side reads as a diff rather than as a string comparison.
var (
	wantStringStringError = reflect.TypeOf(func(context.Context, string) (string, string, error) {
		return "", "", nil
	})
	wantStringError = reflect.TypeOf(func(context.Context, string) error { return nil })

	// The scoped lookup's shape: three strings and an error, because the scope is
	// what the verifier needs next to the id and widening DeviceByTokenHash's
	// two-string return would drag an auth type into this package.
	wantStringStringStringError = reflect.TypeOf(func(context.Context, string) (string, string, string, error) {
		return "", "", "", nil
	})

	// The sweep's shape, which is DeleteExpiredSessions' exactly: the `now` is
	// accepted and discarded (the statement uses the database's clock) and the
	// count is the report cmd/lever's sweeper logs.
	wantTimeToIntError = reflect.TypeOf(func(context.Context, time.Time) (int, error) { return 0, nil })
)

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

// TestDeviceSQLBindsFourParameters pins the claim's INSERT after 0005 added the
// scope column: five columns, four bound parameters, and the id still generated
// inside the transaction.
//
// The substrings are asserted WITHOUT leading whitespace, the way TestClaimSQLShape
// asserts "expires_at  > now()" rather than a whole line. deviceSQL is a raw
// string whose continuation lines are indented to line up under the VALUES, so a
// test that copied the indentation from one place while the constant kept another
// would produce a red test with no visible cause — the assertion would be about
// whitespace rather than about SQL.
func TestDeviceSQLBindsFourParameters(t *testing.T) {
	for _, want := range []string{
		"INSERT INTO devices (id, name, user_id, token_hash, scope)",
		"VALUES (gen_random_uuid()::text, $1, $2, $3, $4)",
	} {
		if !strings.Contains(deviceSQL, want) {
			t.Errorf("deviceSQL is missing %q\nstatement:\n%s", want, deviceSQL)
		}
	}

	// The first BOUND parameter must stay $1. deviceSQL's placeholder comment
	// records why: PostgreSQL renumbers a statement's parameters, and a statement
	// whose lowest placeholder is not $1 leaves an untyped parameter behind, which
	// fails with SQLSTATE 42P18 only against a real database. scope is a CONSTANT
	// (defaultDeviceScope), so it is bound as $4 rather than inlined: appending a
	// parameter at the end renumbers nothing, and an inlined literal would put a
	// policy value in the statement text where a reader cannot see it is a policy.
	if !strings.HasPrefix(strings.SplitN(deviceSQL, "$", 2)[1], "1,") {
		t.Errorf("deviceSQL's first bound parameter is not $1, which the placeholder comment "+
			"in store_pairing.go says is the only shape PostgreSQL types correctly:\n%s", deviceSQL)
	}
	if strings.Contains(deviceSQL, "$5") {
		t.Errorf("deviceSQL binds $5, so a fifth parameter arrived that the column list does "+
			"not name:\n%s", deviceSQL)
	}
}

// TestDeviceScopeSQLShape pins the scoped lookup: it returns the scope, it excludes
// revoked devices, and it carries no locking or transaction text.
//
// The forbidden set is the one TestCurrentDeviceSQLShape uses, for the same
// reason: this is a single-row read on the authenticated path, so FOR UPDATE would
// be the claim's concurrency instinct reaching for a statement that needs no
// concurrency story, and a hand-written BEGIN under pgx's managed block is how a
// request ends up with "there is already a transaction in progress".
func TestDeviceScopeSQLShape(t *testing.T) {
	if !strings.Contains(deviceSQLScope, "scope") {
		t.Errorf("deviceSQLScope must select scope — the method exists to return it, got:\n%s",
			deviceSQLScope)
	}
	// The revoked filter, on the scoped lookup as well as on the two-string one. A
	// revoked device's token is dead, so returning its scope would hand the
	// verifier a credential-shaped row for a device that must not authenticate.
	if !strings.Contains(deviceSQLScope, "revoked_at IS NULL") {
		t.Errorf("deviceSQLScope must exclude revoked devices, got:\n%s", deviceSQLScope)
	}
	for _, unwanted := range []string{"FOR UPDATE", "FOR SHARE", "SKIP LOCKED", "BEGIN", "COMMIT", "ROLLBACK"} {
		if strings.Contains(deviceSQLScope, unwanted) {
			t.Errorf("deviceSQLScope contains %q; a single-row read by token hash needs no "+
				"locking and no transaction text, got:\n%s", unwanted, deviceSQLScope)
		}
	}
	// The token hash is the lookup key and is not selected back: the projection is
	// what the verifier needs, and a credential column in the result set is a
	// credential in a log line.
	if strings.Contains(strings.SplitN(deviceSQLScope, "FROM", 2)[0], "token_hash") {
		t.Errorf("deviceSQLScope must use token_hash as its WHERE key and not project it, got:\n%s",
			deviceSQLScope)
	}
}

// TestDefaultDeviceScope pins the constant the claim writes and the constant the
// migration defaults to. It is a duplicate of auth.ScopeDevice by necessity —
// internal/store may not import internal/auth — so the value itself is the
// assertion: if either side changes and this one does not, every device's scope
// becomes unmatchable, and no build fails. 0005_devices_scope.sql's header is
// where a reader is told the duplication is deliberate.
func TestDefaultDeviceScope(t *testing.T) {
	if defaultDeviceScope != "lever:device" {
		t.Errorf("defaultDeviceScope = %q, want %q: it must stay byte-identical to "+
			"auth.ScopeDevice and to 0005_devices_scope.sql's DEFAULT, or every device's "+
			"scope is unmatchable against the constant the verifier compares it to",
			defaultDeviceScope, "lever:device")
	}
}

// TestTouchSQLShape pins the properties the throttled last_used_at stamp rests
// on. It is a sibling of TestClaimSQLShape rather than an extension of it: the
// statement has a different subject and a different failure mode. claimSQL's
// WHERE clause is the correctness mechanism, and losing it mints two devices
// from one code; touchLastUsedSQL's WHERE clause is a DEBOUNCE, and losing it
// costs the auth path a write on every request. Same shape, opposite stakes.
//
// The stamp's shape matters more than its correctness usually would, because
// DeviceScopeByTokenHash runs on EVERY authenticated request: research F6
// measured an indexed unthrottled touch there at 5.9x the throughput cost of a
// lookup alone (4 988 -> 841 ops/s) and the SAME indexed touch, throttled, at
// 2.4x (2 008 ops/s) — so the difference between those two figures is entirely
// this WHERE clause matching zero rows on most requests. A shape that compiles
// and still writes every time is the bug this test exists to make impossible to
// miss. The 2.4x is the INDEXED row of F6's table; what ships is throttled and
// UNINDEXED, a shape F6 never measured. See 0003_devices_last_used_at.sql.
func TestTouchSQLShape(t *testing.T) {
	// The stamp is the DB clock, never a Go time.Time, for the reason claimSQL's
	// expiry predicate uses now(): the app clock and the DB clock must not
	// disagree. `= now()` pins the ASSIGNED value to the clock rather than to a
	// parameter — `strings.Contains(..., "now()")` on its own would also pass for
	// a statement that stamped a placeholder and merely compared against the
	// clock, which is the opposite of what ships.
	if !strings.Contains(touchLastUsedSQL, "SET last_used_at = now()") {
		t.Errorf("touchLastUsedSQL must stamp with the DATABASE clock, got:\n%s", touchLastUsedSQL)
	}
	// The debounce. It is a comparison against the clock rather than a parameter,
	// so the window is the only thing $2 carries.
	if !strings.Contains(touchLastUsedSQL, "last_used_at <= now() - $2::interval") {
		t.Errorf("touchLastUsedSQL must carry the debounce in its WHERE clause, as "+
			"`last_used_at <= now() - $2::interval`, got:\n%s", touchLastUsedSQL)
	}
	// First use must stamp. Without this arm the column reads null forever on a
	// device the touch has never seen, which is a signal-shaped nothing.
	if !strings.Contains(touchLastUsedSQL, "last_used_at IS NULL") {
		t.Errorf("touchLastUsedSQL must stamp on first use, so it needs a last_used_at IS NULL arm, got:\n%s",
			touchLastUsedSQL)
	}
	// A revoked device must not advance its own stamp: revoked_at IS NULL is what
	// keeps the read's staleness signal honest about a device that is dead.
	if !strings.Contains(touchLastUsedSQL, "revoked_at IS NULL") {
		t.Errorf("touchLastUsedSQL must exclude revoked devices, got:\n%s", touchLastUsedSQL)
	}
	// The device id is the only identity in the statement, and it is $1: the
	// token hash is never passed to the touch, so the stamp cannot log or leak a
	// credential. Numbering from the FIRST bound parameter is also the lesson
	// claimSQL's placeholder comment records — see deviceSQL's placeholder note
	// about PostgreSQL renumbering parameters, which fails only against a real
	// database.
	if !strings.Contains(touchLastUsedSQL, "WHERE id = $1") {
		t.Errorf("touchLastUsedSQL must bind the device id as the first parameter, got:\n%s",
			touchLastUsedSQL)
	}

	// No row locking and no transaction control. There is no reader to lock
	// against and nothing in the statement to make atomic; claimSQL's transaction
	// belongs to the claim, and this runs on the request path where a lock is the
	// cost F6 measured.
	for _, unwanted := range []string{"FOR UPDATE", "FOR SHARE", "SKIP LOCKED", "SERIALIZABLE"} {
		if strings.Contains(touchLastUsedSQL, unwanted) {
			t.Errorf("touchLastUsedSQL contains %q, which the auth path cannot afford: the throttle "+
				"is the whole mechanism, got:\n%s", unwanted, touchLastUsedSQL)
		}
	}
	// pgx owns the connection's transaction block; a hand-written one here is how
	// a request ends up with "there is already a transaction in progress".
	for _, unwanted := range []string{"BEGIN", "COMMIT", "ROLLBACK"} {
		if strings.Contains(touchLastUsedSQL, unwanted) {
			t.Errorf("touchLastUsedSQL contains %q; pgx owns the transaction block, got:\n%s",
				unwanted, touchLastUsedSQL)
		}
	}
	// No RETURNING: Exec discards result rows, and nothing needs to read the
	// stamp back — no decision branches on last_used_at anywhere in the tree.
	if strings.Contains(touchLastUsedSQL, "RETURNING") {
		t.Errorf("touchLastUsedSQL must not read the stamp back through RETURNING; pgx's Exec "+
			"throws result rows away, got:\n%s", touchLastUsedSQL)
	}
}

// TestLastUsedThrottleWindowIsAWindow bounds the debounce constant at both ends,
// which is the only honest way to prove the window's OTHER edge without a second
// sleep. Both bounds matter for the same reason: a window short enough to be a
// per-request write, or long enough to be a day, would still compile and still
// pass every assertion about the statement's shape, and it would quietly change
// what ships.
//
// The lower bound is not a speed guard. lastUsedThrottle is NOT shortened to
// make TestDeviceLookupStampsLastUsedAtOncePerWindow faster — that would test a
// different constant than the one that ships, and the test's "the stamp did not
// move" assertion only means anything while the window is longer than the test's
// own runtime, which one minute comfortably is. A window of zero is a
// per-request write by definition, and this bound is the assertion that catches
// it, because zero is a duration under a second. Named rather than left to the
// reader to work out.
func TestLastUsedThrottleWindowIsAWindow(t *testing.T) {
	if lastUsedThrottle < time.Second {
		t.Errorf("lastUsedThrottle = %v, under one second: the stamp would be a per-request write, "+
			"which is the write cost research F6 measured on this path (5.9x indexed and unthrottled, "+
			"8.3x unindexed and unthrottled; the 2.4x row of its table is throttled AND indexed)",
			lastUsedThrottle)
	}
	if lastUsedThrottle > time.Hour {
		t.Errorf("lastUsedThrottle = %v, over an hour: the field is read as an approximation, and a "+
			"day-long window makes every device look stale for a day after it paired", lastUsedThrottle)
	}
	// No `<= 0` arm here: zero is refused by the bound above, and a second arm
	// would only say the same thing twice. Step 5's aging expression collapses
	// under it too (two windows of zero is no aging at all), though step 4's
	// throttle assertion is the one that fails first. The window that ships is a
	// minute.
}

// TestScopedLookupIsTheOneSiteThatStampsLastUsedAt is the regression test for the
// bug this branch shipped: devices.last_used_at went NULL forever, because the
// stamp sat on DeviceByTokenHash while the only authenticated path in the tree
// reaches a device through DeviceScopeByTokenHash (auth.PairingService.
// VerifyDeviceToken delegates to VerifyDeviceTokenWithScope, and that is the one
// the middleware calls). A stamp on a method nothing calls is not a slow stamp,
// it is no stamp, and no test in this package can otherwise see it: a column
// nothing writes reads NULL, which is indistinguishable from a device that has
// genuinely never authenticated.
//
// HOW IT IS SAID WITHOUT A DATABASE: the two lookups are four statements apart and
// the statement between them is the whole difference, so the fact under test is
// the SOURCE of this package rather than its behaviour — which call site the
// touch's SQL is reached from. Read from the package directory, the way
// internal/cmd/mintpair's test reads main.go; `go test` always runs there. Every
// .go file in the directory is read rather than one named file, so the subject can
// move between files without this test going quiet: a property that fails to find
// what it is looking for passes nothing.
//
// WHAT IT DOES NOT PROVE, so a reader is not misled by it: a text assertion sees
// no runtime call chain, and it does not replace
// TestDeviceLookupStampsLastUsedAtOncePerWindow in the integration file, which
// proves against a real Postgres that the stamp lands and that the throttle holds
// it. It also cannot know WHICH lookup is live — that is a fact about
// internal/auth, which this package may not import (see this file's header). What
// it pins is the half this package owns: the stamp is on the method that returns
// the scope, and there is exactly one call site so no request can stamp twice.
func TestScopedLookupIsTheOneSiteThatStampsLastUsedAt(t *testing.T) {
	// Every PRODUCTION Go source in the package directory. Test files are skipped:
	// the integration file calls touchLastUsed directly on purpose, to reach a
	// revoked row's predicate, so counting those would be counting the tests
	// rather than the code. Production files are what the assertion is about, and
	// reading the whole directory means the subject can move between files — as it
	// did when store_device_lookup.go was split out — without the test silently
	// finding nothing to say.
	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob the package's sources: %v", err)
	}

	// Every body of the device lookups, concatenated, plus every production file's
	// text for the call-site count. Both are per-package facts, not per-file ones.
	var (
		lookups    strings.Builder
		production strings.Builder
		seenFunc   int
	)
	for _, name := range sources {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v — without the package's sources this test cannot say "+
				"where the stamp is, and the property it exists for goes unproven rather "+
				"than merely untested", name, err)
		}
		production.WriteString(string(src))
		production.WriteString("\n")

		body := string(src)
		for _, signature := range []string{
			"func (p *PG) DeviceScopeByTokenHash(",
			"func (p *PG) DeviceByTokenHash(",
		} {
			if fn, found := funcBody(body, signature); found {
				seenFunc++
				lookups.WriteString(fn)
				lookups.WriteString("\n")
			}
		}
	}
	if seenFunc != 2 {
		t.Fatalf("found %d of the 2 device lookups across the package's sources; the names "+
			"this test asserts about have changed, so it is asserting about nothing", seenFunc)
	}
	scoped, plain := splitLookups(t, lookups.String())

	// PER-SITE, not one package-wide count. A package-wide `Count == 1` looks like
	// it pins "exactly one call site" and does not: move the stamp OUT of the scoped
	// lookup and ONTO any third method and the package total is still 1, so the
	// count passes and the failure lands on the next assertion with a message about
	// a defect that is not the one present. The count is therefore taken inside
	// each lookup body, which is what lets this test see WHICH method holds it —
	// and the package total is still checked, against the sum of the two bodies, so
	// a stamp anywhere else in the package is caught with its own message.
	const touchCall = "p.touchLastUsed("
	scopedStamps := strings.Count(scoped, touchCall)
	plainStamps := strings.Count(plain, touchCall)
	if scopedStamps != 1 {
		t.Errorf("DeviceScopeByTokenHash calls p.touchLastUsed %d times, want exactly 1: it is "+
			"the method every authenticated request runs, so zero means devices.last_used_at "+
			"stays NULL forever and two means a request pays for a second stamp, which is "+
			"the write the throttle exists to suppress", scopedStamps)
	}
	if plainStamps != 0 {
		t.Errorf("DeviceByTokenHash calls p.touchLastUsed %d times, want 0: with the stamp on both "+
			"lookups a caller that needs the scope pays for a second stamp on the same request, "+
			"which is the write the throttle exists to suppress", plainStamps)
	}
	// And nowhere ELSE. A stamp on a THIRD method is a second auth-path write
	// nobody designed — the same defect a package-wide count could not name, since
	// moving it there kept the package total at 1. The two lookups' own calls are
	// subtracted first, so this counts only calls outside them.
	if got := strings.Count(production.String(), touchCall) - scopedStamps - plainStamps; got != 0 {
		t.Errorf("the package's production code calls p.touchLastUsed %d time(s) outside the two "+
			"device lookups, want 0: the touch's call site belongs to the auth path's lookup and "+
			"nowhere else", got)
	}
}

// splitLookups cuts the two concatenated function bodies apart, so each assertion
// below is about one method rather than about both at once. The scoped one is
// found by its signature and ends at the next top-level `func`, which is where the
// unscoped one begins.
func splitLookups(t *testing.T, concatenated string) (scoped, plain string) {
	t.Helper()

	const scopedSignature = "func (p *PG) DeviceScopeByTokenHash("
	start := strings.Index(concatenated, scopedSignature)
	if start < 0 {
		t.Fatalf("DeviceScopeByTokenHash is not in the package's sources at all")
	}
	rest := concatenated[start:]
	end := strings.Index(rest, "\nfunc ")
	if end < 0 {
		return rest, ""
	}
	return rest[:end], rest[end:]
}

// funcBody returns the text of one top-level function in src, found by its
// signature's opening line, and whether it was there at all. Top-level functions
// start at column zero and are separated by a blank line, so the next "\nfunc "
// is this one's end — enough for a source assertion, and honest about being one.
func funcBody(src, signature string) (string, bool) {
	start := strings.Index(src, signature)
	if start < 0 {
		return "", false
	}
	rest := src[start:]
	if end := strings.Index(rest, "\nfunc "); end >= 0 {
		return rest[:end], true
	}
	return rest, true
}

// TestHashShapeIsSHA256Hex bounds the store's local hash against published
// SHA-256 vectors from OUTSIDE the code under test.
//
// The expected values are properties of SHA-256, not of hashToken, and all
// four were computed on this box with `printf '%s' <input> | sha256sum` — note
// the printf, because a trailing newline changes the digest and a test that
// hashed a newline-terminated string would fail for the wrong reason.
//
// THE FOURTH VECTOR IS A SHARED PIN, NOT A FOURTH OPINION. Its input and digest
// are asserted verbatim by TestHashToken in internal/auth/pairing_test.go, which
// asserts them against auth.HashToken. internal/store may not import
// internal/auth and internal/auth may not import internal/store, so neither can
// call the other; the shared literal is the strongest pin the dependency rule
// allows. If either implementation starts hashing twice, or otherwise diverges,
// the test on that side goes red. docs/research/token-hash-parity.md records
// the invariant and what remains unproven.
//
// WHAT THIS DOES NOT DO: it does not prove hashToken(x) == auth.HashToken(x) for
// a minted token. A minted token is random, so no test can hold its digest, and
// internal/store may not import internal/auth to compare. The first two vectors
// are the same literals internal/auth's TestHashToken publishes, the fourth is
// the token-shaped literal both files share, and the third pins a token-shaped
// input unique to this file. That is the bound this test can honestly give.
func TestHashShapeIsSHA256Hex(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		// Token-shaped on purpose: the claim hashes a lever_dev_-prefixed string,
		// and pinning the algorithm on a string that looks like one is the point.
		{
			"lever_dev_QFq3Zm1nJ0kR8vTgLwYcXb7pSdAeUf2hNiO6jKtMxyz01",
			"7ac11e8bfc2815d281b37ba46988d7e23fa5a9cf65ce81b92f9889e7362c4f3a",
		},
		// The shared parity vector: identical input and digest in TestHashToken in
		// internal/auth/pairing_test.go. Do not edit one side of this pair alone.
		{
			"lever_dev_ParityVector00000000000000000000000000000000000000",
			"b3bf065e16ad58d2d16f93d90c30a97810adfb2ba578489e62a7bf69d7ec9780",
		},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			if got := hashToken(tc.input); got != tc.want {
				t.Errorf("hashToken(%q) = %q, want the published SHA-256 vector %q", tc.input, got, tc.want)
			}
		})
	}
}

// TestMintedTokenShape pins what mintDeviceToken returns: the prefix lever uses
// to make a leaked token self-identifying, and enough entropy behind it that two
// mints do not collide.
func TestMintedTokenShape(t *testing.T) {
	const wantBodyLen = 43 // 32 bytes base64url without padding

	seen := make(map[string]struct{}, 64)
	for range 64 {
		token, err := mintDeviceToken()
		if err != nil {
			t.Fatalf("mintDeviceToken() returned an error: %v", err)
		}
		if !strings.HasPrefix(token, deviceTokenPrefix) {
			t.Fatalf("mintDeviceToken() = %q, want it to start with %q", token, deviceTokenPrefix)
		}
		if body := strings.TrimPrefix(token, deviceTokenPrefix); len(body) != wantBodyLen {
			t.Fatalf("token body is %d characters, want %d (32 bytes base64url, unpadded)", len(body), wantBodyLen)
		}
		if _, dup := seen[token]; dup {
			t.Fatalf("mintDeviceToken() returned %q twice in 64 mints; the entropy is not doing its job", token)
		}
		seen[token] = struct{}{}
	}
}
