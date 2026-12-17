package store

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The pairing seam's own surface: what a *PG exposes, and the shape of what it
// exposes. This file keeps the two questions that are about the TYPE rather than
// about any one statement — the zero value's ErrDisabled behaviour, and the
// method-signature pin — plus funcBody, the source-reading helper store_test.go
// borrows.
//
// WHY THIS FILE IS ONE OF FOUR NOW. It was 808 lines when store_pairing_sweep_test.go
// was added, past AGENTS.md's 600-line tripwire ("a file you are about to grow is
// split in the same commit that grows it"), and the sweep's header recorded the
// split as deferred rather than taken. This is that split: the claim's sentinels,
// classifier and claimSQL moved to store_pairing_claim_test.go; the device row's
// INSERT, scoped lookup, default scope and last_used_at stamp moved to
// store_device_lookup_test.go; the token hash and the minted token moved to
// store_pairing_token_test.go. Nothing was added, removed, renamed or weakened —
// every func Test that was here is in one of those four files, bodies and doc
// comments byte for byte.
//
// The tests in these files need no database. The ones that do live in
// store_pairing_integration_test.go and store_pairing_device_integration_test.go
// behind the `integration` build tag.
//
// None of these files imports internal/auth, and none may: internal/store imports
// nothing of ours except internal/config (ARCHITECTURE.md's dependency rule), so a
// test file here that named auth.HashToken would create the very import edge the
// production code is forbidden to have.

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

	if err := p.InsertPairingCode(ctx, "", "hash", "device", defaultDeviceScope, time.Now()); !errors.Is(err, ErrDisabled) {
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
//
// It is now FOUR strings deep rather than three, since the scope card appended
// scope to InsertPairingCode, which makes the blind spot above wider and not
// narrower: four strings means four more pairings reflect cannot tell apart.
func TestPairingStoreMethodShapesArePinned(t *testing.T) {
	var p PG
	got := reflect.TypeOf(p.InsertPairingCode)
	want := reflect.TypeOf(func(context.Context, string, string, string, string, time.Time) error {
		return nil
	})
	if got != want {
		t.Fatalf("InsertPairingCode has type %v, want "+
			"func(context.Context, string, string, string, string, time.Time) error", got)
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
	//
	// FOUR strings, not three, and the fourth is the reason: auth.Device.UserID is
	// devices.user_id of the authenticating device's own row, read in this one
	// statement so that no handler can reach an owner from a path, a body or a
	// header. It is the value an owner-scoped route scopes itself by, so its
	// POSITION is part of the contract too — reflect cannot see names, and a
	// four-string return with the owner in the third slot compiles cleanly and
	// silently hands every request someone else's scope.
	if scoped := reflect.TypeOf(p.DeviceScopeByTokenHash); scoped != wantStringStringStringStringError {
		t.Errorf("DeviceScopeByTokenHash has type %v, want %v", scoped, wantStringStringStringStringError)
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

	// The scoped lookup's shape: FOUR strings and an error. The third is the scope
	// the verifier needs next to the id, the fourth is the device's OWNER
	// (auth.Device.UserID, read out of the same row in the same statement), and
	// widening DeviceByTokenHash's two-string return would drag an auth type into
	// this package instead.
	wantStringStringStringStringError = reflect.TypeOf(func(context.Context, string) (string, string, string, string, error) {
		return "", "", "", "", nil
	})

	// The sweep's shape, which is DeleteExpiredSessions' exactly: the `now` is
	// accepted and discarded (the statement uses the database's clock) and the
	// count is the report cmd/lever's sweeper logs.
	wantTimeToIntError = reflect.TypeOf(func(context.Context, time.Time) (int, error) { return 0, nil })
)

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
