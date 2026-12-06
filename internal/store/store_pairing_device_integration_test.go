//go:build integration

package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// The device half of the pairing persistence, against a real PostgreSQL: the
// active-device lookup, revocation, and the owner column 0002 adds. Its twin,
// store_pairing_integration_test.go, covers minting and the claim and owns the
// helpers used here.
//
// The split follows the production file's own two subjects rather than a line
// count: the claim transaction, and what happens to the device it creates.

// TestDeviceByTokenHashFindsAnActiveDeviceThenFailsAfterRevoke pins the
// revoked_at IS NULL decision in the lookup: a revoked device must stop
// authenticating, and the row must survive for audit history.
func TestDeviceByTokenHashFindsAnActiveDeviceThenFailsAfterRevoke(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	codeHash := freshCodeHash(t, "revoke")
	if err := p.InsertPairingCode(ctx, "", codeHash, "lost-laptop", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() returned an error: %v", err)
	}
	deviceID, token, err := p.ClaimPairingCode(ctx, codeHash)
	if err != nil {
		t.Fatalf("ClaimPairingCode() returned an error: %v", err)
	}

	if _, _, err := p.DeviceByTokenHash(ctx, hashToken(token)); err != nil {
		t.Fatalf("DeviceByTokenHash() before revoking returned an error: %v", err)
	}

	if err := p.RevokeDevice(ctx, deviceID); err != nil {
		t.Fatalf("RevokeDevice() returned an error: %v", err)
	}
	if _, _, err := p.DeviceByTokenHash(ctx, hashToken(token)); err == nil {
		t.Error("DeviceByTokenHash() still returns a revoked device; its token would keep working")
	}

	// The row is kept, so audit history survives a lost machine.
	var exists bool
	err = p.Pool().QueryRow(ctx, `SELECT TRUE FROM devices WHERE id = $1`, deviceID).Scan(&exists)
	if err != nil {
		t.Errorf("RevokeDevice() deleted the row instead of stamping it: %v", err)
	}
}

// TestNoPlaintextCodeOrTokenIsStored is the done-when on secrets. pairing_codes
// receives only code_hash and devices only token_hash; this asserts it against
// the stored rows rather than against the SQL text.
func TestNoPlaintextCodeOrTokenIsStored(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	// A known plaintext, so "not equal to the plaintext" is a real assertion.
	const plaintext = "lever_pair_thisIsAVeryKnownPlaintextCodeDoNotStoreIt0"
	codeHash := hashToken(plaintext)

	if err := p.InsertPairingCode(ctx, "", codeHash, "secret-check", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() returned an error: %v", err)
	}

	storedCode, ok := scalarText(t, p, `SELECT code_hash FROM pairing_codes WHERE code_hash = $1`, codeHash)
	if !ok {
		t.Fatal("InsertPairingCode() stored no row")
	}
	if storedCode == plaintext {
		t.Error("pairing_codes holds the PLAINTEXT code")
	}
	if !isLowercaseHex64(storedCode) {
		t.Errorf("pairing_codes.code_hash %q is not 64 chars of lowercase hex", storedCode)
	}

	deviceID, token, err := p.ClaimPairingCode(ctx, codeHash)
	if err != nil {
		t.Fatalf("ClaimPairingCode() returned an error: %v", err)
	}
	storedToken, ok := scalarText(t, p, `SELECT token_hash FROM devices WHERE id = $1`, deviceID)
	if !ok {
		t.Fatal("the claim created no devices row")
	}
	if storedToken == token {
		t.Error("devices holds the PLAINTEXT token")
	}
	if strings.Contains(storedToken, deviceTokenPrefix) {
		t.Error("devices.token_hash contains the token prefix, so it is not a hash")
	}
	if !isLowercaseHex64(storedToken) {
		t.Errorf("devices.token_hash %q is not 64 chars of lowercase hex", storedToken)
	}
}

// TestUserIDRoundTripsAsNullable proves R2's nullability decision is *usable*,
// not merely declared: "" round-trips as SQL NULL, and a real owner is copied
// from the code onto the device the claim creates.
func TestUserIDRoundTripsAsNullable(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	// "" -> NULL -> the device it creates is unowned.
	codeHash := freshCodeHash(t, "unowned")
	if err := p.InsertPairingCode(ctx, "", codeHash, "unowned-device", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() returned an error: %v", err)
	}
	deviceID, _, err := p.ClaimPairingCode(ctx, codeHash)
	if err != nil {
		t.Fatalf("ClaimPairingCode() returned an error: %v", err)
	}
	var owner any
	err = p.Pool().QueryRow(ctx, `SELECT user_id FROM devices WHERE id = $1`, deviceID).Scan(&owner)
	if err != nil {
		t.Fatalf("reading the device's user_id: %v", err)
	}
	if owner != nil {
		t.Errorf("an ownerless code produced a device owned by %v, want NULL", owner)
	}

	// A real owner, inserted directly because nothing in this card creates users
	// (signup and OIDC are out of scope per ADR 0001).
	const userID = "user-round-trip"
	if _, err := p.Pool().Exec(ctx,
		`INSERT INTO users (id, oidc_subject) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
		userID, "oidc-subject-round-trip"); err != nil {
		t.Fatalf("inserting the test user: %v", err)
	}
	t.Cleanup(func() {
		_, _ = p.Pool().Exec(context.WithoutCancel(ctx), `DELETE FROM users WHERE id = $1`, userID)
	})

	ownedHash := freshCodeHash(t, "owned")
	if err := p.InsertPairingCode(ctx, userID, ownedHash, "owned-device", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() with an owner returned an error: %v", err)
	}
	ownedID, _, err := p.ClaimPairingCode(ctx, ownedHash)
	if err != nil {
		t.Fatalf("ClaimPairingCode() of an owned code returned an error: %v", err)
	}
	var gotOwner string
	err = p.Pool().QueryRow(ctx, `SELECT user_id FROM devices WHERE id = $1`, ownedID).Scan(&gotOwner)
	if err != nil {
		t.Fatalf("reading the device's user_id: %v", err)
	}
	if gotOwner != userID {
		t.Errorf("the claim did not copy the owner onto the device: user_id = %q, want %q", gotOwner, userID)
	}
}

// TestInsertPairingCodeBindsUserIDFirst is the DATA-LEVEL proof of the parameter
// order, and the only test in the tree that can give it. reflect sees types, not
// names, so TestInsertPairingCodeSignature cannot distinguish (userID, codeHash)
// from (codeHash, userID) — all three are strings, and a reordering compiles
// cleanly. Here it cannot: a swapped pair puts a code hash into the user_id
// column, the foreign key rejects it, and the insert or the claim fails loudly.
func TestInsertPairingCodeBindsUserIDFirst(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	const userID = "user-order-proof"
	if _, err := p.Pool().Exec(ctx,
		`INSERT INTO users (id, oidc_subject) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
		userID, "oidc-subject-order-proof"); err != nil {
		t.Fatalf("inserting the test user: %v", err)
	}
	t.Cleanup(func() {
		_, _ = p.Pool().Exec(context.WithoutCancel(ctx), `DELETE FROM users WHERE id = $1`, userID)
	})

	const plaintext = "lever_pair_orderProofCodeWithEnoughLengthToBeReal00"
	codeHash := hashToken(plaintext)

	// userID FIRST, exactly as the signature reads.
	if err := p.InsertPairingCode(ctx, userID, codeHash, "order-proof", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode(ctx, userID, codeHash, ...) returned an error: %v", err)
	}

	// The code hash landed in code_hash, not in user_id or device_name.
	var (
		gotHash  string
		gotOwner any
		gotName  string
	)
	err := p.Pool().QueryRow(ctx,
		`SELECT code_hash, COALESCE(user_id, ''), device_name FROM pairing_codes WHERE code_hash = $1`,
		codeHash).Scan(&gotHash, &gotOwner, &gotName)
	if err != nil {
		t.Fatalf("the inserted row is not where code_hash says it should be: %v", err)
	}
	if gotHash != codeHash {
		t.Errorf("code_hash = %q, want %q", gotHash, codeHash)
	}
	if gotName != "order-proof" {
		t.Errorf("device_name = %q, want the name argument; a parameter swap would move this", gotName)
	}
	if gotOwner != userID {
		t.Errorf("pairing_codes.user_id = %v, want %q; userID is not in the slot it claims", gotOwner, userID)
	}

	// And the claim carries that owner onto the device.
	deviceID, _, err := p.ClaimPairingCode(ctx, codeHash)
	if err != nil {
		t.Fatalf("ClaimPairingCode() returned an error — a swapped userID/codeHash would fail the "+
			"user_id foreign key here: %v", err)
	}
	var deviceOwner string
	err = p.Pool().QueryRow(ctx, `SELECT user_id FROM devices WHERE id = $1`, deviceID).Scan(&deviceOwner)
	if err != nil {
		t.Fatalf("reading the device's user_id: %v", err)
	}
	if deviceOwner != userID {
		t.Errorf("device user_id = %q, want %q", deviceOwner, userID)
	}
}

// TestRevokeUnknownDeviceFails: a caller that believes it revoked something
// should find out, rather than being told a device that never existed was
// revoked.
func TestRevokeUnknownDeviceFails(t *testing.T) {
	p := openLivePG(t)

	err := p.RevokeDevice(t.Context(), "no-such-device-id")
	if err == nil {
		t.Fatal("RevokeDevice() on an unknown id returned nil, want an error")
	}
	if errors.Is(err, ErrDisabled) {
		t.Errorf("RevokeDevice() err = %v, want a real failure rather than ErrDisabled", err)
	}
}

// TestInsertDuplicateCodeHashFails: the same hash twice is a primary-key
// collision, and 256 bits means a collision is a bug rather than a race, so it
// is reported rather than silently ignored.
func TestInsertDuplicateCodeHashFails(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	codeHash := freshCodeHash(t, "duplicate")
	if err := p.InsertPairingCode(ctx, "", codeHash, "first", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("the first InsertPairingCode() returned an error: %v", err)
	}
	if err := p.InsertPairingCode(ctx, "", codeHash, "second", time.Now().Add(time.Hour)); err == nil {
		t.Fatal("inserting the same code hash twice returned nil, want a unique-violation error")
	}
}

// TestClaimedCodeIsNamedAfterItsMint checks the device inherits the name the
// trusted caller supplied at mint time. The claim path has no other way to
// receive a name, and a presented code cannot carry one.
func TestClaimedCodeIsNamedAfterItsMint(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	codeHash := freshCodeHash(t, "naming")
	if err := p.InsertPairingCode(ctx, "", codeHash, "daniels-work-laptop", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() returned an error: %v", err)
	}
	deviceID, _, err := p.ClaimPairingCode(ctx, codeHash)
	if err != nil {
		t.Fatalf("ClaimPairingCode() returned an error: %v", err)
	}

	got, ok := scalarText(t, p, `SELECT name FROM devices WHERE id = $1`, deviceID)
	if !ok {
		t.Fatal("the claim created no devices row")
	}
	if got != "daniels-work-laptop" {
		t.Errorf("device name = %q, want %q", got, "daniels-work-laptop")
	}
}
