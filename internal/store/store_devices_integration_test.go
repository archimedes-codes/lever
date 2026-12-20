//go:build integration

package store

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The device self-read, against a real PostgreSQL: what a freshly claimed
// device reads back, what happens after revocation, and what an unknown id
// reports. Its twin is store_devices_test.go, which covers the same method
// with no database.
//
// The `integration` build tag AND the skip-without-LEVER_DATABASE_URL come
// from openLivePG, not from this file — see its doc comment for why the private
// schema and the migrations-first ordering are load-bearing. The claim
// fixtures (freshCodeHash, InsertPairingCode, ClaimPairingCode) are built the
// same way the pairing integration tests build them: through the real claim
// path, never by seeding tables.
//
// This file does not import internal/auth, and must not: the rule store_pairing_integration_test.go
// records for the other integration files is package-wide. That *PG satisfies
// auth.DeviceReader structurally is proved from the auth side, not from here.

// claimTestDevice runs the real mint-then-claim path and returns the new
// device's id and PLAINTEXT token, so a read below is about a device that
// exists exactly as a claimed one does.
func claimTestDevice(t *testing.T, p *PG, prefix, deviceName string) (deviceID, token string) {
	t.Helper()

	codeHash := freshCodeHash(t, prefix)
	// `"lever:device"` is the scope literal rather than defaultDeviceScope, which
	// store_pairing.go declares in the same package: this package may not import
	// internal/auth — the rule this file's header records — so a value that exists
	// there as auth.ScopeDevice has to be spelled out here. Stated once, at the
	// first of the integration call sites, rather than repeated at each of them;
	// the remaining fifteen just carry the same literal.
	if err := p.InsertPairingCode(t.Context(), "", codeHash, deviceName, "lever:device",
		time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() returned an error: %v", err)
	}
	deviceID, token, err := p.ClaimPairingCode(t.Context(), codeHash)
	if err != nil {
		t.Fatalf("ClaimPairingCode() returned an error: %v", err)
	}
	return deviceID, token
}

// TestCurrentDeviceReadsBackAFreshlyClaimedDevice is the headline: a claimed
// device reads its own row back — the name it was claimed with, a real pairing
// date, no revocation stamp, and a NULL last-seen stamp.
//
// The nil lastUsedAt is the assertion that proves 0003's "no DEFAULT now()"
// decision actually shipped: the migration adds the column with no default, so
// a device that has never been touched reads NULL. A `DEFAULT now()` would
// stamp every existing device as just-seen, and this test would fail on a
// freshly claimed device with a non-nil lastUsedAt.
func TestCurrentDeviceReadsBackAFreshlyClaimedDevice(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	deviceID, _ := claimTestDevice(t, p, "current-read", "self-read-laptop")

	name, createdAt, revokedAt, lastUsedAt, err := p.CurrentDevice(ctx, deviceID)
	if err != nil {
		t.Fatalf("CurrentDevice() for a freshly claimed device returned an error: %v", err)
	}
	if name != "self-read-laptop" {
		t.Errorf("name = %q, want the name the code was claimed with", name)
	}
	if createdAt.IsZero() {
		t.Error("createdAt is the zero time; created_at is NOT NULL DEFAULT now(), so a claimed " +
			"device must carry a real pairing date")
	}
	if revokedAt != nil {
		t.Errorf("revokedAt = %v, want nil: a freshly claimed device is active", revokedAt)
	}
	if lastUsedAt != nil {
		t.Errorf("lastUsedAt = %v, want nil: 0003 adds the column with no DEFAULT, so a device "+
			"never touched reads NULL — a non-nil value here means a `DEFAULT now()` shipped", lastUsedAt)
	}
}

// TestCurrentDeviceAfterRevokeFailsButTheRowSurvives pins the two halves of the
// revoked story: the self-read filters revoked_at IS NULL, so a revoked device
// reads as no row — and the row itself is kept, so audit history survives a
// lost machine (the same soft-revoke decision TestDeviceByTokenHashFindsAnActiveDeviceThenFailsAfterRevoke
// pins from the auth side).
//
// The no-row error is pgx.ErrNoRows reached through a wrap, matched with
// errors.Is rather than == because pgx.ErrNoRows is a proxy error.
func TestCurrentDeviceAfterRevokeFailsButTheRowSurvives(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	deviceID, _ := claimTestDevice(t, p, "current-revoke", "revoked-self-reader")

	if err := p.RevokeDevice(ctx, deviceID); err != nil {
		t.Fatalf("RevokeDevice() returned an error: %v", err)
	}

	_, _, _, _, err := p.CurrentDevice(ctx, deviceID)
	if err == nil {
		t.Fatal("CurrentDevice() returned a revoked device; its row must not be readable through " +
			"the self-read")
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("CurrentDevice() after revoke err = %v, want an error wrapping pgx.ErrNoRows "+
			"(matched with errors.Is, never ==: pgx.ErrNoRows is a proxy error)", err)
	}

	// The row survives the revoke. This is the pattern
	// TestDeviceByTokenHashFindsAnActiveDeviceThenFailsAfterRevoke uses: a bare
	// SELECT TRUE that fails only if the row is gone.
	var exists bool
	if scanErr := p.Pool().QueryRow(ctx, `SELECT TRUE FROM devices WHERE id = $1`, deviceID).Scan(&exists); scanErr != nil {
		t.Errorf("the revoked device's row is gone; revocation must stamp, not delete: %v", scanErr)
	}
}

// TestCurrentDeviceOfAnUnknownIDFails: an id that never existed reads as no
// row, reported the same way as a revoked one — pgx.ErrNoRows through a wrap.
// The two are deliberately not distinguished: for a self-scoped read, "you are
// not here" and "your token is dead" are the same answer to the caller.
func TestCurrentDeviceOfAnUnknownIDFails(t *testing.T) {
	p := openLivePG(t)

	_, _, _, _, err := p.CurrentDevice(t.Context(), "no-such-device-id")
	if err == nil {
		t.Fatal("CurrentDevice() on an unknown id returned nil, want an error")
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("CurrentDevice() on an unknown id err = %v, want an error wrapping pgx.ErrNoRows", err)
	}
}

// TestCurrentDeviceProjectionCarriesNoCredential is the belt-and-braces half of
// the SQL-shape test in store_devices_test.go. That test pins the QUERY TEXT;
// this one checks the RETURNED VALUES against the stored credential, in the
// spirit of TestNoPlaintextCodeOrTokenIsStored: no field the read hands back
// may equal the row's token_hash, and none may contain the plaintext token the
// claim returned. A future edit that widens the projection and mis-binds a
// column into one of these fields fails here even if the SQL text somehow
// still looks clean.
func TestCurrentDeviceProjectionCarriesNoCredential(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	deviceID, token := claimTestDevice(t, p, "current-no-secret", "no-credential-readback")

	storedHash, ok := scalarText(t, p, `SELECT token_hash FROM devices WHERE id = $1`, deviceID)
	if !ok {
		t.Fatal("the claim created no devices row")
	}

	name, createdAt, revokedAt, lastUsedAt, err := p.CurrentDevice(ctx, deviceID)
	if err != nil {
		t.Fatalf("CurrentDevice() returned an error: %v", err)
	}

	// The plaintext token and its stored hash must not appear in the one
	// free-text field the read returns. The three temporal fields cannot carry a
	// credential by type, but their zero-ness is asserted in
	// TestCurrentDeviceReadsBackAFreshlyClaimedDevice, so what is left to pin
	// here is the text field against both spellings of the secret.
	if name == storedHash {
		t.Errorf("CurrentDevice() returned the row's token_hash as the device name; the projection " +
			"must not reach a credential column")
	}
	if name == token {
		t.Errorf("CurrentDevice() returned the PLAINTEXT token as the device name")
	}
	// And the temporal fields are times, not re-bound credentials: createdAt is
	// populated, and the two pointers are exactly what a fresh device holds.
	if createdAt.IsZero() {
		t.Error("createdAt is the zero time; the projection mis-bound a column")
	}
	if revokedAt != nil {
		t.Errorf("revokedAt = %v on a freshly claimed device; the projection mis-bound a column", revokedAt)
	}
	if lastUsedAt != nil {
		t.Errorf("lastUsedAt = %v on a freshly claimed device; the projection mis-bound a column "+
			"(or a `DEFAULT now()` shipped with 0003)", lastUsedAt)
	}
}
