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
// active-device lookups, revocation, and the owner column 0002 adds. Its twin,
// store_pairing_integration_test.go, covers minting and the claim and owns the
// helpers used here.
//
// The split follows the production files' own subjects rather than a line count:
// the claim transaction, and what happens to the device it creates — which is now
// two production files, store_pairing.go and store_device_lookup.go, since the
// device-lookup subject was split out. The tests stay in one file because they
// share the fixtures and the helpers above, and because the subject they cover —
// a claimed device being looked up, used, stamped and retired — is one subject
// whether the code for it lives in one file or two.

// TestDeviceByTokenHashFindsAnActiveDeviceThenFailsAfterRevoke pins the
// revoked_at IS NULL decision in the lookup: a revoked device must stop
// authenticating, and the row must survive for audit history.
func TestDeviceByTokenHashFindsAnActiveDeviceThenFailsAfterRevoke(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	codeHash := freshCodeHash(t, "revoke")
	if err := p.InsertPairingCode(ctx, "", codeHash, "lost-laptop", defaultDeviceScope, time.Now().Add(time.Hour)); err != nil {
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

	if err := p.InsertPairingCode(ctx, "", codeHash, "secret-check", "lever:device", time.Now().Add(time.Hour)); err != nil {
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
	if err := p.InsertPairingCode(ctx, "", codeHash, "unowned-device", "lever:device", time.Now().Add(time.Hour)); err != nil {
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

	// A real owner, seeded with a raw INSERT rather than through
	// auth.UserService.Provision (which `users` now has, over store.UpsertUser):
	// this test proves the PAIRING store's owner plumbing in isolation, so the
	// user row is fixture material, and the full service-to-device chain is
	// crossed by cmd/lever's devices_test.go
	// (TestUserIDRoundTripsThroughEverySeamToTheDeviceRow).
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
	if err := p.InsertPairingCode(ctx, userID, ownedHash, "owned-device", "lever:device", time.Now().Add(time.Hour)); err != nil {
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
// names, so TestPairingStoreMethodShapesArePinned cannot distinguish (userID, codeHash)
// from (codeHash, userID) — four strings now rather than three, and a reordering
// compiles cleanly. Here it cannot: a swapped pair puts a code hash into the user_id
// column, the foreign key rejects it, and the insert or the claim fails loudly.
//
// The SCOPE assertion below is the same proof extended to the fifth argument, and
// it is the only thing bounding the reorder hazard the mint signature carries: a
// userID<->scope swap is undetectable exactly when the scope is "", and "" is the
// value most callers pass. Passing a NON-empty scope here is what makes the
// assertion falsifiable.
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

	// userID FIRST, exactly as the signature reads, and scope before expiresAt. The
	// scope is the second vocabulary member rather than the default so that landing
	// in the wrong column — or in no column at all — is visible.
	if err := p.InsertPairingCode(ctx, userID, codeHash, "order-proof", "lever:sync",
		time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode(ctx, userID, codeHash, ..., \"lever:sync\", ...) returned an error: %v", err)
	}

	// The code hash landed in code_hash, not in user_id or device_name.
	var (
		gotHash  string
		gotOwner any
		gotName  string
		gotScope string
	)
	err := p.Pool().QueryRow(ctx,
		`SELECT code_hash, COALESCE(user_id, ''), device_name, scope FROM pairing_codes WHERE code_hash = $1`,
		codeHash).Scan(&gotHash, &gotOwner, &gotName, &gotScope)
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
	if gotScope != "lever:sync" {
		t.Errorf("pairing_codes.scope = %q, want %q; scope precedes expiresAt in the signature and "+
			"follows expires_at in the SQL columns, so a reorder would move it into another column", gotScope, "lever:sync")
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

// TestClaimedCodeScopeIsCopiedOntoTheDevice is the assertion the whole mint-to-claim
// path was missing: no test in the tree read devices.scope after a claim, so the
// scope the claim writes could have been the constant all along and nothing would
// have reddened.
//
// It mints with a NON-default scope, claims, and reads devices.scope back. The
// value is lever:sync rather than the default precisely so the assertion cannot
// pass on a claim that still binds defaultDeviceScope — which is what the code
// looked like before this card.
func TestClaimedCodeScopeIsCopiedOntoTheDevice(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	const mintedScope = "lever:sync"
	codeHash := freshCodeHash(t, "scope-copy")
	if err := p.InsertPairingCode(ctx, "", codeHash, "sync-laptop", mintedScope, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() returned an error: %v", err)
	}
	deviceID, _, err := p.ClaimPairingCode(ctx, codeHash)
	if err != nil {
		t.Fatalf("ClaimPairingCode() returned an error: %v", err)
	}

	got, ok := scalarText(t, p, `SELECT scope FROM devices WHERE id = $1`, deviceID)
	if !ok {
		t.Fatal("the claim created no devices row")
	}
	if got != mintedScope {
		t.Errorf("devices.scope = %q, want %q: the claim COPIES the code's own scope rather than "+
			"generating one, so a claim still binding defaultDeviceScope fails here", got, mintedScope)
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
	if err := p.InsertPairingCode(ctx, "", codeHash, "first", "lever:device", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("the first InsertPairingCode() returned an error: %v", err)
	}
	if err := p.InsertPairingCode(ctx, "", codeHash, "second", "lever:device", time.Now().Add(time.Hour)); err == nil {
		t.Fatal("inserting the same code hash twice returned nil, want a unique-violation error")
	}
}

// TestDeviceLookupStampsLastUsedAtOncePerWindow is the writer's proof: the auth
// path stamps last_used_at, and the throttle's WHERE clause stops it moving on
// the second call. Step 4 is the assertion the whole design rests on — a lookup
// that runs on every authenticated request must write on the first and nothing at
// all thereafter, because research F6 measured an indexed unthrottled touch there
// at 5.9x the throughput cost of a lookup alone (4 988 -> 841 ops/s) and the same
// indexed touch, throttled, at 2.4x (2 008 ops/s). What ships is throttled and
// UNINDEXED, a shape F6 never measured; see 0003_devices_last_used_at.sql.
//
// WHICH LOOKUP THESE STEPS CALL, and why it is the scoped one. The stamp lives on
// DeviceScopeByTokenHash and nowhere else — DeviceByTokenHash does not stamp at
// all — and DeviceScopeByTokenHash is the method every authenticated request
// runs: auth's PairingService.VerifyDeviceToken delegates to
// VerifyDeviceTokenWithScope, which calls it, and RequireDeviceToken invokes that
// on every request. So calling IT here is what makes these steps prove the
// property the file's own subject is about — that a live authenticated request
// gets stamped — and not merely that a touch statement works.
//
// The unit-level half is pinned by TestScopedLookupIsTheOneSiteThatStampsLastUsedAt
// in store_pairing_test.go, which reads the package's sources and pins both
// halves: the scoped lookup stamps, the unscoped one does not, and there is
// exactly one call site. What only this file can give is the same property
// against a real PostgreSQL — the stamp is now(), it lands, and the throttle holds
// it — rather than against the text of a statement.
//
// Step 5 needs a DIRECT touchLastUsed call on a row aged out of the throttle
// window, rather than a third lookup: the revoked lookup returns before the
// touch runs, and a stamp left inside the window is excluded by the DEBOUNCE
// whatever revoked_at says. Only an aged-out revoked row leaves
// `revoked_at IS NULL` as the thing excluding it.
//
// The window has to outlast this test for step 4 to mean anything, and
// lastUsedThrottle is a minute against a test that runs in milliseconds. That is
// also why the constant is NOT shortened here: a shorter window would prove a
// different constant than the one that ships. TestLastUsedThrottleWindowIsAWindow
// bounds the window's other edge instead.
func TestDeviceLookupStampsLastUsedAtOncePerWindow(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	codeHash := freshCodeHash(t, "last-used")
	if err := p.InsertPairingCode(ctx, "", codeHash, "throttled-laptop", "lever:device", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() returned an error: %v", err)
	}
	deviceID, token, err := p.ClaimPairingCode(ctx, codeHash)
	if err != nil {
		t.Fatalf("ClaimPairingCode() returned an error: %v", err)
	}

	// Step 2: the column is NULL before any lookup. Claiming creates the row and
	// writes no stamp, so a device that has never authenticated reads null — which
	// is why this assertion is repeated here rather than left in the file that
	// added the column.
	if stamp := lastUsedAt(t, p, deviceID); stamp != nil {
		t.Errorf("a device that has never authenticated has last_used_at = %v, want NULL", stamp)
	}

	// Step 3: the lookup the auth path actually runs, and the stamp is its.
	// DeviceScopeByTokenHash stamps last_used_at; DeviceByTokenHash does not, so
	// calling the scoped one is what lets `first == nil` below mean what it says:
	// step 2 proved this column is NULL, so a stamp after this call can only have
	// come from here. The scope is still the third string and the FOURTH is the
	// device's owner id — both are discarded here, because the assertion is about
	// the row, not about what the lookup reads out of it.
	gotID, gotName, _, _, err := p.DeviceScopeByTokenHash(ctx, hashToken(token))
	if err != nil {
		t.Fatalf("DeviceScopeByTokenHash() on an active device returned an error: %v", err)
	}
	if gotID != deviceID || gotName != "throttled-laptop" {
		t.Fatalf("DeviceScopeByTokenHash() = (%q, %q), want (%q, %q)", gotID, gotName, deviceID, "throttled-laptop")
	}
	first := lastUsedAt(t, p, deviceID)
	if first == nil {
		t.Fatal("DeviceScopeByTokenHash() succeeded but left last_used_at NULL; the auth path never stamps it")
	}
	// The stamp comes from now(), the DATABASE clock, not from a Go time.Time: it
	// must land near the clock this process sees, which also rules out a zero or
	// a nonsense value.
	if drift := time.Since(*first); drift < -5*time.Second || drift > time.Minute {
		t.Errorf("last_used_at = %v, which is %v from this process's clock; the stamp is not now()",
			first, drift)
	}

	// Step 4: the throttle. An immediate second lookup must leave the IDENTICAL
	// timestamp — not merely one within a tolerance, because the row was excluded
	// by the WHERE clause rather than rewritten to the same value. The second call
	// is the same scoped lookup for the same reason as the first: the touch hangs
	// off DeviceScopeByTokenHash, so that is the lookup whose second call exercises
	// the throttle on the path that ships.
	if _, _, _, _, err := p.DeviceScopeByTokenHash(ctx, hashToken(token)); err != nil {
		t.Fatalf("the second DeviceScopeByTokenHash() returned an error: %v", err)
	}
	second := lastUsedAt(t, p, deviceID)
	if !second.Equal(*first) {
		t.Errorf("an immediate second lookup moved last_used_at from %v to %v; the throttle's WHERE "+
			"clause is not excluding the row, so every authenticated request writes", first, second)
	}

	// Step 5: a revoked device stops authenticating AND cannot advance its own
	// stamp — and those are two separate assertions, because only one of them can
	// see `revoked_at IS NULL` in the touch's WHERE clause.
	//
	// The lookup assertion below cannot see it: the lookup the touch hangs off —
	// DeviceScopeByTokenHash, which stamps, and DeviceByTokenHash, which does not —
	// returns as soon as its Scan fails, because a revoked row matches no
	// active-device lookup, so the touch at the fail-open call site is never reached
	// for a revoked token, and comparing the stamp afterwards only re-reads a value
	// nothing had the chance to move. Worse, that comparison passes on the REAL
	// code for a reason that has nothing to do with the predicate — step 4's lookup
	// left the stamp inside the throttle window, so the debounce excludes the row
	// whatever revoked_at says. Two exclusions, one assertion.
	//
	// So the predicate is reached by calling touchLastUsed DIRECTLY, on a row whose
	// stamp is aged out of the window, which leaves revoked_at IS NULL as the ONLY
	// thing excluding it. Aged rather than fresh on purpose: the fresh case is
	// vacuous, and this is the case the predicate exists for.
	if err := p.RevokeDevice(ctx, deviceID); err != nil {
		t.Fatalf("RevokeDevice() returned an error: %v", err)
	}
	if _, _, err := p.DeviceByTokenHash(ctx, hashToken(token)); err == nil {
		t.Error("DeviceByTokenHash() still returns a revoked device; its token would keep working")
	}

	// The device is now revoked, and its stamp is aged OUT of the throttle window:
	// a revoked device is exactly the row the touch must not write, and leaving it
	// inside the window would let the debounce exclude the row for a reason that
	// has nothing to do with revoked_at.
	aged := second.Add(-2 * lastUsedThrottle)
	if _, err := p.Pool().Exec(ctx, `UPDATE devices SET last_used_at = $1 WHERE id = $2`, aged, deviceID); err != nil {
		t.Fatalf("aging the revoked device's stamp out of the throttle window: %v", err)
	}
	if err := p.touchLastUsed(ctx, deviceID); err != nil {
		t.Fatalf("touchLastUsed() on a revoked device returned an error: %v", err)
	}
	if after := lastUsedAt(t, p, deviceID); !after.Equal(aged) {
		t.Errorf("the touch advanced a revoked device's last_used_at from %v to %v; the row was old "+
			"enough for the throttle to admit it, so revoked_at IS NULL is not excluding it", aged, after)
	}

	// Step 6: the row survives, so audit history outlives the machine.
	var exists bool
	err = p.Pool().QueryRow(ctx, `SELECT TRUE FROM devices WHERE id = $1`, deviceID).Scan(&exists)
	if err != nil {
		t.Errorf("the revoked device's row is gone: %v", err)
	}
}

// lastUsedAt reads devices.last_used_at, returning nil for SQL NULL. It is a test
// helper, not a store method: the store has no reason to expose a raw SELECT, and
// nothing in production reads this column back (no decision branches on it, and
// pgx's Exec discards result rows anyway).
func lastUsedAt(t *testing.T, p *PG, deviceID string) *time.Time {
	t.Helper()

	var stamp *time.Time
	err := p.Pool().QueryRow(t.Context(), `SELECT last_used_at FROM devices WHERE id = $1`, deviceID).Scan(&stamp)
	if err != nil {
		t.Fatalf("reading devices.last_used_at for %s: %v", deviceID, err)
	}
	return stamp
}

// TestClaimedCodeIsNamedAfterItsMint checks the device inherits the name the
// trusted caller supplied at mint time. The claim path has no other way to
// receive a name, and a presented code cannot carry one.
func TestClaimedCodeIsNamedAfterItsMint(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	codeHash := freshCodeHash(t, "naming")
	if err := p.InsertPairingCode(ctx, "", codeHash, "daniels-work-laptop", "lever:device", time.Now().Add(time.Hour)); err != nil {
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

// TestDeviceLookupFailsOpenWhenTheTouchFails pins Decision 5 — a touch failure
// FAILS OPEN — from the other side, against a real database.
//
// TestTouchLastUsedReportsAFailureRatherThanSwallowingIt below pins the half
// that makes this possible: the touch REPORTS a failure instead of swallowing
// it. Without that half there would be no error at this call site to log, and
// the fail-open would be unfalsifiable. With it, a broken stamp must cost a Warn
// and nothing else.
//
// The brokenness is created by renaming last_used_at away, which is what makes
// the touch fail while the lookup still succeeds: deviceSQLScope selects id, name
// and scope, and last_used_at is none of them, so the column's absence cannot
// reach it. That is the point — the two halves are independent, and the assertion
// is that a failure in the visibility half does not reach the credential half.
// The same holds on the unscoped lookup's deviceSQLName, which selects only id
// and name; either way the stamp is not in the projection.
//
// WHAT THIS WOULD MISS: nothing here pins the log record. internal/store has no
// capture-logger helper, and p.logger is an unexported field reached only
// through Open's argument, so asserting the Warn — let alone that it carries no
// token or token hash — would mean a production seam this file does not own.
// The err == nil assertion is the inverse-mutant kill: propagate the touch's
// error out of the method that owns the touch's call site — DeviceScopeByTokenHash
// now — and this test fails. The log half of Decision 5 rests on the call site
// reading as written.
func TestDeviceLookupFailsOpenWhenTheTouchFails(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	codeHash := freshCodeHash(t, "fail-open")
	if err := p.InsertPairingCode(ctx, "", codeHash, "fail-open-laptop", "lever:device", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() returned an error: %v", err)
	}
	deviceID, token, err := p.ClaimPairingCode(ctx, codeHash)
	if err != nil {
		t.Fatalf("ClaimPairingCode() returned an error: %v", err)
	}
	tokenHash := hashToken(token)

	// Break the stamp: every touch now errors with "column last_used_at does not
	// exist", while the lookup keeps working.
	renameColumn(t, p, "last_used_at", "last_used_at_gone")

	// Sanity, so the assertion below cannot pass vacuously: with the column gone,
	// the touch really is failing rather than quietly succeeding.
	if err := p.touchLastUsed(ctx, deviceID); err == nil {
		t.Fatal("touchLastUsed() succeeded with last_used_at renamed away, so this test would be " +
			"asserting the fail-open against a touch that never failed")
	}

	gotID, gotName, err := p.DeviceByTokenHash(ctx, tokenHash)
	if err != nil {
		t.Errorf("DeviceByTokenHash() on an active device returned %v; a visibility column that "+
			"cannot be stamped must not be able to break authentication (Decision 5)", err)
	}
	if gotID != deviceID || gotName != "fail-open-laptop" {
		t.Errorf("DeviceByTokenHash() = (%q, %q), want (%q, %q): a failed touch changed the "+
			"answer rather than only the log", gotID, gotName, deviceID, "fail-open-laptop")
	}
}

// TestTouchLastUsedReportsAFailureRatherThanSwallowingIt is the M15 kill, and it
// needs no database surgery: a cancelled context makes the touch fail without
// touching the schema.
//
// It lives in the INTEGRATION file rather than beside the rest of the unit tests
// because openLivePG skips without LEVER_DATABASE_URL and applies the migrations
// this package's tests all assume; the zero-value PG that store_pairing_test.go
// builds would answer ErrDisabled from a nil pool and prove nothing about the
// Exec's error path.
//
// WHY A RETURNED ERROR MATTERS WHEN THE CALLER DISCARDS IT: the lookup that owns
// the touch's call site — DeviceScopeByTokenHash — logs the touch's error and
// carries on, so a swallowed error is not merely a lost return value: it is the
// difference between a Warn on every authenticated request and a stamp that is
// broken forever in silence.
func TestTouchLastUsedReportsAFailureRatherThanSwallowingIt(t *testing.T) {
	p := openLivePG(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if err := p.touchLastUsed(ctx, "some-device"); err == nil {
		t.Error("touchLastUsed() on a cancelled context returned nil: the caller's fail-open log " +
			"would never fire, and a permanently broken stamp would be silent instead of a Warn on " +
			"every authenticated request")
	}
}

// renameColumn renames one column of devices, and renames it back at the end of
// the test. It exists for tests that need the touch to fail against a real
// database: a missing column fails the touch while leaving the id-and-name
// lookup intact.
//
// It runs on a private per-test schema, so a test that fails mid-way cannot
// leave a shared database without the column; the restore is belt and braces.
func renameColumn(t *testing.T, p *PG, from, to string) {
	t.Helper()

	// Each rename carries its OWN context with its own deadline. In particular the
	// restoring one must NOT ride t.Context(): by the time t.Cleanup runs, the test's
	// context is already cancelled, and a statement issued under it fails with
	// "context canceled" — which would leave the column renamed away behind the
	// test that renamed it. The background context is what freshTestSchema's own
	// schema drop uses, for the same reason.
	exec := func(column, target string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, err := p.Pool().Exec(ctx, "ALTER TABLE devices RENAME COLUMN "+column+" TO "+target)
		return err
	}

	if err := exec(from, to); err != nil {
		t.Fatalf("renaming devices.%s to %s: %v", from, to, err)
	}
	t.Cleanup(func() {
		if err := exec(to, from); err != nil {
			t.Errorf("restoring devices.%s to %s: %v", to, from, err)
		}
	})
}
