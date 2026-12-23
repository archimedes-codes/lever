//go:build integration

package store

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"
)

// The notification-credentials store, against a real PostgreSQL: the CAS's
// zero-row result, the create-if-absent half, the ownership predicate at the
// row level, the delete's three arms, the cascade on user deletion, and the
// keyset walk. Its twin is store_notification_credentials_test.go, which covers
// the same methods with no database.
//
// openLivePG (store_pairing_integration_test.go) is reused rather than
// reimplemented, and it is what makes this file survivable: it skips without
// LEVER_DATABASE_URL, gives each test its OWN pool and its OWN private schema
// (lever_pairing_test), and applies the migrations FIRST. That last part is the
// reason this file can run at all — notification_credentials is 0012's table,
// so an unmigrated database fails every test here for a reason that has
// nothing to do with the store. The two-test-binary hazard its header
// documents (the migrations package's helper drops the public schema wholesale,
// and internal/store compiles to two test binaries sharing one
// LEVER_DATABASE_URL) is exactly why the private schema exists, and reusing the
// helper rather than opening a second one is what keeps this file from
// reintroducing it.
//
// The users fixtures are provisioned through UpsertUser, which is what
// store_users_integration_test.go does: notification_credentials.user_id is a
// foreign key with ON DELETE CASCADE, so a credential row can only exist for a
// tenant that does. Each test gets its own schema from openLivePG, so no
// cleanup of the users rows is needed — the schema goes.
//
// The sealed values below are deliberately NOT ciphertext: this package stores
// bytes and internal/notifycred decides what they are, so the store's tests may
// push anything JSON that jsonb will accept. That is the store's boundary, and
// the tests pin it rather than crossing it.
//
// JSONB NORMALISATION: PostgreSQL's jsonb type stores JSON in a normalised
// form — object keys are reordered and a space follows each colon. The store
// returns this normalised form as-is (it does NOT re-serialise in Go), which is
// correct for an opaque jsonb column. Tests therefore compare JSON
// SEMANTICALLY (via credJSONEqual) rather than byte-for-byte. The settings
// integration test (TestJSONBNormalisationIsTheDatabaseNotTheStore) pins the
// exact normalised bytes for its own document; this file pins semantic
// equality because the credential values are opaque and their exact byte
// representation is the database's business, not the store's.

const (
	// credentialA is one channel's sealed value for user A.
	credentialA = `{"url":"https://discord.example.com/api/webhooks/1/aaa"}`
	// credentialB is the same channel's sealed value for user B — a different
	// user must never see it.
	credentialB = `{"url":"https://slack.example.com/api/webhooks/2/bbb"}`
	// credentialC is a third value, for the keyset walk's ordering assertions.
	credentialC = `{"token":"tok-ccc","user":"usr-ccc"}`
)

// credJSON is the document as the store takes it: json.RawMessage is a []byte,
// so the tests push the literal rather than a decoded value. It exists so the
// call sites read as what they are and the type conversion is written once.
// It is named credJSON rather than jsonDoc because
// store_settings_integration_test.go already declares a jsonDoc in this
// package, and two test binaries sharing one package cannot declare the same
// helper twice.
func credJSON(raw string) json.RawMessage { return json.RawMessage(raw) }

// credJSONEqual asserts that two JSON documents are semantically equal. It
// exists because PostgreSQL's jsonb type NORMALISES the JSON it stores:
// object keys come back in the database's order (not the client's), and a
// space follows each colon. A byte-for-byte string comparison would fail
// against every correctly-stored row, so the tests compare parsed values
// instead. The production store does NOT re-serialise in Go — it returns
// PostgreSQL's normalisation as-is, which is the correct behaviour for an
// opaque jsonb column.
func credJSONEqual(t *testing.T, got, want json.RawMessage, what string) {
	t.Helper()
	var gotVal, wantVal interface{}
	if err := json.Unmarshal(got, &gotVal); err != nil {
		t.Fatalf("%s: got is not valid JSON: %v\nGot: %s", what, err, got)
	}
	if err := json.Unmarshal(want, &wantVal); err != nil {
		t.Fatalf("%s: want is not valid JSON: %v\nWant: %s", what, err, want)
	}
	if !reflect.DeepEqual(gotVal, wantVal) {
		t.Errorf("%s: got %s, want %s (semantic JSON equality)", what, got, want)
	}
}

// credTestUser provisions a user through the store's own writer and returns the
// id. The id is gen_random_uuid()::text, the house spelling, so a fixture
// mistake cannot stand in for a store mistake.
func credTestUser(t *testing.T, p *PG, issuer, subject string) string {
	t.Helper()
	user, err := p.UpsertUser(t.Context(), issuer, subject, nil, false)
	if err != nil {
		t.Fatalf("UpsertUser(%q, %q) returned an error: %v", issuer, subject, err)
	}
	return user.ID
}

// credWriteFixture adapts the old version-only test calls to the identity-aware
// API by reading the current row's id. It is a fixture helper, not a production
// fallback: malformed or missing ids are tested directly below.
func credWriteFixture(t *testing.T, p *PG, userID, channel string, expectedVersion int64, enabled bool, sealed json.RawMessage) (string, int64, time.Time, error) {
	t.Helper()
	if expectedVersion == 0 {
		return p.WriteNotificationCredential(t.Context(), userID, channel, "", 0, enabled, sealed)
	}
	row, found, err := p.ReadNotificationCredential(t.Context(), userID, channel)
	if err != nil {
		return "", 0, time.Time{}, err
	}
	instanceID := "123e4567-e89b-42d3-a456-426614174000"
	if found {
		instanceID = row.InstanceID
	}
	return p.WriteNotificationCredential(t.Context(), userID, channel, instanceID, expectedVersion, enabled, sealed)
}

func credDeleteFixture(t *testing.T, p *PG, userID, channel string, expectedVersion int64) (bool, error) {
	t.Helper()
	if expectedVersion == 0 {
		return p.DeleteNotificationCredential(t.Context(), userID, channel, "", 0)
	}
	row, found, err := p.ReadNotificationCredential(t.Context(), userID, channel)
	if err != nil {
		return false, err
	}
	instanceID := "123e4567-e89b-42d3-a456-426614174000"
	if found {
		instanceID = row.InstanceID
	}
	return p.DeleteNotificationCredential(t.Context(), userID, channel, instanceID, expectedVersion)
}

// TestCredentialFirstWriteCreatesTheRowAtVersionOne is the create-if-absent
// half, and the fact it pins is the one a reader is most likely to get wrong: a
// row created by the first write is at version 1, not 0.
//
// Version 0 means "no row" (0012 section 5), and a row that exists HAS been
// written — so a first write that created its row at 0 would leave a row whose
// version claims it was never touched, and a client writing at 0 against it
// would then win the CAS on a row it had never read.
func TestCredentialFirstWriteCreatesTheRowAtVersionOne(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()
	userID := credTestUser(t, p, "cred-issuer-1", "cred-subject-1")

	instanceID, version, updatedAt, err := p.WriteNotificationCredential(ctx, userID, "discord", "", 0, true, credJSON(credentialA))
	if err != nil {
		t.Fatalf("WriteNotificationCredential(expectedVersion=0) returned an error: %v", err)
	}
	if version != 1 {
		t.Errorf("first write landed at version %d, want 1 — version 0 means \"no row\" and a row "+
			"that exists has been written", version)
	}
	if updatedAt.IsZero() {
		t.Error("first write returned a zero updated_at, want the database's clock")
	}
	if instanceID == "" {
		t.Error("first write returned an empty instance id")
	}

	row, found, err := p.ReadNotificationCredential(ctx, userID, "discord")
	if err != nil {
		t.Fatalf("ReadNotificationCredential returned an error: %v", err)
	}
	if !found {
		t.Fatal("ReadNotificationCredential found = false after a successful write")
	}
	if row.Version != 1 {
		t.Errorf("read version = %d, want 1", row.Version)
	}
	if !row.Enabled {
		t.Error("read enabled = false, want true: the write said enabled")
	}
	credJSONEqual(t, row.Sealed, credJSON(credentialA), "read sealed")
	if row.UserID != userID || row.Channel != "discord" {
		t.Errorf("read row addresses (%q, %q), want (%q, discord)", row.UserID, row.Channel, userID)
	}
	if row.UpdatedAt.IsZero() {
		t.Error("read updated_at is zero, want the database's clock")
	}
}

// TestCredentialReadReturnsEnabledAndDisabledRows pins that Read returns BOTH
// kinds of row: the enabled flag is data, and the caller decides whether a
// disabled credential is usable. A read that filtered disabled rows out would
// make "disable" indistinguishable from "clear", which is the one confusion
// this table's enabled column exists to prevent.
func TestCredentialReadReturnsEnabledAndDisabledRows(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()
	userID := credTestUser(t, p, "cred-issuer-2", "cred-subject-2")

	if _, _, _, err := credWriteFixture(t, p, userID, "slack", 0, true, credJSON(credentialB)); err != nil {
		t.Fatalf("first write returned an error: %v", err)
	}
	// Disable by writing at the current version with enabled=false. The sealed
	// bytes are preserved — disabling is not clearing.
	if _, _, _, err := credWriteFixture(t, p, userID, "slack", 1, false, credJSON(credentialB)); err != nil {
		t.Fatalf("disable write returned an error: %v", err)
	}

	row, found, err := p.ReadNotificationCredential(ctx, userID, "slack")
	if err != nil {
		t.Fatalf("ReadNotificationCredential returned an error: %v", err)
	}
	if !found {
		t.Fatal("ReadNotificationCredential found = false for a disabled row; a disabled row is still a row")
	}
	if row.Enabled {
		t.Error("read enabled = true after the disable write, want false")
	}
	if row.Version != 2 {
		t.Errorf("read version = %d, want 2 (the disable write bumped it)", row.Version)
	}
	credJSONEqual(t, row.Sealed, credJSON(credentialB), "disabled row's sealed")
}

// TestCredentialReadMissingReturnsFoundFalse pins the miss arm: no row is not
// an error, and it arrives as found=false so a caller can branch on a value
// rather than on pgx's ErrNoRows.
func TestCredentialReadMissingReturnsFoundFalse(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()
	userID := credTestUser(t, p, "cred-issuer-3", "cred-subject-3")

	row, found, err := p.ReadNotificationCredential(ctx, userID, "pushover")
	if err != nil {
		t.Fatalf("ReadNotificationCredential returned an error: %v", err)
	}
	if found {
		t.Error("ReadNotificationCredential found = true for a channel with no row; want false")
	}
	if len(row.Sealed) != 0 || row.Version != 0 || !row.UpdatedAt.IsZero() {
		t.Errorf("a miss returned data: %+v", row)
	}
}

// TestCredentialOwnershipPredicateKeepsUsersApart pins the tenant boundary at
// the row level: user B's read for a channel must not see user A's row, and
// user B's write must not land on user A's row. The predicate lives in the SQL,
// so this test proves it against a real server rather than trusting the text.
func TestCredentialOwnershipPredicateKeepsUsersApart(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()
	userA := credTestUser(t, p, "cred-issuer-4", "cred-subject-4a")
	userB := credTestUser(t, p, "cred-issuer-4", "cred-subject-4b")

	if _, _, _, err := credWriteFixture(t, p, userA, "discord", 0, true, credJSON(credentialA)); err != nil {
		t.Fatalf("user A's first write returned an error: %v", err)
	}

	// User B reads the same channel: no row, and certainly not user A's value.
	row, found, err := p.ReadNotificationCredential(ctx, userB, "discord")
	if err != nil {
		t.Fatalf("user B's read returned an error: %v", err)
	}
	if found {
		t.Errorf("user B read a row for user A's channel: found=%v sealed=%s — the ownership predicate failed",
			found, row.Sealed)
	}

	// User B writes the same channel at version 0: it creates user B's OWN row,
	// it does not touch user A's.
	if _, _, _, err := credWriteFixture(t, p, userB, "discord", 0, true, credJSON(credentialB)); err != nil {
		t.Fatalf("user B's first write returned an error: %v", err)
	}
	rowA, foundA, err := p.ReadNotificationCredential(ctx, userA, "discord")
	if err != nil || !foundA {
		t.Fatalf("user A's row after user B's write: found=%v err=%v", foundA, err)
	}
	if rowA.Version != 1 {
		t.Errorf("user A's row was touched by user B's write: version=%d", rowA.Version)
	}
	credJSONEqual(t, rowA.Sealed, credJSON(credentialA), "user A's row sealed")
	rowB, foundB, err := p.ReadNotificationCredential(ctx, userB, "discord")
	if err != nil || !foundB {
		t.Fatalf("user B's row after its own write: found=%v err=%v", foundB, err)
	}
	credJSONEqual(t, rowB.Sealed, credJSON(credentialB), "user B's row sealed")
}

// TestCredentialCASUpdateIncrementsTheVersion pins the update half: a write at
// the current version succeeds, bumps the version by exactly one, and lands the
// new value and the new enabled flag.
func TestCredentialCASUpdateIncrementsTheVersion(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()
	userID := credTestUser(t, p, "cred-issuer-5", "cred-subject-5")

	if _, _, _, err := credWriteFixture(t, p, userID, "discord", 0, true, credJSON(credentialA)); err != nil {
		t.Fatalf("first write returned an error: %v", err)
	}
	_, version, _, err := credWriteFixture(t, p, userID, "discord", 1, false, credJSON(credentialC))
	if err != nil {
		t.Fatalf("CAS write at version 1 returned an error: %v", err)
	}
	if version != 2 {
		t.Errorf("CAS write landed at version %d, want 2 — the counter increments by exactly one", version)
	}
	row, found, err := p.ReadNotificationCredential(ctx, userID, "discord")
	if err != nil || !found {
		t.Fatalf("read after the CAS write: found=%v err=%v", found, err)
	}
	if row.Version != 2 || row.Enabled {
		t.Errorf("row after the CAS write: version=%d enabled=%v, want 2/false", row.Version, row.Enabled)
	}
	credJSONEqual(t, row.Sealed, credJSON(credentialC), "row after the CAS write")
}

// TestCredentialStaleWriteIsAConflict pins the stale arm: a write at a version
// the row has moved past returns ErrNotificationCredentialConflict and leaves
// the stored value byte-identical. Missing and stale are indistinguishable on
// the update path — one answer for both, per the enumeration defence.
func TestCredentialStaleWriteIsAConflict(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()
	userID := credTestUser(t, p, "cred-issuer-6", "cred-subject-6")

	if _, _, _, err := credWriteFixture(t, p, userID, "discord", 0, true, credJSON(credentialA)); err != nil {
		t.Fatalf("first write returned an error: %v", err)
	}
	// Move the row to version 2 with a legitimate write.
	if _, _, _, err := credWriteFixture(t, p, userID, "discord", 1, true, credJSON(credentialC)); err != nil {
		t.Fatalf("second write returned an error: %v", err)
	}

	// Now write at the STALE version 1: the row is at 2.
	_, _, _, err := credWriteFixture(t, p, userID, "discord", 1, false, credJSON(credentialB))
	if !errors.Is(err, ErrNotificationCredentialConflict) {
		t.Fatalf("stale write err = %v, want ErrNotificationCredentialConflict", err)
	}

	// And the stored value is unchanged: the CAS refused before it could
	// write, so nothing was touched. (jsonb normalises, so we compare
	// semantically rather than byte-for-byte.)
	row, found, err := p.ReadNotificationCredential(ctx, userID, "discord")
	if err != nil || !found {
		t.Fatalf("read after the stale write: found=%v err=%v", found, err)
	}
	if row.Version != 2 || !row.Enabled {
		t.Errorf("row after the stale write: version=%d enabled=%v — the stale write must not have landed",
			row.Version, row.Enabled)
	}
	credJSONEqual(t, row.Sealed, credJSON(credentialC), "row after the stale write")

	// A write at a version that NEVER existed is the same answer: missing and
	// stale are indistinguishable on the update path.
	_, _, _, err = credWriteFixture(t, p, userID, "slack", 7, true, credJSON(credentialB))
	if !errors.Is(err, ErrNotificationCredentialConflict) {
		t.Errorf("write at a nonexistent version err = %v, want ErrNotificationCredentialConflict "+
			"(missing and stale are one answer)", err)
	}
}

// TestCredentialConflictingInsertIsAConflict pins the insert-race arm: two
// writers both creating at version 0, the second one loses the primary key and
// gets ErrNotificationCredentialConflict — not an ordinary wrapped error.
func TestCredentialConflictingInsertIsAConflict(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()
	userID := credTestUser(t, p, "cred-issuer-7", "cred-subject-7")

	if _, _, _, err := credWriteFixture(t, p, userID, "pushover", 0, true, credJSON(credentialA)); err != nil {
		t.Fatalf("first write returned an error: %v", err)
	}
	// A second create at version 0 against an EXISTING row is the conflicting
	// insert: the primary key refuses it, and the matrix names that conflict.
	_, _, _, err := credWriteFixture(t, p, userID, "pushover", 0, true, credJSON(credentialB))
	if !errors.Is(err, ErrNotificationCredentialConflict) {
		t.Errorf("conflicting insert err = %v, want ErrNotificationCredentialConflict", err)
	}

	// The winning value survives.
	row, found, err := p.ReadNotificationCredential(ctx, userID, "pushover")
	if err != nil || !found {
		t.Fatalf("read after the conflicting insert: found=%v err=%v", found, err)
	}
	credJSONEqual(t, row.Sealed, credJSON(credentialA), "row after the conflicting insert")
}

// TestCredentialDeleteThreeArms pins the delete matrix: deleted=true on success,
// deleted=false/nil when missing, and ErrNotificationCredentialConflict when a
// row exists at another version.
func TestCredentialDeleteThreeArms(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()
	userID := credTestUser(t, p, "cred-issuer-8", "cred-subject-8")

	// Arm 1: missing row is an idempotent no-op, not an error.
	deleted, err := credDeleteFixture(t, p, userID, "discord", 1)
	if err != nil {
		t.Fatalf("delete of a missing row returned an error: %v — missing is deleted=false, nil", err)
	}
	if deleted {
		t.Error("delete of a missing row returned deleted=true; want false")
	}

	// Create at version 1, then move to version 2.
	if _, _, _, err := credWriteFixture(t, p, userID, "discord", 0, true, credJSON(credentialA)); err != nil {
		t.Fatalf("first write returned an error: %v", err)
	}
	if _, _, _, err := credWriteFixture(t, p, userID, "discord", 1, true, credJSON(credentialC)); err != nil {
		t.Fatalf("second write returned an error: %v", err)
	}

	// Arm 3: a delete at the STALE version 1 conflicts — the row exists at 2.
	deleted, err = credDeleteFixture(t, p, userID, "discord", 1)
	if !errors.Is(err, ErrNotificationCredentialConflict) {
		t.Errorf("stale delete err = %v, want ErrNotificationCredentialConflict", err)
	}
	if deleted {
		t.Error("stale delete returned deleted=true; the row must survive a stale delete")
	}
	row, found, err := p.ReadNotificationCredential(ctx, userID, "discord")
	if err != nil || !found {
		t.Fatalf("read after the stale delete: found=%v err=%v", found, err)
	}
	if row.Version != 2 {
		t.Errorf("row after the stale delete: version=%d — the stale delete must not have landed", row.Version)
	}
	credJSONEqual(t, row.Sealed, credJSON(credentialC), "row after the stale delete")

	// Arm 2/1: a delete at the CURRENT version 2 succeeds and the row is gone.
	deleted, err = credDeleteFixture(t, p, userID, "discord", 2)
	if err != nil {
		t.Fatalf("current-version delete returned an error: %v", err)
	}
	if !deleted {
		t.Error("current-version delete returned deleted=false; want true")
	}
	_, found, err = p.ReadNotificationCredential(ctx, userID, "discord")
	if err != nil {
		t.Fatalf("read after the successful delete returned an error: %v", err)
	}
	if found {
		t.Error("row still found after a successful delete")
	}

	// And a second delete at the same version is now the missing arm again —
	// idempotent, not an error.
	deleted, err = credDeleteFixture(t, p, userID, "discord", 2)
	if err != nil || deleted {
		t.Errorf("repeat delete: deleted=%v err=%v, want false/nil (the row is already gone)", deleted, err)
	}
}

// TestCredentialCascadeOnUserDeletion pins the foreign key's ON DELETE CASCADE
// at the row level: deleting the user removes the credential rows, which is the
// sessions side of the asymmetry 0006 section 2 states. The user deletion goes
// through SQL directly — there is no user-deletion route in the tree — so the
// test proves the schema's action rather than a store method.
