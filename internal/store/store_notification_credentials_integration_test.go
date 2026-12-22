//go:build integration

package store

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/jackc/pgx/v5"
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

	version, updatedAt, err := p.WriteNotificationCredential(ctx, userID, "discord", 0, true, credJSON(credentialA))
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

	if _, _, err := p.WriteNotificationCredential(ctx, userID, "slack", 0, true, credJSON(credentialB)); err != nil {
		t.Fatalf("first write returned an error: %v", err)
	}
	// Disable by writing at the current version with enabled=false. The sealed
	// bytes are preserved — disabling is not clearing.
	if _, _, err := p.WriteNotificationCredential(ctx, userID, "slack", 1, false, credJSON(credentialB)); err != nil {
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

	if _, _, err := p.WriteNotificationCredential(ctx, userA, "discord", 0, true, credJSON(credentialA)); err != nil {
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
	if _, _, err := p.WriteNotificationCredential(ctx, userB, "discord", 0, true, credJSON(credentialB)); err != nil {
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

	if _, _, err := p.WriteNotificationCredential(ctx, userID, "discord", 0, true, credJSON(credentialA)); err != nil {
		t.Fatalf("first write returned an error: %v", err)
	}
	version, _, err := p.WriteNotificationCredential(ctx, userID, "discord", 1, false, credJSON(credentialC))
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

	if _, _, err := p.WriteNotificationCredential(ctx, userID, "discord", 0, true, credJSON(credentialA)); err != nil {
		t.Fatalf("first write returned an error: %v", err)
	}
	// Move the row to version 2 with a legitimate write.
	if _, _, err := p.WriteNotificationCredential(ctx, userID, "discord", 1, true, credJSON(credentialC)); err != nil {
		t.Fatalf("second write returned an error: %v", err)
	}

	// Now write at the STALE version 1: the row is at 2.
	_, _, err := p.WriteNotificationCredential(ctx, userID, "discord", 1, false, credJSON(credentialB))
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
	_, _, err = p.WriteNotificationCredential(ctx, userID, "slack", 7, true, credJSON(credentialB))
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

	if _, _, err := p.WriteNotificationCredential(ctx, userID, "pushover", 0, true, credJSON(credentialA)); err != nil {
		t.Fatalf("first write returned an error: %v", err)
	}
	// A second create at version 0 against an EXISTING row is the conflicting
	// insert: the primary key refuses it, and the matrix names that conflict.
	_, _, err := p.WriteNotificationCredential(ctx, userID, "pushover", 0, true, credJSON(credentialB))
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
	deleted, err := p.DeleteNotificationCredential(ctx, userID, "discord", 1)
	if err != nil {
		t.Fatalf("delete of a missing row returned an error: %v — missing is deleted=false, nil", err)
	}
	if deleted {
		t.Error("delete of a missing row returned deleted=true; want false")
	}

	// Create at version 1, then move to version 2.
	if _, _, err := p.WriteNotificationCredential(ctx, userID, "discord", 0, true, credJSON(credentialA)); err != nil {
		t.Fatalf("first write returned an error: %v", err)
	}
	if _, _, err := p.WriteNotificationCredential(ctx, userID, "discord", 1, true, credJSON(credentialC)); err != nil {
		t.Fatalf("second write returned an error: %v", err)
	}

	// Arm 3: a delete at the STALE version 1 conflicts — the row exists at 2.
	deleted, err = p.DeleteNotificationCredential(ctx, userID, "discord", 1)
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
	deleted, err = p.DeleteNotificationCredential(ctx, userID, "discord", 2)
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
	deleted, err = p.DeleteNotificationCredential(ctx, userID, "discord", 2)
	if err != nil || deleted {
		t.Errorf("repeat delete: deleted=%v err=%v, want false/nil (the row is already gone)", deleted, err)
	}
}

// TestCredentialCascadeOnUserDeletion pins the foreign key's ON DELETE CASCADE
// at the row level: deleting the user removes the credential rows, which is the
// sessions side of the asymmetry 0006 section 2 states. The user deletion goes
// through SQL directly — there is no user-deletion route in the tree — so the
// test proves the schema's action rather than a store method.
func TestCredentialCascadeOnUserDeletion(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()
	userID := credTestUser(t, p, "cred-issuer-9", "cred-subject-9")

	for _, channel := range []string{"discord", "slack", "pushover"} {
		if _, _, err := p.WriteNotificationCredential(ctx, userID, channel, 0, true, credJSON(credentialA)); err != nil {
			t.Fatalf("first write for %s returned an error: %v", channel, err)
		}
	}

	if _, err := p.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID); err != nil {
		t.Fatalf("deleting the user returned an error: %v", err)
	}

	var count int
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM notification_credentials WHERE user_id = $1`, userID).
		Scan(&count); err != nil {
		t.Fatalf("counting the user's credential rows returned an error: %v", err)
	}
	if count != 0 {
		t.Errorf("%d credential rows survived the user's deletion, want 0 — ON DELETE CASCADE failed", count)
	}
}

// TestCredentialKeysetWalkIsStrictAndOrdered pins the operator-only walk: strict
// (user_id, channel) > cursor, ORDER BY user_id, channel, and a required LIMIT.
// The walk is what the re-wrap (Task 6) pages through, so its strictness is the
// difference between a resume that cannot loop and one that repeats the cursor
// row forever.
func TestCredentialKeysetWalkIsStrictAndOrdered(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	// Three users, each with one channel, inserted in an order that is NOT the
	// walk's order, so the assertion is about the ORDER BY and not about the
	// insert order.
	userC := credTestUser(t, p, "cred-issuer-10", "cred-subject-10c")
	userA := credTestUser(t, p, "cred-issuer-10", "cred-subject-10a")
	userB := credTestUser(t, p, "cred-issuer-10", "cred-subject-10b")

	// Give user A two channels so the composite cursor's second half is
	// exercised: (userA, discord) < (userA, slack).
	for _, tc := range []struct{ user, channel, doc string }{
		{userC, "pushover", credentialC},
		{userA, "slack", credentialB},
		{userA, "discord", credentialA},
		{userB, "discord", credentialB},
	} {
		if _, _, err := p.WriteNotificationCredential(ctx, tc.user, tc.channel, 0, true, credJSON(tc.doc)); err != nil {
			t.Fatalf("write for (%s, %s) returned an error: %v", tc.user, tc.channel, err)
		}
	}

	// The full walk from the start of the keyspace, page size 2 so the walk
	// crosses a page boundary.
	var got []NotificationCredentialRow
	cursorUser, cursorChannel := "", ""
	for {
		page, err := p.ListNotificationCredentialsAfter(ctx, cursorUser, cursorChannel, 2)
		if err != nil {
			t.Fatalf("ListNotificationCredentialsAfter returned an error: %v", err)
		}
		if len(page) == 0 {
			break
		}
		got = append(got, page...)
		last := page[len(page)-1]
		cursorUser, cursorChannel = last.UserID, last.Channel
		if len(page) < 2 {
			break
		}
	}

	if len(got) != 4 {
		t.Fatalf("walk returned %d rows, want 4: %+v", len(got), got)
	}
	// The order is (user_id, channel), lexicographic. The user ids are UUIDs, so
	// the assertion is about the SORT, not about a hard-coded id order: each
	// consecutive pair must be strictly increasing in (user_id, channel).
	for i := 1; i < len(got); i++ {
		prev, cur := got[i-1], got[i]
		if prev.UserID > cur.UserID || (prev.UserID == cur.UserID && prev.Channel >= cur.Channel) {
			t.Errorf("walk is not in strict (user_id, channel) order at %d: (%q, %q) then (%q, %q)",
				i, prev.UserID, prev.Channel, cur.UserID, cur.Channel)
		}
	}
	// Both of user A's channels appear, and the discord row comes before the
	// slack row for the same user — the composite cursor's second half.
	var userAChannels []string
	for _, row := range got {
		if row.UserID == userA {
			userAChannels = append(userAChannels, row.Channel)
		}
	}
	if len(userAChannels) != 2 || userAChannels[0] != "discord" || userAChannels[1] != "slack" {
		t.Errorf("user A's channels in walk order = %v, want [discord slack]", userAChannels)
	}

	// A strict cursor: starting AFTER (userA, discord) must not repeat it, and
	// must return user A's slack row next.
	page, err := p.ListNotificationCredentialsAfter(ctx, userA, "discord", 10)
	if err != nil {
		t.Fatalf("walk after (userA, discord) returned an error: %v", err)
	}
	for _, row := range page {
		if row.UserID == userA && row.Channel == "discord" {
			t.Error("the strict keyset repeated the cursor row (userA, discord) on the next page")
		}
	}
	if len(page) == 0 || page[0].UserID != userA || page[0].Channel != "slack" {
		t.Errorf("first row after (userA, discord) = %+v, want (userA, slack)", page)
	}
}

// TestCredentialWalkSeesEveryUsersRows pins the operator-only half of the walk:
// it has no ownership predicate and returns OTHER users' rows, which is the
// decision ListNotificationCredentialsAfter documents. A walk that could not
// address the other rows could not re-wrap anything.
func TestCredentialWalkSeesEveryUsersRows(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()
	userA := credTestUser(t, p, "cred-issuer-11", "cred-subject-11a")
	userB := credTestUser(t, p, "cred-issuer-11", "cred-subject-11b")

	for _, tc := range []struct{ user, channel, doc string }{
		{userA, "discord", credentialA},
		{userB, "slack", credentialB},
	} {
		if _, _, err := p.WriteNotificationCredential(ctx, tc.user, tc.channel, 0, true, credJSON(tc.doc)); err != nil {
			t.Fatalf("write for (%s, %s) returned an error: %v", tc.user, tc.channel, err)
		}
	}

	page, err := p.ListNotificationCredentialsAfter(ctx, "", "", 10)
	if err != nil {
		t.Fatalf("walk returned an error: %v", err)
	}
	if len(page) != 2 {
		t.Fatalf("walk returned %d rows, want 2 — the operator walk must see every user's rows", len(page))
	}
	seen := map[string]bool{}
	for _, row := range page {
		seen[row.UserID+"/"+row.Channel] = true
	}
	if !seen[userA+"/discord"] || !seen[userB+"/slack"] {
		t.Errorf("walk saw %v, want both users' rows — the operator-only walk has no ownership predicate", seen)
	}
}

// TestCredentialMissingOwnerIsAnOrdinaryError pins that a first write whose
// owner does not exist is NOT ErrNotificationCredentialConflict: the
// missing-owner arm is a server-side fact (SQLSTATE 23503), and labelling it as
// a stale version would lie about a state the store can see. The insert's other
// failure — the conflicting primary key — IS the conflict, and
// TestCredentialConflictingInsertIsAConflict pins that arm.
func TestCredentialMissingOwnerIsAnOrdinaryError(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	// A user id that does not exist in users. The foreign key refuses the
	// insert with 23503, which must surface as an ordinary wrapped error — not
	// as the conflict sentinel.
	_, _, err := p.WriteNotificationCredential(ctx, "00000000-0000-0000-0000-000000000000", "discord", 0, true, credJSON(credentialA))
	if err == nil {
		t.Fatal("write for a nonexistent owner returned no error, want the foreign key failure")
	}
	if errors.Is(err, ErrNotificationCredentialConflict) {
		t.Errorf("missing-owner write err = %v, want an ordinary wrapped error, NOT ErrNotificationCredentialConflict: "+
			"the missing-owner arm is a server-side fact, and labelling it as a stale version would lie", err)
	}
}

// TestCredentialStatementsUseContiguousPlaceholders is the package-wide guard's
// local form: the AST walk in store_sql_placeholders_test.go already checks
// every const in this package, and this test exists so a failure names THIS
// file's statements rather than only the sweep. It is intentionally a thin
// wrapper over the same rule, not a second implementation of it.
func TestCredentialStatementsUseContiguousPlaceholders(t *testing.T) {
	for name, sql := range map[string]string{
		"readNotificationCredentialSQL":       readNotificationCredentialSQL,
		"writeNotificationCredentialSQL":      writeNotificationCredentialSQL,
		"firstWriteSQL":                       firstWriteSQL,
		"deleteNotificationCredentialSQL":     deleteNotificationCredentialSQL,
		"deleteProbeSQL":                      deleteProbeSQL,
		"listNotificationCredentialsAfterSQL": listNotificationCredentialsAfterSQL,
	} {
		nums := placeholderNumbers(sql)
		if len(nums) == 0 {
			continue
		}
		for i, n := range nums {
			if n != i+1 {
				t.Errorf("%s uses placeholders %v, want $1..$N contiguous — pgx binds by ORDER and a "+
					"gap fails at runtime with SQLSTATE 42P18:\n%s", name, nums, sql)
				break
			}
		}
	}
}

// TestCredentialRowComparisonIsLexicographic pins the keyset's semantics at the
// SQL level, without needing a second page: the row comparison
// (user_id, channel) > ($1, $2) is lexicographic, so a cursor of (u, "slack")
// excludes (u, "discord") and includes (u, "pushover") and every later user.
// This is the property the strict-keyset test above relies on, pinned directly
// so a future edit to the comparison cannot silently change it.
func TestCredentialRowComparisonIsLexicographic(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()
	userID := credTestUser(t, p, "cred-issuer-12", "cred-subject-12")

	for _, channel := range []string{"discord", "pushover", "slack"} {
		if _, _, err := p.WriteNotificationCredential(ctx, userID, channel, 0, true, credJSON(credentialA)); err != nil {
			t.Fatalf("write for %s returned an error: %v", channel, err)
		}
	}

	// A cursor at (userID, "discord") must skip discord and return pushover and
	// slack — the two channels that sort after it.
	page, err := p.ListNotificationCredentialsAfter(ctx, userID, "discord", 10)
	if err != nil {
		t.Fatalf("walk returned an error: %v", err)
	}
	if len(page) != 2 {
		t.Fatalf("walk after (user, discord) returned %d rows, want 2 (pushover, slack): %+v", len(page), page)
	}
	if page[0].Channel != "pushover" || page[1].Channel != "slack" {
		t.Errorf("walk after (user, discord) = %s then %s, want pushover then slack — the row "+
			"comparison is not lexicographic", page[0].Channel, page[1].Channel)
	}
}

// Ensure the pgx import is used even if the tests above are reduced: the
// integration file's raison d'être is a real server, and pgx.ErrNoRows is the
// proxy error the store matches with errors.Is.
var _ = pgx.ErrNoRows
