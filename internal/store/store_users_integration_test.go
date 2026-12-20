//go:build integration

package store

import (
	"testing"
	"time"
)

// The users writer, against a real PostgreSQL: the upsert's conflict inference,
// the placeholder numbering, and the ownership predicate on the revoke. Its
// twin is store_users_test.go, which covers the same four methods with no
// database.
//
// The `integration` build tag AND the skip-without-LEVER_DATABASE_URL come from
// openLivePG, not from this file — see its doc comment for why the private
// schema and the migrations-first ordering are load-bearing. Devices are built
// through the real mint-then-claim path with an owner (claimOwnedDevice), never
// by seeding tables.
//
// This file does not import internal/auth, and must not: the rule
// store_pairing_integration_test.go records for the other integration files is
// package-wide. The store side of the user seam is NOT structural — *PG returns
// store.User, cmd/lever's userStoreAdapter maps it to auth.User — and the seam's
// shape is proved from the auth side, not from here.

// TestUpsertUserBindsLabelThenSubject is the DATA-LEVEL proof of the upsert's
// argument order, and the unit file cannot give it: UpsertUser's strings are
// interchangeable as far as reflect is concerned, so a swapped pair compiles
// cleanly and provisions the same human under the wrong identity. Here it
// cannot — the row the upsert returns is read back and its columns are asserted
// separately, so a swap moves the label into oidc_subject.
//
// IT READS ALL THREE BOUND VALUES BACK, AND THE WIDENING IS WHY. Two strings were
// a pair a reader could hold in their head; three are a list, and
// UpsertUser(ctx, label, email, subject) and UpsertUser(ctx, label, subject,
// email) both compile. Reading back only oidc_issuer_label and oidc_subject —
// which is what this test did before the address existed — would leave the
// central guarantee of the email card with no data-level test at all.
//
// It also pins the id's shape: gen_random_uuid()::text is core since PG 13, and
// ::text is what lets pgx scan it into a string without a uuid target. A wrong
// placeholder numbering fails here too, and only here — SQLSTATE 42P18 against
// a real server is the whole reason this test exists.
func TestUpsertUserBindsLabelThenSubject(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	address := "order-proof@example.com"
	user, err := p.UpsertUser(ctx, "order-proof-label", "order-proof-subject", &address, true)
	if err != nil {
		t.Fatalf("UpsertUser() returned an error: %v", err)
	}
	if len(user.ID) != 36 || user.ID[8] != '-' {
		t.Errorf("UpsertUser() returned id %q, want a gen_random_uuid()::text (36 characters)", user.ID)
	}
	if user.IssuerLabel != "order-proof-label" {
		t.Errorf("UpsertUser() returned IssuerLabel %q, want the label argument: a swapped pair "+
			"would move this into Subject", user.IssuerLabel)
	}
	if user.Subject != "order-proof-subject" {
		t.Errorf("UpsertUser() returned Subject %q, want the subject argument", user.Subject)
	}
	if user.Email == nil || *user.Email != address {
		t.Errorf("UpsertUser() returned Email %v, want a pointer to %q", user.Email, address)
	}
	if user.EmailVerified == nil || !*user.EmailVerified {
		t.Errorf("UpsertUser() returned EmailVerified %v, want a pointer to true", user.EmailVerified)
	}

	// Read back out of the row rather than trusted from the return value: every
	// bound value is a candidate for landing in another column, and the three
	// string-typed parameters are the ones most likely to.
	var gotLabel, gotSubject, gotEmail string
	var gotVerified bool
	err = p.Pool().QueryRow(ctx,
		`SELECT oidc_issuer_label, oidc_subject, email, email_verified FROM users WHERE id = $1`,
		user.ID).
		Scan(&gotLabel, &gotSubject, &gotEmail, &gotVerified)
	if err != nil {
		t.Fatalf("the upserted row is not where its own id says it should be: %v", err)
	}
	if gotLabel != "order-proof-label" || gotSubject != "order-proof-subject" {
		t.Errorf("stored (label, subject) = (%q, %q), want (\"order-proof-label\", \"order-proof-subject\")",
			gotLabel, gotSubject)
	}
	if gotEmail != address {
		t.Errorf("stored email = %q, want %q: the address landed in another column, or "+
			"$3 is bound to something else", gotEmail, address)
	}
	if !gotVerified {
		t.Errorf("stored email_verified = false, want true: $4 is bound to something else")
	}
}

// TestUpsertUserLeavesAnAbsentEmailAsNULL pins the other direction: nil is a
// POINTER that is nil, and it has to arrive at the column as SQL NULL rather than
// as the empty string.
//
// The distinction is not cosmetic. Task 3's delivery lookup filters
// `email IS NOT NULL AND email_verified`, so a row written with the empty string
// MISS on the first predicate and a HIT on neither, while a row written with NULL
// is the fact the migration's own comment describes — "this provider sent no
// email". It also means pgx's NULL-into-a-non-nullable-target rule is satisfied
// by the SCAN side: the target is *string precisely so this direction works.
func TestUpsertUserLeavesAnAbsentEmailAsNULL(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	user, err := p.UpsertUser(ctx, "nil-email-label", "nil-email-subject", nil, false)
	if err != nil {
		t.Fatalf("UpsertUser() with a nil address returned an error: %v", err)
	}
	if user.Email != nil {
		t.Errorf("UpsertUser() returned Email %v, want nil", *user.Email)
	}

	// Queried rather than inferred: `email IS NULL` and `email = ''` are different
	// rows to every predicate that reads the column, and a scan into *string would
	// silently answer "" for the first and error for the second.
	var isNull bool
	if err := p.Pool().QueryRow(ctx,
		`SELECT email IS NULL FROM users WHERE id = $1`, user.ID).Scan(&isNull); err != nil {
		t.Fatalf("reading the column back: %v", err)
	}
	if !isNull {
		t.Errorf("stored email is not SQL NULL for a nil argument: the empty string and " +
			"the absence of a claim would be indistinguishable")
	}
}

// TestUpsertUserRefreshesTheEmailOnARepeatLogin is the DO UPDATE arm's NEW
// behaviour, and it did not exist before the address: the arm used to be a
// no-op on every column it touched, and upsertUserSQL's own comment said so.
//
// A human who changes their address at the provider has to get the new one on
// their next login, or lever notifies the old one forever. The test is the reason
// the comment had to be rewritten rather than extended.
func TestUpsertUserRefreshesTheEmailOnARepeatLogin(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	const label, subject = "email-refresh-label", "email-refresh-subject"
	first, second := "before@example.com", "after@example.com"

	if _, err := p.UpsertUser(ctx, label, subject, &first, true); err != nil {
		t.Fatalf("first UpsertUser() returned an error: %v", err)
	}
	got, err := p.UpsertUser(ctx, label, subject, &second, false)
	if err != nil {
		t.Fatalf("second UpsertUser() returned an error: %v", err)
	}
	if got.Email == nil || *got.Email != second {
		t.Errorf("the repeat login returned Email %v, want a pointer to %q: the DO UPDATE "+
			"arm does not refresh the address, so a human who changed it at the provider "+
			"is notified at the old one forever", got.Email, second)
	}
	if got.EmailVerified != nil && *got.EmailVerified {
		t.Error("the repeat login returned EmailVerified=true for a false argument, so the " +
			"delivery gate would send to an address the provider no longer vouches for")
	}

	// And it is still ONE row: refreshing a column is not creating one.
	var count int
	if err := p.Pool().QueryRow(ctx,
		`SELECT count(*) FROM users WHERE oidc_issuer_label = $1 AND oidc_subject = $2`,
		label, subject).Scan(&count); err != nil {
		t.Fatalf("counting the rows for the pair: %v", err)
	}
	if count != 1 {
		t.Errorf("the pair has %d rows after a refresh, want 1", count)
	}
}

// TestUpsertUserTwiceReturnsTheSameID is the repeat-login case, and the reason
// the statement carries a DO UPDATE arm rather than DO NOTHING.
//
// With DO NOTHING and a RETURNING clause a repeat login returns ZERO rows and
// the Scan fails — the login errors out for a user who already exists. Here the
// second call returns the first call's id, which is the whole of what "a repeat
// login is a no-op that still returns the existing id" means at the data level.
func TestUpsertUserTwiceReturnsTheSameID(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	const label, subject = "repeat-label", "repeat-subject"

	first, err := p.UpsertUser(ctx, label, subject, nil, false)
	if err != nil {
		t.Fatalf("first UpsertUser() returned an error: %v", err)
	}
	second, err := p.UpsertUser(ctx, label, subject, nil, false)
	if err != nil {
		t.Fatalf("second UpsertUser() returned an error — the DO UPDATE arm is missing, because a "+
			"repeat login must return the existing row rather than zero rows: %v", err)
	}
	if first.ID != second.ID {
		t.Errorf("a repeat login produced a different id: %q then %q, want the same row", first.ID, second.ID)
	}

	// And exactly one row, counted out of the table rather than inferred from
	// the return values: the upsert is supposed to be ONE statement, and a
	// select-then-insert would pass the assertion above while still racing.
	var count int
	if err := p.Pool().QueryRow(ctx,
		`SELECT count(*) FROM users WHERE oidc_issuer_label = $1 AND oidc_subject = $2`,
		label, subject).Scan(&count); err != nil {
		t.Fatalf("counting the rows for the pair: %v", err)
	}
	if count != 1 {
		t.Errorf("the pair (label, subject) has %d rows, want 1", count)
	}
}

// TestUpsertUserScopesTheSubjectByLabel is done-when criterion 2, at the data
// level: two different oidc_issuer_label values with the SAME oidc_subject
// produce two distinct users rows.
//
// That is the inversion 0004 exists for. 0002 declared `oidc_subject text NOT
// NULL UNIQUE`, which made the same `sub` string globally unique — a property
// RFC 7519 §4.1.2 and OIDC Core §5.7 both refuse to grant, and which 0004 drops
// in favour of users_subject_idx over (oidc_issuer_label, oidc_subject). A
// regression that reintroduced the bare key would make the second provision
// below fail with a unique violation instead of returning a second row.
func TestUpsertUserScopesTheSubjectByLabel(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	const subject = "same-subject-under-two-labels"

	first, err := p.UpsertUser(ctx, "label-one", subject, nil, false)
	if err != nil {
		t.Fatalf("first UpsertUser() returned an error: %v", err)
	}
	second, err := p.UpsertUser(ctx, "label-two", subject, nil, false)
	if err != nil {
		t.Fatalf("second UpsertUser() under a different label returned an error: %v — the bare "+
			"subject key 0002 declared is back, and one human cannot be provisioned by two providers", err)
	}
	if first.ID == second.ID {
		t.Errorf("two different labels resolved to the same user %q: the composite key is not being enforced", first.ID)
	}

	// And the same pair under ONE label is still one row, so the scope is the
	// pair rather than the label alone.
	again, err := p.UpsertUser(ctx, "label-one", subject, nil, false)
	if err != nil {
		t.Fatalf("UpsertUser() for the pair already provisioned returned an error: %v", err)
	}
	if again.ID != first.ID {
		t.Errorf("the same (label, subject) produced %q then %q, want the same row", again.ID, first.ID)
	}

	var count int
	if err := p.Pool().QueryRow(ctx,
		`SELECT count(*) FROM users WHERE oidc_subject = $1`, subject).Scan(&count); err != nil {
		t.Fatalf("counting the rows for the subject: %v", err)
	}
	if count != 2 {
		t.Errorf("subject %q has %d rows, want 2 (one per label)", subject, count)
	}
}

// TestUserByIDRoundTripsAndReportsAMiss pins both halves of the read, including
// the half internal/web depends on: a miss is a miss, and this package reports
// it as a value rather than letting pgx.ErrNoRows leak to a caller that may
// import neither pgx nor a store sentinel.
func TestUserByIDRoundTripsAndReportsAMiss(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	provisioned, err := p.UpsertUser(ctx, "byid-label", "byid-subject", nil, false)
	if err != nil {
		t.Fatalf("UpsertUser() returned an error: %v", err)
	}

	got, found, err := p.UserByID(ctx, provisioned.ID)
	if err != nil {
		t.Fatalf("UserByID() returned an error: %v", err)
	}
	if !found {
		t.Error("UserByID() reported found=false for a user it had just provisioned")
	}
	if got.ID != provisioned.ID || got.IssuerLabel != "byid-label" || got.Subject != "byid-subject" {
		t.Errorf("UserByID() returned %+v, want %+v", got, provisioned)
	}

	missing, found, err := p.UserByID(ctx, "no-such-user-id")
	if err != nil {
		t.Errorf("UserByID() for a missing id returned an error: %v — a miss is found=false", err)
	}
	if found {
		t.Error("UserByID() reported found=true for an id no row carries")
	}
	if missing.ID != "" {
		t.Errorf("UserByID() for a missing id returned %+v, want the zero User", missing)
	}
}

// TestDevicesForUserListsAnOwnersOwnDevices pins the list the later website
// task consumes: a user's two devices come back, another user's does not, and
// the order is newest first.
//
// created_at is DEFAULT now(), so three claims inside one test can share a
// timestamp; the newer device is stamped explicitly so the ordering assertion is
// about the ORDER BY rather than about the clock's resolution.
func TestDevicesForUserListsAnOwnersOwnDevices(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	owner, err := p.UpsertUser(ctx, "list-label", "list-subject", nil, false)
	if err != nil {
		t.Fatalf("UpsertUser() for the owner returned an error: %v", err)
	}
	stranger, err := p.UpsertUser(ctx, "list-label", "list-subject-other", nil, false)
	if err != nil {
		t.Fatalf("UpsertUser() for the stranger returned an error: %v", err)
	}

	first := claimOwnedDevice(t, p, owner.ID, "list-first")
	second := claimOwnedDevice(t, p, owner.ID, "list-second")
	other := claimOwnedDevice(t, p, stranger.ID, "list-stranger")

	if _, err := p.Pool().Exec(ctx,
		`UPDATE devices SET created_at = now() + interval '1 minute' WHERE id = $1`, second); err != nil {
		t.Fatalf("stamping the newer device: %v", err)
	}

	rows, err := p.DevicesForUser(ctx, owner.ID)
	if err != nil {
		t.Fatalf("DevicesForUser() returned an error: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("DevicesForUser() returned %d rows, want 2 (%v)", len(rows), rows)
	}
	if rows[0].ID != second || rows[1].ID != first {
		t.Errorf("DevicesForUser() returned [%s %s], want [%s %s] (newest first)",
			rows[0].ID, rows[1].ID, second, first)
	}
	for _, row := range rows {
		if row.ID == other {
			t.Error("DevicesForUser() returned a device belonging to another user: the ownership " +
				"filter is not in the query")
		}
		if row.Name == "" {
			t.Error("DevicesForUser() returned a row with no name")
		}
		if row.LastUsedAt != nil {
			t.Errorf("device %s has last_used_at %v on a freshly claimed row, want NULL: 0003 adds "+
				"the column with no DEFAULT", row.ID, row.LastUsedAt)
		}
	}
}

// TestRevokeOwnedDeviceCannotTouchAnotherUsersDevice is the security boundary,
// asserted at the data level: the ownership predicate is in the SQL, so a caller
// holding one device id and one user id cannot revoke a device that is not the
// user's.
//
// The three assertions are one contract. The stranger's device is untouched; the
// owner's is stamped; and "not yours" and "already revoked" give the SAME
// answer, because a difference between them would let a caller enumerate which
// devices exist.
func TestRevokeOwnedDeviceCannotTouchAnotherUsersDevice(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	owner, err := p.UpsertUser(ctx, "revoke-label", "revoke-subject", nil, false)
	if err != nil {
		t.Fatalf("UpsertUser() for the owner returned an error: %v", err)
	}
	stranger, err := p.UpsertUser(ctx, "revoke-label", "revoke-subject-other", nil, false)
	if err != nil {
		t.Fatalf("UpsertUser() for the stranger returned an error: %v", err)
	}

	ownerDevice := claimOwnedDevice(t, p, owner.ID, "revoke-mine")
	strangerDevice := claimOwnedDevice(t, p, stranger.ID, "revoke-theirs")

	// The stranger's device id with the owner's user id: zero rows, and the
	// device is still active.
	if err := p.RevokeOwnedDevice(ctx, owner.ID, strangerDevice); err != nil {
		t.Errorf("RevokeOwnedDevice() for a device that is not the caller's returned an error: %v", err)
	}
	// NOT revoked == nil means "still active". The inverted reading is a
	// genuine hazard here, so it is written out: revokedAt returns nil when the
	// column is NULL, which is exactly the state this attempt must leave behind.
	if revoked := revokedAt(t, p, strangerDevice); revoked != nil {
		t.Errorf("a device belonging to ANOTHER user was revoked (revoked_at=%v): the ownership "+
			"predicate is not in the SQL, and the route that calls this takes only a device id", revoked)
	}

	// The owner's own device: stamped, and nil error.
	if err := p.RevokeOwnedDevice(ctx, owner.ID, ownerDevice); err != nil {
		t.Fatalf("RevokeOwnedDevice() for the caller's own device returned an error: %v", err)
	}
	if revoked := revokedAt(t, p, ownerDevice); revoked == nil {
		t.Error("the caller's own device was not revoked")
	}

	// "Not yours" and "already revoked" are ONE answer: a second revoke of the
	// caller's own device returns the same nil error the first did, so nothing
	// can be inferred from the row count.
	if err := p.RevokeOwnedDevice(ctx, owner.ID, ownerDevice); err != nil {
		t.Errorf("a second RevokeOwnedDevice() of the caller's own device returned %v; it must be "+
			"the same answer as \"not yours\", which is nil", err)
	}
}

// claimOwnedDevice mints a code FOR a user and claims it, so the device a list
// or revoke test runs against is a real claimed row with a real owner rather
// than a seeded fixture. The owner reaches devices.user_id through the claim's
// COALESCE(user_id, ”), which is the plumbing TestInsertPairingCodeBindsUserIDFirst
// in store_pairing_device_integration_test.go pins.
func claimOwnedDevice(t *testing.T, p *PG, userID, deviceName string) string {
	t.Helper()

	codeHash := freshCodeHash(t, "owned-device")
	if err := p.InsertPairingCode(t.Context(), userID, codeHash, deviceName, "lever:device", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() for user %q returned an error: %v", userID, err)
	}
	deviceID, _, err := p.ClaimPairingCode(t.Context(), codeHash)
	if err != nil {
		t.Fatalf("ClaimPairingCode() for user %q returned an error: %v", userID, err)
	}
	return deviceID
}

// revokedAt reads a device's revocation stamp; nil means it is still active. It
// is a test helper, not a store method, for the reason lastUsedAt in
// store_pairing_device_integration_test.go gives.
func revokedAt(t *testing.T, p *PG, deviceID string) *time.Time {
	t.Helper()

	var stamp *time.Time
	err := p.Pool().QueryRow(t.Context(), `SELECT revoked_at FROM devices WHERE id = $1`, deviceID).Scan(&stamp)
	if err != nil {
		t.Fatalf("reading devices.revoked_at for %s: %v", deviceID, err)
	}
	return stamp
}

// TestNotifyAddressGatesOnVerificationAndOnANullValue is the DATA-LEVEL proof of
// the delivery lookup, and the unit file cannot give it: a WHERE clause over two
// INDEPENDENTLY NULLABLE columns is only provable against a real server, and the
// failure mode it guards against is a runtime one (pgx refusing a NULL into a
// non-nullable target) rather than a compile error.
//
// Four rows, four answers, and the middle two are the ones a bare
// `AND email_verified` would get wrong:
//
//	verified + an address      -> the address, found
//	unverified + an address    -> a miss (the gate)
//	verified + NULL            -> a miss, and NOT a scan failure (the second predicate)
//	no such user               -> a miss, indistinguishable from the three above
//
// The last two rows are why the cause is collapsed: a caller that could tell "no
// address" from "unverified" from "no such user" could enumerate which humans
// have unverified ones.
func TestNotifyAddressGatesOnVerificationAndOnANullValue(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	address := "notify-address@example.com"

	cases := []struct {
		name     string
		label    string
		email    *string
		verified bool
		want     string
		found    bool
	}{
		{"verified with an address", "notify-verified", &address, true, address, true},
		{"unverified with an address", "notify-unverified", &address, false, "", false},
		{"verified with no address value", "notify-null-email", nil, true, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			user, err := p.UpsertUser(ctx, tc.label, tc.label+"-subject", tc.email, tc.verified)
			if err != nil {
				t.Fatalf("UpsertUser(%q) returned an error: %v", tc.label, err)
			}
			got, found, err := p.NotifyAddress(ctx, user.ID)
			if err != nil {
				t.Fatalf("NotifyAddress(%q) returned an error: %v", tc.label, err)
			}
			if found != tc.found || got != tc.want {
				t.Errorf("NotifyAddress() = (%q, %v), want (%q, %v)", got, found, tc.want, tc.found)
			}
		})
	}

	// The miss that is not a row: no such user. Same answer as the three above,
	// which is the point.
	if got, found, err := p.NotifyAddress(ctx, "no-such-user-id"); err != nil || found || got != "" {
		t.Errorf("NotifyAddress() for an unknown id = (%q, %v, %v), want (\"\", false, nil)", got, found, err)
	}
}
