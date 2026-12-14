package store

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The users writer's unit tests, and they need no database. The ones that do
// live in store_users_integration_test.go behind the `integration` build tag:
// the ON CONFLICT inference against users_subject_idx and the placeholder
// numbering in upsertUserSQL are ONLY provable against a real PostgreSQL, so
// what this file asserts is the shape of the statements and the guards.
//
// This file mirrors store_users.go the way store_pairing_test.go mirrors
// store_pairing.go, per AGENTS.md's "tests mirror their production file".
//
// It does not import internal/auth, and must not: internal/store imports
// nothing of ours except internal/config (ARCHITECTURE.md's dependency rule),
// so a test file here that named auth.User would create the very import edge the
// production code is forbidden to have. The store side of the user seam is NOT
// structural — *PG returns store.User, cmd/lever's userStoreAdapter maps it to
// auth.User — and the seam's shape is proved from the auth side, not from here.

// TestUserMethodsRejectADisconnectedStore pins the property every other *PG
// method has: a *PG with no pool answers ErrDisabled rather than
// nil-dereferencing inside a request goroutine.
//
// It is the reason the users methods live on *PG rather than on the Store
// interface: Disabled gains no stubs, so "the server boots with no Postgres"
// holds by construction. The same claim is made for the pairing methods by
// TestPairingMethodsRejectADisconnectedStore and for the device read by
// TestCurrentDeviceRejectsADisconnectedStore.
func TestUserMethodsRejectADisconnectedStore(t *testing.T) {
	var p PG // zero value: no pool
	ctx := context.Background()

	if _, err := p.UpsertUser(ctx, "authentik", "sub-1", nil, false); !errors.Is(err, ErrDisabled) {
		t.Errorf("UpsertUser() err = %v, want ErrDisabled", err)
	}
	if _, _, err := p.UserByID(ctx, "user-1"); !errors.Is(err, ErrDisabled) {
		t.Errorf("UserByID() err = %v, want ErrDisabled", err)
	}
	if _, err := p.DevicesForUser(ctx, "user-1"); !errors.Is(err, ErrDisabled) {
		t.Errorf("DevicesForUser() err = %v, want ErrDisabled", err)
	}
	if _, _, err := p.NotifyAddress(ctx, "user-1"); !errors.Is(err, ErrDisabled) {
		t.Errorf("NotifyAddress() err = %v, want ErrDisabled", err)
	}
	if err := p.RevokeOwnedDevice(ctx, "user-1", "device-1"); !errors.Is(err, ErrDisabled) {
		t.Errorf("RevokeOwnedDevice() err = %v, want ErrDisabled", err)
	}
}

// TestUserStoreIsSatisfiedStructurally is the compile-time half of the seam:
// the method SET must be exactly the four this package adds for the users
// writer, and each must have the signature internal/auth declares. If either
// side drifts, this fails here rather than at the composition root.
//
// BE HONEST ABOUT WHAT IT CANNOT DO: reflect sees types, not parameter names,
// and UpsertUser's three strings are interchangeable as far as it is concerned —
// a swapped (subject, label) compiles cleanly and provisions the same human
// under a different identity. The order proof is data-level and lives in
// store_users_integration_test.go, where the pair comes back out of the row the
// upsert returned alongside the address, because widening the signature from two
// strings to three is exactly the change that makes an ordering mistake more
// likely rather than less.
func TestUserStoreIsSatisfiedStructurally(t *testing.T) {
	var p PG

	upsert := reflect.TypeOf(p.UpsertUser)
	if upsert != wantUpsertUserShape {
		t.Errorf("UpsertUser has type %v, want %v", upsert, wantUpsertUserShape)
	}
	byID := reflect.TypeOf(p.UserByID)
	if byID != wantUserByIDShape {
		t.Errorf("UserByID has type %v, want %v", byID, wantUserByIDShape)
	}
	if list := reflect.TypeOf(p.DevicesForUser); list != wantDevicesForUserShape {
		t.Errorf("DevicesForUser has type %v, want %v", list, wantDevicesForUserShape)
	}
	// NotifyAddress keeps the (…, bool, error) shape UserByID has, and pinning it
	// here is what stops a later "simplification" to (string, error) — which
	// would collapse a miss into an error and leave the delivery route with no
	// way to answer 204 for a user with no verified address.
	if addr := reflect.TypeOf(p.NotifyAddress); addr != wantNotifyAddressShape {
		t.Errorf("NotifyAddress has type %v, want %v", addr, wantNotifyAddressShape)
	}
	if revoke := reflect.TypeOf(p.RevokeOwnedDevice); revoke != wantRevokeOwnedDeviceShape {
		t.Errorf("RevokeOwnedDevice has type %v, want %v", revoke, wantRevokeOwnedDeviceShape)
	}

	// The two-row projection is the contract with internal/web's DeviceLister:
	// a row type this package owns, mapped onto whatever type that package
	// declares. Pinning the field types is what stops a silent widening —
	// LastUsedAt in particular must stay a POINTER, because "never used" is a
	// state the column represents with NULL and a non-nullable time.Time cannot.
	rowType := reflect.TypeOf(DeviceRow{})
	for _, field := range []struct {
		name string
		want reflect.Type
	}{
		{"ID", reflect.TypeOf("")},
		{"Name", reflect.TypeOf("")},
		{"CreatedAt", reflect.TypeOf(time.Time{})},
		{"LastUsedAt", reflect.TypeOf((*time.Time)(nil))},
	} {
		f, ok := rowType.FieldByName(field.name)
		if !ok {
			t.Errorf("DeviceRow has no field %s", field.name)
			continue
		}
		if f.Type != field.want {
			t.Errorf("DeviceRow.%s is %v, want %v", field.name, f.Type, field.want)
		}
	}
}

// The expected method types, spelled as ordinary function literals so a change
// to either side reads as a diff rather than as a string comparison. A method
// value's type does NOT carry the receiver, so each literal is a plain function
// of (ctx, …) — the shape TestPairingStoreMethodShapesArePinned pins for the pairing
// methods.
var (
	wantUpsertUserShape = reflect.TypeOf(func(context.Context, string, string, *string, bool) (User, error) {
		return User{}, nil
	})
	wantUserByIDShape = reflect.TypeOf(func(context.Context, string) (User, bool, error) {
		return User{}, false, nil
	})
	wantDevicesForUserShape = reflect.TypeOf(func(context.Context, string) ([]DeviceRow, error) {
		return nil, nil
	})
	wantNotifyAddressShape = reflect.TypeOf(func(context.Context, string) (string, bool, error) {
		return "", false, nil
	})
	wantRevokeOwnedDeviceShape = reflect.TypeOf(func(context.Context, string, string) error {
		return nil
	})
)

// TestUpsertSQLShape pins the four things the upsert has to be, none of which a
// unit test can prove on its own and all of which fail only against a real
// database when they are wrong:
//
//   - the conflict target names BOTH columns of the key. `ON CONFLICT
//     (oidc_subject)` alone infers nothing once 0004 dropped the bare-unique
//     constraint, and it would be the wrong key even while it existed;
//   - RETURNING id, because the caller needs the id and a zero-row result is a
//     scan failure rather than an empty answer;
//   - DO UPDATE, which is what makes a repeat login a no-op that still returns
//     the existing id;
//   - gen_random_uuid()::text, whose presence is what renumbers the bound
//     parameters — see the placeholder comment in store_users.go.
func TestUpsertSQLShape(t *testing.T) {
	for _, want := range []string{
		"INSERT INTO users",
		"ON CONFLICT (oidc_issuer_label, oidc_subject)",
		"DO UPDATE",
		"RETURNING id",
		"gen_random_uuid()::text",
	} {
		if !strings.Contains(upsertUserSQL, want) {
			t.Errorf("upsertUserSQL must contain %q, got:\n%s", want, upsertUserSQL)
		}
	}

	// The conflict target must not be a bare subject. 0004 dropped
	// users_oidc_subject_key, so a statement naming one column infers no index
	// at all and fails at prepare time with "no unique index matching".
	if strings.Contains(upsertUserSQL, "ON CONFLICT (oidc_subject)") {
		t.Errorf("upsertUserSQL conflicts on the bare subject, which 0004 dropped:\n%s", upsertUserSQL)
	}

	// No DO NOTHING. Combined with RETURNING it returns ZERO rows on a repeat
	// login, and the Scan then fails — the exact failure the DO UPDATE arm
	// exists to prevent.
	if strings.Contains(upsertUserSQL, "DO NOTHING") {
		t.Errorf("upsertUserSQL must not use DO NOTHING: with RETURNING it yields zero rows "+
			"on a repeat login, got:\n%s", upsertUserSQL)
	}

	// One statement. The interface's whole concurrency story is that two
	// concurrent first logins cannot create two rows, and that only holds if
	// there is one statement rather than a SELECT then an INSERT.
	if strings.Contains(strings.ToUpper(upsertUserSQL), "SELECT") {
		t.Errorf("upsertUserSQL must be a single statement, got:\n%s", upsertUserSQL)
	}
}

// TestUpsertPlaceholderNumbering pins the trap store_pairing.go's deviceSQL
// warns about. gen_random_uuid()::text occupies the first slot of the VALUES
// list, so the first BOUND parameter is $1 and it is the LABEL; $2 is the
// subject, $3 is the address and $4 is the verification flag. PostgreSQL
// renumbers per statement, and a statement whose lowest placeholder is $2 leaves
// an untyped $1 behind, which fails with SQLSTATE 42P18 — only against a real
// database.
//
// THE DOC COMMENT THIS TEST HAD WAS WRONG AND SAID THE OPPOSITE, which is worth
// recording because the mistake it described was a real one made once in this
// file's first draft: it claimed $1 was the subject and $2 the label, while
// store_users.go's own upsertUserSQL comment and its TestUpsertUserBindsLabelThenSubject
// integration test both say the label is first. The column list is the order,
// and the label is the first column after id.
//
// What a unit test can pin is the numbering itself and that the label is first,
// which is the half that does not need a server.
func TestUpsertPlaceholderNumbering(t *testing.T) {
	if !strings.Contains(upsertUserSQL, "VALUES (gen_random_uuid()::text, $1, $2, $3, $4)") {
		t.Errorf("upsertUserSQL must bind $1 to the label, $2 to the subject, $3 to the "+
			"email and $4 to email_verified, with gen_random_uuid()::text in the slot "+
			"before them, got:\n%s", upsertUserSQL)
	}

	// The four bound parameters are the whole vocabulary of this statement. A
	// renumbering instinct that "aligned" it with another statement would show up
	// as a $5, and a dropped column would show up as a missing one.
	for _, want := range []string{"$1", "$2", "$3", "$4"} {
		if !strings.Contains(upsertUserSQL, want) {
			t.Errorf("upsertUserSQL does not bind %s, got:\n%s", want, upsertUserSQL)
		}
	}
	if strings.Contains(upsertUserSQL, "$5") {
		t.Errorf("upsertUserSQL binds a fifth parameter, which the column list does not "+
			"have, got:\n%s", upsertUserSQL)
	}
}

// TestUserByIDSQLShape pins the read: the three columns the User type carries,
// keyed on the primary key, and nothing else. The projection is the part that
// matters — this read is behind a route that renders the row, and a credential
// column in it would be a credential in a response body.
//
// THE PROJECTION DOES NOT GAIN THE EMAIL, AND THAT IS A DECISION rather than an
// oversight. 0008's columns are written by the upsert and read by Task 3's
// delivery lookup, which filters on them; nothing in the tree renders a user's
// address, and widening this read would put an address into every response that
// carries a user row. A card that needs it adds it to that card's own query.
func TestUserByIDSQLShape(t *testing.T) {
	for _, want := range []string{"SELECT id, oidc_issuer_label, oidc_subject", "FROM users", "WHERE id = $1"} {
		if !strings.Contains(userByIDSQL, want) {
			t.Errorf("userByIDSQL must contain %q, got:\n%s", want, userByIDSQL)
		}
	}
	// The raw iss claim is an audit column and never a key, so it is not part of
	// what a reader of a user gets back. Pinning its absence keeps a future edit
	// from widening the projection into 0004's audit territory.
	if strings.Contains(userByIDSQL, "oidc_issuer ") {
		t.Errorf("userByIDSQL must not select the raw iss audit column, got:\n%s", userByIDSQL)
	}
	// Neither is the address, for the reason above.
	if strings.Contains(userByIDSQL, "email") {
		t.Errorf("userByIDSQL selects an email column: nothing in the tree renders a "+
			"user's address, and widening this read would put one into every response "+
			"carrying a user row, got:\n%s", userByIDSQL)
	}
}

// TestUserStaysComparable pins the property four whole-struct `==` comparisons in
// internal/auth/user_test.go depend on, and it is asserted HERE because this is
// the package that declares the type.
//
// User grew an `Email *string`, and a pointer keeps the type comparable. A slice
// or a map would not: `User{}` would stop compiling as a comparable operand, and
// the four tests that compare a whole User against the store's row would fail at
// BUILD time in a package this one cannot see. DeviceRow.LastUsedAt *time.Time is
// the in-repo precedent for a nullable column's Go shape, and it is the same
// reason: NULL has to be representable and the type has to stay usable.
func TestUserStaysComparable(t *testing.T) {
	userType := reflect.TypeOf(User{})
	if !userType.Comparable() {
		t.Fatalf("User is not comparable, and four tests in internal/auth/user_test.go " +
			"compare a whole User with ==: a field type that is not comparable would break " +
			"them at build time in a package internal/store cannot see")
	}

	email, ok := userType.FieldByName("Email")
	if !ok {
		t.Fatal("User has no Email field: 0008_users_email.sql added the column and the " +
			"writer path has nowhere to put what it read")
	}
	if email.Type != reflect.TypeOf((*string)(nil)) {
		t.Errorf("User.Email is %v, want *string: the column is nullable, and pgx refuses "+
			"a NULL into a non-nullable target (see store_users.go's UpsertUser comment)",
			email.Type)
	}

	verified, ok := userType.FieldByName("EmailVerified")
	if !ok {
		t.Fatal("User has no EmailVerified field")
	}
	// A POINTER, and the reason is the column rather than the claim: 0008 makes
	// email_verified nullable with no default, and pgx refuses a NULL into a
	// non-nullable target. The CLAIM was normalised once, at internal/oidc's
	// boundary, so this pointer carries the column's nullability and not a second
	// normalisation — the `*bool → bool` conversion is cmd/lever's
	// userStoreAdapter's, and it is the only one in the chain.
	if verified.Type != reflect.TypeOf((*bool)(nil)) {
		t.Errorf("User.EmailVerified is %v, want *bool: users.email_verified is nullable "+
			"with no default, and a bare bool cannot hold a NULL", verified.Type)
	}
}

// TestUpsertSQLBindsTheEmailColumns pins the widened statement's three new
// bindings, and the reason each is a separate needle rather than one "contains
// email" check is that they fail differently.
//
// The INSERT column list decides which value lands in which column; the DO UPDATE
// arm is what makes a REPEAT LOGIN refresh the address rather than keep the one
// from the first login; and the RETURNING list is what the Scan's targets follow,
// so a column added to the INSERT and not to the RETURNING list compiles and
// then fails to scan.
func TestUpsertSQLBindsTheEmailColumns(t *testing.T) {
	for _, want := range []struct {
		what, needle string
	}{
		{
			"the column list names all five, in the order the placeholders follow",
			"INSERT INTO users (id, oidc_issuer_label, oidc_subject, email, email_verified)",
		},
		{
			"the VALUES list binds four parameters after the uuid literal",
			"VALUES (gen_random_uuid()::text, $1, $2, $3, $4)",
		},
		{
			"the DO UPDATE arm refreshes the address on every login",
			"email = EXCLUDED.email",
		},
		{
			"and the verification flag with it, so a provider that turns verification on " +
				"does not leave a stale false behind",
			"email_verified = EXCLUDED.email_verified",
		},
		{
			"the RETURNING list carries both, because the Scan's targets follow its order",
			"RETURNING id, oidc_issuer_label, oidc_subject, email, email_verified",
		},
	} {
		if !strings.Contains(upsertUserSQL, want.needle) {
			t.Errorf("upsertUserSQL is missing %s: %q, got:\n%s", want.what, want.needle, upsertUserSQL)
		}
	}
}

// TestRevokeOwnedSQLShape pins the ownership predicate, which IS the security
// boundary and lives in the SQL rather than in a Go check the next caller can
// forget.
//
// The three clauses are one contract:
//
//	id = $1              which device
//	AND user_id = $2     whose device — without it any caller could revoke
//	                     anyone's, and the route that calls it takes only a device id
//	AND revoked_at IS NULL  the enumeration defence: "not yours" and "already
//	                     revoked" must be ONE answer, or the zero-row result leaks
//	                     which devices exist
//
// PairingService.RevokeDevice's own doc records the same reasoning for its
// third clause; the second is new here and is the reason this method is not
// RevokeDevice with a JOIN.
func TestRevokeOwnedSQLShape(t *testing.T) {
	for _, want := range []string{
		"UPDATE devices SET revoked_at = now()",
		"WHERE id = $1",
		"AND user_id = $2",
		"AND revoked_at IS NULL",
	} {
		if !strings.Contains(revokeOwnedDeviceSQL, want) {
			t.Errorf("revokeOwnedDeviceSQL must contain %q, got:\n%s", want, revokeOwnedDeviceSQL)
		}
	}

	// No RETURNING: the row count is the whole answer, and reading the row back
	// would give a caller a way to tell "not yours" from "already revoked" — the
	// distinction this method exists to collapse.
	if strings.Contains(strings.ToUpper(revokeOwnedDeviceSQL), "RETURNING") {
		t.Errorf("revokeOwnedDeviceSQL must not return a row: the row count is the answer and "+
			"a returned row would re-open the enumeration the predicate collapses, got:\n%s",
			revokeOwnedDeviceSQL)
	}
}

// TestDevicesForUserSQLShape pins the list query: it filters on user_id, sorts
// newest first, and projects no credential.
func TestDevicesForUserSQLShape(t *testing.T) {
	for _, want := range []string{"FROM devices", "WHERE user_id = $1", "ORDER BY created_at DESC"} {
		if !strings.Contains(devicesForUserSQL, want) {
			t.Errorf("devicesForUserSQL must contain %q, got:\n%s", want, devicesForUserSQL)
		}
	}
	for _, unwanted := range []string{"token_hash", "FOR UPDATE", "FOR SHARE", "SKIP LOCKED"} {
		if strings.Contains(devicesForUserSQL, unwanted) {
			t.Errorf("devicesForUserSQL contains %q: a list of a user's own devices needs no "+
				"credential column and no locking, got:\n%s", unwanted, devicesForUserSQL)
		}
	}
}

// TestUserRowsCarryNoCredential pins the projection at the type level, which is
// the half a SQL-shape assertion cannot: DeviceRow is what internal/web maps
// onto its own Device, so a credential field added to it is a credential on a
// website response.
func TestUserRowsCarryNoCredential(t *testing.T) {
	rowType := reflect.TypeOf(DeviceRow{})
	for i := range rowType.NumField() {
		name := strings.ToLower(rowType.Field(i).Name)
		for _, forbidden := range []string{"token", "hash", "secret", "code", "password"} {
			if strings.Contains(name, forbidden) {
				t.Errorf("DeviceRow.%s looks like a credential field; a row type behind a "+
					"website must not carry one", rowType.Field(i).Name)
			}
		}
	}
}

// TestNotifyAddressSQLShape pins the TWO predicates and the projection of the
// delivery lookup, and each half is here because dropping it breaks something a
// compiler cannot see.
//
//   - `AND email IS NOT NULL` is what makes the bare `string` scan safe. Both
//     columns are independently nullable (0008), so a row with
//     email_verified = true and email = NULL PASSES a bare `AND email_verified`
//     and hands a NULL to a target that cannot hold one — pgx refuses it at
//     RUNTIME, with no compile error, on the one route the card is about.
//   - `AND email_verified` is the delivery gate, and ADR 0008 puts it in SQL
//     rather than at login.
//   - the projection is `SELECT email`, NOT `SELECT $1`-adjacent: a bound
//     parameter cannot be scanned into, and the statement's only placeholder is
//     the WHERE clause's.
//
// The data-level proof — a verified address comes back, an unverified one and a
// NULL-email one do not — is in store_users_integration_test.go, because a
// WHERE clause over two nullable columns is only provable against a real server.
func TestNotifyAddressSQLShape(t *testing.T) {
	for _, want := range []string{
		"SELECT email FROM users",
		"WHERE id = $1",
		"AND email_verified",
		"AND email IS NOT NULL",
	} {
		if !strings.Contains(notifyAddressSQL, want) {
			t.Errorf("notifyAddressSQL must contain %q, got:\n%s", want, notifyAddressSQL)
		}
	}
	// ONE placeholder, and it is the WHERE clause's. A second one would be a
	// bind the statement never scans, and `SELECT $2` would be a runtime failure
	// rather than a test failure.
	if got := strings.Count(notifyAddressSQL, "$"); got != 1 {
		t.Errorf("notifyAddressSQL carries %d placeholders, want exactly 1: a bound "+
			"parameter cannot be scanned into, got:\n%s", got, notifyAddressSQL)
	}
	// No locking and no writes: this is a read on the notification path, and the
	// delivery route runs once per device request.
	for _, unwanted := range []string{"UPDATE", "FOR UPDATE", "FOR SHARE", "SKIP LOCKED", "RETURNING"} {
		if strings.Contains(strings.ToUpper(notifyAddressSQL), unwanted) {
			t.Errorf("notifyAddressSQL contains %q: the delivery lookup is a plain read of "+
				"one row, got:\n%s", unwanted, notifyAddressSQL)
		}
	}
}
