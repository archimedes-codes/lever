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

	if _, err := p.UpsertUser(ctx, "authentik", "sub-1"); !errors.Is(err, ErrDisabled) {
		t.Errorf("UpsertUser() err = %v, want ErrDisabled", err)
	}
	if _, _, err := p.UserByID(ctx, "user-1"); !errors.Is(err, ErrDisabled) {
		t.Errorf("UserByID() err = %v, want ErrDisabled", err)
	}
	if _, err := p.DevicesForUser(ctx, "user-1"); !errors.Is(err, ErrDisabled) {
		t.Errorf("DevicesForUser() err = %v, want ErrDisabled", err)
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
// and UpsertUser's two strings are interchangeable as far as it is concerned —
// a swapped (subject, label) compiles cleanly and provisions the same human
// under a different identity. The order proof is data-level and lives in
// store_users_integration_test.go, where the pair comes back out of the row the
// upsert returned.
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
	wantUpsertUserShape = reflect.TypeOf(func(context.Context, string, string) (User, error) {
		return User{}, nil
	})
	wantUserByIDShape = reflect.TypeOf(func(context.Context, string) (User, bool, error) {
		return User{}, false, nil
	})
	wantDevicesForUserShape = reflect.TypeOf(func(context.Context, string) ([]DeviceRow, error) {
		return nil, nil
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
// list, so the first BOUND parameter is $1 and it is the SUBJECT; $2 is the
// label. PostgreSQL renumbers per statement, and a statement whose lowest
// placeholder is $2 leaves an untyped $1 behind, which fails with SQLSTATE 42P18
// — only against a real database.
//
// What a unit test can pin is the numbering itself and that the subject is
// first, which is the half that does not need a server.
func TestUpsertPlaceholderNumbering(t *testing.T) {
	if !strings.Contains(upsertUserSQL, "VALUES (gen_random_uuid()::text, $1, $2)") {
		t.Errorf("upsertUserSQL must bind $1 to the subject and $2 to the label, with "+
			"gen_random_uuid()::text in the slot before them, got:\n%s", upsertUserSQL)
	}
	// No $3 and no $0: the statement binds exactly two parameters, and a
	// renumbering instinct that "aligned" it with another statement would show
	// up as a third placeholder.
	if strings.Contains(upsertUserSQL, "$3") {
		t.Errorf("upsertUserSQL must bind exactly two parameters, got:\n%s", upsertUserSQL)
	}
}

// TestUserByIDSQLShape pins the read: the three columns the User type carries,
// keyed on the primary key, and nothing else. The projection is the part that
// matters — this read is behind a route that renders the row, and a credential
// column in it would be a credential in a response body.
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
