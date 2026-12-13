// Package store — the users writer, and the two ownership-scoped device queries.
//
// The users writer: *PG's implementation of the users persistence this package
// owns, plus the two methods
// the website's web.DeviceLister needs — DevicesForUser and
// RevokeOwnedDevice.
//
// *PG does NOT satisfy auth.UserStore STRUCTURALLY, and there is no import of
// internal/auth here and there must never be one: the same dependency rule that
// keeps internal/auth out of store_pairing.go (ARCHITECTURE.md). The method
// NAMES match and the TYPES do not — store.UpsertUser returns store.User where
// auth.UserStore demands auth.User — so the compiler rejects the direct
// assignment and cmd/lever's userStoreAdapter copies the row across (auth's own
// user.go header records the same fact, and cmd/lever's web_test.go pins that
// the device-listing seam is not structural either). The seam still works with
// no import of internal/auth in either direction
// because every name in this file's surface is a type this package already has —
// string, time.Time, *time.Time, []DeviceRow and error. The one thing
// that looks like an exception, the User row type, is defined HERE and not in
// auth, for the reason spelled out at DeviceRow below.
//
// The methods are on *PG and NOT on the four-method store.Store interface, so
// Disabled gains no stub and "the server boots with no Postgres" holds by
// construction rather than by an ErrDisabled return someone could forget to
// write. Every method guards on p.pool == nil exactly as the pairing methods do.
//
// One subject per file, per AGENTS.md: store_pairing.go owns the pairing methods
// and the claim transaction, store_devices.go owns a device's self-read, and
// this file owns users and the ownership-scoped device queries.
package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// DeviceRow is one device, as the users-writer queries see it.
//
// WHY THIS PACKAGE OWNS ITS OWN ROW TYPE RATHER THAN RETURNING SOMETHING FROM
// internal/auth. internal/store must never import internal/auth, so it cannot
// return an auth type; and auth.CurrentDevice is not a candidate anyway — it is
// a device's OWN row (no id, because the caller already has it) and it filters
// revoked_at IS NULL, which a management list must not do: a list of an owner's
// devices that quietly dropped the revoked ones would hide the one row an owner
// most wants to see retired. So this package returns what IT owns and the
// website task maps it onto whatever type that package declares.
//
// It carries no credential, and TestUserRowsCarryNoCredential fails if one is
// ever added: this row is what internal/web renders, and a token_hash field here
// would be a token in a response body.
type DeviceRow struct {
	// ID is the devices.id primary key.
	ID string
	// Name is the human-supplied label, e.g. "work-laptop".
	Name string
	// CreatedAt is when the device paired.
	CreatedAt time.Time
	// LastUsedAt is the most recent authenticated request that was allowed to
	// stamp it, or nil if the device has never been seen since 0003 added the
	// column. It is a visibility signal only; nothing branches on it.
	LastUsedAt *time.Time
}

// User is one row of the users table, as this package sees it.
//
// It is defined here rather than imported from internal/auth because
// internal/store must never import internal/auth, and a UserStore whose method
// returns an auth type could not be satisfied from this package at all.
// internal/auth declares its own User with the same three fields, and the two
// are field-identical — but they are DIFFERENT TYPES, so auth.UserStore is NOT
// satisfied structurally: cmd/lever's userStoreAdapter copies one across (the
// build failing on the direct assignment is the only reason that is known
// rather than assumed). If either side grows a field, the adapter's compile
// breaks here rather than at runtime.
//
// Identity only: no email, no display name (ADR 0001 keeps `users` minimal) and
// no credential of any kind.
type User struct {
	// ID is the users.id primary key, a gen_random_uuid()::text.
	ID string
	// IssuerLabel is the configured namespace this subject is scoped under —
	// the operator's label, NOT the raw iss claim. 0004 keeps the raw claim in
	// an unkeyed audit column, which this type deliberately does not carry.
	IssuerLabel string
	// Subject is the provider's `sub` claim, verbatim.
	Subject string
}

// upsertUserSQL provisions a user, or returns the one that already exists.
//
// IT IS ONE STATEMENT, AND THAT IS THE CONCURRENCY STORY. Two concurrent first
// logins of the same (label, subject) pair both run this; PostgreSQL serialises
// them on the unique index, the loser sees the conflict and takes the DO UPDATE
// arm, and both get the same id. A select-then-insert would race, and there is
// no application lock to fall back on.
//
// THE DO UPDATE ARM IS NOT DECORATION. `ON CONFLICT DO NOTHING` combined with
// RETURNING returns ZERO rows on a conflict, and the Scan then fails — so a
// repeat login would error out for a user who already exists. Setting the label
// to EXCLUDED.oidc_issuer_label is a no-op on the pair that conflicted (it is
// equal by definition, which is what made them conflict) and it is what makes
// the statement return one row instead of none. TestUpsertUserTwiceReturnsTheSameID
// is the data-level proof.
//
// THE PLACEHOLDER NUMBERING IS THE SAME TRAP store_pairing.go's deviceSQL warns
// about, AND THE ARGUMENT ORDER IS THE OTHER ONE. gen_random_uuid()::text is a
// LITERAL in the VALUES list and occupies the first slot, so the first BOUND
// parameter is $1 = oidc_issuer_label and $2 = oidc_subject — the order the
// column list is in. PostgreSQL RENUMBERS the parameters of a statement, and a
// statement whose lowest placeholder is $2 has an untyped $1 in its renumbered
// form, which fails with SQLSTATE 42P18 — ONLY against a real database. Do not
// "align" the numbering with another statement's.
//
// The binding order was gotten wrong ONCE, in the first draft of this file, and
// the failure was silent rather than loud: $1 was passed the subject, so every
// row was stored with the label and subject in each other's column and every
// test that only counted rows still passed. It is the same class of mistake
// InsertPairingCode's doc comment warns about, and TestUpsertUserBindsLabelThenSubject
// — which reads the two columns back out of the row and asserts them separately —
// is what catches it.
//
// The conflict target names both columns because that is the key: 0004 replaced
// the bare `UNIQUE (oidc_subject)` with users_subject_idx over
// (oidc_issuer_label, oidc_subject), and ON CONFLICT infers the index by its
// columns, so no index name is spelled here. A one-column target infers nothing
// and fails at prepare time.
const upsertUserSQL = `INSERT INTO users (id, oidc_issuer_label, oidc_subject)
     VALUES (gen_random_uuid()::text, $1, $2)
   ON CONFLICT (oidc_issuer_label, oidc_subject)
     DO UPDATE SET oidc_issuer_label = EXCLUDED.oidc_issuer_label
   RETURNING id, oidc_issuer_label, oidc_subject`

// userByIDSQL reads one user by primary key. The projection is the three fields
// User carries and nothing more: 0004's raw `oidc_issuer` audit column is not a
// key and not part of what a reader of a user gets back.
const userByIDSQL = `SELECT id, oidc_issuer_label, oidc_subject FROM users WHERE id = $1`

// devicesForUserSQL lists an owner's devices, newest first.
//
// The `WHERE user_id = $1` is the ownership filter and it is the whole reason
// this is a query and not a table scan: the caller supplies a user id from a
// session row, never from a URL. Created_at is DEFAULT now() (0001), so the
// DESC is the only ordering lever available; nothing here re-audits a credential
// column, and no locking clause belongs on a read of somebody's own list.
const devicesForUserSQL = `SELECT id, name, created_at, last_used_at
     FROM devices
   WHERE user_id = $1
   ORDER BY created_at DESC`

// revokeOwnedDeviceSQL stamps revoked_at on a device that belongs to the caller.
//
// THE OWNERSHIP PREDICATE IS THIS STATEMENT'S SECURITY BOUNDARY and it lives in
// the SQL rather than in a Go check the next caller can forget: `AND user_id =
// $2`. The route that reaches this takes a DEVICE id, so without that clause
// any authenticated human could revoke any other human's machine.
//
// `AND revoked_at IS NULL` is the enumeration defence, and it is the same
// reasoning PairingService.RevokeDevice's own doc records: "not yours" and
// "already revoked" must be ONE answer. Distinguishing them would let a caller
// probe which device ids exist and which are already retired. The row count is
// therefore the whole answer, the statement carries no RETURNING, and zero rows
// is NOT an error — see RevokeOwnedDevice.
const revokeOwnedDeviceSQL = `UPDATE devices SET revoked_at = now()
     WHERE id = $1
       AND user_id = $2
       AND revoked_at IS NULL`

// UpsertUser returns the user for (issuerLabel, subject), creating the row on
// first sight and returning the existing one on every login after.
//
// ARGUMENT ORDER IS BINDING: (ctx, issuerLabel, subject). Both are strings, so
// a reordering here would NOT fail to compile — the pair would be provisioned
// under each other's identity. TestUpsertUserBindsLabelThenSubject is the
// data-level proof.
//
// The key is the PAIR, not the subject: the same `sub` under two labels is two
// humans (ADR 0003), which is why the label is never optional here even though
// the column has a DEFAULT of the empty string. internal/auth's UserService
// rejects an empty label before it reaches this method, because an empty label
// would DEDUP rather than error — every providerless caller would land on the
// same row.
//
// It cannot miss by construction: the statement inserts or updates, so it either
// returns a row or a real error. There is no found half to report.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) UpsertUser(ctx context.Context, issuerLabel, subject string) (User, error) {
	if p.pool == nil {
		return User{}, fmt.Errorf("store: upsert user: %w", ErrDisabled)
	}

	// The scan targets follow the RETURNING list's order in upsertUserSQL: id,
	// label, subject. All three are NOT NULL columns, so they scan into strings;
	// pgx refuses a NULL into a non-nullable target, which is why that matters
	// (see classifyClaimFailure in store_pairing.go for the rule at length).
	//
	// The two bind arguments follow the same order as the column list, so
	// (issuerLabel, subject) matches ($1, $2) — see upsertUserSQL.
	var user User
	err := p.pool.QueryRow(ctx, upsertUserSQL, issuerLabel, subject).
		Scan(&user.ID, &user.IssuerLabel, &user.Subject)
	if err != nil {
		// pgx.ErrNoRows means the statement returned no row, which this one
		// cannot do: both arms of the conflict return id, and that is exactly
		// what the DO UPDATE arm buys. It is handled rather than ignored so a
		// future edit that reintroduces DO NOTHING fails loudly here — with the
		// claim sentinels' vocabulary — instead of handing back a zero User that
		// looks like a provisioned account.
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, fmt.Errorf("store: upsert user: %w", ErrCodeNotFound)
		}
		return User{}, fmt.Errorf("store: upsert user: %w", err)
	}
	return user, nil
}

// UserByID returns the user with the given id. found is false when no row
// carries it, and that is not an error.
//
// A miss is a bool rather than pgx.ErrNoRows because internal/web consumes this
// and may import neither pgx nor a store sentinel — the same reasoning the
// auth-side UserStore interface gives. pgx.ErrNoRows is a proxy error and is
// matched with errors.Is, never with ==.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) UserByID(ctx context.Context, id string) (User, bool, error) {
	if p.pool == nil {
		return User{}, false, fmt.Errorf("store: user by id: %w", ErrDisabled)
	}

	var user User
	err := p.pool.QueryRow(ctx, userByIDSQL, id).
		Scan(&user.ID, &user.IssuerLabel, &user.Subject)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, false, nil
	}
	if err != nil {
		return User{}, false, fmt.Errorf("store: user by id %s: %w", id, err)
	}
	return user, true, nil
}

// DevicesForUser returns the devices owned by userID, newest first.
//
// The user id comes from a session row rather than from a request, so there is
// no ownership check to write: the query is scoped by construction. Revoked
// devices ARE included, unlike CurrentDevice's self-read — an owner's list is
// where a retired machine is meant to appear.
//
// An owner with no devices gets an empty slice and no error; that is a state,
// not a failure. Returns ErrDisabled when no pool exists.
func (p *PG) DevicesForUser(ctx context.Context, userID string) ([]DeviceRow, error) {
	if p.pool == nil {
		return nil, fmt.Errorf("store: devices for user: %w", ErrDisabled)
	}

	rows, err := p.pool.Query(ctx, devicesForUserSQL, userID)
	if err != nil {
		return nil, fmt.Errorf("store: devices for user %s: %w", userID, err)
	}
	defer rows.Close()

	// The scan targets follow devicesForUserSQL's column order. created_at is
	// NOT NULL and scans into time.Time; last_used_at is nullable with no
	// DEFAULT (0003) and scans into *time.Time, which is how "never used" is
	// representable at all.
	devices := []DeviceRow{}
	for rows.Next() {
		var row DeviceRow
		if err := rows.Scan(&row.ID, &row.Name, &row.CreatedAt, &row.LastUsedAt); err != nil {
			return nil, fmt.Errorf("store: devices for user %s: scan: %w", userID, err)
		}
		devices = append(devices, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: devices for user %s: %w", userID, err)
	}
	return devices, nil
}

// RevokeOwnedDevice stamps revoked_at on deviceID only if it belongs to userID.
// Zero rows affected is the same answer as "not yours", and it is NOT an error.
//
// WHAT THE TREE'S RevokeDevice DOES, AND WHY THIS ONE DIFFERS — stated plainly
// because they are twins and easy to conflate. *PG's RevokeDevice, in
// store_device_lookup.go, treats a zero-row result as a wrapped
// errDeviceNotRevocable, because its caller believes it just revoked a device it
// was told about and should find out if nothing changed. Here the zero-row result
// carries TWO possible meanings —
// the device is not the caller's, or it was already revoked — and telling them
// apart is exactly what the enumeration defence forbids. So this method returns
// nil for both and lets the caller decide, which is the same contract
// PairingService.RevokeDevice's doc describes ("zero rows … both are reported
// as 'nothing changed' rather than distinguished") expressed at the store.
//
// The ownership predicate is in the SQL, not here: see revokeOwnedDeviceSQL. A
// Go-side check would be a second place to get it wrong.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) RevokeOwnedDevice(ctx context.Context, userID, deviceID string) error {
	if p.pool == nil {
		return fmt.Errorf("store: revoke owned device: %w", ErrDisabled)
	}

	// The row count is deliberately not read. Reading it would invite someone to
	// turn "no rows" back into an error, which would re-open the distinction the
	// WHERE clause exists to collapse.
	if _, err := p.pool.Exec(ctx, revokeOwnedDeviceSQL, deviceID, userID); err != nil {
		return fmt.Errorf("store: revoke owned device %s: %w", deviceID, err)
	}
	return nil
}
