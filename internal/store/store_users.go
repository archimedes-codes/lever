// Package store — the users writer, the two ownership-scoped device queries, and
// the one read that resolves a human's delivery address.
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
// string, bool, time.Time, *time.Time, *string, []DeviceRow and error. The one
// thing that looks like an exception, the User row type, is defined HERE and not
// in auth, for the reason spelled out at DeviceRow below.
//
// The methods are on *PG and NOT on the four-method store.Store interface, so
// Disabled gains no stub and "the server boots with no Postgres" holds by
// construction rather than by an ErrDisabled return someone could forget to
// write. Every method guards on p.pool == nil exactly as the pairing methods do.
//
// One subject per file, named for its subject, per AGENTS.md: store_pairing.go owns
// the pairing methods and the claim transaction, store_devices.go owns a device's
// self-read, store_notify_queue.go owns the outbox, and this file owns users, the
// ownership-scoped device queries and the delivery lookup.
//
// THE OUTBOX PREDICTION ABOVE HAS FIRED, and correcting it in the same commit is the
// point rather than a doc chore. This header used to say "NotifyAddress did NOT earn
// a store_notify.go of its own … a second file would earn its place when an outbox or
// a cooldown made the subject real rather than now." The outbox landed:
// 0009_notification_queue.sql is a table whose whole subject is what this file's
// address lookup answers, and internal/store/store_notify_queue.go is the file it
// earned. NotifyAddress STAYS HERE, because it is still a `users` column read and the
// queue resolves an address THROUGH it rather than reading one itself — the split is
// by subject, not by caller.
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
// internal/auth declares its own User and the two are FIELD-FOR-FIELD IDENTICAL —
// ID, IssuerLabel, Subject, Email, EmailVerified — but they are DIFFERENT TYPES,
// so auth.UserStore is NOT satisfied structurally: cmd/lever's userStoreAdapter
// copies one across (the build failing on the direct assignment is the only reason
// that is known rather than assumed). If either side grows a field, the adapter's
// compile breaks here rather than at runtime.
//
// IDENTITY AND ONE ADDRESS, AND NO CREDENTIAL OF ANY KIND. The address and its
// verification flag came in with 0008_users_email.sql and ADR 0008, which reverses
// the "no email" half of ADR 0001/0003's minimal-`users` decision; the display
// name half stands. Both are POINTERS because both columns are independently
// nullable and pgx has to be able to scan a NULL into each — and the flag is
// ALREADY normalised, once, at the claim boundary in internal/oidc, so the
// `*bool → bool` conversion happens in cmd/lever's userStoreAdapter rather than
// here. See the field comments.
type User struct {
	// ID is the users.id primary key, a gen_random_uuid()::text.
	ID string
	// IssuerLabel is the configured namespace this subject is scoped under —
	// the operator's label, NOT the raw iss claim. 0004 keeps the raw claim in
	// an unkeyed audit column, which this type deliberately does not carry.
	IssuerLabel string
	// Subject is the provider's `sub` claim, verbatim.
	Subject string
	// Email is the `email` claim the provider sent, or nil when it sent none.
	//
	// IT IS A POINTER BECAUSE THE COLUMN IS NULLABLE, AND THE NIL IS THE FACT
	// RATHER THAN A MISSING VALUE: NULL is "this provider sent no email claim, or
	// this user has not logged in since 0008 existed", and a pointer to the empty
	// string is a different statement that no query in the tree can tell apart
	// from an address. store_users.go's UpsertUser comment states the rule it
	// follows — "pgx refuses a NULL into a non-nullable target" — and
	// DeviceRow.LastUsedAt *time.Time is the in-repo precedent for a nullable
	// column's Go shape.
	//
	// Nothing in this package bounds its length; auth.UserService.Provision does,
	// at 320 bytes.
	Email *string
	// EmailVerified is the `email_verified` claim as it stands in the column, and
	// it is a POINTER because that column is nullable with no default (0008) and
	// pgx refuses a NULL into a non-nullable target — the rule UpsertUser's own
	// comment states, and DeviceRow.LastUsedAt *time.Time is the in-repo precedent
	// for a nullable column's Go shape.
	//
	// THE CLAIM WAS ALREADY NORMALISED ONCE, at internal/oidc's claim boundary by
	// stringAsBool, so this pointer is not a second normalisation — it is the
	// column's nullability. The `*bool → bool` conversion happens in ONE place,
	// cmd/lever's userStoreAdapter.UpsertUser literal, which is the seam between
	// the row type this package owns and the one internal/auth declares.
	//
	// nil means "the provider made no claim, or this row predates 0008", and it is
	// the same answer as false to the only question the delivery gate asks. Nothing
	// in this package branches on it: the gate is a WHERE clause.
	EmailVerified *bool
}

// upsertUserSQL provisions a user, or returns the one that already exists.
//
// IT IS ONE STATEMENT, AND THAT IS THE CONCURRENCY STORY. Two concurrent first
// logins of the same (label, subject) pair both run this; PostgreSQL serialises
// them on the unique index, the loser sees the conflict and takes the DO UPDATE
// arm, and both get the same id. A select-then-insert would race, and there is
// no application lock to fall back on.
//
// THE DO UPDATE ARM IS NOT DECORATION, AND IT IS NO LONGER A NO-OP — BOTH HALVES
// HAVE TO BE SAID, BECAUSE THE FIRST HALF OF THE SENTENCE THIS COMMENT USED TO
// CARRY STOPPED BEING TRUE WHEN THE ADDRESS ARRIVED.
//
// What still holds is the arm's PURPOSE. `ON CONFLICT DO NOTHING` combined with
// RETURNING returns ZERO rows on a conflict, and the Scan then fails — so a
// repeat login would error out for a user who already exists. Assigning to
// EXCLUDED is what makes the statement return one row instead of none, and
// TestUpsertUserTwiceReturnsTheSameID is the data-level proof.
//
// What stopped holding is the old claim that the assignment "is a no-op on the
// pair that conflicted (it is equal by definition, which is what made them
// conflict)". That was true of oidc_issuer_label, which is half the conflict key
// and therefore equal on every conflicting row. It is NOT true of `email`: the
// address is not part of the key and it changes whenever a human changes it at
// their provider, so this arm now REFRESHES it on every login. That is the wanted
// behaviour — a human who moved address is notified at the new one — and it makes
// `email` the first MUTABLE column in `users`, so there is no in-repo precedent
// for an audit history of one and ADR 0008 records the absence rather than
// pretending the column is append-only.
//
// THE PLACEHOLDER NUMBERING IS THE SAME TRAP store_pairing.go's deviceSQL warns
// about, AND THE ARGUMENT ORDER IS THE OTHER ONE. gen_random_uuid()::text is a
// LITERAL in the VALUES list and occupies the first slot, so the first BOUND
// parameter is $1 = oidc_issuer_label and $2 = oidc_subject, then $3 = email and
// $4 = email_verified — the order the column list is in. PostgreSQL RENUMBERS
// the parameters of a statement, and a statement whose lowest placeholder is $2
// has an untyped $1 in its renumbered form, which fails with SQLSTATE 42P18 —
// ONLY against a real database. Do not "align" the numbering with another
// statement's.
//
// THE BINDING ORDER WAS GOTTEN WRONG ONCE, in the first draft of this file, and
// the failure was silent rather than loud: $1 was passed the subject, so every row
// was stored with the label and subject in each other's column and every test that
// only counted rows still passed. It is the same class of mistake
// InsertPairingCode's doc comment warns about.
//
// IT IS NOW FOUR INTERCHANGEABLE-ISH PARAMETERS AND THREE OF THEM ARE STRINGS,
// WHICH IS A WIDER HAZARD THAN TWO WERE: UpsertUser(ctx, label, email, subject)
// and UpsertUser(ctx, label, subject, email) both compile. TestUpsertUserBindsLabelThenSubject
// reads ALL THREE back out of the row rather than two, and that widening of the
// test is what keeps this card's central guarantee tested rather than assumed.
//
// The conflict target names both columns because that is the key: 0004 replaced
// the bare `UNIQUE (oidc_subject)` with users_subject_idx over
// (oidc_issuer_label, oidc_subject), and ON CONFLICT infers the index by its
// columns, so no index name is spelled here. A one-column target infers nothing
// and fails at prepare time. The address is NOT in the target and carries no
// uniqueness constraint at all — 0008_users_email.sql section 3 gives the four
// reasons, the first of which is OIDC Core §5.1's "MUST NOT rely upon this value
// being unique".
const upsertUserSQL = `INSERT INTO users (id, oidc_issuer_label, oidc_subject, email, email_verified)
     VALUES (gen_random_uuid()::text, $1, $2, $3, $4)
   ON CONFLICT (oidc_issuer_label, oidc_subject)
     DO UPDATE SET oidc_issuer_label = EXCLUDED.oidc_issuer_label,
                   email = EXCLUDED.email,
                   email_verified = EXCLUDED.email_verified
   RETURNING id, oidc_issuer_label, oidc_subject, email, email_verified`

// userByIDSQL reads one user by primary key. The projection is the three fields
// this read returns and nothing more — id, label, subject — which is NOT every
// field User carries: 0004's raw `oidc_issuer` audit column is not a key, and
// 0008's two columns are not part of what this read gives back either.
//
// IT DOES NOT PROJECT THE ADDRESS, AND THAT IS A DECISION RATHER THAN AN
// OVERSIGHT. 0008's two columns are WRITTEN by upsertUserSQL and READ by the
// delivery lookup the notifications card adds beside it, which filters on both.
// Nothing in the tree renders a user's address, and widening this read would put
// one into every response that carries a user row. A card that needs it adds it to
// that card's own query, and TestUserByIDSQLShape pins the absence.
const userByIDSQL = `SELECT id, oidc_issuer_label, oidc_subject FROM users WHERE id = $1`

// notifyAddressSQL resolves ONE user's delivery address, or says there is none.
//
// THIS IS THE ONLY READ IN THE TREE THAT PROJECTS THE ADDRESS, and that is the
// shape the column wants: userByIDSQL deliberately does not, because it sits
// behind a route that renders a user row and TestUserByIDSQLShape pins the
// absence from both sides.
//
// TWO PREDICATES, AND EACH HAS ITS OWN JOB — `AND email_verified` ALONE IS NOT
// ENOUGH, and a future reader who drops either one breaks a DIFFERENT thing.
//
//   - `AND email IS NOT NULL` is what makes the bare `string` scan safe. Both
//     columns are independently nullable (0008), so a row with
//     email_verified = true and email = NULL PASSES a bare `AND email_verified`
//     and hands a NULL to a target that cannot hold one — which
//     store_users.go's UpsertUser comment says pgx refuses, at runtime, with no
//     compile error. The predicate is what turns a possible runtime failure into
//     an ordinary miss.
//   - `AND email_verified` is the DELIVERY GATE, and ADR 0008 puts it here rather
//     than at login: a login refusal would have to arrive as
//     callbackAuditExchangeFailed, which maps every verification failure to one
//     audit reason and one 401, and would leak which humans have verified
//     addresses through a timing-and-count side channel.
//
// On a nullable `boolean`, `AND email_verified` yields NULL for a NULL column
// and a WHERE clause returns only rows whose predicate is TRUE — so an unverified
// OR never-claimed address is a miss, and no `IS TRUE` spelling is needed.
//
// THE PROJECTION IS ONE COLUMN AND IT IS NOT $1: a bound parameter cannot be
// scanned into, which is the trap userByIDSQL's own `WHERE id = $1` invites
// someone to copy.
const notifyAddressSQL = `SELECT email FROM users
     WHERE id = $1 AND email_verified AND email IS NOT NULL`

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
// ARGUMENT ORDER IS BINDING: (ctx, issuerLabel, subject, email, emailVerified).
// THREE OF THOSE FIVE ARE INTERCHANGEABLE AS FAR AS THE COMPILER IS CONCERNED, and
// the widening from two strings to three is what makes that a live hazard rather
// than a theoretical one — UpsertUser(ctx, label, email, subject) and
// UpsertUser(ctx, label, subject, email) both build. TestUpsertUserBindsLabelThenSubject
// is the data-level proof and it reads all three columns back out of the row.
//
// The key is the PAIR, not the subject: the same `sub` under two labels is two
// humans (ADR 0003), which is why the label is never optional here even though
// the column has a DEFAULT of the empty string. internal/auth's UserService
// rejects an empty label before it reaches this method, because an empty label
// would DEDUP rather than error — every providerless caller would land on the
// same row.
//
// email is nil for "the provider sent no email claim" and that arrives as SQL
// NULL, which is a different row from one holding the empty string: the delivery
// lookup filters `email IS NOT NULL`, and TestUpsertUserLeavesAnAbsentEmailAsNULL
// is the data-level proof of the direction. emailVerified is a plain bool because
// it was normalised once at the claim boundary in internal/oidc.
//
// The DO UPDATE arm REFRESHES both on a repeat login, so a human who changed
// address at their provider gets the new one on their next login rather than
// never — see upsertUserSQL's comment for why that stopped being a no-op.
//
// It cannot miss by construction: the statement inserts or updates, so it either
// returns a row or a real error. There is no found half to report.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) UpsertUser(ctx context.Context, issuerLabel, subject string, email *string, emailVerified bool) (User, error) {
	if p.pool == nil {
		return User{}, fmt.Errorf("store: upsert user: %w", ErrDisabled)
	}

	// The scan targets follow the RETURNING list's order in upsertUserSQL: id,
	// label, subject, email, email_verified. The first three are NOT NULL columns
	// and scan into strings; the last two are nullable with no default (0008) and
	// scan into *string and *bool, because pgx refuses a NULL into a non-nullable
	// target — see classifyClaimFailure in store_pairing.go for the rule at length.
	//
	// The four bind arguments follow the same order as the column list, so
	// (issuerLabel, subject, email, emailVerified) matches ($1, $2, $3, $4) — see
	// upsertUserSQL.
	var user User
	err := p.pool.QueryRow(ctx, upsertUserSQL, issuerLabel, subject, email, emailVerified).
		Scan(&user.ID, &user.IssuerLabel, &user.Subject, &user.Email, &user.EmailVerified)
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

// NotifyAddress returns one user's delivery address and whether they have one.
//
// address is "" whenever found is false, and the three causes of that — "no
// email value", "email_verified is not true" and "no such user" — are ONE answer
// ON PURPOSE. Telling them apart would let a caller learn which humans have
// unverified addresses, which is exactly the distinction the enumeration defence
// in revokeOwnedDeviceSQL collapses for a different reason.
//
// THE FOUND BOOL IS REQUIRED AND NOT A CONVENIENCE, and the citation is this
// file's own: UserByID's doc argues it for the same shape — "a miss is a bool
// rather than pgx.ErrNoRows because internal/web consumes this and may import
// neither pgx nor a store sentinel". internal/server consumes NotifyAddress
// through a narrow collaborator interface and imports neither pgx nor a sentinel,
// so the same rule binds, and returning (string, error) would make this the only
// method in the package that collapses three states into one while the file
// argues against its own convention.
//
// THE CALLER MAPS THE MISS TO A STATUS, and what the tree maps it to is 204: a
// miss is not a client error, and the deployment where nothing is verified (ADR
// 0008's authentik cost) is a silent no-op rather than an outage. An EMPTY address
// is NEVER handed to a notifier to "let it fail" — notify.Message.Validate
// rejects an empty To, so the caller would answer 500 for a perfectly normal
// state.
//
// The two predicates and the reason for each are in notifyAddressSQL's doc.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) NotifyAddress(ctx context.Context, userID string) (address string, found bool, err error) {
	if p.pool == nil {
		return "", false, fmt.Errorf("store: notify address: %w", ErrDisabled)
	}

	// A bare string, and safe BECAUSE of the `AND email IS NOT NULL` predicate
	// above: every row this statement can return carries a non-NULL email, so
	// there is no NULL for pgx to refuse.
	err = p.pool.QueryRow(ctx, notifyAddressSQL, userID).Scan(&address)
	if errors.Is(err, pgx.ErrNoRows) {
		// The miss. Not an error, and not a sentinel: the handler has exactly one
		// answer for it, so it needs no identity to branch on.
		return "", false, nil
	}
	if err != nil {
		// The user id is in the wrap because it is NOT a secret — it is a
		// gen_random_uuid() and it already appears in the request log's route
		// field's subject — and an address would be. Never log or return one.
		return "", false, fmt.Errorf("store: notify address for %s: %w", userID, err)
	}
	return address, true, nil
}
