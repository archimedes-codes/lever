// The notification-credentials store: one opaque sealed credential per
// (user, channel), a CAS write, a version-checked delete, and an
// operator-scoped keyset walk for the re-wrap.
//
// FOUR METHODS, AND THEY ARE ON *PG AND NOT ON THE FOUR-METHOD store.Store
// interface, for the rule every method since 0002 follows and store_users.go's
// header states: Disabled gains no stub, so "the server boots with no Postgres"
// holds by construction rather than by four ErrDisabled returns someone could
// forget to write. The FOURTH is the odd one out and the difference is why it
// is named here rather than left to be discovered: the first three are
// tenant-scoped and every one carries `WHERE user_id = $1`, while
// ListNotificationCredentialsAfter is the ONE statement with no ownership
// predicate — an operator-scoped walk for the re-wrap tool, bounded by a
// required LIMIT and keyset-paged on (user_id, channel).
//
// THE CONCURRENCY MECHANISM IS claimSQL's, VERBATIM IN SPIRIT: zero rows
// affected is the loss signal, not an error. PostgreSQL re-evaluates the WHERE
// clause against the newest committed tuple version (EvalPlanQual), so two
// concurrent writes of one (user, channel) version cannot both succeed. The
// rejections store_pairing.go records for the claim transfer unchanged — no
// SERIALIZABLE, no FOR SHARE, no SKIP LOCKED, and no FOR UPDATE, which would
// hold a row lock across the website's round trip.
//
// ENCRYPTION IS NOT IN THIS FILE, and that is the boundary a reader is most
// likely to mistake for an omission. The store stores and returns BYTES:
// notification_credentials.credential is jsonb NOT NULL, and what is inside it
// is whatever internal/notifycred decided to seal — normally a base64
// ciphertext string, which is why a `jsonb` column holding opaque text is the
// intended state and not a bug. This package must never import
// internal/notifycred: the store's job is a faithful round trip of an opaque
// value plus an integer version, and it is internal/notifycred's job to decide
// what the value means. The composition root performs the key decoding with
// settings.DecodeMasterKey and hands the bytes to the cipher.
//
// THE OWNERSHIP PREDICATE IS IN EVERY TENANT-SCOPED STATEMENT, on the rule
// revokeOwnedDeviceSQL states: it lives in the SQL rather than in a Go check
// the next caller can forget. There is one row per (user, channel) — the
// composite primary key, 0012 — so the predicate is what keeps a write from
// landing on somebody else's credential. The one exception is
// ListNotificationCredentialsAfter, whose missing predicate is a decision
// rather than an oversight — see its doc comment.
//
// One subject per file, per AGENTS.md: this file owns
// notification_credentials. Its tests mirror it —
// store_notification_credentials_test.go with no database and
// store_notification_credentials_integration_test.go behind `integration`.

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrNotificationCredentialConflict means a compare-and-swap lost: the row was
// written at a newer version between the reader's read and this write, or a
// conflicting insert won the primary key. Zero rows affected is the signal, and
// it is the same mechanism claimSQL documents — PostgreSQL re-evaluates the
// WHERE clause against the newest committed tuple version (EvalPlanQual).
//
// It is declared HERE rather than in store_errors.go because this card owns
// only its own files: the sentinel is a value a caller above the HTTP layer
// branches on, and every error this package returns is wrapped with %w, never
// with %v, so errors.Is stays transparent through every layer. Callers tell
// "stale" from "created" by identity, never by message.
//
// IT IS NOT THE LABEL FOR EVERY FAILED WRITE. A first write whose owner does
// not exist arrives as SQLSTATE 23503 and is returned as an ordinary wrapped
// error, not as this sentinel: the missing-owner arm is a server-side fact, and
// labelling it as a stale version would lie about a state the store can see.
var ErrNotificationCredentialConflict = errors.New("store: notification credential version conflict")

// NotificationCredentialRow is one notification_credentials row as the store
// reads it: the owner and channel alongside the sealed value, the enabled
// flag, the version and the timestamp.
//
// Sealed is CIPHERTEXT AS STORED, like SettingsView's Document is. This
// package holds bytes and internal/notifycred decides what they are — see the
// file header's "ENCRYPTION IS NOT IN THIS FILE". The row carries no
// plaintext field and no credential-shaped field beyond the sealed value
// itself, because this value is what the re-wrap walks and what the resolver
// opens; a plaintext-shaped field here would be a plaintext in a response
// body.
type NotificationCredentialRow struct {
	// UserID is the row's owner. It is half of the composite primary key and
	// half of the walk's keyset cursor.
	UserID string
	// Channel is the row's channel, one of discord, slack or pushover — the
	// same spelling internal/notifycred.Channel uses and the same spelling the
	// schema's CHECK constraint admits.
	Channel string
	// Sealed is the stored value as bytes. lever does not parse it; in
	// production that is internal/notifycred's sealed ciphertext.
	Sealed json.RawMessage
	// Enabled is the row's enabled flag. A disabled row still holds its sealed
	// bytes — disabling preserves the credential so re-enabling does not
	// require the secret again — and ReadNotificationCredential returns it.
	Enabled bool
	// Version is the row's CAS version, so a write can compare-and-swap against
	// the version it last read.
	Version int64
	// UpdatedAt is when the row was last written, the database's clock (now()
	// in both the insert and the update), so it cannot disagree with the
	// version the store wrote.
	UpdatedAt time.Time
}

// readSQL reads one (user, channel) row, its sealed value, its enabled flag,
// its version and when it was written.
//
// THE OWNERSHIP PREDICATE IS THIS STATEMENT'S SECURITY BOUNDARY and it lives
// in the SQL rather than in a Go check the next caller can forget, per the
// rule revokeOwnedDeviceSQL states: `WHERE user_id = $1 AND channel = $2`.
// notification_credentials has ONE row per (user, channel) — the composite
// primary key, 0012 — so the predicate is not a filter over many rows but the
// whole address of the one row that is the caller's; drop it and the statement
// reads whichever row the planner happens to return.
//
// No locking clause. A read of the caller's own credential is not the claim's
// concurrency story reaching for a statement that needs none, and no
// transaction text belongs here: pgx manages the block, and hand-written BEGIN
// is how you get "there is already a transaction in progress".
//
// credential is scanned into json.RawMessage rather than decoded: the store
// does not parse the value (see the file header), and a RawMessage is the
// bytes as they came back.
const readNotificationCredentialSQL = `SELECT credential, enabled, version, updated_at
   FROM notification_credentials
  WHERE user_id = $1
    AND channel = $2`

// writeSQL is the CAS: one (user, channel) row, at the version the caller last
// read, or nothing.
//
// THE OWNERSHIP PREDICATE IS THIS STATEMENT'S SECURITY BOUNDARY, on the rule
// revokeOwnedDeviceSQL states — `WHERE user_id = $1 AND channel = $2 AND
// version = $3`, the ownership clauses first and the version last. It lives in
// the SQL rather than in a Go check the next caller can forget, and here it is
// the whole of the concurrency story: without `AND version = $3` this is an
// unconditional write and two devices would silently overwrite each other.
//
// ZERO ROWS AFFECTED IS THE LOSS SIGNAL, NOT AN ERROR, and the mechanism is
// claimSQL's verbatim: PostgreSQL re-evaluates this WHERE clause against the
// newest committed tuple version (EvalPlanQual), so two concurrent writes of
// one version cannot both succeed. What is NOT an error is what distinguishes
// this file from a retry loop; what the zero rows MEAN is decided in
// WriteNotificationCredential, because zero rows has two causes there and one
// of them is a first write.
//
// THIS IS THE ONE DEPARTURE FROM claimSQL, AND IT IS DELIBERATE: this statement
// carries a RETURNING clause and claimSQL's does not. claimSQL skips RETURNING
// because "pgx's Exec throws result rows away and the zero-row result IS the
// signal the claim branches on"; the write needs the NEW version and its
// updated_at back, and the zero-row result is handled by pgx.ErrNoRows on the
// scan rather than by a RowsAffected count — so there is no Exec here to throw
// the row away. Both halves of the shape have a precedent in this package:
// writeSQL in store_settings.go and deviceSQL are both QueryRow-with-RETURNING.
//
// version = version + 1 is the counter's only writer, and it is written by the
// statement that proved the version it is replacing — not read into Go and
// written back, which would be a second race. updated_at is now() for the
// reason claimSQL uses now(): the app clock and the DB clock must not disagree
// about when the row moved.
//
// THE PLACEHOLDER NUMBERING starts at the first BOUND parameter, per
// deviceSQL's warning: $1 is the owner, $2 the channel, $3 the expected version
// and $4 the sealed value. There is no expression occupying a slot ahead of
// them the way gen_random_uuid()::text does in deviceSQL and upsertUserSQL, so
// $1..$4 is simply "numbering starts at the first bound parameter" — and the
// failure of getting that wrong (an untyped leftover) is SQLSTATE 42P18, which
// appears only against a real database. store_sql_placeholders_test.go's AST
// walk checks the contiguity automatically.
const writeNotificationCredentialSQL = `UPDATE notification_credentials
   SET credential = $4, enabled = $5, version = version + 1, updated_at = now()
 WHERE user_id = $1
   AND channel = $2
   AND version = $3
RETURNING version, updated_at`

// firstWriteSQL is the create-if-absent half of the write: expectedVersion "0"
// on a (user, channel) with no row.
//
// THE OWNERSHIP PREDICATE IS THIS STATEMENT'S SECURITY BOUNDARY, in the shape
// an INSERT has it: `user_id` and `channel` are the $1 and $2 in both the
// column list and the VALUES list, on revokeOwnedDeviceSQL's rule that the
// owner belongs in the statement rather than in a Go check the next caller can
// forget. It is a foreign key to users (id) with ON DELETE CASCADE (0012), so
// an INSERT naming an owner that does not exist fails with SQLSTATE 23503
// rather than creating an orphan — the tenant check is the database's, not
// this package's.
//
// version is written as the LITERAL 1, not 0 and not a parameter. Zero means
// "no row" (0012 section 5) and a row that exists HAS been written, so the
// first version is one; writing 0 here would leave a row whose version claims
// it was never touched, and a client writing at 0 against it would then win
// the CAS on a row it had never read. There is no placeholder for it because
// there is nothing to bind: the value is a property of "this is the first
// write".
//
// updated_at is now() rather than the column DEFAULT for symmetry with
// writeNotificationCredentialSQL's `updated_at = now()`: one clock writes the row, either way it
// arrived here.
//
// NO ON CLAUSE, AND THAT IS A CHOICE THIS FILE MAKES ONCE. Two devices of one
// user both writing one channel at version 0 race here, and the loser takes
// the primary key conflict — which WriteNotificationCredential treats as the
// conflict it is, alongside the missing-owner 23503, rather than trying to
// tell the two apart by constraint name. `ON CONFLICT (user_id, channel) DO
// UPDATE` would have made the loser's write win the row instead, which is a
// silently discarded write; `DO NOTHING` with a RETURNING clause yields zero
// rows and a scan failure, the exact shape upsertUserSQL's doc refuses for the
// same reason.
//
// The placeholder numbering starts at the first bound parameter, $1 the owner,
// $2 the channel, $3 the enabled flag and $4 the sealed value; nothing
// precedes them in the column list that would renumber them.
const firstWriteSQL = `INSERT INTO notification_credentials (user_id, channel, credential, enabled, version, updated_at)
     VALUES ($1, $2, $4, $3, 1, now())
RETURNING version, updated_at`

// deleteSQL is the conditional delete: the (user, channel) row goes away ONLY
// IF it is at the version the caller last read.
//
// THE OWNERSHIP PREDICATE IS THIS STATEMENT'S SECURITY BOUNDARY, on the rule
// revokeOwnedDeviceSQL states, and it is the same shape as writeNotificationCredentialSQL's:
// `WHERE user_id = $1 AND channel = $2 AND version = $3`. A delete that
// matched only the owner and channel would be an unconditional delete, and a
// caller who read a stale version would delete a credential somebody else just
// wrote. The version predicate is the whole of the concurrency story, for the
// same EvalPlanQual reason writeSQL gives.
//
// It is a DELETE and not a stamp, for the reason ADR 0003 gives for sessions:
// a credential has no audit history to keep, and 0012 keys the table on its
// owner with ON DELETE CASCADE, so the row's life is exactly the owner's. The
// "disable" action is a different verb — it is writeNotificationCredentialSQL with enabled=false,
// which preserves the sealed bytes.
//
// No credential content and no version is named in any error from this
// statement, and none may be added: the statement binds identity (user, channel)
// and an integer, and the sealed value itself must never reach a log line.
const deleteNotificationCredentialSQL = `DELETE FROM notification_credentials
 WHERE user_id = $1
   AND channel = $2
   AND version = $3`

// deleteProbeSQL reads back ONLY the version of a (user, channel) row, for the
// one purpose DeleteNotificationCredential has: to tell "no row" apart from
// "a row at another version" AFTER the conditional delete matched zero rows.
//
// IT RETURNS NO TENANT DATA. The projection is the version alone — not the
// sealed value, not the enabled flag, not the timestamp — because the caller
// already knows the (user, channel) it asked about and the only fact it needs
// is whether a row exists at another version. Returning the credential here
// would put ciphertext into a code path whose only job is to classify a
// conflict, which is the enumeration defence revokeOwnedDeviceSQL states: a
// caller must not be able to probe which users have credentials by watching
// what comes back.
const deleteProbeSQL = `SELECT version FROM notification_credentials
 WHERE user_id = $1
   AND channel = $2`

// listNotificationCredentialsAfterSQL walks notification_credentials in
// (user_id, channel) order, strictly after a composite cursor.
//
// It has NO ownership predicate, deliberately — this is the one exception, and
// the reasoning lives in ListNotificationCredentialsAfter's doc comment. It
// carries a required LIMIT so no statement can ask for the whole table, and it
// is keyset-paged (`(user_id, channel) > ($1, $2)`) rather than OFFSET-paged
// for the reasons there too.
//
// THE ROW COMPARISON IS THE STRICT KEYSET, not two separate inequalities: SQL
// row comparison is lexicographic, so `(user_id, channel) > ($1, $2)` means
// "user_id greater, or user_id equal and channel greater" — exactly the order
// the ORDER BY below produces. A cursor of ("", "") therefore starts the walk
// at the first row, and the last row of each page is the next call's cursor.
//
// NO NEW INDEX, AND WHY THE OBVIOUS MIGRATION IS THE WRONG ONE. The plan a
// reviewer will reach for is `CREATE INDEX ... ON notification_credentials
// (user_id, channel)`, and it is a byte-for-byte duplicate of what already
// exists: (user_id, channel) is the composite PRIMARY KEY (0012), so PostgreSQL
// already maintains a unique B-tree on exactly those two columns in exactly
// that order. `WHERE (user_id, channel) > ($1, $2) ORDER BY user_id, channel
// LIMIT $3` is a range scan over the table's OWN key, which that B-tree serves
// directly. A second index on the same two columns has identical selectivity,
// no reason for the planner to prefer it, and its only cost is write
// amplification on every INSERT and UPDATE — and migrations.Down is
// DownUnsupported, so the mistake would be PERMANENT. 0012's section 6 records
// the same refusal; this comment is where the query-side discharge lives.
//
// THE PLACEHOLDER ARITY IS NOT PINNED HERE. The package-wide walk in
// store_sql_placeholders_test.go AST-scans this file for $1..$N with a gap, so
// $1/$2/$3 is checked automatically — that walk exists precisely because "a
// new statement cannot be forgotten in a registry the way a hand-maintained
// list can", and duplicating its coverage here would be the registry it
// replaced.
const listNotificationCredentialsAfterSQL = `SELECT user_id, channel, credential, enabled, version, updated_at
   FROM notification_credentials
  WHERE (user_id, channel) > ($1, $2)
  ORDER BY user_id, channel
  LIMIT $3`

// ReadNotificationCredential returns the (userID, channel) row's sealed value,
// its enabled flag, its version and when it was written. found is false when
// the user has no row for that channel, and that is not an error: it is the
// state a first write arrives in.
//
// A miss is a bool rather than an error for the reason UserByID gives — the
// consuming package may import neither pgx's ErrNoRows nor a store sentinel, so
// a miss has to arrive as a value it can branch on. pgx.ErrNoRows is a proxy
// error and is matched with errors.Is, never with ==.
//
// The store does not decrypt and does not parse: Sealed is the value as
// stored, and internal/notifycred decides what it means. See the file header.
// Disabled rows are returned like enabled ones — the flag is data, and the
// caller decides whether a disabled credential is usable.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) ReadNotificationCredential(ctx context.Context, userID, channel string) (NotificationCredentialRow, bool, error) {
	if p.pool == nil {
		return NotificationCredentialRow{}, false, fmt.Errorf("store: read notification credential: %w", ErrDisabled)
	}

	row := NotificationCredentialRow{UserID: userID, Channel: channel}
	// The scan targets follow readNotificationCredentialSQL's projection order: credential, enabled,
	// version, updated_at. The owner and channel are the caller's own arguments,
	// so they are filled from them rather than scanned — the row the statement
	// returned is addressed by exactly these two values, and reading them back
	// would add nothing but a round trip.
	err := p.pool.QueryRow(ctx, readNotificationCredentialSQL, userID, channel).
		Scan(&row.Sealed, &row.Enabled, &row.Version, &row.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return NotificationCredentialRow{}, false, nil
	}
	if err != nil {
		return NotificationCredentialRow{}, false, fmt.Errorf("store: read notification credential: %w", err)
	}
	return row, true, nil
}

// WriteNotificationCredential stores sealed for (userID, channel) under a
// compare-and-swap on expectedVersion, and returns the version and timestamp
// the row landed at.
//
// THE BRANCH ORDER IS THE CONTRACT, and the arms answer different states, so
// they are spelled out here rather than left to be inferred. They are numbered
// steps rather than a godoc list on purpose: gofmt reflows a list item's
// continuation lines, which would make this paragraph's shape depend on the
// formatter rather than on the reader.
//
//  1. No pool: ErrDisabled, every method, matching the other methods.
//
//  2. writeNotificationCredentialSQL runs. A row comes back — the CAS WON — and its returned version
//     and updated_at are the answer.
//
//  3. pgx.ErrNoRows on the scan means writeNotificationCredentialSQL matched zero rows, which has
//     exactly two causes, and the version the caller asked for decides which:
//     (a) expectedVersion == 0: the caller is CREATING, and a miss is the
//     expected shape of a first write (nothing has been written, so there is
//     no row at version 0). Fall through to step 4.
//     (b) expectedVersion != 0: a row should exist at that version and either
//     never did or has moved. Both are the same answer to the client — "your
//     version is stale, re-read" — so this returns
//     ErrNotificationCredentialConflict. Telling "no row" apart from "row
//     moved" would let a caller probe which users have credentials, which is
//     revokeOwnedDeviceSQL's enumeration defence applied to a version.
//
//  4. firstWriteSQL runs. It is an INSERT, so it either succeeds or returns an
//     error — it cannot "miss" — and both of its error shapes are returned
//     WRAPPED AND UNLABELLED, deliberately NOT as
//     ErrNotificationCredentialConflict: a conflicting insert (two writers both
//     creating at version 0) arrives as SQLSTATE 23505 and IS the conflict, and
//     a first write whose owner does not exist arrives as 23503 and is an
//     ordinary wrapped error — the missing-owner arm is a server-side fact, not
//     a stale version, and labelling it as one would lie.
//
// WHY THE TWO INSERT FAILURES ARE TOLD APART HERE AND NOT IN
// WriteUserSettings, which collapses both 23503s: this table's primary key is
// (user_id, channel), so a conflicting insert is 23505 (unique_violation) and a
// missing owner is 23503 (foreign_key_violation) — two DIFFERENT SQLSTATEs, and
// the conflict one is the state the caller can act on by re-reading. The
// settings table's single-column key made the two arms indistinguishable by
// SQLSTATE; here they are distinguishable, and the matrix says so. The check is
// by SQLSTATE, never by constraint name, because a constraint name is schema
// text and the SQLSTATE is the failure class.
//
// The stored value is BYTE-IDENTICAL after a conflict: the CAS's WHERE clause
// refuses the statement before it can write, so nothing is touched.
// errors.Is is how a caller tells this from any other failure — never a string
// comparison.
//
// THE FIRST VERSION IS 1, NOT 0: version 0 means "no row" (0012 section 5), and
// a row that exists has been written.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) WriteNotificationCredential(ctx context.Context, userID, channel string, expectedVersion int64, enabled bool, sealed json.RawMessage) (int64, time.Time, error) {
	if p.pool == nil {
		return 0, time.Time{}, fmt.Errorf("store: write notification credential: %w", ErrDisabled)
	}

	var (
		version   int64
		updatedAt time.Time
	)
	// A row came back, so the CAS won and this is the whole answer. The scan
	// targets follow writeNotificationCredentialSQL's RETURNING order: version, updated_at.
	err := p.pool.QueryRow(ctx, writeNotificationCredentialSQL, userID, channel, expectedVersion, sealed, enabled).
		Scan(&version, &updatedAt)
	if err == nil {
		return version, updatedAt, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		// A real failure — a cancelled context, a statement timeout, a broken
		// connection. Not a conflict, and labelling it as one would send the
		// client off to re-read against a database that is not answering.
		return 0, time.Time{}, fmt.Errorf("store: write notification credential: %w", err)
	}

	// Zero rows, and the cause is decided by the version the caller asked for.
	if expectedVersion != 0 {
		// A row should have existed at expectedVersion and either never did or
		// has moved. One answer for both, per revokeOwnedDeviceSQL's
		// enumeration defence: distinguishing them would let a caller probe
		// which users have credentials.
		return 0, time.Time{}, fmt.Errorf("store: write notification credential: %w", ErrNotificationCredentialConflict)
	}

	// expectedVersion == 0 is a first write, so the create-if-absent half runs.
	// Its errors are classified, not collapsed: a unique violation is the
	// conflicting insert the matrix names, and every other error — including
	// the missing-owner foreign key — remains an ordinary wrapped error.
	if err = p.pool.QueryRow(ctx, firstWriteSQL, userID, channel, enabled, sealed).
		Scan(&version, &updatedAt); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return 0, time.Time{}, fmt.Errorf("store: write notification credential: %w", ErrNotificationCredentialConflict)
		}
		return 0, time.Time{}, fmt.Errorf("store: write notification credential: %w", err)
	}
	return version, updatedAt, nil
}

// DeleteNotificationCredential removes the (userID, channel) row IF it is at
// expectedVersion, and reports whether it deleted anything.
//
// THE THREE ARMS ARE THE CONTRACT, and they are deliberately not collapsible:
//
//   - deleted=true, nil: the conditional delete matched, so the row was there
//     at exactly the version the caller read and it is gone.
//   - deleted=false, nil: the delete matched zero rows AND the probe found no
//     row at all. The user never had this channel's credential (or already
//     cleared it), so the delete is an idempotent no-op — the state the
//     website's "clear" action answers with a fixed no-op response rather than
//     an error.
//   - ErrNotificationCredentialConflict: the delete matched zero rows AND the
//     probe found a row at ANOTHER version. The caller's version is stale, and
//     the row is somebody else's newer write — re-read, do not delete.
//
// The probe reads back ONLY the version (deleteProbeSQL), never the sealed
// value: the caller already knows the (user, channel) it asked about, and the
// only fact it needs is whether a row exists at another version. Returning the
// credential here would put ciphertext into a code path whose only job is to
// classify a conflict — the enumeration defence revokeOwnedDeviceSQL states.
//
// The two-step shape (conditional delete, then probe) is deliberate and
// commented at deleteSQL: it is the only way to distinguish "missing" from
// "stale" without a transaction, and a transaction here would add a round trip
// and a failure mode for a classification the website maps onto two fixed
// responses anyway. The race window between the delete and the probe is real
// but harmless: a row that appears in it makes the answer "conflict" rather
// than "no-op", which is the safe direction — the caller re-reads instead of
// believing a delete it did not get.
//
// No credential content and no version is named in any error, and none may be
// added: the sealed value is the one thing this method must never return.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) DeleteNotificationCredential(ctx context.Context, userID, channel string, expectedVersion int64) (bool, error) {
	if p.pool == nil {
		return false, fmt.Errorf("store: delete notification credential: %w", ErrDisabled)
	}

	tag, err := p.pool.Exec(ctx, deleteNotificationCredentialSQL, userID, channel, expectedVersion)
	if err != nil {
		return false, fmt.Errorf("store: delete notification credential: %w", err)
	}
	if tag.RowsAffected() == 1 {
		return true, nil
	}

	// Zero rows: missing or stale. The probe reads back the version alone and
	// says which.
	var version int64
	err = p.pool.QueryRow(ctx, deleteProbeSQL, userID, channel).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: delete notification credential: %w", err)
	}
	// A row exists at another version — the caller's version is stale. The
	// probed version is NOT returned to the caller: it is identity-adjacent
	// metadata, and the only answer the matrix allows here is the conflict.
	return false, fmt.Errorf("store: delete notification credential: %w", ErrNotificationCredentialConflict)
}

// ListNotificationCredentialsAfter returns up to limit rows from
// (user_id, channel) AFTER the composite cursor, in (user_id, channel) order,
// and is the ONLY notification-credentials statement in this package with no
// ownership predicate.
//
// THE MISSING PREDICATE IS A DECISION, NOT AN OVERSIGHT, and it is the first of
// the things this comment has to say because every other one is downstream of
// it. The other three methods carry `WHERE user_id = $1 AND channel = $2`
// because the predicate is notification_credentials' TENANT BOUNDARY: one row
// per (user, channel), so the predicate is not a filter but the whole address
// of the row, and revokeOwnedDeviceSQL's rule puts it in the SQL rather than in
// a Go check the next caller can forget. This statement crosses that boundary
// on purpose, for one caller: an operator tool — the re-wrap — run with
// database credentials, which is the one kind of caller that may legitimately
// be owner-scoped over the whole table. A re-wrap that could not address the
// other rows could not re-wrap anything, so the alternative to crossing the
// boundary was not safety, it was no re-wrap at all. The bounds it substitutes
// for the predicate are the LIMIT below and the fact that the result is
// ciphertext this package cannot do anything with.
//
// limit IS REQUIRED AND ALWAYS PRESENT in the statement, so no caller can ask
// for the whole table in one statement — the bound substitutes for the
// ownership predicate rather than the predicate being merely absent. A
// non-positive limit is a caller bug and is rejected before the statement is
// built.
//
// IT IS KEYSET-PAGED, NOT OFFSET-PAGED, and that is not a style choice: OFFSET
// counts rows, so a concurrent INSERT ahead of the cursor shifts every later
// page and makes the walk SKIP or REPEAT a row. `(user_id, channel) > ($1, $2)`
// names a position in the order, which nothing can move under it — the walk is
// stable across pages even while the table is being written. The cursor is the
// previous row's (UserID, Channel), and ("", "") is the start of the walk.
//
// statement_timeout BOUNDS ONE STATEMENT, NOT THE WALK. The default is 5s, so a
// per-row loop of these statements is nowhere near the bound — each page is its
// own statement with its own budget — but a single unbounded page would be,
// which is the second reason LIMIT is not optional.
//
// Sealed IS CIPHERTEXT AS STORED, and this package cannot tell it from anything
// else: the file header's "ENCRYPTION IS NOT IN THIS FILE" holds for every row
// this statement returns, not only the caller's own. This package must NEVER
// import internal/notifycred to find out what the bytes mean — the direction is
// notifycred over store, never the reverse (ARCHITECTURE.md) — so a re-wrap
// here is a move of opaque bytes plus a version, and the caller decides what
// re-sealing them means.
//
// Returns ErrDisabled when no pool exists, after the limit check: a bad limit is
// a caller bug and a nil pool is a deployment fact, and only the first is the
// caller's to fix, so it is reported before the second can mask it. Real errors
// are wrapped with %w; no sealed value and no user id is named in any error.
func (p *PG) ListNotificationCredentialsAfter(ctx context.Context, cursorUserID, cursorChannel string, limit int) ([]NotificationCredentialRow, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("store: list notification credentials: limit must be positive, got %d", limit)
	}
	if p.pool == nil {
		return nil, fmt.Errorf("store: list notification credentials: %w", ErrDisabled)
	}

	rows, err := p.pool.Query(ctx, listNotificationCredentialsAfterSQL, cursorUserID, cursorChannel, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list notification credentials: %w", err)
	}
	defer rows.Close()

	out := make([]NotificationCredentialRow, 0, limit)
	for rows.Next() {
		var row NotificationCredentialRow
		// The scan targets follow listNotificationCredentialsAfterSQL's
		// projection order: user_id, channel, credential, enabled, version,
		// updated_at.
		if err := rows.Scan(&row.UserID, &row.Channel, &row.Sealed, &row.Enabled, &row.Version, &row.UpdatedAt); err != nil {
			return nil, fmt.Errorf("store: list notification credentials: scan row: %w", err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list notification credentials: iterate: %w", err)
	}
	return out, nil
}
