// The settings store: one document per user, a CAS write, and a reset.
//
// THREE METHODS, AND THEY ARE ON *PG AND NOT ON THE FOUR-METHOD store.Store
// interface, for the rule every method since 0002 follows and store_users.go's
// header states: Disabled gains no stub, so "the server boots with no Postgres"
// holds by construction rather than by three ErrDisabled returns someone could
// forget to write. store.go's package header and its Store doc both used to say
// settings sync would add methods to the interface; that sentence predates 0002
// and every method since it, and this commit corrects both rather than leaving
// two readings on file.
//
// THE CONCURRENCY MECHANISM IS claimSQL's, VERBATIM IN SPIRIT: zero rows
// affected is the loss signal, not an error. PostgreSQL re-evaluates the WHERE
// clause against the newest committed tuple version (EvalPlanQual), so two
// concurrent writes of one user's version cannot both succeed. The rejections
// store_pairing.go records for the claim transfer unchanged — no SERIALIZABLE
// (it "buys nothing over the conditional UPDATE, adds a retry loop lever has no
// home for"), no FOR SHARE (two shared locks both succeed), no SKIP LOCKED (it
// would silently take a DIFFERENT row, which a CAS must never do), and no
// FOR UPDATE, which here would hold a row lock across a device's network
// latency: the client that reads, edits and pushes is a round trip away, and a
// lock taken across that is a lock taken across the client's typing.
//
// ONE DEPARTURE FROM claimSQL, DELIBERATE AND COMMENTED AT ITS STATEMENT: the
// push needs the NEW version back, so it is a QueryRow with a RETURNING clause
// rather than an Exec. claimSQL skips RETURNING because "pgx's Exec throws
// result rows away"; there is no Exec here to throw them from. Both halves of
// the new shape already have a precedent in this package — the RETURNING half is
// deviceSQL's and upsertUserSQL's, both QueryRow-with-RETURNING.
//
// NO TRANSACTION HERE EITHER, AND THAT IS A SECOND DEPARTURE FROM THE CLAIM.
// claimSQL runs inside an explicit read-committed transaction because its stamp
// and its device INSERT must share one: without a BEGIN a crash between them
// would burn a code without creating a device. Each method here is ONE statement,
// and one statement is atomic by itself, so there is nothing to share and a
// transaction would only add a round trip and a failure mode — which is also why
// no BEGIN, COMMIT or ROLLBACK text appears in any of the four statements.
//
// ENCRYPTION IS NOT IN THIS FILE, and that is the boundary a reader is most
// likely to mistake for an omission. The store stores and returns BYTES:
// user_settings.settings is jsonb NOT NULL, and what is inside it is whatever
// internal/settings decided to seal — normally a base64 ciphertext string, which
// is why a `jsonb` column holding opaque text is the intended state and not a
// bug. 0006_settings_sync.sql section 4 records why the column is jsonb at all
// when it holds a JSON string (the door rejects a write that is not JSON), and
// this package must never import internal/settings: the store's job is a
// faithful round trip of an opaque value plus an integer version, and it is
// internal/settings' job to decide what the value means.
//
// THE OWNERSHIP PREDICATE IS IN EVERY STATEMENT, on the rule revokeOwnedDeviceSQL
// states: it lives in the SQL rather than in a Go check the next caller can
// forget. There is one row per user (user_id is the primary key), so the
// predicate is what keeps a write from landing on somebody else's document.
//
// One subject per file, per AGENTS.md: store_users.go owns users and the
// ownership-scoped device queries, store_sessions.go owns sessions, and this file
// owns user_settings. Its tests mirror it — store_settings_test.go with no
// database and store_settings_integration_test.go behind `integration`.

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// SettingsView is one user's stored settings document, as the store reads it.
//
// It carries no credential and TestSettingsViewCarriesNoCredential fails if one
// is ever added: this value is what a device's PULL is rendered from, so a
// credential-shaped field here would be a credential in a response body.
//
// It is defined HERE rather than imported from internal/settings because
// internal/store must not import that package — the dependency direction is
// settings over store, never the reverse — and because the store's half of the
// seam is a value plus a version, which is all a device's If-Match needs.
type SettingsView struct {
	// Document is the stored value, decoded. It is whatever was written: lever
	// does not parse it. In production that is internal/settings' sealed
	// ciphertext, and this package cannot tell sealed plaintext from anything
	// else without importing the package that knows.
	Document json.RawMessage
	// Version is the user_settings.version the document was read at. It is what
	// the client echoes back as If-Match on the next push, and a push at a
	// version the row has moved past is ErrSettingsConflict.
	Version int64
	// UpdatedAt is when the document was last written. It is the database's
	// clock (now() in writeSQL and firstPushSQL), so it cannot disagree with
	// the version the store wrote.
	UpdatedAt time.Time
}

// readSQL reads one user's document, its version and when it was written.
//
// THE OWNERSHIP PREDICATE IS THIS STATEMENT'S SECURITY BOUNDARY and it lives in
// the SQL rather than in a Go check the next caller can forget, per the rule
// revokeOwnedDeviceSQL states: `WHERE user_id = $1`. user_settings has ONE row
// per user — user_id is the primary key, 0006 — so the predicate is not a filter
// over many rows but the whole address of the one row that is the caller's; drop
// it and the statement reads whichever row the planner happens to return.
//
// No locking clause. A read of the caller's own document is not the claim's
// concurrency story reaching for a statement that needs none, and no transaction
// text belongs here: pgx manages the block, and hand-written BEGIN is how you
// get "there is already a transaction in progress".
//
// settings is scanned into json.RawMessage rather than decoded: the store does
// not parse the value (see the file header), and a RawMessage is the bytes as
// they came back.
const readSQL = `SELECT settings, version, updated_at FROM user_settings WHERE user_id = $1`

// writeSQL is the CAS: one row, at the version the caller last read, or nothing.
//
// THE OWNERSHIP PREDICATE IS THIS STATEMENT'S SECURITY BOUNDARY, on the rule
// revokeOwnedDeviceSQL states — `WHERE user_id = $1 AND version = $2`, the
// ownership clause first and the version second. It lives in the SQL rather than
// in a Go check the next caller can forget, and here it is the whole of the
// concurrency story: without `AND version = $2` this is an unconditional write
// and two devices would silently overwrite each other.
//
// ZERO ROWS AFFECTED IS THE LOSS SIGNAL, NOT AN ERROR, and the mechanism is
// claimSQL's verbatim: PostgreSQL re-evaluates this WHERE clause against the
// newest committed tuple version (EvalPlanQual), so two concurrent writes of one
// version cannot both succeed. What is NOT an error is what distinguishes this
// file from a retry loop; what the zero rows MEAN is decided in
// WriteUserSettings, because zero rows has two causes there and one of them is a
// first push.
//
// THIS IS THE ONE DEPARTURE FROM claimSQL, AND IT IS DELIBERATE: this statement
// carries a RETURNING clause and claimSQL's does not. claimSQL skips RETURNING
// because "pgx's Exec throws result rows away and the zero-row result IS the
// signal the claim branches on"; the push needs the NEW version and its
// updated_at back, and the zero-row result is handled by pgx.ErrNoRows on the
// scan rather than by a RowsAffected count — so there is no Exec here to throw
// the row away. Both halves of the shape have a precedent in this package:
// deviceSQL and upsertUserSQL are both QueryRow-with-RETURNING.
//
// version = version + 1 is the counter's only writer, and it is written by the
// statement that proved the version it is replacing — not read into Go and
// written back, which would be a second race. updated_at is now() for the reason
// claimSQL uses now(): the app clock and the DB clock must not disagree about
// when the row moved.
//
// THE PLACEHOLDER NUMBERING starts at the first BOUND parameter, per
// deviceSQL's warning: $1 is the owner, $2 the expected version and $3 the
// value. There is no expression occupying a slot ahead of them the way
// gen_random_uuid()::text does in deviceSQL and upsertUserSQL, so $1..$3 is
// simply "numbering starts at the first bound parameter" — and the failure of
// getting that wrong (an untyped leftover) is SQLSTATE 42P18, which appears only
// against a real database.
const writeSQL = `UPDATE user_settings
   SET settings = $3, version = version + 1, updated_at = now()
 WHERE user_id = $1
   AND version = $2
RETURNING version, updated_at`

// firstPushSQL is the create-if-absent half of the push: If-Match: "0" on a user
// with no row.
//
// THE OWNERSHIP PREDICATE IS THIS STATEMENT'S SECURITY BOUNDARY, in the shape an
// INSERT has it: `user_id` is the $1 in both the column list and the VALUES list,
// on revokeOwnedDeviceSQL's rule that the owner belongs in the statement rather
// than in a Go check the next caller can forget. It is a foreign key to users (id)
// with ON DELETE CASCADE (0006), so an INSERT naming an owner that does not exist
// fails with SQLSTATE 23503 rather than creating an orphan — the tenant check is
// the database's, not this package's.
//
// version is written as the LITERAL 1, not 0 and not a parameter. Zero means
// "never written" (0006 section 5) and a row that exists HAS been written, so
// the first version is one; writing 0 here would leave a row whose version claims
// it was never touched, and a client pushing at 0 against it would then win the
// CAS on a row it had never read. There is no placeholder for it because there is
// nothing to bind: the value is a property of "this is the first push".
//
// updated_at is now() rather than the column DEFAULT for symmetry with
// writeSQL's `updated_at = now()`: one clock writes the row, either way it
// arrived here.
//
// NO ON CLAUSE, AND THAT IS A CHOICE THIS FILE MAKES ONCE. Two devices of one
// user both pushing at version 0 race here, and the loser takes the primary key
// conflict — which WriteUserSettings treats as the conflict it is, alongside the
// missing-owner 23503, rather than trying to tell the two apart by constraint
// name. `ON CONFLICT (user_id) DO UPDATE` would have made the loser's write win
// the row instead, which is a silently discarded push; `DO NOTHING` with a
// RETURNING clause yields zero rows and a scan failure, the exact shape
// upsertUserSQL's doc refuses for the same reason.
//
// The placeholder numbering starts at the first bound parameter, $1 the owner and
// $2 the value; nothing precedes them in the column list that would renumber
// them.
const firstPushSQL = `INSERT INTO user_settings (user_id, settings, version, updated_at)
     VALUES ($1, $2, 1, now())
RETURNING version, updated_at`

// deleteSQL is the reset: the user's document goes away.
//
// THE OWNERSHIP PREDICATE IS THIS STATEMENT'S SECURITY BOUNDARY, on the rule
// revokeOwnedDeviceSQL states, and it is the same shape as
// deleteSessionsForUserSQL: `WHERE user_id = $1`, keyed on the USER and not on
// anything the caller could be handed. There is no second predicate and there
// must not be one — a reset is not a CAS, so a caller who wants "delete only if
// this version" says so with a read and a version of its own rather than with a
// version arm here.
//
// It is a DELETE and not a stamp, for the reason ADR 0003 gives for sessions: a
// settings document has no audit history to keep, and 0006 keys the table on its
// owner with ON DELETE CASCADE, so the row's life is exactly the owner's.
const deleteSQL = `DELETE FROM user_settings WHERE user_id = $1`

// ReadUserSettings returns userID's stored document. found is false when the user
// has no row, and that is not an error: it is the state a first push arrives in.
//
// A miss is a bool rather than an error for the reason UserByID gives — the
// consuming package may import neither pgx's ErrNoRows nor a store sentinel, so a
// miss has to arrive as a value it can branch on. pgx.ErrNoRows is a proxy error
// and is matched with errors.Is, never with ==.
//
// The store does not decrypt and does not parse: Document is the value as stored,
// and internal/settings decides what it means. See the file header.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) ReadUserSettings(ctx context.Context, userID string) (SettingsView, bool, error) {
	if p.pool == nil {
		return SettingsView{}, false, fmt.Errorf("store: read user settings: %w", ErrDisabled)
	}

	var view SettingsView
	// The scan targets follow readSQL's projection order: settings, version,
	// updated_at. updated_at is NOT NULL (0006) so it scans into time.Time;
	// pgx refuses a NULL into a non-nullable target, which is why that matters
	// (see classifyClaimFailure in store_pairing.go for the rule at length).
	err := p.pool.QueryRow(ctx, readSQL, userID).
		Scan(&view.Document, &view.Version, &view.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return SettingsView{}, false, nil
	}
	if err != nil {
		return SettingsView{}, false, fmt.Errorf("store: read user settings: %w", err)
	}
	return view, true, nil
}

// WriteUserSettings stores document for userID under a compare-and-swap on
// expectedVersion, and returns the version and timestamp the row landed at.
//
// THE BRANCH ORDER IS THE CONTRACT, and the four arms answer different status
// codes, so they are spelled out here rather than left to be inferred. They are
// numbered steps rather than a godoc list on purpose: gofmt reflows a list item's
// continuation lines, which would make this paragraph's shape depend on the
// formatter rather than on the reader.
//
//  1. No pool: ErrDisabled, every method, matching the other twenty.
//
//  2. writeSQL runs. A row comes back — the CAS WON — and its returned version
//     and updated_at are the answer.
//
//  3. pgx.ErrNoRows on the scan means writeSQL matched zero rows, which has
//     exactly two causes, and the version the caller asked for decides which:
//     (a) expectedVersion == 0: the caller is CREATING, and a miss is the
//     expected shape of a first push (nothing has been written, so there is
//     no row at version 0). Fall through to step 4.
//     (b) expectedVersion != 0: a row should exist at that version and either
//     never did or has moved. Both are the same answer to the client — "your
//     version is stale, re-read" — so this returns ErrSettingsConflict.
//     Telling "no row" apart from "row moved" would let a caller probe which
//     users have settings, which is revokeOwnedDeviceSQL's enumeration
//     defence applied to a version.
//
//  4. firstPushSQL runs. It is an INSERT, so it either succeeds or returns an
//     error — it cannot "miss" — and both of its error shapes are returned
//     WRAPPED AND UNLABELLED, deliberately NOT as ErrSettingsConflict.
//
// WHY THE TWO 23503s ARE NOT TOLD APART, named as a deliberate collapse rather
// than an oversight: a first push can fail the users foreign key (no such tenant)
// or the user_settings primary key (two devices of one user both pushed at
// version 0), and both arrive as SQLSTATE 23503. v1 does not distinguish them by
// constraint name because both answer 500 and the client's recovery is identical
// either way — re-read, then push at the version it sees. The alternative,
// labelling the missing-owner arm ErrSettingsConflict, would tell a client its
// version is stale when the truth is that no tenant exists. In production the
// missing-owner arm is UNREACHABLE — cmd/lever answers 403 for a device with no
// user before the store is reached, the way main.go's typed-nil guard is
// described there rather than pretending its failure arm fires — and this arm
// stays because a write for a tenant that cannot exist is a server-side fact
// whatever answers for it.
//
// The stored document is BYTE-IDENTICAL after a conflict: the CAS's WHERE clause
// refuses the statement before it can write, so nothing is touched. errors.Is is
// how a caller tells this from any other failure — never a string comparison.
//
// THE FIRST VERSION IS 1, NOT 0: version 0 means "never written" (0006 section
// 5), and a row that exists has been written.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) WriteUserSettings(ctx context.Context, userID string, expectedVersion int64, document json.RawMessage) (int64, time.Time, error) {
	if p.pool == nil {
		return 0, time.Time{}, fmt.Errorf("store: write user settings: %w", ErrDisabled)
	}

	var (
		version   int64
		updatedAt time.Time
	)
	// A row came back, so the CAS won and this is the whole answer. The scan
	// targets follow writeSQL's RETURNING order: version, updated_at.
	err := p.pool.QueryRow(ctx, writeSQL, userID, expectedVersion, document).
		Scan(&version, &updatedAt)
	if err == nil {
		return version, updatedAt, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		// A real failure — a cancelled context, a statement timeout, a broken
		// connection. Not a conflict, and labelling it as one would send the
		// client off to re-read against a database that is not answering.
		return 0, time.Time{}, fmt.Errorf("store: write user settings: %w", err)
	}

	// Zero rows, and the cause is decided by the version the caller asked for.
	if expectedVersion != 0 {
		// A row should have existed at expectedVersion and either never did or
		// has moved. One answer for both, per revokeOwnedDeviceSQL's
		// enumeration defence: distinguishing them would let a caller probe
		// which users have settings.
		return 0, time.Time{}, fmt.Errorf("store: write user settings: %w", ErrSettingsConflict)
	}

	// expectedVersion == 0 is a first push, so the create-if-absent half runs.
	// Its errors are returned as they come: an INSERT cannot miss, and neither
	// of its two failure shapes is a version conflict. See the doc comment.
	if err = p.pool.QueryRow(ctx, firstPushSQL, userID, document).
		Scan(&version, &updatedAt); err != nil {
		return 0, time.Time{}, fmt.Errorf("store: write user settings: %w", err)
	}
	return version, updatedAt, nil
}

// DeleteUserSettings removes userID's stored document, so the user's next read
// misses and the next push at version 0 creates a fresh row.
//
// It is the reset, and it is the same shape as DeleteSessionsForUser: keyed on
// the user, no second predicate, no row count read. Zero rows is NOT an error —
// a user with no document is already in the state a reset produces, and turning
// that into a failure would make the reset non-idempotent for the one caller
// most likely to need it.
//
// The document is gone rather than archived: a settings document has no audit
// history to keep, which is ADR 0003's reasoning for sessions applied to this
// table (0006 keys it on its owner with ON DELETE CASCADE).
//
// No document content and no version is named in this error, and none may be
// added: the statement binds nothing but the owner, which is identity rather
// than a secret, but the document itself is the sealed value and it must never
// reach a log line.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) DeleteUserSettings(ctx context.Context, userID string) error {
	if p.pool == nil {
		return fmt.Errorf("store: delete user settings: %w", ErrDisabled)
	}
	if _, err := p.pool.Exec(ctx, deleteSQL, userID); err != nil {
		return fmt.Errorf("store: delete user settings: %w", err)
	}
	return nil
}
