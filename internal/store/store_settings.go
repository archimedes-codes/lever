// The settings store: one document per user, a CAS write, a reset, and an
// operator-scoped walk for the re-wrap.
//
// FOUR METHODS, AND THEY ARE ON *PG AND NOT ON THE FOUR-METHOD store.Store
// interface, for the rule every method since 0002 follows and store_users.go's
// header states: Disabled gains no stub, so "the server boots with no Postgres"
// holds by construction rather than by four ErrDisabled returns someone could
// forget to write. The FOURTH is the odd one out and the difference is why it
// is named here rather than left to be discovered: the first three are
// tenant-scoped and every one carries `WHERE user_id = $1`, while
// ListUserSettingsAfter is the ONE statement with no ownership predicate — an
// operator-scoped walk for the re-wrap tool, bounded by a required LIMIT and
// keyset-paged on user_id. store.go's package header and its Store doc both
// used to say settings sync would add methods to the interface; that sentence
// predates 0002 and every method since it, and this commit corrects both rather
// than leaving two readings on file.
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
// no BEGIN, COMMIT or ROLLBACK text appears in any of the five statements.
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
// THE OWNERSHIP PREDICATE IS IN EVERY TENANT-SCOPED STATEMENT, on the rule
// revokeOwnedDeviceSQL states: it lives in the SQL rather than in a Go check the
// next caller can forget. There is one row per user (user_id is the primary
// key), so the predicate is what keeps a write from landing on somebody else's
// document. The one exception is ListUserSettingsAfter, whose missing predicate
// is a decision rather than an oversight — see its doc comment.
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

// UserSettingsRow is one user_settings row as the re-wrap reads it: the owner
// alongside the document, version and timestamp SettingsView already carries.
//
// IT EXISTS BECAUSE SettingsView DELIBERATELY DOES NOT. SettingsView has three
// fields and TestSettingsViewCarriesNoCredential pins that count AND walks every
// field name against {"token","hash","secret","code","password","key"}, so adding
// a User_id field to it would fail two tests to serve one caller. A new type is
// the additive way: it leaves the device-facing projection exactly as pinned, and
// the walk that keeps that projection credential-free can be reused here without
// weakening it.
//
// Document is CIPHERTEXT AS STORED, like SettingsView's — this package holds
// bytes and internal/settings decides what they are. See the file header's
// "ENCRYPTION IS NOT IN THIS FILE", and ListUserSettingsAfter for why this
// package must never import internal/settings to find out.
type UserSettingsRow struct {
	// UserID is the row's owner. It is the walk's cursor and its keyset: the
	// rows come back in this order, and the caller feeds the last one into the
	// next call.
	UserID string
	// Document is the stored value as bytes. lever does not parse it; in
	// production that is internal/settings' sealed ciphertext.
	Document json.RawMessage
	// Version is the row's version, so a re-wrap can write back under a CAS
	// against the version it read.
	Version int64
	// UpdatedAt is when the document was last written, the database's clock.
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

// listUserSettingsAfterSQL walks user_settings in user_id order, strictly after
// a cursor.
//
// It has NO ownership predicate, deliberately — this is the one exception, and
// the reasoning lives in ListUserSettingsAfter's doc comment. It carries a
// required LIMIT so no statement can ask for the whole table, and it is
// keyset-paged (`user_id > $1`) rather than OFFSET-paged for the reasons there
// too.
//
// THE PLACEHOLDER ARITY IS NOT PINNED HERE. The package-wide walk in
// store_sql_placeholders_test.go AST-scans this file for $1..$N with a gap, so
// $1/$2 is checked automatically — that walk exists precisely because "a new
// statement cannot be forgotten in a registry the way a hand-maintained list
// can", and duplicating its coverage here would be the registry it replaced.
const listUserSettingsAfterSQL = `SELECT user_id, settings, version, updated_at FROM user_settings
 WHERE user_id > $1
 ORDER BY user_id
 LIMIT $2`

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

// ListUserSettingsAfter returns up to limit rows from user_id AFTER the cursor,
// in user_id order, and is the ONLY settings statement in this package with no
// ownership predicate.
//
// THE MISSING PREDICATE IS A DECISION, NOT AN OVERSIGHT, and it is the first of
// the eight things this comment has to say because every other one is downstream
// of it. The other three methods carry `WHERE user_id = $1` because the predicate
// is user_settings' TENANT BOUNDARY: one row per user, so the predicate is not a
// filter but the whole address of the row, and revokeOwnedDeviceSQL's rule puts
// it in the SQL rather than in a Go check the next caller can forget. This
// statement crosses that boundary on purpose, for one caller: an operator tool —
// the re-wrap — run with database credentials, which is the one kind of caller
// that may legitimately be owner-scoped over the whole table. A re-wrap that
// could not address the other rows could not re-wrap anything, so the alternative
// to crossing the boundary was not safety, it was no re-wrap at all. The bounds
// it substitutes for the predicate are the LIMIT below and the fact that the
// result is ciphertext this package cannot do anything with.
//
// A TEST THAT DOES NOT COVER THIS CONSTANT, and the honest reading of it.
// TestSettingsStatementsOwnTheirUser (store_settings_test.go:471) does NOT sweep
// the package: it ENUMERATES its constants by name — readSQL, writeSQL and
// deleteSQL in its loop, plus two literal assertions on firstPushSQL — so this
// constant is invisible to it BY CONSTRUCTION. The "every statement carries the
// predicate" invariant is enforced by that list and not by the test, and a future
// reader should not assume it is guarded; the sweep tests added in
// store_settings_sweep_test.go are what pin this constant's shape instead. (Its
// own doc comment says the criterion was written for a future "sweep, count,
// per-user listing" — this is that future, and it is the documented exception
// rather than a slipped one.) THE PACKAGE-WIDE PLACEHOLDER SWEEP DOES COVER IT,
// which is a bonus rather than a hazard: store_sql_placeholders_test.go AST-walks
// the package's own .go files for $1..$N with a gap, so this statement's $1/$2 is
// checked with no registry to update and no test to write. Note also that
// store_settings_test.go:463-465 describes the ownership test as covering "ALL
// FOUR statements"; that comment was already imprecise before this method
// existed — four SUBJECTS, three named constants — and this is the fifth
// statement. The truth is recorded here, in the production code, because that
// test file is outside this card's scope to edit.
//
// NO NEW INDEX, AND WHY THE OBVIOUS MIGRATION IS THE WRONG ONE. The plan a
// reviewer will reach for is `CREATE INDEX ... ON user_settings (user_id)`, and
// it is a byte-for-byte duplicate of what already exists: user_id is already
// `text PRIMARY KEY` (0006_settings_sync.sql:177), so PostgreSQL already
// maintains a unique B-tree on exactly that column with the default opclass.
// `WHERE user_id > $1 ORDER BY user_id LIMIT $2` is a range scan over the
// table's OWN key, which that B-tree serves directly — an index scan with
// `user_id > $1` as the index condition, in user_id order, stopping at LIMIT. A
// second index on the same single column has identical selectivity, no reason for
// the planner to prefer it (the primary key's index is built by the PRIMARY KEY
// clause during CREATE TABLE, so it is always the older of the two), and its only
// cost is write amplification on every INSERT and UPDATE of user_id — which never
// happens, since user_id is the key. The mistake would also be PERMANENT:
// migrations.Down returns DownUnsupported (runner.go), so there is no rollback to
// reach for.
//
// 0006's REFUSAL STANDS FOR THIS QUERY, and the discharge of its paragraph is
// this comment rather than a schema object. 0006_settings_sync.sql:113-124's "one
// index question" is about a DIFFERENT query than this one: its point is that
// "PostgreSQL does NOT create an index on a referencing column for you, so
// user_id's foreign key has no index behind it AND A QUERY THAT WALKS THE FK FROM
// THE PARENT SIDE scans this table" — a users → user_settings join. The re-wrap
// does not traverse the foreign key from the parent side; it scans user_settings
// by its own key, which is the primary-key lookup 0006 section 7 already measured
// at 3 buffers. So the refusal ("add it when a query needs it, not before") is
// not overridden here, it is honoured.
//
// NOT ON store.Store, for the reason store.go:49-79 states: *PG satisfies its
// consumers' narrow interfaces structurally, so Disabled gains no stub and "the
// server boots with no Postgres" holds by construction. TestSettingsSweepIsAbsent
// FromTheStoreInterface pins the absence.
//
// limit IS REQUIRED AND ALWAYS PRESENT in the statement, so no caller can ask
// for the whole table in one statement — the bound substitutes for the ownership
// predicate rather than the predicate being merely absent. A non-positive limit
// is a caller bug and is rejected before the statement is built.
//
// IT IS KEYSET-PAGED, NOT OFFSET-PAGED, and that is not a style choice: OFFSET
// counts rows, so a concurrent INSERT ahead of the cursor shifts every later page
// and makes the walk SKIP or REPEAT a row. `user_id > $1` names a position in the
// order, which nothing can move under it — the walk is stable across pages even
// while the table is being written. The cursor is the previous row's UserID, and
// "" is the start of the walk.
//
// statement_timeout BOUNDS ONE STATEMENT, NOT THE WALK. The default is 5s
// (config_load.go:78, applied as a pooled connection runtime param at
// store.go:239-258), so a per-row loop of these statements is nowhere near the
// bound — each page is its own statement with its own budget — but a single
// unbounded page would be, which is the second reason LIMIT is not optional.
//
// Document IS CIPHERTEXT AS STORED, and this package cannot tell it from
// anything else: the file header's "ENCRYPTION IS NOT IN THIS FILE" holds for
// every row this statement returns, not only the device's own. This package must
// NEVER import internal/settings to find out what the bytes mean — the direction
// is settings over store, never the reverse (ARCHITECTURE.md:34-36) — so a
// re-wrap here is a move of opaque bytes plus a version, and the caller decides
// what re-sealing them means.
//
// Returns ErrDisabled when no pool exists, after the limit check: a bad limit is
// a caller bug and a nil pool is a deployment fact, and only the first is the
// caller's to fix, so it is reported before the second can mask it. Real errors
// are wrapped with %w; no document and no user id is named in any error.
func (p *PG) ListUserSettingsAfter(ctx context.Context, cursor string, limit int) ([]UserSettingsRow, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("store: list user settings: limit must be positive, got %d", limit)
	}
	if p.pool == nil {
		return nil, fmt.Errorf("store: list user settings: %w", ErrDisabled)
	}

	rows, err := p.pool.Query(ctx, listUserSettingsAfterSQL, cursor, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list user settings: %w", err)
	}
	defer rows.Close()

	out := make([]UserSettingsRow, 0, limit)
	for rows.Next() {
		var row UserSettingsRow
		// The scan targets follow listUserSettingsAfterSQL's projection order:
		// user_id, settings, version, updated_at.
		if err := rows.Scan(&row.UserID, &row.Document, &row.Version, &row.UpdatedAt); err != nil {
			return nil, fmt.Errorf("store: list user settings: scan row: %w", err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list user settings: iterate: %w", err)
	}
	return out, nil
}
