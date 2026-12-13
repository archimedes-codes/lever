// The human session's persistence: one row per signed-in browser, with expiry
// enforced in SQL and revocation done by deleting the row.
//
// ADR 0003's decision 1, made by the owner and recorded in
// docs/decisions/0003-human-session-and-federated-subject-scoping.md: a human
// session is a server-side Postgres row. That buys delete-the-row revocation,
// free multi-instance, and a cost profile lever already accepted — ADR 0002
// rejected a positive-result cache for device tokens precisely because
// revocation must be immediate, and a per-request database lookup is how it
// stays immediate.
//
// WHY THIS IS A SEPARATE FILE AT ALL. store_pairing.go has already crossed
// AGENTS.md's breakpoint and this file's subject is not the pairing subject, so
// a new subject gets its own file from the start rather than being appended to
// the pile: store_users.go and store_sessions.go are siblings of
// store_pairing.go and store_devices.go, not additions to them. One subject per
// file, named for its subject. No line count is written here: the figure goes
// stale the first time any of them moves, which is the same reason the
// internal/auth files state the rule rather than the number.
//
// WHAT THIS FILE DOES NOT DECLARE: a sentinel. The miss is a VALUE — the `found
// bool` in SessionByID — and store_errors.go gains nothing here. That is not
// stylistic:
//
//   - internal/web is SessionByID's only consumer, and it may not import
//     internal/store's sentinels, so a sentinel declared here would be
//     unnameable by the one caller that would branch on it.
//   - It may not import pgx either, so pgx.ErrNoRows — what a plain single-row
//     read returns on no match — cannot cross the boundary either.
//   - A "mirrored" sentinel would never match anyway, because errors.Is compares
//     IDENTITY. store_errors.go's header explains that trap at length for the
//     four claim sentinels.
//
// So err is reserved for a real database failure, which the middleware answers
// 503, and a miss is false. An attacker probing session ids must not be able to
// tell "yours, but dead" from "not ours", so an expired row and a never-inserted
// one are the same false — see TestExpiredSessionIsIndistinguishableFromAnUnknownID
// in the integration file for the assertion.
//
// THE HASHING, PRECISELY. The session id arrives as PLAINTEXT — the browser
// holds it in a cookie and presents it on every request — and is hashed here,
// with this package's own unexported hashToken, before it touches the
// id_hash column. "Hashes it exactly as it hashes a device token" describes the
// CONSTRUCTION: lowercase hex SHA-256, byte-identical to auth.HashToken. It is
// not a call into internal/auth, and there must never be one: internal/store
// must never import internal/auth (store_pairing.go and store_errors.go both say
// so, and it is why hashToken is duplicated there rather than shared).
//
// The store does not MINT the id, because the entropy requirement is a
// credential property and the caller owns credentials. internal/web mints it as
// 32 random bytes hex-encoded and passes it in; this file hashes it, and does
// not re-encode it, trim it or change its case.
//
// A session id is a LIVE CREDENTIAL. Nothing here logs one, and nothing here
// returns one: the stamp's failure log carries the USER id, which is identity
// and not a secret, and the read's projection is the user id alone.

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// insertSessionSQL is the sign-in's write: one row, three columns.
//
// id_hash is $1, the hash of the plaintext id the caller passed; user_id is $2
// and is NOT NULL, so an empty user id is a foreign-key failure rather than an
// anonymous session; expires_at is $3, stored as given so the caller's clock
// decides when the session ends. The database then enforces that decision
// against ITS OWN clock, which is the pair of sentences that make OWASP's
// "expiration must be enforced server-side" true.
//
// The placeholders are $1..$3, numbered from the FIRST BOUND parameter for the
// reason deviceSQL's placeholder comment records. created_at and last_seen_at
// are deliberately absent: 0004 declares created_at NOT NULL DEFAULT now() and
// last_seen_at nullable with NO default, so naming either here would either
// duplicate the schema's answer or — for last_seen_at — claim a brand-new
// session was just seen.
const insertSessionSQL = `INSERT INTO sessions (id_hash, user_id, expires_at)
     VALUES ($1, $2, $3)`

// sessionByIDSQL is the per-request read: whose session is this, and is it still
// live.
//
// THE EXPIRY PREDICATE IS THE POINT OF THE FILE, AND IT LIVES IN SQL.
// `expires_at > now()` compares against the DATABASE's clock inside the same
// statement that does the lookup, so:
//
//   - there is no code path that reads an expired row and then discards it,
//   - no path where a Go clock skew on the lever host resurrects a session the
//     database considers dead,
//   - and no way for a client to extend its own session, because nothing about
//     expiry is decided above this line. OWASP: "Session timeout management and
//     expiration must be enforced server-side. If the client is used to enforce
//     the session timeout … an attacker could manipulate these to extend the
//     session duration."
//
// The task text spells this predicate `expires_at > $1`; it ships as
// `expires_at > now()` instead, and the deviation is deliberate. A $1 would
// have to be bound to a timestamp computed in Go, which is the app clock by
// another route — the same reason claimSQL's expiry predicate uses now(). Both
// are server-side; only one of them keeps the two clocks from disagreeing.
//
// The projection is user_id ALONE. id_hash is the session's own secret and must
// not come back into a request, and neither should the expiry the caller already
// knows: this answers "who are you" and nothing else.
const sessionByIDSQL = `SELECT user_id FROM sessions
     WHERE id_hash = $1
       AND expires_at > now()`

// touchLastSeenSQL stamps last_seen_at, and its WHERE clause IS the throttle:
// the stamp is written on first use and then at most once per window, so on most
// requests it matches zero rows and writes nothing at all. No dead tuple, no WAL.
//
// This is store_device_lookup.go's touchLastUsedSQL copied in shape and for the
// same reasons, down to the $2::interval carrying the window as a PARAMETER so
// the debounce is tunable from Go without a second statement and the explicit
// cast is what lets PostgreSQL infer the parameter's type.
//
// expires_at > now() is here as well, and it is not redundancy with
// sessionByIDSQL: without it a request that raced the sweeper — or a clock that
// moved backwards — would advance the stamp of a session the read has already
// refused, leaving a row the sweeper considers live and every request considers
// dead.
//
// id_hash is the only credential in the statement, and it is never logged: the
// stamp's failure path reports the USER id, which is identity and not a secret.
const touchLastSeenSQL = `UPDATE sessions SET last_seen_at = now()
     WHERE id_hash = $1
       AND expires_at > now()
       AND (last_seen_at IS NULL OR last_seen_at <= now() - $2::interval)`

// lastSeenThrottle is how often one session's last_seen_at may advance. It is the
// same minute store_device_lookup.go's lastUsedThrottle uses, and for the same
// reason: the field is read as an approximation and nobody in the survey of
// CAPEv2, GitLab, OpenHands and AWS stores sub-minute precision.
//
// A CONSTANT, not a setting: nothing branches on the timestamp, so a knob would
// buy configurability for a value no decision reads. last_seen_at is a
// VISIBILITY signal — 0004 follows 0003's reasoning for devices.last_used_at —
// and there is deliberately no idle timeout on it.
const lastSeenThrottle = time.Minute

// deleteSessionSQL is the logout and revocation path: delete the row.
//
// NOT a stamp. store_device_lookup.go's RevokeDevice sets devices.revoked_at and
// keeps the row so audit history survives a lost machine, and 0004's own comment
// records the asymmetry as deliberate. A session has no audit history to keep:
// it authenticates a browser, and revocation is the row going away.
//
// NO expiry predicate here, on purpose. Revoking an ALREADY EXPIRED session is
// still a delete of the row, and gating on `expires_at > now()` would make
// revocation a silent no-op on the one row an attacker probing for cleanup would
// most want erased.
//
// Zero rows matched is not reported. See DeleteSession.
const deleteSessionSQL = `DELETE FROM sessions WHERE id_hash = $1`

// deleteSessionsForUserSQL is the per-user revocation SignIn's regeneration step
// runs, and its WHERE clause is the whole point of the statement: ONE user.
//
// WHY THIS IS A DELETE AND NOT A STAMP. It is deleteSessionSQL widened from one
// session to one human, so ADR 0003's decision 1 applies unchanged — revocation
// is the row going away, and a session has no audit history to keep.
//
// user_id and NOT id_hash. The caller has a USER, not a session: SignIn is
// retiring whatever this human already held, which it cannot enumerate because
// this package never lists sessions and internal/web deliberately has no method
// that could. Keying on id_hash here would delete at most one row and would not
// be the regeneration the acceptance criterion asks for.
//
// NO expiry predicate, and the reason is the caller. This runs inside SignIn,
// immediately before a fresh row is inserted; gating on `expires_at > now()`
// would leave a lapsed row standing for a user the store is in the middle of
// resetting, which is the one row an attacker planting a session id would most
// want to survive. deleteSessionSQL does not gate either, and the two must not
// drift apart.
//
// sessions.user_id carries NO index — 0004 indexes only expires_at, for the
// sweep. So this is a sequential scan of sessions per sign-in, not an index
// lookup. That is the right trade for now and is recorded here rather than
// silently accepted: the table is one row per live browser, the statement runs
// once per sign-in rather than once per request, and adding an index would be a
// new migration whose only reader is this one query. If sessions ever grows to
// the point where that scan is visible, the fix is an index on (user_id), not a
// rewrite of this statement.
//
// Zero rows matched is not reported. See DeleteSessionsForUser.
const deleteSessionsForUserSQL = `DELETE FROM sessions WHERE user_id = $1`

// deleteExpiredSessionsSQL is the sweeper's statement, and its predicate is the
// mirror image of sessionByIDSQL's — the two must never drift into a state where
// the sweep keeps what the read refuses.
//
// The boundary itself is inclusive on the dead side: a session whose expires_at
// is exactly now() is expired, which is the same conclusion `expires_at > now()`
// reaches from the other direction. sessions_expiry_idx (0004) exists for this
// statement's range scan, and unlike 0003's last_used_at argument the
// write-amplification case does not apply: these rows are deleted, not updated.
//
// No LIMIT: the count is a report about everything that lapsed, and a bounded
// sweep would report a number that stops changing however far behind the table
// falls.
const deleteExpiredSessionsSQL = `DELETE FROM sessions WHERE expires_at <= now()`

// InsertSession stores a new session row for userID, expiring at expiresAt.
//
// sessionID is the PLAINTEXT token the browser holds. It is hashed here — with
// this package's unexported hashToken, lowercase hex SHA-256 — before it is
// written to sessions.id_hash, which is the column 0004 declares for exactly
// that reason: a plaintext id_hash would mean one leaked dump, or one
// `SELECT * FROM sessions`, hands an attacker every signed-in browser at once.
//
// The store does NOT mint the id. The entropy requirement is a credential
// property and the caller owns credentials: internal/web mints 32 random bytes
// hex-encoded and passes them in, and this method hashes what it is given
// without re-encoding, trimming or changing its case.
//
// userID must be a users row that exists. sessions.user_id is NOT NULL and
// references users (id) ON DELETE CASCADE, so an unknown user is a foreign-key
// error and a deleted user takes the session with it — a session for somebody
// who no longer exists would authenticate a browser as a stranger.
//
// expiresAt is stored as given, so the caller's clock decides when the session
// ends; the DATABASE then enforces that decision against its own clock, which is
// the half that makes expiry server-side rather than a client's suggestion.
//
// Returns ErrDisabled when no pool exists. A duplicate id_hash is a 23505 and is
// reported as a wrapped error, not silently ignored: 256 bits means a collision
// is a bug, not a race.
//
// The method is on *PG and NOT on the Store interface, so Disabled gains no stub
// and "the server boots with no Postgres" holds by construction.
func (p *PG) InsertSession(ctx context.Context, sessionID, userID string, expiresAt time.Time) error {
	if p.pool == nil {
		return fmt.Errorf("store: insert session: %w", ErrDisabled)
	}
	if _, err := p.pool.Exec(ctx, insertSessionSQL, hashToken(sessionID), userID, expiresAt); err != nil {
		// Never put the session id in this text, or in the log line above it. A
		// session id is a live credential: whoever holds it is signed in. pgx's own
		// error text names the statement and the constraint but not the arguments,
		// so there is nothing to redact here — do not add any.
		return fmt.Errorf("store: insert session: %w", err)
	}
	return nil
}

// SessionByID returns the user id a session belongs to, and whether it was found.
//
// found is false for an expired row AND for a never-inserted id, deliberately and
// identically: an attacker probing session ids must not be able to tell "yours,
// but dead" from "not ours". Expiry is enforced in SQL, against the database's
// clock, so nothing above this call can widen or narrow that boundary.
//
// THE MISS IS A VALUE, NOT AN ERROR, and that is the shape to defend. internal/web
// is the only consumer, and it may name neither an internal/store sentinel (no
// import, and a mirrored one would never match because errors.Is compares
// IDENTITY — store_errors.go explains why) nor pgx.ErrNoRows (it may not import
// pgx at all). A sentinel here would be unnameable by its only consumer, so
// pgx.ErrNoRows is COLLAPSED at this boundary rather than propagated, and err is
// reserved for a real database failure — which the middleware answers 503.
//
// A disconnected store is NOT a miss: it reports ErrDisabled with found false, and
// a caller that confused the two would answer 401 for an outage. The distinction
// is by err, never by found.
//
// last_seen_at is stamped through the same throttled conditional UPDATE
// store_pairing.go uses for devices.last_used_at, so most requests write nothing
// at all. A stamp failure FAILS OPEN at Warn rather than breaking the request:
// it is a visibility signal nothing enforces on, the same policy last_used_at
// already ships with, and the same reason. The Warn carries the USER id, never
// the session id or its hash — a session id is a live credential.
func (p *PG) SessionByID(ctx context.Context, sessionID string) (userID string, found bool, err error) {
	if p.pool == nil {
		return "", false, fmt.Errorf("store: session by id: %w", ErrDisabled)
	}

	row := p.pool.QueryRow(ctx, sessionByIDSQL, hashToken(sessionID))
	if scanErr := row.Scan(&userID); scanErr != nil {
		if isNoRows(scanErr) {
			// Expired, or never inserted. Either way the answer is the same false, and
			// the error is dropped rather than wrapped: wrapping it would hand the
			// caller a value it cannot name and cannot compare, and would make the
			// two states distinguishable after all.
			return "", false, nil
		}
		// A real failure, and the one thing this method reports as an error: the
		// middleware answers 503. The session id is a credential and stays out of
		// the text — the caller already has it and does not need it echoed back into
		// a log line.
		return "", false, fmt.Errorf("store: session by id: %w", scanErr)
	}

	if err := p.touchLastSeen(ctx, sessionID); err != nil {
		// Best effort, and the request still succeeds. A visibility column must not
		// be able to turn lever's auth path into an outage. The user id is logged
		// because it is identity; the session id and its hash are not, because both
		// are a credential.
		p.logger.Warn("store: could not stamp last_seen_at", "user_id", userID, "error", err)
	}
	return userID, true, nil
}

// DeleteSession removes one session's row — the logout and revocation path.
//
// Revocation is delete-the-row, per ADR 0003's decision 1, and it is immediate by
// construction: the next request whose cookie carries this id finds no row, so
// there is nothing to invalidate and no cache to wait for. That is the same
// property ADR 0002 wanted from rejecting a positive-result cache for device
// tokens.
//
// Deleting a session that is not there is NOT an error. "Revoke this id" and
// "there is no such id" end in the same state, so unlike RevokeDevice — which
// reports errDeviceNotRevocable so a caller that believes it revoked something
// finds out — this returns nil. A user logging out with a cookie whose session
// already expired should not be shown a failure, and a delete has no caller that
// branches on a miss.
//
// Expired rows are deleted too: the delete carries no expiry predicate, so
// revoking a dead session still erases it.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) DeleteSession(ctx context.Context, sessionID string) error {
	if p.pool == nil {
		return fmt.Errorf("store: delete session: %w", ErrDisabled)
	}
	if _, err := p.pool.Exec(ctx, deleteSessionSQL, hashToken(sessionID)); err != nil {
		return fmt.Errorf("store: delete session: %w", err)
	}
	return nil
}

// DeleteSessionsForUser removes every session row one human holds, which is what
// makes a sign-in REGENERATE rather than accumulate.
//
// It exists because internal/web's SignIn takes only a userID: it mints a fresh
// session id and calls this before inserting it, so an id known before sign-in —
// including one a session-fixation attacker planted — does not authenticate
// afterwards. Without this method a browser that signed in twice would hold two
// live rows and the pre-sign-in one would still work.
//
// THE SCOPE IS ONE USER, AND THAT IS THE LOAD-BEARING HALF. A shared browser is a
// legitimate case: a second human signing in on the same machine must not sign
// the first one out. A statement that could name every session in the table would
// be a way to sign the whole population out by accident, from inside the sign-in
// path, with no error to show for it. TestDeleteSessionsForUserSQLIsScopedToOneUser
// pins the predicate's shape and TestDeleteSessionsForUserRetiresExactlyOneUsersSessions
// proves the isolation against a real database.
//
// Deleting nothing is NOT an error, and it is deliberately consistent with
// DeleteSession rather than with RevokeDevice, which reports errDeviceNotRevocable
// on zero rows. A human with no sessions is the NORMAL case, not a miss: the
// first sign-in of somebody who never signed in before, and any repeat sign-in
// after the sweeper has taken the old rows. SignIn propagates this method's error,
// so returning one for a zero-row delete would fail the second sign-in of every
// user. "Retire this user's sessions" and "this user has no sessions" end in the
// same state, and there is no caller above this that branches on the difference.
//
// Every row goes, expired or not: there is no expiry predicate, exactly as in
// DeleteSession. SignIn is resetting this user's sessions, and a lapsed row is
// the one an attacker would most want left standing.
//
// userID is NOT hashed. It is identity and not a credential — users.id is a
// primary key the store already selects on by name — so this is the one session
// method whose argument reaches the database unchanged. Nothing here logs it
// either, though it would be safe to: the secret in this file is the session id
// and its hash, and neither appears in any statement or message below.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) DeleteSessionsForUser(ctx context.Context, userID string) error {
	if p.pool == nil {
		return fmt.Errorf("store: delete sessions for user: %w", ErrDisabled)
	}
	if _, err := p.pool.Exec(ctx, deleteSessionsForUserSQL, userID); err != nil {
		// The user id is identity, not a secret, so naming it here is fine — but
		// there is no session id in this file's error paths to begin with, and
		// there must never be one added.
		return fmt.Errorf("store: delete sessions for user: %w", err)
	}
	return nil
}

// DeleteExpiredSessions removes every session past its expiry and returns how many
// it removed. It is hygiene, never correctness: SessionByID already refuses an
// expired row in SQL, so a session that outlived the sweeper by an hour is
// unusable and merely occupying a row.
//
// The count is what cmd/lever's sweeper logs, which is why it is unbounded rather
// than LIMITed — a bounded sweep reports a number that stops changing however far
// behind the table falls. The predicate mirrors SessionByID's exactly, against
// the database's clock, so the two cannot drift into a state where the sweep
// keeps what the read refuses. A sweep of a table where nothing has lapsed
// returns 0, which is a real answer and not a failure.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) DeleteExpiredSessions(ctx context.Context, _ time.Time) (int, error) {
	if p.pool == nil {
		return 0, fmt.Errorf("store: delete expired sessions: %w", ErrDisabled)
	}

	tag, err := p.pool.Exec(ctx, deleteExpiredSessionsSQL)
	if err != nil {
		return 0, fmt.Errorf("store: delete expired sessions: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

// touchLastSeen stamps last_seen_at if the throttle window has elapsed. It is
// deliberately best-effort: an error is returned so the caller can log it, and a
// zero-rows result is the NORMAL outcome rather than a failure.
//
// That last clause is the one to unlearn from RevokeDevice, which treats zero rows
// as its signal. Here zero rows is what a correct touch looks like on most
// requests, because the WHERE clause is the throttle and most requests are still
// inside the window — so the row count is not even read, and reading it would only
// invite someone to turn "no rows" back into an error, which would log a warning
// on every authenticated request.
//
// userID is NOT a parameter. The statement needs nothing but the hash, and the
// identity the caller logs on failure comes from the row SessionByID just read, so
// taking it here would only create a second place for a credential-shaped mistake.
func (p *PG) touchLastSeen(ctx context.Context, sessionID string) error {
	if p.pool == nil {
		return fmt.Errorf("store: touch last seen: %w", ErrDisabled)
	}
	if _, err := p.pool.Exec(ctx, touchLastSeenSQL, hashToken(sessionID), lastSeenThrottle); err != nil {
		return fmt.Errorf("store: touch last seen: %w", err)
	}
	return nil
}

// isNoRows reports whether a single-row read failed because there was no row to
// read.
//
// It exists so SessionByID can collapse the miss into a `false` without naming
// pgx anywhere else in this file — pgx.ErrNoRows is a PROXY error, so it is
// matched with errors.Is and never with ==, and the wrap above it is %w so the
// identity survives. internal/web cannot do this itself: it may not import pgx at
// all, which is the whole reason the collapse happens here.
func isNoRows(err error) bool {
	return errors.Is(err, pgx.ErrNoRows)
}
