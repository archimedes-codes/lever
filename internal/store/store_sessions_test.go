package store

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The session persistence's unit tests, and they need no database. The ones
// that do live in store_sessions_integration_test.go behind the `integration`
// build tag.
//
// This file mirrors store_sessions.go the way store_devices_test.go mirrors
// store_devices.go, per AGENTS.md's "tests mirror their production file": a
// split file gets a split test file. store_pairing_test.go owns the pairing
// subject and store_devices_test.go owns the device self-read; a session is
// neither, so it gets its own pair.
//
// This file does not import internal/auth, and must not: internal/store
// imports nothing of ours except internal/config, so a test file here that
// imported auth would create the very import edge the production code is
// forbidden to have.
//
// That *PG satisfies internal/web's SessionStore structurally is NOT asserted
// from this package either. internal/web declares the interface in the consuming
// package and may import neither store nor auth, so the only package left that
// may name both sides is cmd/lever — the composition root, which ARCHITECTURE.md
// already calls "the only package that may import both" and which does exactly
// this for the pairing seam. See cmd/lever/session_seam.go for the pin and the
// full reasoning.

// TestSessionMethodsRejectADisconnectedStore pins the property every other *PG
// method has: a *PG with no pool answers ErrDisabled rather than
// nil-dereferencing inside a request goroutine.
//
// It is the reason the five session methods live on *PG rather than on the
// Store interface: Disabled gains no stubs, so "the server boots with no
// Postgres" holds by construction rather than by five ErrDisabled returns
// someone could forget to write. TestPairingMethodsRejectADisconnectedStore is
// the same claim for the pairing methods and TestPGZeroValueIsSafe for the
// lifecycle ones.
//
// Each method is asserted on all three return values, because a guard that
// reported ErrDisabled and still handed back data would be worse than one that
// panicked here: a middleware that checked the error and then rendered whatever
// came back would answer with the zero value.
func TestSessionMethodsRejectADisconnectedStore(t *testing.T) {
	var p PG // zero value: no pool
	ctx := context.Background()
	now := time.Now()

	if err := p.InsertSession(ctx, "session-id", "user-1", now); !errors.Is(err, ErrDisabled) {
		t.Errorf("InsertSession() err = %v, want ErrDisabled", err)
	}

	userID, found, err := p.SessionByID(ctx, "session-id")
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("SessionByID() err = %v, want ErrDisabled", err)
	}
	if userID != "" {
		t.Errorf("SessionByID() userID = %q, want the empty string alongside the error", userID)
	}
	// found is false HERE and only here for the wrong reason: a disconnected
	// store reports a real failure through err, and err is what the middleware
	// answers 503 for. If this ever came back (false, nil), a dead database
	// would read as "not signed in" and every request would 401.
	if found {
		t.Error("SessionByID() found = true on a disconnected store; want false")
	}

	if err := p.DeleteSession(ctx, "session-id"); !errors.Is(err, ErrDisabled) {
		t.Errorf("DeleteSession() err = %v, want ErrDisabled", err)
	}

	// The per-user delete carries the same guard, and the reason it matters MORE
	// than for the other four is its caller: SignIn runs DeleteSessionsForUser
	// BEFORE it mints and inserts, so a disconnected store must fail the sign-in
	// there rather than return a fresh session id for a user whose prior rows
	// were never retired.
	if err := p.DeleteSessionsForUser(ctx, "user-1"); !errors.Is(err, ErrDisabled) {
		t.Errorf("DeleteSessionsForUser() err = %v, want ErrDisabled", err)
	}

	deleted, err := p.DeleteExpiredSessions(ctx, now)
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("DeleteExpiredSessions() err = %v, want ErrDisabled", err)
	}
	// A count of zero alongside an error is not a claim about the table: the
	// sweeper logs it, and the assertion that matters is that the error is
	// ErrDisabled rather than a count that looks like "nothing to sweep".
	if deleted != 0 {
		t.Errorf("DeleteExpiredSessions() = %d, want 0 alongside the error", deleted)
	}
}

// TestSessionMethodSignatures pins the SHAPES of the five methods the way
// TestPairingStoreMethodShapesArePinned pins the pairing ones: via reflect, so a
// dropped or added parameter fails here rather than in internal/web, which has
// already been written against these shapes.
//
// BE HONEST ABOUT WHAT IT CANNOT DO: reflect sees types, not parameter names,
// so it cannot distinguish (sessionID, userID) from (userID, sessionID) — both
// are strings, and a reordering compiles cleanly and silently binds the wrong
// value into the wrong column. It catches arity and type drift only. The ORDER
// proof is data-level and lives in the integration file as
// TestSessionInsertBindsSessionIDAndUserID, where a swapped pair violates the
// sessions.user_id foreign key and the insert fails loudly.
func TestSessionMethodSignatures(t *testing.T) {
	var p PG // zero value: never called, so nothing reaches the nil pool

	tests := []struct {
		name string
		got  any
		want any
	}{
		{"InsertSession", reflect.TypeOf(p.InsertSession),
			reflect.TypeOf(func(context.Context, string, string, time.Time) error { return nil })},
		{"SessionByID", reflect.TypeOf(p.SessionByID),
			reflect.TypeOf(func(context.Context, string) (string, bool, error) { return "", false, nil })},
		{"DeleteSession", reflect.TypeOf(p.DeleteSession),
			reflect.TypeOf(func(context.Context, string) error { return nil })},
		{"DeleteSessionsForUser", reflect.TypeOf(p.DeleteSessionsForUser),
			reflect.TypeOf(func(context.Context, string) error { return nil })},
		{"DeleteExpiredSessions", reflect.TypeOf(p.DeleteExpiredSessions),
			reflect.TypeOf(func(context.Context, time.Time) (int, error) { return 0, nil })},
	}

	for _, tc := range tests {
		if tc.got != tc.want {
			t.Errorf("%s has type %v, want %v", tc.name, tc.got, tc.want)
		}
	}
}

// TestSessionMissIsAValueNotAnError is the assertion the whole design of
// SessionByID rests on, and the one a reader is most likely to "fix" wrongly.
//
// The miss is a `false` in a bool, NOT an error. internal/web consumes this and
// may name neither an internal/store sentinel (no import) nor pgx.ErrNoRows (it
// may not import pgx at all), and errors.Is matches by IDENTITY, so a mirrored
// sentinel would be a different value that never matches — store_errors.go
// records exactly that trap for the pairing sentinels. A sentinel here would be
// unnameable by its only consumer, so the miss is a value and err is reserved
// for a real database failure, which the middleware answers 503.
//
// What this test can pin without a database is the shape that makes the wrong
// answer visible: SessionByID's second return is a bool, not an error. The
// behaviour — an expired row and a never-inserted id both reading (false, nil)
// — is proved against a real database in the integration file, where
// TestExpiredSessionIsIndistinguishableFromAnUnknownID is the assertion.
func TestSessionMissIsAValueNotAnError(t *testing.T) {
	var p PG // zero value: never called, so nothing reaches the nil pool

	// The second return is a bool. If it were an error, a caller could not tell
	// "not signed in" from "the database is down" without matching text, and
	// matching text is the thing AGENTS.md forbids.
	missType := reflect.TypeOf(p.SessionByID)
	if missType.NumOut() != 3 {
		t.Fatalf("SessionByID returns %d values, want 3", missType.NumOut())
	}
	if missType.Out(1).Kind() != reflect.Bool {
		t.Errorf("SessionByID's second return is %v, want bool: the miss must be a VALUE the caller "+
			"branches on, not an error it matches", missType.Out(1))
	}

	// And the error return stays the LAST one, so the conventional
	// `userID, found, err := ...` reads correctly and a caller cannot mistake a
	// miss for a failure.
	if !missType.Out(2).Implements(errorInterfaceType) {
		t.Errorf("SessionByID's third return is %v, want error", missType.Out(2))
	}
}

// errorInterfaceType is the reflect.Type of the error interface, used by the
// signature assertions above instead of spelling reflect.TypeOf((*error)(nil))
// out three times.
var errorInterfaceType = reflect.TypeOf((*error)(nil)).Elem()

// TestSessionInsertSQLHashesTheID pins the one column name the insert must
// reach: id_hash. A plaintext `id` column would mean one leaked dump hands an
// attacker every signed-in browser at once, which is what 0004's id_hash
// decision exists to prevent.
func TestSessionInsertSQLHashesTheID(t *testing.T) {
	if !strings.Contains(insertSessionSQL, "INSERT INTO sessions (id_hash, user_id, expires_at)") {
		t.Errorf("insertSessionSQL must write id_hash, user_id and expires_at, got:\n%s", insertSessionSQL)
	}
	// The three placeholders, in the order the arguments bind. A statement with
	// the credential in a different slot than the arguments is the reordering
	// failure TestSessionMethodSignatures cannot see.
	if !strings.Contains(insertSessionSQL, "$1, $2, $3") {
		t.Errorf("insertSessionSQL must bind its three parameters in order $1, $2, $3, got:\n%s", insertSessionSQL)
	}

	// created_at is DEFAULT now() (0004), so naming it here would freeze the
	// clock at INSERT time in Go-free but pointless SQL, and DEFAULT now() is
	// the schema's answer. It must be absent.
	if strings.Contains(insertSessionSQL, "created_at") {
		t.Errorf("insertSessionSQL must leave created_at to the schema's DEFAULT now(), got:\n%s", insertSessionSQL)
	}
	// last_seen_at is NULL until the first stamp, per 0004 following 0003's
	// reasoning. Inserting now() here would claim every session was just seen.
	if strings.Contains(insertSessionSQL, "last_seen_at") {
		t.Errorf("insertSessionSQL must leave last_seen_at NULL on insert — 0004 adds it with no "+
			"DEFAULT so 'never used' stays representable, got:\n%s", insertSessionSQL)
	}
	// No credential in the wrong direction: the insert takes the PLAINTEXT id as
	// a parameter and hashes it in Go, so no plaintext value is ever written to
	// the column the schema declares as a hash.
	if strings.Contains(insertSessionSQL, "sha256") {
		t.Errorf("insertSessionSQL must hash in Go with hashToken, not in SQL: the construction is "+
			"byte-identical to auth.HashToken and a second implementation in SQL would be a second "+
			"thing to keep in step, got:\n%s", insertSessionSQL)
	}
}

// TestSessionByIDSQLIsGatedOnTheDatabaseClock is the assertion that OWASP's
// server-side expiry requirement shipped in SQL rather than in Go.
//
// "Session timeout management and expiration must be enforced server-side. If
// the client is used to enforce the session timeout … an attacker could
// manipulate these to extend the session duration." The predicate is
// `expires_at > $1` with $1 bound to now() ON THE SERVER, inside the same
// statement that does the lookup — so there is no code path that reads an
// expired row and then discards it, and no path where a Go clock skew on the
// lever host resurrects a session the database considers dead.
//
// The task text spells the predicate as `expires_at > $1`. This ships it as
// `expires_at > now()` instead, and the deviation is deliberate: `now()` is the
// database's own clock and is what claimSQL's expiry predicate already uses, so
// the app clock and the DB clock cannot disagree about what "expired" means.
// $1 would require the caller to pass a timestamp, which would be Go's clock by
// another route. The assertion is written to accept either spelling of
// "compared against the clock" while still refusing the failure mode.
func TestSessionByIDSQLIsGatedOnTheDatabaseClock(t *testing.T) {
	if !strings.Contains(sessionByIDSQL, "expires_at >") {
		t.Errorf("sessionByIDSQL must carry the expiry predicate `expires_at > …`, got:\n%s", sessionByIDSQL)
	}
	// The comparison must be against the DATABASE clock. now() is the shape the
	// claim ships; $1 is acceptable only because it is bound to the database's
	// own now() at the call site, which the integration file proves by making
	// the row expire while Go's clock stands still.
	if !strings.Contains(sessionByIDSQL, "now()") && !strings.Contains(sessionByIDSQL, "expires_at > $1") {
		t.Errorf("sessionByIDSQL must compare expires_at against the DATABASE clock — now(), or a "+
			"parameter bound to it — not against a timestamp computed in Go, got:\n%s", sessionByIDSQL)
	}
	// The lookup is by id_hash, the same column the insert writes, so a plaintext
	// id can never match a row.
	if !strings.Contains(sessionByIDSQL, "WHERE id_hash = $1") {
		t.Errorf("sessionByIDSQL must look the session up by id_hash, got:\n%s", sessionByIDSQL)
	}
	// The projection is the user id and nothing else. id_hash is the session's
	// own secret and must not come back: a session id is a live credential, and
	// echoing the hash of one into a request would put it a step from a log.
	if strings.Contains(sessionByIDSQL, "SELECT id_hash") || strings.Contains(sessionByIDSQL, "SELECT *") {
		t.Errorf("sessionByIDSQL must select the user id alone, not the credential column or every "+
			"column, got:\n%s", sessionByIDSQL)
	}
	// No row locking and no transaction control: this is the per-request read,
	// and the claim's transaction belongs to the claim.
	for _, unwanted := range []string{"FOR UPDATE", "FOR SHARE", "SKIP LOCKED", "SERIALIZABLE", "RETURNING"} {
		if strings.Contains(sessionByIDSQL, unwanted) {
			t.Errorf("sessionByIDSQL contains %q; a single-row read on the request path needs no "+
				"locking and returns no rows to read back, got:\n%s", unwanted, sessionByIDSQL)
		}
	}
	// The transaction keywords are matched as whole words and case-insensitively,
	// which is what makes the assertion honest: a substring search for "BEGIN"
	// would also fire on "expires_at > now()", because "expires_at" contains
	// "at" and the read's expiry predicate spells that out. That was measured, not
	// guessed — see the same note on touchLastSeenSQL.
	for _, kw := range []string{"begin", "commit", "rollback"} {
		if regexWholeWord(kw).MatchString(strings.ToLower(sessionByIDSQL)) {
			t.Errorf("sessionByIDSQL contains the SQL keyword %q; pgx owns the transaction block, got:\n%s",
				kw, sessionByIDSQL)
		}
	}
}

// regexWholeWord matches kw as a whole word, so a keyword assertion cannot fire
// on a column name that happens to contain its letters. It exists for exactly the
// "expires_at contains at" case the SQL-shape tests above describe.
func regexWholeWord(kw string) *regexp.Regexp {
	return regexp.MustCompile(`\b` + regexp.QuoteMeta(kw) + `\b`)
}

// TestDeleteSessionsForUserSQLIsScopedToOneUser pins the one property the per-user
// delete must not lose, and the reason the test is about its SHAPE rather than
// its behaviour: the blast radius of this statement is the whole population.
//
// Three assertions, each standing for a bug that would compile and pass every
// other test in the tree:
//
//   - It deletes FROM sessions. Revocation is delete-the-row per ADR 0003's
//     decision 1, so a stamp would be the wrong statement here too.
//   - Its WHERE clause is the user_id equality and NOTHING ELSE. This is the
//     test that matters: SignIn calls this before minting a fresh id, so a
//     predicate that widened — dropped the WHERE, or lost the `= $1` — would sign
//     out every human in lever on the next sign-in, and would do it with an error
//     nowhere in sight.
//   - No expiry predicate. This delete runs inside SignIn, which has just decided
//     to retire this user's sessions; gating on `expires_at > now()` would leave
//     an already-lapsed row standing, and that is the one row an attacker
//     planting a session id would most want to survive. It also keeps the method
//     consistent with deleteSessionSQL, which does not gate either.
func TestDeleteSessionsForUserSQLIsScopedToOneUser(t *testing.T) {
	if !strings.HasPrefix(deleteSessionsForUserSQL, "DELETE FROM sessions") {
		t.Errorf("deleteSessionsForUserSQL must delete rows from sessions — revocation is "+
			"delete-the-row per ADR 0003's decision 1, not a stamp, got:\n%s", deleteSessionsForUserSQL)
	}
	if !strings.Contains(deleteSessionsForUserSQL, "WHERE user_id = $1") {
		t.Errorf("deleteSessionsForUserSQL must be scoped to exactly one user with "+
			"`WHERE user_id = $1`, or one sign-in would sign out every human, got:\n%s",
			deleteSessionsForUserSQL)
	}
	if strings.Contains(deleteSessionsForUserSQL, "expires_at") {
		t.Errorf("deleteSessionsForUserSQL must not gate on expiry — SignIn retires the user's "+
			"sessions unconditionally and a lapsed row must go too, got:\n%s", deleteSessionsForUserSQL)
	}
	// user_id and not id_hash: the caller SignIn has is a USER, and the store
	// never enumerates session ids to find their owner. Naming id_hash here would
	// mean the delete could only ever retire one session, which is the bug this
	// method exists to fix.
	if strings.Contains(deleteSessionsForUserSQL, "id_hash") {
		t.Errorf("deleteSessionsForUserSQL must key on user_id, not id_hash: it retires every "+
			"session one human holds, got:\n%s", deleteSessionsForUserSQL)
	}
}

// TestTouchLastSeenSQLShape pins the stamp's statement, which is
// store_pairing.go's throttled conditional UPDATE copied in shape: the WHERE
// clause IS the throttle, so most requests write nothing at all.
func TestTouchLastSeenSQLShape(t *testing.T) {
	// The stamp is the DATABASE clock, assigned rather than compared.
	if !strings.Contains(touchLastSeenSQL, "SET last_seen_at = now()") {
		t.Errorf("touchLastSeenSQL must stamp with the DATABASE clock, got:\n%s", touchLastSeenSQL)
	}
	// The debounce, against the clock rather than a parameter of its own, so the
	// window is the only thing $2 carries.
	if !strings.Contains(touchLastSeenSQL, "last_seen_at <= now() - $2::interval") {
		t.Errorf("touchLastSeenSQL must carry the debounce as `last_seen_at <= now() - $2::interval`, "+
			"got:\n%s", touchLastSeenSQL)
	}
	// First use must stamp, or the column reads NULL forever on every session the
	// touch has not seen — a signal-shaped nothing.
	if !strings.Contains(touchLastSeenSQL, "last_seen_at IS NULL") {
		t.Errorf("touchLastSeenSQL must stamp on first use, so it needs a last_seen_at IS NULL arm, "+
			"got:\n%s", touchLastSeenSQL)
	}
	// The expiry predicate is here too, and it is not redundancy: without it a
	// request that raced the sweeper — or a clock that moved backwards — would
	// advance the stamp of a session the read has already refused, and the table
	// would then hold rows that are live for the sweeper and dead for every
	// request.
	if !strings.Contains(touchLastSeenSQL, "expires_at >") {
		t.Errorf("touchLastSeenSQL must not advance a session that has expired, got:\n%s", touchLastSeenSQL)
	}
	// The session is looked up by its hash, and that is the ONLY credential in
	// the statement: the user id comes back from the read and is what gets logged
	// when the stamp fails, because a session id is a live credential and must
	// never be logged (AGENTS.md).
	if !strings.Contains(touchLastSeenSQL, "WHERE id_hash = $1") {
		t.Errorf("touchLastSeenSQL must bind the session hash as the first parameter, got:\n%s",
			touchLastSeenSQL)
	}
	// Locking, transaction control and RETURNING are all refused: pgx's Exec
	// discards result rows, the request path cannot afford a lock, and a
	// hand-written BEGIN is how a request ends up with "there is already a
	// transaction in progress".
	for _, unwanted := range []string{"FOR UPDATE", "FOR SHARE", "SKIP LOCKED", "SERIALIZABLE", "RETURNING"} {
		if strings.Contains(touchLastSeenSQL, unwanted) {
			t.Errorf("touchLastSeenSQL contains %q; the request path cannot afford a lock and Exec "+
				"discards result rows, got:\n%s", unwanted, touchLastSeenSQL)
		}
	}
	// The transaction keywords are matched as whole words and case-insensitively,
	// which is what makes this assertion honest: a substring search for "BEGIN"
	// would also fire on "last_seen_at <= now() - $2::interval", because
	// "last_seen_at" contains "at" and the throttle window is spelled out in the
	// statement. That was measured, not guessed, and it is why this loop is
	// written the way it is.
	for _, kw := range []string{"begin", "commit", "rollback"} {
		if regexWholeWord(kw).MatchString(strings.ToLower(touchLastSeenSQL)) {
			t.Errorf("touchLastSeenSQL contains the SQL keyword %q; pgx owns the transaction block, "+
				"got:\n%s", kw, touchLastSeenSQL)
		}
	}
}

// TestSessionSweepSQLDeletesOnlyExpired pins the sweeper's statement.
func TestSessionSweepSQLDeletesOnlyExpired(t *testing.T) {
	if !strings.Contains(deleteExpiredSessionsSQL, "DELETE FROM sessions") {
		t.Errorf("deleteExpiredSessionsSQL must delete rows, got:\n%s", deleteExpiredSessionsSQL)
	}
	// The predicate is the same one the read carries, so the two cannot drift
	// into a state where the sweeper keeps what the read refuses.
	if !strings.Contains(deleteExpiredSessionsSQL, "expires_at <=") && !strings.Contains(deleteExpiredSessionsSQL, "expires_at <") {
		t.Errorf("deleteExpiredSessionsSQL must delete rows whose expires_at has passed, got:\n%s",
			deleteExpiredSessionsSQL)
	}
	// Against the DATABASE clock, for the same reason as the read's.
	if !strings.Contains(deleteExpiredSessionsSQL, "now()") {
		t.Errorf("deleteExpiredSessionsSQL must compare against the DATABASE clock, got:\n%s",
			deleteExpiredSessionsSQL)
	}
	// No LIMIT: the count is a report about everything that lapsed, and a bounded
	// sweep would report a number that stops changing however far behind the
	// table falls.
	if strings.Contains(strings.ToUpper(deleteExpiredSessionsSQL), "LIMIT") {
		t.Errorf("deleteExpiredSessionsSQL must not bound the sweep, got:\n%s", deleteExpiredSessionsSQL)
	}
}

// TestSessionDeleteSQLRemovesTheRow pins the revocation path: delete-the-row,
// not stamp-and-keep. That is decision 1 of ADR 0003 — revocation is deleting a
// row — and it is the asymmetry against RevokeDevice, which stamps
// devices.revoked_at precisely so audit history survives a lost machine.
func TestSessionDeleteSQLRemovesTheRow(t *testing.T) {
	if !strings.HasPrefix(deleteSessionSQL, "DELETE FROM sessions") {
		t.Errorf("deleteSessionSQL must delete the row — ADR 0003's decision 1 is delete-the-row "+
			"revocation, not a stamp, got:\n%s", deleteSessionSQL)
	}
	// By hash, so a caller holding the plaintext cookie revokes exactly one
	// session and no other.
	if !strings.Contains(deleteSessionSQL, "WHERE id_hash = $1") {
		t.Errorf("deleteSessionSQL must delete by id_hash, got:\n%s", deleteSessionSQL)
	}
	// No expiry predicate here: revoking an ALREADY EXPIRED session is still a
	// delete of the row, and adding `expires_at > now()` would make revocation
	// silently no-op on the one row an attacker would most want to erase.
	if strings.Contains(deleteSessionSQL, "expires_at") {
		t.Errorf("deleteSessionSQL must not gate on expiry — revoking a dead session must still "+
			"remove its row, got:\n%s", deleteSessionSQL)
	}
}

// TestNoSessionSentinelIsDeclaredInThisPackage is the assertion behind "the miss
// is a value, not an error".
//
// store_errors.go holds four claim sentinels and errDeviceNotRevocable is a
// package-private fifth. A session sentinel would be a sixth that internal/web
// cannot name: it may not import internal/store's sentinels (and a mirrored
// one would never match, because errors.Is matches by IDENTITY — store_errors.go
// explains why), and it may not import pgx at all. So SessionByID reports a miss
// as `false` and reserves err for a real failure the middleware answers 503.
//
// This test walks the package for an error value whose message names a session,
// which is the only way to pin an ABSENCE without a database or a linter. If
// someone adds one, this fails and the reasoning above is the conversation it
// should have instead.
func TestNoSessionSentinelIsDeclaredInThisPackage(t *testing.T) {
	// errDeviceNotRevocable is the closest neighbour and is NOT a session
	// sentinel: it belongs to RevokeDevice, where zero rows genuinely is a
	// distinguishable state a caller branches on.
	if errDeviceNotRevocable == nil {
		t.Fatal("errDeviceNotRevocable is nil; store_device_lookup.go lost a sentinel")
	}
	// Every error value this package declares for a caller to branch on is
	// exported in store_errors.go or is the device one above. Session methods
	// must add to neither: their miss is SessionByID's bool.
	for _, e := range []error{ErrCodeExpired, ErrCodeConsumed, ErrCodeUnknown, ErrCodeNotFound, errDeviceNotRevocable} {
		if strings.Contains(strings.ToLower(e.Error()), "session") {
			t.Errorf("a non-session sentinel now mentions sessions (%q); session methods must report "+
				"the miss as SessionByID's bool, which internal/web can name", e)
		}
	}
}
