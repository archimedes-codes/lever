//go:build integration

package store

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The insert, read and expiry half of the session persistence, against a real
// PostgreSQL: what a session reads back after it is inserted, how expiry is
// enforced, what the throttled stamp does, which way the hashing points, and
// which methods live on *PG rather than on Store.
//
// This file was split out of store_sessions_integration_test.go when that file
// crossed the 600-line breakpoint AGENTS.md sets. The split is along the seam the
// production code already has — store_sessions.go's SQL constants group the same
// way — so store_sessions_integration_test.go now owns REVOCATION (DeleteSession,
// DeleteSessionsForUser, DeleteExpiredSessions, and the owner's cascade) and this
// file owns the INSERT/READ/EXPIRY path (InsertSession, SessionByID and the
// schema-level claims about them).
//
// It also holds the three fixtures the other file uses — sessionTestUser,
// sessionTestID and sessionExists, plus countUserSessions. Same package, so they
// are shared rather than duplicated; a split that copied them would be two places
// for the fixture's ordering guarantees to drift apart.
//
// This is the file where the three claims that CANNOT be proved without a
// database are proved:
//
//  1. An expired session and a never-inserted id are INDISTINGUISHABLE to the
//     caller — both (userID "", found false, err nil). The unit file can only
//     pin that the miss is a bool rather than an error; only a database can
//     show the two states actually collapse.
//  2. Expiry is enforced by the database's clock in SQL, not by Go. The test
//     that proves it (TestSessionExpiryIsEnforcedByTheDatabase) expires a row
//     with a direct UPDATE rather than by waiting, so nothing about Go's clock
//     is in the answer.
//  3. ON DELETE CASCADE from users to sessions, which 0004 declares and which
//     is the deliberate asymmetry against 0002's ON DELETE SET NULL on
//     devices.user_id and pairing_codes.user_id. That one is asserted in
//     store_sessions_integration_test.go, next to the revocation tests it sits
//     beside; the device half of the asymmetry lives there too.
//
// The `integration` build tag AND the skip-without-LEVER_DATABASE_URL come from
// openLivePG, not from this file — see its doc comment for why the private
// schema and the migrations-first ordering are load-bearing.
//
// This file does not import internal/auth, and must not: the rule
// store_pairing_integration_test.go records for the other integration files is
// package-wide.

// sessionTestUser inserts a users row for a session to belong to, because
// sessions.user_id is NOT NULL and references users (id). Nothing in this card
// provisions a user — OIDC login is a later task — so the row is inserted
// directly, exactly as store_pairing_device_integration_test.go does for the
// device owner column.
//
// The subject is derived from the caller's own id and the clock, so two tests
// in one package cannot collide on the (oidc_issuer_label, oidc_subject) key
// 0004 added.
func sessionTestUser(t *testing.T, p *PG, label string) string {
	t.Helper()

	userID := fmt.Sprintf("user-sessions-%s-%d", label, time.Now().UnixNano())
	subject := "subject-sessions-" + label + "-" + fmt.Sprint(time.Now().UnixNano())
	if _, err := p.Pool().Exec(t.Context(),
		`INSERT INTO users (id, oidc_subject) VALUES ($1, $2)`, userID, subject); err != nil {
		t.Fatalf("inserting the test user: %v", err)
	}
	t.Cleanup(func() {
		// WithoutCancel: t.Context() is already cancelled by the time cleanups run.
		// The CASCADE makes this one DELETE enough — that is the behaviour a
		// separate test asserts, and relying on it here is fine because each test
		// has its own schema.
		_, _ = p.Pool().Exec(context.WithoutCancel(t.Context()),
			`DELETE FROM users WHERE id = $1`, userID)
	})
	return userID
}

// sessionTestID is the plaintext session id a test hands to InsertSession, in
// the shape the caller will mint: 32 random bytes hex-encoded, which is 256
// bits of entropy rendered as 64 characters. The value itself is derived from
// the clock through hashToken rather than from crypto/rand, because a test id
// needs to be UNIQUE, not secret — and a deterministic-per-nanosecond value is
// easier to read in a failure than a random one. The 64-hex-character SHAPE is
// what matters here: it is what the caller will actually pass, and a shorter or
// differently-cased id would let a case-flattening or re-encoding bug hide.
func sessionTestID(t *testing.T, label string) string {
	t.Helper()
	raw := fmt.Sprintf("session-%s-%d", label, time.Now().UnixNano())
	return hashToken(raw)
}

// sessionExists reports whether a sessions row carries this plaintext id, going
// through the store's own hash so the query is about what the store wrote.
func sessionExists(t *testing.T, p *PG, sessionID string) bool {
	t.Helper()
	_, ok := scalarText(t, p, `SELECT id_hash FROM sessions WHERE id_hash = $1`, hashToken(sessionID))
	return ok
}

// countUserSessions counts a user's rows in sessions, live or not. It reads the
// table directly because the store deliberately never enumerates sessions: that
// is the property TestDeleteSessionsForUserSQLIsScopedToOneUser guards, and a test
// helper is the only place a count is legitimate.
//
// Its only caller is store_sessions_integration_test.go, in the per-user delete
// test; it lives here with the other fixtures so the split did not have to invent
// a third file for one function.
func countUserSessions(t *testing.T, p *PG, userID string) int {
	t.Helper()

	var count int
	if err := p.Pool().QueryRow(t.Context(),
		`SELECT count(*) FROM sessions WHERE user_id = $1`, userID).Scan(&count); err != nil {
		t.Fatalf("counting the sessions for user %q: %v", userID, err)
	}
	return count
}

// TestSessionInsertThenReadBack is the round trip: a session is inserted with a
// plaintext id and a real user, and reads back as that user.
//
// The three assertions that carry weight beyond "it round-trips":
//
//   - The stored column is id_hash and holds the hash, NOT the plaintext. The
//     test reads the raw column and asserts the plaintext is absent from it,
//     which is what 0004's id_hash decision is for: a leaked dump must not hand
//     over every signed-in browser.
//   - created_at comes back non-zero, proving the schema's DEFAULT now() filled
//     it and the INSERT correctly left it alone.
//   - last_seen_at is NULL on a row the store has never read, proving 0004's "no
//     DEFAULT now()" decision shipped. A `DEFAULT now()` would claim every
//     session was just seen.
//
// The last_seen_at assertion has to be read through the store rather than with a
// bare SELECT, and that is a fact about this file's ordering rather than about
// the schema: SessionByID stamps on the way through, so by the time a test can
// assert on the row the stamp has already landed. Read the raw column FIRST —
// before any read — and the NULL is what 0004 declares.
func TestSessionInsertThenReadBack(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	userID := sessionTestUser(t, p, "roundtrip")
	sessionID := sessionTestID(t, "roundtrip")
	expiresAt := time.Now().Add(time.Hour)

	if err := p.InsertSession(ctx, sessionID, userID, expiresAt); err != nil {
		t.Fatalf("InsertSession() returned an error: %v", err)
	}

	// BEFORE the first read, while last_seen_at can still be NULL.
	var (
		createdAt  time.Time
		lastSeenAt *time.Time
	)
	err := p.Pool().QueryRow(ctx,
		`SELECT created_at, last_seen_at FROM sessions WHERE id_hash = $1`, hashToken(sessionID)).
		Scan(&createdAt, &lastSeenAt)
	if err != nil {
		t.Fatalf("reading the session's own columns: %v", err)
	}
	if createdAt.IsZero() {
		t.Error("created_at is the zero time; 0004 declares it NOT NULL DEFAULT now(), so the INSERT " +
			"must leave it out and the schema must fill it")
	}
	if lastSeenAt != nil {
		t.Errorf("last_seen_at = %v on a row the store has never read; 0004 adds the column with no "+
			"DEFAULT so 'never used' stays representable — a non-nil value here means an INSERT that "+
			"stamped it, or a `DEFAULT now()` that shipped", lastSeenAt)
	}

	gotUser, found, err := p.SessionByID(ctx, sessionID)
	if err != nil {
		t.Fatalf("SessionByID() on a freshly inserted session returned an error: %v", err)
	}
	if !found {
		t.Fatal("SessionByID() found = false on a session that was just inserted with an hour left")
	}
	if gotUser != userID {
		t.Errorf("SessionByID() userID = %q, want %q", gotUser, userID)
	}

	// The credential is stored hashed. Read the raw column rather than trusting
	// the round trip: a store that hashed on the way IN and stored the plaintext
	// would still round-trip perfectly.
	stored, ok := scalarText(t, p, `SELECT id_hash FROM sessions WHERE user_id = $1`, userID)
	if !ok {
		t.Fatal("InsertSession() wrote no sessions row")
	}
	if stored == sessionID {
		t.Error("sessions.id_hash holds the PLAINTEXT session id; the whole point of 0004's id_hash " +
			"column is that a leaked dump must not hand over every signed-in browser")
	}
	if len(stored) != 64 {
		t.Errorf("sessions.id_hash = %q, want 64 lowercase hex characters", stored)
	}

	// And the read above stamped the column it is allowed to stamp, which is the
	// other half of the throttle story.
	var seenAfter *time.Time
	if err := p.Pool().QueryRow(ctx,
		`SELECT last_seen_at FROM sessions WHERE id_hash = $1`, hashToken(sessionID)).Scan(&seenAfter); err != nil {
		t.Fatalf("re-reading last_seen_at after the first read: %v", err)
	}
	if seenAfter == nil {
		t.Error("last_seen_at is still NULL after a read; the throttled touch never stamped it, so " +
			"the column is a signal-shaped nothing")
	}
}

// TestExpiredSessionIsIndistinguishableFromAnUnknownID is the acceptance
// criterion the whole design turns on, and the one an attacker cares about:
// "yours, but dead" and "not ours" must be the SAME answer.
//
// An expired row and a never-inserted id both come back as ("", false, nil).
// Not an error — err is reserved for a real database failure, which the
// middleware answers 503 — and not two different bools, and not two different
// errors the caller would have to match. The precedent for collapsing is
// store.RevokeDevice, which collapses "revoked" and "never existed", and the
// claim route, which collapses three states into one 410; the shape here is a
// bool because internal/web may name neither an internal/store sentinel (no
// import, and a mirrored one would never match because errors.Is compares
// IDENTITY) nor pgx.ErrNoRows (it may not import pgx at all).
//
// The expiry is produced by a direct UPDATE of expires_at into the past rather
// than by sleeping, so the test runs in milliseconds and the assertion is about
// the SQL predicate rather than about the wall clock.
func TestExpiredSessionIsIndistinguishableFromAnUnknownID(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	userID := sessionTestUser(t, p, "expiry")
	expiredID := sessionTestID(t, "expired")
	if err := p.InsertSession(ctx, expiredID, userID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertSession() returned an error: %v", err)
	}

	// Expire it on the DATABASE's clock, which is the only clock the predicate
	// reads.
	if _, err := p.Pool().Exec(ctx,
		`UPDATE sessions SET expires_at = now() - interval '1 second' WHERE id_hash = $1`,
		hashToken(expiredID)); err != nil {
		t.Fatalf("expiring the test session: %v", err)
	}
	// The row is still there. This is the assertion that makes the one below
	// meaningful: without it, an "expired" read that came back false could just
	// mean the row was deleted, and the indistinguishability would be an
	// accident of some other code path.
	if !sessionExists(t, p, expiredID) {
		t.Fatal("the expired session's row is gone; the read must refuse the row, not rely on it " +
			"having been deleted")
	}

	expiredUser, expiredFound, expiredErr := p.SessionByID(ctx, expiredID)
	missingUser, missingFound, missingErr := p.SessionByID(ctx, sessionTestID(t, "never-inserted"))

	// The two answers, field by field.
	if expiredErr != nil {
		t.Errorf("an EXPIRED session returned err = %v; the miss must be a VALUE (found false), and "+
			"err is reserved for a real database failure the middleware answers 503", expiredErr)
	}
	if missingErr != nil {
		t.Errorf("an UNKNOWN id returned err = %v, want nil", missingErr)
	}
	if expiredFound || missingFound {
		t.Errorf("found: expired = %v, unknown = %v; both must be false", expiredFound, missingFound)
	}
	if expiredUser != missingUser {
		t.Errorf("expired = %q and unknown = %q differ; an attacker probing session ids must not be "+
			"able to tell 'yours, but dead' from 'not ours'", expiredUser, missingUser)
	}
	if expiredUser != "" || missingUser != "" {
		t.Errorf("a miss must carry no user id: expired = %q, unknown = %q", expiredUser, missingUser)
	}
}

// TestSessionExpiryIsEnforcedByTheDatabase is the assertion that the predicate
// lives in SQL and reads the DATABASE's clock, rather than a Go clock the
// lever host could skew.
//
// Two rows straddle the boundary by one second each on the database's own clock.
// The one that expires a second from now is found; the one that expired a second
// ago is not. Nothing in the test computes a comparison in Go and nothing in it
// sleeps, so a Go-side comparison would have to be written into SessionByID to
// pass — and if it were, moving the boundary would move with the host clock
// instead of the database's.
func TestSessionExpiryIsEnforcedByTheDatabase(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	userID := sessionTestUser(t, p, "clock")

	// Both rows are inserted live and then re-dated by the database, so the
	// expiry timestamps are produced by PostgreSQL and not by Go's clock.
	liveID := sessionTestID(t, "live")
	deadID := sessionTestID(t, "dead")
	for _, id := range []string{liveID, deadID} {
		if err := p.InsertSession(ctx, id, userID, time.Now().Add(time.Hour)); err != nil {
			t.Fatalf("InsertSession(%s) returned an error: %v", id, err)
		}
	}
	if _, err := p.Pool().Exec(ctx,
		`UPDATE sessions SET expires_at = now() + interval '1 second' WHERE id_hash = $1`, hashToken(liveID)); err != nil {
		t.Fatalf("dating the live session: %v", err)
	}
	if _, err := p.Pool().Exec(ctx,
		`UPDATE sessions SET expires_at = now() - interval '1 second' WHERE id_hash = $1`, hashToken(deadID)); err != nil {
		t.Fatalf("dating the dead session: %v", err)
	}

	_, liveFound, liveErr := p.SessionByID(ctx, liveID)
	if liveErr != nil {
		t.Fatalf("SessionByID() on a session with a second left returned an error: %v", liveErr)
	}
	if !liveFound {
		t.Error("SessionByID() refused a session whose expires_at is still in the future")
	}

	_, deadFound, deadErr := p.SessionByID(ctx, deadID)
	if deadErr != nil {
		t.Errorf("SessionByID() on an expired session returned err = %v, want nil", deadErr)
	}
	if deadFound {
		t.Error("SessionByID() accepted an expired session; OWASP requires expiry to be enforced " +
			"server-side, and this is the assertion that the enforcement is in SQL")
	}
}

// TestSessionByIDStampsLastSeenAtThroughTheThrottle is the visibility column:
// the first read stamps it, and a second read inside the throttle window does
// not move it.
//
// The stamp is read back with a direct SELECT because no store method returns
// it — last_seen_at is a visibility signal nothing branches on, so the store has
// no reason to expose it. That is also why a stamp failure fails open at Warn in
// the production code rather than breaking the request: the same policy
// last_used_at ships with, for the same reason.
func TestSessionByIDStampsLastSeenAtThroughTheThrottle(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	userID := sessionTestUser(t, p, "throttle")
	sessionID := sessionTestID(t, "throttle")
	if err := p.InsertSession(ctx, sessionID, userID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertSession() returned an error: %v", err)
	}

	if _, _, err := p.SessionByID(ctx, sessionID); err != nil {
		t.Fatalf("SessionByID() returned an error: %v", err)
	}
	first, ok := scalarText(t, p,
		`SELECT to_char(last_seen_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US') FROM sessions WHERE id_hash = $1`,
		hashToken(sessionID))
	if !ok {
		t.Fatal("reading last_seen_at after the first read")
	}
	if first == "" {
		t.Error("last_seen_at is still NULL after a read; the throttled touch never stamped it, so " +
			"the column is a signal-shaped nothing")
	}

	// A second read inside the window must NOT move the stamp. The window is a
	// minute (lastSeenThrottle), so the two reads below are microseconds apart
	// and the second one matches zero rows — which is the point of the throttle,
	// and the reason most requests write nothing at all.
	time.Sleep(50 * time.Millisecond)
	if _, _, err := p.SessionByID(ctx, sessionID); err != nil {
		t.Fatalf("SessionByID() on the second read returned an error: %v", err)
	}
	second, ok := scalarText(t, p,
		`SELECT to_char(last_seen_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US') FROM sessions WHERE id_hash = $1`,
		hashToken(sessionID))
	if !ok {
		t.Fatal("reading last_seen_at after the second read")
	}
	if first != second {
		t.Errorf("last_seen_at moved from %s to %s inside the throttle window; the WHERE clause IS "+
			"the throttle and most requests must write nothing at all", first, second)
	}
}

// TestSessionByIDNeverStampsAnExpiredSession pins the expiry arm inside the
// stamp's own WHERE clause. Without it a request that raced the sweeper would
// advance the stamp of a session the read has already refused, and the table
// would hold rows the sweeper considers live and every request considers dead.
func TestSessionByIDNeverStampsAnExpiredSession(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	userID := sessionTestUser(t, p, "no-stamp-dead")
	sessionID := sessionTestID(t, "no-stamp-dead")
	if err := p.InsertSession(ctx, sessionID, userID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertSession() returned an error: %v", err)
	}
	if _, err := p.Pool().Exec(ctx,
		`UPDATE sessions SET expires_at = now() - interval '1 second' WHERE id_hash = $1`,
		hashToken(sessionID)); err != nil {
		t.Fatalf("expiring the test session: %v", err)
	}

	if _, found, err := p.SessionByID(ctx, sessionID); err != nil || found {
		t.Fatalf("SessionByID() on an expired session = (%q, %v, %v), want (\"\", false, nil)",
			sessionID, found, err)
	}

	var lastSeen any
	if err := p.Pool().QueryRow(ctx, `SELECT last_seen_at FROM sessions WHERE id_hash = $1`, hashToken(sessionID)).Scan(&lastSeen); err != nil {
		t.Fatalf("reading last_seen_at: %v", err)
	}
	if lastSeen != nil {
		t.Errorf("last_seen_at = %v on an expired session; the stamp must not advance a session the "+
			"read has already refused", lastSeen)
	}
}

// TestDeleteExpiredSessionsRemovesOnlyExpired is the sweeper, and the count is
// the report cmd/lever logs.
//
// Three rows straddle the boundary: two live, two expired. The count is exactly
// the two expired, the live ones survive and still read back, and the expired
// ones are gone from the table. A count of zero on an all-live table is asserted
// too, because "how many did you remove" is only meaningful if it can also say
// "none".
//
// It sits in this file rather than beside its two delete siblings because the
// statement it pins is deleteExpiredSessionsSQL, whose predicate is the mirror
// image of sessionByIDSQL's — the two must never drift into a state where the
// sweep keeps what the read refuses, and reading them together is how that is
// checked.
func TestDeleteExpiredSessionsRemovesOnlyExpired(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	userID := sessionTestUser(t, p, "sweep")

	live := []string{sessionTestID(t, "sweep-live-1"), sessionTestID(t, "sweep-live-2")}
	dead := []string{sessionTestID(t, "sweep-dead-1"), sessionTestID(t, "sweep-dead-2")}
	for _, id := range append(append([]string{}, live...), dead...) {
		if err := p.InsertSession(ctx, id, userID, time.Now().Add(time.Hour)); err != nil {
			t.Fatalf("InsertSession(%s) returned an error: %v", id, err)
		}
	}
	// Nothing to sweep first: an all-live table must report zero rather than a
	// count that means something else. This runs BEFORE any row is expired, so
	// "nothing has lapsed" is literally true. It runs first and is not re-run
	// later, because by then two rows have been dated into the past and a zero
	// would be the wrong expectation.
	if got, err := p.DeleteExpiredSessions(ctx, time.Now()); err != nil {
		t.Fatalf("DeleteExpiredSessions() on an all-live table returned an error: %v", err)
	} else if got != 0 {
		t.Errorf("DeleteExpiredSessions() on an all-live table = %d, want 0", got)
	}

	// Now expire two of the four, on the database's clock.
	if _, err := p.Pool().Exec(ctx,
		`UPDATE sessions SET expires_at = now() - interval '1 day' WHERE id_hash = ANY($1)`,
		[]string{hashToken(dead[0]), hashToken(dead[1])}); err != nil {
		t.Fatalf("expiring two of the four test sessions: %v", err)
	}

	// The `now` argument is accepted and the sweep runs against the database's
	// clock; both live rows must survive a sweep that has already removed the
	// dead ones.
	got, err := p.DeleteExpiredSessions(ctx, time.Now())
	if err != nil {
		t.Fatalf("DeleteExpiredSessions() returned an error: %v", err)
	}
	if got != 2 {
		t.Errorf("DeleteExpiredSessions() = %d, want 2: exactly the two rows whose expires_at has passed", got)
	}

	for _, id := range dead {
		if sessionExists(t, p, id) {
			t.Errorf("the expired session %s survived the sweep", id)
		}
	}
	for _, id := range live {
		if !sessionExists(t, p, id) {
			t.Errorf("the LIVE session %s was deleted by the sweep", id)
		}
		user, found, err := p.SessionByID(ctx, id)
		if err != nil {
			t.Errorf("SessionByID() on a live session after the sweep returned an error: %v", err)
			continue
		}
		if !found || user != userID {
			t.Errorf("the live session %s reads back as (%q, %v) after the sweep, want (%q, true)",
				id, user, found, userID)
		}
	}

	// A second sweep finds nothing left, so the count cannot be a cumulative
	// figure or a re-count of rows it did not delete.
	if again, err := p.DeleteExpiredSessions(ctx, time.Now()); err != nil {
		t.Errorf("the second DeleteExpiredSessions() returned an error: %v", err)
	} else if again != 0 {
		t.Errorf("the second DeleteExpiredSessions() = %d, want 0: the first sweep already took "+
			"everything that lapsed", again)
	}
}

// TestSessionInsertStoresTheHashOfTheIDTheCallerPassed pins the direction of the
// hashing at the DATA level, which is the only way to prove it.
//
// The task text's "the store hashes it exactly as it hashes a device token"
// describes a CONSTRUCTION, not a call: internal/store must never import
// internal/auth, so the store has its own unexported hashToken — lowercase hex
// SHA-256, byte-identical to auth.HashToken. The caller (internal/web) mints the
// session id as 32 random bytes hex-encoded and passes it in PLAINTEXT; the
// store hashes it, and must not re-encode it or change its case.
//
// What this test proves is that the plaintext arrives as-is: the stored value is
// hashToken(sessionID) over the exact string passed in, and it is not
// hashToken(upper(sessionID)) or hashToken(trailing-newline) or a hash of a hash.
// A double hash stores sha256(sha256(x)) and returns `x`, so every request would
// fail forever after — the same invariant store_pairing.go's file header records
// for the device token claim mints.
func TestSessionInsertStoresTheHashOfTheIDTheCallerPassed(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	userID := sessionTestUser(t, p, "hash-direction")
	// A realistic caller-shaped id: 32 random bytes hex-encoded, no padding,
	// no padding, no trailing whitespace.
	sessionID := strings.Repeat("0123456789abcdef", 4)

	if err := p.InsertSession(ctx, sessionID, userID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertSession() returned an error: %v", err)
	}

	stored, ok := scalarText(t, p, `SELECT id_hash FROM sessions WHERE user_id = $1`, userID)
	if !ok {
		t.Fatal("InsertSession() wrote no sessions row")
	}
	want := hashToken(sessionID)
	if stored != want {
		t.Errorf("sessions.id_hash = %q, want hashToken(%q) = %q", stored, sessionID, want)
	}
	if stored == hashToken(strings.ToUpper(sessionID)) && stored != want {
		t.Error("sessions.id_hash is the hash of an upper-cased id; the store must not re-encode the " +
			"caller's value")
	}
	if stored == hashToken(want) {
		t.Error("sessions.id_hash is a DOUBLE hash; the id must be hashed exactly once, or every " +
			"lookup fails forever after with no migration that could repair it")
	}
	// And the lookup agrees with the storage, which is the property that actually
	// matters: the read hashes the same way the write did.
	if _, found, err := p.SessionByID(ctx, sessionID); err != nil || !found {
		t.Errorf("SessionByID() with the plaintext id returned (%v, %v), want a hit: the read and "+
			"the write must hash the same way", found, err)
	}
}

// TestSessionMethodsAreAbsentFromTheStoreInterface pins why the five methods
// live on *PG and not on Store: Disabled gains no stubs, so "the server boots
// with no Postgres" holds by construction rather than by five ErrDisabled
// returns someone could forget to write.
//
// The acceptance criterion is that store.Store is UNCHANGED, and this is the
// assertion that it stays that way — a future card that added SessionByID to
// Store would force a stub into Disabled and fail here first.
//
// The list is checked by ABSENCE and the list itself is the whole test: adding a
// sixth session method to *PG without adding it here would still pass, which is
// why the check is spelled per name rather than as a count.
func TestSessionMethodsAreAbsentFromTheStoreInterface(t *testing.T) {
	storeIface := reflect.TypeOf((*Store)(nil)).Elem()
	for _, name := range []string{
		"InsertSession", "SessionByID", "DeleteSession", "DeleteSessionsForUser", "DeleteExpiredSessions",
	} {
		if _, ok := storeIface.MethodByName(name); ok {
			t.Errorf("Store has a %s method; the session methods belong on *PG so Disabled gains "+
				"no stub and store.Store stays unchanged", name)
		}
	}
	// A *PG must still satisfy Store after gaining five methods it did not have
	// before, which the assignment below already proves at compile time but is
	// worth saying once, next to the assertion that made it possible.
	var s Store = &PG{}
	if s.Connected() {
		t.Error("a zero *PG reports Connected, want false")
	}
}
