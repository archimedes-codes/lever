//go:build integration

package store

import (
	"testing"
	"time"
)

// Revocation, against a real PostgreSQL: what happens to a session row when its
// browser signs out, when the human signs in again, and when the sweeper takes it.
// Its twin is store_sessions_test.go, which covers the same methods with no
// database, and its sibling is store_sessions_lifecycle_integration_test.go,
// which owns the insert/read/expiry half.
//
// THE SUBJECT IS REVOCATION, AND THERE ARE TWO KINDS OF IT HERE. DeleteSession
// retires ONE session — the logout path, keyed by id_hash. DeleteSessionsForUser
// retires EVERY session one human holds — the sign-in path, keyed by user_id, and
// it is what makes SignIn regenerate rather than accumulate. The two share a
// statement shape and nothing else: one deletes a row a caller already holds, the
// other deletes rows a caller could not enumerate.
//
// Three claims live here that need a database:
//
//  1. Revocation is delete-the-row, so the row is asserted GONE rather than
//     merely unreadable. A stamp would leave it behind.
//  2. Neither delete gates on expiry, so a lapsed row goes with the rest — the
//     row an attacker planting a session id would most want to keep.
//  3. DeleteSessionsForUser is scoped to ONE user. A widened predicate would sign
//     out every human in lever on the next sign-in, silently, from inside the
//     sign-in path.
//
// The `integration` build tag AND the skip-without-LEVER_DATABASE_URL come from
// openLivePG, and the fixtures (sessionTestUser, sessionTestID, sessionExists,
// countUserSessions) from store_sessions_lifecycle_integration_test.go — same
// package, so nothing is duplicated across the split. See openLivePG's doc
// comment for why the private schema and the migrations-first ordering are
// load-bearing.
//
// This file does not import internal/auth, and must not: the rule
// store_pairing_integration_test.go records for the other integration files is
// package-wide.

// TestDeleteSessionMakesItNotFound is the logout and revocation path, and it is
// delete-the-row rather than store.RevokeDevice's stamp-and-keep: ADR 0003's
// decision 1 is that revocation is deleting a row, which is also what buys
// revocation without a cache.
//
// The row is asserted GONE, not merely unreadable. A stamp would leave the row
// behind, and a reader who could not see the difference would not know whether
// revocation was immediate or eventually consistent.
func TestDeleteSessionMakesItNotFound(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	userID := sessionTestUser(t, p, "logout")
	sessionID := sessionTestID(t, "logout")
	if err := p.InsertSession(ctx, sessionID, userID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertSession() returned an error: %v", err)
	}

	if err := p.DeleteSession(ctx, sessionID); err != nil {
		t.Fatalf("DeleteSession() returned an error: %v", err)
	}

	_, found, err := p.SessionByID(ctx, sessionID)
	if err != nil {
		t.Errorf("SessionByID() after DeleteSession() returned err = %v, want nil", err)
	}
	if found {
		t.Error("SessionByID() still found a deleted session; revocation must be immediate")
	}
	if sessionExists(t, p, sessionID) {
		t.Error("the session's ROW survived DeleteSession(); revocation is delete-the-row per ADR " +
			"0003's decision 1, not a stamp")
	}
}

// TestDeleteSessionOfAnUnknownIDIsNotAnError pins the deliberate asymmetry the
// task text calls out: DeleteSession needs no miss treatment.
//
// RevokeDevice returns errDeviceNotRevocable on zero rows, because a caller that
// believes it revoked something should find out. DeleteSession returns nil,
// because "delete this session" and "there is no such session" end in the same
// state — the id is dead — and a logging-out user whose cookie outlived their
// session should not be shown an error. The read's `found` bool is where a miss
// is reported; a delete has no caller that branches on one.
func TestDeleteSessionOfAnUnknownIDIsNotAnError(t *testing.T) {
	p := openLivePG(t)

	if err := p.DeleteSession(t.Context(), sessionTestID(t, "never-inserted-delete")); err != nil {
		t.Errorf("DeleteSession() on an unknown id returned %v, want nil: a delete of a missing row "+
			"is not a miss the caller branches on", err)
	}
}

// TestDeleteSessionRemovesAnExpiredRowToo pins that revocation does not gate on
// expiry. Adding `expires_at > now()` to the delete would make revoking an
// ALREADY EXPIRED session a silent no-op, which is exactly the row an attacker
// probing for cleanup would most want erased.
func TestDeleteSessionRemovesAnExpiredRowToo(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	userID := sessionTestUser(t, p, "expired-delete")
	sessionID := sessionTestID(t, "expired-delete")
	if err := p.InsertSession(ctx, sessionID, userID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertSession() returned an error: %v", err)
	}
	if _, err := p.Pool().Exec(ctx,
		`UPDATE sessions SET expires_at = now() - interval '1 second' WHERE id_hash = $1`,
		hashToken(sessionID)); err != nil {
		t.Fatalf("expiring the test session: %v", err)
	}

	if err := p.DeleteSession(ctx, sessionID); err != nil {
		t.Errorf("DeleteSession() on an expired session returned %v, want nil", err)
	}
	if sessionExists(t, p, sessionID) {
		t.Error("an expired session's row survived DeleteSession(); revocation must not gate on " +
			"expiry")
	}
}

// TestDeleteSessionsForUserRetiresExactlyOneUsersSessions is the per-user delete,
// and it is SignIn's regeneration step read straight from the database.
//
// The task the card was written against is the one asserted here: a user with two
// live sessions loses exactly those two, and another user's sessions survive. The
// second half is not a nicety. A shared browser is a legitimate case, so signing
// in as a second human must not sign the first one out — and the failure that
// would cause it is silent and total, because SignIn calls this before minting a
// fresh id, so a widened predicate signs out the whole population on every
// sign-in with no error anywhere in the chain.
//
// The rows are counted out of the table rather than inferred from the read:
// SessionByID resolves one id at a time, so it could only ever confirm the two
// rows this test happens to be holding. The count says "no row for this user
// survived", including any the test never named.
//
// A third of alice's rows is lapsed, dated into the past by a direct UPDATE rather
// than by waiting, and it must go with the rest: a delete that gated on expiry —
// the shape TestDeleteSessionRemovesAnExpiredRowToo forbids for the
// single-session delete — would leave standing the one row an attacker planting a
// session id would most want to keep.
func TestDeleteSessionsForUserRetiresExactlyOneUsersSessions(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	alice := sessionTestUser(t, p, "per-user-alice")
	bob := sessionTestUser(t, p, "per-user-bob")

	// Minted in order, so each id belongs to the user named beside it and the
	// owners can be read off the two slices rather than carried in a map.
	aliceIDs := []string{sessionTestID(t, "per-user-alice-1"), sessionTestID(t, "per-user-alice-2")}
	bobIDs := []string{sessionTestID(t, "per-user-bob-1")}
	aliceDead := sessionTestID(t, "per-user-alice-dead")

	insert := func(owner string, ids ...string) {
		for _, id := range ids {
			if err := p.InsertSession(ctx, id, owner, time.Now().Add(time.Hour)); err != nil {
				t.Fatalf("InsertSession() for user %q returned an error: %v", owner, err)
			}
		}
	}
	insert(alice, aliceIDs...)
	insert(bob, bobIDs...)
	insert(alice, aliceDead)
	if _, err := p.Pool().Exec(ctx,
		`UPDATE sessions SET expires_at = now() - interval '1 second' WHERE id_hash = $1`,
		hashToken(aliceDead)); err != nil {
		t.Fatalf("expiring the test session: %v", err)
	}

	// Counted before, so "exactly those two" is measured against a real number
	// rather than against what the test believes it inserted.
	if got := countUserSessions(t, p, alice); got != 3 {
		t.Fatalf("alice has %d session rows before the delete, want 3 (two live, one lapsed)", got)
	}

	if err := p.DeleteSessionsForUser(ctx, alice); err != nil {
		t.Fatalf("DeleteSessionsForUser() returned an error: %v", err)
	}

	if got := countUserSessions(t, p, alice); got != 0 {
		t.Errorf("alice still has %d session rows after DeleteSessionsForUser(), want 0: "+
			"sign-in must RETIRE the user's prior sessions, not add to them", got)
	}
	for _, id := range aliceIDs {
		if _, found, err := p.SessionByID(ctx, id); err != nil || found {
			t.Errorf("SessionByID() on a retired session returned (%v, %v), want (false, nil)", found, err)
		}
	}
	if sessionExists(t, p, aliceDead) {
		t.Error("alice's LAPSED session row survived; the per-user delete must not gate on expiry")
	}

	// The half that makes this safe on a shared browser: bob is untouched, and
	// can still authenticate on the row that was inserted for him.
	if got := countUserSessions(t, p, bob); got != 1 {
		t.Errorf("bob has %d session rows, want 1: signing one human in must not sign another out", got)
	}
	if _, found, err := p.SessionByID(ctx, bobIDs[0]); err != nil || !found {
		t.Errorf("SessionByID() on bob's session returned (%v, %v) after alice's sign-in retired "+
			"hers, want a hit: the delete must be scoped to one user", found, err)
	}
}

// TestDeleteSessionsForUserOfAnUnknownUserIsNotAnError pins the miss treatment,
// and it is the SAME nil DeleteSession returns: "delete this user's sessions" and
// "this user has no sessions" end in the same state.
//
// The two callers that reach it with nothing to delete are normal rather than
// exceptional — the first sign-in of a human who never had a session, and any
// repeat sign-in after the previous rows were swept — and SignIn propagates an
// error from this call, so reporting a miss would make the second sign-in fail.
// The user id here was never inserted: a DELETE never checks a foreign key, so no
// users row is needed for the statement to be legal.
func TestDeleteSessionsForUserOfAnUnknownUserIsNotAnError(t *testing.T) {
	p := openLivePG(t)

	err := p.DeleteSessionsForUser(t.Context(), "user-that-was-never-inserted")
	if err != nil {
		t.Errorf("DeleteSessionsForUser() on a user with no sessions returned %v, want nil: a "+
			"zero-rows delete is the normal outcome, exactly as it is for DeleteSession", err)
	}
}

// TestDeletingAUserCascadesToTheirSessions proves 0004's ON DELETE CASCADE, and
// it is the deliberate asymmetry against 0002's ON DELETE SET NULL on
// devices.user_id and pairing_codes.user_id.
//
// A session for a deleted user is MEANINGLESS — it authenticates a browser as
// somebody who no longer exists — so it must not survive them. A device whose
// owner was deleted keeps its row and becomes unowned, which is 0002's recorded
// choice and the only one that keeps a claim working. Two columns, two answers,
// both deliberate, and this test is the one that fails if either is "tidied"
// into matching the other.
//
// The device half is asserted alongside it, in the same test and against the
// same user, because the two answers are only meaningful as a pair: a reviewer
// reading this test should see that the cascade was chosen rather than missed.
func TestDeletingAUserCascadesToTheirSessions(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	userID := sessionTestUser(t, p, "cascade")
	sessionID := sessionTestID(t, "cascade")
	if err := p.InsertSession(ctx, sessionID, userID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertSession() returned an error: %v", err)
	}

	// A device owned by the same user, so the SET NULL half of the asymmetry is
	// asserted rather than assumed. It is inserted directly: the claim path's
	// owner copy is proved by store_pairing_device_integration_test.go and
	// re-proving it here would only slow this test down.
	codeHash := freshCodeHash(t, "cascade")
	if err := p.InsertPairingCode(ctx, userID, codeHash, "cascade-device", "lever:device", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() returned an error: %v", err)
	}
	deviceID, _, err := p.ClaimPairingCode(ctx, codeHash)
	if err != nil {
		t.Fatalf("ClaimPairingCode() returned an error: %v", err)
	}

	// The user row is deleted for real. sessionTestUser's cleanup will try to
	// delete it again and find nothing, which is why that statement is a
	// best-effort DELETE with the error ignored.
	if _, err := p.Pool().Exec(ctx, `DELETE FROM users WHERE id = $1`, userID); err != nil {
		t.Fatalf("deleting the test user: %v", err)
	}

	if sessionExists(t, p, sessionID) {
		t.Error("the session survived its user's deletion; 0004 declares ON DELETE CASCADE because a " +
			"session authenticates a browser as somebody who no longer exists")
	}
	_, found, err := p.SessionByID(ctx, sessionID)
	if err != nil {
		t.Errorf("SessionByID() on a cascaded session returned err = %v, want nil: the miss is a "+
			"value, not an error", err)
	}
	if found {
		t.Error("SessionByID() still found a session whose user is gone")
	}

	// The other half: the device SURVIVES and becomes unowned. This is 0002's
	// SET NULL, unchanged by 0004.
	var owner any
	err = p.Pool().QueryRow(ctx, `SELECT user_id FROM devices WHERE id = $1`, deviceID).Scan(&owner)
	if err != nil {
		t.Fatalf("reading the orphaned device's user_id: %v", err)
	}
	if owner != nil {
		t.Errorf("the device owned by the deleted user has user_id %v, want NULL: 0002's SET NULL is "+
			"unchanged by 0004's CASCADE, and the two answers are only meaningful as a pair", owner)
	}
}
