//go:build integration

package store

import (
	"errors"
	"testing"
	"time"
)

// The pairing sweep against a real PostgreSQL: the one file that can prove a
// CONSUMED row survives.
//
// It carries the `integration` build tag AND skips without LEVER_DATABASE_URL, so
// `go test ./...` needs no database. Run with `make test-integration`. The
// helpers it needs — openLivePG, freshCodeHash, scalarText — are defined in
// store_pairing_integration_test.go, which is why this file is a sibling of those
// two rather than a third package's worth of fixture: openLivePG gives the test a
// private schema and applies the migrations, and sharing it is what keeps a
// sweep assertion from running against the migrations package's tables.
//
// The statement's SHAPE is pinned without a database in store_pairing_sweep_test.go.
// What only a database can say is the row-level claim: the lapsed row is gone, the
// live row is untouched, and the lapsed-and-CONSUMED row is STILL THERE.

// TestPairingSweepRemovesOnlyLapsedUnclaimed is the sweeper, step for step after
// TestDeleteExpiredSessionsRemovesOnlyExpired — including the way it expires rows
// by direct SQL. The store has no method to backdate a row and gains none for a
// test's benefit: a method whose only caller is a test is a method the production
// code cannot be checked against.
//
// Three rows straddle the sweep's two arms:
//
//   - live and unclaimed:      expires in the future   -> MUST SURVIVE
//   - lapsed and unclaimed:    expires in the past     -> DELETED, and counted
//   - lapsed and CONSUMED:     expires in the past     -> MUST SURVIVE
//
// The third row is the assertion this file exists for. Stamp-and-keep is a policy
// (migrations_test.go's TestReadBaseline pins 0001_init.sql's side of it), and a
// DELETE is the one statement in the tree that could silently break it: nothing
// else in the codebase deletes a pairing code, so if this sweep ever dropped the
// `consumed_at IS NULL` arm, every consumed row would quietly vanish and the only
// evidence — the row that tells a replay from a fresh claim — would be gone with
// it. Note that the third row is lapsed AND consumed, so it is within reach of
// the expiry arm: that combination is what makes the consumed arm load-bearing
// rather than decorative.
func TestPairingSweepRemovesOnlyLapsedUnclaimed(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	live := freshCodeHash(t, "sweep-live")
	lapsed := freshCodeHash(t, "sweep-lapsed")
	consumed := freshCodeHash(t, "sweep-consumed")

	// All three are minted through the store, so the rows under test are rows the
	// production writer produces rather than rows a fixture invented.
	if err := p.InsertPairingCode(ctx, "", live, "sweep-live", "lever:device", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() for the live code returned an error: %v", err)
	}
	if err := p.InsertPairingCode(ctx, "", lapsed, "sweep-lapsed", "lever:device", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() for the lapsed code returned an error: %v", err)
	}
	if err := p.InsertPairingCode(ctx, "", consumed, "sweep-consumed", "lever:device", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() for the consumed code returned an error: %v", err)
	}

	// Nothing to sweep first. Every row is live and unclaimed, so "how many did
	// you remove" has to be able to say "none" — and this runs BEFORE any row is
	// dated into the past, so "nothing has lapsed" is literally true rather than
	// true only by luck of ordering.
	if got, err := p.DeleteExpiredPairingCodes(ctx, time.Now()); err != nil {
		t.Fatalf("DeleteExpiredPairingCodes() on an all-live table returned an error: %v", err)
	} else if got != 0 {
		t.Errorf("DeleteExpiredPairingCodes() on an all-live table = %d, want 0", got)
	}

	// THE CLAIM COMES FIRST, AND THE ORDER IS THE WHOLE POINT OF THIS BLOCK.
	//
	// The third row becomes consumed the way production consumes it: through the
	// claim. A hand-written `UPDATE … SET consumed_at = now()` would stamp the
	// column without going through claimSQL, and this row's point is that the
	// stamp a REAL claim leaves is the one the sweep must respect.
	//
	// But claimSQL is `… AND consumed_at IS NULL AND expires_at > now()`, so a
	// row that has ALREADY been dated into the past cannot be claimed at all —
	// the claim correctly refuses it with ErrCodeExpired, because an expired code
	// is not claimable. Backdating first and claiming second asked the store to
	// do something it is right to refuse, and the test failed on that refusal
	// rather than on anything the sweep does.
	//
	// So: claim while the row is still live, THEN backdate it. The resulting row
	// is the one the assertion is about — consumed_at stamped by a real claim,
	// expires_at in the past — and it is reached through the only two operations
	// that can produce it in that order.
	//
	// The claim also INSERTS the device it earned, which is harmless here: the
	// sweep never touches devices, and each test runs in its own schema (openLivePG).
	if _, _, err := p.ClaimPairingCode(ctx, consumed); err != nil {
		t.Fatalf("ClaimPairingCode() on the row to be consumed returned an error: %v", err)
	}

	// Now date two of the three into the past, on the DATABASE's clock — the same
	// clock the sweep and the claim both use, so the test cannot pass or fail on
	// the gap between two clocks. A day in the past is comfortably outside any
	// skew. The consumed row is in this set, which is what makes the sweep's
	// consumed_at arm load-bearing rather than decorative: it is lapsed AND
	// consumed, so it is inside reach of the expiry arm.
	if _, err := p.Pool().Exec(ctx,
		`UPDATE pairing_codes SET expires_at = now() - interval '1 day' WHERE code_hash = ANY($1)`,
		[]string{lapsed, consumed}); err != nil {
		t.Fatalf("expiring two of the three test codes: %v", err)
	}

	// The `now` argument is accepted and discarded; the sweep runs against the
	// database's clock.
	got, err := p.DeleteExpiredPairingCodes(ctx, time.Now())
	if err != nil {
		t.Fatalf("DeleteExpiredPairingCodes() returned an error: %v", err)
	}
	if got != 1 {
		t.Errorf("DeleteExpiredPairingCodes() = %d, want exactly 1: the one row that is both "+
			"lapsed and unclaimed", got)
	}

	// The lapsed, unclaimed row is gone.
	if _, ok := scalarText(t, p, `SELECT code_hash FROM pairing_codes WHERE code_hash = $1`, lapsed); ok {
		t.Error("the lapsed, unclaimed code survived the sweep: the expiry arm is not doing its job")
	}

	// The live row is untouched, and still claimable rather than merely still
	// present: the sweep must not have moved it toward the claim's refusal in any
	// way a row count cannot show.
	if _, ok := scalarText(t, p, `SELECT code_hash FROM pairing_codes WHERE code_hash = $1`, live); !ok {
		t.Error("the LIVE code was deleted by the sweep: the expiry arm is deleting rows the " +
			"claim could still spend")
	}
	if _, _, err := p.ClaimPairingCode(ctx, live); err != nil {
		t.Errorf("ClaimPairingCode() on the surviving live code returned %v, want nil: a sweep "+
			"must not make a claimable code unclaimable", err)
	}

	// THE CONSUMED ROW SURVIVES, however old it is. This is the assertion the
	// whole card is about: its expires_at is a day in the past, so it is inside
	// the sweep's expiry arm, and the only thing standing between it and deletion
	// is `consumed_at IS NULL`.
	if _, ok := scalarText(t, p,
		`SELECT code_hash FROM pairing_codes WHERE code_hash = $1`, consumed); !ok {
		t.Error("the LAPSED AND CONSUMED code was deleted by the sweep: stamp-and-keep is broken, " +
			"and the evidence that distinguishes a replay from a fresh claim is gone")
	}
	// And it is still labelled consumed, so the surviving row is the row a replay
	// would be refused by — not a copy of it with the stamp lost.
	var (
		consumedAt    any
		expiresAtPast bool
	)
	if err := p.Pool().QueryRow(ctx,
		`SELECT consumed_at, expires_at < now() FROM pairing_codes WHERE code_hash = $1`,
		consumed).Scan(&consumedAt, &expiresAtPast); err != nil {
		t.Fatalf("reading back the consumed row: %v", err)
	}
	if consumedAt == nil {
		t.Error("the surviving consumed row has consumed_at NULL: the claim's stamp did not persist")
	}
	if !expiresAtPast {
		t.Error("the surviving row's expires_at is no longer in the past, so its survival proves " +
			"nothing about the consumed arm — the backdating UPDATE did not apply")
	}

	// A second sweep finds nothing left to take. The consumed row is the row that
	// makes this interesting rather than trivial: a sweep whose predicate ignored
	// consumed_at would report 0 here and have already destroyed the row on the
	// first pass, which is why the two checks above run before this one.
	if again, err := p.DeleteExpiredPairingCodes(ctx, time.Now()); err != nil {
		t.Errorf("the second DeleteExpiredPairingCodes() returned an error: %v", err)
	} else if again != 0 {
		t.Errorf("the second DeleteExpiredPairingCodes() = %d, want 0: the first sweep already "+
			"took everything that lapsed and was unclaimed", again)
	}

	// The claim's own verdict on the deleted row is unchanged by any of this: it
	// is a row that was never there, which is ErrCodeNotFound rather than
	// ErrCodeExpired — the sweep deletes rows, it does not stamp them.
	if _, _, err := p.ClaimPairingCode(ctx, lapsed); !errors.Is(err, ErrCodeNotFound) {
		t.Errorf("ClaimPairingCode() of a swept code err = %v, want ErrCodeNotFound: a swept row "+
			"was left behind with a stamp, or deleted with something else in its place", err)
	}
}
