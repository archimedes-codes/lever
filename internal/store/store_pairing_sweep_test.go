package store

import (
	"regexp"
	"strings"
	"testing"
)

// expiryArm is claimSQL's expiry predicate, matched whitespace-insensitively.
//
// WHY A REGEX RATHER THAN a substring: the constant's author aligned its
// predicates, so it happens to spell the arm `expires_at  > now()` with two
// spaces. A substring test on that literal pins the ALIGNMENT rather than the
// predicate, and the day somebody realigns claimSQL a semantic test goes red for a
// reason that has nothing to do with semantics. \s+ is what the assertion is
// actually about — the column, the `>` operator, the database's clock.
var expiryArm = regexp.MustCompile(`expires_at\s+>\s+now\(\)`)

// The pairing sweep's SQL, against no database at all.
//
// WHY THIS FILE AND NOT store_pairing_test.go: that file is past AGENTS.md's
// 600-line tripwire (it was already 758 lines before this card), and the rule is
// "a file you are about to grow is split in the same commit that grows it" —
// with a test file that already covers three subjects, a new subject gets a new
// file rather than a longer one. The two rows the sweep needed in
// store_pairing_test.go's EXISTING table-driven tests (the disabled store and
// the method-shape pin) stayed there, because moving a test out of a table that
// lists its five siblings would make those tables incomplete rather than split.
// The 758 lines already in that file are not this plan's refactor to move.
//
// What is proved here is the predicate, which is the only thing about the sweep
// that can be wrong without a database: the statement's shape, and its agreement
// with claimSQL. The row-level behaviour — a lapsed row gone, a live row and a
// CONSUMED row both still there — is in
// store_pairing_sweep_integration_test.go, behind the `integration` tag.

// TestPairingSweepSQLDeletesOnlyExpiredUnclaimed pins the sweep's statement in
// two halves: what it must name, and what it must never name.
//
// It is shaped like TestClaimSQLShape — a substring table over the constant —
// because the two statements are the two halves of one agreement, and reading
// them the same way is how a reader who changes one is pointed at the other.
func TestPairingSweepSQLDeletesOnlyExpiredUnclaimed(t *testing.T) {
	// The statement deletes from the table the sweep exists to bound, and it
	// deletes — a SELECT would be the wrong subject in the wrong file.
	if !strings.Contains(deleteExpiredPairingCodesSQL, "DELETE FROM pairing_codes") {
		t.Errorf("deleteExpiredPairingCodesSQL must delete from pairing_codes, got:\n%s",
			deleteExpiredPairingCodesSQL)
	}

	// The two arms of the predicate. Both are load-bearing and they fail in
	// opposite directions: lose the expiry arm and the sweep deletes codes a
	// device could still redeem, which is a correctness bug wearing a hygiene
	// costume; lose the consumed arm and the sweep erases the audit trail that
	// tells a replay from a fresh claim.
	for _, want := range []string{"expires_at <= now()", "consumed_at IS NULL"} {
		if !strings.Contains(deleteExpiredPairingCodesSQL, want) {
			t.Errorf("deleteExpiredPairingCodesSQL is missing the predicate arm %q, without which "+
				"the sweep is wrong in a direction this test's sibling assertions cannot see", want)
		}
	}

	// THE CONSUMED-ROW RULE, asserted as an absence because that is what the rule
	// is. migrations_test.go's TestReadBaseline pins 0001_init.sql's
	// stamp-and-keep policy, and this is the statement that would violate it: a
	// consumed row is how an operator tells "this code was used" from "this code
	// was never minted", and deleting it destroys the only evidence.
	//
	// Every one of these would put a consumed row within reach of the DELETE.
	for _, forbidden := range []string{
		"consumed_at IS NOT NULL", // deletes exactly the rows the rule protects
		"consumed_at <",           // "older than" is the same deletion by another spelling
		"consumed_at >",
		"consumed_at <=",
		"consumed_at >=",
		"consumed_at = now()",
	} {
		if strings.Contains(deleteExpiredPairingCodesSQL, forbidden) {
			t.Errorf("deleteExpiredPairingCodesSQL contains %q, which would delete a consumed "+
				"row; stamp-and-keep is pinned by migrations_test.go's TestReadBaseline", forbidden)
		}
	}

	// The database's clock, for the reason claimSQL's expiry arm uses it: the app
	// clock and the DB clock must not agree about whether a row is claimable. A
	// bound parameter would make this the only sweep in the tree with two clocks.
	//
	// The comparison is `<=` and the claim's is `>`, so a row expiring exactly at
	// now() is expired and unclaimable at the same instant — the boundary is
	// shared rather than merely compatible.
	if strings.Contains(deleteExpiredPairingCodesSQL, "expires_at <= $") {
		t.Errorf("deleteExpiredPairingCodesSQL compares expires_at against a parameter rather than "+
			"against now(); the sweep and the claim must share one clock:\n%s",
			deleteExpiredPairingCodesSQL)
	}

	// No LIMIT. The count this returns is what cmd/lever's sweeper logs, and a
	// bounded sweep reports a number that stops changing however far behind the
	// table falls — the reason store_sessions.go gives for DeleteExpiredSessions.
	if strings.Contains(strings.ToUpper(deleteExpiredPairingCodesSQL), "LIMIT") {
		t.Errorf("deleteExpiredPairingCodesSQL must not be bounded, or its count stops meaning "+
			"anything:\n%s", deleteExpiredPairingCodesSQL)
	}

	// No credential in the statement. No code, no hash, no row content: the
	// sweep's whole argument list is a context, so there is nothing here for a
	// log line to leak even by accident.
	for _, forbidden := range []string{"code_hash", "device_name", "user_id"} {
		if strings.Contains(deleteExpiredPairingCodesSQL, forbidden) {
			t.Errorf("deleteExpiredPairingCodesSQL names %q, so it is filtering on a column no "+
				"predicate of this sweep needs:\n%s", forbidden, deleteExpiredPairingCodesSQL)
		}
	}
}

// TestPairingSweepPredicateNegatesTheClaimPredicateIsTheAssertionWithTeeth, and
// it reads BOTH constants in one place on purpose.
//
// claimSQL's expiry arm and this sweep's are one agreement split over two
// statements: the claim refuses `expires_at <= now()` rows (it demands
// `expires_at > now()`) and the sweep deletes exactly them. Neither statement can
// say so alone — a reader who changes one must be SHOWN the other, and a
// substring test on either constant in isolation would pass on a predicate that
// contradicts it.
//
// So this asserts the complement directly: every row the sweep deletes is a row
// the claim would refuse, and every row the claim would accept is a row the sweep
// leaves alone.
func TestPairingSweepPredicateNegatesTheClaimPredicate(t *testing.T) {
	// The claim's expiry arm, matched WITHOUT regard to whitespace, and the reason is
	// worth stating: claimSQL's author ALIGNED its predicates, so the constant reads
	// `expires_at  > now()` with two spaces. Matching that literal was matching a
	// formatting artefact — any realignment of the constant would break a test about
	// SEMANTICS, which is the kind of test that gets "fixed" by being weakened rather
	// than by being corrected. \s+ says what the assertion means: the column, the
	// operator, the database's clock.
	//
	// It is read from the constant rather than retyped here for the same reason the
	// sweep's own predicate is: a retyped copy would let the two drift without either
	// going red.
	//
	// t.Fatalf and not t.Errorf, and the reason is that this is a PRECONDITION of the
	// two assertions below rather than an assertion of its own. If the claim's clock
	// or operator changed, "this agreement changed too" is the true statement and the
	// complement assertions have nothing left to compare against — so the failure has
	// to stop the test rather than emit two confusing follow-on errors.
	if !expiryArm.MatchString(claimSQL) {
		t.Fatalf("claimSQL no longer carries the expiry arm `expires_at > now()` this test "+
			"complements; if the claim's clock or operator changed, this agreement changed too. "+
			"claimSQL is:\n%s", claimSQL)
	}

	// The negation of `expires_at > now()` is `expires_at <= now()`. Both halves
	// naming the same clock is the second half of the agreement: `expires_at <=
	// $1` would be a sweep whose predicate agrees with the claim's on the
	// boundary and disagrees on every row, because the two clocks are not the
	// same clock.
	if !strings.Contains(deleteExpiredPairingCodesSQL, "expires_at <= now()") {
		t.Errorf("deleteExpiredPairingCodesSQL does not delete `expires_at <= now()`, the exact "+
			"negation of claimSQL's `expires_at > now()`; one of the two has moved and the "+
			"table now holds rows the claim refuses or refuses rows it could still spend:\n"+
			"claim:\n%s\n\nsweep:\n%s", claimSQL, deleteExpiredPairingCodesSQL)
	}

	// And the sweep keeps what the claim can spend: the consumed arm is the one
	// that makes "the negation" true only for UNCLAIMED rows. Without it the two
	// statements would overlap on the rows the claim has already stamped, and the
	// sweep would be deleting history rather than garbage.
	if !strings.Contains(deleteExpiredPairingCodesSQL, "consumed_at IS NULL") {
		t.Errorf("deleteExpiredPairingCodesSQL must also require `consumed_at IS NULL`, or it "+
			"deletes rows claimSQL has already stamped:\n%s", deleteExpiredPairingCodesSQL)
	}
}
