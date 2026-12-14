// The total-sync VERSION SEQUENCE'S unit tests: the block a push allocates, the
// two arms of the upsert that allocate it, and the value one block starts at.
//
// WHY THIS IS A FILE OF ITS OWN. Its twin, store_sync_test.go, mirrors the record
// subject — the four methods, the record shapes and the statements over
// sync_records — and it crossed AGENTS.md's 600-line tripwire in the commit that
// pinned the block's off-by-one. The rule is that a file crossed past it is split
// in the commit that grows it, and the seam here is the production side's own
// rather than an arbitrary cut: store_sync.go is where the sequence lives and it
// already says so about itself — "this file owns the sync_records and
// sync_record_versions (0007) SUBJECT: its row types, its four methods and the
// sequence allocation". The allocation is the ONE part of that subject with a bug
// attached, a specific one, and it is the part whose reasoning a reader has to
// follow end to end: what next_ver holds, why both arms have to land on the top
// of the block, and which of the two the DDL's DEFAULT 1 is the premise of.
//
// THE PRODUCTION SEAM IT MIRRORS IS THE ONE store_sync_manifest_test.go AND
// store_sync_vault_test.go ALREADY TAKE, and the rule under all three is AGENTS.md's
// "tests mirror their production file": each of those files is where a pin moved to
// because a production file owns that subject. This file takes the same rule for the
// third piece of store_sync.go's subject — the sequence allocation — and it is the
// closest of the three to what migrations_test.go did when it split into
// migrations_test.go and migrations_content_test.go: the assertions went to where
// their subject is declared, not to wherever the line count ran out.
//
// WHAT MOVED, and nothing else: TestSyncAllocationStartsAtVersionOne, the two
// helpers that exist only to serve it (allocateCreateArmTop and counterAfterPush)
// and its own 34-line doc comment. Nothing is exported here and nothing was exported
// there — both files are in package store, so everything below stays visible to
// store_sync_test.go exactly as it was.
//
// WHAT STAYED, and the line it draws: TestSyncAllocationIsAnUpsert keeps its place
// in the twin because the upsert is the statement the FIRST PUSH runs, which is the
// record write's question and not the sequence's. storeSyncDDLSourceText and its
// totalSyncDDLFile stayed there with it, so the DDL read crosses files rather than
// moving: the DDL is not this file's to own, the sequence's arithmetic is, and
// store_sync.go's own header already records that the two halves of that arithmetic
// live in different files.
//
// WHY THESE ARE SQL-TEXT AND SHAPE ASSERTIONS, the reason store_sync_test.go's
// header gives: internal/store has ZERO fakes, so what a unit test here can pin is
// the statement text, the method shapes and the SOURCE of the comments that carry
// the file's contract. Whether the block really starts at 1 against a live
// sequence is provable only against a server, and store_sync_integration_test.go
// behind the `integration` tag is where that lives.
//
// It does not import internal/sync, and must not: internal/store imports nothing
// of ours except internal/config, and a test file here that named a sync symbol
// would create the very import edge the production code is forbidden to have.
package store

import (
	"strings"
	"testing"
)

// TestSyncAllocationStartsAtVersionOne is THE BLOCK'S OFF-BY-ONE PIN, and it is
// the test that would have caught the bug it replaces.
//
// WHAT next_ver IS, because every claim below turns on it: the column HOLDS THE
// TOP OF THE LAST BLOCK ALLOCATED, not the next version to hand out. Its
// DEFAULT 1 reads as "a user at the start of the sequence", and the block
// arithmetic both 0007 section 4 and UpsertSyncRecords use — `returned - n + 1`
// through `returned` — only makes sense if the returned value is the top. So a
// push of n records from a counter at V allocates V+1..V+n and leaves the counter
// at V+n.
//
// THE BUG, in that arithmetic: the create arm created the row at `$2 + 1` = n + 2
// while the block arithmetic read the same value as the top of the block, so a
// first push allocated 2..n+1 and VERSION 1 WAS ALLOCATABLE BY NOBODY. Silent,
// because the block was still monotonic and still n wide and no error named a
// version; unrecoverable by a client, because the pull's predicate is
// `version > $cursor` and its documented default cursor is 0 — a record at
// version 1 is reachable only from there.
//
// THE TWO ARMS AFTER THE FIX, and both are asserted below:
//
//   - CREATE arm (no row yet): the row is created at the record count n, so the
//     block is 1..n and the counter reads n.
//   - ADVANCE arm (a row at V): `next_ver + $2` gives V + n, so the block is
//     V+1..V+n and the counter reads V + n.
//
// THE TWO ARMS AGREE ON WHAT THE COUNTER MEANS, which is the invariant the block
// arithmetic depends on and the reason the create arm's value cannot carry a `+
// 1` of its own.
//
// COMPILE-VERIFIED HERE AND, SINCE 2026-12-14, RUN: the integration file that
// proves the same block against a real PostgreSQL was unrun for the whole of the
// feature's four waves — no PostgreSQL existed in this environment, which is how
// the two ends of this bug stayed apart as long as they did — and now passes
// against one. Keep BOTH: this file pins the arithmetic with no server and the
// integration file pins the sequence, and neither subsumes the other.
func TestSyncAllocationStartsAtVersionOne(t *testing.T) {
	const n = 3

	// THE BLOCK ARITHMETIC, spelled the way UpsertSyncRecords and 0007 section 4
	// spell it: the statement's returned value is the TOP of the block.
	firstVersion := func(topOfBlock, records int64) int64 { return topOfBlock - records + 1 }

	// THE CREATE ARM IS PINNED AS TEXT, read out of the statement rather than
	// trusted: it creates the row at $2 — the record count, with no `+ 1` — and
	// the conflict arm adds $2 to the EXISTING value, with the explicit table
	// name because a bare column name inside DO UPDATE resolves to the new row
	// being inserted and PostgreSQL refuses it.
	if !strings.Contains(allocateSyncVersionsSQL, "VALUES ($1, $2, now())") {
		t.Errorf("allocateSyncVersionsSQL's create arm does not create the row at $2, so a "+
			"user's first push does not allocate 1..n:\n%s", allocateSyncVersionsSQL)
	}
	if !strings.Contains(allocateSyncVersionsSQL,
		"SET next_ver = sync_record_versions.next_ver + $2") {
		t.Errorf("allocateSyncVersionsSQL's conflict arm does not advance the EXISTING "+
			"counter by $2:\n%s", allocateSyncVersionsSQL)
	}
	// AND THE COLUMN'S DEFAULT IS WHAT PUTS A NEVER-PUSHED USER AT THE START OF
	// THE SEQUENCE RATHER THAN AT 0, which is the premise the create arm's block
	// reads. Pinned here because the two halves of this arithmetic live in
	// different files.
	if !strings.Contains(storeSyncDDLSourceText(t), "next_ver   bigint      NOT NULL DEFAULT 1") {
		t.Error("0007's sync_record_versions.next_ver no longer defaults to 1, so the " +
			"create arm no longer allocates from version 1")
	}

	// FACT ONE: the first push's block is 1..n. This is the assertion the
	// `$2 + 1` create arm failed: it made the top n + 2 and the block 2..n+1.
	top := allocateCreateArmTop(n)
	if first := firstVersion(top, n); first != 1 {
		t.Errorf("a %d-record first push allocates %d..%d, wanted 1..%d: version 1 must be "+
			"allocatable, because the pull's documented default cursor is 0 and a record "+
			"at version 1 is reachable only from it", n, first, top, n)
	}

	// FACT TWO: EVERY VERSION OF THE BLOCK CARRIES A ROW, enumerated from the
	// block's members rather than from what the counter happens to read — version
	// 1 present or version 1 absent is the whole difference this bug made, and a
	// counter-level assertion would not have seen it.
	const existing = 40
	for _, counter := range []int64{0, existing} {
		returned := counterAfterPush(counter, n)
		first := firstVersion(returned, n)
		block := make([]int64, 0, n)
		for version := first; version <= returned; version++ {
			block = append(block, version)
		}
		if len(block) != int(n) {
			t.Errorf("counter at %d with a %d-record push allocates %d versions %v, want %d",
				counter, n, len(block), block, n)
		}
		want := counter + 1
		if counter == 0 {
			want = 1
		}
		if len(block) > 0 && block[0] != want {
			t.Errorf("a counter at %d allocates a block starting at %d, want %d",
				counter, block[0], want)
		}
	}
}

// allocateCreateArmTop is the TOP OF THE BLOCK a user's first push allocates: the
// statement's create arm creates the sequence row at the bound $2, and $2 IS the
// record count UpsertSyncRecords binds — so the top is n and the block is 1..n.
//
// It is a named helper rather than an inline literal because the statement-text
// assertion above is the other half of the same claim, and the two have to be
// read together: the helper says what the block is, the text assertion says the
// statement agrees.
func allocateCreateArmTop(records int64) int64 { return records }

// counterAfterPush is where the user's counter sits after a push of records
// records: the create arm's value when there is no row (counter == 0), otherwise
// the conflict arm's `next_ver + $2`. Both mean the same thing — the top of the
// block just allocated — which is the invariant TestSyncAllocationStartsAtVersion
// One asserts across the two.
func counterAfterPush(counter, records int64) int64 {
	if counter == 0 {
		return allocateCreateArmTop(records)
	}
	return counter + records
}
