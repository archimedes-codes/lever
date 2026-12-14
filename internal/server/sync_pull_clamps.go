// Package server — the total-sync PULL's two parameter clamps, and the reason
// they take DIFFERENT floors.
//
// WHY THIS IS A FILE OF ITS OWN. handlers_sync.go holds the five record handlers,
// their degrade order, their response bodies and their bounds, and it crossed
// AGENTS.md's 600-line tripwire in the commit that gave the cursor its own floor.
// The rule is that a file crossed past it is split in the commit that grows it,
// and the seam here is a real one rather than a line count: every other bound on
// those routes is a size (maxSyncPushBytes, maxSyncPullBytes,
// maxSyncRecordIDLen, maxSyncRecordsPerPush) and is a constant, whereas these two
// functions are the only PLACE ON THE SYNC ROUTES where a value is transformed
// rather than measured — and the transformation is where a whole class of bug
// lived.
//
// THE BUG THIS FILE'S SPLIT EXISTS TO MAKE IMPOSSIBLE TO MISS: one helper used
// to clamp both parameters to [1, maxSyncPullBytes], which is right for a byte
// bound and wrong for a cursor. A cursor of 0 means "from the beginning" — it is
// what an ABSENT cursor means, and the store's predicate is `version > $cursor` —
// so flooring it at 1 made the record at VERSION 1 unreachable by any client that
// never sent a cursor, silently: the pull answered `truncated: false` and looked
// caught up. Two functions with two documented floors is the shape that keeps the
// two facts apart; one helper with a `floor int64` parameter would have kept the
// bug one call-site argument away from coming back.
//
// THE CALLERS ARE handlers_sync.go's handlePullSyncRecords, and the pins are
// TestPullClampsAnOverLargeCursor and TestPullClampsAnOverLargeLimitBytes in
// sync_pull_test.go, which is where this file's header sends the reader.
package server

// clampSyncCursor folds the pull's cursor into [0, maxSyncPullBytes].
//
// THE FLOOR IS 0 AND NOT 1, and the reason is that the two parameters answer
// different questions. A cursor is a POSITION IN THE SEQUENCE, and 0 means "from
// the beginning" — which is a legal, documented and meaningful value: it is what
// an ABSENT cursor means, and the store's predicate is `version > $cursor`, so 0
// admits every record a user has ever been allocated. Flooring the cursor at 1
// would make `version > 1` the beginning, and the record at VERSION 1 would be
// unreachable by any client that never sent a cursor: not an error, not a
// truncation, just a first record that never arrives while the pull answers
// `truncated: false` and looks caught up.
//
// It is reachable in practice because a first push DOES allocate version 1
// (store_sync.go's allocateSyncVersionsSQL creates the sequence row at the record
// count, so a push of n allocates 1..n), and an earlier form of that statement
// skipped version 1 entirely — the two bugs masked each other, and fixing the
// allocation alone would have shipped the data loss.
//
// THE CEILING IS maxSyncPullBytes like every other bound on this route, and a
// NEGATIVE CURSOR IS CLAMPED RATHER THAN REFUSED, on the reasoning
// handlePullSyncRecords states: the clamp is the server protecting the caller
// from its own arithmetic, and a 400 would teach clients to pre-clamp wrongly.
// Only a value that is not an integer at all earns a 400 — the server cannot
// clamp a typo.
func clampSyncCursor(value int64) int64 {
	if value < 0 {
		return 0
	}
	if value > maxSyncPullBytes {
		return maxSyncPullBytes
	}
	return value
}

// clampSyncLimitBytes folds a pull's limit_bytes into [1, maxSyncPullBytes].
//
// THE FLOOR IS 1 AND NOT 0, and the asymmetry with clampSyncCursor is the point
// of having two functions rather than one: a zero-byte page is MEANINGLESS, not
// meaningful. A client loops on `truncated`, so a bound of 0 would return an empty
// page with truncated true forever and stall the loop the server started — the
// one failure mode the byte bound exists to prevent. A cursor of 0 does no such
// thing: it is the beginning of the sequence, and the page that comes back is the
// first page of a corpus.
//
// The ceiling and the clamp-not-refuse rule are the route's, per
// clampSyncCursor's doc.
func clampSyncLimitBytes(value int64) int64 {
	if value < 1 {
		return 1
	}
	if value > maxSyncPullBytes {
		return maxSyncPullBytes
	}
	return value
}
