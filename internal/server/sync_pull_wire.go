// Package server — the PULL route's wire types: the page a client receives and
// the record shape inside it.
//
// WHY THIS IS A FILE OF ITS OWN. handlers_sync.go holds the five record handlers,
// their degrade order, their bounds and their messages, and it crossed AGENTS.md's
// 600-line tripwire in the commit that gave the cursor a floor of its own and the
// push a record-count bound. The rule is that a file crossed past it is split in
// the commit that grows it, and the seam here is the route rather than a line
// count: sync_pull_clamps.go and sync_pull_test.go already hold this route's
// parameters and its assertions, and the body it answers with belongs beside them
// rather than in a file that also holds the push's and the manifest's.
//
// WHAT THESE TWO TYPES ARE RESPONSIBLE FOR, and it is more than field names:
//
//   - next_cursor is THE LAST VERSION ACTUALLY RETURNED, never past it, which is
//     the invariant a truncated client chains its next request onto. A cursor past
//     the page would strand the record that did not fit.
//   - the payload is base64 of the WHOLE stored blob, nonce included: there is no
//     separate nonce field on the wire (0007 section 10) and a client that wanted
//     the nonce reads it off the first twelve bytes of what it already has.
//   - version is OPAQUE and MAY SKIP (0007 section 3), which is why no field here
//     implies contiguity and why the type carries no "next version" of any kind.
//
// The store-side shapes are store.SyncRecordView (the same four facts, as bytes)
// and this file's job is the base64 and the JSON spelling of them.
package server

import "time"

// syncPullResponse is the body of a successful pull.
type syncPullResponse struct {
	// Records carries the page, each record's id, base64 payload (the whole
	// blob, nonce included), version and timestamp.
	Records []syncPullRecord `json:"records"`
	// NextCursor is the LAST VERSION ACTUALLY RETURNED, never past it — the
	// client echoes it back as the next pull's cursor.
	NextCursor int64 `json:"next_cursor"`
	// Truncated reports whether more records are behind the cursor.
	Truncated bool `json:"truncated"`
}

// syncPullRecord is one pulled record.
type syncPullRecord struct {
	// RecordID is the client-chosen natural key.
	RecordID string `json:"record_id"`
	// Payload is base64 of the whole stored blob, nonce included.
	Payload string `json:"payload"`
	// Version is the record's version.
	Version int64 `json:"version"`
	// UpdatedAt is when the row was last written, RFC 3339.
	UpdatedAt time.Time `json:"updated_at"`
}
