// Package server — the PUSH and MANIFEST routes' wire types: the two bodies a
// successful record request answers with, and the per-record shapes inside them.
//
// WHY THIS IS A FILE OF ITS OWN. handlers_sync.go holds the three RECORD handlers
// and the bounds, messages and body reading they share, and it crossed
// AGENTS.md's 600-line tripwire in the commit that gave the cursor its own
// floor and the push a record-count bound. The rule is that a file crossed past it
// is split in the commit that grows it, and the seam here is the one that is ALREADY
// CUT: sync_pull_wire.go has held the PULL route's two wire types since that commit,
// so the response bodies of the other two routes were the last piece of the same
// subject still living in the handlers file. One rule, one seam, three routes.
//
// WHAT THESE FOUR TYPES ARE RESPONSIBLE FOR, and it is more than field names:
//
//   - the PUSH's outcome carries the version the ALLOCATED BLOCK gave each record
//     and not a value the handler computed, which is why syncRecordResult.Version
//     is the only version-shaped field on the write path;
//   - the MANIFEST's carries NO payload field anywhere, which is the response-side
//     half of a guarantee the store's statement holds the other half of — a payload
//     could not reach a client even if a future store edit started selecting one,
//     and TestManifestNeverCarriesThePayload pins both halves;
//   - total_size is the sum of the records CARRIED and not of the corpus, which is
//     only honest because Truncated sits beside it as a fact the store answered.
//
// The store-side shapes are store.SyncRecordOut and store.SyncManifestRow, and
// this file's job is the JSON spelling of them. The PULL's wire types are in
// sync_pull_wire.go and its parameter clamps in sync_pull_clamps.go.
package server

import "time"

// syncPushResponse is the body of a successful push.
type syncPushResponse struct {
	// Records carries one entry per pushed record, in the input's order: the
	// id, the version the allocated block gave it, and when the row was
	// written.
	Records []syncRecordResult `json:"records"`
}

// syncRecordResult is one pushed record's outcome.
type syncRecordResult struct {
	// RecordID echoes the pushed id.
	RecordID string `json:"record_id"`
	// Version is the record's new version. It is OPAQUE and MAY SKIP: the
	// sequence is monotonic-not-contiguous (0007 section 3), and a client that
	// computed "cursor + 1" would skip records.
	Version int64 `json:"version"`
	// UpdatedAt is when the row was written, RFC 3339.
	UpdatedAt time.Time `json:"updated_at"`
}

// syncManifestResponse is the body of a successful manifest, and it carries
// NO payload key anywhere: that is the response-side half of the manifest's
// no-payload discipline (store_sync_manifest.go's selectSyncManifestSQL is the
// statement-side half).
type syncManifestResponse struct {
	// Records carries one metadata entry per record, up to the store's
	// maxSyncManifestRows cap.
	Records []syncManifestRecord `json:"records"`
	// TotalSize is the sum of the RECORDS CARRIED, so on a truncated manifest it
	// is the size of what a client got and not of the corpus.
	TotalSize int64 `json:"total_size"`
	// Truncated reports whether the store held records this response did not
	// carry. It is a FACT FROM THE STORE rather than an inference from a full
	// page: the store over-reads one row past its cap, so "there is more" is
	// answered by the query and not guessed from a count. A client that reads
	// total_size as the size of the whole corpus is wrong exactly when this is
	// true.
	Truncated bool `json:"truncated"`
}

// syncManifestRecord is one record's metadata: the id, the version, the byte
// size and the timestamp, and NOTHING ELSE.
type syncManifestRecord struct {
	// RecordID is the client-chosen natural key.
	RecordID string `json:"record_id"`
	// Version is the record's current version.
	Version int64 `json:"version"`
	// Size is the payload's byte length.
	Size int64 `json:"size"`
	// UpdatedAt is when the row was last written, RFC 3339.
	UpdatedAt time.Time `json:"updated_at"`
}
