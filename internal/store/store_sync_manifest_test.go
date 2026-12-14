// The total-sync MANIFEST READ's unit tests: the metadata projection, the cap
// that bounds it, and the truncation it reports.
//
// WHY THIS IS A FILE OF ITS OWN. Its twin, store_sync_test.go, mirrors the record
// subject — the row types, the four methods and the version sequence's
// allocation — and it crossed AGENTS.md's 600-line tripwire in the commit that
// bounded the manifest read. The rule is that a file crossed past it is split in
// the commit that grows it, and the seam here is the same one store_sync_manifest.go
// takes on the production side: the manifest is the one read whose bound is a ROW
// COUNT rather than a byte count, and it is the one whose failure mode is a
// SILENTLY WRONG total rather than a refused request.
//
// WHY THESE ARE SQL-TEXT ASSERTIONS, the reason store_sync_test.go's header gives:
// internal/store has ZERO fakes, so what a unit test here can pin is the statement
// text, the method shapes and the SOURCE of the comments that carry the file's
// contract. Whether the cap actually stops a real 86,000-row corpus is provable
// only against a server, and that half lives in store_sync_integration_test.go
// behind the `integration` tag.
//
// It does not import internal/sync, and must not: internal/store imports nothing
// of ours except internal/config, and a test file here that named a sync symbol
// would create the very import edge the production code is forbidden to have.
package store

import (
	"strings"
	"testing"
)

// TestSyncManifestSelectsNoPayloadColumn pins the manifest's discipline at
// the statement: it selects record_id, version, updated_at and
// length(payload), and the payload COLUMN is never projected. The response
// side is pinned by TestManifestNeverCarriesThePayload in internal/server.
func TestSyncManifestSelectsNoPayloadColumn(t *testing.T) {
	sql := selectSyncManifestSQL
	if !strings.Contains(sql, "length(payload)") {
		t.Errorf("selectSyncManifestSQL does not take length(payload), so the manifest "+
			"cannot report a size:\n%s", sql)
	}
	// The projection is everything between SELECT and FROM: a payload column
	// in it is the leak, and length(payload) is the one permitted appearance
	// of the word because it is a FUNCTION of the column, not a projection of
	// it.
	upper := strings.ToUpper(sql)
	selectAt := strings.Index(upper, "SELECT")
	fromAt := strings.Index(upper, "FROM")
	if selectAt < 0 || fromAt < 0 || fromAt < selectAt {
		t.Fatalf("selectSyncManifestSQL has no SELECT…FROM shape:\n%s", sql)
	}
	projection := sql[selectAt+len("SELECT") : fromAt]
	if strings.Contains(strings.ToLower(projection), "payload") &&
		!strings.Contains(projection, "length(payload)") {
		t.Errorf("selectSyncManifestSQL's projection carries the payload column:\n%s", sql)
	}
	// And the size column is taken BY THE DATABASE, so the size and the row
	// cannot disagree.
	if !strings.Contains(projection, "length(payload)") {
		t.Errorf("selectSyncManifestSQL takes the size in Go rather than with "+
			"length(payload):\n%s", sql)
	}
}

// TestSyncManifestIsBoundedAtTheDocumentedCap pins the manifest read's cap at the
// statement and at the constant, and the reason both halves are asserted is that
// they are two halves of one claim: an unbounded SELECT with a cap in Go still
// reads the whole corpus into memory before dropping rows, and a LIMIT with no
// constant leaves the reader unable to tell what "capped" means.
//
// THE OVER-READ IS THE PART WORTH PINNING. The statement fetches one row PAST the
// cap, which is what makes `truncated` a fact the query answered rather than a
// guess from a full page — a LIMIT equal to the cap cannot distinguish "exactly at
// the cap" from "past it", and the response's total_size would then be silently
// wrong for a corpus at the boundary.
func TestSyncManifestIsBoundedAtTheDocumentedCap(t *testing.T) {
	sql := selectSyncManifestSQL
	if !strings.Contains(sql, "LIMIT $2") {
		t.Errorf("selectSyncManifestSQL is unbounded, so a corpus of the size this "+
			"subject's header measures (~86,000 records) arrives as 86,000 rows in one "+
			"slice:\n%s", sql)
	}
	if maxSyncManifestRows <= 0 {
		t.Errorf("maxSyncManifestRows = %d, want a positive cap: the manifest read's "+
			"bound is a row count and zero would answer every manifest empty", maxSyncManifestRows)
	}

	src := storeSyncManifestSourceText(t)
	if !strings.Contains(src, "maxSyncManifestRows+1") {
		t.Error("the manifest read does not over-read one row past its cap, so `truncated` " +
			"would be inferred from a full page rather than answered by the query")
	}
	// And the cap's derivation is stated where the constant is, the way
	// maxSyncPushBytes states its own.
	if !strings.Contains(src, "THE DERIVATION") {
		t.Error("maxSyncManifestRows carries no derivation: a bound with no stated reason " +
			"is a number the next reader re-picks")
	}
}
