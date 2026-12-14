// The manifest's CAP and its signal: the browse table's read is bounded, and the
// page says so when the table is a slice of the corpus rather than the corpus.
//
// WHY THIS IS A FILE OF ITS OWN. handlers_sync_test.go holds two subjects — the
// metadata rows and the download — and this is the third: what a CAPPED read looks
// like on the page. It came out of that file in the same commit that grew it, which
// is the rule AGENTS.md states twice ("A file you are about to grow past ~600 lines
// is split in the same commit that grows it", and the 600–800-line breakpoint a file
// that crosses gets split rather than appended to). handlers_sync.go's own header
// records the same habit from the production side: maxExportRecords' subject went to
// handlers_sync.go out of a pile for that reason.
//
// WHAT WAS MISSING, so the test below is not read as a tautology. The manifest read
// is bounded at the store's maxSyncManifestRows (5,000 rows, with an over-read of
// one past the cap so truncation is a FACT the query answers), and the adapter this
// page reaches through called store.PG.SyncRecordManifest — the same-shaped
// convenience wrapper that DROPS the flag. So web.SyncManifest had no way to carry
// the fact, sync.html rendered "5,000 records, N bytes sealed." for a human with
// 86,000, and nothing on the page said the rest existed. The count was true of the
// rows and false as a claim about the corpus, and the store's own doc for that read
// names the browser's browse table as what it backs.
//
// THE FLAG IS A PASSED-THROUGH FACT AND NOT AN INFERENCE, which is why the fake has
// a FIELD for it rather than deriving it from len(records): a count against a cap
// cannot tell "exactly at the cap" from "past it". internal/server's
// SyncService.Manifest states the identical rule for the device-facing route.
//
// The harness (fakeSyncReader, syncRouter, syncTime, syncPath) lives in
// handlers_sync_test.go, as handlers_sync_vault_test.go's header says of its own.
package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestBrowseSaysSoWhenTheManifestIsTruncated is the truncation signal's behavioural
// half, and the defect it pins is a page that reports a PART as a WHOLE.
//
// BOTH DIRECTIONS ARE ASSERTED, and the negative half is the one that keeps the
// sentence worth reading: a hedge on every page is the same signal arriving as
// noise, and it would be worthless on the one corpus it exists for.
//
// WHAT IT DOES NOT CLAIM is the total's size on a truncated manifest. TotalSize is
// the sum of the CARRIED rows — the seam's own doc says so, and internal/server's
// syncManifestResponse carries the same caveat — so on a truncated manifest the page
// understates the corpus by however much it did not get, and saying "of more" is what
// stops an understated number reading as a whole one.
func TestBrowseSaysSoWhenTheManifestIsTruncated(t *testing.T) {
	for _, tc := range []struct {
		name      string
		truncated bool
		wantSays  bool
	}{
		{"a manifest the store truncated", true, true},
		{"a manifest that is the whole corpus", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := newFakeSyncReader()
			reader.setManifest("user-1", SyncRecordSummary{RecordID: "rec-1", Version: 1, Size: 100, UpdatedAt: syncTime()})
			reader.setTruncated(tc.truncated)
			router, cookie, _ := syncRouter(t, reader, "user-1")
			req := httptest.NewRequest(http.MethodGet, syncPath, nil)
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d, want 200 (body %q)", syncPath, rec.Code, rec.Body.String())
			}
			body := rec.Body.String()

			// The count of the CARRIED rows is on the page either way: the sentence
			// beside it is what tells a human the table is a slice. The total is the
			// seam's job to sum (cmd/lever/sync.go accumulates it from the rows), so
			// what is asserted here is the RENDERED row count rather than a sum the
			// fake does not compute.
			if !strings.Contains(body, "1 records, ") {
				t.Errorf("the page does not show the carried count:\n%s", body)
			}
			if strings.Contains(body, "showing the first 1 of more") != tc.wantSays {
				t.Errorf("truncation sentence mismatch, want present = %v:\n%s", tc.wantSays, body)
			}
		})
	}
}
